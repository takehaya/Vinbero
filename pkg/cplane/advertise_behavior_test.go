package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// The rule on its own: the family default or a claimed codepoint, nothing
// else.
func TestCheckAdvertisedBehavior(t *testing.T) {
	route := func(family bgp.Family, behavior uint16) AdvertisedRoute {
		return AdvertisedRoute{Family: family, VRF: testVRF, Prefix: "10.7.0.0/24",
			SRv6SID: "fd00:1::1", EndpointBehavior: behavior, NextHop: "2001:db8::1"}
	}
	claims := []uint16{0x8001}
	for _, tt := range []struct {
		name    string
		route   AdvertisedRoute
		claimed []uint16
		ok      bool
	}{
		{"zero takes the family default", route(bgp.FamilyVPNv4, 0), nil, true},
		{"End.DT4 spelled out on vpnv4", route(bgp.FamilyVPNv4, uint16(gp.END_DT4)), nil, true},
		{"End.DT6 spelled out on vpnv6", route(bgp.FamilyVPNv6, uint16(gp.END_DT6)), nil, true},
		{"the claimed codepoint", route(bgp.FamilyVPNv4, 0x8001), claims, true},
		{"a codepoint claimed alongside others", route(bgp.FamilyVPNv6, 0x8002), []uint16{0x8001, 0x8002}, true},
		{"an unclaimed private codepoint", route(bgp.FamilyVPNv4, 0x8002), claims, false},
		{"a private codepoint with no claim at all", route(bgp.FamilyVPNv4, 0x8001), nil, false},
		{"End.DT6 on vpnv4 is not that family's default", route(bgp.FamilyVPNv4, uint16(gp.END_DT6)), claims, false},
		{"End.DT4 on vpnv6 is not that family's default", route(bgp.FamilyVPNv6, uint16(gp.END_DT4)), claims, false},
		{"End.DT46", route(bgp.FamilyVPNv4, uint16(gp.END_DT46)), claims, false},
		{"End.DX2", route(bgp.FamilyVPNv4, uint16(gp.END_DX2)), claims, false},
		{"End.M.GTP4.E", route(bgp.FamilyVPNv4, uint16(gp.ENDM_GTP4E)), claims, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckAdvertisedBehavior(tt.route, tt.claimed)
			if tt.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tt.ok && err == nil {
				t.Fatal("accepted")
			}
		})
	}

	// The error names the route, the behavior and what the plugin holds.
	err := CheckAdvertisedBehavior(route(bgp.FamilyVPNv4, 0x8002), claims)
	for _, want := range []string{"vpnv4 10.7.0.0/24", "0x8002", "does not claim", "it claims 0x8001"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not say %q", err, want)
		}
	}
	err = CheckAdvertisedBehavior(route(bgp.FamilyVPNv4, 0x8001), nil)
	if err == nil || !strings.Contains(err.Error(), "it claims none") {
		t.Errorf("error %v does not say the registration claims nothing", err)
	}
}

// advertiseBehaviorOps is a plugin registered with claims, holding one SID
// of its own in "main" (fd00:1::1).
func advertiseBehaviorOps(t *testing.T, claims []uint16, adv *fakeAdvertiser) (*PluginOps, *AdvertiseSet, *LocalSIDSet) {
	t.Helper()
	set := NewAdvertiseSet(adv, NewLeases())
	sids := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	if _, _, err := sids.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited); err != nil {
		t.Fatalf("allocate sid: %v", err)
	}
	return advertiseBehaviorOpsOver(t, claims, set, sids), set, sids
}

func advertiseBehaviorOpsOver(t *testing.T, claims []uint16, set *AdvertiseSet, sids *LocalSIDSet) *PluginOps {
	t.Helper()
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
		Advertise: set, LocalSIDs: sids, Capabilities: testCaps(),
		Guard: NewGuard(narrowScope(t), testLocators(), testBindings()), Behaviors: claims,
	})
	if err != nil {
		t.Fatalf("ops: %v", err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	return ops
}

func commitAdvertise(t *testing.T, ops *PluginOps, routes ...*v1.PluginAdvertisedRoute) error {
	t.Helper()
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE))
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{AdvertisedRoutes: routes})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := ops.ApplyPut(gen, chunk); err != nil {
		t.Fatalf("put: %v", err)
	}
	return ops.ApplyCommit(gen)
}

func declaredRoute(prefix, sid string, behavior uint32) *v1.PluginAdvertisedRoute {
	return &v1.PluginAdvertisedRoute{Family: "vpnv4", Vrf: testVRF, Prefix: prefix,
		Srv6Sid: sid, EndpointBehavior: behavior, NextHop: "2001:db8::1"}
}

// The advertise declaration: a claimed codepoint is originated, and a set
// carrying an unclaimed one is refused whole, leaving what was live.
func TestAdvertiseRefusesAnUnclaimedBehavior(t *testing.T) {
	adv := &fakeAdvertiser{}
	ops, set, _ := advertiseBehaviorOps(t, []uint16{0x8001}, adv)

	if err := commitAdvertise(t, ops, declaredRoute("10.7.0.0/24", "fd00:1::1", 0x8001)); err != nil {
		t.Fatalf("the claimed behavior was refused: %v", err)
	}
	if adv.advertise[0].EndpointBehavior != 0x8001 {
		t.Fatalf("advertised behavior %#x, want the claimed 0x8001", adv.advertise[0].EndpointBehavior)
	}

	for _, behavior := range []uint32{0x8002, uint32(gp.END_DT46), uint32(gp.END_DX2)} {
		err := commitAdvertise(t, ops,
			declaredRoute("10.7.0.0/24", "fd00:1::1", 0x8001),
			declaredRoute("10.7.1.0/24", "fd00:1::1", behavior))
		if err == nil {
			t.Fatalf("a set carrying unclaimed behavior %#x was applied", behavior)
		}
		if !strings.Contains(err.Error(), "10.7.1.0/24") || !strings.Contains(err.Error(), fmt.Sprintf("0x%04X", behavior)) {
			t.Errorf("error %v does not name the route and the behavior", err)
		}
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatalf("live routes = %d after refused sets, want the one applied before", set.LiveCount(ownerA))
	}
	if n, withdrawn := adv.counts(); n != 1 || withdrawn != 0 {
		t.Fatalf("refused sets reached the advertiser: %d advertised, %d withdrawn", n, withdrawn)
	}
}

// A built-in behavior the plugin did not claim is refused, on its own SID
// or another party's. A route on a SID the plugin was never allocated is not
// advertised: it waits for the plugin's next local SID apply, and the commit
// says why.
func TestAdvertiseRefusesABuiltinBehaviorItDoesNotHold(t *testing.T) {
	adv := &fakeAdvertiser{}
	ops, set, _ := advertiseBehaviorOps(t, []uint16{0x8001}, adv)

	// fd00:1::99 is inside the plugin's locator but is not its SID: the
	// built-in exporter or an operator could hold it.
	err := commitAdvertise(t, ops, declaredRoute("10.7.0.0/24", "fd00:1::99", uint32(gp.END_DT46)))
	var waiting *RoutesWaitingError
	if err == nil || errors.As(err, &waiting) || !strings.Contains(err.Error(), "does not claim") {
		t.Fatalf("a built-in behavior on another party's SID: err = %v", err)
	}
	err = commitAdvertise(t, ops, declaredRoute("10.7.0.0/24", "fd00:1::99", 0x8001))
	if !errors.As(err, &waiting) || !strings.Contains(err.Error(), "not one this plugin was allocated") {
		t.Fatalf("a claimed behavior on another party's SID: err = %v, want it accepted and waiting for the SID", err)
	}
	err = commitAdvertise(t, ops, declaredRoute("10.7.0.0/24", "fd00:1::1", uint32(gp.END_DT46)))
	if err == nil || !strings.Contains(err.Error(), "does not claim") {
		t.Fatalf("an unclaimed built-in behavior on its own SID: err = %v", err)
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("a refused advertisement went live")
	}
}

// Re-registering without the claim withdraws the routes carrying it: the
// prune a registration runs re-checks the live set with the new claims.
func TestNarrowedClaimsWithdrawAdvertisements(t *testing.T) {
	for _, tt := range []struct {
		name   string
		claims []uint16
		live   int
	}{
		{"claim kept", []uint16{0x8001}, 1},
		{"claim dropped", []uint16{0x8002}, 0},
		{"no claims", nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			adv := &fakeAdvertiser{}
			ops, set, sids := advertiseBehaviorOps(t, []uint16{0x8001}, adv)
			if err := commitAdvertise(t, ops, declaredRoute("10.7.0.0/24", "fd00:1::1", 0x8001)); err != nil {
				t.Fatalf("advertise: %v", err)
			}
			replaced := advertiseBehaviorOpsOver(t, tt.claims, set, sids)
			if _, err := replaced.PruneOutOfScope(context.Background()); err != nil {
				t.Fatalf("prune: %v", err)
			}
			if got := set.LiveCount(ownerA); got != tt.live {
				t.Fatalf("live routes = %d, want %d", got, tt.live)
			}
			if _, withdrawn := adv.counts(); withdrawn != 1-tt.live {
				t.Fatalf("withdrawn = %d, want %d", withdrawn, 1-tt.live)
			}
		})
	}
}

// compositionBehaviorChunk is one VPNv4 composition advertisement of sid
// with the given behavior.
func compositionBehaviorChunk(t *testing.T, sid netip.Addr, behavior gp.SRBehavior) *v1.PluginApplyChunk {
	t.Helper()
	n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.7.0.0/24"), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	attr := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(sid, behavior)))
	a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, gp.NewPathAttributeOrigin(0), mp, attr)
	a.Vrf = testVRF
	return &v1.PluginApplyChunk{DesiredRevision: 1, BgpAdvertisements: []*v1.PluginBgpAdvertisement{a}}
}

// The composition declaration runs the same check: it cannot spell 0, so
// the family default is accepted spelled out, and the claimed codepoint is
// accepted; anything else is refused.
func TestCompositionAdvertisementChecksTheClaim(t *testing.T) {
	for _, tt := range []struct {
		name     string
		behavior gp.SRBehavior
		ok       bool
	}{
		{"family default", gp.END_DT4, true},
		{"claimed", gp.SRBehavior(0x8001), true},
		{"unclaimed private", gp.SRBehavior(0x8002), false},
		{"other built-in", gp.END_DT46, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, _ := compositionOps(t)
			p.guard = testGuard()
			p.behaviors = []uint16{0x8001}
			p.caps[wasm.CapAdvertise] = struct{}{}
			p.caps[wasm.CapLocalSID] = struct{}{}
			p.policy.contexts[0].families = append(p.policy.contexts[0].families, "vpnv4")
			p.localSIDs = NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
			alloc, _, err := p.localSIDs.Apply(p.owner, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
			if err != nil {
				t.Fatal(err)
			}
			adv := &fakeAdvertiser{}
			useAdvertiseSet(p, NewAdvertiseSet(adv, p.leases))
			err = putComposition(p, compositionBehaviorChunk(t, alloc[0].SID, tt.behavior))
			if tt.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if len(adv.advertise) != 1 || adv.advertise[0].EndpointBehavior != uint16(tt.behavior) {
					t.Fatalf("advertised %+v, want behavior %#x", adv.advertise, uint16(tt.behavior))
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "does not claim") {
				t.Fatalf("err = %v, want the claim refusal", err)
			}
			if p.advertise.LiveCount(p.owner) != 0 {
				t.Fatal("a refused composition advertised")
			}
		})
	}
}

// The registration the cplane-plugin-2site interop scenario gives its
// advertising node, against the real example controller: behavior, locator,
// VRF and slot come from the claim and the scope, and the configuration
// names only the prefix, the next hop and the decap VRF. Its advertisement
// carries the claimed codepoint and must keep going out.
//
// Without the claim the controller would fall back to 0x8001, which the
// host refuses to advertise, so it refuses the configuration and the
// registration fails before anything is installed.
func TestExamplePluginAdvertisesOnlyItsClaimedBehavior(t *testing.T) {
	for _, tt := range []struct {
		name      string
		behaviors []uint16
		want      int
	}{
		{"claimed", []uint16{0x8001}, 1},
		{"unclaimed", nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			sids, grants := newFakeSIDOps(), newFakeGrantOps()
			sids.grants = grants
			adv := &fakeAdvertiser{}
			m, err := NewManager(exampleManagerConfig(ManagerConfig{
				Source: newFakeSource(), Claims: newFakeClaims(), Headend: newFakeHeadendOps(),
				Advertiser: adv, Locators: &fakeAllocator{}, SIDFunctions: sids, EndtVRFGrants: grants,
				ResolveVRF:  byIfindex(func(string) (uint32, error) { return 7, nil }),
				EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(ctx)
			caps, err := wasm.ParseCapabilities([]string{string(wasm.CapAdvertise), string(wasm.CapLocalSID)})
			if err != nil {
				t.Fatal(err)
			}
			scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
			if err != nil {
				t.Fatal(err)
			}
			config := fmt.Sprintf(`{"schema_version":1,"routing":{"prefix":"10.2.0.0/24","next_hop":"2001:db8::1","decap_vrf":%q}}`, testVRF)
			err = m.Register(ctx, exampleRegistration(Registration{
				Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(config),
				Behaviors: tt.behaviors, Capabilities: caps, Scope: scope,
			}))
			owner := bpf.OwnerPluginBundle("custom-behavior")
			if tt.want == 0 {
				if err == nil {
					t.Fatal("a sender with no claim was registered")
				}
				if sids.count() != 0 || m.advertise.LiveCount(owner) != 0 {
					t.Fatalf("a refused registration left state: %d SIDs, %d routes", sids.count(), m.advertise.LiveCount(owner))
				}
				return
			}
			if err != nil {
				t.Fatalf("register: %v", err)
			}
			waitDelivered(t, m, "custom-behavior")
			if sids.count() != 1 {
				t.Fatalf("%d dispatch entries, want the plugin's SID", sids.count())
			}
			if got := m.advertise.LiveCount(owner); got != tt.want {
				t.Fatalf("live advertisements = %d, want %d", got, tt.want)
			}
			adv.mu.Lock()
			defer adv.mu.Unlock()
			if len(adv.advertise) != 1 || adv.advertise[0].EndpointBehavior != 0x8001 || adv.advertise[0].Prefix != "10.2.0.0/24" {
				t.Fatalf("advertised %+v, want 10.2.0.0/24 with the claimed 0x8001", adv.advertise)
			}
		})
	}
}

// claimGrants is the grants a registration claiming behaviors gives the
// plugin, for a test that instantiates the example without a manager.
func claimGrants(t *testing.T, behaviors ...uint16) []byte {
	t.Helper()
	grants, err := EncodeGrants(testCaps(), nil, behaviors, Scope{})
	if err != nil {
		t.Fatal(err)
	}
	return grants
}
