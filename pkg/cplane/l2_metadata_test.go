package cplane

import (
	"bytes"
	"context"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

func TestL2MetadataScopeValidationAndStoreRoundTrip(t *testing.T) {
	// Rejects reserved Sub-Sub-TLV types (0, 1=SID Structure, 255) and ASN 0.
	for _, bad := range []ScopeSpec{
		{PrefixSIDSubSubTLVs: []uint32{0}},
		{PrefixSIDSubSubTLVs: []uint32{1}},
		{PrefixSIDSubSubTLVs: []uint32{255}},
		{LargeCommunityAdmins: []uint32{0}},
	} {
		if _, err := ParseScope(bad); err == nil {
			t.Errorf("ParseScope(%+v) succeeded, want error", bad)
		}
	}

	sc, err := ParseScope(ScopeSpec{
		Locators:             []string{"main"},
		VRFs:                 []string{testVRF},
		EndpointSlots:        []uint32{33},
		PrefixSIDSubSubTLVs:  []uint32{254, 252, 252},
		LargeCommunityAdmins: []uint32{4200000001, 65000, 65000},
	})
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if !reflect.DeepEqual(sc.PrefixSIDSubSubTLVs, []uint32{252, 254}) {
		t.Fatalf("PrefixSIDSubSubTLVs = %v", sc.PrefixSIDSubSubTLVs)
	}
	if !reflect.DeepEqual(sc.LargeCommunityAdmins, []uint32{65000, 4200000001}) {
		t.Fatalf("LargeCommunityAdmins = %v", sc.LargeCommunityAdmins)
	}

	// Store persistence round-trip.
	store := newTestStore(t)
	caps, err := wasm.ParseCapabilities([]string{"local_sid", "advertise"})
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{
		Name:         "l2-meta",
		Module:       declareModule(t),
		Behaviors:    []uint16{0x8001},
		Capabilities: caps,
		Scope:        sc,
	}
	if err := store.Save(reg); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	reloaded, err := store.List()
	if err != nil {
		t.Fatalf("store.List: %v", err)
	}
	if len(reloaded) != 1 || !reflect.DeepEqual(reloaded[0].Scope.PrefixSIDSubSubTLVs, []uint32{252, 254}) ||
		!reflect.DeepEqual(reloaded[0].Scope.LargeCommunityAdmins, []uint32{65000, 4200000001}) {
		t.Fatalf("reloaded scope = %+v", reloaded)
	}
}

func TestL2MetadataAdvertiseAndCompositionAuthorization(t *testing.T) {
	locMgr := argumentTestLocators(t)
	sidOps := newFakeSIDOps()
	localSIDs := NewLocalSIDSet(locMgr, sidOps, nil, nil)
	adv := &fakeAdvertiser{}
	advSet := NewAdvertiseSet(adv, NewLeases())

	scope, err := ParseScope(ScopeSpec{
		Locators:             []string{"main"},
		VRFs:                 []string{testVRF},
		EndpointSlots:        []uint32{33},
		HeadendPrefixes:      []string{"10.0.0.0/8"},
		PrefixSIDSubSubTLVs:  []uint32{252},
		LargeCommunityAdmins: []uint32{65000},
	})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := wasm.ParseCapabilities([]string{"local_sid", "advertise", "headend"})
	if err != nil {
		t.Fatal(err)
	}
	owner := bpf.OwnerPluginBundle("l2-auth")
	var allocatedSID string
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        owner,
		Headend:      newFakeHeadendOps(),
		LocalSIDs:    localSIDs,
		Advertise:    advSet,
		Capabilities: caps,
		Guard:        NewGuard(scope, locMgr, testBindings()),
		Behaviors:    []uint16{0x8001},
		OnLocalSIDs: func(allocs []AllocatedSID) bool {
			if len(allocs) > 0 {
				allocatedSID = allocs[0].SID.String()
			}
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatal(err)
	}

	commit := func(p *PluginOps, kind v1.PluginApplyKind, chunk *v1.PluginApplyChunk) error {
		gen, err := p.ApplyBegin(uint32(kind))
		if err != nil {
			return err
		}
		raw, err := proto.Marshal(chunk)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ApplyPut(gen, raw); err != nil {
			p.ApplyAbort(gen)
			return err
		}
		return p.ApplyCommit(gen)
	}

	if err := commit(ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, &v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "self", Locator: "main", Slot: 33, ArgumentLen: 32}},
	}); err != nil {
		t.Fatalf("commit local SID: %v", err)
	}

	// 1. Granted Sub-Sub-TLV 252 + granted Large Community admin 65000 succeed.
	if err := commit(ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Prefix: "10.10.0.0/24", Srv6Sid: allocatedSID,
			EndpointBehavior: 0x8001, NextHop: "2001:db8::1", Vrf: testVRF,
			PrefixSidSubSubTlvs: []*v1.PluginPrefixSidSubSubTlv{{Type: 252, Value: []byte{0xde, 0xad, 0xbe, 0xef}}},
			LargeCommunities:    []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}},
		}},
	}); err != nil {
		t.Fatalf("granted L2 advertise failed: %v", err)
	}
	if len(adv.advertise) != 1 || len(adv.advertise[0].PrefixSIDSubSubTLVs) != 1 ||
		adv.advertise[0].PrefixSIDSubSubTLVs[0].Type != 252 ||
		!bytes.Equal(adv.advertise[0].PrefixSIDSubSubTLVs[0].Value, []byte{0xde, 0xad, 0xbe, 0xef}) ||
		!reflect.DeepEqual(adv.advertise[0].LargeCommunities, []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}}) {
		t.Fatalf("unexpected exported VPN route: %+v", adv.advertise)
	}

	// 2. Ungranted Sub-Sub-TLV 253 and ungranted Large Community admin 65001 are refused.
	if err := commit(ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Prefix: "10.10.0.0/24", Srv6Sid: allocatedSID,
			EndpointBehavior: 0x8001, NextHop: "2001:db8::1", Vrf: testVRF,
			PrefixSidSubSubTlvs: []*v1.PluginPrefixSidSubSubTlv{{Type: 253, Value: []byte{1}}},
		}},
	}); err == nil || !strings.Contains(err.Error(), "outside this plugin's scope") {
		t.Fatalf("ungranted Sub-Sub-TLV err = %v, want scope refusal", err)
	}
	if err := commit(ops, v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Prefix: "10.10.0.0/24", Srv6Sid: allocatedSID,
			EndpointBehavior: 0x8001, NextHop: "2001:db8::1", Vrf: testVRF,
			LargeCommunities: []*v1.PluginLargeCommunity{{GlobalAdmin: 65001, LocalData1: 1, LocalData2: 1}},
		}},
	}); err == nil || !strings.Contains(err.Error(), "outside this plugin's scope") {
		t.Fatalf("ungranted large community err = %v, want scope refusal", err)
	}

	// 3. Narrowing scope on upgrade withdraws routes carrying revoked L2 grants.
	narrowScope, err := ParseScope(ScopeSpec{
		Locators:        []string{"main"},
		VRFs:            []string{testVRF},
		EndpointSlots:   []uint32{33},
		HeadendPrefixes: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	narrowOps, err := NewPluginOps(PluginOpsConfig{
		Owner:        owner,
		Headend:      newFakeHeadendOps(),
		LocalSIDs:    localSIDs,
		Advertise:    advSet,
		Capabilities: caps,
		Guard:        NewGuard(narrowScope, locMgr, testBindings()),
		Behaviors:    []uint16{0x8001},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := narrowOps.PruneOutOfScope(context.Background()); err != nil {
		t.Fatalf("PruneOutOfScope: %v", err)
	}
	if got := advSet.LiveCount(owner); got != 0 {
		t.Fatalf("live routes after revoking L2 grants = %d, want 0", got)
	}

	// 4. Composition mode: raw BGP packet with custom Sub-Sub-TLV + Large Community vs unknown top-level attr.
	svcFake := newServiceFake()
	reconciler, err := headend.NewReconciler(svcFake, nil)
	if err != nil {
		t.Fatal(err)
	}
	compMaps, err := newCompositionMaps(svcFake, reconciler)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := parseInputPolicy(&v1.CplaneInputPolicy{
		Version: 1,
		Contexts: []*v1.CplaneInputContext{{
			Name: "vpn", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:1"}}},
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	compOwner := bpf.OwnerPluginBundle("comp-l2")
	compAdv := &fakeAdvertiser{}
	var compSID netip.Addr
	compOps, err := NewPluginOps(PluginOpsConfig{
		Owner:             compOwner,
		HeadendReconciler: reconciler,
		Services:          compMaps,
		Policy:            policy,
		StrictInputs:      true,
		LocalSIDs:         localSIDs,
		Advertise:         NewAdvertiseSet(compAdv, NewLeases()),
		Capabilities:      caps,
		Guard:             NewGuard(scope, locMgr, testBindings()),
		Behaviors:         []uint16{0x8001},
		OnLocalSIDs: func(allocs []AllocatedSID) bool {
			if len(allocs) > 0 {
				compSID = allocs[0].SID
			}
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := compOps.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := compOps.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := commit(compOps, v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, &v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "comp-sid", Locator: "main", Slot: 33, ArgumentLen: 32}},
	}); err != nil {
		t.Fatal(err)
	}

	buildRaw := func(rev uint64, subType uint8, lcAdmin uint32, extraAttr gp.PathAttributeInterface) *v1.PluginApplyChunk {
		t.Helper()
		n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.20.0.0/24"), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
		if err != nil {
			t.Fatal(err)
		}
		customSub, err := gobgppath.NewCustomSubSubTLV(subType, []byte{0x11, 0x22})
		if err != nil {
			t.Fatal(err)
		}
		st := gp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 32, 0, 0)
		psid := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(compSID, gp.SRBehavior(0x8001), st, customSub)))
		attrs := []gp.PathAttributeInterface{gp.NewPathAttributeOrigin(0), mp, psid}
		if lcAdmin != 0 {
			attrs = append(attrs, gp.NewPathAttributeLargeCommunities([]*gp.LargeCommunity{gp.NewLargeCommunity(lcAdmin, 10, 20)}))
		}
		if extraAttr != nil {
			attrs = append(attrs, extraAttr)
		}
		a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, attrs...)
		a.Context = "vpn"
		a.Vrf = testVRF
		return &v1.PluginApplyChunk{DesiredRevision: rev, BgpAdvertisements: []*v1.PluginBgpAdvertisement{a}}
	}

	// Top-level unknown attribute 253 remains strictly closed.
	unknownAttr := gp.NewPathAttributeUnknown(gp.BGP_ATTR_FLAG_OPTIONAL|gp.BGP_ATTR_FLAG_TRANSITIVE, gp.BGPAttrType(253), []byte{1, 2, 3})
	if err := putComposition(compOps, buildRaw(1, 252, 65000, unknownAttr)); err == nil || !strings.Contains(err.Error(), "unsupported output attribute 253") {
		t.Fatalf("top-level unknown attr err = %v, want refusal", err)
	}
	// Ungranted Sub-Sub-TLV 253 in raw packet is refused.
	if err := putComposition(compOps, buildRaw(2, 253, 65000, nil)); err == nil || !strings.Contains(err.Error(), "outside this plugin's scope") {
		t.Fatalf("ungranted raw Sub-Sub-TLV err = %v, want scope refusal", err)
	}
	// Ungranted Large Community admin 65001 in raw packet is refused.
	if err := putComposition(compOps, buildRaw(3, 252, 65001, nil)); err == nil || !strings.Contains(err.Error(), "outside this plugin's scope") {
		t.Fatalf("ungranted raw large community err = %v, want scope refusal", err)
	}
	// Granted Sub-Sub-TLV 252 + granted Large Community 65000:10:20 succeed.
	if err := putComposition(compOps, buildRaw(4, 252, 65000, nil)); err != nil {
		t.Fatalf("granted raw L2 composition failed: %v", err)
	}
	if len(compAdv.advertise) != 1 || len(compAdv.advertise[0].PrefixSIDSubSubTLVs) != 1 ||
		compAdv.advertise[0].PrefixSIDSubSubTLVs[0].Type != 252 ||
		!reflect.DeepEqual(compAdv.advertise[0].LargeCommunities, []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 10, LocalData2: 20}}) {
		t.Fatalf("comp advertised = %+v", compAdv.advertise)
	}
}
