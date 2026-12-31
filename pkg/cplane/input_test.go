package cplane

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"google.golang.org/protobuf/proto"
)

func nativeInput(t *testing.T, n gp.NLRI, attrs ...gp.PathAttributeInterface) *v1.PluginRoute {
	t.Helper()
	p, err := gobgppath.Encode(gp.RF_MUP_IPv4, n, attrs)
	if err != nil {
		t.Fatal(err)
	}
	return &v1.PluginRoute{Family: "mup_ipv4", Peer: "192.0.2.254", BgpPath: &v1.PluginBGPPath{Codec: p.Codec, Afi: uint32(p.AFI), Safi: uint32(p.SAFI), Nlri: p.NLRI, RouteKey: []byte(n.String()), Attributes: p.Attributes}}
}
func rtAttribute(rt string) gp.PathAttributeInterface {
	ec, e := gp.ParseRouteTarget(rt)
	if e != nil {
		panic(e)
	}
	return gp.NewPathAttributeExtendedCommunities([]gp.ExtendedCommunityInterface{ec})
}
func testISD() gp.NLRI {
	return gp.NewMUPInterworkSegmentDiscoveryRoute(gp.NewRouteDistinguisherTwoOctetAS(65000, 7), netip.MustParsePrefix("172.16.0.0/24"))
}
func inputRoute(t *testing.T, rt string) *v1.PluginRoute {
	return nativeInput(t, testISD(), rtAttribute(rt))
}
func inputBatch(r *v1.PluginRoute) *v1.PluginEventBatch {
	return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 1, Route: r}}}
}

// A guest built for another GoBGP packet codec refuses the configuration and
// says what to do about it.
func TestInputConfigRejectsOtherCodec(t *testing.T) {
	const other = "gobgp-v4.11.0-mup-draft01/binary-v1"
	wire, err := proto.Marshal(&v1.PluginInputConfig{Version: 1, Codec: other,
		Contexts: []*v1.PluginInputContext{{Name: "mobile", Families: []string{"mup_ipv4"}}}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = sdk.DecodeInputConfig(wire, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
	if err == nil {
		t.Fatal("configuration with another codec accepted")
	}
	for _, want := range []string{other, sdk.BGPPathCodec, "rebuild the plugin"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if sdk.BGPPathCodec != bgp.BGPPathCodec {
		t.Errorf("SDK codec %q differs from the host's %q", sdk.BGPPathCodec, bgp.BGPPathCodec)
	}
}
func TestInputCatalogAndFiltering(t *testing.T) {
	policy := compositionPolicy()
	policy.Contexts = append(policy.Contexts, proto.Clone(policy.Contexts[0]).(*v1.CplaneInputContext))
	policy.Contexts[1].Name = "shared"
	p, e := parseInputPolicy(policy, nil)
	if e != nil {
		t.Fatal(e)
	}
	wire, e := p.configure([]byte("payload"), 0, true)
	if e != nil {
		t.Fatal(e)
	}
	catalog, e := sdk.DecodeInputConfig(wire, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
	if e != nil || string(catalog.Payload) != "payload" || len(catalog.Contexts) != 2 {
		t.Fatalf("catalog %+v %v", catalog, e)
	}
	// The guest is told how many paths the host may deliver, so the view it
	// keeps is not smaller than what the host sends.
	if catalog.MaxPaths != 4096 {
		t.Fatalf("envelope max_paths = %d, want the default 4096", catalog.MaxPaths)
	}
	d := &inputDelivery{policy: p}
	r := inputRoute(t, "65000:8")
	out, e := d.prepare(inputBatch(r))
	if e != nil || len(out.Events) != 0 {
		t.Fatal("unauthorized payload delivered")
	}
	r = inputRoute(t, "65000:7")
	out, e = d.prepare(inputBatch(r))
	if e != nil || len(out.Events) != 1 || !reflect.DeepEqual(out.Events[0].Route.Contexts, []string{"mobile", "shared"}) {
		t.Fatalf("memberships %+v %v", out, e)
	}
	if len(r.Contexts) != 0 {
		t.Fatal("mutated source")
	}
	changed := inputRoute(t, "65000:8")
	out, e = d.prepare(inputBatch(changed))
	if e != nil || len(out.Events) != 1 {
		t.Fatal(e)
	}
	tombstone := out.Events[0].Route
	if !tombstone.IsWithdraw || len(tombstone.BgpPath.Nlri) != 0 || len(tombstone.BgpPath.Attributes) != 0 || len(tombstone.Contexts) != 0 {
		t.Fatal("membership loss exposed forbidden payload")
	}
	if _, ok := inputSDKRoute(tombstone).BGPKey(); !ok {
		t.Fatal("tombstone lost opaque identity")
	}
	out, e = d.prepare(inputBatch(changed))
	if e != nil || len(out.Events) != 0 {
		t.Fatal("unknown forbidden path emitted")
	}
}
func TestInputPolicyBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		change func(*v1.CplaneInputPolicy)
	}{{"version", func(p *v1.CplaneInputPolicy) { p.Version = 2 }}, {"duplicate", func(p *v1.CplaneInputPolicy) { p.Contexts = append(p.Contexts, p.Contexts[0]) }}, {"rt", func(p *v1.CplaneInputPolicy) { p.Contexts[0].Grants[0].RouteTargets = nil }}, {"unicast-peer", func(p *v1.CplaneInputPolicy) {
		p.Contexts[0].Grants[0] = &v1.CplaneInputGrant{Families: []string{"ipv6_unicast"}, Prefixes: []string{"::/0"}}
	}}, {"teid", func(p *v1.CplaneInputPolicy) { p.Contexts[0].TeidPrefixes = []string{"0/33"} }}, {"family", func(p *v1.CplaneInputPolicy) { p.Contexts[0].Grants[0].Families = []string{"typo"} }}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := compositionPolicy()
			tt.change(p)
			if _, e := parseInputPolicy(p, nil); e == nil {
				t.Fatal("invalid policy accepted")
			}
		})
	}
	p := compositionPolicy()
	p.MaxPaths = 1
	parsed, e := parseInputPolicy(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	d := &inputDelivery{policy: parsed}
	if _, e = d.prepare(inputBatch(inputRoute(t, "65000:7"))); e != nil {
		t.Fatal(e)
	}
	r := inputRoute(t, "65000:7")
	r.BgpPath.RouteKey = []byte("second")
	if _, e = d.prepare(inputBatch(r)); e == nil {
		t.Fatal("host path limit ignored")
	}
	r.BgpPath.RouteKey = nil
	if _, e = d.prepare(inputBatch(r)); e == nil {
		t.Fatal("missing host key accepted")
	}
}
func TestInputDelegationTarget(t *testing.T) {
	p, e := parseInputPolicy(compositionPolicy(), nil)
	if e != nil {
		t.Fatal(e)
	}
	r := inputRoute(t, "65000:7")
	ev := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, Source: bgp.PathSource{Peer: netip.MustParseAddr(r.Peer)}, MUP: &bgp.MUPRoute{Type: 4}, BGPPath: &bgp.EncodedBGPPath{Codec: r.BgpPath.Codec, AFI: uint16(r.BgpPath.Afi), SAFI: uint8(r.BgpPath.Safi), NLRI: r.BgpPath.Nlri, RouteKey: r.BgpPath.RouteKey, Attributes: r.BgpPath.Attributes}}
	if p.delegates(ev, func(bgp.RouteEvent) (string, uint16, bool) { return "red", 0, true }) {
		t.Fatal("withheld another VRF")
	}
	if !p.delegates(ev, func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }) {
		t.Fatal("did not delegate global input")
	}
	ev.MUP.Type = 1
	if p.delegates(ev, func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }) {
		t.Fatal("discovery route delegated")
	}
}

// TestInputDelegationTargetCalls fixes how often a route asks the target for a
// resolution, because the caller observes every call and its order.
func TestInputDelegationTargetCalls(t *testing.T) {
	policy, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := inputRoute(t, "65000:7")
	mupEvent := func(typ bgp.MUPRouteType) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, Source: bgp.PathSource{Peer: netip.MustParseAddr(r.Peer)}, MUP: &bgp.MUPRoute{Type: typ}, BGPPath: &bgp.EncodedBGPPath{Codec: r.BgpPath.Codec, AFI: uint16(r.BgpPath.Afi), SAFI: uint8(r.BgpPath.Safi), NLRI: r.BgpPath.Nlri, RouteKey: r.BgpPath.RouteKey, Attributes: r.BgpPath.Attributes}}
	}
	withdrawn := mupEvent(4)
	withdrawn.IsWithdraw = true
	undecodable := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, Source: bgp.PathSource{Peer: netip.MustParseAddr(r.Peer)}, MUP: &bgp.MUPRoute{Type: 4}}
	evpnHit := evpnPolicyFixture(t, false, "65000:7")
	evpnHit.MUP = &bgp.MUPRoute{Type: 4}
	evpnMiss := evpnPolicyFixture(t, false, "65000:7")
	evpnMiss.MUP = &bgp.MUPRoute{Type: 1}

	tests := []struct {
		name      string
		policy    *inputPolicy
		event     bgp.RouteEvent
		vrf       string
		bd        uint16
		resolved  bool
		want      bool
		wantCalls int
	}{
		{"nil policy", nil, mupEvent(4), "", 0, true, false, 0},
		{"withdraw", policy, withdrawn, "", 0, true, false, 0},
		{"undecodable", policy, undecodable, "", 0, true, false, 0},
		{"unmatched route target", policy, evpnPolicyFixture(t, false, "65000:8"), "", 100, true, false, 0},
		{"evpn bridge domain", policy, evpnPolicyFixture(t, false, "65000:7"), "", 100, true, true, 1},
		{"evpn other bridge domain", policy, evpnPolicyFixture(t, false, "65000:7"), "", 101, true, false, 1},
		{"evpn unresolved", policy, evpnPolicyFixture(t, false, "65000:7"), "", 100, false, false, 1},
		{"mup delegated type", policy, mupEvent(4), "", 0, true, true, 1},
		{"mup other vrf", policy, mupEvent(4), "red", 0, true, false, 1},
		{"mup unresolved", policy, mupEvent(4), "", 0, false, false, 1},
		{"mup undelegated type", policy, mupEvent(1), "", 0, true, false, 1},
		{"evpn short-circuits mup", policy, evpnHit, "", 100, true, true, 1},
		{"evpn miss then mup hit", policy, evpnHit, "", 200, true, true, 2},
		{"evpn and mup miss", policy, evpnMiss, "", 200, true, false, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			got := tt.policy.delegates(tt.event, func(bgp.RouteEvent) (string, uint16, bool) {
				calls++
				return tt.vrf, tt.bd, tt.resolved
			})
			if got != tt.want || calls != tt.wantCalls {
				t.Fatalf("delegates = %v, target calls = %d; want %v, %d", got, calls, tt.want, tt.wantCalls)
			}
		})
	}
}

// TestInputDelegationTargetContextOrder fixes that contexts are asked in policy
// order and that the first match ends the search.
func TestInputDelegationTargetContextOrder(t *testing.T) {
	spec := compositionPolicy()
	first := proto.Clone(spec.Contexts[0]).(*v1.CplaneInputContext)
	second := proto.Clone(spec.Contexts[0]).(*v1.CplaneInputContext)
	first.Name, second.Name = "first", "second"
	spec.Contexts = []*v1.CplaneInputContext{first, second}
	policy, err := parseInputPolicy(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	event := evpnPolicyFixture(t, false, "65000:7")
	for _, tc := range []struct {
		name      string
		bridges   [2]uint32
		targetBD  uint16
		want      bool
		wantCalls int
	}{
		{"first context wins", [2]uint32{100, 200}, 100, true, 1},
		{"second context consulted", [2]uint32{100, 200}, 200, true, 2},
		{"no context matches", [2]uint32{100, 200}, 300, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy.contexts[0].spec.BridgeDomain, policy.contexts[1].spec.BridgeDomain = tc.bridges[0], tc.bridges[1]
			calls := 0
			got := policy.delegates(event, func(bgp.RouteEvent) (string, uint16, bool) {
				calls++
				return "", tc.targetBD, true
			})
			if got != tc.want || calls != tc.wantCalls {
				t.Fatalf("delegates = %v, target calls = %d; want %v, %d", got, calls, tc.want, tc.wantCalls)
			}
		})
	}
}

type compositionSource struct{ *fakeSource }

func (*compositionSource) SetDelegation(string, func(bgp.RouteEvent) bool) {}
func mupFixture(t *testing.T) []bgp.RouteEvent {
	return mupFixtureWithTEID(t, 256)
}

func mupFixtureWithTEID(t *testing.T, value uint32) []bgp.RouteEvent {
	t.Helper()
	a := netip.MustParseAddr
	p := netip.MustParsePrefix
	rd := gp.NewRouteDistinguisherTwoOctetAS(65000, 7)
	var teid [4]byte
	binary.BigEndian.PutUint32(teid[:], value)
	sid := func(b gp.SRBehavior) gp.PathAttributeInterface {
		return gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(a("fd00:a:0:100::"), b, gp.NewSRv6SIDStructureSubSubTLV(32, 16, 8, 72, 0, 0))))
	}
	ec, _ := gp.ParseRouteTarget("65000:7")
	ext := gp.NewPathAttributeExtendedCommunities([]gp.ExtendedCommunityInterface{ec, gp.NewMUPExtended(gp.EC_SUBTYPE_MUP_DIRECT_SEG, 0, 0)})
	ns := []gp.NLRI{gp.NewMUPType1SessionTransformedRoute(rd, p("10.0.0.1/32"), netip.AddrFrom4(teid), 9, a("172.16.0.1"), nil), gp.NewMUPInterworkSegmentDiscoveryRoute(rd, p("172.16.0.0/24")), gp.NewMUPType2SessionTransformedRoute(rd, 64, a("192.0.2.1"), netip.AddrFrom4(teid)), gp.NewMUPDirectSegmentDiscoveryRoute(rd, a("192.0.2.2"))}
	types := []bgp.MUPRouteType{bgp.MUPRouteTypeT1ST, bgp.MUPRouteTypeISD, bgp.MUPRouteTypeT2ST, bgp.MUPRouteTypeDSD}
	var out []bgp.RouteEvent
	for i, n := range ns {
		attrs := []gp.PathAttributeInterface{ext}
		if i == 1 {
			attrs = append(attrs, sid(gp.ENDM_GTP4E))
		}
		if i == 3 {
			attrs = append(attrs, sid(gp.END_DT4))
		}
		r := nativeInput(t, n, attrs...)
		out = append(out, bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, Source: bgp.PathSource{Peer: a(r.Peer)}, MUP: &bgp.MUPRoute{Type: types[i], RD: "65000:7"}, BGPPath: &bgp.EncodedBGPPath{Codec: r.BgpPath.Codec, AFI: uint16(r.BgpPath.Afi), SAFI: uint8(r.BgpPath.Safi), NLRI: r.BgpPath.Nlri, RouteKey: r.BgpPath.RouteKey, Attributes: r.BgpPath.Attributes}})
	}
	return out
}
func TestCompositionBackendReplayAndWithdraw(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			reg := compositionBackendRegistration(t, backend)
			f := newServiceFake()
			src := &compositionSource{newFakeSource()}
			src.rib = mupFixture(t)
			scope, _ := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8", "192.0.2.0/24"}})
			m, e := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: f, ForwardingMaps: f, ResolveMUPInstance: func(string) (uint32, error) { return 7, nil }, ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }})
			if e != nil {
				t.Fatal(e)
			}
			defer m.Close(context.Background())
			caps, _ := wasm.ParseCapabilities([]string{"headend", "mup"})
			if e = m.Register(context.Background(), Registration{Backend: reg.Backend, NativeID: reg.NativeID, NativeVersion: reg.NativeVersion, Name: "composition", Module: reg.Module, Config: []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7,"observe_only":false}`), Capabilities: caps, Scope: scope, Input: func() *v1.CplaneInputPolicy {
				p := compositionPolicy()
				p.Contexts[0].DelegateEvpn = false
				p.Contexts[0].BridgeDomain = 0
				return p
			}()}); e != nil {
				t.Fatal(e)
			}
			if !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("WASM did not become idle")
			}
			st, _ := m.StatsFor("composition")
			if !st.InputReady || st.OutputFailure != "" || st.AppliedRevision == 0 || len(f.uplinks) != 1 || f.v4["10.0.0.1/32"] == nil {
				t.Fatalf("WASM outputs failed: %+v uplinks=%v v4=%v", st, f.uplinks, f.v4)
			}
			initial := *f.v4["10.0.0.1/32"]
			duplicate := src.rib[0]
			duplicate.Source.Peer = netip.MustParseAddr("192.0.2.253")
			if !src.emit("composition", duplicate) || !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("equivalent supporter idle")
			}
			st, _ = m.StatsFor("composition")
			if st.OutputFailure != "" || st.AppliedRevision != st.DesiredRevision || f.v4["10.0.0.1/32"] == nil {
				t.Fatalf("duplicate supporter blocked real host apply: %+v", st)
			}
			conflicting := mupFixtureWithTEID(t, 512)[0]
			conflicting.Source = duplicate.Source
			if !src.emit("composition", conflicting) || !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("conflicting supporter idle")
			}
			st, _ = m.StatsFor("composition")
			if st.OutputFailure != "" || st.AppliedRevision != st.DesiredRevision || f.v4["10.0.0.1/32"] != nil || len(f.uplinks) != 1 {
				t.Fatalf("conflict did not retract only the ambiguous output: %+v", st)
			}
			withdraw := src.rib[0]
			withdraw.IsWithdraw = true
			if !src.emit("composition", withdraw) || !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("remaining supporter idle")
			}
			if current := f.v4["10.0.0.1/32"]; current == nil || *current == initial {
				t.Fatal("surviving changed supporter did not recover forwarding")
			}
			withdraw = conflicting
			withdraw.IsWithdraw = true
			if !src.emit("composition", withdraw) {
				t.Fatal("no subscription")
			}
			if !m.WaitIdle("composition", 5*time.Second) {
				t.Fatal("withdraw idle")
			}
			if f.v4["10.0.0.1/32"] != nil {
				t.Fatal("withdraw did not remove downlink")
			}
			if e = m.Unregister(context.Background(), "composition"); e != nil {
				t.Fatal(e)
			}
			if len(f.uplinks) != 0 || len(f.v4) != 0 {
				t.Fatal("WASM unregister leaked")
			}

		})
	}
}

func TestInputPolicyStoreRoundTrip(t *testing.T) {
	store := newTestStore(t)
	r := storedRegistration(t)
	r.Families = nil
	r.Input = compositionPolicy()
	if err := store.Save(r); err != nil {
		t.Fatal(err)
	}
	got, err := store.List()
	if err != nil || len(got) != 1 || !proto.Equal(got[0].Input, r.Input) {
		t.Fatalf("input authority not persisted: %+v %v", got, err)
	}
}
func TestUnrestoredForwardingCannotBeForgottenOrDelegated(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	src := &compositionSource{newFakeSource()}
	m, err := NewManager(ManagerConfig{Source: src, Headend: f, ForwardingMaps: f, ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 100, true }})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Forget("compose"); !errors.Is(err, ErrPluginInUse) {
		t.Fatalf("forgot owned forwarding inventory: %v", err)
	}
	if err := m.ForceForget("compose"); !errors.Is(err, ErrPluginInUse) {
		t.Fatalf("forced forget bypassed non-headend inventory: %v", err)
	}
	policy, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := ParseScope(ScopeSpec{HeadendPrefixes: []string{"0.0.0.0/0"}})
	caps, _ := wasm.ParseCapabilities([]string{"mup", "evpn", "headend"})
	if err = m.checkInputRegistration(Registration{Name: "other", Input: policy.spec, Capabilities: caps, Scope: scope}, policy); err == nil {
		t.Fatal("stole unrestored delegation")
	}
	if err = m.Unregister(context.Background(), "compose"); err != nil {
		t.Fatal(err)
	}
	if len(f.uplinks) != 0 || len(f.peers) != 0 || len(f.fdb) != 0 {
		t.Fatal("cannot clean missing WASM inventory")
	}
}

func TestCompositionObserverWASMHasNoWriteImports(t *testing.T) {
	mod, err := os.ReadFile("../../out/cplane-route-composition-observer.wasm")
	if err != nil {
		t.Skip("make cplane-route-composition-observer")
	}
	src := newFakeSource()
	src.rib = mupFixture(t)
	m, err := NewManager(ManagerConfig{Source: src, Headend: newFakeHeadendOps()})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	policy := compositionPolicy()
	policy.Contexts[0].DelegateMupTypes = nil
	policy.Contexts[0].DelegateEvpn = false
	policy.Contexts[0].BridgeDomain = 0
	if err = m.Register(context.Background(), Registration{Name: "observe", Module: mod, Input: policy, Config: []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7}`)}); err != nil {
		t.Fatal(err)
	}
	if !m.WaitIdle("observe", 5*time.Second) {
		t.Fatal("observer replay")
	}
	st, _ := m.StatsFor("observe")
	if !st.InputReady || st.AppliedRevision != 0 || st.HeadendEntries != 0 {
		t.Fatalf("observer wrote: %+v", st)
	}
}

func TestInputAuthorityRequiresNewManifestVersion(t *testing.T) {
	store := newTestStore(t)
	r := storedRegistration(t)
	r.Families = nil
	r.Input = compositionPolicy()
	if err := store.Save(r); err != nil {
		t.Fatal(err)
	}
	m, err := store.readManifest(r.Name)
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != contextManifestVersion {
		t.Fatal("old daemon could silently ignore input policy")
	}
	m.Version = storeManifestVersion
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(store.manifestPath(r.Name), b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = store.List(); err == nil {
		t.Fatal("legacy version carrying context authority accepted")
	}
}

// The envelope carries the policy's own max_paths.
func TestInputConfigCarriesMaxPaths(t *testing.T) {
	policy := compositionPolicy()
	policy.MaxPaths = 20000
	p, err := parseInputPolicy(policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := p.configure(nil, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := sdk.DecodeInputConfig(wire, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
	if err != nil || catalog.MaxPaths != 20000 {
		t.Fatalf("catalog %+v %v, want max_paths 20000", catalog, err)
	}
}

// A delivery without a policy passes the batch through unchanged: the same
// batch, not a copy, so ordering markers keep their identity.
func TestInputPrepareWithoutPolicyReturnsBatch(t *testing.T) {
	batch := inputBatch(inputRoute(t, "65000:7"))
	for _, d := range []*inputDelivery{nil, {}} {
		out, err := d.prepare(batch)
		if err != nil {
			t.Fatalf("delivery %+v: %v", d, err)
		}
		if out != batch {
			t.Fatalf("delivery %+v returned a different batch", d)
		}
	}
}

// A route event without a payload fails the batch: the output is discarded,
// but what earlier events added to the held set stays.
func TestInputPrepareRejectsRouteWithoutPayload(t *testing.T) {
	p, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := &inputDelivery{policy: p}
	good := inputRoute(t, "65000:7")
	key, ok := inputSDKRoute(good).BGPKey()
	if !ok {
		t.Fatal("fixture has no canonical path identity")
	}
	batch := &v1.PluginEventBatch{Events: []*v1.PluginEvent{
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 1, Route: good},
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 2},
	}}
	out, err := d.prepare(batch)
	if err == nil || err.Error() != "input: missing route" {
		t.Fatalf("prepare error = %v, want %q", err, "input: missing route")
	}
	if out != nil {
		t.Fatalf("prepare returned %v with an error", out)
	}
	if !d.held[key] {
		t.Fatal("held state from an event before the error was dropped")
	}
}

func TestInputSRPolicyGrant(t *testing.T) {
	const peer = "192.0.2.1"
	for _, tc := range []struct {
		endpoint, prefix, from string
		want                   bool
	}{
		{"2001:db8::1", "2001:db8::/64", peer, true},
		{"2001:db8::1", "2001:db8::1/128", peer, true},
		{"2001:db8::1", "2001:db8:1::/64", peer, false},
		{"2001:db8::1", "::/0", "192.0.2.2", false},
		{"::", "::/0", peer, true},
		{"::", "::/1", peer, false},
		{"::", "::/128", peer, false},
		{"::", "0.0.0.0/0", peer, false},
	} {
		grant := &v1.CplaneInputGrant{Families: []string{"sr_policy_ipv6"}, Prefixes: []string{tc.prefix}, Peers: []string{peer}}
		policy, err := parseInputPolicy(&v1.CplaneInputPolicy{Version: 1, Contexts: []*v1.CplaneInputContext{
			{Name: "policy", Grants: []*v1.CplaneInputGrant{grant}},
		}}, []bgp.Family{bgp.FamilySRPolicyIPv6})
		if err != nil {
			t.Fatal(err)
		}
		n, err := gp.NewSRPolicy(gp.RF_SR_POLICY_IPv6, gp.SRPolicyIPv6NLRILen, 1, 100, netip.MustParseAddr(tc.endpoint).AsSlice())
		if err != nil {
			t.Fatal(err)
		}
		p, err := gobgppath.Encode(gp.RF_SR_POLICY_IPv6, n, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := &v1.PluginRoute{Family: "sr_policy_ipv6", Peer: tc.from, BgpPath: &v1.PluginBGPPath{
			Codec: p.Codec, Afi: uint32(p.AFI), Safi: uint32(p.SAFI), Nlri: p.NLRI, RouteKey: []byte(n.String()),
		}}
		out, err := (&inputDelivery{policy: policy}).prepare(inputBatch(r))
		if err != nil {
			t.Fatal(err)
		}
		if (len(out.Events) == 1) != tc.want {
			t.Errorf("endpoint %s from %s, grant %s: got %d events, want match %t", tc.endpoint, tc.from, tc.prefix, len(out.Events), tc.want)
		}
	}
}

func TestInputPolicyComparesRouteTargetsByWireValue(t *testing.T) {
	reg := func(rt string) Registration {
		in := &v1.CplaneInputPolicy{Version: 1, Contexts: []*v1.CplaneInputContext{{
			Name: "vpn", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{rt}}},
		}}}
		return Registration{Name: "vpn", Backend: BackendWASM, Input: in}
	}
	for _, pair := range [][2]string{{"065000:007", "65000:7"}, {"1.0:007", "65536:7"}} {
		old, next := reg(pair[0]), reg(pair[1])
		p := &plugin{reg: old}
		m := &Manager{plugins: map[string]*plugin{old.Name: p}}
		if !sameInputAuthority(p, next) || !sameCompilationAuthority(p, next) {
			t.Errorf("authority changed for %v", pair)
		}
		for _, state := range []string{"running", "unrestored"} {
			if state == "unrestored" {
				m.plugins = nil
				m.unrestored = map[string]UnrestoredPlugin{old.Name: {input: old.Input}}
			}
			if err := m.checkInputRegistration(next, nil); err != nil {
				t.Errorf("%s, same wire value %v: %v", state, pair, err)
			}
			if err := m.checkInputRegistration(reg("0.65000:7"), nil); !errors.Is(err, ErrInputPolicyHeld) {
				t.Errorf("%s, changed wire value: %v", state, err)
			}
		}
		if old.Input.Contexts[0].Grants[0].RouteTargets[0] != pair[0] {
			t.Fatal("comparison changed the held policy")
		}
	}
}
