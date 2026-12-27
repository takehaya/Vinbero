package cplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

func testSliceSessionSpec() bgp.OpaqueFamilySpec {
	return bgp.OpaqueFamilySpec{
		Name:            bgp.Family("slice_session_v4"),
		AFI:             1,
		SAFI:            220,
		HeaderBeforeLen: 1,
		LengthFieldLen:  1,
		KeyBytes:        15,
		HasRD:           true,
		RDOffset:        2,
	}
}

func registerTestSliceSessionFamily(t *testing.T) bgp.OpaqueFamilySpec {
	t.Helper()
	spec := testSliceSessionSpec()
	if err := gobgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	t.Cleanup(func() {
		bgp.UnregisterOpaqueFamily(spec.Name)
		gp.UnregisterOpaqueFamily(gp.NewFamily(spec.AFI, spec.SAFI))
	})
	return spec
}

func TestL4OpaqueFamilyScopeValidationAndPersistence(t *testing.T) {
	// Reject built-in family name inside OpaqueFamilies.
	if _, err := ParseScope(ScopeSpec{OpaqueFamilies: []string{"vpnv4"}}); err == nil {
		t.Fatal("expected built-in family name in OpaqueFamilies to be rejected")
	}

	// Parse dedupes & sorts OpaqueFamilies.
	sc, err := ParseScope(ScopeSpec{
		VRFs:           []string{"vpn-a"},
		OpaqueFamilies: []string{"slice_session_v4", "slice_session_v4", "alpha_safi"},
	})
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	if !reflect.DeepEqual(sc.OpaqueFamilies, []string{"alpha_safi", "slice_session_v4"}) {
		t.Fatalf("OpaqueFamilies = %v", sc.OpaqueFamilies)
	}
	if sc.Empty() {
		t.Fatal("expected non-empty scope")
	}

	// ScopeCoversCapabilities accepts CapAdvertise with OpaqueFamilies.
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatalf("ParseCapabilities: %v", err)
	}
	if err := ScopeCoversCapabilities(caps, Scope{OpaqueFamilies: []string{"slice_session_v4"}}); err != nil {
		t.Fatalf("ScopeCoversCapabilities: %v", err)
	}

	// EncodeGrants -> SDK DecodeGrants round-trip.
	rawGrants, err := EncodeGrants(caps, []bgp.Family{"slice_session_v4"}, []uint16{0xFF50}, sc)
	if err != nil {
		t.Fatalf("EncodeGrants: %v", err)
	}
	decodedGrants, err := sdk.DecodeGrants(rawGrants)
	if err != nil {
		t.Fatalf("DecodeGrants: %v", err)
	}
	if !reflect.DeepEqual(decodedGrants.OpaqueFamilies, []string{"alpha_safi", "slice_session_v4"}) {
		t.Fatalf("decoded OpaqueFamilies = %v", decodedGrants.OpaqueFamilies)
	}

	// Store persistence round-trip.
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg := Registration{
		Name:         "l4-opaque",
		Module:       []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
		Capabilities: caps,
		Scope:        sc,
	}
	if err := store.Save(reg); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	reloaded, err := store.List()
	if err != nil || len(reloaded) != 1 {
		t.Fatalf("store.List: err=%v len=%d", err, len(reloaded))
	}
	if !reflect.DeepEqual(reloaded[0].Scope.OpaqueFamilies, []string{"alpha_safi", "slice_session_v4"}) {
		t.Fatalf("reloaded OpaqueFamilies = %v", reloaded[0].Scope.OpaqueFamilies)
	}
}

func TestL4OpaqueFamilyGuardRDStampingAndAntiSpoofing(t *testing.T) {
	spec := registerTestSliceSessionFamily(t)

	locMgr := argumentTestLocators(t)

	vrfMgr := vrfbgp.NewManager()
	if err := vrfMgr.Bind(vrfbgp.Binding{
		VRFName: "vpn-a",
		RD:      "65000:100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("vrfbgp Bind: %v", err)
	}

	nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.200.1.0/24"),
		QFI:        5,
		SessionArg: 0x11112222,
	})
	if err != nil {
		t.Fatalf("EncodeSliceSessionNLRI: %v", err)
	}

	// 1. Fail-closed when OpaqueFamilies does not authorize slice_session_v4.
	noOpaqueGuard := NewGuard(Scope{Locators: []string{"main"}, VRFs: []string{"vpn-a"}}, locMgr, vrfMgr)
	if _, err := noOpaqueGuard.resolveAdvertised(AdvertisedRoute{
		Family:     spec.Name,
		VRF:        "vpn-a",
		SRv6SID:    "fd00:1:1:1::",
		NextHop:    "fd00:1::1",
		OpaqueNLRI: nlri,
	}); err == nil {
		t.Fatal("expected ungranted opaque family to fail closed")
	}

	// 2. Fail-closed when plugin attempts to spoof RD bytes in [RDOffset:RDOffset+8).
	guard := NewGuard(Scope{
		Locators:       []string{"main"},
		VRFs:           []string{"vpn-a"},
		OpaqueFamilies: []string{string(spec.Name)},
	}, locMgr, vrfMgr)
	spoofed := append([]byte(nil), nlri...)
	spoofed[spec.RDOffset+7] = 0x99
	if _, err := guard.resolveAdvertised(AdvertisedRoute{
		Family:     spec.Name,
		VRF:        "vpn-a",
		SRv6SID:    "fd00:1:1:1::",
		NextHop:    "fd00:1::1",
		OpaqueNLRI: spoofed,
	}); err == nil {
		t.Fatal("expected non-zero RD bytes in plugin opaque NLRI to fail closed")
	}

	// 3. Authorized route gets VRF RD stamped into [2:10), RT derived, and RouteKey recomputed.
	resolved, err := guard.resolveAdvertised(AdvertisedRoute{
		Family:     spec.Name,
		VRF:        "vpn-a",
		SRv6SID:    "fd00:1:1:1::",
		NextHop:    "fd00:1::1",
		OpaqueNLRI: nlri,
	})
	if err != nil {
		t.Fatalf("resolveAdvertised: %v", err)
	}
	if resolved.RD != "65000:100" || !reflect.DeepEqual(resolved.RouteTargets, []string{"65000:100"}) {
		t.Fatalf("resolved RD=%q RTs=%v", resolved.RD, resolved.RouteTargets)
	}
	var wantRD [8]byte
	binary.BigEndian.PutUint16(wantRD[2:4], 65000)
	binary.BigEndian.PutUint32(wantRD[4:8], 100)
	if !bytes.Equal(resolved.OpaqueNLRI[spec.RDOffset:spec.RDOffset+8], wantRD[:]) {
		t.Fatalf("stamped RD bytes = %x, want %x", resolved.OpaqueNLRI[spec.RDOffset:spec.RDOffset+8], wantRD[:])
	}
	wantKey, err := bgp.FrameOpaqueBytes(spec, resolved.OpaqueNLRI)
	if err != nil {
		t.Fatalf("FrameOpaqueBytes: %v", err)
	}
	if resolved.OpaqueRouteKey != hex.EncodeToString(wantKey) {
		t.Fatalf("OpaqueRouteKey = %q, want %q", resolved.OpaqueRouteKey, hex.EncodeToString(wantKey))
	}

	// 3b. A 4-octet AS in the binding's RD is stamped whole, as a type 2 RD.
	if err := vrfMgr.Bind(vrfbgp.Binding{VRFName: "vpn-as4", RD: "70000:100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: "70000:100", Direction: vrfbgp.DirectionBoth}}},
	}}); err != nil {
		t.Fatal(err)
	}
	as4, err := NewGuard(Scope{
		Locators: []string{"main"}, VRFs: []string{"vpn-as4"}, OpaqueFamilies: []string{string(spec.Name)},
	}, locMgr, vrfMgr).resolveAdvertised(AdvertisedRoute{
		Family: spec.Name, VRF: "vpn-as4", SRv6SID: "fd00:1:1:1::", NextHop: "fd00:1::1", OpaqueNLRI: nlri,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := as4.OpaqueNLRI[spec.RDOffset:spec.RDOffset+8], []byte{0, 2, 0, 1, 0x11, 0x70, 0, 100}; !bytes.Equal(got, want) {
		t.Fatalf("stamped RD bytes = %x, want %x", got, want)
	}

	// 4. Exercise PluginOps.ReconcileAdvertised end-to-end: same-RD retention AND RD migration
	// (old RD withdrawn, new RD advertised) on an already host-stamped live opaque route.
	fakeAdv := &fakeOpaqueAdvertiser{fakeAdvertiser: &fakeAdvertiser{failWithdraw: "never"}}
	advSet := NewAdvertiseSet(fakeAdv, NewLeases())
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatalf("ParseCapabilities: %v", err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        ownerA,
		Headend:      newFakeHeadendOps(),
		Leases:       NewLeases(),
		Advertise:    advSet,
		Capabilities: caps,
		Guard:        guard,
	})
	if err != nil {
		t.Fatalf("NewPluginOps: %v", err)
	}
	resolvedForOps := resolved
	resolvedForOps.SRv6SID = ""
	if _, err := putRoutes(context.Background(), advSet, ownerA, []AdvertisedRoute{resolvedForOps}, unlimited); err != nil {
		t.Fatalf("seed live opaque route: %v", err)
	}
	// Same-RD reconcile must retain the live route (0 withdrawn).
	withdrawn, err := ops.ReconcileAdvertised(context.Background())
	if err != nil {
		t.Fatalf("ReconcileAdvertised same RD: %v", err)
	}
	if withdrawn != 0 || len(advSet.LiveRoutes(ownerA)) != 1 {
		t.Fatalf("same-RD reconcile: withdrawn=%d live=%d, want 0 and 1", withdrawn, len(advSet.LiveRoutes(ownerA)))
	}

	// Updating VRF binding RD must withdraw the old RD key and advertise the new RD cleanly.
	if err := vrfMgr.Bind(vrfbgp.Binding{
		VRFName: "vpn-a",
		RD:      "65000:200",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatalf("vrfbgp re-Bind: %v", err)
	}
	if _, err := ops.ReconcileAdvertised(context.Background()); err != nil {
		t.Fatalf("ReconcileAdvertised after RD change: %v", err)
	}
	liveAfter := advSet.LiveRoutes(ownerA)
	if len(liveAfter) != 1 || liveAfter[0].RD != "65000:200" || !reflect.DeepEqual(liveAfter[0].RouteTargets, []string{"65000:200"}) {
		t.Fatalf("liveAfter = %+v, want 1 route with RD=65000:200", liveAfter)
	}
	if liveAfter[0].OpaqueRouteKey == resolved.OpaqueRouteKey {
		t.Fatalf("expected OpaqueRouteKey to change on RD migration, still %q", liveAfter[0].OpaqueRouteKey)
	}
	fakeAdv.mu.Lock()
	withdrawCount := len(fakeAdv.withdrawn)
	opaqueAdvCount := len(fakeAdv.opaqueAdv)
	fakeAdv.mu.Unlock()
	if withdrawCount != 1 || opaqueAdvCount < 2 {
		t.Fatalf("expected old RD withdrawn (1) and new RD advertised (>=2), got withdraw=%d opaqueAdv=%d",
			withdrawCount, opaqueAdvCount)
	}
}

type fakeOpaqueAdvertiser struct {
	*fakeAdvertiser
	opaqueAdv []bgp.OpaqueRoute
	failKey   string // hex route key whose advertise fails
}

func (f *fakeOpaqueAdvertiser) AdvertiseOpaque(_ context.Context, r bgp.OpaqueRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if hex.EncodeToString(r.RouteKey) == f.failKey {
		return errors.New("simulated advertise failure")
	}
	f.opaqueAdv = append(f.opaqueAdv, r)
	return nil
}

func TestL4OpaqueFamilyFramingValidation(t *testing.T) {
	if err := bgp.ValidateOpaqueFamilySpec(bgp.OpaqueFamilySpec{
		Name: "empty_key_tlv", AFI: 1, SAFI: 223,
		HeaderBeforeLen: 0, LengthFieldLen: 1, KeyBytes: 1,
	}); err == nil {
		t.Fatal("expected empty-key TLV framing (HeaderBeforeLen=0, KeyBytes=LengthFieldLen) to fail")
	}
	if err := bgp.ValidateOpaqueFamilySpec(bgp.OpaqueFamilySpec{
		Name: "huge_hdr", AFI: 1, SAFI: 224,
		HeaderBeforeLen: bgp.MaxOpaqueNLRIBytes + 1, LengthFieldLen: 1,
	}); err == nil {
		t.Fatal("expected oversized HeaderBeforeLen to fail")
	}
	if err := bgp.ValidateOpaqueFamilySpec(bgp.OpaqueFamilySpec{
		Name: "overflow_rd", AFI: 1, SAFI: 227,
		FixedLen: 16, HasRD: true, RDOffset: math.MaxInt,
	}); err == nil {
		t.Fatal("expected math.MaxInt RDOffset to fail without integer overflow")
	}
}

func TestL4OpaqueFilteredInputWithdrawAndNonRDGrant(t *testing.T) {
	// Register a non-RD opaque family (fixed 8 bytes, 4-byte key).
	nonRDSpec := bgp.OpaqueFamilySpec{
		Name:     bgp.Family("nonrd_opaque_v4"),
		AFI:      1,
		SAFI:     225,
		FixedLen: 8,
		KeyBytes: 4,
	}
	if err := gobgp.RegisterOpaqueFamily(nonRDSpec); err != nil {
		t.Fatalf("RegisterOpaqueFamily nonRD: %v", err)
	}
	t.Cleanup(func() {
		bgp.UnregisterOpaqueFamily(nonRDSpec.Name)
		gp.UnregisterOpaqueFamily(gp.NewFamily(nonRDSpec.AFI, nonRDSpec.SAFI))
	})

	// Non-RD opaque family input policy must accept peer-only grant (no RTs, no prefixes).
	policy, err := parseInputPolicy(&v1.CplaneInputPolicy{
		Version: 1,
		Contexts: []*v1.CplaneInputContext{{
			Name: "ctx-nonrd",
			Grants: []*v1.CplaneInputGrant{{
				Families: []string{string(nonRDSpec.Name)},
				Peers:    []string{"192.0.2.1"},
			}},
		}},
	}, []bgp.Family{nonRDSpec.Name})
	if err != nil {
		t.Fatalf("parseInputPolicy non-RD opaque family: %v", err)
	}

	rawNLRI := []byte{0x01, 0x02, 0x03, 0x04, 0xaa, 0xbb, 0xcc, 0xdd}
	routeKey := []byte{0x01, 0x02, 0x03, 0x04}
	fam := gp.NewFamily(nonRDSpec.AFI, nonRDSpec.SAFI)
	nlriObj, err := gp.NewPluginOpaqueNLRI(fam, rawNLRI)
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI: %v", err)
	}
	nlriBytes, err := nlriObj.Serialize()
	if err != nil {
		t.Fatalf("nlriObj.Serialize: %v", err)
	}
	originRaw, err := gp.NewPathAttributeOrigin(0).Serialize()
	if err != nil {
		t.Fatalf("origin.Serialize: %v", err)
	}

	deliv := &inputDelivery{policy: policy}
	advBatch, err := deliv.prepare(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: 1,
		Route: &v1.PluginRoute{
			Family:         string(nonRDSpec.Name),
			Peer:           "192.0.2.1",
			OpaqueNlri:     rawNLRI,
			OpaqueRouteKey: routeKey,
			BgpPath: &v1.PluginBGPPath{
				Codec:      bgp.BGPPathCodec,
				Afi:        uint32(nonRDSpec.AFI),
				Safi:       uint32(nonRDSpec.SAFI),
				Nlri:       nlriBytes,
				RouteKey:   routeKey,
				Attributes: [][]byte{originRaw},
			},
		},
	}}})
	if err != nil || len(advBatch.Events) != 1 || advBatch.Events[0].Route.IsWithdraw {
		t.Fatalf("prepare advertise: err=%v events=%+v", err, advBatch)
	}

	// Denied peer must not match the non-RD opaque family peer grant.
	deniedBatch, err := deliv.prepare(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: 2,
		Route: &v1.PluginRoute{
			Family:         string(nonRDSpec.Name),
			Peer:           "192.0.2.99",
			OpaqueNlri:     rawNLRI,
			OpaqueRouteKey: routeKey,
			BgpPath: &v1.PluginBGPPath{
				Codec:      bgp.BGPPathCodec,
				Afi:        uint32(nonRDSpec.AFI),
				Safi:       uint32(nonRDSpec.SAFI),
				Nlri:       nlriBytes,
				RouteKey:   routeKey,
				Attributes: [][]byte{originRaw},
			},
		},
	}}})
	if err != nil || len(deniedBatch.Events) != 0 {
		t.Fatalf("denied peer should yield 0 events: err=%v events=%+v", err, deniedBatch)
	}

	// The withdraw inputDelivery hands on for a BGP withdraw carries OpaqueRouteKey, by which OpaqueRouteView clears it, and the OpaqueNlri of the withdraw.
	wdBatch, err := deliv.prepare(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: 3,
		Route: &v1.PluginRoute{
			Family:         string(nonRDSpec.Name),
			Peer:           "192.0.2.1",
			IsWithdraw:     true,
			OpaqueNlri:     rawNLRI,
			OpaqueRouteKey: routeKey,
			BgpPath: &v1.PluginBGPPath{
				Codec:    bgp.BGPPathCodec,
				Afi:      uint32(nonRDSpec.AFI),
				Safi:     uint32(nonRDSpec.SAFI),
				RouteKey: routeKey,
			},
		},
	}}})
	if err != nil || len(wdBatch.Events) != 1 || !wdBatch.Events[0].Route.IsWithdraw {
		t.Fatalf("prepare withdraw: err=%v events=%+v", err, wdBatch)
	}
	if !bytes.Equal(wdBatch.Events[0].Route.OpaqueRouteKey, routeKey) {
		t.Fatalf("synthesized withdraw OpaqueRouteKey = %x, want %x", wdBatch.Events[0].Route.OpaqueRouteKey, routeKey)
	}
	if !bytes.Equal(wdBatch.Events[0].Route.OpaqueNlri, rawNLRI) {
		t.Fatalf("synthesized withdraw OpaqueNlri = %x, want %x", wdBatch.Events[0].Route.OpaqueNlri, rawNLRI)
	}

	// Verify OpaqueRouteView actually removes the entry on synthesized withdrawal.
	view := sdk.NewOpaqueRouteView()
	view.Apply([]sdk.Event{{Kind: sdk.EventEndOfReplay, ReplaySource: sdk.BGPSource}})
	view.Apply([]sdk.Event{{Kind: sdk.EventRoute, Route: inputSDKRoute(advBatch.Events[0].Route)}})
	if len(view.Routes()) != 1 {
		t.Fatalf("view routes after add = %d, want 1", len(view.Routes()))
	}
	view.Apply([]sdk.Event{{Kind: sdk.EventRoute, Route: inputSDKRoute(wdBatch.Events[0].Route)}})
	if len(view.Routes()) != 0 {
		t.Fatalf("view routes after synthesized withdraw = %d, want 0 (stale leak!)", len(view.Routes()))
	}
}

// A retry must derive the RD from the binding again. The RD the host
// stamped on the first attempt would be refused as guest input.
func TestOpaqueRetryAfterFailedWithdrawal(t *testing.T) {
	spec := registerTestSliceSessionFamily(t)
	bindings := vrfbgp.NewManager()
	if err := bindings.Bind(vrfbgp.Binding{
		VRFName: "vpn-a", RD: "65000:100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			spec.Name: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	ops, _ := compositionOps(t)
	ops.caps = testCaps()
	ops.guard = NewGuard(Scope{VRFs: []string{"vpn-a"}, OpaqueFamilies: []string{string(spec.Name)}}, argumentTestLocators(t), bindings)
	adv := &fakeOpaqueAdvertiser{fakeAdvertiser: &fakeAdvertiser{failWithdraw: "never"}}
	set := NewAdvertiseSet(adv, NewLeases())
	useAdvertiseSet(ops, set)
	route := func(prefix string) *v1.PluginAdvertisedRoute {
		nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
			Prefix: netip.MustParsePrefix(prefix), QFI: 5, SessionArg: 7,
		})
		if err != nil {
			t.Fatal(err)
		}
		return &v1.PluginAdvertisedRoute{Family: string(spec.Name), Vrf: "vpn-a", NextHop: "fd00:1::1", OpaqueNlri: nlri}
	}
	keep := route("10.200.1.0/24")
	if err := declareAdvertise(t, ops, keep, route("10.200.2.0/24")); err != nil {
		t.Fatal(err)
	}
	adv.failWithdraw = "" // Opaque routes have no prefix.
	if err := declareAdvertise(t, ops, keep); err == nil || ops.PendingDeclarations() != 1 {
		t.Fatalf("want a failed withdrawal pending retry, got %v", err)
	}
	adv.failWithdraw = "never"
	ops.RetryPending()
	if got := set.LiveRoutes(ops.owner); len(got) != 1 || got[0].RD != "65000:100" || ops.PendingDeclarations() != 0 {
		t.Fatalf("after retry: %+v, %d pending", got, ops.PendingDeclarations())
	}
}
