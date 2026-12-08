package cplane

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"reflect"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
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
}
