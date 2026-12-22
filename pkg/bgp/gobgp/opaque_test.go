package gobgp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The opaque family table is process-wide in both Vinbero and GoBGP, so the
// tests use an unused AFI/SAFI and remove what they registered.
const (
	opaqueTestAFI  = 16399
	opaqueTestSAFI = 241
)

func opaqueTestSpec(name bgp.Family) bgp.OpaqueFamilySpec {
	return bgp.OpaqueFamilySpec{
		Name:     name,
		AFI:      opaqueTestAFI,
		SAFI:     opaqueTestSAFI,
		FixedLen: 12,
		KeyBytes: 8,
		HasRD:    true,
		RDOffset: 0,
	}
}

func registerOpaqueTestFamily(t *testing.T, spec bgp.OpaqueFamilySpec) {
	t.Helper()
	if err := RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily(%+v): %v", spec, err)
	}
	fam := gobgppkt.NewFamily(spec.AFI, spec.SAFI)
	name := spec.Name
	t.Cleanup(func() {
		gobgppkt.UnregisterOpaqueFamily(fam)
		bgp.UnregisterOpaqueFamily(name)
	})
}

// opaqueTestNLRI is one 12-byte NLRI: an 8-byte two-octet-AS RD followed by
// four payload bytes. KeyBytes=8 means the RD alone is the destination key.
func opaqueTestNLRI(t *testing.T) []byte {
	t.Helper()
	rd, err := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100).Serialize()
	if err != nil {
		t.Fatalf("serialize RD: %v", err)
	}
	return append(rd, 0x00, 0x00, 0x00, 0x2a)
}

func TestEncodeDecodeOpaqueRouteRoundTrip(t *testing.T) {
	name := bgp.Family("test_opaque_rt")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))

	nlri := opaqueTestNLRI(t)
	in := bgp.OpaqueRoute{
		Family:              name,
		NLRI:                nlri,
		RD:                  "65000:100",
		RTs:                 []string{"65000:100"},
		SRv6SID:             "fd00:1:1:a::",
		NextHop:             "2001:db8::1",
		SIDStructure:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64},
		Color:               200,
		EndpointBehavior:    0x8001,
		PrefixSIDSubSubTLVs: []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1, 2, 3}}},
		LargeCommunities:    []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}},
	}

	path, key, err := encodeOpaquePath(in)
	if err != nil {
		t.Fatalf("encodeOpaquePath: %v", err)
	}
	if want := gobgppkt.NewFamily(opaqueTestAFI, opaqueTestSAFI); path.Family != want {
		t.Errorf("path.Family = %v, want %v", path.Family, want)
	}
	if key.Family != in.Family || key.RD != "65000:100" {
		t.Errorf("key = {%q %q}, want family %q RD 65000:100", key.Family, key.RD, in.Family)
	}
	if want := hex.EncodeToString(nlri[:8]); key.OpaqueKey != want {
		t.Errorf("key.OpaqueKey = %q, want the framer's 8 key bytes %q", key.OpaqueKey, want)
	}

	got := decodeOpaqueRoute(path, in.Family)
	if !bytes.Equal(got.NLRI, nlri) {
		t.Errorf("NLRI round-trip = %x, want %x", got.NLRI, nlri)
	}
	if !bytes.Equal(got.RouteKey, nlri[:8]) {
		t.Errorf("RouteKey round-trip = %x, want %x", got.RouteKey, nlri[:8])
	}
	if got.RD != in.RD {
		t.Errorf("RD = %q, want %q", got.RD, in.RD)
	}
	if !reflect.DeepEqual(got.RTs, in.RTs) {
		t.Errorf("RTs = %v, want %v", got.RTs, in.RTs)
	}
	if got.SRv6SID != in.SRv6SID {
		t.Errorf("SRv6SID = %q, want %q", got.SRv6SID, in.SRv6SID)
	}
	if got.SIDStructure != in.SIDStructure {
		t.Errorf("SIDStructure = %+v, want %+v", got.SIDStructure, in.SIDStructure)
	}
	if got.EndpointBehavior != in.EndpointBehavior {
		t.Errorf("EndpointBehavior = %#x, want %#x", got.EndpointBehavior, in.EndpointBehavior)
	}
	if !reflect.DeepEqual(got.PrefixSIDSubSubTLVs, in.PrefixSIDSubSubTLVs) {
		t.Errorf("PrefixSIDSubSubTLVs = %v, want %v", got.PrefixSIDSubSubTLVs, in.PrefixSIDSubSubTLVs)
	}
	if got.NextHop != in.NextHop {
		t.Errorf("NextHop = %q, want %q", got.NextHop, in.NextHop)
	}
	if got.Color != in.Color {
		t.Errorf("Color = %d, want %d", got.Color, in.Color)
	}
	if !reflect.DeepEqual(got.LargeCommunities, in.LargeCommunities) {
		t.Errorf("LargeCommunities = %v, want %v", got.LargeCommunities, in.LargeCommunities)
	}
}

// A session that has not started still answers validation, because that only
// runs the encoder.
func TestValidateOpaqueRoute(t *testing.T) {
	name := bgp.Family("test_opaque_validate")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))
	nlri := opaqueTestNLRI(t)

	base := func() bgp.OpaqueRoute {
		return bgp.OpaqueRoute{Family: name, NLRI: nlri, NextHop: "2001:db8::1"}
	}
	tests := []struct {
		name    string
		mutate  func(*bgp.OpaqueRoute)
		wantErr string
	}{
		{"valid", func(*bgp.OpaqueRoute) {}, ""},
		{"unregistered family", func(r *bgp.OpaqueRoute) { r.Family = "test_opaque_missing" }, "is not registered"},
		{"NLRI shorter than fixed_len", func(r *bgp.OpaqueRoute) { r.NLRI = nlri[:11] }, "build opaque NLRI"},
		{"unparsable route target", func(r *bgp.OpaqueRoute) { r.RTs = []string{"not-a-rt"} }, "parse RT"},
		{"sub-sub-TLVs need a SID", func(r *bgp.OpaqueRoute) {
			r.PrefixSIDSubSubTLVs = []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1}}}
		}, "require an SRv6 SID"},
		{"unparsable SRv6 SID", func(r *bgp.OpaqueRoute) { r.SRv6SID = "not-a-sid" }, "parse SRv6 SID"},
		{"IPv4 SRv6 SID", func(r *bgp.OpaqueRoute) { r.SRv6SID = "10.1.1.1" }, "not a usable IPv6 address"},
		{"transposed SID structure", func(r *bgp.OpaqueRoute) {
			r.SRv6SID = "fd00::1"
			r.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, TranspositionLen: 16, TranspositionOffset: 64}
		}, "transposition"},
		{"duplicate sub-sub-TLV type", func(r *bgp.OpaqueRoute) {
			r.SRv6SID = "fd00::1"
			r.PrefixSIDSubSubTLVs = []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1}}, {Type: 5, Value: []byte{2}}}
		}, "duplicate Prefix-SID Sub-Sub-TLV type 5"},
		{"unparsable next hop", func(r *bgp.OpaqueRoute) { r.NextHop = "not-an-address" }, "parse nexthop"},
		{"duplicate large community", func(r *bgp.OpaqueRoute) {
			r.LargeCommunities = []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}, {GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}}
		}, "duplicate large community 65000:1:2"},
	}

	s := newTestSession(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			err := s.ValidateOpaqueRoute(r)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("ValidateOpaqueRoute: unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("ValidateOpaqueRoute error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	// The producer view answers the same question through the session.
	if err := s.AsProducer("cplane:test").ValidateOpaqueRoute(base()); err != nil {
		t.Errorf("ProducerSession.ValidateOpaqueRoute: %v", err)
	}
}

func TestOpaqueAdvertiseBeforeStartRejected(t *testing.T) {
	name := bgp.Family("test_opaque_unstarted")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))
	r := bgp.OpaqueRoute{Family: name, NLRI: opaqueTestNLRI(t), NextHop: "2001:db8::1"}

	s := newTestSession(t)
	if err := s.AdvertiseOpaque(context.Background(), r); !errors.Is(err, bgp.ErrSessionNotStarted) {
		t.Errorf("Session.AdvertiseOpaque before Start = %v, want ErrSessionNotStarted", err)
	}
	if err := s.AsProducer("cplane:test").AdvertiseOpaque(context.Background(), r); !errors.Is(err, bgp.ErrSessionNotStarted) {
		t.Errorf("ProducerSession.AdvertiseOpaque before Start = %v, want ErrSessionNotStarted", err)
	}
}

// The advertised map is keyed by the canonical RD and the framer's key bytes,
// so an advertisement spelled with an alias and a withdrawal spelled the
// canonical way select the same entry. An empty opaque key names no route.
func TestOpaqueAdvertiseWithdrawCanonicalizesRD(t *testing.T) {
	name := bgp.Family("test_opaque_lifecycle")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))

	s := newTestSession(t)
	startTestSession(t, s)

	nlri := opaqueTestNLRI(t)
	r := bgp.OpaqueRoute{Family: name, NLRI: nlri, RD: "065000:00100", NextHop: "2001:db8::1"}
	if err := s.AdvertiseOpaque(context.Background(), r); err != nil {
		t.Fatalf("AdvertiseOpaque: %v", err)
	}

	key := bgp.RouteKey{Family: name, RD: "65000:100", OpaqueKey: hex.EncodeToString(nlri[:8])}
	s.advMu.Lock()
	_, tracked := s.advertised[key]
	s.advMu.Unlock()
	if !tracked {
		t.Fatal("the route is not tracked under its canonical RD")
	}

	empty := key
	empty.OpaqueKey = ""
	if err := s.Withdraw(context.Background(), empty); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatalf("Withdraw with an empty opaque key = %v, want an error", err)
	}

	if err := s.Withdraw(context.Background(), key); err != nil {
		t.Fatalf("Withdraw with the canonical RD: %v", err)
	}
	s.advMu.Lock()
	_, still := s.advertised[key]
	s.advMu.Unlock()
	if still {
		t.Error("the route is still tracked after its withdrawal")
	}

	// A route the encoder rejects is reported before anything is tracked.
	if err := s.AdvertiseOpaque(context.Background(), bgp.OpaqueRoute{Family: name, NLRI: nlri[:5], NextHop: "2001:db8::1"}); err == nil {
		t.Error("AdvertiseOpaque accepted an NLRI the framer rejects")
	}

	// A producer view advertises and withdraws under its own name.
	rd2, err := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 200).Serialize()
	if err != nil {
		t.Fatalf("serialize RD: %v", err)
	}
	nlri2 := append(rd2, 0x00, 0x00, 0x00, 0x2b)
	producer := s.AsProducer("cplane:opaque")
	if err := producer.AdvertiseOpaque(context.Background(), bgp.OpaqueRoute{
		Family: name, NLRI: nlri2, RD: "65000:200", NextHop: "2001:db8::1",
	}); err != nil {
		t.Fatalf("ProducerSession.AdvertiseOpaque: %v", err)
	}
	secondKey := bgp.RouteKey{Family: name, RD: "65000:200", OpaqueKey: hex.EncodeToString(nlri2[:8])}
	if err := producer.Withdraw(context.Background(), secondKey); err != nil {
		t.Fatalf("ProducerSession.Withdraw: %v", err)
	}
	s.advMu.Lock()
	_, kept := s.advertised[secondKey]
	s.advMu.Unlock()
	if kept {
		t.Error("the producer could not withdraw the route it advertised")
	}

	if err := producer.AdvertiseOpaque(context.Background(), bgp.OpaqueRoute{Family: name, NLRI: nlri[:5], NextHop: "2001:db8::1"}); err == nil {
		t.Error("producer AdvertiseOpaque accepted an NLRI the framer rejects")
	}
}

// RegisterOpaqueFamilies runs before the BgpServer starts, so a bad spec
// fails Start rather than leaving a half-configured session.
func TestStartRejectsInvalidOpaqueFamily(t *testing.T) {
	s := newTestSession(t)
	err := s.Start(context.Background(), bgp.GlobalConfig{
		LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1,
		OpaqueFamilies: []bgp.OpaqueFamilySpec{{Name: "", AFI: opaqueTestAFI, SAFI: opaqueTestSAFI, FixedLen: 4}},
	})
	if err == nil {
		t.Fatal("Start accepted an invalid opaque family spec")
	}
	if s.bgpServer() != nil {
		t.Error("a failed Start left a BgpServer behind")
	}
}

func TestRegisterOpaqueFamilyIsIdempotentAndRejectsConflicts(t *testing.T) {
	name := bgp.Family("test_opaque_register")
	spec := opaqueTestSpec(name)
	registerOpaqueTestFamily(t, spec)

	if err := RegisterOpaqueFamily(spec); err != nil {
		t.Errorf("re-registering the identical spec: %v", err)
	}

	other := spec
	other.Name = "test_opaque_register_other"
	if err := RegisterOpaqueFamily(other); err == nil {
		t.Error("a second name for the same AFI/SAFI was accepted")
	}

	if err := RegisterOpaqueFamily(bgp.OpaqueFamilySpec{Name: "", AFI: opaqueTestAFI, SAFI: opaqueTestSAFI, FixedLen: 4}); err == nil {
		t.Error("a spec without a name was accepted")
	}
}
