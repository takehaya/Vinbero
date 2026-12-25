package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// sidEqual compares two SRv6 SID strings by value, tolerating formatting
// differences in the textual IPv6 rendering.
func sidEqual(t *testing.T, got, want string) bool {
	t.Helper()
	return netip.MustParseAddr(got) == netip.MustParseAddr(want)
}

// All four route types finish in one place, which checks the next hop as the
// VPN and unicast encoders do.
func TestEncodeMUPRefusesUnusableNextHop(t *testing.T) {
	encoders := map[string]struct {
		encode func(bgp.MUPRoute) (*apiutil.Path, error)
		route  bgp.MUPRoute
	}{
		"ISD":  {encodeMUPISDPath, bgp.MUPRoute{Prefix: "192.0.2.0/24"}},
		"DSD":  {encodeMUPDSDPath, bgp.MUPRoute{Address: "192.0.2.1"}},
		"T1ST": {encodeMUPT1STPath, bgp.MUPRoute{Prefix: "10.0.0.2/32", Endpoint: "192.0.2.1"}},
		"T2ST": {encodeMUPT2STPath, bgp.MUPRoute{Endpoint: "192.0.2.1", TEIDLen: 32}},
	}
	for name, tc := range encoders {
		t.Run(name, func(t *testing.T) {
			tc.route.RD = "65000:100"
			for nh, wantErr := range map[string]string{
				"fd00:1::1": "",
				"":          "next hop is required",
				"10.1.1.1":  "",
				"fe80::1":   "",
				"::":        "",
				"0.0.0.0":   "",
				"::%eth0":   "is not a next hop a peer accepts",
				"224.0.0.1": "is not a next hop a peer accepts",
			} {
				tc.route.NextHop = nh
				_, err := tc.encode(tc.route)
				checkValidateError(t, "encode with next hop "+nh, err, wantErr)
			}
		})
	}
}

// Each encoder is the inverse of decodeMUPRoute: encode a MUPRoute, decode the
// resulting path, and the round trip must preserve the route's fields.
func TestEncodeDecodeMUP_RoundTrip(t *testing.T) {
	const (
		rd = "65000:100"
		nh = "fd00:1::1"
	)

	t.Run("ISD", func(t *testing.T) {
		// The interwork layout a gateway derives from its End.M.GTP4.E
		// (args_offset 7 over a 32/16 locator), not the locator's 32/16/16/64.
		st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
		in := bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, RD: rd, Prefix: "192.0.2.0/24", SRv6SID: "fd00:2:2:b00::", SIDStructure: st, NextHop: nh}
		p, err := encodeMUPISDPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Type != bgp.MUPRouteTypeISD || got.RD != rd || got.Prefix != "192.0.2.0/24" {
			t.Fatalf("decoded = %+v", got)
		}
		if !sidEqual(t, got.SRv6SID, in.SRv6SID) {
			t.Errorf("sid = %q, want %q", got.SRv6SID, in.SRv6SID)
		}
		if _, gotSt, ok := srv6ServiceSIDBytes(p.Attrs, serviceLabel{}, gobgppkt.TLVTypeSRv6L3Service); !ok || gotSt != st {
			t.Errorf("SID Structure = %+v (ok=%v), want %+v", gotSt, ok, st)
		}
	})

	t.Run("DSD", func(t *testing.T) {
		in := bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, RD: rd, Address: "192.0.2.1", SegmentID2: 7, SegmentID4: 0xdeadbeef, SRv6SID: "fd00:3:3:c::", NextHop: nh}
		p, err := encodeMUPDSDPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Type != bgp.MUPRouteTypeDSD || got.Address != "192.0.2.1" {
			t.Fatalf("decoded = %+v", got)
		}
		if got.SegmentID2 != 7 || got.SegmentID4 != 0xdeadbeef {
			t.Errorf("segment id = %d:%08x, want 7:deadbeef", got.SegmentID2, got.SegmentID4)
		}
	})

	t.Run("T1ST", func(t *testing.T) {
		in := bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: "10.0.0.1/32",
			TEID: 0x12345678, TEIDLen: 32, QFI: 9, Endpoint: "203.0.113.5",
			SRv6SID: "fd00:2:2:b::", NextHop: nh,
		}
		p, err := encodeMUPT1STPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Type != bgp.MUPRouteTypeT1ST {
			t.Fatalf("decoded = %+v", got)
		}
		if got.Prefix != "10.0.0.1/32" || got.TEID != 0x12345678 || got.QFI != 9 || got.Endpoint != "203.0.113.5" {
			t.Errorf("decoded T1ST = {prefix %s, teid 0x%08X, qfi %d, ep %s}", got.Prefix, got.TEID, got.QFI, got.Endpoint)
		}
	})

	t.Run("T1ST_IPv6", func(t *testing.T) {
		in := bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: "2001:db8:a::1/128",
			TEID: 0x12345678, TEIDLen: 32, QFI: 5, Endpoint: "2001:db8:b::1",
			SRv6SID: "fd00:6:6:b::", NextHop: nh,
		}
		p, err := encodeMUPT1STPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if p.Family != gobgppkt.RF_MUP_IPv6 {
			t.Errorf("family = %v, want RF_MUP_IPv6", p.Family)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Prefix != "2001:db8:a::1/128" || got.Endpoint != "2001:db8:b::1" || got.TEID != 0x12345678 {
			t.Fatalf("decoded T1ST v6 = %+v", got)
		}
	})

	t.Run("T1ST_behavior_follows_endpoint", func(t *testing.T) {
		// The own SID's behavior is that of the gNB side (End.M.GTP4.E for
		// an IPv4 endpoint, End.M.GTP6.E for IPv6), whatever the UE prefix
		// family: an IPv4 UE behind an IPv6 gNB is a GTP6 session.
		for _, tc := range []struct {
			prefix, endpoint string
			want             gobgppkt.SRBehavior
		}{
			{"10.0.0.1/32", "203.0.113.5", gobgppkt.ENDM_GTP4E},
			{"10.0.0.1/32", "2001:db8:b::1", gobgppkt.ENDM_GTP6E},
			{"2001:db8:a::1/128", "2001:db8:b::1", gobgppkt.ENDM_GTP6E},
		} {
			in := bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: rd, Prefix: tc.prefix,
				TEID: 1, TEIDLen: 32, QFI: 9, Endpoint: tc.endpoint,
				SRv6SID: "fd00:2:2:b00::", NextHop: nh,
			}
			p, err := encodeMUPT1STPath(in)
			if err != nil {
				t.Fatalf("encode %s via %s: %v", tc.prefix, tc.endpoint, err)
			}
			got := decodeMUPRoute(p)
			if got == nil || got.Endpoint != tc.endpoint {
				t.Fatalf("decoded %s via %s = %+v", tc.prefix, tc.endpoint, got)
			}
			if got.EndpointBehavior != uint16(tc.want) {
				t.Errorf("%s via %s: behavior = %d, want %d", tc.prefix, tc.endpoint, got.EndpointBehavior, tc.want)
			}
		}
	})

	t.Run("T2ST_IPv6_TEIDPrefix", func(t *testing.T) {
		in := bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: "2001:db8::1",
			TEID: 0xAB000000, TEIDLen: 8, SRv6SID: "fd00:6:6:c::", NextHop: nh,
		}
		p, err := encodeMUPT2STPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if p.Family != gobgppkt.RF_MUP_IPv6 {
			t.Errorf("family = %v, want RF_MUP_IPv6", p.Family)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Endpoint != "2001:db8::1" || got.TEID != 0xAB000000 || got.TEIDLen != 8 {
			t.Fatalf("decoded T2ST v6 = %+v", got)
		}
	})

	t.Run("T2ST_TEIDPrefix", func(t *testing.T) {
		in := bgp.MUPRoute{
			Type: bgp.MUPRouteTypeT2ST, RD: rd, Endpoint: "192.0.2.100",
			TEID: 0xAB000000, TEIDLen: 8, SegmentID2: 1, SegmentID4: 2,
			SRv6SID: "fd00:3:3:c::", NextHop: nh,
		}
		p, err := encodeMUPT2STPath(in)
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		got := decodeMUPRoute(p)
		if got == nil || got.Type != bgp.MUPRouteTypeT2ST || got.Endpoint != "192.0.2.100" {
			t.Fatalf("decoded = %+v", got)
		}
		if got.TEID != 0xAB000000 || got.TEIDLen != 8 {
			t.Errorf("teid = 0x%08X/%d, want 0xAB000000/8", got.TEID, got.TEIDLen)
		}
		if got.SegmentID2 != 1 || got.SegmentID4 != 2 {
			t.Errorf("segment id = %d:%d, want 1:2", got.SegmentID2, got.SegmentID4)
		}
	})
}

// TestEncodeMUPDSD_SIDStructureSubSubTLV pins the on-wire SRv6 SID Structure
// Sub-Sub-TLV (RFC 9252 §3.2.1.1). Without it a receiver reads lb_len=0 and
// registers BGP NHT against ::/0, the root cause of the MUP DSD
// NEXT_HOP_UNREACHABLE / ISD-fallback synthesis.
func TestEncodeMUPDSD_SIDStructureSubSubTLV(t *testing.T) {
	in := bgp.MUPRoute{
		Type: bgp.MUPRouteTypeDSD, RD: "65000:1", Address: "192.0.2.1",
		SegmentID2: 100, SegmentID4: 100,
		SRv6SID: "fd00:d:0:1::", NextHop: "fd00:1::1",
		SIDStructure: bgp.SIDStructure{
			LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		},
	}
	p, err := encodeMUPDSDPath(in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var psid *gobgppkt.PathAttributePrefixSID
	for _, a := range p.Attrs {
		if ps, ok := a.(*gobgppkt.PathAttributePrefixSID); ok {
			psid = ps
			break
		}
	}
	if psid == nil {
		t.Fatal("Prefix-SID attribute missing")
	}
	var info *gobgppkt.SRv6InformationSubTLV
	for _, tlv := range psid.TLVs {
		svc, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
		if !ok {
			continue
		}
		for _, st := range svc.SubTLVs {
			if i, ok := st.(*gobgppkt.SRv6InformationSubTLV); ok {
				info = i
				break
			}
		}
	}
	if info == nil {
		t.Fatal("SRv6 Information Sub-TLV missing")
	}
	var st *gobgppkt.SRv6SIDStructureSubSubTLV
	for _, ss := range info.SubSubTLVs {
		if s, ok := ss.(*gobgppkt.SRv6SIDStructureSubSubTLV); ok {
			st = s
			break
		}
	}
	if st == nil {
		t.Fatal("SRv6 SID Structure Sub-Sub-TLV missing")
	}
	if st.LocatorBlockLength != 32 || st.LocatorNodeLength != 16 ||
		st.FunctionLength != 16 || st.ArgumentLength != 64 {
		t.Errorf("structure = (%d,%d,%d,%d), want (32,16,16,64)",
			st.LocatorBlockLength, st.LocatorNodeLength, st.FunctionLength, st.ArgumentLength)
	}
}

// TestEncodeMUPDSD_NoStructureSubSubTLV pins the legacy behavior: zero-valued
// SIDStructure omits the sub-sub-TLV. Keeps the encoder backwards-compatible
// with callers that don't know the locator (e.g. tests).
func TestEncodeMUPDSD_NoStructureSubSubTLV(t *testing.T) {
	in := bgp.MUPRoute{
		Type: bgp.MUPRouteTypeDSD, RD: "65000:1", Address: "192.0.2.1",
		SRv6SID: "fd00:d:0:1::", NextHop: "fd00:1::1",
	}
	p, err := encodeMUPDSDPath(in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	for _, a := range p.Attrs {
		psid, ok := a.(*gobgppkt.PathAttributePrefixSID)
		if !ok {
			continue
		}
		for _, tlv := range psid.TLVs {
			svc, ok := tlv.(*gobgppkt.SRv6ServiceTLV)
			if !ok {
				continue
			}
			for _, st := range svc.SubTLVs {
				info, ok := st.(*gobgppkt.SRv6InformationSubTLV)
				if !ok {
					continue
				}
				for _, ss := range info.SubSubTLVs {
					if _, ok := ss.(*gobgppkt.SRv6SIDStructureSubSubTLV); ok {
						t.Fatal("unexpected SID Structure Sub-Sub-TLV with zero-valued SIDStructure")
					}
				}
			}
		}
	}
}

// A MUP route takes the service SIDs the other SRv6 routes take.
func TestEncodeMUPRefusesUnusableSID(t *testing.T) {
	route := bgp.MUPRoute{RD: "65000:100", Address: "192.0.2.1", NextHop: "fd00:1::1"}
	for _, sid := range []string{"10.1.1.1", "::ffff:10.1.1.1", "::", "::%eth0", "::1", "fe80::1", "ff02::1"} {
		route.SRv6SID = sid
		_, err := encodeMUPDSDPath(route)
		checkValidateError(t, "encodeMUPDSDPath with SID "+sid, err, "not a usable IPv6 address")
	}
	route.SRv6SID = "fd00:2::1%eth0"
	_, err := encodeMUPDSDPath(route)
	checkValidateError(t, "encodeMUPDSDPath with a zoned SID", err, "")
}

// A DSD signals the End.DT* behavior its route names (that of the SID
// function executing the SID), and End.DT4 / End.DT6 by its address family
// when it names none.
func TestEncodeMUPDSD_EndpointBehavior(t *testing.T) {
	for _, tc := range []struct {
		name     string
		address  string
		behavior uint16
		want     uint16
	}{
		{"End.DT46 named", "192.0.2.1", bgp.BehaviorEndDT46, uint16(gobgppkt.END_DT46)},
		{"End.DT4 named for an IPv6 address", "2001:db8::1", bgp.BehaviorEndDT4, uint16(gobgppkt.END_DT4)},
		{"IPv4 address, none named", "192.0.2.1", 0, uint16(gobgppkt.END_DT4)},
		{"IPv6 address, none named", "2001:db8::1", 0, uint16(gobgppkt.END_DT6)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := bgp.MUPRoute{
				Type: bgp.MUPRouteTypeDSD, RD: "65000:1", Address: tc.address,
				SRv6SID: "fd00:d:0:1::", NextHop: "fd00:1::1", EndpointBehavior: tc.behavior,
			}
			p, err := encodeMUPDSDPath(in)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			got := decodeMUPRoute(p)
			if got == nil || got.EndpointBehavior != tc.want {
				t.Fatalf("decoded = %+v, want endpoint behavior %#x", got, tc.want)
			}
		})
	}
}
