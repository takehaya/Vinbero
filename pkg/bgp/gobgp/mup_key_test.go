package gobgp

import (
	"context"
	"net/netip"
	"testing"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Each MUP route type gets one advertised-path key. The RD stays in the
// dedicated RouteKey field, and Prefix carries the type tag plus the
// remaining identity, so two routes never share a key.
func TestMUPRouteKeys(t *testing.T) {
	tests := []struct {
		name string
		got  bgp.RouteKey
		want bgp.RouteKey
	}{
		{
			"ISD",
			mupISDKey("65000:1", "192.0.2.0/24"),
			bgp.RouteKey{Family: bgp.FamilyMUPIPv4, RD: "65000:1", Prefix: "mup-isd:192.0.2.0/24"},
		},
		{
			"DSD",
			mupDSDKey("65000:1", "192.0.2.1"),
			bgp.RouteKey{Family: bgp.FamilyMUPIPv4, RD: "65000:1", Prefix: "mup-dsd:192.0.2.1"},
		},
		{
			"T1ST",
			mupT1STAdvKey("65000:1", "10.0.0.1/32"),
			bgp.RouteKey{Family: bgp.FamilyMUPIPv4, RD: "65000:1", Prefix: "mup-t1st:10.0.0.1/32"},
		},
		{
			"T2ST",
			mupT2STAdvKey("65000:1", "192.0.2.100", 0xab000000, 8),
			bgp.RouteKey{Family: bgp.FamilyMUPIPv4, RD: "65000:1", Prefix: "mup-t2st:192.0.2.100:2868903936/8"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("key = %+v, want %+v", tc.got, tc.want)
			}
		})
	}
}

// A T2ST's TEID and its prefix length are part of its NLRI key, so they
// separate two sessions. A T1ST's TEID is not (TestPushMUPT1STReplacesTEID).
func TestMUPRouteKeysSeparateSessions(t *testing.T) {
	if mupT1STAdvKey("65000:1", "10.0.0.1/32") == mupT1STAdvKey("65000:1", "10.0.0.2/32") {
		t.Error("T1ST keys for different prefixes are equal")
	}
	if mupT2STAdvKey("65000:1", "192.0.2.100", 0xab000000, 8) == mupT2STAdvKey("65000:1", "192.0.2.100", 0xab000000, 16) {
		t.Error("T2ST keys for different TEID prefix lengths are equal")
	}
	if mupT2STAdvKey("65000:1", "192.0.2.100", 1, 8) == mupT2STAdvKey("65000:1", "192.0.2.101", 1, 8) {
		t.Error("T2ST keys for different endpoints are equal")
	}
	if mupISDKey("65000:1", "192.0.2.0/24") == mupISDKey("65000:2", "192.0.2.0/24") {
		t.Error("ISD keys for different RDs are equal")
	}
}

// The T1ST NLRI is keyed on {RD, prefix} alone, so a new TEID for a prefix
// replaces the path in the RIB. The tracked path has to follow it: a second
// tracked entry for the old TEID would hold a UUID the RIB no longer has, and
// withdrawing the prefix would leave the new path advertised.
func TestPushMUPT1STReplacesTEID(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	r := bgp.MUPRoute{RD: "65000:1", Prefix: "10.60.0.1/32", Endpoint: "192.0.2.1", TEID: 100, NextHop: "2001:db8::1"}
	if err := s.PushMUPT1ST(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.TEID = 200
	if err := s.PushMUPT1ST(ctx, r); err != nil {
		t.Fatal(err)
	}
	if n := countLocalPaths(t, s); n != 1 || len(s.advertised) != 1 {
		t.Fatalf("after a TEID change: %d paths in the RIB, tracked %v; want one of each", n, s.advertised)
	}
	if err := s.WithdrawMUPT1ST(ctx, bgp.MUPT1STKey{RD: "65000:1", Prefix: "10.60.0.1/32"}); err != nil {
		t.Fatal(err)
	}
	if n := countLocalPaths(t, s); n != 0 || len(s.advertised) != 0 {
		t.Errorf("after the withdrawal: %d paths in the RIB, tracked %v", n, s.advertised)
	}
}

// A T2ST NLRI carries the first teid_len bits of the TEID only, so two TEIDs
// that differ past them are one route: the second push replaces the path of
// the first, and a withdraw under either TEID removes it. A teid_len of 20
// ends inside the third TEID byte, which the NLRI carries whole.
func TestPushMUPT2STMasksTEIDPastPrefix(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	r := bgp.MUPRoute{RD: "65000:1", Endpoint: "192.0.2.1", TEID: 0x12345000, TEIDLen: 20, NextHop: "2001:db8::1"}
	if err := s.PushMUPT2ST(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.TEID = 0x12345FFF
	if err := s.PushMUPT2ST(ctx, r); err != nil {
		t.Fatal(err)
	}
	if n := countLocalPaths(t, s); n != 1 || len(s.advertised) != 1 {
		t.Fatalf("after two TEIDs of one prefix: %d paths in the RIB, tracked %v; want one of each", n, s.advertised)
	}
	if _, ok := s.advertised[mupT2STAdvKey("65000:1", "192.0.2.1", 0x12345000, 20)]; !ok {
		t.Errorf("tracked %v, want the key of TEID 0x12345000/20", s.advertised)
	}
	if err := s.WithdrawMUPT2ST(ctx, bgp.MUPT2STKey{RD: "65000:1", Endpoint: "192.0.2.1", TEID: 0x123450AB, TEIDLen: 20}); err != nil {
		t.Fatal(err)
	}
	if n := countLocalPaths(t, s); n != 0 || len(s.advertised) != 0 {
		t.Errorf("after the withdrawal: %d paths in the RIB, tracked %v", n, s.advertised)
	}
}

func TestMaskT2STTEID(t *testing.T) {
	for _, tc := range []struct {
		teid uint32
		len  uint8
		want uint32
	}{
		{0x123456FF, 24, 0x12345600},
		{0x12345FFF, 20, 0x12345000},
		{0xFFFFFFFF, 1, 0x80000000},
		{0xFFFFFFFF, 0, 0},
		{0xFFFFFFFF, 32, 0xFFFFFFFF},
	} {
		if got := bgp.MaskT2STTEID(tc.teid, tc.len); got != tc.want {
			t.Errorf("MaskT2STTEID(%#x, %d) = %#x, want %#x", tc.teid, tc.len, got, tc.want)
		}
	}
}

func TestRDString(t *testing.T) {
	if got := rdString(nil); got != "" {
		t.Errorf("rdString(nil) = %q, want empty", got)
	}
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	if got := rdString(rd); got != "65000:100" {
		t.Errorf("rdString = %q, want 65000:100", got)
	}
}

func TestTEIDConversions(t *testing.T) {
	t.Run("teidToUint32", func(t *testing.T) {
		tests := []struct {
			name string
			in   netip.Addr
			want uint32
		}{
			{"big-endian IPv4", teidAddr(0x01020304), 0x01020304},
			{"zero", teidAddr(0), 0},
			{"all bits", teidAddr(0xffffffff), 0xffffffff},
			{"IPv6 is not a TEID", netip.MustParseAddr("2001:db8::1"), 0},
			{"invalid address", netip.Addr{}, 0},
		}
		for _, tc := range tests {
			if got := teidToUint32(tc.in); got != tc.want {
				t.Errorf("%s: teidToUint32(%v) = %#x, want %#x", tc.name, tc.in, got, tc.want)
			}
		}
	})

	t.Run("teidToAddr", func(t *testing.T) {
		for _, teid := range []uint32{0, 1, 0x01020304, 0xffffffff} {
			got := teidToAddr(teid)
			if !got.Is4() {
				t.Fatalf("teidToAddr(%#x) = %v, want a 4-byte address", teid, got)
			}
			if got != teidAddr(teid) {
				t.Errorf("teidToAddr(%#x) = %v, want %v", teid, got, teidAddr(teid))
			}
			if back := teidToUint32(got); back != teid {
				t.Errorf("round trip of %#x = %#x", teid, back)
			}
		}
	})
}
