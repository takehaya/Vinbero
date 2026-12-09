package gobgp

import (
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
			mupT1STAdvKey("65000:1", "10.0.0.1/32", 0x12345678),
			bgp.RouteKey{Family: bgp.FamilyMUPIPv4, RD: "65000:1", Prefix: "mup-t1st:10.0.0.1/32:305419896"},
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

// The TEID and its prefix length both identify a session, so they have to be
// part of the key; otherwise a T1ST for one UE and a T2ST for one prefix
// width would collide.
func TestMUPRouteKeysSeparateSessions(t *testing.T) {
	if mupT1STAdvKey("65000:1", "10.0.0.1/32", 1) == mupT1STAdvKey("65000:1", "10.0.0.1/32", 2) {
		t.Error("T1ST keys for different TEIDs are equal")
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
