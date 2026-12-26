package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// GoBGP decodes an IPv4 RT5 into a 4-byte prefix and an IPv6 RT5 into a
// 16-byte one. An IPv6 RT5 whose prefix bytes read as ::ffff:a.b.c.d is
// still an IPv6 route: masked to its length it is an IPv6 prefix, and one
// that stays IPv4-mapped is not read as an IPv4 route.
func TestDecodeEVPNIPPrefixReadsThePrefixInItsOwnFamily(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 1)
	decode := func(t *testing.T, addr netip.Addr, bits uint8, gw netip.Addr) string {
		t.Helper()
		nlri, err := gobgppkt.NewEVPNIPPrefixRoute(rd, gobgppkt.EthernetSegmentIdentifier{}, 0, bits, addr, gw, 0)
		if err != nil {
			t.Fatalf("NewEVPNIPPrefixRoute: %v", err)
		}
		// Through the wire bytes, as a received route is decoded.
		wire, err := nlri.RouteTypeData.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		var got gobgppkt.EVPNIPPrefixRoute
		if err := got.DecodeFromBytes(wire); err != nil {
			t.Fatalf("DecodeFromBytes: %v", err)
		}
		r := decodeEVPNRoute(&apiutil.Path{Family: gobgppkt.RF_EVPN,
			Nlri: gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_IP_PREFIX, &got)})
		if r == nil {
			t.Fatal("decodeEVPNRoute returned nil")
		}
		return r.Prefix
	}
	v4, v6 := netip.IPv4Unspecified(), netip.IPv6Unspecified()
	cases := []struct {
		name string
		addr string
		bits uint8
		gw   netip.Addr
		want string
	}{
		{"IPv4", "10.30.0.0", 24, v4, "10.30.0.0/24"},
		{"IPv6", "2001:db8:1::", 48, v6, "2001:db8:1::/48"},
		{"IPv6 mapped bytes, short length", "::ffff:10.0.0.0", 8, v6, "::/8"},
		{"IPv6 mapped bytes, /64", "::ffff:10.0.0.0", 64, v6, "::/64"},
		{"IPv6 still mapped after masking", "::ffff:10.0.0.0", 104, v6, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := decode(t, netip.MustParseAddr(tc.addr), tc.bits, tc.gw); got != tc.want {
				t.Fatalf("prefix = %q, want %q", got, tc.want)
			}
		})
	}
}
