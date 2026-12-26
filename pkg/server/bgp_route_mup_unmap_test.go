package server

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// MUPRoute.Family files a route with an IPv4-mapped address under
// mup_ipv4, so canonicalizeMUPRoute writes the address, and a mapped prefix
// of /96 or longer, in IPv4 form for the encoder and the route key. A
// shorter mapped prefix covers other IPv6 addresses and is kept.
func TestCanonicalizeMUPRouteUnmapsIPv4MappedAddresses(t *testing.T) {
	cases := []struct {
		name string
		in   bgp.MUPRoute
		want bgp.MUPRoute
	}{
		{"isd /104", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "::ffff:10.1.2.3/104"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "10.0.0.0/8"}},
		{"isd /96", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "::ffff:10.1.2.3/96"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "0.0.0.0/0"}},
		{"isd /128", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "::ffff:10.1.2.3/128"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "10.1.2.3/32"}},
		{"isd shorter than /96 kept", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "::ffff:10.1.2.3/0"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "::ffff:10.1.2.3/0"}},
		{"isd plain IPv6", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "2001:db8::1/64"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "2001:db8::/64"}},
		{"dsd", bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, Address: "::ffff:192.0.2.1"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, Address: "192.0.2.1"}},
		{"t1st", bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, Prefix: "::ffff:10.0.0.1/128",
			Endpoint: "::ffff:192.0.2.1", Source: "::ffff:192.0.2.2"},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, Prefix: "10.0.0.1/32",
				Endpoint: "192.0.2.1", Source: "192.0.2.2"}},
		{"t2st", bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Endpoint: "::ffff:192.0.2.1", TEID: 0x12345678, TEIDLen: 16},
			bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Endpoint: "192.0.2.1", TEID: 0x12340000, TEIDLen: 16}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := canonicalizeMUPRoute(tc.in)
			if got.Prefix != tc.want.Prefix || got.Address != tc.want.Address ||
				got.Endpoint != tc.want.Endpoint || got.Source != tc.want.Source || got.TEID != tc.want.TEID {
				t.Fatalf("canonicalizeMUPRoute(%+v) = %+v, want %+v", tc.in, got, tc.want)
			}
		})
	}
}
