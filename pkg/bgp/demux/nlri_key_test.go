package demux

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A withdrawal carries no path attributes, so the key of the advertise and
// the key of its withdraw must agree for every decoded family. A key that
// read an attribute would change under the ledger between the two.
func TestNLRIKeyStableAcrossWithdraw(t *testing.T) {
	cases := map[string]bgp.RouteEvent{
		"vpn": {
			Family: bgp.FamilyVPNv4,
			VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, RD: "65000:1", Prefix: "10.0.0.0/24"},
		},
		"unicast": {
			Family:  bgp.FamilyIPv6Unicast,
			Unicast: &bgp.UnicastRoute{Prefix: "2001:db8::/64", NextHop: "fd00::1"},
		},
		"evpn": {
			Family: bgp.FamilyEVPN,
			EVPN: &bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", EthernetTag: 10,
				MAC: "02:00:00:00:00:01", IPAddr: "192.0.2.1", SRv6SID: "2001:db8::1",
			},
		},
		"mup": {
			Family: bgp.FamilyMUPIPv4,
			MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: "65000:1", Prefix: "10.0.0.1/32",
				TEID: 7, TEIDLen: 32, QFI: 9, Endpoint: "192.0.2.1", Source: "192.0.2.2",
			},
		},
		"srpolicy": {
			Family: bgp.FamilySRPolicyIPv6,
			SRPolicy: &bgp.SRPolicy{
				Color: 100, Endpoint: netip.MustParseAddr("2001:db8::1"),
				Candidates: []bgp.CandidatePath{{Distinguisher: 5}},
			},
		},
		"opaque": {
			Family: bgp.Family("opaque-test"),
			Opaque: &bgp.OpaqueRoute{RouteKey: []byte{0x01, 0x02}},
		},
	}
	for name, ev := range cases {
		t.Run(name, func(t *testing.T) {
			advertised := nlriKey(ev)
			if advertised == "" {
				t.Fatal("advertise produced no key")
			}
			gone := ev
			gone.IsWithdraw = true
			gone.EndpointBehavior = 0
			if got := nlriKey(gone); got != advertised {
				t.Fatalf("withdraw key %q differs from advertise key %q", got, advertised)
			}
		})
	}
}

// Key parts must not run together: distinguisher 1 with color 23 and
// distinguisher 12 with color 3 would otherwise render the same NLRI.
func TestNLRIKeySeparatesAdjacentFields(t *testing.T) {
	key := func(distinguisher, color uint32) string {
		return nlriKey(bgp.RouteEvent{
			Family: bgp.FamilySRPolicyIPv6,
			SRPolicy: &bgp.SRPolicy{
				Color: color, Endpoint: netip.MustParseAddr("2001:db8::1"),
				Candidates: []bgp.CandidatePath{{Distinguisher: distinguisher}},
			},
		})
	}
	if key(1, 23) == key(12, 3) {
		t.Fatal("distinguisher 1/color 23 and distinguisher 12/color 3 collided")
	}
}

// A received SR Policy NLRI carries exactly one candidate path. An
// aggregate names no single NLRI, so it yields no key and the caller falls
// back to the behavior on the event.
func TestNLRIKeySRPolicyRequiresOneCandidate(t *testing.T) {
	endpoint := netip.MustParseAddr("2001:db8::1")
	policy := func(candidates ...bgp.CandidatePath) bgp.RouteEvent {
		return bgp.RouteEvent{
			Family:   bgp.FamilySRPolicyIPv6,
			SRPolicy: &bgp.SRPolicy{Color: 100, Endpoint: endpoint, Candidates: candidates},
		}
	}
	if got := nlriKey(policy()); got != "" {
		t.Fatalf("zero candidates produced key %q, want none", got)
	}
	if got := nlriKey(policy(bgp.CandidatePath{Distinguisher: 1}, bgp.CandidatePath{Distinguisher: 2})); got != "" {
		t.Fatalf("two candidates produced key %q, want none", got)
	}
	if got := nlriKey(policy(bgp.CandidatePath{Distinguisher: 1})); got == "" {
		t.Fatal("a single candidate produced no key")
	}
}

// The unicast and opaque encodings must distinguish the NLRIs they carry;
// otherwise two routes of one family share a ledger entry.
func TestNLRIKeyDistinguishesUnicastAndOpaque(t *testing.T) {
	unicast := func(prefix string) string {
		return nlriKey(bgp.RouteEvent{
			Family:  bgp.FamilyIPv6Unicast,
			Unicast: &bgp.UnicastRoute{Prefix: prefix},
		})
	}
	if unicast("2001:db8::/64") == unicast("2001:db8:1::/64") {
		t.Fatal("two unicast prefixes collided")
	}
	opaque := func(key []byte) string {
		return nlriKey(bgp.RouteEvent{
			Family: bgp.Family("opaque-test"),
			Opaque: &bgp.OpaqueRoute{RouteKey: key},
		})
	}
	if opaque([]byte{0x01}) == opaque([]byte{0x02}) {
		t.Fatal("two opaque route keys collided")
	}
}

// When the packet-level NLRI is retained it identifies the route: the
// AFI/SAFI and codec are part of the key, because the same RouteKey bytes
// mean different things in different families.
func TestNLRIKeyUsesPacketRouteKey(t *testing.T) {
	event := func(codec string, afi uint16, safi uint8) bgp.RouteEvent {
		return bgp.RouteEvent{
			Family: bgp.FamilyVPNv4,
			BGPPath: &bgp.EncodedBGPPath{
				Codec: codec, AFI: afi, SAFI: safi, RouteKey: []byte{0xaa},
			},
		}
	}
	base := nlriKey(event(bgp.BGPPathCodec, 1, 128))
	if base == "" {
		t.Fatal("a retained packet NLRI produced no key")
	}
	for name, other := range map[string]string{
		"afi":   nlriKey(event(bgp.BGPPathCodec, 2, 128)),
		"safi":  nlriKey(event(bgp.BGPPathCodec, 1, 129)),
		"codec": nlriKey(event("other-codec", 1, 128)),
	} {
		if other == base {
			t.Fatalf("changing the %s left the key unchanged", name)
		}
	}
	gone := event(bgp.BGPPathCodec, 1, 128)
	gone.IsWithdraw = true
	if got := nlriKey(gone); got != base {
		t.Fatalf("withdraw key %q differs from advertise key %q", got, base)
	}
}
