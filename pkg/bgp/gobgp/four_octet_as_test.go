package gobgp

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// Two VRFs whose RDs name 4-octet ASes advertise the same prefix as two
// routes. Cut to 2 octets both RDs are 65535:1, and the second replaces the
// first.
func TestAdvertise_FourOctetASRDsStayApart(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	for _, rd := range []string{"70000:1", "80000:1"} {
		if err := s.Advertise(context.Background(), bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: rd,
			SRv6SID: "fd00:1::", NextHop: "2001:db8::1", RTs: []string{rd},
		}); err != nil {
			t.Fatal(err)
		}
	}
	rds := func() []string {
		var out []string
		if err := s.bgpServer().ListPath(apiutil.ListPathRequest{
			TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: gobgppkt.RF_IPv4_VPN,
		}, func(_ gobgppkt.NLRI, paths []*apiutil.Path) {
			for _, p := range paths {
				vr := decodeVPNRoute(p, bgp.FamilyVPNv4)
				out = append(out, vr.RD)
				if !slices.Equal(vr.RTs, []string{vr.RD}) {
					t.Errorf("the route of RD %s carries RTs %v", vr.RD, vr.RTs)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		slices.Sort(out)
		return out
	}
	if got, want := rds(), []string{"70000:1", "80000:1"}; !slices.Equal(got, want) {
		t.Fatalf("RDs in the RIB = %v, want %v", got, want)
	}
	// The dotted spelling names the same route.
	if err := s.Withdraw(context.Background(), bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "1.4464:1"}); err != nil {
		t.Fatal(err)
	}
	if got, want := rds(), []string{"80000:1"}; !slices.Equal(got, want) {
		t.Fatalf("RDs after the withdrawal of 70000:1 = %v, want %v", got, want)
	}
}

// Every encoder takes the RD and the route targets through the same parser,
// and the decoders give back what was advertised.
func TestEncodePaths_FourOctetAS(t *testing.T) {
	const id = "70000:100"
	var (
		rts = []string{id}
		esi = [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
		mac = "02:00:00:00:00:01"
		nh  = "2001:db8::1"
		sid = "fd00:1::"
	)
	evpn := func(p *apiutil.Path) (string, []string) {
		r := decodeEVPNRoute(p)
		return r.RD, r.RTs
	}
	mup := func(p *apiutil.Path) (string, []string) {
		r := decodeMUPRoute(p)
		return r.RD, r.RTs
	}
	for _, tc := range []struct {
		name   string
		encode func() (*apiutil.Path, error)
		decode func(*apiutil.Path) (string, []string)
	}{
		{"vpnv4", func() (*apiutil.Path, error) {
			return encodeVPNPath(bgp.VPNRoute{Family: bgp.FamilyVPNv4, RD: id, RTs: rts, Prefix: "10.0.0.0/24", SRv6SID: sid, NextHop: nh})
		}, func(p *apiutil.Path) (string, []string) {
			r := decodeVPNRoute(p, bgp.FamilyVPNv4)
			return r.RD, r.RTs
		}},
		{"evpn mac", func() (*apiutil.Path, error) {
			return encodeEVPNMacPath(bgp.EVPNRoute{RD: id, RTs: rts, MAC: mac, SRv6SID: sid, NextHop: nh})
		}, evpn},
		{"evpn multicast", func() (*apiutil.Path, error) {
			return encodeEVPNMulticastPath(bgp.EVPNRoute{RD: id, RTs: rts, SRv6SID: sid, NextHop: nh, IPAddr: nh})
		}, evpn},
		{"evpn ethernet A-D", func() (*apiutil.Path, error) {
			return encodeEVPNEthernetADPath(bgp.EVPNRoute{RD: id, RTs: rts, ESI: esi, SRv6SID: sid, NextHop: nh})
		}, evpn},
		{"evpn ip prefix", func() (*apiutil.Path, error) {
			p, _, err := encodeEVPNIPPrefixPath(bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeIPPrefix, RD: id, RTs: rts,
				Prefix: "10.0.0.0/24", L3SRv6SID: sid, NextHop: nh,
			})
			return p, err
		}, evpn},
		{"mup isd", func() (*apiutil.Path, error) {
			return encodeMUPISDPath(bgp.MUPRoute{RD: id, RTs: rts, Prefix: "10.0.0.0/24", SRv6SID: sid, NextHop: nh})
		}, mup},
		{"mup dsd", func() (*apiutil.Path, error) {
			return encodeMUPDSDPath(bgp.MUPRoute{RD: id, RTs: rts, Address: "10.0.0.1", SRv6SID: sid, NextHop: nh})
		}, mup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := tc.encode()
			if err != nil {
				t.Fatal(err)
			}
			nlri, err := p.Nlri.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if wire := []byte{0, 2, 0, 1, 0x11, 0x70, 0, 100}; !bytes.Contains(nlri, wire) {
				t.Errorf("NLRI %x does not carry the type 2 RD %x", nlri, wire)
			}
			if rd, rts := tc.decode(p); rd != id || !slices.Equal(rts, []string{id}) {
				t.Errorf("decoded as RD %q RTs %v, want %s for both", rd, rts, id)
			}
		})
	}
}

// An RD or route target that does not fit its fields is an error. Advertised
// cut, it is another tenant's.
func TestEncodeVPNPath_RefusesWhatDoesNotFit(t *testing.T) {
	for _, id := range []string{"70000:65536", "192.0.2.1:65536", "65000:4294967296", "4294967296:1"} {
		r := bgp.VPNRoute{Family: bgp.FamilyVPNv4, RD: "65000:1", Prefix: "10.0.0.0/24", SRv6SID: "fd00:1::", NextHop: "2001:db8::1"}
		r.RTs = []string{id}
		if _, err := encodeVPNPath(r); err == nil {
			t.Errorf("route target %s was encoded", id)
		}
		r.RTs, r.RD = nil, id
		if _, err := encodeVPNPath(r); err == nil {
			t.Errorf("RD %s was encoded", id)
		}
	}
}

// Received values print in the form bindings hold, and values that differ on
// the wire never print alike. The plugin SDK renders RDs the same way.
func TestReceivedFourOctetASForm(t *testing.T) {
	ipv4RD, err := gobgppkt.NewRouteDistinguisherIPAddressAS(netip.MustParseAddr("192.0.2.1"), 1)
	if err != nil {
		t.Fatal(err)
	}
	for want, rd := range map[string]gobgppkt.RouteDistinguisherInterface{
		"70000:1":     gobgppkt.NewRouteDistinguisherFourOctetAS(70000, 1),
		"0.65000:1":   gobgppkt.NewRouteDistinguisherFourOctetAS(65000, 1),
		"65000:1":     gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 1),
		"192.0.2.1:1": ipv4RD,
	} {
		if got := rdString(rd); got != want {
			t.Errorf("rdString = %q, want %q", got, want)
		}
		if got := gobgppath.RDString(rd); got != want {
			t.Errorf("gobgppath.RDString = %q, want %q", got, want)
		}
	}
	got := decodeRouteTargets([]gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeExtendedCommunities(
		[]gobgppkt.ExtendedCommunityInterface{
			gobgppkt.NewFourOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 70000, 1, true),
			gobgppkt.NewFourOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65000, 1, true),
		})})
	if want := []string{"70000:1", "0.65000:1"}; !slices.Equal(got, want) {
		t.Errorf("decodeRouteTargets = %v, want %v", got, want)
	}
}

// EVPN and MUP routes are withdrawn by any spelling of their RD, the one they
// were advertised with included.
func TestWithdraw_RDSpellings(t *testing.T) {
	ctx := context.Background()
	var (
		esi = [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
		mac = "02:00:00:00:00:01"
		nh  = "2001:db8::1"
		sid = "fd00:1::"
	)
	for name, tc := range map[string]struct {
		push     func(*Session, string) error
		withdraw func(*Session, string) error
	}{
		"evpn ethernet A-D": {
			func(s *Session, rd string) error {
				return s.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{RD: rd, ESI: esi, SRv6SID: sid, NextHop: nh})
			},
			func(s *Session, rd string) error {
				return s.WithdrawEVPNEthernetAD(ctx, bgp.EVPNADKey{RD: rd, ESI: esi})
			},
		},
		"evpn mac": {
			func(s *Session, rd string) error {
				return s.PushEVPNMac(ctx, bgp.EVPNRoute{RD: rd, MAC: mac, SRv6SID: sid, NextHop: nh})
			},
			func(s *Session, rd string) error {
				return s.WithdrawEVPNMac(ctx, bgp.EVPNMACKey{RD: rd, MAC: mac})
			},
		},
		"evpn multicast": {
			func(s *Session, rd string) error {
				return s.PushEVPNInclusiveMulticast(ctx, bgp.EVPNRoute{RD: rd, SRv6SID: sid, NextHop: nh, IPAddr: nh})
			},
			func(s *Session, rd string) error {
				return s.WithdrawEVPNInclusiveMulticast(ctx, bgp.EVPNMcastKey{RD: rd})
			},
		},
		"evpn ethernet segment": {
			func(s *Session, rd string) error {
				return s.PushEVPNEthernetSegment(ctx, bgp.EVPNRoute{RD: rd, ESI: esi, ESImportRT: "01:02:03:04:05:06", NextHop: nh})
			},
			func(s *Session, rd string) error {
				return s.WithdrawEVPNEthernetSegment(ctx, bgp.EVPNESKey{RD: rd, ESI: esi})
			},
		},
		"evpn ip prefix": {
			func(s *Session, rd string) error {
				return s.PushEVPNIPPrefix(ctx, bgp.EVPNRoute{
					Type: bgp.EVPNRouteTypeIPPrefix, RD: rd, Prefix: "10.0.0.0/24", L3SRv6SID: sid, NextHop: nh,
				})
			},
			func(s *Session, rd string) error {
				return s.WithdrawEVPNIPPrefix(ctx, bgp.EVPNIPPrefixKey{RD: rd, Prefix: "10.0.0.0/24"})
			},
		},
		"mup isd": {
			func(s *Session, rd string) error {
				return s.PushMUPISD(ctx, bgp.MUPRoute{RD: rd, Prefix: "10.0.0.0/24", SRv6SID: sid, NextHop: nh})
			},
			func(s *Session, rd string) error {
				return s.WithdrawMUPISD(ctx, bgp.MUPISDKey{RD: rd, Prefix: "10.0.0.0/24"})
			},
		},
	} {
		for _, rds := range [][2]string{{"70000:1", "1.4464:1"}, {"1.4464:1", "1.4464:1"}, {"1.4464:1", "70000:1"}} {
			t.Run(name+" "+rds[0]+" by "+rds[1], func(t *testing.T) {
				s := newTestSession(t)
				startTestSession(t, s)
				if err := tc.push(s, rds[0]); err != nil {
					t.Fatal(err)
				}
				if n := countLocalPaths(t, s); n != 1 {
					t.Fatalf("%d paths in the RIB, want one", n)
				}
				if err := tc.withdraw(s, rds[1]); err != nil {
					t.Fatal(err)
				}
				if n := countLocalPaths(t, s); n != 0 || len(s.advertised) != 0 {
					t.Errorf("after the withdrawal: %d paths in the RIB, tracked %v", n, s.advertised)
				}
			})
		}
	}
}

// The RD an opaque family carries in its NLRI prints like any other.
func TestDecodeOpaqueRoute_FourOctetASRD(t *testing.T) {
	name := bgp.Family("test_opaque_as4")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))
	rd, err := gobgppkt.NewRouteDistinguisherFourOctetAS(70000, 100).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := encodeOpaquePath(bgp.OpaqueRoute{Family: name, NLRI: append(rd, 0, 0, 0, 0x2a), RD: "70000:100", NextHop: "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeOpaqueRoute(p, name).RD; got != "70000:100" {
		t.Errorf("RD = %q, want 70000:100", got)
	}
}

func countLocalPaths(t *testing.T, s *Session) int {
	t.Helper()
	n := 0
	for _, rf := range []gobgppkt.Family{gobgppkt.RF_EVPN, gobgppkt.RF_MUP_IPv4} {
		if err := s.bgpServer().ListPath(apiutil.ListPathRequest{
			TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: rf,
		}, func(_ gobgppkt.NLRI, paths []*apiutil.Path) { n += len(paths) }); err != nil {
			t.Fatal(err)
		}
	}
	return n
}
