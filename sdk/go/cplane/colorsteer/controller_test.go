package colorsteer

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

type policyHost struct {
	begins, commits int
	status          cplane.Status
}

func (*policyHost) Features() uint64                 { return cplane.FeatureSRPolicy }
func (h *policyHost) Begin(cplane.Kind) uint64       { h.begins++; return 1 }
func (*policyHost) Put(uint64, []byte) cplane.Status { return cplane.StatusOK }
func (h *policyHost) Commit(uint64) cplane.Status    { h.commits++; return h.status }
func (*policyHost) Abort(uint64)                     {}

func TestColorSteerEndpointWinners(t *testing.T) {
	h := new(policyHost)
	c, err := New(cplane.Grants{
		Capabilities: []string{cplane.CapabilitySRPolicy}, SRPolicyColors: []string{"128"},
		SRPolicyEndpoints: []string{"2001:db8::/64"}, SRPolicyMaxPreference: 100,
	}, &cplane.Client{Host: h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const first, second = "2001:db8::1", "2001:db8::2"
	route := func(n int, endpoint string) cplane.Event {
		return cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{
			Family: "ipv6_unicast", Prefix: fmt.Sprintf("fd00:%x::/64", n), NextHop: endpoint,
			LargeCommunities: []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 128, LocalData2: 1}},
		}}
	}
	check := func(sets int, sid string) {
		t.Helper()
		if h.begins != sets || h.commits != sets || c.best[first].String() != sid {
			t.Fatalf("calls %+v, winners %v, want %d sets and %s", h, c.best, sets, sid)
		}
	}
	batch := []cplane.Event{route(2000, second)}
	for i := 10; i <= 1010; i++ {
		batch = append(batch, route(i, first))
	}
	c.Update(batch)
	check(1, "fd00:a::1")
	c.route(route(1011, first).Route)
	if _, ok := c.touched[netip.MustParseAddr(first)]; !ok || len(c.touched) != 1 {
		t.Fatalf("recomputing %v, want only %s", c.touched, first)
	}
	c.Tick(0)
	check(1, "fd00:a::1")
	c.Update([]cplane.Event{route(3, first), route(2, first), route(1, first)})
	check(2, "fd00:1::1")
	c.Update([]cplane.Event{route(1, second)})
	check(3, "fd00:2::1")
	if got := c.best[second].String(); got != "fd00:1::1" {
		t.Fatal(got)
	}

	// A withdrawal that names only the BGP path still removes its locator.
	move := route(1, second)
	move.Route.Peer = "2001:db8::a"
	move.Route.BGPPath = &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 2, SAFI: 1, RouteKey: []byte{1}}
	drop := route(1, second)
	drop.Route.Withdraw = true
	c.Update([]cplane.Event{drop, move})
	check(3, "fd00:2::1")
	move.Route.Withdraw, move.Route.Prefix = true, ""
	c.Update([]cplane.Event{move})
	check(4, "fd00:2::1")
	if got := c.best[second].String(); got != "fd00:7d0::1" {
		t.Fatal(got)
	}

	// A refusal should be retried on a tick, not on each losing path.
	h.status = cplane.StatusDenied
	c.Update([]cplane.Event{route(1, first)})
	check(5, "fd00:1::1")
	c.Update([]cplane.Event{route(1012, first)})
	check(5, "fd00:1::1")
	h.status = cplane.StatusOK
	c.Tick(0)
	check(6, "fd00:1::1")
}
