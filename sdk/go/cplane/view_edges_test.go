package cplane_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// A rejected route that the view never held does not request a declaration,
// because there is nothing to withdraw.
func TestRouteViewRejectedNewRouteIsNotPending(t *testing.T) {
	v := cplane.RouteView{Accept: func(cplane.Route) bool { return false }}
	v.Update([]cplane.Event{routeEvent(cplane.Route{Family: "vpnv4", Prefix: "10.0.0.0/24"})})
	if viewCount(&v) != 0 || v.Pending() {
		t.Fatalf("paths=%d pending=%v", viewCount(&v), v.Pending())
	}
}

// A withdrawal the view cannot identify as a prefix path or by a BGP
// identity is ignored rather than matching some other path.
func TestRouteViewIgnoresUnidentifiableWithdrawals(t *testing.T) {
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", Peer: "192.0.2.1"}, "a"))})
	v.Applied()
	for _, route := range []cplane.Route{
		{Family: "evpn", Prefix: "10.0.0.0/24", Withdraw: true},
		{Family: "vpnv4", Prefix: "not-a-prefix", Withdraw: true},
	} {
		v.Update([]cplane.Event{routeEvent(route)})
	}
	if viewCount(&v) != 1 || v.Pending() {
		t.Fatalf("paths=%d pending=%v", viewCount(&v), v.Pending())
	}
}
