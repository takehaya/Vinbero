package cplane_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func opaqueRoute(family, key, peer string, pathID uint32) cplane.Route {
	return cplane.Route{Family: family, OpaqueRouteKey: []byte(key), Peer: peer, PathID: pathID, OpaqueNLRI: []byte(key)}
}

// Routes orders by family, then route key, then peer, then path ID, so a
// caller's output is independent of map iteration order.
func TestOpaqueRouteViewOrdersRoutesDeterministically(t *testing.T) {
	routes := []cplane.Route{
		opaqueRoute("b", "k2", "192.0.2.1", 0),
		opaqueRoute("a", "k2", "192.0.2.1", 0),
		opaqueRoute("a", "k1", "192.0.2.2", 0),
		opaqueRoute("a", "k1", "192.0.2.1", 5),
		opaqueRoute("a", "k1", "192.0.2.1", 2),
	}
	v := cplane.NewOpaqueRouteView()
	for _, route := range routes {
		if !v.Apply([]cplane.Event{{Kind: cplane.EventRoute, Route: route}}) {
			t.Fatalf("insert of %+v reported no change", route)
		}
	}
	got := v.Routes()
	want := []cplane.OpaqueRouteKey{
		{Family: "a", RouteKey: "k1", Peer: "192.0.2.1", PathID: 2},
		{Family: "a", RouteKey: "k1", Peer: "192.0.2.1", PathID: 5},
		{Family: "a", RouteKey: "k1", Peer: "192.0.2.2"},
		{Family: "a", RouteKey: "k2", Peer: "192.0.2.1"},
		{Family: "b", RouteKey: "k2", Peer: "192.0.2.1"},
	}
	if len(got) != len(want) {
		t.Fatalf("routes = %+v", got)
	}
	for i, route := range got {
		key := cplane.OpaqueRouteKey{Family: route.Family, RouteKey: string(route.OpaqueRouteKey), Peer: route.Peer, PathID: route.PathID}
		if key != want[i] {
			t.Fatalf("route %d = %+v, want %+v", i, key, want[i])
		}
	}
}

func TestOpaqueRouteViewIgnoresRoutesWithoutIdentity(t *testing.T) {
	var v cplane.OpaqueRouteView
	for _, tc := range []struct {
		name  string
		event cplane.Event
	}{
		{"route without a family", cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{OpaqueRouteKey: []byte{1}}}},
		{"route without a key", cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{Family: "a"}}},
		{"unrelated event kind", cplane.Event{Kind: cplane.EventMAC}},
		{"replay marker from another source", cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: "mac"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if v.Apply([]cplane.Event{tc.event}) {
				t.Fatal("reported a change")
			}
			if len(v.Routes()) != 0 {
				t.Fatal("held a route")
			}
		})
	}
	// A withdrawal of a path the view never held changes nothing.
	v.Apply([]cplane.Event{{Kind: cplane.EventRoute, Route: opaqueRoute("a", "k", "192.0.2.1", 0)}})
	withdraw := opaqueRoute("a", "absent", "192.0.2.1", 0)
	withdraw.Withdraw = true
	if v.Apply([]cplane.Event{{Kind: cplane.EventRoute, Route: withdraw}}) {
		t.Fatal("withdrawing an absent path reported a change")
	}
	if len(v.Routes()) != 1 {
		t.Fatal("withdrawing a different identity removed the path")
	}
}

// A BGP replay starts from an empty view and reports the replay as
// unfinished until its end marker from the same source.
func TestOpaqueRouteViewReplayResetAndCompletion(t *testing.T) {
	v := cplane.NewOpaqueRouteView()
	v.Apply([]cplane.Event{
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
		{Kind: cplane.EventRoute, Route: opaqueRoute("a", "old", "192.0.2.1", 0)},
	})
	if !v.Replayed() || len(v.Routes()) != 1 {
		t.Fatalf("replayed=%v routes=%d", v.Replayed(), len(v.Routes()))
	}
	if !v.Apply([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}}) {
		t.Fatal("replay start reported no change")
	}
	if v.Replayed() || len(v.Routes()) != 0 {
		t.Fatalf("after replay start: replayed=%v routes=%d", v.Replayed(), len(v.Routes()))
	}
	if !v.Apply([]cplane.Event{{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}}) || !v.Replayed() {
		t.Fatal("replay end did not complete the replay")
	}
	if v.Apply(nil) || v.Apply([]cplane.Event{{Kind: cplane.EventEndOfReplay, ReplaySource: "mac"}}) {
		t.Fatal("a no-op batch reported a change")
	}
}
