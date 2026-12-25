package cplane_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func routeEvent(route cplane.Route) cplane.Event {
	return cplane.Event{Kind: cplane.EventRoute, Route: route}
}
func viewCount(v *cplane.RouteView) int {
	n := 0
	v.Range(func(cplane.PathKey, cplane.Route) { n++ })
	return n
}

func TestRouteViewSeparatesInputIdentityFromForwardingPrefix(t *testing.T) {
	base := cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.7/24", Peer: "192.0.2.1", EndpointBehavior: 0x8001, SRv6SID: "fc00::1"}
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(base)})
	alternatives := []cplane.Route{base, base, base}
	alternatives[0].RD = "65000:2"
	alternatives[1].Peer = "192.0.2.2"
	alternatives[2].PathID = 1
	for _, route := range alternatives {
		v.Update([]cplane.Event{routeEvent(route)})
	}
	if viewCount(&v) != 4 {
		t.Fatal("RD, peer or path ID collapsed distinct paths")
	}
	base.Prefix, base.Withdraw, base.EndpointBehavior = "10.0.0.0/24", true, 0
	v.Update([]cplane.Event{routeEvent(base)})
	if viewCount(&v) != 3 {
		t.Fatal("withdrawal did not match exactly one canonical input path")
	}
	v.Range(func(key cplane.PathKey, route cplane.Route) {
		if key.Prefix != "10.0.0.0/24" || route.Prefix != key.Prefix {
			t.Fatal("noncanonical prefix retained")
		}
	})
}

func TestRouteViewAcceptsOnlySupportedPrefixFamilies(t *testing.T) {
	for _, tt := range []struct {
		family, prefix string
		valid          bool
	}{
		{"vpnv4", "10.0.0.7/24", true}, {"ipv4_unicast", "10.0.0.7/24", true},
		{"vpnv6", "2001:db8::7/64", true}, {"ipv6_unicast", "2001:db8::7/64", true},
		{"vpnv4", "2001:db8::/64", false}, {"vpnv6", "10.0.0.0/24", false},
		{"vpnv6", "::ffff:10.0.0.1/128", false}, {"vpnv4", "bad", false},
		{"evpn", "10.0.0.0/24", false}, {"mup", "10.0.0.0/24", false},
	} {
		v := cplane.RouteView{}
		v.Update([]cplane.Event{routeEvent(cplane.Route{Family: tt.family, Prefix: tt.prefix})})
		if got := viewCount(&v) == 1; got != tt.valid {
			t.Fatalf("%s %s accepted=%v", tt.family, tt.prefix, got)
		}
	}
}

func TestReplayAndApplyAcknowledgementAreIndependent(t *testing.T) {
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(cplane.Route{Family: "vpnv4", Prefix: "10.0.0.0/24"})})
	if !v.Pending() {
		t.Fatal("new route not pending")
	}
	// A failed apply does not acknowledge the view; Pending remains true.
	if !v.Pending() {
		t.Fatal("pending state was consumed by reading it")
	}
	v.Applied()
	if v.Pending() {
		t.Fatal("successful apply not acknowledged")
	}
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: "mac"}})
	if viewCount(&v) != 1 || v.Replaying() {
		t.Fatal("unrelated source cleared BGP routes")
	}
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}})
	v.Applied() // Cannot acknowledge an incomplete replay.
	if v.Pending() || !v.Replaying() || viewCount(&v) != 0 {
		t.Fatal("replay start applied an empty view")
	}
	v.Update([]cplane.Event{{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	if !v.Pending() || v.Replaying() {
		t.Fatal("empty replay did not request pruning")
	}
}

func TestRouteViewRemovesAnUpdatedPathRejectedByItsPolicy(t *testing.T) {
	v := cplane.RouteView{Accept: func(r cplane.Route) bool { return r.Color == 42 }}
	route := cplane.Route{Family: "vpnv4", Prefix: "10.0.0.0/24", Color: 42}
	v.Update([]cplane.Event{routeEvent(route)})
	v.Applied()
	route.Color = 7
	v.Update([]cplane.Event{routeEvent(route)})
	if viewCount(&v) != 0 || !v.Pending() {
		t.Fatal("rejected replacement left the old route")
	}
}

func withBGPPath(route cplane.Route, key string) cplane.Route {
	route.BGPPath = &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, RouteKey: []byte(key)}
	return route
}

// Under an input policy the host withdraws a path that lost its last context
// by its BGP identity alone, without prefix or RD. The view still removes it.
func TestRouteViewRemovesAPathWithdrawnByItsBGPIdentity(t *testing.T) {
	held := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", Peer: "192.0.2.1", SRv6SID: "fc00::1"}, "a")
	other := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.1.0/24", Peer: "192.0.2.1", SRv6SID: "fc00::2"}, "b")
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(held), routeEvent(other)})
	v.Applied()
	keyOnly := withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "a")
	v.Update([]cplane.Event{routeEvent(keyOnly)})
	if viewCount(&v) != 1 || !v.Pending() {
		t.Fatalf("view holds %d paths, pending %v; want only the other path and a pending declaration", viewCount(&v), v.Pending())
	}
	v.Range(func(_ cplane.PathKey, r cplane.Route) {
		if r.Prefix != "10.0.1.0/24" {
			t.Fatalf("the withdrawal removed %s", r.Prefix)
		}
	})
	// Another peer's identity is another path.
	v.Applied()
	stranger := withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.9", Withdraw: true}, "b")
	v.Update([]cplane.Event{routeEvent(stranger)})
	if viewCount(&v) != 1 || v.Pending() {
		t.Fatal("a withdrawal of a path the view does not hold changed it")
	}
}

// A replay forgets the identities of the paths it drops and keeps those it
// learns: after it, a withdrawal by an old identity changes nothing, and one by
// an identity learned inside the replay removes that path.
func TestRouteViewWithdrawsByIdentityAfterAReplay(t *testing.T) {
	old := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", Peer: "192.0.2.1", SRv6SID: "fc00::1"}, "a")
	learned := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.9.0/24", Peer: "192.0.2.1", SRv6SID: "fc00::9"}, "b")
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(old)})
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}, routeEvent(learned), {Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	v.Applied()
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "a"))})
	if viewCount(&v) != 1 || v.Pending() {
		t.Fatal("a withdrawal by an identity the replay dropped changed the view")
	}
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "b"))})
	if viewCount(&v) != 0 {
		t.Fatalf("view holds %d paths after the withdrawal, want none", viewCount(&v))
	}
}

// A path whose BGP identity changes answers only to the new one.
func TestRouteViewFollowsAChangedBGPIdentity(t *testing.T) {
	route := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", Peer: "192.0.2.1", SRv6SID: "fc00::1"}, "a")
	v := cplane.RouteView{}
	v.Update([]cplane.Event{routeEvent(route), routeEvent(withBGPPath(route, "b"))})
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "a"))})
	if viewCount(&v) != 1 {
		t.Fatal("a withdrawal by the path's previous identity removed it")
	}
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "b"))})
	if viewCount(&v) != 0 {
		t.Fatal("a withdrawal by the path's identity left it")
	}
}

// Trim may drop BGPPath and unused slices without breaking TrackPrefixes or
// BGPKey-only withdrawals.
func TestRouteViewTrimPreservesBGPKeyWithdrawalAndPrefixIndex(t *testing.T) {
	v := cplane.RouteView{
		TrackPrefixes: true,
		Trim: func(r cplane.Route) cplane.Route {
			return cplane.Route{SRv6SID: r.SRv6SID}
		},
	}
	p1 := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.1/24", Peer: "192.0.2.1", SRv6SID: "fc00::1"}, "k1")
	p2 := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:2", Prefix: "10.0.0.2/24", Peer: "192.0.2.2", SRv6SID: "fc00::2"}, "k2")
	p3 := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:3", Prefix: "10.0.0.3/24", Peer: "192.0.2.3", SRv6SID: "fc00::3"}, "k3")
	v.Update([]cplane.Event{routeEvent(p1), routeEvent(p2), routeEvent(p3)})
	if changed := v.ChangedPrefixes(); len(changed) != 1 || changed[0] != "10.0.0.0/24" {
		t.Fatalf("changed after insert = %v, want [10.0.0.0/24]", changed)
	}
	v.Applied()

	// In-place update of p1 with new SID and new BGP identity.
	p1Next := withBGPPath(cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.1/24", Peer: "192.0.2.1", SRv6SID: "fc00::11"}, "k1b")
	v.Update([]cplane.Event{routeEvent(p1Next)})
	var seen []string
	v.RangePrefix("10.0.0.0/24", func(_ cplane.PathKey, r cplane.Route) {
		if r.BGPPath != nil {
			t.Fatalf("stored route retained BGPPath after Trim: %+v", r.BGPPath)
		}
		if r.Prefix != "10.0.0.0/24" {
			t.Fatalf("stored route prefix = %q, want 10.0.0.0/24", r.Prefix)
		}
		seen = append(seen, r.SRv6SID)
	})
	if len(seen) != 3 {
		t.Fatalf("RangePrefix visited %d paths (%v), want 3", len(seen), seen)
	}
	v.Applied()

	// Old identity k1 must not remove p1; new identity k1b must (swap-removing p3 into slot 0).
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "k1"))})
	if viewCount(&v) != 3 || v.Pending() {
		t.Fatalf("stale BGPKey removed path or marked pending: count=%d pending=%v", viewCount(&v), v.Pending())
	}
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", Withdraw: true}, "k1b"))})
	if viewCount(&v) != 2 || !v.Pending() {
		t.Fatalf("BGPKey withdrawal did not remove trimmed path: count=%d pending=%v", viewCount(&v), v.Pending())
	}
	v.Applied()

	// Withdraw p3 (which was moved into slot 0 by swap-remove) and then p2.
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.3", Withdraw: true}, "k3"))})
	if viewCount(&v) != 1 {
		t.Fatalf("view holds %d paths after withdrawing swapped path, want 1", viewCount(&v))
	}
	v.Update([]cplane.Event{routeEvent(withBGPPath(cplane.Route{Family: "vpnv4", Peer: "192.0.2.2", Withdraw: true}, "k2"))})
	if viewCount(&v) != 0 {
		t.Fatalf("view holds %d paths after final withdrawal, want 0", viewCount(&v))
	}
	count := 0
	v.RangePrefix("10.0.0.0/24", func(cplane.PathKey, cplane.Route) { count++ })
	if count != 0 {
		t.Fatalf("RangePrefix still visits %d paths after all withdrawn", count)
	}
}

// A replay that delivers no route after every route is gone is pending for
// a whole-set view, so it declares the empty set, and is not pending with
// TrackPrefixes, whose plugin states the replay's groups complete on the
// end marker itself (README, "Maintaining a route view").
func TestRouteViewEmptyReplayIsPendingOnlyForAWholeSet(t *testing.T) {
	route := cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: "10.0.0.0/24", Peer: "192.0.2.1", EndpointBehavior: 0x8001, SRv6SID: "fc00::1"}
	replay := []cplane.Event{
		{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource},
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
	}
	for _, track := range []bool{false, true} {
		v := cplane.RouteView{TrackPrefixes: track}
		v.Update([]cplane.Event{routeEvent(route)})
		v.Applied()
		v.Update(replay)
		if v.Replaying() || viewCount(&v) != 0 || v.Pending() == track {
			t.Errorf("TrackPrefixes %t: replaying %t, %d paths, pending %t", track, v.Replaying(), viewCount(&v), v.Pending())
		}
	}
}
