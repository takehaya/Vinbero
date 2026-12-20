package demux

import (
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RefreshBuiltinClaims restores the built-in view once a tentative claim has
// been rolled back, using the paths it retained. A path withdrawn while the
// claim was held must not come back.
func TestRefreshBuiltinClaimsAfterRollback(t *testing.T) {
	route := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	for _, tc := range []struct {
		name                 string
		withdrawWhileClaimed bool
		want                 int
	}{
		{"restores the retained path", false, 1},
		{"does not reintroduce a withdrawn path", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := claimedDemux(t, src)
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()

			src.emit(route)
			// The claimed advertise is withheld; the applier only learns to
			// let go of anything an independent replay installed there.
			if got.len() != 1 || !got.got[0].IsWithdraw {
				t.Fatalf("claimed path: got %+v, want only a cleanup withdrawal", got.got)
			}
			if tc.withdrawWhileClaimed {
				src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
				if got.len() != 1 {
					t.Fatalf("claimed withdraw reached the applier: %+v", got.got[1:])
				}
			}
			before := got.len()

			d.claims.Release("acl-prefix")
			d.RefreshBuiltinClaims()

			if got.len() != before+tc.want {
				t.Fatalf("refresh delivered %d events, want %d: %+v", got.len()-before, tc.want, got.got[before:])
			}
			if tc.want == 1 {
				ev := got.got[got.len()-1]
				if ev.IsWithdraw || ev.VPN == nil || ev.VPN.Prefix != "10.0.0.0/24" {
					t.Fatalf("refresh delivered %+v, want the retained advertise", ev)
				}
			}
		})
	}
}

// unicastEvent is peer's advertisement of one IPv6 prefix with itself as the
// next hop.
func unicastEvent(peer string) bgp.RouteEvent {
	ev := peerEvent(bgp.FamilyIPv6Unicast, peer)
	ev.Unicast = &bgp.UnicastRoute{Prefix: "2001:db8:1::/48", NextHop: peer}
	return ev
}

// An applier may keep only the last advertisement of a destination, as the MUP
// one does for a session, and drop the destination when that path is withdrawn.
// A refresh leaves it with the newest path, whatever claim ended, and does not
// pass through an older one.
func TestRefreshBuiltinClaimsLeavesTheNewestPathInPlace(t *testing.T) {
	const a, b = "2001:db8::9", "2001:db8::5" // sorted against their arrival
	for _, tc := range []struct {
		name     string
		arrivals []string
		withdraw string
		claim    bool     // of the whole prefix, released by the refresh
		want     []string // next hops the refresh sends
	}{
		{"unrelated claim", []string{a, b}, "", false, []string{b}},
		{"advertised again", []string{a, b, a}, "", false, []string{a}},
		{"newest withdrawn", []string{a, b}, b, false, []string{a}},
		{"released", []string{a, b}, "", true, []string{a, b}},
		{"released, advertised again", []string{a, b, a}, "", true, []string{b, a}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			if tc.claim {
				d.SetDelegation("p", func(bgp.RouteEvent) bool { return true })
			}
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			for _, peer := range tc.arrivals {
				src.emit(unicastEvent(peer))
			}
			// A walk of the RIB lists the paths in its own order. Neither a
			// retraction nor a replay is an arrival.
			newest := tc.arrivals[len(tc.arrivals)-1]
			listed := []bgp.RouteEvent{unicastEvent(a), unicastEvent(b)}
			if newest == b {
				slices.Reverse(listed)
			}
			src.rib = map[bgp.Family][]bgp.RouteEvent{bgp.FamilyIPv6Unicast: listed}
			d.RetractClaimedFromBuiltins()
			if err := d.ReplayBuiltin("applier", nil); err != nil {
				t.Fatal(err)
			}
			if tc.withdraw != "" {
				gone := unicastEvent(tc.withdraw)
				gone.IsWithdraw = true
				src.emit(gone)
			}

			before := got.len()
			d.SetDelegation("p", nil)
			d.RefreshBuiltinClaims()
			var hops []string
			for _, ev := range got.got[before:] {
				if ev.IsWithdraw {
					t.Fatalf("the refresh withdrew %s", ev.Unicast.NextHop)
				}
				hops = append(hops, ev.Unicast.NextHop)
			}
			if !slices.Equal(hops, tc.want) {
				t.Fatalf("the refresh sent next hops %v, want %v", hops, tc.want)
			}
		})
	}
}

// The withdrawal of a claimed path releases the other paths of its NLRI. They
// are delivered in arrival order as well.
func TestWithdrawOfAClaimedPathDeliversItsSiblingsInArrivalOrder(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	claimed := unicastEvent("2001:db8::1")
	d.SetDelegation("p", func(ev bgp.RouteEvent) bool { return !ev.IsWithdraw && ev.Source == claimed.Source })
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	src.emit(claimed)
	src.emit(unicastEvent("2001:db8::9"))
	src.emit(unicastEvent("2001:db8::5"))
	before := got.len()
	claimed.IsWithdraw = true
	src.emit(claimed)
	var hops []string
	for _, ev := range got.got[before:] {
		if !ev.IsWithdraw {
			hops = append(hops, ev.Unicast.NextHop)
		}
	}
	if want := []string{"2001:db8::9", "2001:db8::5"}; !slices.Equal(hops, want) {
		t.Fatalf("delivered next hops %v, want %v", hops, want)
	}
}

// A built-in consumer can see a live advertisement before the walk of the RIB
// that brings it the older paths. The walk does not make one of those newer
// than the live one, so a refresh repeats the live path.
func TestWalkOfTheRIBDoesNotOvertakeALiveAdvertisement(t *testing.T) {
	const older, live = "2001:db8::9", "2001:db8::5"
	state := newBuiltinDeliveryState(forwardingKey)
	unclaimed := func(bgp.RouteEvent) bool { return false }
	state.handle(unicastEvent(live), false, unclaimed)
	state.replay(unicastEvent(older), false, unclaimed)
	state.replay(unicastEvent(live), false, unclaimed)
	sent := state.refresh(forwardingKey(unicastEvent(live)), unclaimed)
	if len(sent) != 1 || sent[0].IsWithdraw || sent[0].Unicast.NextHop != live {
		t.Fatalf("the refresh sent %+v, want only the live advertisement from %s", sent, live)
	}
}
