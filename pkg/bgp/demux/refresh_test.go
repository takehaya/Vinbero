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

// The unicast applier keeps the last advertisement of a prefix and drops the
// prefix when any peer withdraws it. A refresh must leave it with the newest
// path, whatever claim ended and also when the prefix was lost before.
func TestRefreshBuiltinClaimsLeavesTheNewestPathInPlace(t *testing.T) {
	const older, newer = "2001:db8::9", "2001:db8::5" // sorted against their arrival
	for _, tc := range []struct {
		name     string
		withdraw bool   // the newer path, before the refresh
		claim    bool   // the newer path, before the refresh
		want     string // next hop after the refresh
	}{
		{name: "unrelated claim", want: newer},
		{name: "newer path withdrawn", withdraw: true, want: older},
		{name: "newer path claimed", claim: true, want: ""}, // the claim withholds the whole prefix
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			nextHop := ""
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
				nextHop = ev.Unicast.NextHop
				if ev.IsWithdraw {
					nextHop = ""
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			src.emit(unicastEvent(older))
			src.emit(unicastEvent(newer))
			if tc.withdraw {
				gone := unicastEvent(newer)
				gone.IsWithdraw = true
				src.emit(gone)
			}
			if tc.claim {
				d.SetDelegation("p", func(ev bgp.RouteEvent) bool { return ev.Unicast.NextHop == newer })
			}
			d.RefreshBuiltinClaims()
			if nextHop != tc.want {
				t.Fatalf("next hop after the refresh %q, want %q", nextHop, tc.want)
			}
			d.SetDelegation("p", nil)
			d.RefreshBuiltinClaims()
			if tc.claim && nextHop != newer {
				t.Fatalf("next hop after the claim ended %q, want %q", nextHop, newer)
			}
		})
	}
}

// The MUP applier keeps the last session of a UE prefix, and sessions that
// differ in the TEID are different NLRIs. A refresh therefore delivers in
// arrival order across NLRIs, the sessions the applier already had included: it
// may have lost one to a newer session that was withheld later.
func TestRefreshBuiltinClaimsDeliversInArrivalOrder(t *testing.T) {
	session := func(peer string, teid uint32) bgp.RouteEvent {
		ev := peerEvent(bgp.FamilyMUPIPv4, peer)
		ev.MUP = &bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, RD: "65000:1", Prefix: "10.0.0.1/32", TEID: teid}
		return ev
	}
	for _, tc := range []struct {
		name    string
		claimed []uint32
		teids   []uint32 // in arrival order
		want    []uint32 // after the claim ends
	}{
		{"both withheld", []uint32{256, 512}, []uint32{512, 256}, []uint32{512, 256}},
		{"the older withheld", []uint32{512}, []uint32{512, 256}, []uint32{512, 256}},
		{"the newer withheld", []uint32{256}, []uint32{512, 256}, []uint32{512, 256}},
		{"advertised again", []uint32{256, 512}, []uint32{512, 256, 512}, []uint32{256, 512}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			d.SetDelegation("p", func(ev bgp.RouteEvent) bool { return ev.MUP != nil && slices.Contains(tc.claimed, ev.MUP.TEID) })
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			rib := map[uint32]bgp.RouteEvent{}
			for i, teid := range tc.teids {
				// The peers sort against the arrival order.
				rib[teid] = session([]string{"192.0.2.9", "192.0.2.5", "192.0.2.9"}[i], teid)
				src.emit(rib[teid])
			}
			// A walk of the RIB, which lists the paths in its own order, is
			// not an arrival: neither a retraction nor a replay.
			listed := []bgp.RouteEvent{rib[256], rib[512]}
			if tc.teids[len(tc.teids)-1] == 512 {
				slices.Reverse(listed)
			}
			src.rib = map[bgp.Family][]bgp.RouteEvent{bgp.FamilyMUPIPv4: listed}
			d.RetractClaimedFromBuiltins()
			if err := d.ReplayBuiltin("applier", []bgp.Family{bgp.FamilyMUPIPv4}); err != nil {
				t.Fatal(err)
			}

			// While the claims hold, a refresh brings back only the others.
			before := got.len()
			d.RefreshBuiltinClaims()
			for _, ev := range got.got[before:] {
				if ev.IsWithdraw || slices.Contains(tc.claimed, ev.MUP.TEID) {
					t.Fatalf("refresh under the claim sent TEID %d, withdraw %v", ev.MUP.TEID, ev.IsWithdraw)
				}
			}
			if others := got.len() - before; others != 2-len(tc.claimed) {
				t.Fatalf("refresh under the claim sent %d sessions, want %d", others, 2-len(tc.claimed))
			}

			before = got.len()
			d.SetDelegation("p", nil)
			d.RefreshBuiltinClaims()
			var teids []uint32
			for _, ev := range got.got[before:] {
				if ev.IsWithdraw {
					t.Fatalf("refresh withdrew TEID %d", ev.MUP.TEID)
				}
				teids = append(teids, ev.MUP.TEID)
			}
			if !slices.Equal(teids, tc.want) {
				t.Fatalf("delivered TEIDs %v, want %v", teids, tc.want)
			}
		})
	}
}

// The VPN applier keeps every path of a prefix, so a newer VPN path it already
// has is not sent again after an older one it now gets.
func TestRefreshBuiltinClaimsDoesNotRepeatVPNPaths(t *testing.T) {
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
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	src.emit(vpnEvent("65000:1", "10.0.1.0/24", 0))
	before := got.len()
	d.claims.Release("acl-prefix")
	d.RefreshBuiltinClaims()
	if got.len() != before+1 || got.got[before].VPN.Prefix != "10.0.0.0/24" {
		t.Fatalf("refresh delivered %+v, want only the released path", got.got[before:])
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
