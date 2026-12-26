package demux

import (
	"errors"
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Retracting claimed routes is a no-op when there is nothing it could
// retract from: no loc-rib to read, no subscription yet, or no built-in
// consumer. A plugin consumer must never receive the retraction.
func TestRetractClaimedFromBuiltinsNoOpCases(t *testing.T) {
	claimed := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, got *collector) *Demux
	}{
		{
			// The lister is what RetractClaimedFromBuiltins reads; without it
			// there is nothing to walk.
			name: "no lister",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{}
				d := New(src, nil, nil)
				if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
		{
			// Before Start the built-in view has not seen live traffic and the
			// daemon has not finished coming up.
			name: "not started",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
				d := claimedDemux(t, src)
				if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
		{
			// Only a plugin is registered; a retraction concerns the built-in
			// appliers alone.
			name: "no builtin consumer",
			setup: func(t *testing.T, got *collector) *Demux {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
				d := claimedDemux(t, src)
				if _, err := d.Register("plugin", nil, got.handle); err != nil {
					t.Fatal(err)
				}
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				return d
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got collector
			d := tc.setup(t, &got)
			defer d.Stop()
			d.RetractClaimedFromBuiltins()
			if got.len() != 0 {
				t.Fatalf("retraction delivered %d events, want none", got.len())
			}
		})
	}
}

// A built-in consumer that declared other families never accepted the
// claimed path, so it is not told to retract it. The excluded consumer is
// registered first: the walk must skip it and still reach the next one.
func TestRetractClaimedRespectsDeclaredFamilies(t *testing.T) {
	claimed := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
	d := claimedDemux(t, src)
	var vpnBuiltin, evpnBuiltin collector
	if _, err := d.RegisterBuiltin("evpn", []bgp.Family{bgp.FamilyEVPN}, evpnBuiltin.handle); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RegisterBuiltin("vpn", []bgp.Family{bgp.FamilyVPNv4}, vpnBuiltin.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	d.RetractClaimedFromBuiltins()

	if vpnBuiltin.len() != 1 || !vpnBuiltin.got[0].IsWithdraw {
		t.Fatalf("VPN built-in got %+v, want one cleanup withdrawal", vpnBuiltin.got)
	}
	if evpnBuiltin.len() != 0 {
		t.Fatalf("EVPN built-in was told to retract a VPN path: %+v", evpnBuiltin.got)
	}
}

// A loc-rib listing failure is logged, not fatal: retraction is best effort
// and the routes not reached keep their existing state.
func TestRetractClaimedSurvivesListerFailure(t *testing.T) {
	src := &fakeSource{listErr: errors.New("loc-rib unavailable")}
	d := New(src, src, nil)
	claims := NewClaimRegistry(nil)
	if err := claims.Claim("plugin", []uint16{0x8001}); err != nil {
		t.Fatal(err)
	}
	d.SetClaimRegistry(claims)
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	d.RetractClaimedFromBuiltins() // must not panic or return an error
	if got.len() != 0 {
		t.Fatalf("retraction with an unreadable loc-rib delivered %d events", got.len())
	}
}

// The walk must place each claimed path once, even when the applier knew
// only some of them and a separate replay could have installed the rest.
func TestRetractClaimedPlansPrefixOnce(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	d.claims.Release("acl-prefix")
	placements := 0
	d.SetVPNImportResolver(func(*bgp.VPNRoute) []uint32 {
		placements++
		return []uint32{1}
	})
	var got collector
	if _, err := d.RegisterBuiltin("vpn", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	const prefix = "10.0.0.0/24"
	a := vpnEvent("65000:1", prefix, 0x8001)
	b := vpnEvent("65000:2", prefix, 0x8001)
	other := vpnEvent("65000:3", prefix, 0x0013)
	src.emit(a)
	src.emit(other)
	before := got.len()
	if err := d.claims.Claim("acl-prefix", []uint16{0x8001}); err != nil {
		t.Fatal(err)
	}
	src.rib = map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {a, b, other}}
	placements = 0
	d.RetractClaimedFromBuiltins()
	if placements != 3 {
		t.Errorf("placed %d paths, want one pass over 3 paths", placements)
	}
	withdrawn := map[string]int{}
	for _, ev := range got.events()[before:] {
		if !ev.IsWithdraw {
			t.Fatalf("unexpected advertisement: %+v", ev)
		}
		withdrawn[ev.VPN.RD]++
	}
	for _, ev := range []bgp.RouteEvent{a, b, other} {
		if withdrawn[ev.VPN.RD] != 1 {
			t.Errorf("withdrawals for %s = %d, want 1", ev.VPN.RD, withdrawn[ev.VPN.RD])
		}
	}
}

// A live withdrawal after collection but before the group is planned
// must win, without dropping another family's path of the same prefix.
func TestRetractionRetainsOnlyTheSurvivingPathOfAGroup(t *testing.T) {
	d := claimedDemux(t, &fakeSource{})
	var got collector
	view := d.newBuiltinView(got.handle)
	scan := view.beginScan()
	defer scan.close()

	vpn := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	rt5 := peerEvent(bgp.FamilyEVPN, "192.0.2.2")
	rt5.EndpointBehavior = 0x8001
	rt5.EVPN = &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:2", Prefix: vpn.VPN.Prefix}
	scan.retract(vpn)
	view.handleWithClaim(withdrawal(vpn), true)
	scan.retract(rt5)
	if len(scan.state.keys) != 1 {
		t.Fatalf("got %d groups, want one for VPN and RT5", len(scan.state.keys))
	}
	scan.finish()
	assertDeliveryActions(t, got.events(), withdrawal(vpn), withdrawal(rt5))
	if routes := view.state.groups[forwardingKey(rt5)].routes; len(routes) != 1 || routes[routePath{nlriKey(rt5), rt5.Source}].EVPN == nil {
		t.Fatalf("retained paths after withdrawal: %+v", routes)
	}
}

// A second peer advertising the same claimed NLRI diverts the first
// peer's live withdrawal. The scan still owes the applier a withdrawal
// for any state it inherited independently for the first peer.
func TestRetractionBeforeDivertedWithdrawal(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	a := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	b := vpnEventFrom("192.0.2.2", a.VPN.RD, a.VPN.Prefix, a.EndpointBehavior)
	installed := true
	if _, err := d.RegisterBuiltin("vpn", nil, func(ev bgp.RouteEvent) {
		if ev.Source == a.Source {
			installed = !ev.IsWithdraw
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	scan := d.consumers[0].view.beginScan()
	defer scan.close()
	scan.retract(a)
	src.emit(b)
	src.emit(vpnWithdraw(a.VPN.RD, a.VPN.Prefix))
	scan.finish()
	if installed {
		t.Fatal("inherited path survived a diverted withdrawal")
	}
}

// A release already planned the group and deliberately left the released
// path withheld. Finishing an older scan must not hand it to the applier.
func TestRetractionDoesNotUndoRelease(t *testing.T) {
	d := claimedDemux(t, &fakeSource{})
	var got collector
	view := d.newBuiltinView(got.handle)
	scan := view.beginScan()
	defer scan.close()
	ev := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	scan.retract(ev)
	d.claims.Release("acl-prefix")
	view.release(map[uint16]struct{}{0x8001: {}})
	scan.finish()
	assertDeliveryActions(t, got.events(), withdrawal(ev))
}

func BenchmarkRetractClaimedFromBuiltins(b *testing.B) {
	for _, paths := range []int{100, 1000} {
		b.Run(fmt.Sprint(paths), func(b *testing.B) {
			routes := make([]bgp.RouteEvent, paths)
			for i := range routes {
				routes[i] = vpnEvent(fmt.Sprintf("65000:%d", i), "10.0.0.0/24", 0x8001)
			}
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: routes}}
			d := New(src, src, nil)
			claims := NewClaimRegistry(nil)
			if err := claims.Claim("plugin", []uint16{0x8001}); err != nil {
				b.Fatal(err)
			}
			d.SetClaimRegistry(claims)
			if _, err := d.RegisterBuiltin("vpn", nil, func(bgp.RouteEvent) {}); err != nil {
				b.Fatal(err)
			}
			if err := d.Start(); err != nil {
				b.Fatal(err)
			}
			b.Cleanup(d.Stop)
			d.RetractClaimedFromBuiltins()
			b.ReportAllocs()
			for b.Loop() {
				d.RetractClaimedFromBuiltins()
			}
		})
	}
}
