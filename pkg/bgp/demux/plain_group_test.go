package demux

import (
	"fmt"
	"math/rand"
	"reflect"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// One prefix in many VRFs arrives as one path per RD, and the built-in view
// groups them by prefix. While none of them is claimed, an event must not
// read the claims of the other paths: its cost would grow with the group,
// and loading the group would cost its square.
func TestBuiltinViewEventDoesNotReadUnclaimedSiblings(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	d.SetClaimRegistry(NewClaimRegistry(reservedForTest))
	got := &collector{}
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	reads := 0
	view := d.consumers[0].view
	view.claimed = func(ev bgp.RouteEvent) bool {
		reads++
		return d.routeClaimed(ev)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	const siblings = 64
	for i := range siblings {
		src.emit(vpnEvent(fmt.Sprintf("65000:%d", i), "0.0.0.0/0", 0x0013))
	}
	if n := len(got.events()); n != siblings {
		t.Fatalf("applier got %d advertises, want %d", n, siblings)
	}

	reads = 0
	src.emit(vpnEvent("65000:999", "0.0.0.0/0", 0x0013))
	src.emit(vpnWithdraw("65000:0", "0.0.0.0/0"))
	// The view decides the advertise from its own path alone, and a
	// withdraw carries no behavior to read.
	if reads > 1 {
		t.Fatalf("two events read the view's claims %d times with %d unclaimed siblings, want at most 1", reads, siblings)
	}
	evs := got.events()
	last := evs[len(evs)-2:]
	if last[0].IsWithdraw || last[0].VPN.RD != "65000:999" || !last[1].IsWithdraw || last[1].VPN.RD != "65000:0" {
		t.Fatalf("applier got %+v, want the advertise of 65000:999 and the withdraw of 65000:0", last)
	}
}

// A claim taken while a prefix has only unclaimed paths changes what its
// delivered paths should be. The next event of the prefix must plan it in
// full, as it did before the group had a claim-free shortcut, rather than
// trust the group's earlier state.
func TestBuiltinViewReplansGroupAfterClaimChange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		claim func(*Demux, *ClaimRegistry) error
	}{
		{"registry claim", func(_ *Demux, r *ClaimRegistry) error { return r.Claim("plugin", []uint16{0x8001}) }},
		{"registry replace", func(_ *Demux, r *ClaimRegistry) error { return r.Replace("plugin", []uint16{0x8001}) }},
		{"registry swap", func(d *Demux, _ *ClaimRegistry) error {
			swapped := NewClaimRegistry(reservedForTest)
			if err := swapped.Claim("plugin", []uint16{0x8001}); err != nil {
				return err
			}
			d.SetClaimRegistry(swapped)
			return nil
		}},
		{"delegation", func(d *Demux, _ *ClaimRegistry) error {
			d.SetDelegation("plugin", func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 })
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			claims := NewClaimRegistry(reservedForTest)
			// One unrelated claim, so a swapped-in registry holding one claim
			// has the same generation and only the swap tells them apart.
			if err := claims.Claim("other", []uint16{0x8002}); err != nil {
				t.Fatal(err)
			}
			d.SetClaimRegistry(claims)
			got := &collector{}
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()

			custom := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x8001)
			src.emit(custom)
			if err := tc.claim(d, claims); err != nil {
				t.Fatal(err)
			}
			ordinary := vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013)
			src.emit(ordinary)
			// With no VRF resolver the claimed path withholds its prefix, so
			// the ordinary path gets a cleanup withdraw too.
			evs := got.events()
			if len(evs) != 3 || !evs[1].IsWithdraw || evs[1].VPN.RD != "65000:1" || !evs[2].IsWithdraw || evs[2].VPN.RD != "65000:2" {
				t.Fatalf("applier got %+v, want the advertise of 65000:1, its withdraw and the withdraw of 65000:2", evs)
			}
		})
	}
}

// The plain-group shortcut must give exactly the actions of a full plan.
// The reference state plans every event in full, because its claim function
// is reported as able to change at any time. Both see the same random events, retractions and refreshes over
// a few paths of one prefix, some claimed and some kept out of VRFs.
func TestBuiltinDeliveryStatePlainGroupMatchesFullPlan(t *testing.T) {
	placement := map[string][]uint32{"65000:1": {1}, "65000:2": {1, 2}, "65000:3": {2}}
	vrfs := func(ev bgp.RouteEvent) ([]uint32, bool) {
		v, ok := placement[ev.VPN.RD]
		return v, ok
	}
	claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }
	rds := []string{"65000:1", "65000:2", "65000:3", "65000:4"}
	peers := []string{"192.0.2.1", "192.0.2.2"}
	prefixes := []string{"10.0.0.0/24", "10.0.1.0/24"}

	for seed := range int64(200) {
		rng := rand.New(rand.NewSource(seed))
		fast := newBuiltinDeliveryState(forwardingKey)
		fast.vrfs = vrfs
		full := newBuiltinDeliveryState(forwardingKey)
		full.vrfs = vrfs
		full.epoch = func() (claimEpoch, bool) { return claimEpoch{}, false }

		for step := range 60 {
			rd, peer := rds[rng.Intn(len(rds))], peers[rng.Intn(len(peers))]
			prefix := prefixes[rng.Intn(len(prefixes))]
			var name string
			var a, b []bgp.RouteEvent
			switch op := rng.Intn(10); {
			case op < 5:
				behavior := uint16(0x0013)
				if rng.Intn(3) == 0 {
					behavior = 0x8001
				}
				ev := vpnEventFrom(peer, rd, prefix, behavior)
				ev.LLGRStale = rng.Intn(2) == 0 // a new version of the same path
				name = fmt.Sprintf("advertise %s %s %s %#x", peer, rd, prefix, behavior)
				a, b = fast.handle(ev, false, claimed), full.handle(ev, false, claimed)
			case op < 8:
				ev := vpnWithdrawFrom(peer, rd, prefix)
				claimedWithdraw := rng.Intn(4) == 0
				name = fmt.Sprintf("withdraw %s %s %s claimed=%v", peer, rd, prefix, claimedWithdraw)
				a, b = fast.handle(ev, claimedWithdraw, claimed), full.handle(ev, claimedWithdraw, claimed)
			case op < 9:
				ev := vpnEventFrom(peer, rd, prefix, 0x8001)
				name = fmt.Sprintf("retract %s %s %s", peer, rd, prefix)
				fs, ls := fast.beginScan(), full.beginScan()
				a, b = fast.retract(fs, ev, claimed), full.retract(ls, ev, claimed)
				a = append(a, fast.finishRetraction(fs, forwardingKey(ev), claimed)...)
				b = append(b, full.finishRetraction(ls, forwardingKey(ev), claimed)...)
				fast.endScan(fs)
				full.endScan(ls)
			default:
				name = "refresh"
				for _, key := range fast.keys() {
					a = append(a, fast.refresh(key, claimed)...)
				}
				for _, key := range full.keys() {
					b = append(b, full.refresh(key, claimed)...)
				}
			}
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("seed %d step %d %s:\nshortcut %+v\nfull plan %+v", seed, step, name, a, b)
			}
		}
	}
}

func (c *collector) events() []bgp.RouteEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]bgp.RouteEvent(nil), c.got...)
}

// Refresh re-reads every claim of a group, also when the claim function's
// answers changed without a new epoch: a delegation matcher can depend on
// configuration the demux does not watch. Refresh passes the group's first
// path, which stays unclaimed here, so only a full plan finds the second.
func TestBuiltinDeliveryStateRefreshReplansPlainGroup(t *testing.T) {
	state := newBuiltinDeliveryState(forwardingKey)
	state.vrfs = func(ev bgp.RouteEvent) ([]uint32, bool) {
		return map[string][]uint32{"65000:1": {1}, "65000:2": {2}}[ev.VPN.RD], true
	}
	delegated := ""
	claimed := func(ev bgp.RouteEvent) bool { return ev.VPN.RD == delegated }
	first := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x0013)
	second := vpnEventFrom("192.0.2.1", "65000:2", "10.0.0.0/24", 0x0013)
	assertDeliveryActions(t, state.handle(first, false, claimed), first)
	assertDeliveryActions(t, state.handle(second, false, claimed), second)

	delegated = "65000:2"
	var got []bgp.RouteEvent
	for _, key := range state.keys() {
		got = append(got, state.refresh(key, claimed)...)
	}
	assertDeliveryActions(t, got, withdrawal(second), first)
}

// A delegation matcher can change its answer with no SetDelegation, when the
// configuration it resolves against changes. While one is installed, an event
// of a prefix re-reads the claims of all its paths, so a path the matcher now
// takes leaves the built-in applier at the next event of its prefix.
func TestBuiltinViewRereadsSiblingsWhileDelegationInstalled(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	d.SetClaimRegistry(NewClaimRegistry(reservedForTest))
	d.SetVPNImportResolver(func(r *bgp.VPNRoute) []uint32 {
		return map[string][]uint32{"65000:1": {1}, "65000:2": {2}}[r.RD]
	})
	var mu sync.Mutex
	delegated := ""
	d.SetDelegation("plugin", func(ev bgp.RouteEvent) bool {
		mu.Lock()
		defer mu.Unlock()
		return ev.VPN != nil && ev.VPN.RD == delegated
	})
	got := &collector{}
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	first := vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x0013)
	second := vpnEventFrom("192.0.2.1", "65000:2", "10.0.0.0/24", 0x0013)
	src.emit(first)
	src.emit(second)
	mu.Lock()
	delegated = "65000:2"
	mu.Unlock()
	src.emit(first)
	evs := got.events()
	if len(evs) != 4 || !evs[2].IsWithdraw || evs[2].VPN.RD != "65000:2" || evs[3].IsWithdraw || evs[3].VPN.RD != "65000:1" {
		t.Fatalf("applier got %+v, want both advertises, the withdraw of 65000:2 and the advertise of 65000:1", evs)
	}
}
