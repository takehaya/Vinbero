package netlinkwatch

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// After a pass that took d, the gate lets the next one start spacing*d after
// it ended, and no later than maxListWait after.
func TestListingGateWaitsSpacingTimesTheLastPass(t *testing.T) {
	g := listingGate{spacing: 4}
	defer g.stop()
	t0 := time.Now()
	if !g.ready(t0) {
		t.Fatal("the first pass waited")
	}
	end := t0.Add(10 * time.Millisecond)
	g.ran(t0, end)
	if g.ready(end.Add(39 * time.Millisecond)) {
		t.Fatal("a pass started before four times the last one had passed")
	}
	if g.wake == nil {
		t.Fatal("no timer set for the pass that waits")
	}
	if g.ready(end.Add(41 * time.Millisecond)) {
		t.Fatal("a pass started while the timer of the waiting one was set")
	}
	select {
	case <-g.wake:
	case <-time.After(5 * time.Second):
		t.Fatal("the timer did not fire")
	}
	g.fired()
	if !g.ready(end.Add(41 * time.Millisecond)) {
		t.Fatal("the pass still waited after four times the last one")
	}

	g.ran(end, end.Add(time.Hour))
	if !g.ready(end.Add(time.Hour + maxListWait)) {
		t.Fatalf("a pass waited longer than %v", maxListWait)
	}
}

// Removals that keep coming while each listing of the table takes long are
// listed together, so the listings take at most about a fifth of the time,
// and every removal is still delivered.
func TestRemovalsListTheTableAtMostAShareOfTheTime(t *testing.T) {
	const (
		prefixes = 400
		listCost = 20 * time.Millisecond
		every    = 2 * time.Millisecond
	)
	route := func(i int) netlink.Route {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, uint32(10<<24+i<<8))
		return newRoute(100, unix.RTPROT_STATIC, &net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)})
	}
	var mu sync.Mutex
	table := map[int]netlink.Route{}
	for i := range prefixes {
		table[i] = route(i)
	}
	var busy time.Duration
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	(&fakeLinkSubs{}).install(w)
	w.linkSubscribe = nil
	rsubs := &fakeRouteSubs{}
	w.subscribe = rsubs.subscribe
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		start := time.Now()
		mu.Lock()
		out := make([]netlink.Route, 0, len(table))
		for _, r := range table {
			out = append(out, r)
		}
		mu.Unlock()
		time.Sleep(listCost)
		mu.Lock()
		busy += time.Since(start)
		mu.Unlock()
		return out, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-w.Listed()
	ch, _ := rsubs.last()
	mu.Lock()
	busy = 0
	mu.Unlock()
	start := time.Now()
	for i := range prefixes {
		mu.Lock()
		r := table[i]
		delete(table, i)
		mu.Unlock()
		ch <- netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r}
		time.Sleep(every)
	}
	eventually(t, "every removal", func() bool {
		for i := range prefixes {
			p, _ := netip.ParsePrefix(route(i).Dst.String())
			if w.Holds(100, p) {
				return false
			}
		}
		return true
	})
	wall := time.Since(start)
	mu.Lock()
	share := busy.Seconds() / wall.Seconds()
	mu.Unlock()
	// A fifth, and room for the listing that ran when the last removal
	// came.
	if share > 0.35 {
		t.Fatalf("listings took %.0f%% of %v", 100*share, wall)
	}
}
