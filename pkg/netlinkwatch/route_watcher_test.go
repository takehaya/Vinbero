package netlinkwatch

import (
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type sinkCall struct {
	table  uint32
	prefix netip.Prefix
	added  bool
}

type fakeSink struct {
	calls []sinkCall
}

func (f *fakeSink) OnRoute(table uint32, prefix netip.Prefix, added bool) {
	f.calls = append(f.calls, sinkCall{table: table, prefix: prefix, added: added})
}

func mustIPNet(t *testing.T, cidr string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse %q: %v", cidr, err)
	}
	return n
}

func newRoute(table uint32, proto int, dst *net.IPNet) netlink.Route {
	return netlink.Route{
		Table:    int(table),
		Protocol: netlink.RouteProtocol(proto),
		Dst:      dst,
	}
}

func TestRegisterTableRejectsUnknownProtocol(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	if err := w.RegisterTable(100, []string{"bgp"}); err == nil {
		t.Error("registering an unknown redistribute protocol should fail")
	}
}

func TestRegisterTableRejectsEmpty(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	if err := w.RegisterTable(100, nil); err == nil {
		t.Error("registering an empty redistribute list should fail")
	}
}

func TestHandleRouteForwardsConnectedV4(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "10.0.0.0/24")),
	})
	if len(sink.calls) != 1 {
		t.Fatalf("want 1 forwarded route, got %d", len(sink.calls))
	}
	c := sink.calls[0]
	if c.table != 100 || c.prefix.String() != "10.0.0.0/24" || !c.added {
		t.Errorf("forwarded %+v", c)
	}
}

func TestHandleRouteIgnoresUnwatchedTable(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(200, unix.RTPROT_KERNEL, mustIPNet(t, "10.0.0.0/24")),
	})
	if len(sink.calls) != 0 {
		t.Errorf("a route in an unwatched table must be dropped, got %d", len(sink.calls))
	}
}

// TestHandleRouteDropsBGPProtocol is the loop-prevention guard: a route
// Vinbero itself installed (RTPROT_BGP) must never be redistributed back out,
// even when "connected"/"static" are registered. The allowlist excludes it.
func TestHandleRouteDropsBGPProtocol(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected", "static"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_BGP, mustIPNet(t, "10.0.0.0/24")),
	})
	if len(sink.calls) != 0 {
		t.Errorf("a BGP-protocol route must not be redistributed (loop), got %d", len(sink.calls))
	}
}

func TestHandleRouteIgnoresNilDst(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_KERNEL, nil),
	})
	if len(sink.calls) != 0 {
		t.Errorf("a route with no destination must be dropped, got %d", len(sink.calls))
	}
}

// SyncTable of a table that was never registered returns an error, so a caller
// (the runtime AddVRF replay) learns the table is not being watched instead of
// silently listing nothing.
func TestSyncTableUnregisteredReturnsError(t *testing.T) {
	w := NewRouteWatcher(&fakeSink{}, zap.NewNop())
	if err := w.SyncTable(100); err == nil {
		t.Error("SyncTable of an unregistered table should return an error")
	}
}

func TestHandleRouteDelMapsToWithdraw(t *testing.T) {
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	route := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "2001:db8::/64"))
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: route})
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: route})
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	if len(sink.calls) != 2 {
		t.Fatalf("want 2 forwarded routes, got %+v", sink.calls)
	}
	c := sink.calls[1]
	if c.added {
		t.Errorf("RTM_DELROUTE of the last route must map to added=false, got %+v", c)
	}
	if c.prefix.String() != "2001:db8::/64" {
		t.Errorf("prefix = %q", c.prefix.String())
	}
}

// An RTM_DELROUTE removes a prefix only when the table holds no
// redistributed route for it: another route of a protocol the table does not
// redistribute does not keep it. A prefix that is kept, by another route or
// by the removed route itself while the kernel still lists it, has the links
// of the removed route pruned again later. A prefix is removed only when two
// listings miss it. A listing that fails keeps the prefix and returns the
// error for a resync.
func TestRemovedRouteIsRecheckedAgainstTheTable(t *testing.T) {
	dst := mustIPNet(t, "10.0.0.0/24")
	route := func(proto, metric int) netlink.Route {
		r := newRoute(100, proto, dst)
		r.Priority, r.LinkIndex, r.Gw = metric, 7, net.IPv4(192, 0, 2, 1)
		return r
	}
	deleted := route(unix.RTPROT_STATIC, 100)
	twoListings, oneListing := []int{unix.AF_INET, unix.AF_UNSPEC}, []int{unix.AF_INET}
	cases := []struct {
		name     string
		left     []netlink.Route
		readd    bool
		listErr  error
		removed  bool
		listings []int
	}{
		{name: "another static route left", left: []netlink.Route{route(unix.RTPROT_STATIC, 200)}, listings: oneListing},
		{name: "only a boot route left", left: []netlink.Route{route(unix.RTPROT_BOOT, 200)}, removed: true, listings: twoListings},
		{name: "nothing left", removed: true, listings: twoListings},
		{name: "the removed route still listed", left: []netlink.Route{deleted}, listings: oneListing},
		{name: "the removed route added again", left: []netlink.Route{deleted}, readd: true, listings: oneListing},
		{name: "listing fails", listErr: unix.EINTR, listings: oneListing},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			w.settleDelay = time.Hour
			t.Cleanup(w.Stop)
			var families []int
			w.routeListFamily = func(family int, _ uint32) ([]netlink.Route, error) {
				families = append(families, family)
				return tc.left, tc.listErr
			}
			if err := w.RegisterTable(100, []string{"static"}); err != nil {
				t.Fatal(err)
			}
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: deleted})
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: deleted})
			if tc.readd {
				w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: deleted})
			}
			for _, c := range sink.calls {
				if !c.added {
					t.Fatalf("a removal was delivered before the table was read: %+v", sink.calls)
				}
			}
			before := len(sink.calls)
			err := w.recheckRemoved()
			if (err != nil) != (tc.listErr != nil) {
				t.Fatalf("recheckRemoved = %v, want the listing's error %v", err, tc.listErr)
			}
			// A prefix the table still holds is delivered again as added,
			// as every route event was before, so the exporter reviews
			// it (a plugin's SID); a failed read delivers nothing.
			kept := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.0.0.0/24"), added: true}
			if got := sink.calls[before:]; !tc.removed && tc.listErr == nil && !slices.Equal(got, []sinkCall{kept}) {
				t.Errorf("recheck delivered %+v, want the kept prefix again as added", got)
			} else if tc.listErr != nil && len(got) != 0 {
				t.Errorf("a failed recheck delivered %+v", got)
			}
			if !slices.Equal(families, tc.listings) {
				t.Errorf("listed families %v, want %v", families, tc.listings)
			}
			last := sink.calls[len(sink.calls)-1]
			holds := w.Holds(100, netip.MustParsePrefix("10.0.0.0/24"))
			if last.added == tc.removed || holds == tc.removed {
				t.Fatalf("calls %+v, holds %v; want removed=%v", sink.calls, holds, tc.removed)
			}
			w.pendingMu.Lock()
			later := maps.Clone(w.settleArmed.links)
			w.pendingMu.Unlock()
			wantLater := map[int]struct{}{}
			if !tc.removed && tc.listErr == nil {
				wantLater[7] = struct{}{}
			}
			if !maps.Equal(later, wantLater) {
				t.Errorf("links pruned later %v, want %v", later, wantLater)
			}
		})
	}
}

// The recheck after an RTM_DELROUTE removes only the prefixes the removal
// named: another prefix the listing misses has events of its own still on
// their way.
func TestRecheckRemovesOnlyTheRemovedPrefixes(t *testing.T) {
	a, b := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24")), newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.1.0/24"))
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: a})
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: b})
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: a})
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	if w.Holds(100, netip.MustParsePrefix("10.0.0.0/24")) || !w.Holds(100, netip.MustParsePrefix("10.0.1.0/24")) {
		t.Fatalf("recheck of 10.0.0.0/24 delivered %+v; want only its removal", sink.calls)
	}
}

// The removals of one recheck are delivered in the order in which the
// prefixes lost their last route, so a prefix max_prefixes held back that
// went first does not take the place another one frees.
func TestRecheckRemovesInTheOrderOfTheEvents(t *testing.T) {
	var routes []netlink.Route
	for i := range 32 {
		routes = append(routes, newRoute(100, unix.RTPROT_STATIC, &net.IPNet{IP: net.IPv4(10, 0, byte(i), 0), Mask: net.CIDRMask(24, 32)}))
	}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
	}
	var want []netip.Prefix
	// The first prefix loses a route first and its last route last.
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: routes[0]})
	for i := len(routes) - 1; i >= 0; i-- {
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: routes[i]})
		p, _ := netip.ParsePrefix(routes[i].Dst.String())
		want = append(want, p)
	}
	n := len(sink.calls)
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	var got []netip.Prefix
	for _, c := range sink.calls[n:] {
		got = append(got, c.prefix)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("removals delivered in the order %v, want the events' %v", got, want)
	}
}

// A prefix missing from one listing of a table is removed only when a
// second listing misses it too: a dump of a table that changes while it is
// read can skip a route.
func TestSyncRemovesOnlyWhatTwoListingsMiss(t *testing.T) {
	a, b := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24")), newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.1.0/24"))
	listings := [][]netlink.Route{{a, b}, {a}, {a, b}, {a}, {a}}
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		l := listings[0]
		listings = listings[1:]
		return l, nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.resync(); err != nil { // {a, b}
		t.Fatal(err)
	}
	if err := w.pruneGone(); err != nil { // {a}, then {a, b}: b skipped once
		t.Fatal(err)
	}
	if !w.Holds(100, netip.MustParsePrefix("10.0.1.0/24")) {
		t.Fatalf("a prefix one listing skipped was removed: %+v", sink.calls)
	}
	if err := w.pruneGone(); err != nil { // {a}, then {a}
		t.Fatal(err)
	}
	if w.Holds(100, netip.MustParsePrefix("10.0.1.0/24")) {
		t.Fatalf("a prefix two listings missed was kept: %+v", sink.calls)
	}
}

// An RTM_DELROUTE for a prefix an earlier recheck already removed is
// delivered as removed again, as every route event was before the recheck:
// the exporter reviews a plugin's SID on each one.
func TestRecheckDeliversALateRemovalAgain(t *testing.T) {
	low, high := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24")), newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24"))
	low.Priority, high.Priority = 100, 200
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = time.Hour
	t.Cleanup(w.Stop)
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: low})
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: high})
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: low})
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	removed := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.0.0.0/24"), added: false}
	if n := countCalls(sink.calls, removed); n != 1 {
		t.Fatalf("the first recheck delivered %d removals, want 1: %+v", n, sink.calls)
	}
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: high})
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	if n := countCalls(sink.calls, removed); n != 2 {
		t.Fatalf("the late removal was not delivered again: %+v", sink.calls)
	}
}

func countCalls(calls []sinkCall, c sinkCall) int {
	n := 0
	for _, x := range calls {
		if x == c {
			n++
		}
	}
	return n
}

// A one-family dump whose first route does not fit the kernel's first
// buffer ends with no route and no error; the listing that confirms a
// removal reads both families, which fails then, and the prefix is kept.
func TestSyncKeepsAPrefixWhenOnlyTheOneFamilyDumpMissesIt(t *testing.T) {
	a := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24"))
	empty := false
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.routeListFamily = func(family int, _ uint32) ([]netlink.Route, error) {
		switch {
		case !empty:
			return []netlink.Route{a}, nil
		case family == unix.AF_UNSPEC:
			return nil, unix.EMSGSIZE
		default:
			return nil, nil
		}
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.resync(); err != nil {
		t.Fatal(err)
	}
	empty = true
	if err := w.pruneGone(); err == nil {
		t.Fatal("the prune succeeded although its confirming listing failed")
	}
	if !w.Holds(100, netip.MustParsePrefix("10.0.0.0/24")) {
		t.Fatalf("a prefix only the one-family dump missed was removed: %+v", sink.calls)
	}
}

// When a second listing is read, the adds come from it alone: a prefix the
// first listing held and the second does not (its route went, or was
// replaced by one of a protocol not redistributed) is not added, a prefix
// the second listing holds is, and a prefix delivered as added that only the
// first listing missed is kept.
func TestSyncAddsOnlyWhatTheLastListingHolds(t *testing.T) {
	a, b := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.0.0/24")), newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.1.0/24"))
	c := newRoute(100, unix.RTPROT_STATIC, mustIPNet(t, "10.0.2.0/24"))
	for _, tc := range []struct {
		name string
		sync func(w *RouteWatcher) error
	}{
		{"resync", func(w *RouteWatcher) error { return w.resync() }},
		{"periodic", func(w *RouteWatcher) error { w.kickReconcileAll(); return w.pruneGone() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listings := [][]netlink.Route{{a}, {b}, {a, c}}
			sink := &fakeSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
				l := listings[0]
				listings = listings[1:]
				return l, nil
			}
			if err := w.RegisterTable(100, []string{"static"}); err != nil {
				t.Fatal(err)
			}
			if err := w.resync(); err != nil { // {a}
				t.Fatal(err)
			}
			if err := tc.sync(w); err != nil { // {b}, then {a, c}
				t.Fatal(err)
			}
			if len(listings) != 0 {
				t.Fatalf("%d listings left, want the second one read", len(listings))
			}
			if w.Holds(100, netip.MustParsePrefix("10.0.1.0/24")) {
				t.Fatalf("a prefix only the first listing held was added: %+v", sink.calls)
			}
			if !w.Holds(100, netip.MustParsePrefix("10.0.0.0/24")) {
				t.Fatalf("a prefix only the first listing missed was removed: %+v", sink.calls)
			}
			added := sinkCall{table: 100, prefix: netip.MustParsePrefix("10.0.2.0/24"), added: true}
			if !slices.Contains(sink.calls, added) {
				t.Fatalf("a prefix the second listing holds was not added: %+v", sink.calls)
			}
		})
	}
}

// A sink added with AddSink receives route changes alongside the one the
// watcher was built with, and stops once its remove func runs.
func TestAddSinkFansOutAndRemoves(t *testing.T) {
	primary := &fakeSink{}
	w := NewRouteWatcher(primary, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("register table: %v", err)
	}
	extra := &fakeSink{}
	remove := w.AddSink(extra)

	route := newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "192.0.2.0/24"))
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: route})
	if len(primary.calls) != 1 || len(extra.calls) != 1 {
		t.Fatalf("fan-out incomplete: primary=%d extra=%d, want 1 each", len(primary.calls), len(extra.calls))
	}

	remove()
	remove() // idempotent
	w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: route})
	if len(primary.calls) != 2 {
		t.Errorf("primary sink stopped after the extra was removed: got %d, want 2", len(primary.calls))
	}
	if len(extra.calls) != 1 {
		t.Errorf("removed sink still received routes: got %d, want 1", len(extra.calls))
	}
}

// A watcher built with no sink still filters correctly and delivers to sinks
// attached later.
func TestNilPrimarySinkStillDeliversToAddedSink(t *testing.T) {
	w := NewRouteWatcher(nil, zap.NewNop())
	if err := w.RegisterTable(100, []string{"connected"}); err != nil {
		t.Fatalf("register table: %v", err)
	}
	extra := &fakeSink{}
	w.AddSink(extra)

	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_KERNEL, mustIPNet(t, "192.0.2.0/24")),
	})
	if len(extra.calls) != 1 {
		t.Fatalf("added sink received %d routes, want 1", len(extra.calls))
	}
	// The protocol allowlist still applies with no primary sink.
	w.handleRouteUpdate(netlink.RouteUpdate{
		Type:  unix.RTM_NEWROUTE,
		Route: newRoute(100, unix.RTPROT_BGP, mustIPNet(t, "198.51.100.0/24")),
	})
	if len(extra.calls) != 1 {
		t.Errorf("BGP-protocol route leaked to sink: got %d calls, want 1", len(extra.calls))
	}
}

// Rechecking many removals, some of the same prefix, does not take time
// quadratic in their number: a removal burst gathered while the listing gate
// waits can hold a whole table. Quadratic work takes minutes here.
func TestRecheckOfManyRemovalsIsNotQuadratic(t *testing.T) {
	const n = 100000
	sink := &fakeSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	w.settleDelay = 0
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) { return nil, nil }
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	routes := make([]netlink.Route, n)
	for i := range n {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, uint32(10<<24+i<<8))
		routes[i] = newRoute(100, unix.RTPROT_STATIC, &net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)})
		w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: routes[i]})
	}
	start := time.Now()
	for range 2 {
		for _, r := range routes {
			w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r})
		}
	}
	if err := w.recheckRemoved(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("noting and rechecking %d removals took %v", 2*n, took)
	}
	if got := countRemoved(sink.calls); got != n {
		t.Fatalf("delivered %d removals, want %d", got, n)
	}
}

func countRemoved(calls []sinkCall) int {
	n := 0
	for _, c := range calls {
		if !c.added {
			n++
		}
	}
	return n
}
