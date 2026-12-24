package netlinkwatch

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// The tests of this file measure what a removal costs on a large table and
// log the numbers. They run only with VINBERO_ROUTE_SCALE set, as root: they
// add up to 100,000 routes to a network namespace of their own and take about
// a minute. VINBERO_ROUTE_SCALE_SIZES (comma-separated) and
// VINBERO_ROUTE_SCALE_RATE_ROUTES change the table sizes. Run them on at most
// two cores, for example:
//
//	go test -c ./pkg/netlinkwatch && sudo env VINBERO_ROUTE_SCALE=1 GOMAXPROCS=2 \
//	    taskset -c 0,1 ./netlinkwatch.test -test.run _Scale -test.v

func scaleTest(t *testing.T) {
	t.Helper()
	scaleOptIn(t)
	inTestNetns(t)
}

// scaleOptIn skips the test unless VINBERO_ROUTE_SCALE is set; the other
// variables are read only then.
func scaleOptIn(t *testing.T) {
	t.Helper()
	if os.Getenv("VINBERO_ROUTE_SCALE") == "" {
		t.Skip("set VINBERO_ROUTE_SCALE=1 to measure the cost of a removal on a large table")
	}
}

// scalePrefix is the i-th /24 from 10.0.0.0.
func scalePrefix(i int) *net.IPNet {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, uint32(10<<24+i<<8))
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(24, 32)}
}

// scaleTable adds n static routes of /24 prefixes to table 100 through a
// dummy port and returns the port's index.
func scaleTable(t *testing.T, n int) int {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "rtscale0"}}); err != nil {
		t.Fatal(err)
	}
	l, err := netlink.LinkByName("rtscale0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	oif := l.Attrs().Index
	for i := range n {
		if err := netlink.RouteAdd(&netlink.Route{Table: 100, Dst: scalePrefix(i), LinkIndex: oif, Protocol: unix.RTPROT_STATIC}); err != nil {
			t.Fatalf("RouteAdd %d: %v", i, err)
		}
	}
	return oif
}

func loadAvg() string {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return "?"
	}
	return string(b[:len(b)-1])
}

func cpuTime() time.Duration {
	var ru unix.Rusage
	_ = unix.Getrusage(unix.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

type countSink struct{ removed, added atomic.Int64 }

func (s *countSink) OnRoute(_ uint32, _ netip.Prefix, added bool) {
	if added {
		s.added.Add(1)
	} else {
		s.removed.Add(1)
	}
}

// One removal of a route whose prefix has no other route: the time and the
// allocations of the recheck it starts, by table size.
func TestRouteRemovalCostByTableSize_Scale(t *testing.T) {
	scaleOptIn(t)
	for _, n := range scaleSizes(t) {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			scaleTest(t)
			oif := scaleTable(t, n)
			sink := &countSink{}
			w := NewRouteWatcher(sink, zap.NewNop())
			w.settleDelay = 0
			if err := w.RegisterTable(100, []string{"static"}); err != nil {
				t.Fatal(err)
			}
			var dumps atomic.Int64
			each := w.routeEach
			w.routeEach = func(family int, table uint32, fn func(*netlink.Route)) error {
				dumps.Add(1)
				return each(family, table, fn)
			}
			if err := w.resync(); err != nil {
				t.Fatal(err)
			}
			if got := sink.added.Load(); got != int64(n) {
				t.Fatalf("the resync delivered %d prefixes, want %d", got, n)
			}
			const reps = 20
			var took []time.Duration
			var ms0, ms1 runtime.MemStats
			var allocs, bytes uint64
			load := loadAvg()
			dumps.Store(0)
			for i := range reps {
				r := netlink.Route{Table: 100, Dst: scalePrefix(i * (n / reps)), LinkIndex: oif, Protocol: unix.RTPROT_STATIC}
				if err := netlink.RouteDel(&r); err != nil {
					t.Fatal(err)
				}
				runtime.ReadMemStats(&ms0)
				start := time.Now()
				w.handleRouteUpdate(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r})
				if err := w.recheckRemoved(); err != nil {
					t.Fatal(err)
				}
				took = append(took, time.Since(start))
				runtime.ReadMemStats(&ms1)
				allocs += ms1.Mallocs - ms0.Mallocs
				bytes += ms1.TotalAlloc - ms0.TotalAlloc
			}
			if got := sink.removed.Load(); got != reps {
				t.Fatalf("removed %d prefixes, want %d", got, reps)
			}
			slices.Sort(took)
			t.Logf("routes=%d removals=%d median=%v max=%v dumps/removal=%.1f allocs/removal=%d bytes/removal=%d load=%q",
				n, reps, took[reps/2], took[reps-1], float64(dumps.Load())/reps, allocs/reps, bytes/reps, load)
		})
	}
}

func scaleSizes(t *testing.T) []int {
	s := os.Getenv("VINBERO_ROUTE_SCALE_SIZES")
	if s == "" {
		return []int{1000, 10000, 100000}
	}
	var out []int
	for f := range strings.SplitSeq(s, ",") {
		// At least one route per removal measured, so each removes a
		// prefix of its own.
		n, err := strconv.Atoi(f)
		if err != nil || n < 20 {
			t.Fatalf("VINBERO_ROUTE_SCALE_SIZES=%q: want numbers of routes of at least 20", s)
		}
		out = append(out, n)
	}
	return out
}

// Single removals at a steady rate on a table of 100,000 routes, through a
// started watcher: how far behind the removals reach the sink, how much CPU
// the process uses, and whether the route subscription overflows.
func TestRouteRemovalRateOnALargeTable_Scale(t *testing.T) {
	scaleOptIn(t)
	n := 100000
	if s := os.Getenv("VINBERO_ROUTE_SCALE_RATE_ROUTES"); s != "" {
		var err error
		// Each removal deletes route i*97 % n, a route of its own while
		// n is at least the 200 removals and 97 does not divide it.
		if n, err = strconv.Atoi(s); err != nil || n < 200 || n%97 == 0 {
			t.Fatalf("VINBERO_ROUTE_SCALE_RATE_ROUTES=%q: want a number of routes of at least 200 that 97 does not divide", s)
		}
	}
	for _, rate := range []int{1, 10} {
		t.Run(fmt.Sprintf("%d_per_s", rate), func(t *testing.T) {
			scaleTest(t)
			oif := scaleTable(t, n)
			sink := &timedSink{added: map[netip.Prefix]bool{}, removedAt: map[netip.Prefix]time.Time{}}
			w := NewRouteWatcher(sink, zap.NewNop())
			// inFlight counts the dumps running, lastDump is when the last
			// one ended.
			var dumps, dumpTime, inFlight, lastDump atomic.Int64
			// The library calls ErrorCallback from a goroutine of its own,
			// which can outlive the test: it only records.
			var errMu sync.Mutex
			var subErrs []string
			each := w.routeEach
			w.routeEach = func(family int, table uint32, fn func(*netlink.Route)) error {
				inFlight.Add(1)
				start := time.Now()
				defer func() {
					dumps.Add(1)
					dumpTime.Add(int64(time.Since(start)))
					lastDump.Store(time.Now().UnixNano())
					inFlight.Add(-1)
				}()
				return each(family, table, fn)
			}
			sub := w.subscribe
			w.subscribe = func(ch chan<- netlink.RouteUpdate, done <-chan struct{}, o netlink.RouteSubscribeOptions) error {
				cb := o.ErrorCallback
				o.ErrorCallback = func(err error) {
					errMu.Lock()
					subErrs = append(subErrs, err.Error())
					errMu.Unlock()
					cb(err)
				}
				return sub(ch, done, o)
			}
			var pruned atomic.Bool
			w.onPruneDone = func() { pruned.Store(true) }
			if err := w.RegisterTable(100, []string{"static"}); err != nil {
				t.Fatal(err)
			}
			if err := w.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(w.Stop)
			<-w.Listed()
			// The prunes the subscriptions start with, and their second
			// ones, which the gate can put off by up to maxListWait:
			// measure once one has run, no dump is running and none has
			// ended for longer than that.
			quiet := func() bool {
				return pruned.Load() && inFlight.Load() == 0 &&
					time.Since(time.Unix(0, lastDump.Load())) > maxListWait+2*time.Second
			}
			for deadline := time.Now().Add(2 * time.Minute); !quiet(); time.Sleep(100 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the prunes the subscriptions start with did not end")
				}
			}
			if added, removed := sink.addedCount(), sink.count(); added != n || removed != 0 {
				t.Fatalf("before the removals: %d of %d prefixes advertised, %d withdrawn", added, n, removed)
			}
			for i := range n {
				if p, _ := netip.ParsePrefix(scalePrefix(i).String()); !sink.wasAdded(p) {
					t.Fatalf("before the removals: %v not advertised", p)
				}
			}
			dumps.Store(0)
			dumpTime.Store(0)
			errMu.Lock()
			startErrs := subErrs
			subErrs = nil
			errMu.Unlock()
			load := loadAvg()
			cpu0, wall0 := cpuTime(), time.Now()
			deletedAt := map[netip.Prefix]time.Time{}
			const dur = 20 * time.Second
			tick := time.NewTicker(time.Second / time.Duration(rate))
			for i := 0; time.Since(wall0) < dur; i++ {
				<-tick.C
				dst := scalePrefix(i * 97 % n)
				p, _ := netip.ParsePrefix(dst.String())
				deletedAt[p] = time.Now()
				if err := netlink.RouteDel(&netlink.Route{Table: 100, Dst: dst, LinkIndex: oif, Protocol: unix.RTPROT_STATIC}); err != nil {
					t.Fatal(err)
				}
			}
			tick.Stop()
			sendEnd := time.Now()
			for deadline := time.Now().Add(5 * time.Minute); !sink.all(deletedAt); time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("%d of %d removals reached the sink", sink.count(), len(deletedAt))
				}
			}
			cpu := cpuTime() - cpu0
			wall := time.Since(wall0)
			drained := time.Since(sendEnd)
			nDumps, inDumps := dumps.Load(), time.Duration(dumpTime.Load())
			errMu.Lock()
			errs := slices.Clone(subErrs)
			errMu.Unlock()
			// Stop ends the pass that delivered the last removal, so a
			// withdrawal it makes after that one is counted below.
			w.Stop()
			if extra := sink.count() - len(deletedAt); extra != 0 {
				t.Errorf("%d prefixes removed that were not deleted", extra)
			}
			var lags []time.Duration
			for p, at := range deletedAt {
				// The sink keeps the first removal of each prefix, so a
				// withdrawal before the route was deleted shows here.
				lag := sink.at(p).Sub(at)
				if lag < 0 {
					t.Errorf("%v withdrawn %v before its route was deleted", p, -lag)
				}
				lags = append(lags, lag)
			}
			slices.Sort(lags)
			t.Logf("routes=%d rate=%d/s removals=%d lag median=%v p90=%v max=%v drained %v after the last; cpu=%.2f cores over %v; dumps=%d (%.0f%% of wall time); subscription errors=%q (%q before); load=%q",
				n, rate, len(lags), lags[len(lags)/2], lags[len(lags)*9/10], lags[len(lags)-1], drained.Round(time.Millisecond),
				cpu.Seconds()/wall.Seconds(), wall.Round(time.Millisecond), nDumps, 100*inDumps.Seconds()/wall.Seconds(), errs, startErrs, load)
		})
	}
}

type timedSink struct {
	mu        sync.Mutex
	added     map[netip.Prefix]bool
	removedAt map[netip.Prefix]time.Time
}

func (s *timedSink) OnRoute(_ uint32, p netip.Prefix, added bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if added {
		s.added[p] = true
		return
	}
	if _, ok := s.removedAt[p]; !ok {
		s.removedAt[p] = time.Now()
	}
}

func (s *timedSink) wasAdded(p netip.Prefix) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.added[p]
}

func (s *timedSink) addedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.added)
}

func (s *timedSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.removedAt)
}

// all reports whether every prefix of want was removed.
func (s *timedSink) all(want map[netip.Prefix]time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := range want {
		if _, ok := s.removedAt[p]; !ok {
			return false
		}
	}
	return true
}

func (s *timedSink) at(p netip.Prefix) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removedAt[p]
}
