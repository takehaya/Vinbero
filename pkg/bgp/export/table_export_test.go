package export

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func unicastPrefixes(routes []bgp.UnicastRoute) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.Prefix)
	}
	return out
}

// When a route leaves a built-in VRF at its max_prefixes cap, a prefix the
// cap held back takes the place, the smallest first.
func TestBuiltinVRFFillsThePlaceAWithdrawFrees(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	b := testBinding()
	b.MaxPrefixes = 1
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for _, p := range []string{"10.0.0.0/24", "10.0.5.0/24", "10.0.4.0/24", "10.0.3.0/24", "10.0.2.0/24", "10.0.1.0/24"} {
		e.OnRoute(testTable, netip.MustParsePrefix(p), true)
	}
	if got := prefixesOf(adv.advertisedRoutes()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("advertised %v, want the first prefix only", got)
	}
	// A held-back prefix that leaves frees nothing.
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.2.0/24"), false)
	if len(adv.withdrawnKeys()) != 0 || len(adv.advertisedRoutes()) != 1 {
		t.Fatalf("a held-back prefix leaving changed the routes: advertised %v withdrawn %v",
			prefixesOf(adv.advertisedRoutes()), keysOf(adv.withdrawnKeys()))
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("withdrawn %v, want the route that left", got)
	}
	if got := prefixesOf(adv.advertisedRoutes()); !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24"}) {
		t.Errorf("advertised %v, want the held-back 10.0.1.0/24 to take the freed place", got)
	}
}

// The underlay's max_prefixes cap is refilled the same way.
func TestUnderlayFillsThePlaceAWithdrawFrees(t *testing.T) {
	adv := &fakeAdvertiser{}
	e := New(adv, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(),
		fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1",
		UnderlayConfig{Redistribute: []string{"connected"}, MaxPrefixes: 1}, zap.NewNop())
	e.underlay = newUnderlayState()
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:1::/64"), true)
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:2::/64"), true)
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:1::/64"), false)
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"2001:db8:1::/64"}) {
		t.Fatalf("withdrawn %v, want the prefix that left", got)
	}
	if got := unicastPrefixes(adv.unicast); !slices.Equal(got, []string{"2001:db8:1::/64", "2001:db8:2::/64"}) {
		t.Errorf("advertised %v, want the held-back 2001:db8:2::/64 to take the freed place", got)
	}
}

// A VRF-local prefix the advertiser refused (another producer holds the
// route, or the session failed the call) is advertised by the retry timer
// once the advertiser accepts it, without a new route event or bind.
func TestBuiltinVRFRetriesARefusedAdvertise(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	adv.setAdvErr(errors.New("already advertised by another producer"))
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	if len(adv.advertisedRoutes()) != 0 {
		t.Fatalf("a refused advertise was recorded: %v", prefixesOf(adv.advertisedRoutes()))
	}
	if got := arms.take(); !slices.Equal(got, []time.Duration{claimedRetryInterval}) {
		t.Fatalf("retry delays %v, want one arm of %v", got, claimedRetryInterval)
	}
	// Still refused: the retry arms again with a longer delay.
	arms.fire(t)
	if got := arms.take(); !slices.Equal(got, []time.Duration{2 * claimedRetryInterval}) {
		t.Fatalf("retry delays %v, want one arm of %v", got, 2*claimedRetryInterval)
	}
	adv.setAdvErr(nil)
	arms.fire(t)
	if got := prefixesOf(adv.advertisedRoutes()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Fatalf("advertised %v after the retry, want the refused prefix", got)
	}
	if got := arms.take(); len(got) != 0 {
		t.Errorf("the retry armed again with nothing left: %v", got)
	}
	// The route is recorded: removing it withdraws it.
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("withdrawn %v, want the retried route", got)
	}
}

// A prefix refused while it was in the table but gone before the retry is
// not advertised by it.
func TestBuiltinVRFRetryForgetsAPrefixThatLeft(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	adv.setAdvErr(errors.New("refused"))
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	adv.setAdvErr(nil)
	arms.fire(t)
	if got := adv.advertisedRoutes(); len(got) != 0 {
		t.Errorf("advertised %v, want nothing: the prefix left the table", prefixesOf(got))
	}
}

// A VRF-local route whose withdraw failed when it left the table is
// withdrawn by the retry timer.
func TestBuiltinVRFRetriesAFailedWithdraw(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	wf.setFail(true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if len(adv.withdrawnKeys()) != 0 {
		t.Fatalf("the failing withdraw was recorded: %v", keysOf(adv.withdrawnKeys()))
	}
	wf.setFail(false)
	arms.fire(t)
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("withdrawn %v, want the retry to withdraw the route that left", got)
	}
}

// An underlay prefix the advertiser refused is advertised by the retry
// timer.
func TestUnderlayRetriesARefusedAdvertise(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	e.underlay = newUnderlayState()
	adv.setAdvErr(errors.New("refused"))
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:1::/64"), true)
	if len(adv.unicast) != 0 {
		t.Fatalf("a refused advertise was recorded: %v", unicastPrefixes(adv.unicast))
	}
	adv.setAdvErr(nil)
	arms.fire(t)
	if got := unicastPrefixes(adv.unicast); !slices.Equal(got, []string{"2001:db8:1::/64"}) {
		t.Errorf("advertised %v after the retry, want the refused prefix", got)
	}
}

// A route whose withdraw failed when its VRF was disabled is withdrawn by the
// retry timer: the VRF, and the state that named the route, are gone.
func TestDisabledBuiltinVRFRetriesAFailedWithdraw(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	wf.setFail(true)
	e.DisableVRF("vrf1")
	if got := arms.take(); len(got) != 1 {
		t.Fatalf("retry armed %d times by the failed withdraw, want once", len(got))
	}
	// The route names no plugin's SID, so it holds back no SID removal.
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Errorf("a built-in VRF's pending withdraw failed the claimed VRFs' reconcile: %v", err)
	}
	wf.setFail(false)
	arms.fire(t)
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"10.0.0.0/24"}) {
		t.Errorf("withdrawn %v, want the retry to withdraw the disabled VRF's route", got)
	}
}

// A route the watcher checked under a registration that a re-bind replaced
// before the exporter got it is dropped: the new binding may not redistribute
// its protocol, and would never hear of its removal.
func TestWatcherSinkDropsARouteOfAReplacedRegistration(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if err := e.watcher.RegisterTable(testTable, []string{"connected"}); err != nil {
		t.Fatal(err)
	}
	watcherSink{e}.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	if got := adv.advertisedRoutes(); len(got) != 0 {
		t.Errorf("advertised %v, want nothing the current registration did not deliver", prefixesOf(got))
	}
}

// A refill the advertiser refuses stops there, so a failing session is not
// tried once per waiting prefix, and the retry timer fills the place.
func TestBuiltinVRFRetriesARefusedRefill(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	b := testBinding()
	b.MaxPrefixes = 1
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for _, p := range []string{"10.0.0.0/24", "10.0.2.0/24", "10.0.1.0/24"} {
		e.OnRoute(testTable, netip.MustParsePrefix(p), true)
	}
	adv.setAdvErr(errors.New("refused"))
	before := adv.attempted()
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if got := adv.attempted() - before; got != 1 {
		t.Errorf("the refused refill tried %d prefixes, want to stop at the first", got)
	}
	adv.setAdvErr(nil)
	arms.fire(t)
	if got := prefixesOf(adv.advertisedRoutes()); !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24"}) {
		t.Errorf("advertised %v, want the retry to fill the place with 10.0.1.0/24 only", got)
	}
}

// A refill whose waiting entries are passed over (a MAC that aged with the
// one withdrawn) walks them in order, without a walk of waiting for each.
func TestRefillWaitingInOrder(t *testing.T) {
	const n = 2000
	compares := 0
	waiting := newWaitingSet(func(a, b int) int { compares++; return a - b })
	for i := range n {
		waiting.add(i)
	}
	var handed []int
	passOver := func(k int) bool { handed = append(handed, k); return false }
	if refillWaiting(waiting, func() bool { return true }, passOver) {
		t.Fatal("refillWaiting reported a failure")
	}
	if len(handed) != n || !slices.IsSorted(handed) || waiting.Len() != 0 {
		t.Fatalf("handed %d entries (sorted %v), %d left waiting; want all %d in order", len(handed), slices.IsSorted(handed), waiting.Len(), n)
	}
	if compares > 40*n {
		t.Errorf("%d comparisons for %d entries passed over; want no walk of waiting per entry", compares, n)
	}

	// One freed place takes the smallest entry without scanning the rest.
	for i := range n {
		waiting.add(i)
	}
	compares, handed = 0, nil
	places := 1
	take := func(k int) bool { handed = append(handed, k); places--; return false }
	refillWaiting(waiting, func() bool { return places > 0 }, take)
	if !slices.Equal(handed, []int{0}) || compares > 32 {
		t.Errorf("handed %v with %d comparisons; want [0] in at most 32 comparisons", handed, compares)
	}
}

// Repeated announcements must not queue a key twice. A key may leave
// before its turn, including after another removal has moved it.
func TestRefillWaitingAfterRemovals(t *testing.T) {
	waiting := newWaitingSet(func(a, b int) int { return a - b })
	for _, k := range []int{5, 4, 3, 2, 1, 4, 1} {
		waiting.add(k)
	}
	waiting.remove(2)
	waiting.remove(2)
	var got []int
	refillWaiting(waiting, func() bool { return true }, func(k int) bool {
		got = append(got, k)
		if k == 1 {
			waiting.remove(4)
		}
		return false
	})
	if !slices.Equal(got, []int{1, 3, 5}) {
		t.Fatalf("refilled %v, want [1 3 5]", got)
	}
}

// Time one withdrawal and its replacement. Add a new largest prefix off
// the clock so each withdrawal starts with the same number waiting.
func BenchmarkUnderlayWithdrawAtLimit(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		b.Run(fmt.Sprintf("waiting=%d", n), func(b *testing.B) {
			adv := &fakeAdvertiser{}
			e := New(adv, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(),
				fakeResolver{}, "2001:db8:ff::1", UnderlayConfig{MaxPrefixes: 1}, zap.NewNop())
			e.underlay = newUnderlayState()
			first := netip.MustParseAddr("2001:db8::1")
			last := first
			e.OnRoute(unix.RT_TABLE_MAIN, netip.PrefixFrom(first, 128), true)
			for range n {
				last = last.Next()
				e.OnRoute(unix.RT_TABLE_MAIN, netip.PrefixFrom(last, 128), true)
			}
			for b.Loop() {
				e.OnRoute(unix.RT_TABLE_MAIN, netip.PrefixFrom(first, 128), false)
				b.StopTimer()
				first = first.Next()
				if len(adv.withdrawn) != 1 || len(adv.unicast) != 2 || adv.unicast[1].Prefix != first.String()+"/128" {
					b.Fatal("withdrawal did not admit the next prefix")
				}
				adv.withdrawn = adv.withdrawn[:0]
				adv.unicast = adv.unicast[:1]
				last = last.Next()
				e.OnRoute(unix.RT_TABLE_MAIN, netip.PrefixFrom(last, 128), true)
				b.StartTimer()
			}
		})
	}
}
