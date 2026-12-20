package export

import (
	"errors"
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

// A route another VRF with the same RD still advertises is the same BGP
// route, so a failed withdraw of the disabled VRF is not retried over it.
func TestDisabledBuiltinVRFLeavesARouteAnotherVRFAdvertises(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _ := newTestExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.resolver = fakeResolver{ifindex: 11, table: testTable + 1}
	other := testBinding()
	other.VRFName = "vrf2"
	if _, err := e.EnableVRF(other); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	p := netip.MustParsePrefix("10.0.0.0/24")
	e.OnRoute(testTable, p, true)
	e.OnRoute(testTable+1, p, true)
	wf.setFail(true)
	e.DisableVRF("vrf1")
	if got := arms.take(); len(got) != 0 {
		t.Errorf("a retry was armed for a route vrf2 advertises: %v", got)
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
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if got := arms.take(); len(got) != 1 {
		t.Fatalf("retry armed %d times after the refused refill, want once", len(got))
	}
	adv.setAdvErr(nil)
	arms.fire(t)
	if got := prefixesOf(adv.advertisedRoutes()); !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24"}) {
		t.Errorf("advertised %v, want the retry to fill the place with 10.0.1.0/24 only", got)
	}
}
