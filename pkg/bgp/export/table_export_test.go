package export

import (
	"net/netip"
	"slices"
	"testing"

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
	for _, p := range []string{"10.0.0.0/24", "10.0.2.0/24", "10.0.1.0/24"} {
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
