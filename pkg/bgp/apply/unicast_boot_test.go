package apply

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/fib"
)

// Without graceful restart the applier removes the kernel routes an earlier
// run left before it takes any route; with it they stay for the sweep.
func TestEarlierRunUnicastAtBoot(t *testing.T) {
	p1, p2 := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	for _, m := range []struct {
		name string
		gr   bool
	}{{"without graceful restart", false}, {"with graceful restart", true}} {
		t.Run(m.name, func(t *testing.T) {
			kf := newKernelFib(p1, p2)
			newUnicastApplier(t, kf, m.gr, zap.NewNop())
			for _, p := range []netip.Prefix{p1, p2} {
				if kf.has(p) != m.gr {
					t.Errorf("route %s present after boot = %v, want %v", p, kf.has(p), m.gr)
				}
			}
		})
	}
}

// A route the boot cannot remove is pending: the applier asks for a tracked
// pass once the retry is wired, and the pass removes the route.
func TestEarlierRunUnicastAtBootRetried(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1::/48")
	kf := newKernelFib(p)
	kf.failDeletes = 1
	a := newUnicastApplier(t, kf, false, zap.NewNop())
	if pending, _ := unicastState(a, p); !pending || !kf.has(p) {
		t.Fatalf("after the failed delete: pending %v, route present %v; want both", pending, kf.has(p))
	}
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	if asked != 1 {
		t.Errorf("tracked passes asked for = %d, want 1", asked)
	}
	a.retryPendingUnicast()
	if pending, _ := unicastState(a, p); pending || kf.has(p) {
		t.Errorf("after the retry: pending %v, route present %v; want neither", pending, kf.has(p))
	}
}

// A boot that cannot list the routes logs that and removes none.
func TestEarlierRunUnicastAtBootListFails(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:1::/48")
	f := &cleanupFib{inventory: []fib.Route{{Prefix: p}}, listErr: errors.New("dump interrupted")}
	core, logs := observer.New(zap.ErrorLevel)
	newUnicastApplier(t, f, false, zap.New(core))
	if len(f.deleted) != 0 {
		t.Errorf("deleted %v without a listing", f.deleted)
	}
	if logs.Len() != 1 {
		t.Errorf("errors logged = %v, want one", logs.All())
	}
}
