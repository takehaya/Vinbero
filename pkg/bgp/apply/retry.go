package apply

import (
	"fmt"
	"sync/atomic"
)

// TrackedWriteError reports writes or removals of state the applier tracks
// that ReconcileTracked, or ReconcileUnicast for Unicast, could not make. The
// state is kept, so another pass retries them; no loc-rib replay is needed.
type TrackedWriteError struct {
	VPN, MUP, EVPN int // VPN prefixes, MUP sessions, EVPN routes, peers and segments
	SRPolicy       int // sr_policy_map entries (SR Policies and earlier-run ids)
	Unicast        int // unicast prefixes whose kernel route is pending (removal or install)
}

// retryRequest is how the applier asks for another pass over state whose write
// failed. The function it calls is set while routes may already arrive, so a
// request from before then is kept for it.
type retryRequest struct {
	f      atomic.Pointer[func()]
	missed atomic.Bool
}

func (r *retryRequest) set(f func()) {
	r.f.Store(&f)
	if r.missed.Swap(false) {
		f()
	}
}

func (r *retryRequest) ask() {
	f := r.f.Load()
	if f == nil {
		// Recorded before the second look, so a set running now sees the
		// record or is seen here. Whoever takes the record asks, so the
		// pass is asked for once.
		r.missed.Store(true)
		if f = r.f.Load(); f == nil || !r.missed.Swap(false) {
			return
		}
	}
	(*f)()
}

// Failed is how many entries are still failing.
func (e *TrackedWriteError) Failed() int { return e.VPN + e.MUP + e.EVPN + e.SRPolicy + e.Unicast }

func (e *TrackedWriteError) Error() string {
	return fmt.Sprintf("writes or removals failed for %d VPN prefixes, %d MUP sessions, %d EVPN entries, %d SR Policy entries and %d unicast routes",
		e.VPN, e.MUP, e.EVPN, e.SRPolicy, e.Unicast)
}
