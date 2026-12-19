package apply

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/fib"
)

// unicastHeld is what the applier records of the unicast prefixes it receives
// and of the kernel routes it writes for them. NewApplier sets it before it
// runs the options; an Applier built without it must not reach the unicast
// paths, ReconcileTracked or CleanupFIB.
//
// paths are the paths BGP announces for each prefix, by the source each came
// from, with their next hop (the zero Addr for a path without one). Every
// peer's path is delivered, and gobgp does not send the others again when one
// is withdrawn, so the prefix has to be forwarded over what is recorded here.
// A prefix without a path is not in it.
//
// installed are the prefixes whose route this run wrote to the kernel and did
// not ask it to remove since, with the next hop last written.
//
// pending are the prefixes whose kernel route may be wrong after a failed
// write: one still to be removed, when the prefix has no path, and
// otherwise one still to be replaced by a path's. The tracked pass
// (ReconcileTracked) writes them again, from paths as they are then.
//
// mu is held across a kernel write and its record, by applyUnicast, the
// tracked pass, the sweep and CleanupFIB, so one that runs off the route
// goroutine (the retry, the restart timer) cannot write a prefix between
// another's write and its record.
type unicastHeld struct {
	mu        sync.Mutex
	paths     map[netip.Prefix]map[bgp.PathSource]netip.Addr
	installed map[netip.Prefix]netip.Addr
	pending   map[netip.Prefix]struct{}
}

func newUnicastHeld() *unicastHeld {
	return &unicastHeld{
		paths:     make(map[netip.Prefix]map[bgp.PathSource]netip.Addr),
		installed: make(map[netip.Prefix]netip.Addr),
		pending:   make(map[netip.Prefix]struct{}),
	}
}

// setPath records src's path for p, in place of the one src sent before.
func (u *unicastHeld) setPath(p netip.Prefix, src bgp.PathSource, nextHop netip.Addr) {
	if u.paths[p] == nil {
		u.paths[p] = make(map[bgp.PathSource]netip.Addr)
	}
	u.paths[p][src] = nextHop
}

// dropPath forgets src's path for p.
func (u *unicastHeld) dropPath(p netip.Prefix, src bgp.PathSource) {
	delete(u.paths[p], src)
	if len(u.paths[p]) == 0 {
		delete(u.paths, p)
	}
}

// nextHops are the next hops of p's paths, each once, in the order they are
// preferred: by peer address, then by ADD-PATH identifier. The order does not
// depend on which path arrived last, so nodes and runs with the same paths
// choose alike. BGP's own preference (LOCAL_PREF, AS path, MED) is not looked
// at: a received unicast route does not carry it.
func (u *unicastHeld) nextHops(p netip.Prefix) []netip.Addr {
	paths := u.paths[p]
	sources := slices.SortedFunc(maps.Keys(paths), func(a, b bgp.PathSource) int {
		return cmp.Or(a.Peer.Compare(b.Peer), cmp.Compare(a.PathID, b.PathID))
	})
	var hops []netip.Addr
	for _, src := range sources {
		if nh := paths[src]; !slices.Contains(hops, nh) {
			hops = append(hops, nh)
		}
	}
	return hops
}

// routed reports whether p's kernel route is already over the next hop p
// prefers and no write of p is pending.
func (u *unicastHeld) routed(p netip.Prefix) bool {
	nh, ok := u.installed[p]
	_, pending := u.pending[p]
	hops := u.nextHops(p)
	return ok && !pending && len(hops) > 0 && hops[0] == nh
}

// writeUnicastLocked makes p's kernel route what its recorded paths ask for:
// one of them, or no route without a path. Callers hold a.unicast.mu.
func (a *Applier) writeUnicastLocked(p netip.Prefix) error {
	if len(a.unicast.paths[p]) == 0 {
		return a.removeUnicastLocked(p)
	}
	return a.installUnicastLocked(p)
}

// removeUnicastLocked removes p's kernel route. When the delete fails, p is
// pending. Delete reports a route that is already gone as removed
// (fib.Injector), so that ends a pending removal too. Callers hold
// a.unicast.mu.
func (a *Applier) removeUnicastLocked(p netip.Prefix) error {
	u := a.unicast
	delete(u.installed, p)
	if err := a.fib.Delete(p); err != nil {
		u.pending[p] = struct{}{}
		return err
	}
	delete(u.pending, p)
	return nil
}

// installUnicastLocked installs p's route over the most preferred next hop the
// kernel takes, which ends what was pending for p. When it takes none, the
// route written before stays and p is pending: removing that route instead
// could leave an announced prefix without one for good. Two prefixes do not
// become pending: one whose paths all have the next hop of that route, and one
// without a route, whose install is tried again by the next event only. One
// that is pending stays so until a write succeeds, since a failed write does
// not tell what the kernel holds. Callers hold a.unicast.mu.
func (a *Applier) installUnicastLocked(p netip.Prefix) error {
	u := a.unicast
	prefix := zap.String("prefix", p.String())
	hops := u.nextHops(p)
	var refused []error
	for _, nh := range hops {
		if err := a.fib.Add(unicastRoute(p, nh)); err != nil {
			refused = append(refused, fmt.Errorf("next hop %s: %w", nh, err))
			continue
		}
		if len(refused) > 0 {
			a.logger.Warn("unicast route installed over a less preferred path",
				prefix, zap.Stringer("nexthop", nh), zap.Error(errors.Join(refused...)))
		}
		delete(u.pending, p)
		u.installed[p] = nh
		return nil
	}
	if nh, ok := u.installed[p]; ok && (len(hops) != 1 || hops[0] != nh) {
		u.pending[p] = struct{}{}
	}
	return errors.Join(refused...)
}

// unicastRoute is the kernel route for p over nextHop, or a connected route
// when nextHop is the zero Addr.
func unicastRoute(p netip.Prefix, nextHop netip.Addr) fib.Route {
	r := fib.Route{Prefix: p}
	if nextHop.IsValid() {
		r.NextHops = []fib.NextHop{{Gw: nextHop}}
	}
	return r
}

// retryPendingUnicast writes each pending prefix again, once, and returns how
// many are still pending. ReconcileTracked calls it, and reports a failure by
// that count rather than by a request for another pass. The lock is taken per
// prefix, so a route event waits for one prefix's writes and not for all of
// them.
func (a *Applier) retryPendingUnicast() int {
	u := a.unicast
	u.mu.Lock()
	prefixes := slices.Collect(maps.Keys(u.pending))
	u.mu.Unlock()
	for _, p := range prefixes {
		a.retryPendingPrefix(p)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.pending)
}

// retryPendingPrefix writes p again, unless a route event did since the
// caller listed p.
func (a *Applier) retryPendingPrefix(p netip.Prefix) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.pending[p]; !ok {
		return
	}
	failed, done := "remove pending unicast route", "pending unicast route removed"
	if len(u.paths[p]) > 0 {
		failed, done = "install pending unicast route", "pending unicast route installed"
	}
	prefix := zap.String("prefix", p.String())
	if err := a.writeUnicastLocked(p); err != nil {
		a.logger.Error(failed, prefix, zap.Error(err))
		return
	}
	a.logger.Info(done, prefix)
}
