package apply

import (
	"net/netip"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/fib"
)

// unicastHeld is what the applier records of the kernel routes it writes for
// unicast prefixes. NewApplier sets it before it runs the options; an Applier
// built without it must not reach the unicast paths, ReconcileTracked or
// CleanupFIB.
//
// installed are the prefixes this run installed, kept only under graceful
// restart so the sweep can tell them from the earlier run's (nil otherwise).
//
// pending are the prefixes whose removal failed and whose last kernel write
// since then has not succeeded either, with what is still to be done. A
// pending prefix is not recorded as installed, and it is not forgotten: the tracked pass
// (ReconcileTracked) does it again. It is kept with and without graceful
// restart, since without it nothing else records such a route.
//
// mu is held across a kernel write and its record, by applyUnicast, the
// tracked pass, the sweep and CleanupFIB, so one that runs off the route
// goroutine (the retry, the restart timer) cannot write a prefix between
// another's write and its record.
type unicastHeld struct {
	mu        sync.Mutex
	installed map[netip.Prefix]struct{}
	pending   map[netip.Prefix]pendingUnicast
}

// pendingUnicast is the kernel write a pending prefix still needs: the
// removal of its route when install is nil, the install of that route
// otherwise. A prefix that is announced again while its removal is pending,
// and whose install fails too, needs the install: the kernel may hold the
// very route BGP wants, and BGP does not send an unchanged route again, so
// removing it would leave the prefix without a route for good.
type pendingUnicast struct {
	install *fib.Route
}

func newUnicastHeld() *unicastHeld {
	return &unicastHeld{pending: make(map[netip.Prefix]pendingUnicast)}
}

// removeUnicastLocked removes p's kernel route. When the delete fails, p is
// pending removal. Delete reports a route that is already gone as removed
// (fib.Injector), so that ends a pending removal too. Callers hold
// a.unicast.mu.
func (a *Applier) removeUnicastLocked(p netip.Prefix) error {
	u := a.unicast
	delete(u.installed, p)
	if err := a.fib.Delete(p); err != nil {
		u.pending[p] = pendingUnicast{}
		return err
	}
	delete(u.pending, p)
	return nil
}

// installUnicastLocked installs r, which ends what was pending for its
// prefix. When the install fails, a pending prefix needs r from now on
// instead of its removal. A prefix that is not pending does not become so: a
// failed install is retried only after a failed removal. Callers hold
// a.unicast.mu.
func (a *Applier) installUnicastLocked(r fib.Route) error {
	u := a.unicast
	if err := a.fib.Add(r); err != nil {
		if _, ok := u.pending[r.Prefix]; ok {
			u.pending[r.Prefix] = pendingUnicast{install: &r}
		}
		return err
	}
	delete(u.pending, r.Prefix)
	if u.installed != nil {
		u.installed[r.Prefix] = struct{}{}
	}
	return nil
}

// retryPendingUnicast does what each pending prefix still needs, once each,
// and returns how many are still pending. ReconcileTracked calls it, and
// reports a failure by that count rather than by a request for another pass.
// The lock is taken per prefix, so a route event waits for one kernel write
// and not for all of them.
func (a *Applier) retryPendingUnicast() int {
	u := a.unicast
	u.mu.Lock()
	prefixes := make([]netip.Prefix, 0, len(u.pending))
	for p := range u.pending {
		prefixes = append(prefixes, p)
	}
	u.mu.Unlock()
	for _, p := range prefixes {
		a.retryPendingPrefix(p)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.pending)
}

// retryPendingPrefix does what p still needs, unless a route event did it
// since the caller listed p.
func (a *Applier) retryPendingPrefix(p netip.Prefix) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	todo, ok := u.pending[p]
	if !ok {
		return
	}
	prefix := zap.String("prefix", p.String())
	if todo.install != nil {
		if err := a.installUnicastLocked(*todo.install); err != nil {
			a.logger.Error("install pending unicast route", prefix, zap.Error(err))
			return
		}
		a.logger.Info("pending unicast route installed", prefix)
		return
	}
	if err := a.removeUnicastLocked(p); err != nil {
		a.logger.Error("remove pending unicast route", prefix, zap.Error(err))
		return
	}
	a.logger.Info("pending unicast route removed", prefix)
}
