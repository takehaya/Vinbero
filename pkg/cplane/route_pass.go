package cplane

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// The worker schedules an owner. A rate limit only answers whether a
// particular BGP operation can be attempted yet. It never selects work.
type routeDelay struct {
	next     time.Time
	delay    time.Duration
	withdraw bool
	err      error
	route    string // declaration tried last. Another can win the same key.
}

func (p *PluginOps) stopWatchingLocked() {
	for _, cancel := range p.unwatch {
		cancel()
	}
	p.unwatch = nil
}

func (p *PluginOps) failedRouteLocked(k, route string, withdraw bool, err error) {
	if errors.Is(err, ErrLeaseHeld) && !withdraw && p.advertise.leases != nil {
		delete(p.delays, k)
		p.unwatch = append(p.unwatch, p.advertise.leases.WatchRelease(LeaseAdvertise, k, p.owner, &p.releases, p.routeWake))
		return
	}

	f := p.delays[k]
	f.delay = nextBackoff(f.delay)
	f.next = time.Now().Add(f.delay)
	f.err, f.withdraw, f.route = err, withdraw, route
	p.keepDelayLocked(k, f)
}

func nextBackoff(previous time.Duration) time.Duration {
	return min(time.Minute, max(time.Second, 2*previous))
}

func (p *PluginOps) scheduleLocked(incomplete bool) {
	var next int64
	if incomplete {
		p.backoff = nextBackoff(p.backoff)
		next = time.Now().Add(p.backoff).UnixNano()
		now := time.Now()
		for _, d := range p.delays {
			if d.next.After(now) {
				next = min(next, d.next.UnixNano())
			}
		}
	} else {
		p.backoff = 0
	}
	p.edits.retry(next)
}

// A new registration has to enforce its scope immediately. Worker
// retries and SID releases obey the withdrawal deadline. Return the
// IDs still live so a move cannot create a second path.
func (p *PluginOps) withdrawRoutesLocked(ctx context.Context, keys []string, mode routeCheck) (int, map[string]bool, error) {
	stuck := map[string]bool{}
	sort.Strings(keys)
	var errs []error
	n := 0
	for _, key := range keys {
		r, ok := p.advertise.liveRoute(p.owner, key)
		if !ok {
			continue
		}
		d := p.delays[key]
		err := d.err
		if mode == checkLiveScope || !d.withdraw || p.routeWake == nil || !time.Now().Before(d.next) {
			err = p.advertise.withdrawOne(ctx, p.owner, key, r)
			if err == nil {
				delete(p.delays, key)
				n++
				continue
			}
			p.failedRouteLocked(key, r.id(), true, err)
		}
		stuck[r.id()] = true
		errs = append(errs, err)
	}
	return n, stuck, joinBounded(errs)
}

// The same route already accepted by the encoder needs no second
// encoding. This comparison includes host-derived attributes.
func sameRoute(a, b AdvertisedRoute) bool {
	return a.Family == b.Family && a.Prefix == b.Prefix && a.VRF == b.VRF && a.RD == b.RD &&
		a.SRv6SID == b.SRv6SID && a.SIDStructure == b.SIDStructure && a.NextHop == b.NextHop &&
		a.EndpointBehavior == b.EndpointBehavior && a.OpaqueRouteKey == b.OpaqueRouteKey &&
		slices.Equal(a.RouteTargets, b.RouteTargets) && slices.Equal(a.LargeCommunities, b.LargeCommunities) &&
		bytes.Equal(a.OpaqueNLRI, b.OpaqueNLRI) && slices.EqualFunc(a.PrefixSIDSubSubTLVs, b.PrefixSIDSubSubTLVs, func(x, y bgp.PrefixSIDSubSubTLV) bool { return x.Type == y.Type && bytes.Equal(x.Value, y.Value) })
}

// Equal counts and a distinct matching live route for every declaration
// prove equality. A shared wire key cannot match both VRFs. Any doubt
// falls through to the full competition and withdrawal calculation.
func (p *PluginOps) routesMatchLocked(owned sidLayouts) bool {
	if !p.advertiseDeclHeld.Load() || !p.caps.Has(wasm.CapAdvertise) || len(p.advertiseDecl) != p.advertise.LiveCount(p.owner) || p.guard.checkAdvertiseSet(p.advertiseDecl) != nil {
		return false
	}
	for _, raw := range p.advertiseDecl {
		r, state, _ := p.routeEligibilityLocked(raw, owned, p.advertiseGuard, p.composed)
		if state != routeReady || raw.locatorGrant != r.locatorGrant {
			return false
		}
		if h, ok := p.advertise.liveRoute(p.owner, r.key()); !ok || h.locatorGrant != r.locatorGrant || !sameRoute(h, r) {
			return false
		}
	}
	return true
}

func (p *PluginOps) keepDelayLocked(k string, d routeDelay) {
	if p.delays == nil {
		p.delays = map[string]routeDelay{}
	}
	p.delays[k] = d
}

type routePass struct {
	problems   issues
	stuck      map[string]bool
	expired    map[string]bool
	previous   map[string]routeDelay
	p          *PluginOps
	mode       routeCheck
	owned      sidLayouts
	held, want []AdvertisedRoute
	capped     map[string]bool
	suppressed int
	deferred   int // awaiting a dependency change or SID transaction
	pruneOnly  bool
	fallback   map[string]AdvertisedRoute
}

// Derive all differences under applyMu. Never treat a filtered set of
// live paths as the next pass's declaration. A failed or held operation
// can delay an update, but cannot make the worker forget its target.
func (p *PluginOps) reconcileAdvertisedLocked(ctx context.Context, mode routeCheck) (int, error) {
	if p.observations != nil {
		defer p.observeForwardingLocked()
	}
	if err := p.payRebuildWithdrawLocked(); err != nil {
		return 0, err
	}
	p.stopWatchingLocked()
	p.advertiseWaitReason = nil
	pass := routePass{p: p, mode: mode, owned: p.sidSnapshot()}
	var fwdErr error
	if mode == refreshHost || ((mode == retryOwner || mode == sidChange) && p.forwardPending.Load()) {
		fwdErr = p.refreshForwardingLocked()
	}
	if p.advertise != nil && !p.forwardPending.Load() && p.routesMatchLocked(pass.owned) {
		for k, d := range p.delays {
			if !d.withdraw || time.Now().After(d.next) {
				delete(p.delays, k)
			}
		}
		p.waiting.Store(0)
		p.suppressed.Store(0)
		p.observeRoutesLocked(nil)
		p.scheduleLocked(false)
		return 0, nil
	}
	resolveErr := pass.derive()
	// A cooldown survives only while that BGP operation still applies.
	// SID withdrawals also obey their delay if the live route stays wanted.
	previous := p.delays
	p.delays = nil
	for k, d := range previous {
		if d.withdraw {
			if _, live := p.advertise.liveRoute(p.owner, k); !live {
				continue
			}
			p.keepDelayLocked(k, d)
		}
	}
	pass.previous = previous
	n, err := pass.apply(ctx, fwdErr)
	err = errors.Join(resolveErr, err)
	if p.advertise != nil && mode != checkLiveScope {
		pass.recordRoutesLocked()
	}
	p.scheduleLocked(err != nil || int(p.waiting.Load()) > pass.deferred || p.forwardPending.Load())
	return n, err
}

func (a *routePass) derive() error {
	p := a.p
	if p.advertise == nil {
		return nil
	}
	a.held = p.advertise.routes(p.owner)
	if !p.advertiseDeclHeld.Load() && len(a.held) > 0 && a.mode != checkLiveScope {
		p.holdAdvertiseDeclLocked(a.held, 0)
	}
	declared := p.advertiseDecl
	if a.mode == checkLiveScope {
		declared = a.held
		if p.advertiseDeclHeld.Load() {
			declared = p.declaredLiveLocked(a.held)
		}
	}
	waits, errs := a.resolve(declared)
	a.restrictDuringHold()
	p.advertiseWaitReason = errors.Join(waits...)
	return joinBounded(errs)
}

func (a *routePass) resolve(declared []AdvertisedRoute) ([]error, []error) {
	p := a.p
	if p.observations != nil && a.mode != checkLiveScope {
		a.problems = issues{}
	}
	keep, capped, waits, errs := p.resolveDeclaredLocked(declared, a.owned, a.held, a.mode, a.problems)
	if len(capped) != 0 {
		a.capped = make(map[string]bool, len(capped))
		for _, r := range capped {
			a.capped[r.id()] = true
		}
	}
	a.want = onePerKey(keep, a.held)
	a.suppressed = len(capped) + len(keep) - len(a.want)
	// Binding, locator and SID changes all notify the owner. These waits
	// count as pending but need no timer. Actual errors still schedule one.
	if a.mode != checkLiveScope {
		a.deferred = len(p.advertiseDecl) - len(keep) - len(capped)
	}
	if a.problems != nil && a.suppressed != 0 {
		a.noteSuppressed(keep, capped)
	}
	return waits, errs
}

// Once the later statement is refused, the earlier composition can
// finish advertising the paths it stated. Include even successful paths
// in this scope. An edit may narrow it but cannot add a replacement.
func (a *routePass) restrictDuringHold() {
	// During takeover the live value can predate a failed move. Leave
	// replacements to the accepted declaration. When no declaration
	// exists, the live ledger itself supplies the routes to rebind.
	if a.mode == checkLiveScope && a.p.advertiseDeclHeld.Load() {
		a.pruneOnly = true
		return
	}
	p := a.p
	held := p.newerAdvertiseHeldLocked()
	if held == nil {
		a.pruneOnly = a.mode == sidChange && p.newerAdvertiseCommittedLocked()
		return
	}
	a.pruneOnly = true
	initial := a.mode == applyComposition && a.barrier()
	if !initial && len(held.fallback) == 0 {
		return
	}
	a.fallback = make(map[string]AdvertisedRoute)
	for _, r := range a.want {
		k := r.key()
		if initial || sameRoute(held.fallback[k], r) {
			a.fallback[k] = r
		}
	}
	held.fallback = a.fallback
}

func (a *routePass) barrier() bool {
	p := a.p
	return p.composed && p.forward != nil && (p.forwardPending.Load() || p.forward.abandoned) && p.advertiseDeclSeq == p.forward.txn.seq
}

func (a *routePass) withdraw(ctx context.Context, destructive bool) (map[string]bool, error) {
	p := a.p
	if p.advertise == nil {
		return nil, nil
	}
	keep := make(map[string]AdvertisedRoute, len(a.want))
	for _, r := range a.want {
		keep[r.key()] = r
	}
	var stale []string
	for _, h := range a.held {
		k := h.key()
		r, ok := keep[k]
		if !ok || !a.canKeep(h, r, destructive) {
			stale = append(stale, k)
		}
	}
	_, stuck, err := p.withdrawRoutesLocked(ctx, stale, a.mode)
	return stuck, err
}

func (a *routePass) canKeep(h, want AdvertisedRoute, destructive bool) bool {
	if sameRoute(h, want) {
		return true
	}
	// Even a later independent ADVERTISE may have failed to move the
	// old path. Only an actual change in the ledger confirms that move.
	if destructive {
		// A binding edit alone cannot move an independent route to
		// different forwarding. Compare everything except its targets.
		want.RouteTargets = h.RouteTargets
		return !a.p.composed && !a.pruneOnly && sameRoute(h, want)
	}
	// Two VRFs can share a wire key. Keep the old path through an
	// in-place update only while its own grant and binding still hold.
	if h.id() != want.id() {
		if a.pruneOnly || a.capped[h.id()] {
			return false
		}
		current, state, _ := a.p.routeEligibilityLocked(h, a.owned, a.p.advertiseGuard, a.p.composed)
		return state == routeReady && sameRoute(h, current)
	}
	if (a.barrier() || a.pruneOnly) && !slices.Equal(h.RouteTargets, want.RouteTargets) {
		return false
	}
	return !a.barrier() || a.owned.allows(h)
}

func (a *routePass) writesForwarding() bool {
	return a.p.forwardPending.Load() && (a.mode == applyComposition || a.mode == retryOwner || a.mode == sidChange || a.mode == refreshHost)
}

func (a *routePass) apply(ctx context.Context, fwdErr error) (int, error) {
	p := a.p
	// Preflight identified the forwarding that will be replaced. Withdraw
	// obsolete paths and any old value that cannot survive those writes.
	// Only after every withdrawal succeeds may we change forwarding, then
	// advertise the new values. An addition alone allows an in-place move.
	write := a.writesForwarding()
	if write && fwdErr == nil && p.serviceEntries != 0 {
		// Include map entries left by an earlier partial service write.
		d := p.forward.desired
		var count int
		count, fwdErr = p.services.combinedCount(p.owner, d)
		if count > d.serviceCount {
			p.forward.destructive = true
		}
	}
	// A failed refresh rules out writes on this pass only. Keep the
	// replacement check for the retry, but still withdraw obsolete paths.
	stuck, withdrawErr := a.withdraw(ctx, write && fwdErr == nil && p.forward.destructive)
	a.stuck = stuck
	if write {
		fwdErr = p.applyForwardingLocked(errors.Join(withdrawErr, fwdErr))
	}
	advErr := a.advertise(ctx, stuck)
	n := 0
	if len(a.held) != 0 {
		n = withdrawnPrefixes(a.held, p.advertise.routes(p.owner))
	}
	return n, errors.Join(withdrawErr, fwdErr, advErr)
}

func (p *PluginOps) applyForwardingLocked(err error) error {
	goal := p.forward
	if p.inputLost() {
		return errInputLostDuringMove
	}
	if goal.abandoned || p.inheritedExpired(goal.txn) {
		return err
	}
	if err == nil {
		err = p.writeForwardingLocked(goal)
	}
	if p.inputLost() {
		return errInputLostDuringMove
	}
	if err == nil {
		p.forwardingAppliedLocked(goal)
		return nil
	}
	// Accepted forwarding needs a route pass even before its retry deadline.
	p.watchHeadend(err, &p.releases)
	p.mu.Lock()
	if p.currentRevisionLocked(goal.txn) {
		p.outputFailure = err.Error()
	}
	p.mu.Unlock()
	return err
}

func (p *PluginOps) retainRoute(key string, live, want AdvertisedRoute) bool {
	if !sameRoute(live, want) {
		return false
	}
	if live.locatorGrant != want.locatorGrant {
		live.locatorGrant = want.locatorGrant
		p.advertise.recordLive(p.owner, key, live)
	}
	return true
}

func (a *routePass) advertise(ctx context.Context, stuck map[string]bool) error {
	p := a.p
	blocked := a.barrier()
	retained := p.retainedForRoutesLocked()
	var errs []error
	var changes []string
	updates := map[string]AdvertisedRoute{}
	for _, r := range a.want {
		k := r.key()
		h, live := p.advertise.liveRoute(p.owner, k)
		if live && p.retainRoute(k, h, r) {
			continue
		}
		if len(stuck) > 0 && (stuck[r.id()] || live && stuck[h.id()]) {
			continue
		}
		// A hold postpones the update but does not cancel its delay.
		d := a.previous[k]
		if !d.withdraw && d.err != nil {
			p.keepDelayLocked(k, d)
		}
		if deferPath(r, retained) {
			a.deferred++
			continue
		}
		if _, allowed := a.fallback[k]; blocked || a.pruneOnly && !allowed {
			continue
		}
		if !d.withdraw && (p.routeWake != nil || a.mode == sidChange) && time.Now().Before(d.next) {
			errs = append(errs, d.err)
			continue
		}
		changes = append(changes, k)
		r.fromComposition = p.composed
		updates[k] = r
	}
	sort.Strings(changes)
	for _, k := range changes {
		if p.inputLost() {
			return errInputLostDuringMove
		}
		if err := p.advertise.advertiseOne(ctx, p.owner, updates[k]); err != nil {
			p.failedRouteLocked(k, updates[k].id(), false, err)
			errs = append(errs, err)
		} else {
			delete(p.delays, k)
		}
	}
	return joinBounded(errs)
}

func (a *routePass) recordRoutesLocked() {
	p := a.p
	waiting := len(p.advertiseDecl) - a.suppressed
	for _, r := range a.want {
		if h, ok := p.advertise.liveRoute(p.owner, r.key()); ok && sameRoute(h, r) {
			waiting--
		} else if a.problems != nil {
			a.problems[routeItem(r, p.composed)] = a.missingReason(r)
		}
	}
	if a.problems != nil {
		a.noteWithdrawals()
		p.observeRoutesLocked(a.problems)
	}
	p.suppressed.Store(int64(a.suppressed))
	p.waiting.Store(int64(waiting))
	p.noteSIDsBoundLocked(p.advertise.routes(p.owner))
}
