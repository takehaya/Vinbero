package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// RoutesWaitingError is what the commit of an ADVERTISE declaration returns
// when the host accepted the declaration but some of its routes are not on
// the wire: their VRF has no binding, they name a SID the plugin does not
// hold, another owner leases their key, BGP refused them. The declaration
// replaced the previous one all the same, its other routes are advertised,
// and the routes left out follow on their own as what they wait for changes
// (Err says what). A declaration the host refused returns any other error and
// changes nothing.
type RoutesWaitingError struct {
	Declared, Waiting int
	Err               error
}

func (e *RoutesWaitingError) Error() string {
	msg := fmt.Sprintf("advertise: the declaration of %d routes was accepted, and %d of them wait to be advertised", e.Declared, e.Waiting)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *RoutesWaitingError) Unwrap() error { return e.Err }

// Accepted reports that the declaration was taken, which a host function
// tells the plugin apart from a refusal.
func (e *RoutesWaitingError) Accepted() bool { return true }

// acceptedWaiting reports whether err is a declaration accepted with routes
// waiting rather than a failure.
func acceptedWaiting(err error) bool {
	var waiting *RoutesWaitingError
	var policy *policyWaiting
	return errors.As(err, &waiting) || errors.As(err, &policy)
}

// checkAdvertiseDeclLocked checks a whole ADVERTISE or COMPOSITION route
// set under applyMu. A malformed route, an ungranted value, a duplicate
// or a quota violation refuses the set. A missing binding, locator or SID
// can leave a route waiting, but a known SID layout must match at commit.
func (p *PluginOps) checkAdvertiseDeclLocked(routes []AdvertisedRoute, rawPacket bool) error {
	if len(routes) == 0 {
		return nil
	}
	if p.advertise == nil || p.advertise.adv == nil {
		return errors.New("advertise: this daemon has no BGP session to originate through")
	}
	if cap, bounded := limitOf(p.quotas.MaxAdvertisedRoutes); bounded && len(routes) > cap {
		return &QuotaError{What: "advertised routes", Declared: len(routes), Quota: cap}
	}
	if p.guard == nil {
		return errors.New("advertise: this plugin has no scope, so it may not originate routes")
	}
	owned := p.sidSnapshot()
	seen := make(map[string]struct{}, len(routes))
	for i, r := range routes {
		if err := checkDeclaredRD(r); err != nil {
			return err
		}
		checked, state, err := p.routeEligibilityLocked(r, owned, nil, rawPacket)
		if state == routeDenied {
			return err
		}
		routes[i].locatorGrant = checked.locatorGrant
		id := r.id()
		if _, dup := seen[id]; dup {
			return fmt.Errorf("advertise: %s %s declared twice in VRF %q", r.Family, r.Prefix, r.VRF)
		}
		seen[id] = struct{}{}
	}
	return p.guard.checkAdvertiseSet(routes)
}

func checkDeclaredRD(r AdvertisedRoute) error {
	if spec, ok := bgp.LookupOpaqueFamily(r.Family); ok && spec.HasRD {
		if spec.RDOffset+8 > len(r.OpaqueNLRI) {
			return fmt.Errorf("advertise: %s opaque NLRI length %d too short for RD at offset %d", r.Family, len(r.OpaqueNLRI), spec.RDOffset)
		}
		if !bytes.Equal(r.OpaqueNLRI[spec.RDOffset:spec.RDOffset+8], make([]byte, 8)) {
			return fmt.Errorf("advertise: %s opaque NLRI must leave RD bytes [%d:%d) zeroed; RD is derived from VRF %q",
				r.Family, spec.RDOffset, spec.RDOffset+8, r.VRF)
		}
	}
	return nil
}

type routeEligibility int

const (
	routeReady routeEligibility = iota
	routeWaiting
	bindingWaiting
	routeDenied
)

// Decide whether this route may be live. Check every grant even when a
// binding or SID is missing. A new statement has no previous registration.
// A wait explains an accepted commit but never fails a scope prune.
func (p *PluginOps) routeEligibilityLocked(r AdvertisedRoute, owned sidLayouts, previous *Guard, rawPacket bool) (AdvertisedRoute, routeEligibility, error) {
	if !p.caps.Has(wasm.CapAdvertise) {
		return r, routeDenied, errors.New("advertise: missing advertise capability")
	}
	if err := CheckAdvertisedBehavior(r, p.behaviors); err != nil {
		return r, routeDenied, err
	}
	var sidErr error
	if r.SRv6SID != "" {
		if !p.caps.Has(wasm.CapLocalSID) {
			return r, routeDenied, errors.New("advertise: a route with a SID requires the local_sid capability")
		}
		if !p.localSIDs.canAllocate() {
			return r, routeDenied, errors.New("advertise: this daemon cannot allocate SIDs")
		}
		sid, err := netip.ParseAddr(r.SRv6SID)
		if err != nil {
			return r, routeDenied, err
		}
		layout, allocated := owned[sid]
		if layout != nil && layout.flavor == CSIDFlavorNext {
			if err := CheckNextSIDBehavior(r, p.behaviors); err != nil {
				return r, routeDenied, err
			}
		}
		if previous != nil && !allocated && p.advertisedSIDOnce(r) {
			return r, routeDenied, fmt.Errorf("advertise: SID %s is no longer owned", sid)
		}
		// An installed layout constrains a new statement even if the VRF
		// is unbound. A later layout change can only defer an accepted route.
		r, sidErr = layout.bind(r, rawPacket)
		if sidErr != nil && layout != nil && previous == nil {
			return r, routeDenied, sidErr
		}
	}
	if err := p.guard.checkRouteGrant(&r, previous); err != nil {
		if _, wait := err.(locatorWait); wait {
			return r, routeWaiting, err
		}
		return r, routeDenied, err
	}
	// The live ledger can carry an RD stamped by the previous binding.
	// The plugin's original bytes have already passed checkDeclaredRD.
	if spec, ok := bgp.LookupOpaqueFamily(r.Family); ok && spec.HasRD && r.RD != "" && spec.RDOffset+8 <= len(r.OpaqueNLRI) {
		r.OpaqueNLRI = bytes.Clone(r.OpaqueNLRI)
		clear(r.OpaqueNLRI[spec.RDOffset : spec.RDOffset+8])
	}
	resolved, err := p.guard.bindAdvertisement(r)
	if err != nil {
		return r, bindingWaiting, err
	}
	if sidErr != nil {
		return r, routeWaiting, sidErr
	}
	return resolved, routeReady, nil
}

// holdAdvertiseDeclLocked records routes, as the plugin wrote them, as the
// declaration the owner's routes come from (advertiseDecl), committed as seq.
// Re-deriving it with the bindings of the time is what a binding edit and its
// retry do, so a newer declaration also ends a retry still owed for an older
// one. Called with applyMu held.
func (p *PluginOps) holdAdvertiseDeclLocked(routes []AdvertisedRoute, seq uint64) {
	if seq != p.advertiseDeclSeq || !p.advertiseDeclHeld.Load() {
		p.advertiseSIDBound = nil
		// A new accepted statement starts its own attempts. A refusal
		// never reaches here and cannot shorten the old statement's delay.
		p.delays = nil
		p.backoff = 0
	}
	p.stopWatchingLocked()
	p.advertiseDecl = append([]AdvertisedRoute(nil), routes...)
	p.advertiseGuard = p.guard
	p.advertiseDeclHeld.Store(true)
	p.advertiseDeclSeq = seq
	p.edits.retry(0)
}

// Clearing the owner invalidates even work already taken for retry.
// Called with applyMu held before the first withdrawal.
func (p *PluginOps) forgetAdvertiseDeclLocked() {
	p.advertiseSIDBound = nil
	p.stopWatchingLocked()
	p.delays = nil
	p.advertiseDecl = nil
	p.advertiseGuard = nil
	p.advertiseDeclHeld.Store(false)
	p.mu.Lock()
	clearAt := p.order.Add(1)
	p.clearOrder.Store(clearAt)
	p.pending = nil
	p.mu.Unlock()
	p.setForwardLocked(nil)
	p.forwardPending.Store(false)
	p.observeForwardingLocked()
	p.advertiseDeclSeq = clearAt
	p.composed = false
	p.advertiseWaitReason = nil
	p.edits.retry(0)
	p.waiting.Store(0)
	p.suppressed.Store(0)
}

// withdrawAllLocked withdraws every route of the owner, which no longer
// comes from an ADVERTISE declaration (forgotten even if the withdrawal fails
// part way). A failure is owed (withdrawalOwed) apart from whatever called
// it, which a replay can discard; once it succeeds, nothing is owed. Called
// with applyMu held.
func (p *PluginOps) withdrawAllLocked(ctx context.Context) error {
	p.forgetAdvertiseDeclLocked()
	if p.advertise == nil {
		p.observeRoutesLocked(nil)
		return nil
	}
	if err := p.withdrawOwnerLocked(ctx); err != nil {
		return err
	}
	p.keptRoutes = nil
	return nil
}

// unownedKey names a route whose SID is not the plugin's any more, by the
// route it is (id, which leaves the RD out) and its SID, so a live route and
// the declared one it came from agree, and two opaque routes on one SID are
// told apart by their NLRIs.
func unownedKey(r AdvertisedRoute) string {
	return r.id() + "\x1f" + r.SRv6SID
}

// filterRoutesLocked drops from advertiseDecl the routes keep refuses, so a
// route withdrawn for its SID is not put back by a later binding edit.
// Called with applyMu held.
func (p *PluginOps) filterRoutesLocked(keep func(AdvertisedRoute) bool) {
	if len(p.keptRoutes) > 0 {
		defer p.trimRouteHoldsLocked()
	}
	if !p.advertiseDeclHeld.Load() {
		return
	}
	kept := p.advertiseDecl[:0]
	for _, r := range p.advertiseDecl {
		if keep(r) {
			kept = append(kept, r)
		}
	}
	if len(kept) != len(p.advertiseDecl) {
		p.edits.retry(1)
	}
	clear(p.advertiseDecl[len(kept):])
	p.advertiseDecl = kept
}

func (p *PluginOps) reconcileBindingAdvertisedLocked(ctx context.Context) (int, error) {
	return p.reconcileAdvertisedLocked(ctx, retryOwner)
}

// The worker checks one deadline before taking the shared lock. A lease
// release can wake the owner earlier, without changing any BGP deadline.
func (p *PluginOps) retryOwnerRoutes() {
	released := p.releases.Take()
	if !released && !p.retryDue() && !p.pathCleanupDue() {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	owns := p.gen.followsBindings()
	follows := owns && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if owns && p.pathCleanupDue() {
		if err := p.sweepPathsLocked(); err != nil {
			p.logger.Debug("plugin ECMP cleanup still pending", zap.Error(err))
		}
	}
	if !follows || (!released && !p.retryDue()) {
		return
	}
	mode := retryOwner
	if p.edits.pending() && p.edits.next.Swap(0) == -2 {
		mode = refreshHost
	}
	if _, err := p.reconcileAdvertisedLocked(context.Background(), mode); err != nil {
		p.logger.Debug("plugin outputs still waiting", zap.Error(err))
	}
}

func (p *PluginOps) retryDue() bool {
	n := p.edits.next.Load()
	return n != 0 && (p.routeWake == nil || n <= time.Now().UnixNano()) || p.withdrawalOwed()
}

// A change of scope permanently drops ineligible routes. A missing
// binding or a SID the owner never held can still become available.
func (p *PluginOps) restrictOwnerRoutesLocked() {
	if !p.strictInputs {
		p.discardForwardingLocked()
	}
	p.countOwnerWaitsLocked(nil)
	p.advertiseGuard = p.guard
	p.prepareOwnerRoutes()
}

// Recount after pruning. Takeover cannot advertise until it holds the
// owner. Only the holder will run the pass and subscribe to lease wakeups.
func (p *PluginOps) countOwnerWaitsLocked(expired map[string]bool) {
	if !p.advertiseDeclHeld.Load() || p.advertise == nil {
		return
	}
	live := p.advertise.routes(p.owner)
	pass := routePass{p: p, held: live, owned: p.sidSnapshot(), mode: retryOwner, expired: expired}
	pass.resolve(p.advertiseDecl)
	pass.recordRoutesLocked()
	// The scope change can remove the last waiting path. Equal counts
	// alone would miss an obsolete live value or an outstanding move.
	if len(live) == len(pass.want) && p.waiting.Load() == 0 && !p.forwardPending.Load() {
		p.scheduleLocked(false)
	}
}

func (p *PluginOps) prepareOwnerRoutes() {
	if p.edits.scheduled() || p.waiting.Load() > 0 || p.forwardPending.Load() || p.withdrawalOwed() {
		p.edits.mark(nil)
		return
	}
	// Suppression alone needs no retry, but a new observer needs the keys
	// for its first replay. Check after the predecessor's last write.
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.observations != nil && p.suppressed.Load() > 0 {
		p.edits.markRoutes()
	}
}
