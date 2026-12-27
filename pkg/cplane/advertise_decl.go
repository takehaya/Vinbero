package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"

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
	return errors.As(err, &waiting)
}

// checkAdvertiseDeclLocked refuses an ADVERTISE declaration whole for what is
// the plugin's to get right, before anything changes: a route outside its
// scope (family, VRF, Prefix-SID Sub-Sub-TLV, large community, or an SRv6 SID
// or unicast prefix outside the locators it holds), an endpoint behavior it
// did not claim, an RD it spelled into an opaque NLRI, one route declared
// twice, more routes than its quota or than a VRF's binding caps one writer
// at. What depends on the daemon's state -- a binding, a registered locator,
// a SID it holds, a lease, BGP -- does not refuse the declaration: such a
// route waits on its own (reconcileAdvertisedLocked). Called with applyMu
// held.
func (p *PluginOps) checkAdvertiseDeclLocked(routes []AdvertisedRoute) error {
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
	seen := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		if err := p.checkAdvertisedRouteLocked(r); err != nil {
			return err
		}
		id := r.id()
		if _, dup := seen[id]; dup {
			return fmt.Errorf("advertise: %s %s declared twice in VRF %q", r.Family, r.Prefix, r.VRF)
		}
		seen[id] = struct{}{}
	}
	return p.guard.checkAdvertiseSet(routes)
}

// checkAdvertisedRouteLocked is the part of checkAdvertiseDeclLocked for one
// route. Called with applyMu held.
func (p *PluginOps) checkAdvertisedRouteLocked(r AdvertisedRoute) error {
	if err := p.guard.scope.CheckAdvertised(r); err != nil {
		return err
	}
	if err := CheckAdvertisedBehavior(r, p.behaviors); err != nil {
		return err
	}
	// Refuse a bad NEXT claim before replacing the accepted declaration.
	// A SID allocated later is checked again when the route is bound.
	if r.SRv6SID != "" && p.localSIDs != nil {
		sid, err := netip.ParseAddr(r.SRv6SID)
		if err != nil {
			return err
		}
		if _, flavor, ok := p.localSIDs.sidLayout(p.owner, sid); ok && flavor == CSIDFlavorNext {
			if err := CheckNextSIDBehavior(r, p.behaviors); err != nil {
				return err
			}
		}
	}
	if spec, ok := bgp.LookupOpaqueFamily(r.Family); ok && spec.HasRD {
		if spec.RDOffset+8 > len(r.OpaqueNLRI) {
			return fmt.Errorf("advertise: %s opaque NLRI length %d too short for RD at offset %d", r.Family, len(r.OpaqueNLRI), spec.RDOffset)
		}
		if !bytes.Equal(r.OpaqueNLRI[spec.RDOffset:spec.RDOffset+8], make([]byte, 8)) {
			return fmt.Errorf("advertise: %s opaque NLRI must leave RD bytes [%d:%d) zeroed; RD is derived from VRF %q",
				r.Family, spec.RDOffset, spec.RDOffset+8, r.VRF)
		}
	}
	// Containment in the locators it holds is the plugin's to get right
	// once they are all registered; before that, the route waits.
	if p.locatorMissing() {
		return nil
	}
	if r.Family == bgp.FamilyIPv6Unicast {
		_, err := p.guard.resolveUnicast(r)
		return err
	}
	if r.SRv6SID != "" {
		return p.guard.sidInScope(r)
	}
	return nil
}

// holdAdvertiseDeclLocked records routes, as the plugin wrote them, as the
// declaration the owner's routes come from (advertiseDecl), committed as seq.
// Re-deriving it with the bindings of the time is what a binding edit and its
// retry do, so a newer declaration also ends a retry still owed for an older
// one. Called with applyMu held.
func (p *PluginOps) holdAdvertiseDeclLocked(routes []AdvertisedRoute, seq uint64) {
	if seq != p.advertiseDeclSeq || !p.advertiseDeclHeld.Load() {
		p.advertiseSIDBound = nil
	}
	p.resetIndexLocked()
	p.advertiseDecl = append([]AdvertisedRoute(nil), routes...)
	p.advertiseDeclHeld.Store(true)
	p.advertiseDeclSeq = seq
	p.retryRoutes.Store(false)
}

// Clearing the owner invalidates even work already taken for retry.
// Called with applyMu held before the first withdrawal.
func (p *PluginOps) forgetAdvertiseDeclLocked() {
	p.advertiseSIDBound = nil
	p.resetIndexLocked()
	p.advertiseDecl = nil
	p.advertiseDeclHeld.Store(false)
	p.mu.Lock()
	clearAt := p.order.Add(1)
	p.clearOrder.Store(clearAt)
	p.pending = nil
	p.mu.Unlock()
	p.forward = nil
	p.forwardPending.Store(false)
	p.advertiseDeclSeq = clearAt
	p.composed = false
	p.advertiseWaitReason = nil
	p.retryRoutes.Store(false)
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
		return nil
	}
	if err := p.advertise.WithdrawOwner(ctx, p.owner); err != nil {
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
	kept := p.advertiseDecl[:0:0]
	for _, r := range p.advertiseDecl {
		if keep(r) {
			kept = append(kept, r)
		}
	}
	if len(kept) != len(p.advertiseDecl) {
		p.resetIndexLocked()
	}
	p.advertiseDecl = kept
}

// reconcileBindingAdvertisedLocked is reconcileAdvertisedLocked for a
// binding edit: a failure leaves the re-derivation owed to RetryPending, as
// the routes a failed RD move withdrew would otherwise stay off the wire
// until the plugin declared again. Routes still live and not declared in
// this instance (one inherited from the generation it replaced) are taken as
// the declaration, so they are re-derived the same way. Called with applyMu
// held.
func (p *PluginOps) reconcileBindingAdvertisedLocked(ctx context.Context) (int, error) {
	if p.advertise == nil {
		return 0, nil
	}
	if p.newerAdvertiseHeldLocked() {
		// A newer ADVERTISE declaration is still to be applied -- held
		// for retry after the host refused it at the publication -- and
		// may leave out what the kept one declares: the edit only takes
		// away what the bindings refuse or moved until it applies, which
		// re-derives it.
		// The edit stays owed, so the kept declaration is re-derived in
		// full if the held one goes without applying (a newer commit or a
		// restart drops it).
		n, err := p.reconcileAdvertisedLocked(ctx, withdrawInvalid)
		p.retryRoutes.Store(true)
		return n, err
	}
	// Routes a rebuild still owes withdrawing are not the plugin's to keep,
	// nor to take for a declaration: they go first.
	if err := p.payRebuildWithdrawLocked(); err != nil {
		p.retryRoutes.Store(p.advertiseDeclHeld.Load())
		return 0, err
	}
	if !p.advertiseDeclHeld.Load() {
		if live := p.advertise.LiveRoutes(p.owner); len(live) > 0 {
			p.holdAdvertiseDeclLocked(live, 0)

		}
	}
	n, err := p.reconcileAdvertisedLocked(ctx, standingRoutes)
	p.retryRoutes.Store(err != nil && p.advertiseDeclHeld.Load())
	return n, err
}

// retryOwnerRoutes runs a binding edit's re-derivation that failed
// (reconcileBindingAdvertisedLocked), once the generation follows bindings
// and the edit would not wait for a replay (bindingEditWaitsLocked).
func (p *PluginOps) retryOwnerRoutes() {
	if !p.retryRoutes.Load() {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	due := p.retryRoutes.Load() && p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if !due {
		return
	}
	// A held replacement may omit any of the old routes. Only its
	// predecessor's scheduled withdrawals can still make progress.
	if p.newerAdvertiseHeldLocked() && !p.withdrawalsPending() {
		return
	}
	if p.index != nil && p.index.pending() && !p.withdrawalOwed() {
		_ = p.retryKeysLocked()
		return
	}
	if _, err := p.reconcileBindingAdvertisedLocked(context.Background()); err != nil {
		p.logger.Debug("re-deriving a plugin's advertisements after a VRF binding change still fails",
			zap.Error(err))
		return
	}
	p.logger.Info("re-derived a plugin's advertisements after a VRF binding change that had failed")
}

// retryRebuildWithdraw repeats a rebuild's withdrawal that failed when no
// composition was there to apply again -- the replay restated none, or a newer
// declaration made it stale -- so nothing else would.
func (p *PluginOps) retryRebuildWithdraw() {
	// Looked at before applyMu first: the worker runs this before each
	// batch, and must not wait on applyMu for nothing (a takeover holds it).
	if !p.withdrawalOwed() {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	// The withdrawal is the owner's, so only a generation that holds it
	// does it: not one still taking it over, whose registration can fail.
	p.mu.Lock()
	holds := p.gen.followsBindings()
	p.mu.Unlock()
	if !holds {
		return
	}
	if err := p.payRebuildWithdrawLocked(); err != nil {
		p.logger.Debug("withdrawing a plugin's routes for a VRF binding change still fails", zap.Error(err))
		return
	}
	p.logger.Info("withdrew a plugin's routes for a VRF binding change that had failed")
}

// A change of scope permanently drops ineligible routes. A missing
// binding or a SID the owner never held can still become available.
func (p *PluginOps) restrictOwnerRoutesLocked() {
	if !p.strictInputs {
		p.discardForwardingLocked()
	}
	bound := p.advertiseSIDBound
	if !p.advertiseDeclHeld.Load() {
		return
	}
	liveSIDs := p.liveSIDKeys()
	p.filterRoutesLocked(func(r AdvertisedRoute) bool {
		if !p.caps.Has(wasm.CapAdvertise) || p.guard == nil || p.checkAdvertisedRouteLocked(r) != nil {
			return false
		}
		if _, err := p.bindOwnedAdvertisementSID(r, p.composed); err != nil {
			_, wasBound := bound[unownedKey(r)]
			_, live := liveSIDs[unownedKey(r)]
			return !wasBound && !live
		}
		return true
	})

	p.countOwnerWaitsLocked()
	p.prepareOwnerRoutes()
}

// mayAdvertise reports whether p's registration allows a route an earlier
// instance advertised or declared: with the capability, inside its scope and
// naming a SID and a behavior that are p's. What only a binding refuses is
// allowed: a binding edit decides that. Called with applyMu held.
func (p *PluginOps) mayAdvertise(r AdvertisedRoute) bool {
	if !p.caps.Has(wasm.CapAdvertise) || p.guard == nil || p.guard.scope.CheckAdvertised(r) != nil {
		return false
	}
	// A unicast route names no VRF, so all of its check is p's: the
	// prefix must lie in a locator p was granted.
	if r.SRv6SID != "" && p.guard.sidInScope(r) != nil {
		return false
	}
	if r.Family == bgp.FamilyIPv6Unicast {
		if _, err := p.guard.resolveAdvertised(r); err != nil {
			return false
		}
	}
	_, err := p.bindOwnedAdvertisementSID(r, false)
	return err == nil
}

// Recount after pruning, since the new scope may have dropped a waiting route.
func (p *PluginOps) countOwnerWaitsLocked() {
	if p.advertiseDeclHeld.Load() && p.advertise != nil {
		live := p.advertise.LiveRoutes(p.owner)
		keep, capped, _, _ := p.resolveDeclaredLocked(p.advertiseDecl, standingRoutes, live)
		p.indexRoutesLocked(keep, capped, live)
		p.recordProgressLocked(live, live)
		// A previous worker owned all lease watches. Recreate those on the
		// next reconcile, even when the binding edit names only one VRF.
		p.resetIndexLocked()
	}
}

// Retirement releases the old worker's lease subscriptions. Rebuild
// them through the holder if a change or a retry still needs attention.
func (p *PluginOps) prepareOwnerRoutes() {
	if p.retryRoutes.Load() || p.withdrawalOwed() {
		p.edits.mark(nil)
	}
}
