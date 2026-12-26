package cplane

import (
	"context"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// holdAdvertiseDeclLocked records routes, resolved by the scope check, as the
// declaration the owner's routes come from (advertiseDecl), committed as seq.
// Re-deriving it with the bindings of the time is what a binding edit and its
// retry do, so a newer declaration also ends a retry still owed for an older
// one. Called with applyMu held.
func (p *PluginOps) holdAdvertiseDeclLocked(routes []AdvertisedRoute, seq uint64) {
	p.advertiseDecl = append([]AdvertisedRoute(nil), routes...)
	p.advertiseDeclHeld = true
	p.advertiseDeclSeq = seq
	p.mu.Lock()
	p.advertiseReconcileOwed = false
	p.mu.Unlock()
}

// forgetAdvertiseDeclLocked records that the owner's routes no longer come
// from an ADVERTISE declaration: they were withdrawn, or a composition took
// them over. Called with applyMu held.
func (p *PluginOps) forgetAdvertiseDeclLocked() {
	p.advertisedIndependently = false
	p.advertiseDecl = nil
	p.advertiseDeclHeld = false
	p.advertiseDeclSeq = 0
	p.mu.Lock()
	p.advertiseReconcileOwed = false
	p.mu.Unlock()
}

// withdrawAllLocked withdraws every route of the owner, which no longer
// comes from an ADVERTISE declaration (forgotten even if the withdrawal fails
// part way). A failure is owed (withdrawalOwed) apart from whatever called
// it, which a replay can discard; once it succeeds, nothing is owed. Called
// with applyMu held.
func (p *PluginOps) withdrawAllLocked(ctx context.Context) error {
	p.forgetAdvertiseDeclLocked()
	if err := p.advertise.WithdrawOwner(ctx, p.owner); err != nil {
		return err
	}
	p.keptRoutes = nil
	return nil
}

// unownedKey names a route whose SID is not the plugin's any more, by its
// family, prefix and SID and not its RD, so a live route and the declared one
// it came from agree.
func unownedKey(r AdvertisedRoute) string {
	return r.Family.String() + "\x1f" + r.Prefix + "\x1f" + r.SRv6SID
}

// keepDeclaredLocked drops from advertiseDecl the routes keep refuses, so a
// route withdrawn for its SID is not put back by a later binding edit.
// Called with applyMu held.
func (p *PluginOps) keepDeclaredLocked(keep func(AdvertisedRoute) bool) {
	if len(p.keptRoutes) > 0 {
		defer p.trimRouteHoldsLocked()
	}
	if !p.advertiseDeclHeld {
		return
	}
	kept := p.advertiseDecl[:0:0]
	for _, r := range p.advertiseDecl {
		if keep(r) {
			kept = append(kept, r)
		}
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
	if p.declSupersededLocked() {
		// A composition committed since is the newer statement of the
		// routes; its own apply, or its retry, decides them. Until then
		// the edit only takes away what the bindings refuse or moved: it
		// originates nothing the composition may have dropped.
		n, err := p.reconcileAdvertisedLocked(ctx, reconcileMode{withdrawOnly: true})
		// Until a composition that replaced the declaration is applied,
		// the edit stays owed: a replay can discard the composition
		// (beginInputReplay), and the declaration then decides the routes
		// again. Applying the composition forgets the declaration.
		p.setAdvertiseReconcileOwed(err != nil || !p.declAppliedOverLocked())
		return n, err
	}
	// Routes a rebuild still owes withdrawing are not the plugin's to keep,
	// nor to take for a declaration: they go first.
	if err := p.payRebuildWithdrawLocked(); err != nil {
		p.setAdvertiseReconcileOwed(p.advertiseDeclHeld)
		return 0, err
	}
	if !p.advertiseDeclHeld {
		if live := p.advertise.LiveRoutes(p.owner); len(live) > 0 {
			p.holdAdvertiseDeclLocked(live, 0)
			p.advertisedIndependently = true
		}
	}
	n, err := p.reconcileAdvertisedLocked(ctx, reconcileMode{fromDecl: true})
	p.setAdvertiseReconcileOwed(err != nil && p.advertiseDeclHeld)
	return n, err
}

// setAdvertiseReconcileOwed sets advertiseReconcileOwed. It takes p.mu.
func (p *PluginOps) setAdvertiseReconcileOwed(owed bool) {
	p.mu.Lock()
	p.advertiseReconcileOwed = owed
	p.mu.Unlock()
}

// declSupersededLocked reports whether the kept declaration was declared
// before a composition that was applied or committed since. Called with
// applyMu held; it takes p.mu.
func (p *PluginOps) declSupersededLocked() bool {
	if !p.advertiseDeclHeld {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.advertiseDeclSeq < p.newestCompositionLocked()
}

// declAppliedOverLocked reports whether a composition applied since replaced
// the kept declaration. Called with applyMu held; it takes p.mu.
func (p *PluginOps) declAppliedOverLocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.advertiseDeclSeq < p.lastApplied[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION]
}

// retryAdvertiseReconcile runs a binding edit's re-derivation that failed
// (reconcileBindingAdvertisedLocked), once the generation follows bindings
// and the edit would not wait for a replay (bindingEditWaitsLocked).
func (p *PluginOps) retryAdvertiseReconcile() {
	p.mu.Lock()
	owed := p.advertiseReconcileOwed
	p.mu.Unlock()
	if !owed {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	due := p.advertiseReconcileOwed && p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if !due {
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

// advertiseDeclState is what advertiseDeclStateLocked saves of the kept
// ADVERTISE declaration.
type advertiseDeclState struct {
	routes []AdvertisedRoute
	seq    uint64
	held   bool
}

// advertiseDeclStateLocked saves the kept ADVERTISE declaration before a
// composition withdraws the owner's routes. Called with applyMu held.
func (p *PluginOps) advertiseDeclStateLocked() advertiseDeclState {
	return advertiseDeclState{routes: p.advertiseDecl, seq: p.advertiseDeclSeq, held: p.advertiseDeclHeld}
}

// newerThan reports whether the saved declaration was declared after the
// composition committed as compositionSeq. With no composition (0) a held
// declaration is the newer, though it was taken over with no sequence.
func (s advertiseDeclState) newerThan(compositionSeq uint64) bool {
	return s.held && (s.seq > compositionSeq || compositionSeq == 0)
}

// restoreNewerAdvertiseLocked puts back the ADVERTISE declaration saved, and
// re-derives it, when a composition committed as compositionSeq was rebuilt
// or retried, which withdraws every route, although the plugin declared the
// ADVERTISE set after it. A failed re-derivation is retried
// (reconcileBindingAdvertisedLocked). It reports whether it put the
// declaration back, and the re-derivation's failure. Called with applyMu
// held.
func (p *PluginOps) restoreNewerAdvertiseLocked(saved advertiseDeclState, compositionSeq uint64) (bool, error) {
	if !saved.newerThan(compositionSeq) {
		return false, nil
	}
	p.holdAdvertiseDeclLocked(saved.routes, saved.seq)
	p.advertisedIndependently = len(saved.routes) > 0
	_, err := p.reconcileBindingAdvertisedLocked(context.Background())
	if err != nil {
		p.logger.Warn("could not advertise again what a plugin declared after its composition",
			zap.Error(err))
	}
	return true, err
}

// inheritAdvertiseDecl takes over old's ADVERTISE declaration when p took
// over the routes old held, so a binding edit re-derives what old declared,
// including a route an unbind or a failed RD move had withdrawn. Without a
// declaration the live routes of a plugin with an input policy came from old's
// composition, which p's replay restates (usesCompositionLocked). A
// binding edit old left owed -- its replay had not been published, or its
// re-derivation or a rebuild's withdrawal was still failing -- is p's to
// apply. The declaration counts as older than any p commits. Both share
// applyMu (one manager).
func (p *PluginOps) inheritAdvertiseDecl(old *PluginOps) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.inheritAdvertiseDeclLocked(old)
}

// inheritAdvertiseDeclInScope is inheritAdvertiseDecl for a takeover that
// removes what p's capabilities or scope no longer cover: that of a plugin
// without an input policy, or of one with a policy whose registration
// changed. A route p may not advertise -- without the
// capability, outside its scope, or naming a SID or a behavior that is not
// p's -- is left out, so a later re-registration that allows it again does
// not put it back without a declaration. What only a binding refuses stays:
// a binding edit decides that.
func (p *PluginOps) inheritAdvertiseDeclInScope(old *PluginOps) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.inheritAdvertiseDeclInScopeLocked(old)
}

// inheritAdvertiseDeclInScopeLocked is inheritAdvertiseDeclInScope for a
// caller holding applyMu.
func (p *PluginOps) inheritAdvertiseDeclInScopeLocked(old *PluginOps) {
	p.inheritAdvertiseDeclLocked(old)
	if !p.advertiseDeclHeld {
		return
	}
	p.keepDeclaredLocked(p.mayAdvertise)
	p.advertisedIndependently = p.advertisedIndependently && len(p.advertiseDecl) > 0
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
	if r.Family == bgp.FamilyIPv6Unicast {
		if _, err := p.guard.resolveAdvertised(r); err != nil {
			return false
		}
	}
	_, err := p.bindOwnedAdvertisementSID(r, false)
	return err == nil
}

// inheritAdvertiseDeclLocked is inheritAdvertiseDecl for a caller holding
// applyMu.
func (p *PluginOps) inheritAdvertiseDeclLocked(old *PluginOps) {
	if old.advertiseDeclHeld && !p.advertiseDeclHeld {
		p.holdAdvertiseDeclLocked(old.advertiseDecl, 0)
		p.advertisedIndependently = old.advertisedIndependently
	}
	old.mu.Lock()
	owed := old.bindingReconcileOwed || old.advertiseReconcileOwed
	old.mu.Unlock()
	// A withdrawal still owed is the owner's, so p owes it already
	// (withdrawalOwed), and the binding edit behind it too.
	if !owed && !p.withdrawalOwed() {
		return
	}
	p.mu.Lock()
	p.bindingReconcileOwed = true
	p.mu.Unlock()
}
