package cplane

import (
	"context"

	"go.uber.org/zap"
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
	if !p.advertiseDeclHeld {
		if live := p.advertise.LiveRoutes(p.owner); len(live) > 0 {
			p.holdAdvertiseDeclLocked(live, 0)
			p.advertisedIndependently = true
		}
	}
	n, err := p.reconcileAdvertisedLocked(ctx, true)
	p.mu.Lock()
	p.advertiseReconcileOwed = err != nil && p.advertiseDeclHeld
	p.mu.Unlock()
	return n, err
}

// retryAdvertiseReconcile runs a binding edit's re-derivation that failed
// (reconcileBindingAdvertisedLocked), once the generation follows bindings
// and, with an input policy, its input is ready.
func (p *PluginOps) retryAdvertiseReconcile() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	due := p.advertiseReconcileOwed && p.gen.followsBindings() && (!p.strictInputs || p.inputReady)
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
