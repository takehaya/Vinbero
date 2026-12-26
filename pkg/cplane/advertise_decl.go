package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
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
	if seq != p.advertiseDeclSeq || !p.advertiseDeclHeld {
		p.advertiseSIDBound = nil
	}
	p.resetIndexLocked()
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
	p.advertiseSIDBound = nil
	p.resetIndexLocked()
	p.advertiseDecl = nil
	p.advertiseDeclHeld = false
	p.advertiseDeclSeq = 0
	p.mu.Lock()
	p.advertiseReconcileOwed = false
	p.advertiseWaiting = 0
	p.mu.Unlock()
}

// withdrawAllLocked withdraws every route of the owner, which no longer
// comes from an ADVERTISE declaration (forgotten even if the withdrawal fails
// part way). A failure is owed (withdrawalOwed) apart from whatever called
// it, which a replay can discard; once it succeeds, nothing is owed. Called
// with applyMu held.
func (p *PluginOps) withdrawAllLocked(ctx context.Context) error {
	p.forgetAdvertiseDeclLocked()
	return p.advertise.WithdrawOwner(ctx, p.owner)
}

// unownedKey names a route whose SID is not the plugin's any more, by the
// route it is (id, which leaves the RD out) and its SID, so a live route and
// the declared one it came from agree, and two opaque routes on one SID are
// told apart by their NLRIs.
func unownedKey(r AdvertisedRoute) string {
	return r.id() + "\x1f" + r.SRv6SID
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
	if p.newerAdvertiseHeldLocked() {
		// A newer ADVERTISE declaration is still to be applied -- held
		// for retry after the host refused it at the publication -- and
		// may leave out what the kept one declares: the edit only takes
		// away what the bindings refuse or moved until it applies, which
		// re-derives it.
		// The edit stays owed, so the kept declaration is re-derived in
		// full if the held one goes without applying (a newer commit or a
		// restart drops it).
		n, err := p.reconcileAdvertisedLocked(ctx, reconcileMode{withdrawOnly: true})
		p.setAdvertiseReconcileOwed(true)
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
	if p.index != nil && p.index.pending() && !p.declSupersededLocked() && !p.newerAdvertiseHeldLocked() && !p.withdrawalOwed() {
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
	p.countInheritedWaitsLocked()
}

// inheritAdvertiseDeclInScope is inheritAdvertiseDecl for a plugin
// without an input policy whose takeover pruned what p's capabilities or
// scope no longer cover. A route p may not advertise -- without the
// capability, outside its scope, naming a behavior p did not claim, or a
// SID that left p after the route went out -- is left out, so a later
// re-registration that allows it again does not put it back without a
// declaration. What only a binding refuses stays: a binding edit decides
// that. So does a route waiting for a SID p was not given yet: the
// declaration that names it was accepted, and p's next local SID apply
// decides it.
func (p *PluginOps) inheritAdvertiseDeclInScope(old *PluginOps) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	bound := old.advertiseSIDBound
	p.inheritAdvertiseDeclLocked(old)
	if !p.advertiseDeclHeld {
		return
	}
	liveSIDs := p.liveSIDKeys()
	p.keepDeclaredLocked(func(r AdvertisedRoute) bool {
		if !p.caps.Has(wasm.CapAdvertise) || p.guard == nil || p.guard.scope.CheckAdvertised(r) != nil {
			return false
		}
		// A unicast route names no VRF, so all of its check is p's: the
		// prefix must lie in a locator p was granted.
		if r.Family == bgp.FamilyIPv6Unicast && !p.locatorMissing() {
			if _, err := p.guard.resolveAdvertised(r); err != nil {
				return false
			}
		}
		if CheckAdvertisedBehavior(r, p.behaviors) != nil {
			return false
		}
		if _, err := p.bindOwnedAdvertisementSID(r, false); err != nil {
			_, wasBound := bound[unownedKey(r)]
			_, live := liveSIDs[unownedKey(r)]
			return !wasBound && !live
		}
		return true
	})
	p.advertisedIndependently = p.advertisedIndependently && len(p.advertiseDecl) > 0
	p.countInheritedWaitsLocked()
}

// Recount after pruning, since the new scope may have dropped a waiting route.
func (p *PluginOps) countInheritedWaitsLocked() {
	if p.advertiseDeclHeld && p.advertise != nil {
		live := p.advertise.LiveRoutes(p.owner)
		p.noteAdvertiseWaiting(reconcileMode{fromDecl: true}, len(p.advertiseDecl)-countDeclaredLive(p.advertiseDecl, live))
	}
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
