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
	owned := p.sidSnapshot()
	seen := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		if err := p.checkRouteLocked(r, owned); err != nil {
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

// Check the plugin's claims against the SID snapshot for this declaration.
func (p *PluginOps) checkRouteLocked(r AdvertisedRoute, owned sidLayouts) error {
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
		if owned[sid].flavor == CSIDFlavorNext {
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
		// A new accepted statement starts its own attempts. A refusal
		// never reaches here and cannot shorten the old statement's delay.
		p.delays = nil
		p.backoff = 0
	}
	p.stopWatchingLocked()
	p.advertiseDecl = append([]AdvertisedRoute(nil), routes...)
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
	if !released && !p.retryDue() {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	follows := p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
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
	bound := p.advertiseSIDBound
	if !p.advertiseDeclHeld.Load() {
		return
	}
	owned := p.sidSnapshot()
	liveSIDs := p.liveSIDKeys()
	p.filterRoutesLocked(func(r AdvertisedRoute) bool {
		if !p.caps.Has(wasm.CapAdvertise) || p.guard == nil || p.checkRouteLocked(r, owned) != nil {
			return false
		}
		if _, err := owned.bind(r, p.composed, p.behaviors); err != nil {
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
func (p *PluginOps) mayAdvertise(r AdvertisedRoute, owned sidLayouts) bool {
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
	_, err := owned.bind(r, false, p.behaviors)
	return err == nil
}

// Recount after pruning. Takeover cannot advertise until it holds the
// owner. Only the holder will run the pass and subscribe to lease wakeups.
func (p *PluginOps) countOwnerWaitsLocked() {
	if !p.advertiseDeclHeld.Load() || p.advertise == nil {
		return
	}
	live := p.advertise.routes(p.owner)
	keep, capped, _, _ := p.resolveDeclaredLocked(p.advertiseDecl, p.sidSnapshot(), live)
	winners := onePerKey(keep, live)
	p.recordRoutesLocked(winners, len(capped)+len(keep)-len(winners))
	// The scope change can remove the last waiting path. Equal counts
	// alone would miss an obsolete live value or an outstanding move.
	if len(live) == len(winners) && p.waiting.Load() == 0 && !p.forwardPending.Load() {
		p.scheduleLocked(false)
	}
}

func (p *PluginOps) prepareOwnerRoutes() {
	if p.edits.scheduled() || p.waiting.Load() > 0 || p.forwardPending.Load() || p.withdrawalOwed() {
		p.edits.mark(nil)
	}
}
