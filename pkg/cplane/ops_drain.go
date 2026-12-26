package cplane

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// markRoutesReplayed tells the local-SID tracker that this owner's routes
// have been applied in this run, so the grace of its restored drains may
// start: before that, an empty route set says nothing about what peers hold.
// Called with applyMu held.
func (p *PluginOps) markRoutesReplayed() {
	if p.localSIDs != nil {
		p.localSIDs.MarkRoutesReplayed(p.owner)
	}
}

// DrainLocalSIDs advances this owner's draining local SIDs to now
// (localsid_drain.go): a SID no route names any more is retired and, after
// the grace, removed; one still named at its deadline stops being owned, and
// the owner's routes are re-resolved so the ones naming it are withdrawn. A
// generation that no longer holds the owner only retries removals already
// started, and one taking over does nothing.
func (p *PluginOps) DrainLocalSIDs(ctx context.Context, now time.Time) error {
	if p.localSIDs == nil || !p.localSIDs.HoldsDraining(p.owner) {
		return nil
	}
	p.applyMu.Lock()
	p.mu.Lock()
	gen := p.gen
	p.mu.Unlock()
	switch {
	case gen == genTakingOver || gen == genDiedTakingOver:
		// The predecessor may still write the owner's state, and a
		// generation that does not hold the owner removes nothing.
		p.applyMu.Unlock()
		return nil
	case gen.fenced():
		// A successor or an unregistration took the owner over, or the
		// owner's state is being removed: those removed the drains, and
		// one whose removal failed part way is retried until they are.
		// Under applyMu, as every inventory write is, so no write lands
		// between another plugin's inventory catch-up and the route
		// withdrawal it guards.
		defer p.applyMu.Unlock()
		return p.localSIDs.RetryRemovals(p.owner, now)
	}
	var named map[netip.Addr]struct{}
	if p.index == nil {
		named = p.routeSIDs()
	}
	checked := map[netip.Addr]struct{}{}
	reresolve, err := p.localSIDs.drainStep(p.owner, now, func(sid netip.Addr) bool {
		if p.index != nil {
			checked[sid] = struct{}{}
			return len(p.index.liveSID[sid]) > 0
		}
		_, ok := named[sid]
		return ok
	})
	// A route waiting for a lease can name a SID with no live route.
	// The allocator may finish that drain without requesting a withdrawal.
	for sid := range checked {
		if p.localSIDs.OwnsSID(p.owner, sid) || len(p.index.bySID[sid])+len(p.index.liveSID[sid]) == 0 {
			delete(checked, sid)
		}
	}
	if !reresolve && len(checked) == 0 {
		p.applyMu.Unlock()
		return err
	}
	defer p.applyMu.Unlock()
	p.mu.Lock()
	usesComposition := p.strictInputs && (p.latestComposition != nil || p.compositionValid)
	waits := p.bindingEditWaitsLocked()
	// Asked without bindingsFollowedLocked, which owes a binding edit to a
	// generation still handing over: a drain is not one.
	follows := p.gen.followsBindings()
	p.mu.Unlock()
	if p.index != nil && follows && !waits && !p.declSupersededLocked() && !p.newerAdvertiseHeldLocked() {
		return errors.Join(err, p.expireSIDsLocked(ctx, checked))
	}
	if len(checked) > 0 {
		p.resetIndexLocked()
	}
	if waits || p.advertisedIndependently || !usesComposition {
		// Only what names the SID goes. The drain re-derives nothing from
		// the bindings: a binding edit is applied, or waits for a replay,
		// on its own path, and a declaration a newer composition replaced
		// is not the drain's to advertise again. Nor is a composition
		// rebuilt during a replay; its publication applies it in full.
		return errors.Join(err, p.withdrawDrainedLocked(ctx, usesComposition))
	}
	if !follows {
		return err
	}
	// A composition is re-derived as a whole, under the same hold of
	// applyMu as the decision; one naming a SID past its deadline fails as
	// it does for a released SID. A replay that began since the decision
	// (holdInputReplay takes only p.mu) leaves the composition as it is,
	// and only what names the SID goes, as during any replay.
	_, rerr := p.reconcileCompositionLocked(ctx, unreadySkips)
	if errors.Is(rerr, errInputNotReady) {
		rerr = p.withdrawDrainedLocked(ctx, true)
	}
	return errors.Join(err, rerr)
}

// withdrawDrainedLocked withdraws only the routes naming a SID the drain
// expired, re-deriving nothing. A composition's route it withdraws leaves the
// composition no longer applied as a whole, so declaring it again, even
// unchanged, applies it in full (applyComposition) rather than take the
// shortcut that would leave the route off the wire. Called with applyMu held.
func (p *PluginOps) withdrawDrainedLocked(ctx context.Context, usesComposition bool) error {
	if p.advertise == nil {
		return nil
	}
	before := p.advertise.LiveCount(p.owner)
	_, err := p.reconcileAdvertisedLocked(ctx, reconcileMode{keepBindings: true, withdrawOnly: true})
	// Counted by key, not by prefix (withdrawnPrefixes): the route of one
	// VRF goes while another VRF's route of the prefix stays.
	if usesComposition && !p.advertisedIndependently && (p.advertise.LiveCount(p.owner) < before || err != nil) {
		p.compositionHash = [32]byte{}
	}
	return err
}

// routeSIDs is the set of SIDs this owner's live routes name. Called with
// applyMu held.
func (p *PluginOps) routeSIDs() map[netip.Addr]struct{} {
	named := make(map[netip.Addr]struct{})
	if p.advertise == nil {
		return named
	}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if sid, err := netip.ParseAddr(r.SRv6SID); err == nil {
			named[sid] = struct{}{}
		}
	}
	return named
}
