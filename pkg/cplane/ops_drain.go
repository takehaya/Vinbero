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
	named := p.routeSIDs()
	checked := map[netip.Addr]struct{}{}
	reresolve, err := p.localSIDs.drainWithHeadends(p.owner, now, func(sid netip.Addr) bool {
		checked[sid] = struct{}{}

		_, ok := named[sid]
		return ok
	}, func(sid netip.Addr) error {
		return p.removeSIDHeadendsLocked(func(got AllocatedSID) bool { return got.SID == sid })
	})
	// A route waiting for a lease can name a SID with no live route.
	// The allocator may finish that drain without requesting a withdrawal.
	owned := p.sidSnapshot()
	for sid := range checked {
		if _, ok := owned[sid]; ok {
			delete(checked, sid)
		}
	}
	defer p.applyMu.Unlock()
	if !reresolve && len(checked) == 0 {
		return err
	}
	p.filterRoutesLocked(func(r AdvertisedRoute) bool {
		sid, _ := netip.ParseAddr(r.SRv6SID)
		_, expired := checked[sid]
		return !expired
	})
	p.mu.Lock()
	follows := p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if !follows {
		return errors.Join(err, p.withdrawAddressesLocked(ctx, checked))
	}
	_, withdrawErr := p.reconcileAdvertisedLocked(ctx, sidChange)
	return errors.Join(err, withdrawErr)
}

// routeSIDs is the set of SIDs this owner's live routes name. Called with
// applyMu held.
func (p *PluginOps) routeSIDs() map[netip.Addr]struct{} {
	named := make(map[netip.Addr]struct{})
	if p.advertise == nil {
		return named
	}
	for _, r := range p.advertise.routes(p.owner) {
		if sid, err := netip.ParseAddr(r.SRv6SID); err == nil {
			named[sid] = struct{}{}
		}
	}
	return named
}
