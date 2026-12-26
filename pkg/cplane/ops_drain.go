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
	reresolve, err := p.localSIDs.drainWithHeadends(p.owner, now, func(sid netip.Addr) bool {
		checked[sid] = struct{}{}
		if p.index != nil {
			return len(p.index.liveSID[sid]) > 0
		}
		_, ok := named[sid]
		return ok
	}, func(sid netip.Addr) error {
		return p.removeSIDHeadendsLocked(func(got AllocatedSID) bool { return got.SID == sid })
	})
	// A route waiting for a lease can name a SID with no live route.
	// The allocator may finish that drain without requesting a withdrawal.
	for sid := range checked {
		if p.localSIDs.OwnsSID(p.owner, sid) || (p.index != nil && len(p.index.bySID[sid])+len(p.index.liveSID[sid]) == 0) {
			delete(checked, sid)
		}
	}
	if !reresolve && len(checked) == 0 {
		p.applyMu.Unlock()
		return err
	}
	defer p.applyMu.Unlock()
	p.mu.Lock()
	waits := p.bindingEditWaitsLocked()
	// A SID drain does not queue a binding edit for a
	// generation still handing over: a drain is not one.
	follows := p.gen.followsBindings()
	p.mu.Unlock()
	if p.index != nil && follows && !waits && !p.newerAdvertiseHeldLocked() {
		return errors.Join(err, p.expireSIDsLocked(ctx, checked))
	}
	if len(checked) > 0 {
		// Retirement or a partial withdrawal can invalidate the index.
		// Drop hidden routes too, before another name can reuse the SID.
		p.resetIndexLocked()
		p.filterRoutesLocked(func(r AdvertisedRoute) bool {
			sid, err := netip.ParseAddr(r.SRv6SID)
			_, expired := checked[sid]
			return err != nil || !expired
		})
		p.countOwnerWaitsLocked()
	}
	if p.advertise == nil {
		return err
	}
	_, withdrawErr := p.reconcileAdvertisedLocked(ctx, drainLiveSIDs)
	return errors.Join(err, withdrawErr)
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
