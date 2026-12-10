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
// retired instance only retries removals already started.
func (p *PluginOps) DrainLocalSIDs(ctx context.Context, now time.Time) error {
	if p.localSIDs == nil || !p.localSIDs.HoldsDraining(p.owner) {
		return nil
	}
	p.applyMu.Lock()
	p.mu.Lock()
	retired := p.retired
	p.mu.Unlock()
	if retired {
		// Unregistering removed the drains; one whose removal failed part
		// way is retried until the unregister is.
		p.applyMu.Unlock()
		return p.localSIDs.RetryRemovals(p.owner, now)
	}
	named := p.routeSIDs()
	reresolve, err := p.localSIDs.drainStep(p.owner, now, func(sid netip.Addr) bool {
		_, ok := named[sid]
		return ok
	})
	if !reresolve {
		p.applyMu.Unlock()
		return err
	}
	if !p.strictInputs {
		_, rerr := p.reconcileAdvertisedLocked(ctx)
		p.applyMu.Unlock()
		return errors.Join(err, rerr)
	}
	// A composition is re-derived as a whole and takes applyMu itself; one
	// naming a SID past its deadline fails as it does for a released SID.
	p.applyMu.Unlock()
	_, rerr := p.reconcileComposition(ctx)
	return errors.Join(err, rerr)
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
