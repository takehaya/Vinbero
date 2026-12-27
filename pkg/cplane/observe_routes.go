package cplane

import (
	"context"
	"strings"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// The declaration identity omits host-derived fields such as the RD.
func routeItem(r AdvertisedRoute, composed bool) string {
	kind := "advertise"
	if composed {
		kind = "composition"
	}
	return kind + "/" + strings.ReplaceAll(strings.TrimSuffix(r.id(), "\x1f"), "\x1f", "/")
}

func waitReason(state routeEligibility, err error) reason {
	if state == bindingWaiting {
		return v1.PluginItemStatus_REASON_BINDING
	}
	if _, ok := err.(locatorWait); ok {
		return v1.PluginItemStatus_REASON_LOCATOR
	}
	return v1.PluginItemStatus_REASON_SID
}

func (p *PluginOps) observeRoutesLocked(next issues) {
	if o := p.observations; o != nil {
		o.replace(&o.routes, next)
	}
}

func (a *routePass) noteSuppressed(keep, capped []AdvertisedRoute) {
	for _, r := range capped {
		a.problems[routeItem(r, a.p.composed)] = v1.PluginItemStatus_REASON_VRF_CAP
	}
	if len(keep) == len(a.want) {
		return
	}
	for _, r := range keep {
		a.problems[routeItem(r, a.p.composed)] = v1.PluginItemStatus_REASON_SHARED_KEY
	}
	for _, r := range a.want {
		delete(a.problems, routeItem(r, a.p.composed))
	}
}

func (a *routePass) missingReason(r AdvertisedRoute) reason {
	p, k := a.p, r.key()
	if d := p.delays[k]; d.err != nil && !d.withdraw {
		return v1.PluginItemStatus_REASON_ADVERTISE
	}
	if a.barrier() {
		return v1.PluginItemStatus_REASON_FORWARDING
	}
	if leases := p.advertise.leases; leases != nil {
		if owner, ok := leases.HolderOf(LeaseAdvertise, k); ok && owner != p.owner {
			return v1.PluginItemStatus_REASON_LEASE
		}
	}
	return v1.PluginItemStatus_REASON_HOLD
}

// A new declaration can switch kinds while an earlier withdrawal is
// still failing. Its failure keeps the key the guest already knows.
func (o *observations) withdrawalItem(r AdvertisedRoute, composed bool) string {
	if previous := routeItem(r, !composed); o.routes[previous] == v1.PluginItemStatus_REASON_WITHDRAW {
		return previous
	}
	return routeItem(r, composed)
}

// A move can leave an earlier RD on the wire. Report the failed withdrawal
// against the declaration identity, even after the route was omitted.
func (a *routePass) noteWithdrawals() {
	p := a.p
	if a.stuck != nil && len(a.stuck) == 0 {
		return
	}
	for _, h := range a.held {
		if a.stuck != nil && !a.stuck[h.id()] {
			continue
		}
		key := p.observations.withdrawalItem(h, p.composed)
		// A recount after pruning made no BGP pass. Only live
		// withdrawals and expired routes still on the wire failed.
		if a.stuck != nil || p.observations.routes[key] == v1.PluginItemStatus_REASON_WITHDRAW || (len(a.expired) != 0 && a.expired[h.holdKey()]) {
			a.problems[key] = v1.PluginItemStatus_REASON_WITHDRAW
		}
	}
}

// Cleanup forgets the declaration before trying BGP. Derive the failures
// from what remains live. Retain each key's kind through subsequent retries.
// applyMu serializes all replacements of the immutable route snapshot.
func (p *PluginOps) withdrawOwnerLocked(ctx context.Context, composed bool) error {
	err := p.advertise.WithdrawOwner(ctx, p.owner)
	if o := p.observations; o != nil {
		next := issues{}
		if err != nil {
			for _, r := range p.advertise.routes(p.owner) {
				next[o.withdrawalItem(r, composed)] = v1.PluginItemStatus_REASON_WITHDRAW
			}
		}
		p.observeRoutesLocked(next)
	}
	return err
}
