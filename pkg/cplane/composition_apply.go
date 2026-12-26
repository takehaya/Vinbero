package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// A goal outlives a replay or a later advertisement. Only the routes of
// its own declaration wait for it. A rejected composition never gets here.
type forwardingGoal struct {
	abandoned   bool
	skipWarning bool
	txn         *applyTxn
	desired     compositionDesired
	done        bool
	added       bool
	pruned      bool
	reserved    map[headendOutput]string
}

func (p *PluginOps) checkForwardingLocked(goal *forwardingGoal) error {
	d := goal.desired
	if p.services == nil && (len(d.uplinks) > 0 || len(d.peers) > 0) {
		return errors.New("service output unavailable")
	}
	named := p.pendingClaimsLocked()
	resolved, release, err := holdDeclared(p.vrfs, d.v4, d.v6)
	if err != nil {
		return err
	}
	defer release()
	g, err := p.groups.begin([]groupReplace{{v4: resolved[0], v6: resolved[1]}})
	if err != nil {
		return err
	}
	// Takeovers and omissions free their slots in this replacement.
	// Pending keyed claims still need their old slots.
	for _, k := range p.groups.kept() {
		if !named[k] {
			g.next[k] = nil
		}
	}
	if err = p.checkForwardingQuotaLocked(g, d.serviceCount); err != nil {
		return err
	}
	goal.reserved = g.claimed
	for o := range g.claimed {
		if err = p.headend.CheckReplacement(p.owner, o.af, o.id, false, true); err != nil {
			return err
		}
	}
	for _, u := range d.uplinks {
		gate := u.gate()
		af, prefix, _, err := gateEntry(gate.endpoint)
		if err != nil {
			return err
		}
		id := headend.ID{VRF: gate.vrf, Prefix: prefix}
		key := p.groups.byOutput[headendOutput{af: af, id: id}]
		if key != "" && (named[key] || p.groups.groups[key].endedBy != v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION) {
			return fmt.Errorf("MUP gate %s held by group %q", id, key)
		}
		goal.reserved[headendOutput{af: af, id: id}] = "gate"
		if err = p.headend.CheckReplacement(p.owner, af, id, true, false); err != nil {
			return err
		}
	}
	return nil
}

func (p *PluginOps) checkForwardingQuotaLocked(g *groupTxn, services int) error {
	quota := p.quotas.MaxHeadendEntries
	if quota < 0 {
		return nil
	}
	count := len(p.groups.byOutput) + len(g.claimed) + services
	for k := range g.next {
		if old := p.groups.groups[k]; old != nil {
			count -= len(old.headends)
		}
	}
	if count > quota {
		return &QuotaError{What: "forwarding entries", Declared: count, Quota: quota}
	}
	return nil
}

func refusedMUPAddition(err error) bool {
	var quota *QuotaError
	return errors.As(err, &quota) || errors.Is(err, ErrLeaseHeld) || errors.Is(err, bpf.ErrEntryOwnerMismatch)
}

func (p *PluginOps) applyCompositionTxnLocked(txn *applyTxn) error {
	d, err := p.normalizeComposition(txn.composition)
	goal := &forwardingGoal{txn: txn, desired: d}
	if err == nil {
		err = p.checkForwardingLocked(goal)
		if d.pruneMUP && refusedMUPAddition(err) && !p.isStale(txn) {
			if pruneErr := p.pruneMUPOmissionsLocked(txn.composition); pruneErr != nil {
				err = fmt.Errorf("%w (MUP removal: %v)", err, pruneErr)
			}
		}
	}
	if err != nil {
		p.mu.Lock()
		if p.currentRevisionLocked(txn) {
			// A later refused replacement ends the retry of an incomplete
			// group write. Let the group store remove its unrecorded entries.
			// Keep the route barrier until a replacement supplies forwarding.
			if p.forward != nil && p.groups.unsure && p.groups.unsureCompositionSeq == p.forward.txn.seq && txn.seq > p.forward.txn.seq {
				p.forward.abandoned = true
				p.forwardPending.Store(false)
			}
			p.outputFailure = err.Error()
		}
		p.mu.Unlock()
		return err
	}
	if p.isStale(txn) {
		return nil
	}
	goal.skipWarning = p.forward != nil && p.forward.done && reflect.DeepEqual(p.forward.desired.peers, d.peers)
	p.forward = goal
	p.forwardPending.Store(true)
	if (!p.advertiseDeclHeld.Load() || p.advertiseDeclSeq < txn.seq) && !p.newerAdvertisePublishingLocked(txn.seq) {
		p.holdAdvertiseDeclLocked(d.routes, txn.seq)
		p.routeHoldsForLocked(txn)
		p.composed = true
	}
	p.markApplied(txn)
	return p.finishForwardingLocked()
}

// newerAdvertisePublishingLocked reports whether the Publish under way
// applies an ADVERTISE committed after seq. A composition staged before it
// then writes its forwarding and leaves the routes to that declaration, as
// it would had the ADVERTISE been applied first. Called with applyMu held;
// it takes p.mu.
func (p *PluginOps) newerAdvertisePublishingLocked(seq uint64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.publishingAdvertise > seq
}

// Guest revisions start over at each instance. A refresh of inherited
// forwarding must not report that revision or clear a newer refusal.
// The caller holds p.mu.
func (p *PluginOps) currentRevisionLocked(txn *applyTxn) bool {
	return txn.composition != nil && p.desiredRevision == txn.composition.DesiredRevision && p.lastDesired[txn.kind] == txn.seq
}

func (p *PluginOps) retryForwarding() {
	if !p.forwardPending.Load() {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	ready := p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if ready && p.forward != nil && !p.forward.done && !p.inheritedExpired(p.forward.txn) {
		if err := p.refreshForwardingLocked(); err != nil && !p.forward.done {
			p.mu.Lock()
			if p.currentRevisionLocked(p.forward.txn) {
				p.outputFailure = err.Error()
			}
			p.mu.Unlock()
		}
	}
}

// While forwarding is incomplete leave old values under their original
// keys. Once pruning has begun only unchanged values can stay.
func (p *PluginOps) behindBarrier(r AdvertisedRoute) (AdvertisedRoute, bool) {
	if p.forward == nil || p.forward.done || p.forward.added || !p.composed || p.advertiseDeclSeq != p.forward.txn.seq {
		return r, true
	}
	h, ok := p.advertise.liveRoute(p.owner, r.key())
	if !ok || h.id() != r.id() {
		return r, false
	}
	if reflect.DeepEqual(h, r) {
		return r, true
	}
	if p.forward.pruned || !reflect.DeepEqual(h.RouteTargets, r.RouteTargets) || p.sidIsOwned(h) != nil {
		return r, false
	}
	return h, true
}

// A new declaration or partial SID withdrawal invalidates the index.
// Rebuild it once, then retry only keys still holding up the prune.
func (p *PluginOps) withdrawBeforePruneLocked() error {
	if p.advertise == nil || !p.advertiseDeclHeld.Load() {
		return p.payRebuildWithdrawLocked()
	}
	var err error
	switch {
	case p.index == nil || p.withdrawalOwed():
		_, err = p.reconcileAdvertisedLocked(context.Background(), standingRoutes)
	case len(p.index.withdrawing) > 0:
		_, err = p.refreshKeysLocked(context.Background(), maps.Clone(p.index.withdrawing))
	}
	if p.withdrawalOwed() || (p.index != nil && len(p.index.withdrawing) > 0) {
		return err
	}
	return nil
}

func (p *PluginOps) finishForwardingLocked() error {
	goal := p.forward
	current := p.composed && p.advertiseDeclSeq == goal.txn.seq
	wasPruned := goal.pruned
	err := p.withdrawBeforePruneLocked()
	if err != nil && current && !goal.added && !p.inputLost() {
		if addErr := p.addForwardingLocked(goal); addErr == nil {
			goal.added = true
			// The withdrawal remains owed. The new routes can now go out.
			err = errors.Join(err, p.applyStandingRoutesLocked())
		} else {
			err = errors.Join(err, addErr)
		}
	} else if err == nil && !p.inputLost() {
		err = p.writeForwardingLocked(goal)
	}
	if p.inputLost() {
		return errInputLostDuringMove
	}
	if err != nil {
		if current && goal.pruned && !wasPruned && p.advertise != nil {
			_, withdrawErr := p.reconcileAdvertisedLocked(context.Background(), standingRoutes)
			err = errors.Join(err, withdrawErr)
		}
		p.mu.Lock()
		if p.currentRevisionLocked(goal.txn) {
			p.outputFailure = err.Error()
		}
		waiting := int(p.waiting.Load())
		p.mu.Unlock()
		return &RoutesWaitingError{Declared: len(goal.desired.routes), Waiting: waiting, Err: err}
	}
	goal.done = true
	if !p.inheritedGoal() {
		p.keptServices = nil
	} else {
		// The services are the inherited set's now: they go at its
		// deadline, with its headends, not at an earlier one carried
		// from the instance before.
		for key, since := range p.keptServices {
			p.keptServices[key] = later(since, goal.txn.inherited)
		}
	}
	if !goal.skipWarning {
		p.warnEVPNHeadroom(goal.desired.peers)
	}
	p.mu.Lock()
	p.forwardPending.Store(false)
	// This instance may have declared a later revision that was refused.
	// Report what finished while keeping the refusal of the later one.
	if !p.inheritedGoal() && p.lastApplied[goal.txn.kind] == goal.txn.seq {
		p.appliedRevision = goal.txn.composition.DesiredRevision
	}
	if p.currentRevisionLocked(goal.txn) {
		p.outputFailure = ""
	}
	p.mu.Unlock()
	if !current || p.advertise == nil {
		return nil
	}
	p.markRoutesReplayed()
	return p.applyStandingRoutesLocked()
}

func (goal *forwardingGoal) notePrune(old *outputGroup) {
	if old == nil || goal.pruned {
		return
	}
	for key := range old.headends {
		if kind, kept := goal.reserved[key]; !kept || kind == "gate" {
			goal.pruned = true
			return
		}
	}
}

func (p *PluginOps) writeForwardingLocked(goal *forwardingGoal) error {
	d := goal.desired
	// A failed addition alone cannot invalidate the old route. A service
	// prune or a group replacement that drops keys can remove forwarding
	// even when a later write fails.
	if p.serviceEntries != 0 {
		n, err := p.services.combinedCount(p.owner, d)
		if err != nil {
			return err
		}
		if n > d.serviceCount {
			goal.pruned = true
		}
	}
	p.serviceEntries = -1
	if err := p.services.prune(p.owner, d.uplinks, d.peers); err != nil {
		return err
	}
	if p.services == nil {
		p.serviceEntries = 0
	}
	if err := p.applyComposedHeadends(goal); err != nil {
		return err
	}
	if p.services == nil {
		return nil
	}
	err := p.applyServicesLocked(d)
	p.mu.Lock()
	sweep := p.restoredSweepDueLocked(goal.txn.inputEpoch)
	p.mu.Unlock()
	if sweep && p.services.holdsRestoredEVPN(p.owner) {
		err = errors.Join(err, p.sweepRestoredEVPNLocked())
	}
	if err == nil && !p.services.holdsRestoredEVPN(p.owner) {
		p.serviceEntries = d.serviceCount
	}
	return err
}

func (p *PluginOps) remainingQuota(services int) int {
	if p.quotas.MaxHeadendEntries < 0 {
		return -1
	}
	return max(0, p.quotas.MaxHeadendEntries-services)
}
func (p *PluginOps) headendQuota() int {
	n := p.serviceEntries
	if p.forward != nil && !p.forward.done && !p.forward.abandoned {
		n = max(n, p.forward.desired.serviceCount)
	}
	return p.remainingQuota(n)
}

// Groups must leave room for the accepted composition even when only
// part of its forwarding has reached the maps.
func (p *PluginOps) checkReservedLocked(g *groupTxn) error {
	goal := p.forward
	if goal == nil || goal.done || goal.abandoned {
		return nil
	}
	for o := range g.claimed {
		if _, held := goal.reserved[o]; held {
			return fmt.Errorf("headend %s is reserved by the composition", o.id)
		}
	}
	d := goal.desired
	n := d.serviceCount + len(d.v4) + len(d.v6)
	if old := p.groups.groups[""]; old != nil {
		n -= len(old.headends)
	}
	return p.checkForwardingQuotaLocked(g, n)
}
func (p *PluginOps) discardForwardingLocked() {
	p.forward = nil
	p.serviceEntries = 0
	p.forwardPending.Store(false)
}

// A full refresh also follows changes to the host's forwarding identifiers.
// A VRF binding notification only changes the advertised routes.
func (p *PluginOps) refreshForwardingLocked() error {
	goal := p.forward
	if goal == nil || goal.abandoned || p.inheritedExpired(goal.txn) {
		return nil
	}
	raw := goal.txn.composition
	if goal.done && len(raw.MupUplinks)+len(raw.ForwardingHeadends) == 0 {
		return nil
	}
	d, err := p.normalizeForwarding(raw)
	if err != nil {
		goal.done = false
		p.forwardPending.Store(true)
		return err
	}
	old := goal.desired
	d.routes = old.routes
	if reflect.DeepEqual(old, d) && (goal.done || !p.inheritedGoal()) {
		if goal.done {
			return nil
		}
		return p.finishForwardingLocked()
	}
	next := &forwardingGoal{txn: goal.txn, desired: d, pruned: goal.pruned}
	if err = p.checkForwardingLocked(next); err != nil {
		return err
	}
	p.forward = next
	p.forwardPending.Store(true)
	return p.finishForwardingLocked()
}

// A failed withdrawal delays removals. Keep the old headends in the
// composition group and write services without pruning their old keys.
// Leave the barrier closed if both sets cannot fit at once.
func (p *PluginOps) addForwardingLocked(goal *forwardingGoal) error {
	d := goal.desired
	if old := p.groups.groups[""]; old != nil {
		for o, e := range old.headends {
			if kind, keep := goal.reserved[o]; keep && kind != "gate" {
				continue
			}
			name, ok := heldVRFName(p.vrfs, o.id.VRF)
			if !ok {
				return fmt.Errorf("VRF %d no longer exists", o.id.VRF)
			}
			h := declaredHeadend{HeadendDesired: o.desired(&e), VRFName: name}
			if o.af == AFv4 {
				d.v4 = append(d.v4, h)
			} else {
				d.v6 = append(d.v6, h)
			}
		}
	}
	services, err := p.services.combinedCount(p.owner, d)
	if err != nil {
		return err
	}
	n := len(p.groups.byOutput) + len(d.v4) + len(d.v6) + services
	if old := p.groups.groups[""]; old != nil {
		n -= len(old.headends)
	}
	if q := p.quotas.MaxHeadendEntries; q >= 0 && n > q {
		return &QuotaError{What: "forwarding entries", Declared: n, Quota: q}
	}
	// Unclaimed predecessor entries still protect routes awaiting
	// withdrawal. Even a full map must leave those entries alone.
	if err := p.applyHeadendGroups([]groupDeclared{{v4: d.v4, v6: d.v6}}); err != nil {
		return err
	}
	if d.serviceCount == 0 {
		return nil
	}
	p.serviceEntries = -1
	s := p.services
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.updateUplinks(p.owner, d.uplinks, true, false); err != nil {
		return err
	}
	return s.updateEVPN(p.owner, d.peers, true, false)
}

// A partial service write or a restored inventory invalidates the count.
// Refresh it once before the next independent headend or group apply.
func (p *PluginOps) countServicesLocked() error {
	if p.serviceEntries >= 0 {
		return nil
	}
	n, err := p.services.combinedCount(p.owner, compositionDesired{})
	if err == nil {
		p.serviceEntries = n
	}
	return err
}
