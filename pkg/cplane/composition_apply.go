package cplane

import (
	"context"
	"errors"
	"fmt"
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
	destructive bool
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
	p.matchInstalledPaths(d, resolved)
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
	goal.destructive = goal.destructive || p.replacesForwardingLocked(g, d)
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

func refusedForwardingAddition(err error) bool {
	var quota *QuotaError
	return errors.As(err, &quota) || errors.Is(err, ErrLeaseHeld) || errors.Is(err, bpf.ErrEntryOwnerMismatch)
}

func (p *PluginOps) applyCompositionTxnLocked(txn *applyTxn) error {
	d, err := p.normalizeComposition(txn.composition)
	goal := &forwardingGoal{txn: txn, desired: d}
	if err == nil {
		if !txn.accepted {
			var next pathView
			next.include(d.v4, d.v6)
			err = p.checkPathQuota(p.usage.composition, next)
			txn.pathDenied, txn.accepted = err != nil, err == nil
		}
		if err == nil {
			err = p.checkForwardingLocked(goal)
		}
		if d.pruneMUP && refusedForwardingAddition(err) && !p.isStale(txn) {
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
				p.setForwardLocked(p.forward)
				p.forwardPending.Store(false)
				p.observeForwardingLocked()
			}
			p.outputFailure = err.Error()
		}
		p.mu.Unlock()
		return err
	}
	if p.isStale(txn) {
		return nil
	}
	goal.skipWarning = p.forward != nil && !p.forwardPending.Load() && !p.forward.abandoned && reflect.DeepEqual(p.forward.desired.peers, d.peers)
	p.setForwardLocked(goal)
	p.forwardPending.Store(true)
	if !p.advertiseDeclHeld.Load() || p.advertiseDeclSeq < txn.seq {
		p.holdAdvertiseDeclLocked(d.routes, txn.seq)
		p.routeHoldsForLocked(txn)
		p.composed = true
	}
	p.markApplied(txn)
	return p.finishForwardingLocked()
}

// Guest revisions start over at each instance. A refresh of inherited
// forwarding must not report that revision or clear a newer refusal.
// The caller holds p.mu.
func (p *PluginOps) currentRevisionLocked(txn *applyTxn) bool {
	return txn.composition != nil && p.desiredRevision == txn.composition.DesiredRevision && p.lastDesired[txn.kind] == txn.seq
}

// A composition commit, including a forwarding-only one, goes through
// the same withdrawal barrier as a worker retry.
func (p *PluginOps) finishForwardingLocked() error {
	_, err := p.reconcileAdvertisedLocked(context.Background(), applyComposition)
	if errors.Is(err, errInputLostDuringMove) {
		return err
	}
	current := p.composed && p.advertiseDeclSeq == p.forward.txn.seq
	if err == nil && (!current || p.waiting.Load() == 0) {
		return nil
	}
	if current {
		err = errors.Join(err, p.advertiseWaitReason)
	}
	return &RoutesWaitingError{Declared: len(p.forward.desired.routes), Waiting: int(p.waiting.Load()), Err: err}
}

// A changed route can keep its old value across additions. A replacement
// of an installed value is just as destructive as removing the key. Check
// the ordinary group and the entries inherited from earlier registrations.
func (p *PluginOps) replacesForwardingLocked(g *groupTxn, d compositionDesired) bool {
	next := g.next[""]
	for key := range g.next {
		old := p.groups.groups[key]
		if old == nil {
			continue
		}
		for k, entry := range old.headends {
			if next == nil {
				return true
			}
			if replacement, ok := next.headends[k]; !ok || replacement != entry {
				return true
			}
		}
	}
	// Takeover invalidates the cached count even for empty maps.
	// If the inventory cannot be read, assume a replacement.
	if p.groups.unsure || p.countServicesLocked() != nil {
		return true
	}
	if p.serviceEntries == 0 {
		return false
	}
	// A pending goal describes requested service values, not necessarily
	// the ones installed. Even the same goal can still overwrite them.
	if p.forward == nil || p.forwardPending.Load() || p.forward.abandoned {
		return true
	}
	return !d.keepsServices(p.forward.desired)
}

// Compare the entries the maps store. A peer can be declared once per
// MAC, and adding a MAC need not change the peer or any existing FDB entry.
func (d compositionDesired) keepsServices(old compositionDesired) bool {
	uplinks := make(map[uplinkDesired]bool, len(d.uplinks))
	for _, u := range d.uplinks {
		uplinks[u] = true
	}
	for _, u := range old.uplinks {
		if !uplinks[u] {
			return false
		}
	}
	peers, macs, err := collectDesiredEVPN(d.peers)
	if err != nil {
		return false
	}
	installed, fdb, err := collectDesiredEVPN(old.peers)
	if err != nil {
		return false
	}
	for key, p := range installed {
		if next, ok := peers[key]; !ok || next.entry != p.entry {
			return false
		}
	}
	for key, peer := range fdb {
		if macs[key] != peer {
			return false
		}
	}
	return true
}

func (p *PluginOps) forwardingAppliedLocked(goal *forwardingGoal) {
	goal.destructive = false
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
	if p.composed && p.advertiseDeclSeq == goal.txn.seq {
		p.markRoutesReplayed()
	}
}

func (p *PluginOps) writeForwardingLocked(goal *forwardingGoal) error {
	p.forwardCapacity = false
	d := goal.desired
	p.serviceEntries = -1
	if err := p.services.prune(p.owner, d.uplinks, d.peers); err != nil {
		return err
	}
	if p.services == nil {
		p.serviceEntries = 0
	}
	if err := p.applyComposedHeadends(goal); err != nil {
		p.forwardCapacity = errors.Is(err, errPathCapacity)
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
	if p.forwardPending.Load() {
		n = max(n, p.forward.desired.serviceCount)
	}
	return p.remainingQuota(n)
}

// Groups must leave room for the accepted composition even when only
// part of its forwarding has reached the maps.
func (p *PluginOps) checkReservedLocked(g *groupTxn) error {
	goal := p.forward
	if !p.forwardPending.Load() {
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
	p.setForwardLocked(nil)
	p.serviceEntries = 0
	p.forwardPending.Store(false)
	p.observeForwardingLocked()
}

// A full refresh also follows changes to the host's forwarding identifiers.
// A VRF binding notification only changes the advertised routes.
func (p *PluginOps) refreshForwardingLocked() error {
	goal := p.forward
	if goal == nil || goal.abandoned || p.inheritedExpired(goal.txn) {
		return nil
	}
	raw := goal.txn.composition
	if !p.forwardPending.Load() && len(raw.MupUplinks)+len(raw.ForwardingHeadends) == 0 {
		return nil
	}
	d, err := p.normalizeForwarding(raw)
	if err != nil {
		p.forwardPending.Store(true)
		return err
	}
	old := goal.desired
	d.routes = old.routes
	if reflect.DeepEqual(old, d) && (!p.forwardPending.Load() || !p.inheritedGoal()) {
		return nil
	}
	next := &forwardingGoal{txn: goal.txn, desired: d, destructive: goal.destructive}
	if err = p.checkForwardingLocked(next); err != nil {
		p.forwardPending.Store(true)
		return err
	}
	p.setForwardLocked(next)
	p.forwardPending.Store(true)
	return nil
}

// A partial service write or a restored inventory invalidates the count.
// Refresh it before deciding what a composition replaces or checking quota.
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

func (p *PluginOps) matchInstalledPaths(d compositionDesired, resolved [][]HeadendDesired) {
	// Compare against installed ids without allocating a group before
	// acceptance. An unchanged path set must not trigger withdrawals.
	for af, set := range [][]declaredHeadend{d.v4, d.v6} {
		for i, h := range set {
			if h.paths == nil {
				continue
			}
			out := headendOutput{af: AddressFamily(af), id: resolved[af][i].ID()}
			if e, ok := p.groups.value(out); ok && p.matchesHeadend(e, h) {
				resolved[af][i].Entry = &e
			}
		}
	}
}
