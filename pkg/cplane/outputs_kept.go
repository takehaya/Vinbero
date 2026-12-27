package cplane

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

// A registration that replaces a running plugin with an input policy hands
// the owner's outputs on. With nothing changed the new instance inherits the
// groups themselves (inheritGroups). With something changed -- the
// configuration, the scope, a capability, a limit -- or with a declaration
// the old instance left unapplied, the host keeps the outputs the new
// registration still allows, and removes the others at once. What it keeps
// serves while the new instance declares its own state.
//
// The host accepts a GROUPS commit even if applying it fails. The failed
// groups stay pending and output status reports the failure. A headend
// changes groups only on a complete apply, including a component applied
// separately. Service entries pass to the first successful composition.
// A partial write leaves the holds and the last complete group records in
// place, except for removals checked by recheckRemovedLocked.
//
// At the deadline a headend or service entry stays only if the latest
// pending declaration names it with the same value. Check again after
// restoredRetryEvery without changing the hold. Compare headends with
// their records and service entries with the maps.
//
// A groups_complete sweep removes omitted keyed headends. A composition
// removes omitted headends of the old composition and omitted service
// entries. Until then the host holds each headend in its own group, as
// for restored entries (groups_restored.go). keptGroup distinguishes the
// two. Advertisements and local SIDs can be confirmed individually
// (routeHoldsForLocked, ConfirmDeclared).
//
// The deadline is restoredHold after the registration that first kept
// the output. Registering again does not extend it. What the instance
// in between declared itself is kept from the later registration on: a headend
// and a local SID carry it on the group or allocation, a route or service
// entry in outputHolds. A confirmed SID allocation can still have a pending
// change to its settings (ConfirmDeclared).
//
// To make room for a declaration, the host first drops unclaimed kept
// headends of this owner in the family whose map is full. For the owner's
// quota or a second full map it retries without them in both families.
// While a composition waits, a GROUPS apply frees no space this way.
// Removing held entries never counts against the owner's quota.
//
// A lost input says nothing about what is kept: with on_input_loss keep, the
// cleanup leaves what the new instance has not declared, but for the
// advertisements, to these bounds (keepsOnCleanupLocked). Any other cleanup
// removes it.
//
// A predecessor that did not follow its input to the end -- its input failed,
// a cleanup or the removal of a condemned group is owed, a trap or a loss was
// not repaired, or it was stopped -- leaves nothing to keep (leavesKeepable):
// its owner is flushed. Events it was never handed are no such reason: the
// new instance's replay starts after them and says what they said. Nor is an
// output that could not be written or removed.

// leavesKeepable reports whether a successor whose registration changed may
// keep what this retired generation installed.
func (p *PluginOps) leavesKeepable() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.followedInputLocked()
}

// holdsLeft reports whether p holds anything an earlier instance left that p
// has not declared: restored outputs, or outputs kept from the instance it
// replaced.
func (p *PluginOps) holdsLeft() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.keepsReplaced() || len(p.groups.restored()) > 0 || p.hasUnadoptedSIDs() ||
		p.services.holdsRestoredEVPN(p.owner)
}

// keepsReplaced reports whether p holds anything kept from the instance it
// replaced that p has not declared. The caller holds applyMu.
func (p *PluginOps) keepsReplaced() bool {
	return p.inheritedGoal() || len(p.keptRoutes)+len(p.keptServices) > 0 || p.groups.keepsAny() || len(p.undeclaredSIDs(true)) > 0
}

// keepOutputs takes over what the retired generation old installed under the
// owner: it removes what p's registration does not allow, routes first and
// local SIDs last, and keeps the rest until p declares it (see above). It
// returns how much it removed. On an error the caller flushes. Both share
// applyMu (one manager).
func (p *PluginOps) keepOutputs(ctx context.Context, old *PluginOps, now time.Time) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.groups.sources == nil {
		return 0, errors.New("no source tracker, so nothing would bound what is kept")
	}
	p.serviceEntries = -1
	p.mu.Lock()
	p.clearGroupsLocked()
	p.mu.Unlock()
	removed, err := p.removeForbiddenLocked(ctx, old, now)
	if err != nil {
		return removed, err
	}
	p.carryRestoredLocked(old)
	// An owner lookup can fail after a successful removal. Only carry
	// restart protection for headends the new inventory still holds.
	maps.DeleteFunc(p.groups.left, func(o headendOutput, _ struct{}) bool {
		_, held := p.groups.byOutput[o]
		return !held
	})
	if err := p.startKeptLocked(old, now); err != nil {
		return removed, err
	}
	p.inheritWorkLocked(old, now)
	p.groups.sources.wake()
	return removed, nil
}

// removeForbiddenLocked removes what p's capabilities, scope and claims do
// not cover, and takes over old's ADVERTISE declaration less what p may not
// advertise. The caller holds applyMu.
func (p *PluginOps) removeForbiddenLocked(ctx context.Context, old *PluginOps, now time.Time) (int, error) {
	if p.localSIDs != nil {
		// No route is withdrawn while the inventory may be past memory.
		if err := p.localSIDs.CatchUp(); err != nil {
			return 0, err
		}
	}
	removed, err := p.takeOverRoutesLocked(ctx, old)
	if err != nil {
		return removed, err
	}
	if err := p.services.keepUplinks(p.owner, p.mayKeepUplink); err != nil {
		return removed, err
	}
	var held [2][]HeadendDesired
	n, err := p.pruneOutOfScopeHeadendsLocked(&held)
	removed += n
	if err != nil {
		// A failed deletion can leave just an owner record. Read both
		// maps again before resorting to a full flush.
		n, err = p.pruneOutOfScopeHeadendsLocked(&held)
		removed += n
		if err != nil {
			return removed, err
		}
	}
	// Adopt before pruning SIDs so their dependent headends go first.
	p.groups.reset()
	if err := p.holdHeadendsLocked(old.groupDeadlinesLocked(now), &held); err != nil {
		return removed, err
	}
	n, _, err = p.pruneOutOfScopeLocalSIDsLocked(ctx)
	removed += n
	if err != nil {
		return removed, err
	}
	if p.localSIDs != nil {
		err = p.localSIDs.SweepLeftovers(p.owner)
	}
	return removed, err
}

// Withdraw standalone and held headends first. A keyed group or composition
// must change as a unit, so wait for its replacement. Caller holds applyMu.
func (p *PluginOps) removeSIDHeadendsLocked(drop func(AllocatedSID) bool) error {
	prefixes := p.localSIDs.dispatchPrefixes(p.owner, drop)
	if len(prefixes) == 0 || p.headend == nil {
		return nil
	}
	if h := p.headendHolds[p.owner]; h != nil || !p.strictInputs {
		return p.dropSIDHeadendsLocked(h, prefixes)
	}
	references := func(v4, v6 []declaredHeadend) bool {
		match := func(d declaredHeadend) bool { return d.paths.targetsSID(prefixes) || targetsSID(*d.Entry, prefixes) }
		return slices.ContainsFunc(v4, match) || slices.ContainsFunc(v6, match)
	}
	inUse := errors.New("a forwarding declaration still targets the local SID")
	if f := p.forward; f != nil && !f.abandoned && references(f.desired.v4, f.desired.v6) {
		return inUse
	}
	for _, pg := range p.admitted {
		if references(pg.v4, pg.v6) {
			return inUse
		}
	}
	var remove []string
	for key, g := range p.groups.groups {
		for _, entry := range g.headends {
			if p.pathTargetsSID(entry, prefixes) {
				if !isRestoredKey(key) {
					return inUse
				}
				remove = append(remove, key)
				break
			}
		}
	}
	if len(remove) == 0 && p.groups.unsure {
		return errors.New("awaiting repair of an interrupted group write")
	}
	return p.removeHeldLocked(remove)
}

// Index by prefix length because a segment can carry SID argument bits.
func (l *LocalSIDSet) dispatchPrefixes(owner bpf.OwnerTag, drop func(AllocatedSID) bool) map[int]map[netip.Addr]bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	prefixes := map[int]map[netip.Addr]bool{}
	add := func(got AllocatedSID) {
		if !drop(got) {
			return
		}
		bits := cmp.Or(int(got.prefixLen), 128)
		if prefixes[bits] == nil {
			prefixes[bits] = map[netip.Addr]bool{}
		}
		prefixes[bits][netip.PrefixFrom(got.SID, bits).Masked().Addr()] = true
	}
	for _, got := range l.live[owner] {
		add(got)
	}
	for _, got := range l.draining[owner] {
		add(got)
	}
	return prefixes
}

func targetsSID(entry bpf.HeadendEntry, prefixes map[int]map[netip.Addr]bool) bool {
	for _, segment := range entry.Segments[:min(int(entry.NumSegments), len(entry.Segments))] {
		for bits, addresses := range prefixes {
			if addresses[netip.PrefixFrom(netip.AddrFrom16(segment), bits).Masked().Addr()] {
				return true
			}
		}
	}
	return false
}

// takeOverRoutesLocked keeps the routes the owner originates that p may
// advertise, as they are on the wire, and withdraws the others. A withdrawal
// of all of them the owner still owes is paid first. The caller holds applyMu.
func (p *PluginOps) takeOverRoutesLocked(ctx context.Context, old *PluginOps) (int, error) {
	if p.advertise == nil {
		return 0, nil
	}
	if err := p.payRebuildWithdrawLocked(); err != nil {
		return 0, err
	}
	p.restrictOwnerRoutesLocked()
	owned := p.sidSnapshot()
	keep := map[string]struct{}{}
	for _, r := range p.advertise.LiveRoutes(p.owner) {
		if _, state, _ := p.routeEligibilityLocked(r, owned, p.advertiseGuard, p.composed); state == routeReady {
			keep[r.key()] = struct{}{}
		}
	}
	n, _, err := p.advertise.WithdrawExcept(ctx, p.owner, keep)
	p.countOwnerWaitsLocked(nil)
	return n, err
}

// mayKeepUplink reports whether p's registration allows a MUP uplink an
// earlier instance installed: what it allows for the uplink's gate. The rest
// of what a composition's service entries need cannot have changed, for the
// input policy delegates it (ErrInputPolicyHeld) and a registration without
// the capability a delegation needs is refused.
func (p *PluginOps) mayKeepUplink(u uplinkDesired) bool {
	endpoint, err := netip.ParseAddr(u.endpoint)
	return err == nil && p.caps.Has(wasm.CapHeadend) && p.guard.checkUplinkGate(endpoint) == nil
}

// unrecordedEndedBy is what ends an entry the store has no group for, which
// a failed apply can leave: a composition for a plugin that declared one.
func (p *PluginOps) unrecordedEndedBy() v1.PluginApplyKind {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.desiredRevision != 0 {
		return v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	}
	return v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS
}

// carryRestoredLocked takes over which of old's outputs an earlier run of the
// daemon left, and when those not declared since go, so that they keep
// waiting for the restart's decision (Manager.settleRestartDecision). A
// decision already made for p stays. The caller holds applyMu.
func (p *PluginOps) carryRestoredLocked(old *PluginOps) {
	p.rebuildPaths()
	p.groups.left, old.groups.left = old.groups.left, nil
	old.mu.Lock()
	st := old.restoredState
	old.mu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.restoredState.kept = st.kept
	if st.decided && !p.restoredState.decided {
		// p's first replay begins after this.
		p.decideRestoredLocked(st.at)
	}
}

// outputHolds tracks each entry's deadline. Only installed or still restorable
// outputs enter the next generation. No transaction or epoch owns a hold.
type outputHolds[K comparable] map[K]time.Time

func (h outputHolds[K]) carry(key K, old outputHolds[K], now time.Time) {
	since, under := old[key]
	if !under {
		since = now
	}
	h[key] = since
}

// expire removes entries whose original deadlines have passed. The
// caller can spare a matching entry by taking it out of due. An error
// leaves the removal owed, including when no replay follows.
func (h outputHolds[K]) expire(b *keptBounds, remove func(map[K]bool) error) error {
	due := map[K]bool{}
	for key, since := range h {
		if b.passed(since) {
			due[key] = true
		}
	}
	if len(due) == 0 {
		return nil
	}
	if err := remove(due); err != nil {
		return err
	}
	for key := range due {
		delete(h, key)
	}
	return nil
}

// holdKey follows a route across binding edits, even while it is off the
// wire. The binding supplies the RD, including the one inside opaque NLRI.
func (r AdvertisedRoute) holdKey() string {
	r.RD = r.VRF
	if prefix, err := netip.ParsePrefix(r.Prefix); err == nil {
		r.Prefix = prefix.Masked().String()
	}
	if spec, ok := bgp.LookupOpaqueFamily(r.Family); ok && spec.HasRD && spec.RDOffset+8 <= len(r.OpaqueNLRI) {
		raw := slices.Clone(r.OpaqueNLRI)
		clear(raw[spec.RDOffset : spec.RDOffset+8])
		if key, err := bgp.FrameOpaqueBytes(spec, raw); err == nil {
			r.OpaqueRouteKey = string(key)
		}
	}
	return r.key()
}

func (p *PluginOps) startKeptLocked(old *PluginOps, now time.Time) error {
	if p.localSIDs != nil {
		p.localSIDs.MarkAwaitingRedeclare(p.owner, now)
	}
	if p.advertise != nil {
		p.keptRoutes = outputHolds[string]{}
		for _, routes := range [][]AdvertisedRoute{p.advertiseDecl, p.advertise.LiveRoutes(p.owner)} {
			for _, r := range routes {
				p.keptRoutes.carry(r.holdKey(), old.keptRoutes, now)
			}
		}
	}
	p.keptServices = outputHolds[serviceOutput]{}
	return p.services.selectServices(p.owner, compositionDesired{}, nil, func(key serviceOutput, _ bool) bool {
		p.keptServices.carry(key, old.keptServices, old.forwardSince(now))
		return true
	}, false)
}

func (p *PluginOps) expireRoutesLocked(due map[string]bool) error {
	keep := func(r AdvertisedRoute) bool { return !due[r.holdKey()] }
	p.filterRoutesLocked(keep)

	defer p.countOwnerWaitsLocked(due)

	return p.advertise.withdrawMatching(context.Background(), p.owner, func(r AdvertisedRoute) bool { return !keep(r) })
}

// expireKept removes the outputs kept from the replaced instance that no
// declaration ended within restoredHold of the registration that first kept
// them: routes before what they lead to, and local SIDs last. It
// returns how long until the next are due, zero when nothing waits. A removal
// that fails is tried again, and holds back only the local SIDs, which the
// outputs left may lead to.
func (p *PluginOps) expireKept() time.Duration {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	b := keptBounds{now: time.Now(), hold: p.restoredHold()}
	p.mu.Lock()
	st, removes := p.restoredState, p.gen.removesOwnerState()
	// A held set may precede the first output. Check it even when
	// nothing reached the maps. At most one set per apply kind waits.
	for k, t := range p.pending {
		if !t.inherited.IsZero() && b.passed(t.inherited) {
			if removes {
				delete(p.pending, k)
				p.edits.retry(1)
			} else {
				b.retry()
			}
		}
	}
	p.mu.Unlock()
	if removes && p.pathCleanupDue() && p.sweepPathsLocked() != nil {
		b.retry()
	}
	if !p.keepsReplaced() {
		return b.next
	}
	if !removes {
		return restoredRetryEvery
	}
	removed := func(what string, err error) {
		if err == nil {
			return
		}
		p.logger.Warn("could not remove what the replaced instance left and its successor did not declare; retrying",
			zap.String("outputs", what), zap.Error(err))
		b.retry()
	}
	removed("routes", p.keptRoutes.expire(&b, p.expireRoutesLocked))
	removed("inherited forwarding", p.expireWorkLocked(&b))
	// Normalize only when a hold is due, outside mu. Both normalization
	// paths resolve VRF names, and a failed resolution supplies no values.
	// Read both kinds at once: the worker can move an entry from a pending
	// group to a composition between two reads, and neither would name it.
	pending := sync.OnceValues(func() (compositionDesired, []*pendingGroup) {
		p.mu.Lock()
		txn, groups := p.expiryDeclarationsLocked()
		p.mu.Unlock()
		if txn != nil && txn.inherited.IsZero() {
			if p.forward != nil && txn == p.forward.txn {
				return p.forward.desired, groups
			}
			if d, err := p.normalizeComposition(txn.composition); err == nil && !txn.pathDenied {
				return d, groups
			}
		}
		return compositionDesired{}, groups
	})
	removed("service entries", p.keptServices.expire(&b, func(due map[serviceOutput]bool) error {
		p.serviceEntries = -1
		d, _ := pending()
		return p.services.selectServices(p.owner, d, due, func(key serviceOutput, match bool) bool {
			if due[key] && match {
				delete(due, key)
				b.wait(restoredRetryEvery)
			}
			return !due[key]
		}, false)
	}))
	due := slices.DeleteFunc(p.groups.kept(), func(key string) bool {
		return !b.passed(p.groups.groups[key].since)
	})
	if len(due) > 0 {
		matches := p.matchingHeadendsLocked(pending())
		due = slices.DeleteFunc(due, func(key string) bool {
			if matches[key] {
				b.wait(restoredRetryEvery)
			}
			return matches[key]
		})
		removed("headends", p.removeHeldLocked(due))
	}
	p.expireKeptSIDsLocked(&b, st)
	return b.next
}

// expiryDeclarationsLocked includes the latest commit while Publish waits
// for applyMu. A failed replay cannot protect entries with declarations
// the next start marker will discard. The caller holds applyMu and mu.
func (p *PluginOps) expiryDeclarationsLocked() (*applyTxn, []*pendingGroup) {
	if !p.inputReplaying && !p.inputReady {
		return p.waitingCompositionLocked(), nil
	}
	groups := slices.Collect(maps.Values(p.groupDecl))
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	for _, t := range p.staged {
		if t.kind == kind && (t.seq == 0 || t.seq >= p.lastDesired[kind]) {
			return t, groups
		}
	}
	if t := p.publishingComposition; t != nil && !p.isStaleLocked(t) && t.seq > p.lastApplied[kind] {
		return t, groups
	}
	return p.waitingCompositionLocked(), groups
}

// pendingGroupsLocked snapshots the declarations before resolving any
// names. The caller holds applyMu.
func (p *PluginOps) pendingGroupsLocked() []*pendingGroup {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Collect(maps.Values(p.groupDecl))
}

// matchingHeadendsLocked compares only the latest pending declarations
// with the recorded holds. Oversized groups have no decoded headends. A
// group above the owner's quota on its own can never be applied, so it
// protects nothing, or it would keep the others out for good
// (normalizeComposition refuses such a composition). The caller holds
// applyMu.
func (p *PluginOps) matchingHeadendsLocked(d compositionDesired, groups []*pendingGroup) map[string]bool {
	matches := map[string]bool{}
	check := func(v4, v6 []declaredHeadend) {
		for af, set := range [][]declaredHeadend{v4, v6} {
			for _, h := range set {
				o := headendOutput{af: AddressFamily(af), id: h.ID()}
				if e, ok := p.groups.value(o); ok && p.matchesHeadend(e, h) {
					matches[restoredKey(o)] = true
				}
			}
		}
	}
	check(d.v4, d.v6)
	quota := p.quotas.MaxHeadendEntries
	for _, pg := range groups {
		if quota >= 0 && len(pg.g.Headends) > quota {
			continue
		}
		if ok, _ := p.groups.sources.declarable(pg.g); !ok {
			continue
		}
		// A plain group needs no path decision while waiting for publication.
		if p.admitted[pg.g.Key] != pg && slices.ContainsFunc(pg.g.Headends, func(h *v1.PluginHeadendEntry) bool { return len(h.GetPaths()) != 0 }) {
			continue
		}
		if g, err := p.normalizeGroup(pg.g); err == nil {
			check(g.v4, g.v6)
		}
	}
	return matches
}

// expireKeptSIDsLocked is expireKept for the local SIDs. One an earlier run of
// the daemon had left waits for the restart's decision too, which wakes the
// sweeper: until then peers may still route to it. The caller holds applyMu.
func (p *PluginOps) expireKeptSIDsLocked(b *keptBounds, st restoredState) {
	due := func(got AllocatedSID) bool {
		if !got.keptFromReplaced() {
			return false
		}
		since := got.keptSince
		if got.restored {
			if !st.decided {
				return false
			}
			since = later(since, st.at)
		}
		return b.passed(since)
	}
	// Every one is asked, for the time until the next.
	waiting := p.undeclaredSIDs(true)
	if len(slices.DeleteFunc(waiting, func(got AllocatedSID) bool { return !due(got) })) == 0 {
		return
	}
	if b.failed || p.expireUnadoptedSIDsLocked(due) {
		b.retry()
	}
}

// keptBounds is one run of expireKept: next is how long until the next bound
// or retry, zero with none, and failed is set once a removal failed.
type keptBounds struct {
	now    time.Time
	hold   time.Duration
	next   time.Duration
	failed bool
}

// passed reports whether what is kept since then is due, and counts it towards
// next if not.
func (b *keptBounds) passed(since time.Time) bool {
	wait := since.Add(b.hold).Sub(b.now)
	if wait <= 0 {
		return true
	}
	b.wait(wait)
	return false
}

func (b *keptBounds) retry() {
	b.failed = true
	b.wait(restoredRetryEvery)
}

func (b *keptBounds) wait(d time.Duration) {
	if b.next == 0 || d < b.next {
		b.next = d
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// removeHeldLocked removes the given groups the host holds: together, and if
// that fails each on its own, so one failure holds back no other. The caller
// holds applyMu.
func (p *PluginOps) removeHeldLocked(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	items := make([]groupDeclared, 0, len(keys))
	for _, key := range keys {
		items = append(items, groupDeclared{key: key, removal: true})
	}
	if p.applyHeadendGroups(items) == nil {
		return nil
	}
	return errors.Join(p.applyApartLocked(eachGroup(items), nil)...)
}

// keepPredecessor makes p keep what old installed and p's registration still
// allows, until p declares it. It reports whether it did; otherwise the
// caller flushes.
func (m *Manager) keepPredecessor(ctx context.Context, reg Registration, p, old *plugin) bool {
	if !old.ops.leavesKeepable() {
		return false
	}
	removed, err := p.ops.keepOutputs(ctx, old.ops, time.Now())
	if err != nil {
		m.logger.Warn("could not keep the outputs of the previous instance; flushing instead",
			zap.String("plugin", reg.Name), zap.Error(err))
		return false
	}
	m.settleRestartDecision(p)
	// Nothing old was not handed can reach p: what p keeps ends with a
	// declaration made after p's own replay.
	m.ownerFlushed(reg.Name)
	m.logger.Info("kept the outputs of the previous instance until the new one declares its own",
		zap.String("plugin", reg.Name), zap.Int("removed_out_of_scope", removed))
	return true
}

// trimRouteHoldsLocked ends the hold of a route withdrawn for its SID
// once neither the live set nor the declaration can bring it back.
func (p *PluginOps) trimRouteHoldsLocked() {
	present := map[string]bool{}
	for _, routes := range [][]AdvertisedRoute{p.advertiseDecl, p.advertise.LiveRoutes(p.owner)} {
		for _, r := range routes {
			present[r.holdKey()] = true
		}
	}
	for k := range p.keptRoutes {
		if !present[k] {
			delete(p.keptRoutes, k)
		}
	}
}
