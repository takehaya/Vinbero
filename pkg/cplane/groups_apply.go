package cplane

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/headend"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// settleRetry is how long a full apply that failed to remove what a failed
// apply left waits before it is tried again (settleUnsureLocked): until
// the worker's next retry, a little early so that retry is not missed.
const settleRetry = retryInterval - time.Second

// Bounds on one group declaration.
const (
	maxGroupKeyBytes = 512
	maxGroupSources  = 1024
)

// A GROUPS transaction names only the groups it changes. What the plugin
// declared and the host has not applied yet is kept by key, the latest
// declaration of a key replacing the earlier one, and applied once the
// plugin is live: at once for a live plugin, at publication for one still
// being configured or replayed. What is pending is bounded like one
// transaction: by the entry and byte limits of the GROUPS kind.
//
// A replay (the first one, one after lost input, a new instance) restates
// the plugin's whole state. It opens an epoch, which remembers the keys
// declared since. The epoch ends when the plugin states, in a transaction
// the host took, that it has declared every group it wants since the replay
// began (groups_complete): the first apply after that removes every keyed
// group not declared in the epoch, and is retried until the removal
// succeeded. Until the statement nothing is removed for not having been
// declared, because a plugin that could not build or send a group has said
// nothing about it; a statement in an epoch in which the host refused a
// transaction does not count either (groups_resync.go).

// pendingGroup is one group declared and not applied yet, with what it
// counts against the pending limits.
type pendingGroup struct {
	batch          uint64 // zero once admitted under applyMu
	g              *v1.PluginGroupReplace
	entries, bytes int
}

func (pg *pendingGroup) finished(err error) bool {
	return err == nil || pg.batch != 0 && errors.As(err, new(*QuotaError))
}

// groupDeclared is one group after normalization, before its VRFs are
// held. A removal is a keyed group an epoch removes.
type groupDeclared struct {
	key, context string
	sources      []uint64
	v4, v6       []declaredHeadend
	removal      bool
	gen          uint64
	// keep is, for a removal, the outputs the group holds now and keeps
	// as they are (shrinkRemovalsLocked).
	keep map[headendOutput]bool
}

// mergeGroupsLocked adds a committed GROUPS transaction to what is pending,
// or refuses it whole. A transaction from before the current input epoch
// describes outputs of an input the plugin no longer has and is dropped.
// The caller holds p.mu.
func (p *PluginOps) mergeGroupsLocked(txn *applyTxn) error {
	if p.strictInputs && txn.inputEpoch != p.inputEpoch {
		return nil
	}
	seen := make(map[string]bool, len(txn.groups))
	kept := make([]*v1.PluginGroupReplace, 0, len(txn.groups))
	keptBytes := make([]int, 0, len(txn.groups))
	entries, bytes := p.groupEntries, p.groupBytes
	for _, g := range txn.groups {
		if err := checkGroup(g); err != nil {
			return err
		}
		if seen[g.Key] {
			return fmt.Errorf("group %q declared twice", g.Key)
		}
		seen[g.Key] = true
		// After handOver the tracker has no paths to judge by. Leave the
		// group pending so the apply cannot sweep on a partial declaration.
		if ok, _ := p.groups.sources.declarable(g); !ok && !p.groups.sources.handedOver() {
			// Built before a change of its sources the plugin has not
			// been handed yet; that change makes it declare again.
			p.logger.Debug("a group naming a source that is not live in its context was not taken", zap.String("group", g.Key))
			continue
		}
		kept = append(kept, g)
		keptBytes = append(keptBytes, groupBytes(g))
		if old := p.groupDecl[g.Key]; old != nil {
			entries -= old.entries
			bytes -= old.bytes
		}
		entries += groupsCount([]*v1.PluginGroupReplace{g})
		bytes += keptBytes[len(keptBytes)-1]
	}
	if err := p.checkOversizedLocked(txn, seen, kept); err != nil {
		return err
	}
	for _, g := range txn.oversized {
		if old := p.groupDecl[g.key]; old != nil {
			entries -= old.entries
			bytes -= old.bytes
		}
	}
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS
	if limit := p.entryLimit(kind); entries > limit {
		return &pendingLimitError{fmt.Sprintf("pending groups would hold %d entries, limit %d", entries, limit)}
	}
	if limit := p.byteLimit(kind); bytes > limit {
		return &pendingLimitError{fmt.Sprintf("pending groups would hold %d bytes, limit %d", bytes, limit)}
	}
	if p.groupDecl == nil {
		p.groupDecl = make(map[string]*pendingGroup, len(kept))
	}
	p.recordOversizedLocked(txn.oversized)
	p.groupCommit++
	for i, g := range kept {
		delete(p.oversized, g.Key)
		p.groupDecl[g.Key] = &pendingGroup{g: g, batch: p.groupCommit, entries: groupsCount([]*v1.PluginGroupReplace{g}), bytes: keptBytes[i]}
		if p.groupEpoch {
			if p.groupEpochKeys == nil {
				p.groupEpochKeys = map[string]bool{}
			}
			p.groupEpochKeys[g.Key] = true
		}
	}
	p.groupEntries, p.groupBytes = entries, bytes
	if txn.complete && p.groupEpoch {
		p.groupComplete = true
		// Stated: whether the removals it starts then succeed is shown as
		// the group failure, not as a missing statement.
		p.endUnstatedLocked()
	}
	return nil
}

// groupSweepDueLocked reports whether the next apply removes the keyed
// groups the epoch did not declare. The caller holds p.mu.
func (p *PluginOps) groupSweepDueLocked() bool {
	return p.groupEpoch && p.groupComplete && p.groupRefused == ""
}

// groupBytes is what one group counts against the byte limit: what holding
// it decoded costs, as a transaction charges a chunk (chunkCost).
func groupBytes(g *v1.PluginGroupReplace) int {
	chunk := &v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{g}}
	raw, err := proto.Marshal(chunk)
	if err == nil {
		if cost, err := chunkCost(raw); err == nil {
			return cost
		}
	}
	return maxGrowth * proto.Size(chunk)
}

// pendingLimitError refuses a declaration that would hold more pending
// than the limits allow. It is a denial, like a spent quota. The plugin
// does not declare again for it: see groups_resync.go.
type pendingLimitError struct{ msg string }

func (e *pendingLimitError) Error() string { return e.msg }
func (e *pendingLimitError) Denied() bool  { return true }

func checkGroup(g *v1.PluginGroupReplace) error {
	if g.Key == "" {
		return errors.New("group key required: the empty key is the composition's")
	}
	if strings.HasPrefix(g.Key, "\x00") {
		return errors.New("group key starting with NUL: those are the host's")
	}
	if len(g.Key) > maxGroupKeyBytes {
		return fmt.Errorf("group key of %d bytes, limit %d", len(g.Key), maxGroupKeyBytes)
	}
	if len(g.Sources) > maxGroupSources {
		return fmt.Errorf("group %q names %d sources, limit %d", g.Key, len(g.Sources), maxGroupSources)
	}
	return nil
}

// dropPendingGroupLocked forgets one pending group. The caller holds p.mu.
func (p *PluginOps) dropPendingGroupLocked(key string) {
	if old := p.groupDecl[key]; old != nil {
		p.groupEntries -= old.entries
		p.groupBytes -= old.bytes
		delete(p.groupDecl, key)
	}
}

// clearGroupsLocked forgets everything pending, for a plugin whose outputs
// are being removed. The caller holds p.mu.
func (p *PluginOps) clearGroupsLocked() {
	p.groupDecl = nil
	p.oversized = nil
	p.groupEntries, p.groupBytes = 0, 0
	p.groupEpoch, p.groupComplete = false, false
	p.groupEpochKeys = nil
	p.groupFailure, p.groupCleanupFailure = "", ""
	p.groupRefused, p.groupRefusalNew = "", false
}

// startGroupEpochLocked drops what is pending and makes the next apply an
// epoch. The caller holds p.mu.
func (p *PluginOps) startGroupEpochLocked() {
	p.clearGroupsLocked()
	p.groupEpoch = true
	p.groupEpochKeys = map[string]bool{}
}

// inheritGroups takes over the groups of the instance a preserved
// generation replaces, whose outputs stay installed, so the replacement's
// first epoch removes the keyed groups it does not declare again.
//
// The groups keep the stamps of the predecessor's source tracker, whose
// paths and generation this plugin's tracker took over at the swap.
// The tracker field of either store is left alone: it is read without
// applyMu.
func (p *PluginOps) inheritGroups(old *PluginOps) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.serviceEntries = old.serviceEntries
	// Writers also hold applyMu. Publish the inherited status to self
	// even if the successor declares only when something changes.
	p.mu.Lock()
	p.unprobed = old.unprobed
	p.mu.Unlock()
	p.groups.groups, p.groups.byOutput, p.groups.stamp, p.groups.condemned = old.groups.groups, old.groups.byOutput, 0, nil
	old.groups.groups, old.groups.byOutput, old.groups.stamp, old.groups.condemned = nil, nil, 0, nil
	// The doubt about the maps goes with the groups, and the next successful
	// apply ends it.
	p.groups.keptKeys, old.groups.keptKeys = old.groups.keptKeys, nil
	p.groups.unsure, old.groups.unsure = old.groups.unsure, false
	p.groups.unchecked, old.groups.unchecked = old.groups.unchecked, nil
	p.carryRestoredLocked(old)
	p.groups.sources.adopt(p.groups.groups)
	if p.groups.sources != nil && p.groups.hasKeyed() {
		// The groups come whole, with their repair: a successor that
		// declares only on change would otherwise never schedule it.
		p.groupsRepairAt = time.Now().Add(p.groupsRepairEvery)
		p.groups.sources.wake()
	}
}

// applyPendingGroups applies the pending groups if the plugin is live. A
// group the host cannot apply stays pending and is retried; the others are
// applied.
func (p *PluginOps) applyPendingGroups() error {
	return p.applyPendingGroupsPausing(nil)
}

// applyPendingGroupsPausing is applyPendingGroups for a live commit; pause
// is lockApply's. A budget that ended during the wait applies nothing
// (errBudgetEnded); the declaration stays pending like one that failed.
func (p *PluginOps) applyPendingGroupsPausing(pause func() func() bool) error {
	running := p.lockApply(pause)
	defer p.applyMu.Unlock()
	if !running {
		return errBudgetEnded
	}
	p.mu.Lock()
	sweep, epoch := p.groupSweepDueLocked(), p.inputEpoch
	// An unsure store applies with nothing declared too: what a failed
	// apply left that no group records is removed (settleUnsureLocked).
	if !p.groupsLiveLocked() || (len(p.groupDecl) == 0 && !sweep && !p.groups.unsure) {
		p.mu.Unlock()
		return nil
	}
	// Copied entry by entry: a clone keeps the capacity a replay grew the
	// map to, which would make every later apply cost the replay's size.
	pending := make(map[string]*pendingGroup, len(p.groupDecl))

	for key, pg := range p.groupDecl {
		pending[key] = pg
	}
	var declared map[string]bool
	if sweep {
		declared = maps.Clone(p.groupEpochKeys)
		// An oversized replacement still names its group. Leave its
		// last applied entries in place until a replacement fits.
		for key := range p.oversized {
			declared[key] = true
		}
	}
	sweepRestored := sweep && p.restoredSweepDueLocked(epoch)
	p.mu.Unlock()

	p.markGroupsLocked(pending)
	failed, sweepErr, wrote := p.applyGroupsLocked(pending, sweep, sweepRestored, declared)
	if failed == nil {
		// The tracker handed over during the apply. Leave the declarations
		// pending and the epoch open for the successor's replay.
		return nil
	}
	var settleErr error
	if !wrote {
		// After a write that failed, the entries are not removed: the
		// retry would write them again each time.
		settleErr = p.settleUnsureLocked(time.Now())
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for key, pg := range pending {
		if p.groupDecl[key] == pg && pg.finished(failed[key]) {
			p.dropPendingGroupLocked(key)
		}
	}
	if len(p.groupDecl) == 0 {
		p.groupDecl = nil
	}
	if sweepRestored && sweepErr == nil {
		// Every output an earlier run left is declared again or gone.
		p.groups.left = nil
	}
	if sweep && sweepErr == nil && p.inputEpoch == epoch {
		p.groupEpoch, p.groupComplete = false, false
		p.groupEpochKeys = nil
		p.endUnstatedLocked()
	}
	// A declared key matters to the epoch's removal only while its group
	// exists or is pending, and only this apply's keys can have stopped:
	// an epoch stays open as long as the plugin does not end it, so this
	// must not cost its size on every apply.
	for key := range pending {
		if _, held := p.groups.groups[key]; !held && p.groupDecl[key] == nil {
			delete(p.groupEpochKeys, key)
		}
	}
	errs := make([]error, 0, len(failed)+1)
	for _, key := range slices.Sorted(maps.Keys(failed)) {
		if p.groupDecl[key] == nil || p.groupDecl[key] == pending[key] {
			errs = append(errs, failed[key])
		}
	}
	err := errors.Join(append(errs, sweepErr)...)
	p.groupCapacity = errors.Is(err, errPathCapacity)
	p.groupFailure, p.groupCleanupFailure = "", ""
	if err != nil {
		p.groupFailure = err.Error()
	}
	if settleErr != nil {
		p.groupCleanupFailure = settleErr.Error()
	}
	return errors.Join(err, settleErr)
}

// groupsLiveLocked reports whether declarations reach the maps now. The
// caller holds p.mu.
func (p *PluginOps) groupsLiveLocked() bool {
	return !p.gen.fenced() && p.published && (!p.strictInputs || p.inputReady)
}

// applyGroupsLocked applies decl and, for an epoch, removes the keyed
// groups neither decl nor the epoch's earlier applies declared. It returns
// the groups that could not be applied, the failure of the removal, and
// whether an apply failed after it began to change the maps or one
// succeeded (either way the maps were written). A nil failure map means
// the tracker handed over before the apply. The caller holds applyMu.
//
// A group that fails normalization (its context, scope or encoding) is
// left out. The rest are applied together. If the reconciler refuses that,
// they are applied again in components -- groups that hand entries to each
// other stay together -- so one refused group (another owner's key, the
// quota) does not hold back the others. In a component that fails, a
// removal keeps only what the others take from it (shrinkRemovalsLocked).
func (p *PluginOps) applyGroupsLocked(decl map[string]*pendingGroup, sweep, sweepRestored bool, declared map[string]bool) (map[string]error, error, bool) {
	failed := map[string]error{}
	named := map[string]bool{}
	items := make([]groupDeclared, 0, len(decl))
	// Read before the sources are checked: a condemnation after it
	// removes what this applies (sources.go).
	for _, key := range slices.Sorted(maps.Keys(decl)) {
		ok, gen := p.groups.sources.declarable(decl[key].g)
		if !ok {
			// The registry can switch even between two source checks.
			// If handOver emptied the tracker, applying the other groups
			// and sweeping would delete held headends this group names.
			if p.groups.sources.handedOver() {
				return nil, nil, false
			}
			// Not applied and not kept: a source stopped being live
			// since the commit.
			continue
		}
		g, err := p.normalizeGroup(decl[key].g)
		if err != nil {
			failed[key] = err
			p.nameHeldGroups(decl[key].g, named)
		} else {
			g.nameClaims(named)
		}
		g.gen = gen
		items = append(items, g)
	}
	// A composition may be between attempts (even while RetryPending
	// has taken it out of the queue). Leave the holds to their deadlines.
	p.mu.Lock()
	pending := p.waitingCompositionLocked() != nil
	p.mu.Unlock()
	if sweep {
		for _, key := range p.groups.keyed() {
			if decl[key] == nil && !declared[key] && !named[key] && !p.groups.heldPastSweep(key, sweepRestored, pending) {
				items = append(items, groupDeclared{key: key, removal: true})
			}
		}
	}
	items = p.admitPaths(items, decl, failed)
	if len(items) == 0 {
		return failed, nil, false
	}
	if pending {
		named = nil
	}
	err := p.applyProtectingLocked(items, named)
	if err == nil {
		return failed, nil, true
	}
	wrote := headend.ChangedMaps(err)
	var sweepErrs []error
	components := p.groupComponents(items)
	for i, err := range p.applyApartLocked(components, named) {
		if err == nil {
			continue
		}
		wrote = wrote || headend.ChangedMaps(err)
		for _, g := range components[i] {
			if g.removal {
				sweepErrs = append(sweepErrs, fmt.Errorf("remove group %q the replay did not declare: %w", g.key, err))
				continue
			}
			failed[g.key] = fmt.Errorf("group %q: %w", g.key, err)
		}
	}
	return failed, errors.Join(sweepErrs...), wrote
}

// settleUnsureLocked applies the store in full while it is unsure of the
// maps, for a pass that applied nothing: an apply that failed partway may
// have left entries no group records (it had written them for a group it
// did not apply, or not yet removed them for one it removed), and they
// would otherwise stay until some later apply succeeded. Not while a
// composition whose own apply made the store unsure is held for retry: its
// retry applies the store in full when it succeeds, and a failed one would
// write again what this removed. One
// that fails is tried again after settleRetry, not on every batch: it
// costs the owner's whole set. Until then its failure is reported again.
// The caller holds applyMu.
func (p *PluginOps) settleUnsureLocked(now time.Time) error {
	s := &p.groups
	if !s.unsure {
		return nil
	}
	if now.Before(s.settleAfter) {
		return s.settleErr
	}
	p.mu.Lock()
	held := p.waitingCompositionLocked()
	p.mu.Unlock()
	if held != nil && held.seq == s.unsureCompositionSeq {
		return nil
	}
	if err := p.applyHeadendGroups(nil); err != nil {
		s.settleErr = fmt.Errorf("remove the headends an apply that failed partway left: %w", err)
		s.settleAfter = now.Add(settleRetry)
		return s.settleErr
	}
	return nil
}

// applyApartLocked applies each of sets on its own, after an apply of them
// all together failed, and returns the failure of each. The store's record
// is brought up to date first, once: a refused apply that went in full --
// the reconciler's record of the owner had expired or been dropped --
// leaves the record as it was, and each set would otherwise go in full as
// well, costing the owner's whole set apiece. Not while the store is
// unsure of the maps: the full apply of the store would remove what the
// failed apply had written for a group it did not apply, and that group's
// own apply right after would write it again. The caller holds applyMu.
func (p *PluginOps) applyApartLocked(sets [][]groupDeclared, named map[string]bool) []error {
	if len(sets) > 1 && !p.groups.unsure {
		if err := p.applyHeadendGroups(nil); err != nil {
			p.logger.Debug("the full apply of a plugin's applied groups before applying its declarations apart failed", zap.Error(err))
		}
	}
	errs := make([]error, len(sets))
	type refused struct{ index, held int }
	var atQuota []refused
	for i, set := range sets {
		errs[i] = p.applyProtectingLocked(set, named)
		if errs[i] == nil {
			continue
		}
		// Free the entries this set can give up before the next
		// set is checked against the quota.
		if err := p.shrinkRemovalsLocked(set); err != nil {
			errs[i] = errors.Join(errs[i], err)
			continue
		}
		var quota *QuotaError
		if errors.As(errs[i], &quota) {
			atQuota = append(atQuota, refused{i, len(p.groups.byOutput)})
		}
	}
	// A set that would grow can free entries on refusal. Give earlier
	// quota failures one more attempt if there is now room, in order.
	for _, r := range atQuota {
		if !p.groups.unsure && len(p.groups.byOutput) < r.held {
			errs[r.index] = p.applyProtectingLocked(sets[r.index], named)
		}
	}
	return errs
}

// groupComponents splits items into the sets that must be applied
// together: a group naming an entry that another of the items holds now
// and gives up goes with it, so a swap between two groups is not split into
// two halves that each find the other's entry taken. A group naming an
// entry its holder keeps is not joined to it: the holder applies, and the
// claim fails on its own. The sets come in the order they are applied,
// those that free the most entries first (shrinkingFirst).
func (p *PluginOps) groupComponents(items []groupDeclared) [][]groupDeclared {
	index := make(map[string]int, len(items))
	names := make([]map[headendOutput]bool, len(items))
	for i, g := range items {
		index[g.key] = i
		names[i] = groupOutputs(g)
	}
	parent := make([]int, len(items))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	for i := range items {
		for o := range names[i] {
			if j, ok := p.takesFrom(index, names, i, o); ok {
				parent[find(i)] = find(j)
			}
		}
	}
	byRoot := map[int][]groupDeclared{}
	var roots []int
	for i, g := range items {
		r := find(i)
		if _, seen := byRoot[r]; !seen {
			roots = append(roots, r)
		}
		byRoot[r] = append(byRoot[r], g)
	}
	out := make([][]groupDeclared, 0, len(roots))
	for _, r := range roots {
		out = append(out, byRoot[r])
	}
	p.shrinkingFirst(out)
	return out
}

// takesFrom reports the item that holds o now and gives it up, when item
// i names o: names is each item's outputs, index each item's position by
// key.
func (p *PluginOps) takesFrom(index map[string]int, names []map[headendOutput]bool, i int, o headendOutput) (int, bool) {
	holder, held := p.groups.byOutput[o]
	j, in := index[holder]
	return j, held && in && j != i && !names[j][o]
}

// shrinkRemovalsLocked applies, after the groups of set failed together,
// its removals together, keeping as they are only the entries the
// other groups of set name: they take them when they are applied. So a
// group refused for its own reason (another owner's key, the quota) does
// not keep forwarding the entries of a group no declaration names any
// more. The removal stays due, and the declared groups are left as they
// are, so a group is never applied in part of what it declared. Not while
// the store is unsure of the maps: its apply would be a full one, which
// removes what the failed apply wrote for the declared groups, and their
// retry would write it again each time. The caller holds applyMu.
func (p *PluginOps) shrinkRemovalsLocked(set []groupDeclared) error {
	if len(set) < 2 || p.groups.unsure {
		return nil
	}
	index := make(map[string]int, len(set))
	names := make([]map[headendOutput]bool, len(set))
	for i, g := range set {
		index[g.key] = i
		names[i] = groupOutputs(g)
	}
	given := make([]map[headendOutput]bool, len(set))
	for i := range set {
		for o := range names[i] {
			j, ok := p.takesFrom(index, names, i, o)
			if !ok || !set[j].removal {
				continue
			}
			if given[j] == nil {
				given[j] = map[headendOutput]bool{}
			}
			given[j][o] = true
		}
	}
	// A lowered quota can require several groups to shrink together.
	// Skip unchanged groups, including single-entry restored groups.
	var removals []groupDeclared
	for j, g := range set {
		old := p.groups.groups[g.key]
		if len(given[j]) == 0 || old == nil || len(given[j]) == len(old.headends) {
			continue
		}
		g.keep = given[j]
		removals = append(removals, g)
	}
	if len(removals) == 0 {
		return nil
	}
	return p.applyHeadendGroups(removals)
}

// shrinkingFirst orders sets by the entries each adds to what the plugin
// holds, fewest first, keeping the order of sets that add as many. A set
// adds the entries it names that no group holds now, and frees those its
// groups hold and it no longer names; an entry it takes from a group
// outside it (a restored group it takes over) adds nothing. A removal or a
// group that shrinks then frees its entries before a group that grows is
// checked against the quota: under a full quota, a declaration that swaps
// entries between groups apart would otherwise have every addition
// refused while the old entries were still there, and leave none of
// either until the retry.
func (p *PluginOps) shrinkingFirst(sets [][]groupDeclared) {
	type grown struct {
		set []groupDeclared
		n   int
	}
	order := make([]grown, len(sets))
	for i, set := range sets {
		order[i].set = set
		named := map[headendOutput]bool{}
		for _, g := range set {
			maps.Copy(named, groupOutputs(g))
		}
		for o := range named {
			if _, held := p.groups.byOutput[o]; !held {
				order[i].n++
			}
		}
		for _, g := range set {
			if old := p.groups.groups[g.key]; old != nil {
				for o := range old.headends {
					if !named[o] {
						order[i].n--
					}
				}
			}
		}
	}
	slices.SortStableFunc(order, func(a, b grown) int { return a.n - b.n })
	for i := range order {
		sets[i] = order[i].set
	}
}

func (g groupDeclared) nameClaims(named map[string]bool) {
	for o := range groupOutputs(g) {
		named[restoredKey(o)] = true
	}
}

// groupOutputs is the entries g names, by their stored key. An entry whose
// prefix does not parse is left out: the apply refuses it anyway.
func groupOutputs(g groupDeclared) map[headendOutput]bool {
	out := make(map[headendOutput]bool, len(g.v4)+len(g.v6))
	for _, af := range []AddressFamily{AFv4, AFv6} {
		set := g.v4
		if af == AFv6 {
			set = g.v6
		}
		for _, h := range set {
			if id, err := headend.Key(af, h.HeadendDesired); err == nil {
				out[headendOutput{af: af, id: id}] = true
			}
		}
	}
	return out
}

// normalizeGroup checks one group's headends as the composition checks its
// own: the capability, the context, the encoding, the scope and the VRF.
func (p *PluginOps) normalizeGroup(g *v1.PluginGroupReplace) (groupDeclared, error) {
	out := groupDeclared{key: g.Key, context: g.Context, sources: slices.Clone(g.Sources)}
	var d compositionDesired
	var firstErr error
	for _, h := range g.Headends {
		if err := p.normalizeForwardingHeadend(&v1.PluginForwardingHeadend{Context: g.Context, Entry: h}, &d); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("group %q: %w", g.Key, err)
		}
	}
	out.v4, out.v6 = d.v4, d.v6
	return out, firstErr
}

// nameHeldGroups adds to named the host's groups (restoredKey) of the headends
// that g, which was refused, declares. The declaration is tried again, so the
// sweep, which ends what the declaration leaves out, leaves those entries to
// their own bound.
func (p *PluginOps) nameHeldGroups(g *v1.PluginGroupReplace, named map[string]bool) {
	for _, h := range g.Headends {
		prefix, err := netip.ParsePrefix(h.GetTriggerPrefix())
		if err != nil {
			continue
		}
		af := AFv4
		if prefix.Addr().Is6() {
			af = AFv6
		}
		d := declaredHeadend{HeadendDesired: HeadendDesired{TriggerPrefix: h.GetTriggerPrefix()}, VRFName: h.GetVrf()}
		resolved, err := resolveDeclared(p.vrfs, []declaredHeadend{d})
		if err != nil {
			continue
		}
		if id, err := headend.Key(af, resolved[0]); err == nil {
			named[restoredKey(headendOutput{af: af, id: id})] = true
		}
	}
}

// applyHeadendGroups replaces the given groups in one apply. The VRFs they
// name are held against the start of their deletion only from the name
// lookup to this write, not across the BGP and service work around it. A
// name that resolves to another id than it did when the group was
// normalized (its VRF was deleted and created again in between) fails the
// apply, and the retry normalizes again. The caller holds applyMu.
func (p *PluginOps) applyHeadendGroups(groups []groupDeclared) error {
	if err := p.checkPathQuota(p.groupPathDelta(groups)); err != nil {
		return err
	}
	return p.applyProtectingLocked(groups, nil)
}

// Even on split retries, protect every claim in the declaration.
// With nil claims the apply cannot evict any held headend.
func (p *PluginOps) applyProtectingLocked(groups []groupDeclared, named map[string]bool) (err error) {
	if err := p.recheckRemovedLocked(); err != nil {
		return err
	}
	sets := make([][]declaredHeadend, 0, 2*len(groups))
	for _, g := range groups {
		sets = append(sets, g.v4, g.v6)
	}
	resolved, release, err := holdDeclared(p.vrfs, sets...)
	if err != nil {
		return err
	}
	defer release()
	defer p.retirePathsLocked()
	if err = p.preparePathsLocked(sets, resolved); err != nil {
		return err
	}
	replaces := make([]groupReplace, len(groups))
	for i, g := range groups {
		for j, set := range [][]declaredHeadend{g.v4, g.v6} {
			for k, h := range set {
				if resolved[2*i+j][k].VRF != h.VRF {
					return fmt.Errorf("headend entry for %q: VRF %q changed while it was applied", h.TriggerPrefix, h.VRFName)
				}
			}
		}
		replaces[i] = groupReplace{key: g.key, context: g.context, sources: g.sources, gen: g.gen, v4: resolved[2*i], v6: resolved[2*i+1], keep: g.keep}
		if old := p.groups.groups[g.key]; g.removal && len(g.keep) > 0 && old != nil {
			// A removal that keeps some outputs is the group as it is,
			// with fewer of them.
			replaces[i].context, replaces[i].sources, replaces[i].gen, replaces[i].shrinks = old.context, old.sources, old.gen, true
		}
	}
	return p.replaceGroupsLocked(replaces, named)
}

// A family can fill before the reconciler checks the owner's total.
// Retry without that family's unclaimed holds first. Only a second
// limit can justify removing entries from the other family.
func (p *PluginOps) replaceWithRoomLocked(replaces []groupReplace, named map[string]bool, err error) error {
	var full *headend.MapFullError
	var over *QuotaError
	if !errors.As(err, &full) && !errors.As(err, &over) {
		return err
	}
	for _, r := range replaces {
		named[r.key] = true
	}
	if full != nil {
		remove := p.keptBesides(full, named)
		if len(remove) == 0 {
			return err
		}
		err = p.replaceGroupsLocked(append(replaces, remove...), nil)
		var again *headend.MapFullError
		if errors.As(err, &again) {
			if again.Family == full.Family {
				return err
			}
		} else if !errors.As(err, &over) {
			return err
		}
	}
	remove := p.keptBesides(nil, named)
	if len(remove) == 0 {
		return err
	}
	return p.replaceGroupsLocked(append(replaces, remove...), nil)
}

// keptBesides selects only unclaimed entries, in the affected family when
// the map filled up. Each kept group holds just one entry.
func (p *PluginOps) keptBesides(full *headend.MapFullError, named map[string]bool) []groupReplace {
	var out []groupReplace
	for _, key := range p.groups.kept() {
		if named[key] {
			continue
		}
		for o := range p.groups.groups[key].headends {
			if full == nil || full.Family == o.af {
				out = append(out, groupReplace{key: key})
			}
		}
	}
	return out
}

// replaceGroupsLocked is applyHeadendGroups once the VRFs are resolved: one
// change of the store and the maps. The caller holds applyMu.
func (p *PluginOps) replaceGroupsLocked(replaces []groupReplace, named map[string]bool) error {
	txn, err := p.groups.begin(replaces)
	if err != nil {
		return err
	}
	var quota int
	if !slices.ContainsFunc(replaces, func(r groupReplace) bool { return len(r.v4)+len(r.v6) > 0 }) {
		// A lower limit must never prevent a removal, even when
		// the remaining entries alone still exceed the limit.
		quota, named = -1, nil
	} else if _, composition := txn.next[""]; composition && p.forward != nil {
		quota = p.remainingQuota(p.forward.desired.serviceCount)
	} else {
		if err := p.checkReservedLocked(txn); err != nil {
			return err
		}
		if err := p.countServicesLocked(); err != nil {
			return err
		}
		quota = p.headendQuota()
	}
	result, stamp, err := p.writeDeltaLocked(txn, quota)
	if err != nil {
		// The stamp survives a refusal that wrote nothing, so the next
		// apply is still the store's difference: a retry of many
		// refused groups costs their size, not the owner's whole set
		// for each of them.
		p.groups.stamp = stamp
		if headend.ChangedMaps(err) {
			p.groups.unsure, p.groups.settleAfter, p.groups.settleErr = true, time.Time{}, nil
			// Even the first failed map operation invalidates the stamp.
			// Only a successful write can leave a partial composition.
			if _, ok := txn.next[""]; !ok || p.forward == nil {
				p.groups.unsureCompositionSeq = 0
			} else if result.Created+result.Updated+result.Pruned > 0 {
				p.groups.unsureCompositionSeq = p.forward.txn.seq
			}
			p.groups.unchecked = txn.removing()
			if readErr := p.recheckRemovedLocked(); readErr != nil {
				return errors.Join(err, readErr)
			}
		}
		if named != nil {
			return p.replaceWithRoomLocked(replaces, named, err)
		}
		return err
	}
	for key, next := range txn.next {
		p.countGroupPaths(&p.usage, key, next, 1)
		p.countGroupPaths(&p.usage, key, p.groups.groups[key], -1)
	}
	txn.commit(stamp)
	if p.groups.unsure {
		// Any successful full apply, including a composition, also
		// completed the cleanup. There may be no pending groups left.
		p.mu.Lock()
		p.groupCleanupFailure = ""
		p.mu.Unlock()
	}
	p.groups.unsure, p.groups.settleAfter, p.groups.settleErr = false, time.Time{}, nil
	p.groups.unsureCompositionSeq = 0
	if p.groups.sources != nil && p.groupsRepairAt.IsZero() && p.groups.hasKeyed() {
		// The sweeper schedules the repair (repairGroups).
		p.groups.sources.wake()
	}
	return nil
}

// recheckRemovedLocked checks only the keys a failed apply was removing.
// A failed read leaves that family due for another check. Applying the
// record before that check could recreate a removed key or block every
// group if another owner has taken it. The caller holds applyMu.
func (p *PluginOps) recheckRemovedLocked() error {
	s := &p.groups
	var errs []error
	for af, ids := range s.unchecked {
		removed, err := p.headend.Gone(p.owner, af, ids)
		if err != nil {
			errs = append(errs, fmt.Errorf("check headends after a partial group apply: %w", err))
			continue
		}
		gone := make(map[headendOutput]bool, len(removed))
		for id := range removed {
			o := headendOutput{af: af, id: id}
			if keyedPaths(s.byOutput[o]) {
				e, _ := s.value(o)
				p.usage.add(p.setFor(&e), -1)
			}
			gone[o] = true
		}
		s.dropGone(gone)
		delete(s.unchecked, af)
	}
	return errors.Join(errs...)
}

// repairGroups applies an owner's keyed groups in full every
// groupsRepairEvery, as the reconciler's full apply would at the owner's
// next declaration: an owner whose groups do not change would otherwise
// never repair an entry changed behind the reconciler. It runs on the
// sweeper while the groups reach the maps; a failure waits for the next
// time. One that comes due while they do not stays due, retried every
// groupsRepairEvery, and only an owner without keyed groups drops it. It
// returns how long until the next.
func (p *PluginOps) repairGroups(now time.Time) time.Duration {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	live := p.groupsLiveLocked()
	p.mu.Unlock()
	if !p.groups.hasKeyed() {
		p.groupsRepairAt = time.Time{}
		return 0
	}
	if p.groupsRepairAt.IsZero() {
		p.groupsRepairAt = now.Add(p.groupsRepairEvery)
	}
	if wait := p.groupsRepairAt.Sub(now); wait > 0 {
		return wait
	}
	if !live {
		// Still due: the first tick once the groups reach the maps again
		// repairs them. A replay that declares no group wakes nothing.
		return p.groupsRepairEvery
	}
	// Applied against the maps, not the reconciler's record of them.
	p.headend.ForgetApplied(p.owner)
	p.groups.stamp = 0
	if err := p.applyHeadendGroups(nil); err != nil {
		p.logger.Debug("the periodic full apply of a plugin's groups failed; it waits for the next", zap.Error(err))
	}
	p.groupsRepairAt = now.Add(p.groupsRepairEvery)
	return p.groupsRepairEvery
}

// removeCondemnedLocked removes the condemned groups: together, and if
// that fails each on its own, so one failure holds back no other. What
// fails stays condemned. The caller holds applyMu.
func (p *PluginOps) removeCondemnedLocked() error {
	var items []groupDeclared
	for _, key := range slices.Sorted(maps.Keys(p.groups.condemned)) {
		if g := p.groups.groups[key]; g == nil || g.gen >= p.groups.condemned[key] {
			delete(p.groups.condemned, key)
			continue
		}
		items = append(items, groupDeclared{key: key, removal: true})
	}
	if len(items) == 0 || p.applyHeadendGroups(items) == nil {
		return nil
	}
	var errs []error
	for i, err := range p.applyApartLocked(eachGroup(items), nil) {
		if err != nil {
			errs = append(errs, fmt.Errorf("remove group %q naming a source that is not live: %w", items[i].key, err))
		}
	}
	return errors.Join(errs...)
}

// eachGroup puts every item in a set of its own, for applyApartLocked.
func eachGroup(items []groupDeclared) [][]groupDeclared {
	sets := make([][]groupDeclared, len(items))
	for i := range items {
		sets[i] = items[i : i+1]
	}
	return sets
}

// groupsCount is what group replaces count against the entry limits: each
// group's headends, and one for a group with none.
func groupsCount(groups []*v1.PluginGroupReplace) int {
	n := 0
	for _, g := range groups {
		n += max(1, len(g.Headends))
	}
	return n
}

// retryPendingGroups is RetryPending's part for groups: said once at a
// level an operator watches, then quietly. pause is lockApply's.
func (p *PluginOps) retryPendingGroups(pause func() func() bool) {
	err := p.applyPendingGroupsPausing(pause)
	if errors.Is(err, errBudgetEnded) {
		// Not a failure of the declaration: the call ended, and the
		// restart it leads to restates the groups.
		return
	}
	if err == nil {
		p.mu.Lock()
		delete(p.reportedPending, v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS)
		p.mu.Unlock()
		return
	}
	if p.notePendingFailure(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS) {
		p.logger.Warn("a plugin's group declaration cannot be applied and will keep being retried", zap.Error(err))
		return
	}
	p.logger.Debug("a group declaration still cannot be applied", zap.Error(err))
}
