package cplane

import (
	"errors"
	"fmt"
	"maps"
	"slices"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
)

// maxGroupKeyBytes bounds one group key.
const maxGroupKeyBytes = 512

// A GROUPS transaction names only the groups it changes. What the plugin
// declared and the host has not applied yet is kept by key, the latest
// declaration of a key replacing the earlier one, and applied once the
// plugin is live: at once for a live plugin, at publication for one still
// being configured or replayed.
//
// A replay (the first one, one after lost input, a new instance) restates
// the plugin's whole state. The first apply after it is therefore an epoch:
// every keyed group the replay did not declare is removed with it.

// groupDeclared is one group after normalization, before its VRFs are held.
type groupDeclared struct {
	key, context string
	sources      []uint64
	v4, v6       []declaredHeadend
}

// mergeGroupsLocked adds a committed GROUPS transaction to what is pending.
// A transaction from before the current input epoch describes outputs of
// an input the plugin no longer has and is dropped. The caller holds p.mu.
func (p *PluginOps) mergeGroupsLocked(txn *applyTxn) error {
	if p.strictInputs && txn.inputEpoch != p.inputEpoch {
		return nil
	}
	seen := make(map[string]bool, len(txn.groups))
	added := 0
	for _, g := range txn.groups {
		if err := checkGroupKey(g.Key); err != nil {
			return err
		}
		if seen[g.Key] {
			return fmt.Errorf("group %q declared twice", g.Key)
		}
		seen[g.Key] = true
		if _, ok := p.groupDecl[g.Key]; !ok {
			added++
		}
	}
	if limit := p.entryLimit(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS); len(p.groupDecl)+added > limit {
		return fmt.Errorf("apply commit: %d groups would be pending, limit %d", len(p.groupDecl)+added, limit)
	}
	if p.groupDecl == nil {
		p.groupDecl = make(map[string]*v1.PluginGroupReplace, len(txn.groups))
	}
	for _, g := range txn.groups {
		p.groupDecl[g.Key] = g
	}
	return nil
}

func checkGroupKey(key string) error {
	if key == "" {
		return errors.New("group key required: the empty key is the composition's")
	}
	if len(key) > maxGroupKeyBytes {
		return fmt.Errorf("group key of %d bytes, limit %d", len(key), maxGroupKeyBytes)
	}
	return nil
}

// startGroupEpochLocked drops what is pending and makes the next apply an
// epoch. The caller holds p.mu.
func (p *PluginOps) startGroupEpochLocked() {
	p.groupDecl = nil
	p.groupEpoch = true
	p.groupFailure = ""
}

// applyPendingGroups applies the pending groups if the plugin is live. A
// group the host cannot apply stays pending and is retried; the others are
// applied.
func (p *PluginOps) applyPendingGroups() error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	live := !p.retired && p.published && (!p.strictInputs || p.inputReady)
	if !live || (len(p.groupDecl) == 0 && !p.groupEpoch) {
		p.mu.Unlock()
		return nil
	}
	decl := maps.Clone(p.groupDecl)
	sweep, epoch := p.groupEpoch, p.inputEpoch
	p.mu.Unlock()

	failed, sweepErr := p.applyGroupsLocked(decl, sweep)

	p.mu.Lock()
	defer p.mu.Unlock()
	for key, g := range decl {
		if _, bad := failed[key]; !bad && p.groupDecl[key] == g {
			delete(p.groupDecl, key)
		}
	}
	if sweep && sweepErr == nil && p.inputEpoch == epoch {
		p.groupEpoch = false
	}
	errs := make([]error, 0, len(failed)+1)
	for _, key := range slices.Sorted(maps.Keys(failed)) {
		errs = append(errs, failed[key])
	}
	errs = append(errs, sweepErr)
	err := errors.Join(errs...)
	p.groupFailure = ""
	if err != nil {
		p.groupFailure = err.Error()
	}
	return err
}

// applyGroupsLocked applies decl and, for an epoch, removes the keyed
// groups decl does not name. It returns the groups that could not be
// applied and the failure of the removal. The caller holds applyMu.
//
// A group that fails normalization (its context, scope or encoding) is
// left out. The rest are applied together; if the reconciler refuses that,
// they are applied one at a time, so one refused group (another owner's
// key, the quota) does not hold back the others.
func (p *PluginOps) applyGroupsLocked(decl map[string]*v1.PluginGroupReplace, sweep bool) (map[string]error, error) {
	failed := map[string]error{}
	units := make([]groupDeclared, 0, len(decl))
	for _, key := range slices.Sorted(maps.Keys(decl)) {
		g, err := p.normalizeGroup(decl[key])
		if err != nil {
			failed[key] = err
			continue
		}
		units = append(units, g)
	}
	var removals []groupDeclared
	if sweep {
		for _, key := range p.groups.keyed() {
			if _, named := decl[key]; !named {
				removals = append(removals, groupDeclared{key: key})
			}
		}
	}
	if len(units)+len(removals) == 0 {
		return failed, nil
	}
	if err := p.applyHeadendGroups(append(slices.Clone(units), removals...)); err == nil {
		return failed, nil
	}
	for _, g := range units {
		if err := p.applyHeadendGroups([]groupDeclared{g}); err != nil {
			failed[g.key] = fmt.Errorf("group %q: %w", g.key, err)
		}
	}
	if len(removals) == 0 {
		return failed, nil
	}
	if err := p.applyHeadendGroups(removals); err != nil {
		return failed, fmt.Errorf("remove groups the replay did not declare: %w", err)
	}
	return failed, nil
}

// normalizeGroup checks one group's headends as the composition checks its
// own: the capability, the context, the encoding, the scope and the VRF.
func (p *PluginOps) normalizeGroup(g *v1.PluginGroupReplace) (groupDeclared, error) {
	out := groupDeclared{key: g.Key, context: g.Context, sources: slices.Clone(g.Sources)}
	var d compositionDesired
	for _, h := range g.Headends {
		if err := p.normalizeForwardingHeadend(&v1.PluginForwardingHeadend{Context: g.Context, Entry: h}, &d); err != nil {
			return out, fmt.Errorf("group %q: %w", g.Key, err)
		}
	}
	out.v4, out.v6 = d.v4, d.v6
	return out, nil
}

// applyHeadendGroups replaces the given groups in one apply. The VRFs they
// name are held against the start of their deletion only from the name
// lookup to this write, not across the BGP and service work around it. A
// name that resolves to another id than it did when the group was
// normalized (its VRF was deleted and created again in between) fails the
// apply, and the retry normalizes again. The caller holds applyMu.
func (p *PluginOps) applyHeadendGroups(groups []groupDeclared) error {
	sets := make([][]declaredHeadend, 0, 2*len(groups))
	for _, g := range groups {
		sets = append(sets, g.v4, g.v6)
	}
	resolved, release, err := holdDeclared(p.vrfs, sets...)
	if err != nil {
		return err
	}
	defer release()
	replaces := make([]groupReplace, len(groups))
	for i, g := range groups {
		for j, set := range [][]declaredHeadend{g.v4, g.v6} {
			for k, h := range set {
				if resolved[2*i+j][k].VRF != h.VRF {
					return fmt.Errorf("headend entry for %q: VRF %q changed while it was applied", h.TriggerPrefix, h.VRFName)
				}
			}
		}
		replaces[i] = groupReplace{key: g.key, context: g.context, sources: g.sources, v4: resolved[2*i], v6: resolved[2*i+1]}
	}
	txn, err := p.groups.begin(replaces)
	if err != nil {
		return err
	}
	_, stamp, err := p.headend.ApplyDelta(p.owner, p.groups.stamp, txn.changes, p.quotas.MaxHeadendEntries, txn.full)
	if err != nil {
		p.groups.stamp = 0
		return err
	}
	txn.commit(stamp)
	return nil
}

// groupsCount is what a chunk's group replaces count against the entry
// limit: each group's headends, and one for a group with none.
func groupsCount(groups []*v1.PluginGroupReplace) int {
	n := 0
	for _, g := range groups {
		n += max(1, len(g.Headends))
	}
	return n
}

// retryPendingGroups is RetryPending's part for groups: said once at a
// level an operator watches, then quietly.
func (p *PluginOps) retryPendingGroups() {
	err := p.applyPendingGroups()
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
