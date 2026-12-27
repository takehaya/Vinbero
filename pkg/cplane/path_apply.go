package cplane

import (
	"errors"
	"fmt"
	"slices"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// A full family replaces all its references. A group edit only replaces
// outputs of the named groups. Check the projected set before any map put.
func (p *PluginOps) pathQuota(sets [][]declaredHeadend, family *AddressFamily, groups []groupDeclared) error {
	want := declaredPathSets(sets)
	if len(want) == 0 {
		return nil
	}
	if p.paths == nil {
		return fmt.Errorf("headend path maps unavailable")
	}
	if err := p.paths.seed(); err != nil {
		return err
	}
	if err := p.refreshPathRefs(p.paths.owner(p.owner)); err != nil {
		return err
	}
	// Check both the write about to happen and the state after an
	// accepted composition finishes. Its missing outputs reserve quota.
	if err := p.checkPathQuota(want, family, groups); err != nil {
		return err
	}
	if family != nil || !p.forwardPending.Load() || slices.ContainsFunc(groups, func(g groupDeclared) bool { return g.key == "" }) {
		return nil
	}
	d := p.forward.desired
	next := p.compositionGroups(d, p.pendingClaimsLocked())
	projected := declaredPathSets(slices.Concat(sets, [][]declaredHeadend{d.v4, d.v6}))
	return p.checkPathQuota(projected, nil, slices.Concat(groups, next))
}

func (p *PluginOps) checkPathQuota(want map[string]*pathSet, family *AddressFamily, groups []groupDeclared) error {
	o := p.paths.owner(p.owner)
	replaced := p.replacedPaths(groups)
	if family == nil {
		if !p.groups.unsure {
			return p.checkPathEdit(o, want, replaced)
		}
		// After a partial write the reconciler replays the whole store.
		// Charge the entries that replay restores, even if a trigger
		// already points to the replacement in the map.
		for key := range p.groups.byOutput {
			e, _ := p.groups.value(key)
			if s := p.setFor(&e); s != nil && !replaced[key] {
				want[s.key] = s
			}
		}
		return p.checkPathLimits(want)
	}
	p.chargeHeldView(family, replaced, want)
	other := 1 - *family
	for key, id := range o.refs[other] {
		if s := o.groups[id].set; s != nil && !replaced[headendOutput{af: other, id: key}] {
			want[s.key] = s
		}
	}
	return p.checkPathLimits(want)
}

type targetCounts map[string]int

func (t targetCounts) add(s *pathSet, n int) {
	for _, m := range s.Members {
		if m.Dst.IsValid() {
			key := fmt.Sprint(m.Dst, m.Transit)
			t[key] += n
			if t[key] == 0 {
				delete(t, key)
			}
		}
	}
}

// Count only sets gaining their first or losing their last reference.
// Two different sets may share a target, even across address families.
func (p *PluginOps) checkPathEdit(o *pathOwner, want map[string]*pathSet, replaced map[headendOutput]bool) error {
	removed := map[uint32]int{}
	for key := range replaced {
		if id := o.refs[key.af][key.id]; id != 0 {
			removed[id]++
		}
	}
	n, targets := len(o.ids), len(o.targets)
	diff := targetCounts{}
	for id, refs := range removed {
		g := o.groups[id]
		if g.refs == refs && g.set != nil && o.ids[g.set.key] == id && want[g.set.key] == nil {
			n--
			diff.add(g.set, -1)
		}
	}
	for key, s := range want {
		if o.ids[key] == 0 {
			n++
			diff.add(s, 1)
		}
	}
	for k, delta := range diff {
		if o.targets[k] == 0 {
			targets++
		} else if o.targets[k]+delta == 0 {
			targets--
		}
	}
	return p.checkPathCounts(n, targets)
}

func (p *PluginOps) checkPathLimits(want map[string]*pathSet) error {
	targets := targetCounts{}
	for _, s := range want {
		targets.add(s, 1)
	}
	return p.checkPathCounts(len(want), len(targets))
}

func (p *PluginOps) checkPathCounts(groups, targets int) error {
	if q := p.quotas.MaxECMPGroups; q >= 0 && groups > q {
		return &QuotaError{What: "ECMP groups", Declared: groups, Quota: q}
	}
	if q := p.quotas.MaxProbeTargets; q >= 0 && targets > q {
		return &QuotaError{What: "probe targets", Declared: targets, Quota: q}
	}
	return nil
}

// Resolve into fresh entries. A held view, retry or forwarding goal may
// still be using the decoded declaration.
func (p *PluginOps) preparePathsLocked(sets [][]declaredHeadend, resolved [][]HeadendDesired, family *AddressFamily, groups []groupDeclared) error {
	if err := p.pathQuota(sets, family, groups); err != nil {
		return err
	}
	o := p.pathOwner()
	if o == nil {
		return nil
	}
	for i, set := range sets {
		for j, d := range set {
			if d.paths == nil {
				continue
			}
			id := o.ids[d.paths.key]
			if id == 0 {
				next, err := p.paths.install(p.owner, d.paths)
				if err != nil {
					return err
				}
				id = next
			}
			e := *d.Entry
			e.GroupId = id
			resolved[i][j].Entry = &e
		}
	}
	return nil
}

// Keep the reverse index from successfully applied outputs. The exceptional
// repair pass rebuilds it from the surviving triggers.
func (p *PluginOps) recordFamily(af AddressFamily, entries []HeadendDesired) {
	o := p.pathOwner()
	if o == nil {
		return
	}
	for key := range o.refs[af] {
		o.setRef(af, key, 0)
	}
	for _, d := range entries {
		if d.Entry != nil {
			o.setRef(af, d.ID(), d.Entry.GroupId)
		}
	}
}

func (p *PluginOps) writeFamilyLocked(af AddressFamily, entries []HeadendDesired, quota int) (ApplyResult, error) {
	// Even an empty set must be able to prune interrupted trigger writes.
	if err := p.refreshPathRefs(p.pathOwner()); err != nil {
		return ApplyResult{}, err
	}
	res, err := p.headend.ApplySet(p.owner, af, entries, quota)
	if err == nil {
		p.recordFamily(af, entries)
	} else if o := p.pathOwner(); o != nil {
		o.repair = true
	}
	return res, err
}

func (p *PluginOps) recoverPathsLocked() error {
	if err := p.paths.seed(); err != nil {
		return err
	}
	return p.refreshPathRefs(p.pathOwner())
}

func (p *PluginOps) pruneFamilyLocked(af AddressFamily) (int, error) {
	if err := p.recoverPathsLocked(); err != nil {
		return 0, err
	}
	n, err := p.headend.PruneOwner(p.owner, af)
	if err == nil {
		p.recordFamily(af, nil)
	}
	return n, errors.Join(err, p.sweepPathsLocked())
}

func (p *PluginOps) writeDeltaLocked(t *groupTxn, quota int) (ApplyResult, headend.Stamp, error) {
	o := p.pathOwner()
	if o == nil {
		return p.headend.ApplyDelta(p.owner, p.groups.stamp, t.changes, quota, t.full)
	}
	if err := p.refreshPathRefs(o); err != nil {
		return ApplyResult{}, 0, err
	}
	var full bool
	var v4, v6 []HeadendDesired
	res, stamp, err := p.headend.ApplyDelta(p.owner, p.groups.stamp, t.changes, quota, func() ([]HeadendDesired, []HeadendDesired) {
		full = true
		v4, v6 = t.full()
		return v4, v6
	})
	if headend.ChangedMaps(err) {
		o.repair = true
	}
	if err != nil {
		return res, stamp, err
	}
	if full {
		p.recordFamily(AFv4, v4)
		p.recordFamily(AFv6, v6)
	} else {
		for _, change := range t.changes {
			var id uint32
			if !change.Remove {
				id = change.Desired.Entry.GroupId
			}
			o.setRef(change.Family, change.Desired.ID(), id)
		}
	}
	return res, stamp, nil
}

// A failed write can leave an arbitrary subset installed, including a
// trigger whose owner write and rollback both failed. Rebuild from the
// triggers themselves before retiring groups or accepting another edit.
func (p *PluginOps) refreshPathRefs(o *pathOwner) error {
	if o == nil || !o.repair {
		return nil
	}
	for af, list := range []func() (map[bpf.HeadendID]*bpf.HeadendEntry, error){p.paths.maps.ListHeadendV4IDs, p.paths.maps.ListHeadendV6IDs} {
		entries, err := list()
		if err != nil {
			return err
		}
		p.recordFamily(AddressFamily(af), nil)
		for id, e := range entries {
			if g := o.groups[e.GroupId]; g != nil {
				o.setRef(AddressFamily(af), id, e.GroupId)
				if err := p.paths.maps.RestoreHeadendOwner(id, e.GroupId, p.owner); err != nil {
					return err
				}
			}
		}
	}
	o.repair = false
	return nil
}

func (p *PluginOps) deferredPaths() map[uint32]bool {
	ids := p.headendHolds[p.owner].pathIDs()
	if p.groups.unsure {
		if ids == nil {
			ids = map[uint32]bool{}
		}
		for _, group := range p.groups.groups {
			for _, e := range group.headends {
				ids[e.GroupId] = true
			}
		}
	}
	return ids
}

// Like route retries, a worker observes the deadline before taking applyMu.
// An owner without a worker can drive the retry directly.
func (p *PluginOps) pathCleanupDue() bool {
	next := p.pathRetry.Load()
	return next != 0 && (p.routeWake == nil || next <= time.Now().UnixNano())
}

func (p *PluginOps) sweepPathsLocked() (err error) {
	o := p.pathOwner()
	if o == nil {
		return nil
	}
	defer func() {
		if err != nil {
			p.pathBackoff = nextBackoff(p.pathBackoff)
			p.pathRetry.Store(time.Now().Add(p.pathBackoff).UnixNano())
		} else if p.pathBackoff != 0 {
			p.pathBackoff = 0
			p.pathRetry.Store(0)
		}
	}()
	if err := p.refreshPathRefs(o); err != nil {
		return err
	}
	if len(o.dirty) == 0 {
		return nil
	}
	// A full replay can grow the map to the size of the inventory.
	// Give the next edit a fresh map so iteration stays proportional.
	dirty := o.dirty
	o.dirty = make(map[uint32]*installedPath)
	deferred := p.deferredPaths()
	var errs []error
	for id, g := range dirty {
		switch {
		case g.refs == 0 && deferred[id]:
			o.dirty[id] = g
		case g.refs == 0:
			if err := p.paths.remove(p.owner, id, g); err != nil {
				errs = append(errs, err)
				o.dirty[id] = g
			}
		case p.mayProbe(g):
			p.paths.start(id, g)
		default:
			p.paths.stop(id, g)
		}
	}
	p.mu.Lock()
	for af, count := range o.probed {
		p.unprobed[af] = p.paths.prober == nil && count > 0
	}
	p.mu.Unlock()
	return errors.Join(errs...)
}

func (p *PluginOps) pathStatus(kind v1.PluginApplyKind, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if errors.Is(err, errPathCapacity) {
		if p.capacity == nil {
			p.capacity = map[v1.PluginApplyKind]bool{}
		}
		p.capacity[kind] = true
	} else {
		delete(p.capacity, kind)
	}
}

func (p *PluginOps) replacedPaths(groups []groupDeclared) map[headendOutput]bool {
	replaced := map[headendOutput]bool{}
	for _, g := range groups {
		if old := p.groups.groups[g.key]; old != nil {
			for key := range old.headends {
				if !g.keep[key] {
					replaced[key] = true
				}
			}
		}
	}

	for _, g := range groups {
		for i, set := range [][]declaredHeadend{g.v4, g.v6} {
			for _, h := range set {
				replaced[headendOutput{af: AddressFamily(i), id: h.ID()}] = true
			}
		}
	}
	return replaced
}

func (p *PluginOps) chargeHeldView(family *AddressFamily, replaced map[headendOutput]bool, want map[string]*pathSet) {
	if h := p.headendHolds[p.owner]; family != nil && h != nil {
		// Charge the other family's accepted view, exempting entries
		// kept solely for restart, as headendHold.quota does for keys.
		other := 1 - *family
		for id := range h.held[other] {
			replaced[headendOutput{af: other, id: id}] = true
		}
		for _, d := range h.view[other] {
			if s := p.setFor(d.Entry); s != nil {
				want[s.key] = s
			}
		}
	}
}

func declaredPathSets(sets [][]declaredHeadend) map[string]*pathSet {
	want := map[string]*pathSet{}
	for _, set := range sets {
		for _, d := range set {
			if d.paths != nil {
				want[d.paths.key] = d.paths
			}
		}
	}
	return want
}

// A valid standalone declaration can still remove omissions when the
// remaining paths exceed quota or a new group cannot be allocated.
// Retain actual values only. An unresolved group must never reach a map.
func (p *PluginOps) prunePathRefusalLocked(h *headendHold, af AddressFamily, txn *applyTxn, resolved []HeadendDesired, refusal error) (ApplyResult, error) {
	want := make(map[headend.ID]declaredHeadend, len(resolved))
	for i, d := range resolved {
		if _, dup := want[d.ID()]; dup {
			return ApplyResult{}, fmt.Errorf("apply %s set: %q declared twice", af, d.ID())
		}
		want[d.ID()] = txn.entries[i]
	}
	installed, err := p.headend.OwnedEntries(p.owner, af)
	if err != nil {
		return ApplyResult{}, errors.Join(refusal, err)
	}
	if h != nil && len(h.held[af]) > 0 {
		if txn.complete {
			p.endHoldLocked(h, af)
		} else {
			// Read surviving additions back before the deadline.
			h.view[af] = nil
		}
	}
	keep := make([]HeadendDesired, 0, len(installed))
	matched := make(map[headend.ID]HeadendDesired, len(want))
	for _, d := range installed {
		declared, ok := want[d.ID()]
		if ok && p.matchesHeadend(*d.Entry, declared) {
			matched[d.ID()] = d
		}
		if ok || (h != nil && h.held[af][d.ID()].Entry != nil) {
			keep = append(keep, d)
		}
	}
	if len(keep) == len(installed) {
		return ApplyResult{}, refusal
	}
	res, err := p.writeFamilyLocked(af, keep, -1)
	if len(matched) != len(want) {
		return res, errors.Join(refusal, err)
	}
	// A shrink that succeeds above quota is an accepted declaration.
	// The installed entries carry the resolved group IDs for replay.
	if err == nil && h != nil && len(h.held[af]) != 0 {
		h.view[af], h.seq[af] = matched, txn.seq
	}
	return res, err
}
