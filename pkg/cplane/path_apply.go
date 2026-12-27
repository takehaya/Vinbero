package cplane

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// Two keys can claim the same trigger before ownership is checked.
// Keep both references when deciding the commit's quota.
type pathView []*pathSet

// pathUsage counts declarations under applyMu. A trigger kept only for
// restart or awaiting deletion occupies a pool slot but spends no quota.
// A set shared across declarations contributes its probe targets once.
type pathUsage struct {
	family        [2]pathView
	waiting       [2]*applyTxn // owns the family view even while taken out of the retry queue
	composition   pathView
	sets, targets map[string]int
}

func (v *pathView) put(s *pathSet) {
	if s != nil {
		*v = append(*v, s)
	}
}

func (u *pathUsage) add(s *pathSet, n int) {
	if s == nil {
		return
	}
	if u.sets == nil {
		u.sets, u.targets = map[string]int{}, map[string]int{}
	}
	u.sets[s.key] += n
	if u.sets[s.key] == 0 {
		delete(u.sets, s.key)
	} else if n < 0 || u.sets[s.key] > 1 {
		return
	}
	for _, m := range s.Members {
		if m.Dst.IsValid() {
			k := fmt.Sprint(m.Dst, m.Transit)
			u.targets[k] += n
			if u.targets[k] == 0 {
				delete(u.targets, k)
			}
		}
	}
}

func (u *pathUsage) replace(old *pathView, next pathView) {
	for _, s := range next {
		u.add(s, 1)
	}
	for _, s := range *old {
		u.add(s, -1)
	}
	*old = next
}

// Try just the changed references. No other code observes the tentative
// counts. Publish them with the accepted view, never with a map write.
func (p *PluginOps) checkPathQuota(old, next pathView) error {
	if len(next) == 0 {
		return nil
	}
	if p.paths == nil {
		return fmt.Errorf("headend path maps unavailable")
	}
	// Reusing a set adds no targets, even above a reduced quota.
	for _, set := range next {
		if p.usage.sets[set.key] != 0 {
			continue
		}
		previous := old
		p.usage.replace(&old, next)
		defer p.usage.replace(&old, previous)
		return p.usage.check(p.quotas)
	}
	return nil
}

func (u *pathUsage) check(quotas Quotas) error {
	groups, targets := len(u.sets), len(u.targets)
	if q := quotas.MaxECMPGroups; q >= 0 && groups > q {
		return &QuotaError{What: "ECMP groups", Declared: groups, Quota: q}
	}
	if q := quotas.MaxProbeTargets; q >= 0 && targets > q {
		return &QuotaError{What: "probe targets", Declared: targets, Quota: q}
	}
	return nil
}

func (v *pathView) include(sets ...[]declaredHeadend) {
	for _, set := range sets {
		for _, h := range set {
			v.put(h.paths)
		}
	}
}

func (p *PluginOps) setForwardLocked(goal *forwardingGoal) {
	var next pathView
	if goal != nil && !goal.abandoned {
		next.include(goal.desired.v4, goal.desired.v6)
	}
	p.usage.replace(&p.usage.composition, next)
	p.forward = goal
}

// The unnamed group is the installed copy of the composition. Synthetic
// groups only hold old outputs until replay or takeover ends.
func keyedPaths(key string) bool { return key != "" && !isRestoredKey(key) }

// An admitted key owns its quota through every retry, including when
// its VRF is missing or the old group still forwards.
func (p *PluginOps) groupPaths(key string, g *outputGroup) (v pathView) {
	if pg := p.admitted[key]; pg != nil {
		return pg.paths
	}
	if g != nil && keyedPaths(key) {
		for _, e := range g.headends {
			v.put(p.setFor(&e))
		}
	}
	return v
}

func (p *PluginOps) groupPathDelta(groups []groupDeclared) (old, next pathView) {
	for _, g := range groups {
		if keyedPaths(g.key) {
			old = append(old, p.groupPaths(g.key, p.groups.groups[g.key])...)
			next.include(g.v4, g.v6)
		}
	}
	return old, next
}

// Publish the decisions in commit order before splitting into components.
// Sequence zero is the replay's removal of omitted groups.
func (p *PluginOps) admitPaths(items []groupDeclared, pending map[string]*pendingGroup, failed map[string]error) []groupDeclared {
	commits := map[uint64][]groupDeclared{}
	for _, g := range items {
		var seq uint64
		pg := pending[g.key]
		if pg != nil && p.admitted[g.key] == pg {
			continue
		}
		if pg != nil {
			seq = pg.seq
		}
		commits[seq] = append(commits[seq], g)
	}
	for _, seq := range slices.Sorted(maps.Keys(commits)) {
		old, next := p.groupPathDelta(commits[seq])
		err := p.checkPathQuota(old, next)
		for _, g := range commits[seq] {
			if err != nil {
				failed[g.key] = err
				continue
			}
			if p.admitted == nil {
				p.admitted = map[string]*pendingGroup{}
			}
			pg := cmp.Or(pending[g.key], &pendingGroup{})
			pg.paths.include(g.v4, g.v6)
			p.admitted[g.key] = pg
		}
		if err == nil {
			p.usage.replace(&old, next)
		}
	}
	return slices.DeleteFunc(items, func(g groupDeclared) bool { return failed[g.key] != nil })
}

// The store takes over on success or cancellation. The caller holds
// applyMu and mu. Only pending keys need examination.
func (p *PluginOps) releaseGroupPathsLocked() {
	for key, pg := range p.admitted {
		if p.groupDecl[key] == nil && !(pg.g == nil && p.groupSweepDueLocked() && p.groups.groups[key] != nil) {
			delete(p.admitted, key)
			old := pg.paths
			p.usage.replace(&old, p.groupPaths(key, p.groups.groups[key]))
		}
	}
	if len(p.admitted) == 0 {
		p.admitted = nil
	}
}

// A waiting set owns its view until superseded. Otherwise the restart
// overlay replaces the installed family, excluding restart-only keys.
func (p *PluginOps) familyPaths(af AddressFamily) (v pathView) {
	if t := p.usage.waiting[af]; t != nil {
		v.include(t.entries)
		return v
	}
	h := p.headendHolds[p.owner]
	if h != nil && len(h.held[af]) != 0 && h.view[af] != nil {
		for _, d := range h.view[af] {
			v.put(p.setFor(d.Entry))
		}
	} else if o := p.pathOwner(); o != nil && !p.strictInputs {
		for id, g := range o.refs[af] {
			if h == nil || h.held[af][id].Entry == nil {
				v.put(o.groups[g].set)
			}
		}
	}
	return v
}

// Recount at whole-owner transitions. A keyed edit only updates the
// references of the groups it replaces.
func (p *PluginOps) pathViews() (u pathUsage) {
	u.waiting = p.usage.waiting
	for af := range u.family {
		u.replace(&u.family[af], p.familyPaths(AddressFamily(af)))
	}
	for key, g := range p.groups.groups {
		u.replace(new(pathView), p.groupPaths(key, g))
	}
	for key, pg := range p.admitted {
		if p.groups.groups[key] == nil {
			u.replace(new(pathView), pg.paths)
		}
	}
	if goal := p.forward; goal != nil && !goal.abandoned {
		var v pathView
		v.include(goal.desired.v4, goal.desired.v6)
		u.replace(&u.composition, v)
	}
	return u
}
func (p *PluginOps) rebuildPaths() {
	p.mu.Lock()
	p.releaseGroupPathsLocked()
	p.mu.Unlock()
	p.usage = p.pathViews()
}

// Resolve into fresh entries. A held view, retry or forwarding goal may
// still be using the decoded declaration.
func (p *PluginOps) preparePathsLocked(sets [][]declaredHeadend, resolved [][]HeadendDesired) error {
	var o *pathOwner
	for i, set := range sets {
		for j, d := range set {
			if d.paths == nil {
				continue
			}
			if o == nil {
				if err := p.recoverPathsLocked(); err != nil {
					return err
				}
				o = p.paths.owner(p.owner)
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

func (p *PluginOps) pruneFamiliesLocked() (int, error) {
	if err := p.recoverPathsLocked(); err != nil {
		return 0, err
	}
	var removed int
	var errs []error
	for _, af := range []AddressFamily{AFv4, AFv6} {
		n, err := p.headend.PruneOwner(p.owner, af)
		removed += n
		if err == nil {
			p.recordFamily(af, nil)
		} else {
			errs = append(errs, err)
			if o := p.pathOwner(); o != nil {
				o.repair = true
			}
		}
	}
	return removed, errors.Join(errs...)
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
	defer p.rebuildPaths()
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

// Only an explicit flush can bring a retirement deadline forward.
func (p *PluginOps) pathCleanupDue() bool {
	next := p.pathRetry.Load()
	return next != 0 && next <= time.Now().UnixNano()
}

// Retirement is separate from the result of the triggering apply.
func (p *PluginOps) retirePathsLocked() { _ = p.sweepPathsLocked() }

func (p *PluginOps) sweepPathsLocked() (err error) {
	o := p.pathOwner()
	if o == nil {
		return nil
	}
	blocked := p.pathRetry.Load() != 0 && !p.pathCleanupDue()
	defer func() {
		if blocked {
			return
		}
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
		case g.refs == 0 && (deferred[id] || blocked && g.retiring):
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

// A valid standalone declaration can still remove omissions when the
// remaining paths exceed quota or a new group cannot be allocated.
// Retain actual values only. An unresolved group must never reach a map.
func (p *PluginOps) prunePathRefusalLocked(h *headendHold, af AddressFamily, txn *applyTxn, resolved []HeadendDesired, refusal error) (ApplyResult, error) {
	want := make(map[headend.ID]bool, len(resolved))
	for _, d := range resolved {
		if _, dup := want[d.ID()]; dup {
			return ApplyResult{}, fmt.Errorf("apply %s set: %q declared twice", af, d.ID())
		}
		want[d.ID()] = true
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
	for _, d := range installed {
		if want[d.ID()] || (h != nil && h.held[af][d.ID()].Entry != nil) {
			keep = append(keep, d)
		}
	}
	if len(keep) == len(installed) {
		return ApplyResult{}, refusal
	}
	res, err := p.writeFamilyLocked(af, keep, -1)
	return res, errors.Join(refusal, err)
}
