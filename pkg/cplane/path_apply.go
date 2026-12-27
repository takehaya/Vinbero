package cplane

import (
	"errors"
	"fmt"
	"slices"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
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
	p.chargeHeldView(family, replaced, want)
	for _, g := range o.groups {
		if g.set != nil && g.survives(family, replaced) {
			want[g.set.key] = g.set
		}
	}
	return p.checkPathLimits(want)
}

func (p *PluginOps) checkPathLimits(want map[string]*pathSet) error {
	if q := p.quotas.MaxECMPGroups; q >= 0 && len(want) > q {
		return &QuotaError{What: "ECMP groups", Declared: len(want), Quota: q}
	}
	targets := map[string]bool{}
	for _, s := range want {
		for _, m := range s.Members {
			if m.Dst.IsValid() {
				targets[fmt.Sprint(m.Dst, m.Transit)] = true
			}
		}
	}
	if q := p.quotas.MaxProbeTargets; q >= 0 && len(targets) > q {
		return &QuotaError{What: "probe targets", Declared: len(targets), Quota: q}
	}
	return nil
}

func (g *installedPath) survives(family *AddressFamily, replaced map[headendOutput]bool) bool {
	for i, refs := range g.refs {
		af := AddressFamily(i)
		if family != nil && *family == af {
			continue
		}
		for id := range refs {
			if !replaced[headendOutput{af: af, id: id}] {
				return true
			}
		}
	}
	return false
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
	ids := make(map[string]uint32, len(o.groups))
	for id, g := range o.groups {
		if g.set != nil && !g.retiring {
			ids[g.set.key] = id
		}
	}
	for i, set := range sets {
		for j, d := range set {
			if d.paths == nil {
				continue
			}
			id := ids[d.paths.key]
			if id == 0 {
				next, err := p.paths.install(p.owner, d.paths)
				if err != nil {
					return err
				}
				id = next
				ids[d.paths.key] = id
			}
			e := *d.Entry
			e.GroupId = id
			resolved[i][j].Entry = &e
		}
	}
	return nil
}

// Keep the reverse index from successfully applied outputs. The exceptional
// repair pass uses the reconciler's full view, not the attempted delta.
func (p *PluginOps) recordFamily(af AddressFamily, entries []HeadendDesired) {
	o := p.pathOwner()
	if o == nil {
		return
	}
	for _, g := range o.groups {
		g.refs[af] = nil
	}
	for _, d := range entries {
		if d.Entry != nil {
			if g := o.groups[d.Entry.GroupId]; g != nil {
				g.add(af, d.ID())
			}
		}
	}
	o.uncertain[af] = false
}

func (p *PluginOps) writeFamilyLocked(af AddressFamily, entries []HeadendDesired, quota int) (ApplyResult, error) {
	res, err := p.headend.ApplySet(p.owner, af, entries, quota)
	if err == nil {
		p.recordFamily(af, entries)
	} else if o := p.pathOwner(); o != nil {
		// A refused addition can still have removed keys or written part of
		// the set. Keep the old and staged groups if the readback fails.
		for _, d := range entries {
			o.watch(af, d.ID(), d.Entry)
		}
		held, readErr := p.headend.OwnedEntries(p.owner, af)
		if readErr != nil {
			o.uncertain[af] = true
		} else {
			p.recordFamily(af, held)
		}
	}
	return res, err
}

func (p *PluginOps) pruneFamilyLocked(af AddressFamily) (int, error) {
	if p.paths != nil {
		if err := p.paths.seed(); err != nil {
			return 0, err
		}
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
	var full bool
	var v4, v6 []HeadendDesired
	res, stamp, err := p.headend.ApplyDelta(p.owner, p.groups.stamp, t.changes, quota, func() ([]HeadendDesired, []HeadendDesired) {
		full = true
		v4, v6 = t.full()
		return v4, v6
	})
	if headend.ChangedMaps(err) {
		o.uncertain = [2]bool{true, true}
		for _, change := range t.changes {
			o.watch(change.Family, change.Desired.ID(), change.Desired.Entry)
		}
		for af, entries := range [][]HeadendDesired{v4, v6} {
			for _, d := range entries {
				o.watch(AddressFamily(af), d.ID(), d.Entry)
			}
		}
	}
	if err != nil {
		return res, stamp, err
	}
	if full {
		p.recordFamily(AFv4, v4)
		p.recordFamily(AFv6, v6)
	} else {
		for _, change := range t.changes {
			af, id := change.Family, change.Desired.ID()
			prev, _ := t.store.value(headendOutput{af: af, id: id})
			if g := o.groups[prev.GroupId]; g != nil {
				delete(g.refs[af], id)
			}
			if !change.Remove {
				if g := o.groups[change.Desired.Entry.GroupId]; g != nil {
					g.add(af, id)
				}
			}
		}
	}
	return res, stamp, nil
}

// A partial delta can leave both installed and recorded values live.
// Read back only uncertain families and block new allocations on read
// failure. A later full replay may still rewrite the recorded groups.
func (p *PluginOps) refreshPathRefs(o *pathOwner) error {
	for af, uncertain := range o.uncertain {
		if !uncertain {
			continue
		}
		entries, err := p.headend.OwnedEntries(p.owner, AddressFamily(af))
		if err != nil {
			return err
		}
		p.recordFamily(AddressFamily(af), entries)
	}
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

func (p *PluginOps) sweepPathsLocked() error {
	o := p.pathOwner()
	if o == nil {
		return nil
	}
	if err := p.refreshPathRefs(o); err != nil {
		o.cleanup = true
		return err
	}
	deferred := p.deferredPaths()
	var errs []error
	var missing [2]bool
	for id, g := range o.groups {
		if len(g.refs[0])+len(g.refs[1]) == 0 {
			if !deferred[id] {
				if err := p.paths.remove(p.owner, id, g); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		if g.set == nil || g.retiring || p.guard == nil || g.set.checkProbes(p.guard.scope) != nil {
			continue
		}
		p.paths.start(id, g)
		if p.paths.prober == nil && slices.ContainsFunc(g.set.Members, func(m pathMember) bool { return m.Dst.IsValid() }) {
			for af, refs := range g.refs {
				missing[af] = missing[af] || len(refs) > 0
			}
		}
	}
	p.mu.Lock()
	o.cleanup = len(errs) > 0
	p.unprobed = missing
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
		if h.view[other] != nil {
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
