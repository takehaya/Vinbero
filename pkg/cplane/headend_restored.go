package cplane

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrf"
	"go.uber.org/zap"
)

var headendKinds = []v1.PluginApplyKind{v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6}

// The manager owns the overlay across instances and registrations. Only
// plugins without an input policy declare standalone headend sets. Each
// family can finish its replay independently. Guarded by applyMu.
type headendHold struct {
	held [2]map[headend.ID]HeadendDesired
	view [2]map[headend.ID]HeadendDesired
	seq  [2]uint64
}

// Reuse the scope prune's snapshot. A replacement inherits only the
// original keys still in scope. Later additions remain ordinary outputs.
func (p *PluginOps) restoreHeadendsLocked(snapshot [2][]HeadendDesired, w *worker) (err error) {
	defer p.retirePathsLocked()
	defer p.rebuildPaths()
	old := p.headendHolds[p.owner]
	h := &headendHold{}
	for af, entries := range snapshot {
		h.seq[af] = p.order.Load() // a failed expiry supersedes work from before adoption
		h.held[af] = make(map[headend.ID]HeadendDesired)
		h.view[af] = make(map[headend.ID]HeadendDesired)
		for _, d := range entries {
			if old == nil || old.held[af][d.ID()].Entry != nil {
				h.held[af][d.ID()] = d
			} else {
				h.view[af][d.ID()] = d
			}
		}
		// A family with no remaining hold writes directly to the maps.
		// Its snapshot can never be replayed by the overlay.
		if len(h.held[af]) == 0 {
			h.view[af] = nil
		}
	}
	if len(h.held[0])+len(h.held[1]) == 0 {
		delete(p.headendHolds, p.owner)
		return nil
	}
	// AdoptHeld verifies ownership and takes leases without writing.
	_, err = p.headend.AdoptHeld(p.owner)
	if errors.Is(err, headend.ErrUnsoundRecord) {
		// Clear bare owner records, even in a family with no live keys.
		_, err = p.headend.ApplySets(p.owner, snapshot[AFv4], snapshot[AFv6], -1)
	}
	if err != nil {
		return err
	}
	p.headendHolds[p.owner] = h
	p.mu.Lock()
	defer p.mu.Unlock()
	if w != nil {
		p.headendReplay = w
		w.trackLive.Store(true)
		p.headendSweeper = startSweeper(func() time.Time { return dueAt(p.expireRestored) })
	}
	return nil
}

// A failed prune can leave the trigger absent and its owner intact.
// The overlay may restore either the old value or a postponed replacement.
func (h *headendHold) pathIDs() map[uint32]bool {
	if h == nil {
		return nil
	}
	ids := map[uint32]bool{}
	for _, sets := range [][2]map[headend.ID]HeadendDesired{h.held, h.view} {
		for _, family := range sets {
			for _, d := range family {
				ids[d.Entry.GroupId] = true
			}
		}
	}
	return ids
}

// Check deferred writes under HoldIDs. A VRF being deleted still has
// a name, but LookupID no longer accepts it.
func (p *PluginOps) activeHeadendVRF(id uint32) (string, bool) {
	name, ok := heldVRFName(p.vrfs, id)
	if !ok || id == vrf.GlobalVRFID {
		return name, ok
	}
	current, err := p.vrfs.LookupID(name)
	return name, err == nil && id == current
}

func (p *PluginOps) heldSetLocked(h *headendHold, af AddressFamily) []HeadendDesired {
	out := make([]HeadendDesired, 0, len(h.held[af])+len(h.view[af]))
	for id, d := range h.view[af] {
		if _, ok := p.activeHeadendVRF(id.VRF); ok && h.held[af][id].Entry == nil {
			out = append(out, d)
		}
	}
	for _, d := range h.held[af] {
		if _, ok := p.activeHeadendVRF(d.VRF); ok {
			out = append(out, d)
		}
	}
	return out
}

// ApplySet counts the other family's installed keys too. Exempt just
// those keys in either family that only the hold keeps installed.
func (h *headendHold) quota(q int) int {
	if h == nil || q < 0 {
		return q
	}
	for af, held := range h.held {
		for id := range held {
			if h.view[af][id].Entry == nil {
				q++
			}
		}
	}
	return q
}

func (p *PluginOps) applyHeadendSetLocked(h *headendHold, af AddressFamily, txn *applyTxn, entries []HeadendDesired) (ApplyResult, error) {
	if h == nil || len(h.held[af]) == 0 {
		quota := h.quota(p.headendQuota())
		if txn.accepted {
			quota = -1
		}
		return p.writeFamilyLocked(af, entries, quota)
	}
	// Reject duplicate canonical keys before changing the hold.
	next := make(map[headend.ID]HeadendDesired, len(entries))
	for _, d := range entries {
		if _, dup := next[d.ID()]; dup {
			return ApplyResult{}, fmt.Errorf("apply %s set: %q declared twice", af, d.ID())
		}
		next[d.ID()] = d
	}
	if txn.complete {
		p.endHoldLocked(h, af)
		return p.releaseHeadendsLocked(af, txn, entries, h.quota(p.headendQuota()))
	}
	if _, err := p.loadSurvivorsLocked(h, af, nil); err != nil {
		return ApplyResult{}, err
	}
	old := h.view[af]
	h.view[af], h.seq[af] = next, txn.seq
	res, err := p.writeFamilyLocked(af, p.heldSetLocked(h, af), h.quota(p.headendQuota()))
	if err != nil {
		h.view[af] = old
		if refusedForwardingAddition(err) {
			h.view[af] = nil // read back what survived the prunes if needed
		}
	}
	return res, err
}

func (p *PluginOps) endHoldLocked(h *headendHold, af AddressFamily) {
	h.held[af], h.view[af] = nil, nil
	if len(h.held[1-af]) == 0 {
		delete(p.headendHolds, p.owner)
		p.mu.Lock()
		if p.headendReplay != nil {
			if p.mapReplay == nil && p.policyReplay == nil {
				p.headendReplay.trackLive.Store(false)
			}
			p.headendReplay = nil
		}
		p.mu.Unlock()
	}
}

// A failed release is the same complete declaration on the ordinary
// pending queue. A later commit of this family supersedes it as usual.
func (p *PluginOps) releaseHeadendsLocked(af AddressFamily, txn *applyTxn, entries []HeadendDesired, quota int) (ApplyResult, error) {
	res, err := p.writeFamilyLocked(af, entries, quota)
	if err != nil && !refusedForwardingAddition(err) {
		p.waitForFamily(af, txn)
	}
	return res, err
}

func (p *PluginOps) waitForFamily(af AddressFamily, txn *applyTxn) {
	if old := p.usage.waiting[af]; old == nil || old == txn {
		p.usage.waiting[af] = txn
		txn.releasing = true
		p.holdRefused(txn)
	}
}

// A partial write can leave a trigger outside both overlay views.
// Check the actual survivors even when a previous view is still valid.
func (p *PluginOps) loadSurvivorsLocked(h *headendHold, af AddressFamily, prefixes map[int]map[netip.Addr]bool) (bool, error) {
	list := p.headend.OwnedEntries // recover a refused view before expiry or another write
	if prefixes != nil {
		list = p.headend.AppliedEntries
	} else if h.view[af] != nil {
		return false, nil
	}
	entries, err := list(p.owner, af)
	if err != nil {
		return false, err
	}
	read := h.view[af] == nil
	if read {
		h.view[af] = make(map[headend.ID]HeadendDesired)
	}
	matched := false
	for _, d := range entries {
		if read && h.held[af][d.ID()].Entry == nil {
			h.view[af][d.ID()] = d
		}
		matched = matched || prefixes != nil && p.pathTargetsSID(*d.Entry, prefixes)
	}
	return matched, nil
}

func (p *PluginOps) expireHeadendsLocked(h *headendHold) (retry time.Duration) {
	defer p.rebuildPaths()
	defer p.retirePathsLocked()
	if p.vrfs != nil {
		defer p.vrfs.HoldIDs()()
	}
	for i, kind := range headendKinds {
		af := AddressFamily(i)
		if len(h.held[af]) == 0 {
			continue
		}
		txn := &applyTxn{kind: kind, seq: h.seq[af], complete: true, accepted: true}
		if _, err := p.loadSurvivorsLocked(h, af, nil); err != nil {
			p.logger.Warn("could not read surviving headends", zap.Error(err))
			retry = restoredRetryEvery
			continue
		}
		var entries []HeadendDesired
		for _, d := range h.view[af] {
			if name, ok := p.activeHeadendVRF(d.VRF); ok {
				entries = append(entries, d)
				txn.entries = append(txn.entries, declaredHeadend{HeadendDesired: d, VRFName: name, paths: p.setFor(d.Entry)})
			}
		}
		p.endHoldLocked(h, af)
		// The plugin has been told that this set was accepted. What the
		// hold kept in the other family must not refuse it now.
		if _, err := p.releaseHeadendsLocked(af, txn, entries, -1); err != nil {
			p.logger.Warn("could not apply the plugin's headends at the restart deadline", zap.Error(err))
		}
	}
	return retry
}

// A local SID cannot leave dispatch while a held route targets it. Also
// discard a waiting value that would point back to the departing SID.
func (p *PluginOps) dropSIDHeadendsLocked(overlay *headendHold, prefixes map[int]map[netip.Addr]bool) error {
	defer p.rebuildPaths()
	defer p.retirePathsLocked()
	if p.vrfs != nil {
		defer p.vrfs.HoldIDs()()
	}
	if err := p.refreshPathRefs(p.pathOwner()); err != nil {
		return err
	}
	h := &headendHold{}
	if overlay != nil {
		*h = *overlay
	}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		installed, err := p.loadSurvivorsLocked(h, af, prefixes)
		if err != nil {
			return err
		}
		held, view := h.held[af], h.view[af]
		h.held[af], h.view[af] = maps.Clone(held), maps.Clone(view)
		drop := func(_ headend.ID, d HeadendDesired) bool { return p.pathTargetsSID(*d.Entry, prefixes) }
		maps.DeleteFunc(h.held[af], drop)
		maps.DeleteFunc(h.view[af], drop)
		if !installed && len(held) == len(h.held[af]) && len(view) == len(h.view[af]) {
			continue
		}
		if _, err := p.writeFamilyLocked(af, p.heldSetLocked(h, af), -1); err != nil {
			return err
		}
	}
	// Until both families are safe the SID is still owned. A failed
	// withdrawal must not cancel an accepted replacement.
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if overlay != nil && len(overlay.held[af]) != 0 {
			overlay.held[af], overlay.view[af] = h.held[af], h.view[af]
			if len(h.held[af]) == 0 {
				p.endHoldLocked(overlay, af)
			}
		}
		if t := p.usage.waiting[af]; t != nil {
			t.entries = slices.DeleteFunc(t.entries, func(d declaredHeadend) bool {
				return d.paths.targetsSID(prefixes) || targetsSID(*d.Entry, prefixes)
			})
		}
	}
	return nil
}
