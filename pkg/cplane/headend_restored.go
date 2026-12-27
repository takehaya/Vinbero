package cplane

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/ownership"
	"github.com/takehaya/vinbero/pkg/vrf"
	"go.uber.org/zap"
)

// The manager owns the overlay across instances and registrations. Only
// plugins without an input policy declare standalone headend sets. Each
// family can finish its replay independently. Guarded by applyMu.
type headendHold struct {
	held  [2]map[headend.ID]HeadendDesired
	view  [2]map[headend.ID]declaredHeadend
	seq   [2]uint64
	stamp headend.Stamp
	vrfs  vrf.Directory
}

// Reuse the scope prune's snapshot. A replacement inherits only the
// original keys still in scope. Later additions remain ordinary outputs.
func (p *PluginOps) restoreHeadendsLocked(snapshot [2][]HeadendDesired, w *worker) error {
	old := p.headendHolds[p.owner]
	h := &headendHold{vrfs: p.vrfs}
	for af, entries := range snapshot {
		h.held[af] = make(map[headend.ID]HeadendDesired)
		h.view[af] = make(map[headend.ID]declaredHeadend)
		for _, d := range entries {
			id := d.ID()
			if old == nil || old.held[af][id].Entry != nil {
				h.held[af][id] = d
			} else {
				name, _ := heldVRFName(p.vrfs, d.VRF)
				h.view[af][id] = declaredHeadend{d, name}
			}
		}
	}
	if len(h.held[0])+len(h.held[1]) == 0 {
		delete(p.headendHolds, p.owner)
		return nil
	}
	// AdoptHeld verifies the snapshot against the owner records and
	// reacquires leases without writing through the pinned entries.
	stamp, err := p.headend.AdoptHeld(p.owner)
	if errors.Is(err, headend.ErrUnsoundRecord) {
		// A failed deletion left an owner record without an entry. Reconcile
		// both families to clear it, even when one family has no live keys.
		_, err = p.headend.ApplySets(p.owner, snapshot[AFv4], snapshot[AFv6], -1)
	}
	if err != nil {
		return err
	}
	h.stamp = stamp
	p.headendHolds[p.owner] = h
	p.mu.Lock()
	defer p.mu.Unlock()
	if w != nil {
		p.headendReplay = w
		w.mu.Lock()
		w.trackLive = true
		w.mu.Unlock()
		p.headendSweeper = startSweeper(p.expireRestored)
	}
	return nil
}

// A deferred write must still name an active VRF. The caller holds
// HoldIDs across the lookup and the write.
func (h *headendHold) active(id uint32) bool {
	if id == vrf.GlobalVRFID {
		return true
	}
	name, ok := heldVRFName(h.vrfs, id)
	if !ok {
		return false
	}
	current, err := h.vrfs.LookupID(name)
	return err == nil && id == current
}

func (h *headendHold) desired(af AddressFamily) []HeadendDesired {
	out := make([]HeadendDesired, 0, len(h.held[af])+len(h.view[af]))
	for _, d := range h.held[af] {
		if h.active(d.VRF) {
			out = append(out, d)
		}
	}
	for id, d := range h.view[af] {
		if h.held[af][id].Entry == nil && h.active(id.VRF) {
			out = append(out, d.HeadendDesired)
		}
	}
	return out
}

func (h *headendHold) full() ([]HeadendDesired, []HeadendDesired) {
	return h.desired(AFv4), h.desired(AFv6)
}

// Diff just the guest's sets, skipping held keys. The reconciler asks
// for the union only when its stamp expires or a failed write needs repair.
func (p *PluginOps) applyHeldHeadendsLocked(h *headendHold, af AddressFamily, txn *applyTxn, entries []HeadendDesired) (ApplyResult, error) {
	next := make(map[headend.ID]declaredHeadend, len(entries))
	var changes []headend.Change
	for i, d := range entries {
		id, err := headend.Key(af, d)
		if err != nil {
			return ApplyResult{}, err
		}
		if _, dup := next[id]; dup {
			return ApplyResult{}, fmt.Errorf("apply %s set: %q declared twice", af, id)
		}
		next[id] = declaredHeadend{d, txn.entries[i].VRFName}
		if h.held[af][id].Entry == nil {
			changes = append(changes, headend.Change{Family: af, Desired: d})
		}
	}
	release := txn.complete && len(h.held[af]) > 0
	if n, q := len(next)+len(h.view[1-af]), p.headendQuota(); q >= 0 && n > q {
		if release {
			// The refusal leaves the installed set intact. If the other family
			// still waits, the next delta must compare against that set.
			for id, d := range h.held[af] {
				h.view[af][id] = declaredHeadend{HeadendDesired: d}
			}
			p.endHoldLocked(h, af)
		}
		return ApplyResult{}, &ownership.QuotaError{What: "headend entries", Declared: n, Quota: q}
	}
	if release {
		p.endHoldLocked(h, af)
		h.view[af] = next
		return p.releaseHeadendsLocked(af, txn, entries)
	}
	old := h.view[af]
	for id, d := range old {
		if next[id].Entry == nil && h.held[af][id].Entry == nil {
			changes = append(changes, headend.Change{Family: af, Desired: d.HeadendDesired, Remove: true})
		}
	}
	h.view[af] = next
	res, stamp, err := p.headend.ApplyDelta(p.owner, h.stamp, changes, -1, h.full)
	h.stamp = stamp
	if err != nil {
		h.view[af] = old
	} else {
		h.seq[af] = txn.seq
	}
	return res, err
}

func (p *PluginOps) endHoldLocked(h *headendHold, af AddressFamily) {
	h.held[af] = nil
	if len(h.held[1-af]) == 0 {
		delete(p.headendHolds, p.owner)
		p.mu.Lock()
		if p.headendReplay != nil {
			p.headendReplay.mu.Lock()
			p.headendReplay.trackLive = false
			p.headendReplay.mu.Unlock()
			p.headendReplay = nil
		}
		p.mu.Unlock()
	}
}

// A failed release is the same complete declaration on the ordinary
// pending queue. A later commit of this family supersedes it as usual.
func (p *PluginOps) releaseHeadendsLocked(af AddressFamily, txn *applyTxn, entries []HeadendDesired) (ApplyResult, error) {
	res, err := p.headend.ApplySet(p.owner, af, entries, -1)
	var over *ownership.QuotaError
	if err != nil && !errors.As(err, &over) && !errors.Is(err, ownership.ErrLeaseHeld) && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		txn.releasing = true
		p.holdRefused(txn)
	}
	return res, err
}

func (p *PluginOps) expireHeadendsLocked(h *headendHold) {
	if p.vrfs != nil {
		defer p.vrfs.HoldIDs()()
	}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if len(h.held[af]) == 0 {
			continue
		}
		kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
		if af == AFv6 {
			kind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6
		}
		txn := &applyTxn{kind: kind, seq: h.seq[af], complete: true}
		p.endHoldLocked(h, af)
		var entries []HeadendDesired
		for _, d := range h.view[af] {
			if h.active(d.VRF) {
				entries = append(entries, d.HeadendDesired)
				txn.entries = append(txn.entries, d)
			}
		}
		if _, err := p.releaseHeadendsLocked(af, txn, entries); err != nil {
			p.logger.Warn("could not apply the plugin's headends at the restart deadline", zap.Error(err))
		}
	}
}

// A local SID cannot leave dispatch while a held route targets it. Also
// discard a waiting value that would point back to the departing SID.
func (p *PluginOps) dropSIDHeadendsLocked(h *headendHold, prefixes map[int]map[netip.Addr]bool) error {
	if p.vrfs != nil {
		defer p.vrfs.HoldIDs()()
	}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		held, view := h.held[af], h.view[af]
		h.held[af], h.view[af] = maps.Clone(held), maps.Clone(view)
		maps.DeleteFunc(h.held[af], func(_ headend.ID, d HeadendDesired) bool { return targetsSID(*d.Entry, prefixes) })
		maps.DeleteFunc(h.view[af], func(_ headend.ID, d declaredHeadend) bool { return targetsSID(*d.Entry, prefixes) })
		if len(held) == len(h.held[af]) && len(view) == len(h.view[af]) {
			continue
		}
		if _, err := p.headend.ApplySet(p.owner, af, h.desired(af), -1); err != nil {
			h.held[af], h.view[af] = held, view
			return err
		}
		if len(held) > 0 && len(h.held[af]) == 0 {
			p.endHoldLocked(h, af)
		}
	}
	return nil
}
