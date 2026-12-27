package cplane

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrf"
	"go.uber.org/zap"
)

// restoredHeadends holds, per owner without an input policy, the headend
// entries an earlier run of the daemon left in the pinned maps until graceful
// restart is decided and the plugin's post-decision replay has declared a
// complete set (or restoredHoldAfterDecision passes). Guarded by Manager.applyMu;
// any and releasing mirror active holds and pending release retries atomically
// so paths with nothing held take no lock.
type restoredHeadends struct {
	any       atomic.Bool
	releasing atomic.Int32
	byOwner   map[bpf.OwnerTag]*ownerRestoredHeadends
}

type ownerRestoredHeadends struct {
	families  [2]*restoredHeadendFamily
	releasing atomic.Int32
	decided   bool
	at        time.Time
}

type restoredHeadendFamily struct {
	held           map[headend.ID]bpf.HeadendEntry
	live           map[headend.ID]bpf.HeadendEntry
	dirtyLive      map[headend.ID]bool
	waiting        map[headend.ID]bpf.HeadendEntry
	releaseDesired []HeadendDesired
	releaseQuota   int
	declared       bool
	dirty          bool
	releasing      bool
}

type releaseRetryQueuedError struct{ err error }

func (e *releaseRetryQueuedError) Error() string { return e.err.Error() }
func (e *releaseRetryQueuedError) Unwrap() error { return e.err }

func releaseRetryQueued(err error) bool {
	var rq *releaseRetryQueuedError
	return errors.As(err, &rq)
}

func newRestoredHeadends() *restoredHeadends {
	return &restoredHeadends{byOwner: make(map[bpf.OwnerTag]*ownerRestoredHeadends)}
}

func (r *restoredHeadends) hasAny() bool { return r != nil && r.any.Load() }

func (r *restoredHeadends) setOwnerLocked(owner bpf.OwnerTag, oh *ownerRestoredHeadends) {
	if oh == nil || (oh.families[AFv4] == nil && oh.families[AFv6] == nil) {
		if prev := r.byOwner[owner]; prev != nil {
			r.releasing.Add(-prev.releasing.Swap(0))
		}
		delete(r.byOwner, owner)
	} else {
		var rel int32
		for _, fam := range oh.families {
			if fam != nil && fam.releasing {
				rel++
			}
		}
		r.releasing.Add(rel - oh.releasing.Swap(rel))
		r.byOwner[owner] = oh
	}
	r.any.Store(len(r.byOwner) > 0)
}

func (f *restoredHeadendFamily) declaredCount() int {
	if f == nil {
		return 0
	}
	if f.releasing {
		return len(f.releaseDesired)
	}
	return len(f.waiting) + len(f.live)
}

func (p *PluginOps) restoredReleasePending() int {
	if p.restoredHeadends == nil || p.restoredHeadends.releasing.Load() == 0 {
		return 0
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if oh := p.restoredHeadends.byOwner[p.owner]; oh != nil {
		return int(oh.releasing.Load())
	}
	return 0
}

func (p *PluginOps) holdsRestoredHeadends() bool {
	if !p.restoredHeadends.hasAny() {
		return false
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.holdsRestoredHeadendsLocked()
}

// holdsRestoredHeadendsLocked reports whether p's owner holds any restored
// headend entries or pending release retries. The caller holds applyMu.
func (p *PluginOps) holdsRestoredHeadendsLocked() bool {
	if !p.restoredHeadends.hasAny() {
		return false
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	return oh != nil && (oh.families[AFv4] != nil || oh.families[AFv6] != nil)
}

func (p *PluginOps) restoredHeadendFamilyLocked(af AddressFamily) *restoredHeadendFamily {
	if !p.restoredHeadends.hasAny() {
		return nil
	}
	if oh := p.restoredHeadends.byOwner[p.owner]; oh != nil {
		return oh.families[af]
	}
	return nil
}

// clearRestoredHeadendsLocked drops the owner's held set. The caller holds applyMu.
func (p *PluginOps) clearRestoredHeadendsLocked() {
	if p.restoredHeadends.hasAny() {
		p.restoredHeadends.setOwnerLocked(p.owner, nil)
	}
}

// markRestoredHeadendsDirtyLocked forces full-map reconciliation at release
// after a partial headend prune failure. The caller holds applyMu.
func (p *PluginOps) markRestoredHeadendsDirtyLocked() {
	if !p.holdsRestoredHeadendsLocked() {
		return
	}
	for _, fam := range p.restoredHeadends.byOwner[p.owner].families {
		if fam != nil {
			fam.dirty = true
		}
	}
}

// decideOwnerHeadendsLocked records the restart decision on the owner's held
// set if not yet decided. The caller holds applyMu.
func (p *PluginOps) decideOwnerHeadendsLocked(now time.Time) {
	if p.restoredHeadends.hasAny() {
		if oh := p.restoredHeadends.byOwner[p.owner]; oh != nil && !oh.decided {
			oh.decided, oh.at = true, now
		}
	}
}

// decideAllLocked records the restart decision for every owner holding
// restored headends. The caller holds applyMu.
func (r *restoredHeadends) decideAllLocked(now time.Time) {
	for _, oh := range r.byOwner {
		if !oh.decided {
			oh.decided, oh.at = true, now
		}
	}
}

// recordRestoredHeadendsLocked leases kept in-scope entries of the earlier run
// as the owner's held set. The caller holds applyMu.
func (p *PluginOps) recordRestoredHeadendsLocked(kept *[2][]HeadendDesired) (int, error) {
	total := len(kept[AFv4]) + len(kept[AFv6])
	if total == 0 || p.restoredHeadends == nil {
		return 0, nil
	}
	oh := &ownerRestoredHeadends{}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if len(kept[af]) == 0 {
			continue
		}
		entries, err := p.headend.LeaseHeld(p.owner, af, kept[af])
		if err != nil {
			return 0, err
		}
		oh.families[af] = &restoredHeadendFamily{
			held:      entries,
			live:      make(map[headend.ID]bpf.HeadendEntry),
			dirtyLive: make(map[headend.ID]bool),
		}
	}
	p.restoredHeadends.setOwnerLocked(p.owner, oh)
	p.mu.Lock()
	p.restoredState.kept = true
	p.mu.Unlock()
	return total, nil
}

// inheritOwnerHeadends syncs p's restoredState from the owner's held set when
// a re-registration replaces an instance during the hold.
func (p *PluginOps) inheritOwnerHeadends() bool {
	if !p.restoredHeadends.hasAny() {
		return false
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if !p.holdsRestoredHeadendsLocked() {
		return false
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if fam := oh.families[af]; fam != nil && !fam.releasing {
			fam.waiting, fam.declared = nil, false
		}
	}
	p.mu.Lock()
	p.restoredState.kept = true
	if oh.decided && !p.restoredState.decided {
		p.decideRestoredLocked(oh.at)
	}
	p.mu.Unlock()
	return true
}

// restrictRestoredHeadendsLocked drops out-of-scope entries from the owner's
// held set after PruneOutOfScope removed them from the maps. The caller holds applyMu.
func (p *PluginOps) restrictRestoredHeadendsLocked() {
	if !p.holdsRestoredHeadendsLocked() {
		return
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	p.headend.ForgetApplied(p.owner)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if fam := oh.families[af]; fam != nil {
			p.restrictRestoredFamilyLocked(af, fam)
			if !fam.releasing && len(fam.held) == 0 && len(fam.live) == 0 {
				oh.families[af] = nil
			}
		}
	}
	p.restoredHeadends.setOwnerLocked(p.owner, oh)
}

func (p *PluginOps) restrictRestoredFamilyLocked(af AddressFamily, fam *restoredHeadendFamily) {
	allowed := func(id headend.ID, mode uint8) bool {
		if !p.caps.Has(wasm.CapHeadend) {
			return false
		}
		name, named := heldVRFName(p.vrfs, id.VRF)
		return named && p.guard.checkHeadendIn(af, name, id.Prefix, mode) == nil
	}
	for id, entry := range fam.held {
		if !allowed(id, entry.Mode) {
			delete(fam.held, id)
			delete(fam.waiting, id)
		}
	}
	for id, entry := range fam.live {
		if !allowed(id, entry.Mode) {
			delete(fam.live, id)
			delete(fam.dirtyLive, id)
		}
	}
	for id, entry := range fam.waiting {
		if !allowed(id, entry.Mode) {
			delete(fam.waiting, id)
		}
	}
	if fam.releasing {
		fam.releaseDesired = slices.DeleteFunc(fam.releaseDesired, func(d HeadendDesired) bool {
			return d.Entry == nil || !allowed(headend.ID{VRF: d.VRF, Prefix: d.TriggerPrefix}, d.Entry.Mode)
		})
	}
}

// removeSIDRestoredHeadendsLocked deletes held or live headends targeting
// dropping local SIDs before those SIDs leave dispatch. The caller holds applyMu.
func (p *PluginOps) removeSIDRestoredHeadendsLocked(prefixes map[int]map[netip.Addr]bool) error {
	if !p.holdsRestoredHeadendsLocked() {
		return nil
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	for _, af := range []AddressFamily{AFv4, AFv6} {
		fam := oh.families[af]
		if fam == nil {
			continue
		}
		if err := p.deleteMatchingRestoredSIDsLocked(af, fam, prefixes); err != nil {
			fam.dirty = true
			return err
		}
		if !fam.releasing && len(fam.held) == 0 && len(fam.live) == 0 {
			oh.families[af] = nil
		}
	}
	p.restoredHeadends.setOwnerLocked(p.owner, oh)
	return nil
}

func (p *PluginOps) deleteMatchingRestoredSIDsLocked(
	af AddressFamily, fam *restoredHeadendFamily, prefixes map[int]map[netip.Addr]bool,
) error {
	if fam.releasing || fam.dirty {
		if err := p.deleteMatchingSIDFromMapLocked(af, fam, prefixes); err != nil {
			return err
		}
	} else if err := p.deleteMatchingSIDFromHeldLocked(af, fam, prefixes); err != nil {
		return err
	}
	for id, entry := range fam.waiting {
		if targetsSID(entry, prefixes) {
			delete(fam.waiting, id)
			continue
		}
		if _, stillHeld := fam.held[id]; !stillHeld {
			if err := p.promoteWaitingKeyLocked(af, fam, id, entry); err != nil {
				return err
			}
		}
	}
	if fam.releasing {
		fam.releaseDesired = slices.DeleteFunc(fam.releaseDesired, func(d HeadendDesired) bool {
			return d.Entry != nil && targetsSID(*d.Entry, prefixes)
		})
	}
	return nil
}

func (p *PluginOps) deleteMatchingSIDFromMapLocked(
	af AddressFamily, fam *restoredHeadendFamily, prefixes map[int]map[netip.Addr]bool,
) error {
	entries, err := p.headend.OwnedEntries(p.owner, af)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Entry == nil || !targetsSID(*e.Entry, prefixes) {
			continue
		}
		id := headend.ID{VRF: e.VRF, Prefix: e.TriggerPrefix}
		if err := p.deleteHeadendKeyLocked(af, id); err != nil {
			return err
		}
		delete(fam.held, id)
		delete(fam.live, id)
		delete(fam.dirtyLive, id)
	}
	return nil
}

func (p *PluginOps) deleteMatchingSIDFromHeldLocked(
	af AddressFamily, fam *restoredHeadendFamily, prefixes map[int]map[netip.Addr]bool,
) error {
	for _, m := range []map[headend.ID]bpf.HeadendEntry{fam.held, fam.live} {
		for id, entry := range m {
			if !targetsSID(entry, prefixes) {
				continue
			}
			if err := p.deleteHeadendKeyLocked(af, id); err != nil {
				return err
			}
			delete(fam.held, id)
			delete(fam.live, id)
			delete(fam.dirtyLive, id)
		}
	}
	return nil
}

func (p *PluginOps) promoteWaitingKeyLocked(
	af AddressFamily, fam *restoredHeadendFamily, id headend.ID, entry bpf.HeadendEntry,
) error {
	if id.VRF != vrf.GlobalVRFID {
		if p.vrfs == nil {
			delete(fam.waiting, id)
			return nil
		}
		release := p.vrfs.HoldIDs()
		defer release()
		if !p.activeVRF(id.VRF) {
			delete(fam.waiting, id)
			return nil
		}
	}
	copied := entry
	var err error
	if af == AFv6 {
		err = p.headend.CreateHeadendV6In(id.VRF, id.Prefix, &copied, p.owner)
	} else {
		err = p.headend.CreateHeadendV4In(id.VRF, id.Prefix, &copied, p.owner)
	}
	if err != nil {
		return err
	}
	fam.live[id] = entry
	delete(fam.dirtyLive, id)
	delete(fam.waiting, id)
	return nil
}

func (p *PluginOps) deleteHeadendKeyLocked(af AddressFamily, id headend.ID) error {
	if af == AFv6 {
		return p.headend.DeleteHeadendV6In(id.VRF, id.Prefix, p.owner)
	}
	return p.headend.DeleteHeadendV4In(id.VRF, id.Prefix, p.owner)
}

// applyRestoredHeadendTxnLocked reconciles txn against the owner's held set,
// or ends the hold when txn is a complete declaration of a replay begun after
// the restart decision. The caller holds applyMu.
func (p *PluginOps) applyRestoredHeadendTxnLocked(
	af AddressFamily, fam *restoredHeadendFamily, txn *applyTxn, desired []HeadendDesired,
) (ApplyResult, bool, error) {
	if fam.releasing {
		return p.applyReleasingFamilyLocked(af, fam, desired, p.headendQuota())
	}
	p.mu.Lock()
	due := p.restoredSweepDueLocked(txn.inputEpoch) && txn.afterReplay && txn.inputEpoch == p.inputEpoch
	p.mu.Unlock()
	if due && (p.routesPending == nil || !p.routesPending()) {
		return p.releaseRestoredFamilyLocked(af, fam, desired, p.headendQuota())
	}
	otherAF := AFv6
	if af == AFv6 {
		otherAF = AFv4
	}
	otherFam := p.restoredHeadendFamilyLocked(otherAF)
	waiting, res, dirty, err := p.headend.ApplyOutsideHeld(
		p.owner, af, fam.held, fam.live, fam.dirtyLive, desired, otherFam.declaredCount(), otherFam != nil, p.headendQuota(),
	)
	if dirty {
		fam.dirty = true
	}
	if err != nil {
		return res, false, fmt.Errorf("apply commit: %w", err)
	}
	fam.waiting, fam.declared = waiting, true
	return res, false, nil
}

// releaseRestoredFamilyLocked ends af's hold and applies desired. When a map
// operation fails, desired stays in fam.releasing for 1s background retries
// until a retry or newer guest commit succeeds. The caller holds applyMu.
func (p *PluginOps) releaseRestoredFamilyLocked(
	af AddressFamily, fam *restoredHeadendFamily, desired []HeadendDesired, quota int,
) (ApplyResult, bool, error) {
	otherAF := AFv6
	if af == AFv6 {
		otherAF = AFv4
	}
	otherFam := p.restoredHeadendFamilyLocked(otherAF)
	res, released, retryable, err := p.headend.ReleaseHeld(
		p.owner, af, fam.held, fam.live, fam.dirty, desired, otherFam.declaredCount(), otherFam != nil, quota,
	)
	oh := p.restoredHeadends.byOwner[p.owner]
	if err == nil {
		if oh != nil {
			oh.families[af] = nil
			p.restoredHeadends.setOwnerLocked(p.owner, oh)
		}
		return res, true, nil
	}
	if !retryable {
		if released && oh != nil {
			oh.families[af] = nil
			p.restoredHeadends.setOwnerLocked(p.owner, oh)
		}
		return res, released, fmt.Errorf("apply commit: %w", err)
	}
	p.queueReleaseRetryLocked(oh, fam, desired, quota)
	return res, true, &releaseRetryQueuedError{fmt.Errorf("apply commit: %w", err)}
}

func (p *PluginOps) applyReleasingFamilyLocked(
	af AddressFamily, fam *restoredHeadendFamily, desired []HeadendDesired, quota int,
) (ApplyResult, bool, error) {
	res, retryable, err := p.headend.ApplyReleaseRetry(p.owner, af, desired, quota)
	oh := p.restoredHeadends.byOwner[p.owner]
	if err == nil {
		if oh != nil {
			oh.families[af] = nil
			p.restoredHeadends.setOwnerLocked(p.owner, oh)
		}
		return res, true, nil
	}
	if !retryable {
		return res, false, fmt.Errorf("apply commit: %w", err)
	}
	p.queueReleaseRetryLocked(oh, fam, desired, quota)
	return res, true, &releaseRetryQueuedError{fmt.Errorf("apply commit: %w", err)}
}

func (p *PluginOps) retryOneReleasingFamilyLocked(
	af AddressFamily, oh *ownerRestoredHeadends, fam *restoredHeadendFamily,
) bool {
	desired, release := p.holdActiveDesiredVRFs(fam.releaseDesired)
	defer release()
	_, retryable, err := p.headend.ApplyReleaseRetry(p.owner, af, desired, fam.releaseQuota)
	if err == nil || !retryable {
		oh.families[af] = nil
		p.restoredHeadends.setOwnerLocked(p.owner, oh)
		return false
	}
	fam.releaseDesired = desired
	return true
}

func (p *PluginOps) queueReleaseRetryLocked(oh *ownerRestoredHeadends, fam *restoredHeadendFamily, desired []HeadendDesired, quota int) {
	fam.releasing = true
	fam.held, fam.live, fam.dirtyLive, fam.waiting = nil, nil, nil, nil
	fam.releaseDesired = cloneDesiredHeadends(desired)
	fam.releaseQuota = quota
	if oh != nil {
		p.restoredHeadends.setOwnerLocked(p.owner, oh)
	}
	if p.wakeRestored != nil {
		p.wakeRestored()
	}
}

func cloneDesiredHeadends(in []HeadendDesired) []HeadendDesired {
	if len(in) == 0 {
		return nil
	}
	out := make([]HeadendDesired, len(in))
	for i, d := range in {
		if d.Entry != nil {
			copied := *d.Entry
			d.Entry = &copied
		}
		out[i] = d
	}
	return out
}

// retryReleasingHeadendsLocked retries any family whose release failed on a
// map operation. It reports whether a retry is still owed. Caller holds applyMu.
func (p *PluginOps) retryReleasingHeadendsLocked() bool {
	if !p.holdsRestoredHeadendsLocked() {
		return false
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	retry := false
	for _, af := range []AddressFamily{AFv4, AFv6} {
		if fam := oh.families[af]; fam != nil && fam.releasing {
			if p.retryOneReleasingFamilyLocked(af, oh, fam) {
				retry = true
			}
		}
	}
	return retry
}

// expireRestoredHeadendsLocked ends every remaining non-releasing family hold
// at the post-decision time bound, writing waiting values and pruning omitted
// held keys. It reports whether a failed write needs retry. Caller holds applyMu.
func (p *PluginOps) expireRestoredHeadendsLocked() bool {
	if !p.holdsRestoredHeadendsLocked() {
		return false
	}
	oh := p.restoredHeadends.byOwner[p.owner]
	retry := false
	for _, af := range []AddressFamily{AFv4, AFv6} {
		fam := oh.families[af]
		if fam == nil || fam.releasing {
			continue
		}
		desired, release := p.holdActiveDesiredVRFs(desiredFromWaitingLocked(fam))
		_, _, err := p.releaseRestoredFamilyLocked(af, fam, desired, -1)
		release()
		if err != nil {
			p.logger.Warn("could not release the restored headends at the bound after the restart was decided; retrying",
				zap.String("family", af.String()), zap.Error(err))
			if oh.families[af] != nil {
				retry = true
			}
		}
	}
	return retry
}

func (p *PluginOps) activeVRF(vrfID uint32) bool {
	if vrfID == vrf.GlobalVRFID {
		return true
	}
	if p.vrfs == nil {
		return false
	}
	name, ok := p.vrfs.NameOf(vrfID)
	if !ok {
		return false
	}
	got, err := p.vrfs.LookupID(name)
	return err == nil && got == vrfID
}

func (p *PluginOps) holdActiveDesiredVRFs(desired []HeadendDesired) ([]HeadendDesired, func()) {
	hasVRF := false
	for _, d := range desired {
		if d.VRF != vrf.GlobalVRFID {
			hasVRF = true
			break
		}
	}
	if !hasVRF {
		return desired, func() {}
	}
	release := func() {}
	if p.vrfs != nil {
		release = p.vrfs.HoldIDs()
	}
	filtered := make([]HeadendDesired, 0, len(desired))
	for _, d := range desired {
		if p.activeVRF(d.VRF) {
			filtered = append(filtered, d)
		}
	}
	return filtered, release
}

func desiredFromWaitingLocked(fam *restoredHeadendFamily) []HeadendDesired {
	if !fam.declared && len(fam.live) == 0 {
		return nil
	}
	out := make([]HeadendDesired, 0, len(fam.waiting)+len(fam.live))
	for _, m := range []map[headend.ID]bpf.HeadendEntry{fam.waiting, fam.live} {
		for id, entry := range m {
			copied := entry
			out = append(out, HeadendDesired{VRF: id.VRF, TriggerPrefix: id.Prefix, Entry: &copied})
		}
	}
	return out
}

// ensureRestoredSweeper starts, once, the timer goroutine that enforces the
// post-decision bound and retries failed release writes for a plugin without
// an input policy.
func (m *Manager) ensureRestoredSweeper(p *plugin) {
	if p.input != nil {
		return
	}
	m.mu.Lock()
	if p.restoredSweeper != nil || p.isDead() {
		m.mu.Unlock()
		return
	}
	s := startSweeper(func() time.Duration { return p.ops.expireRestored() })
	p.restoredSweeper = s
	m.mu.Unlock()
	p.ops.applyMu.Lock()
	p.ops.wakeRestored = s.wake
	p.ops.applyMu.Unlock()
	s.wake()
}
