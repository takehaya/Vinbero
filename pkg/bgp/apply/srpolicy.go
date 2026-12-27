package apply

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/prober"
)

// localDistinguisher is the distinguisher for operator-defined (local)
// candidate paths. Phase 1e-c supports one local candidate per
// {color, endpoint}, so a fixed value suffices.
const localDistinguisher = 0

// LocalSRPolicy builds an operator-defined SR Policy (origin local) for
// {color, endpoint} with the given transport segments and preference
// (0 -> the RFC default). Pass it to Applier.ApplyLocalSRPolicy.
func LocalSRPolicy(color uint32, endpoint netip.Addr, segments []netip.Addr, preference uint32) bgp.SRPolicy {
	return LocalSRPolicyWithMeta(color, endpoint, segments, nil, preference)
}

// LocalSRPolicyWithMeta is LocalSRPolicy with optional per-segment SRv6
// endpoint behavior and SID structure metadata.
func LocalSRPolicyWithMeta(
	color uint32,
	endpoint netip.Addr,
	segments []netip.Addr,
	meta []bgp.SRPolicySegmentMeta,
	preference uint32,
) bgp.SRPolicy {
	if preference == 0 {
		preference = bgp.SRPolicyDefaultPreference
	}
	return bgp.SRPolicy{
		Color:    color,
		Endpoint: endpoint,
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginLocal,
			Distinguisher: localDistinguisher,
			Preference:    preference,
			SegmentList:   segments,
			SegmentMeta:   meta,
		}},
	}
}

// policyMapOps is the data-plane writer the SR Policy table drives. It is
// satisfied by the BPF sr_policy_map binding (Stage D) and mocked in
// tests. The opaque policyID keys both the hash and the optional trie.
// The per-route service SID is composed onto the transport list in the
// XDP program, not here.
type policyMapOps interface {
	UpsertSRPolicyLists(policyID uint32, lists []bpf.PolicyList) error
	DeleteSRPolicy(policyID uint32) error
	// HighestSRPolicyIDInUse reports the largest policy_id the persisted
	// data plane still refers to, so the allocator can start above it after
	// a restart instead of reusing an id a surviving headend entry points
	// at. Returns 0 when the maps are empty or unpinned, and with an error
	// the largest id read before it.
	HighestSRPolicyIDInUse() (uint32, error)
}

// policyKey is the SR Policy identity (RFC 9256 §2.1). Color and endpoint
// are what overlay routes match against for auto-steering; the
// distinguisher is NOT part of the key -- it distinguishes candidate
// paths within one policy.
type policyKey struct {
	color    uint32
	endpoint netip.Addr
}

// candidateID identifies a candidate path within a policy. Origin
// disambiguates a locally configured path from a BGP-learned one that
// happens to share a distinguisher. For a BGP-learned one the policy key and
// the distinguisher are the NLRI, which several peers may announce: together
// they are one candidate (see candidatePaths).
type candidateID struct {
	origin        bgp.Origin
	distinguisher uint32
}

// candidatePaths are the BGP paths received for one candidate path's NLRI, by
// the source each came from. Every peer's path is delivered, and gobgp does
// not send the others again when one is withdrawn, so the candidate has to
// live on what is recorded here. A locally configured candidate has one, under
// the zero PathSource.
type candidatePaths map[bgp.PathSource]bgp.CandidatePath

// selected is the path that stands for the candidate: RFC 9256 Section 2.5
// has BGP supply one path per NLRI. A usable path goes before one that is
// not, then the order is by Originator (the lower one, as between
// candidates), peer address and ADD-PATH identifier. It does not depend on
// which path arrived last, so nodes and runs with the same paths choose alike.
// BGP's own preference (LOCAL_PREF, AS path, MED) is not looked at: a received
// SR Policy does not carry it.
func (c candidatePaths) selected() bgp.CandidatePath {
	var best bgp.CandidatePath
	var bestSrc bgp.PathSource
	found := false
	for src, p := range c {
		if !found || betterSource(src, p, bestSrc, best) {
			best, bestSrc, found = p, src, true
		}
	}
	return best
}

// betterSource reports whether path a from aSrc goes before path b from bSrc
// as the path of the candidate both were received for. Non-stale paths are
// preferred over LLGR_STALE paths (RFC 9494 §4.4).
func betterSource(aSrc bgp.PathSource, a bgp.CandidatePath, bSrc bgp.PathSource, b bgp.CandidatePath) bool {
	if usable(a) != usable(b) {
		return usable(a)
	}
	if a.LLGRStale != b.LLGRStale {
		return !a.LLGRStale
	}
	return cmp.Or(
		a.Originator.Compare(b.Originator),
		aSrc.Peer.Compare(bSrc.Peer),
		cmp.Compare(aSrc.PathID, bSrc.PathID),
	) < 0
}

type policyState struct {
	id   uint32
	refs uint32 // steering routes pointing at this id; gc collects when 0
	// candidates are the candidate paths known for this {color, endpoint}.
	// One without a path is not in it.
	candidates map[candidateID]candidatePaths
	// installed holds the packed lists currently used by XDP,
	// or nil when no map entry exists. Used to skip redundant writes.
	installed []bpf.PolicyList
	fallback  string // the trie refused the other lists
	cleanup   bool   // unreachable trie row awaiting removal
	// installedFrom is the candidate whose transport installed holds. A write
	// that failed leaves the earlier candidate's transport in the map, and
	// list reports that candidate as the active one, not the one waiting.
	installedFrom candidateID
	probe         prober.Policy
	// The last write or removal error, logged once while it persists.
	failure failureNote
}

// setPath records src's path for candidate cid, in place of the one src sent
// before.
func (st *policyState) setPath(cid candidateID, src bgp.PathSource, cp bgp.CandidatePath) {
	if st.candidates[cid] == nil {
		st.candidates[cid] = make(candidatePaths)
	}
	st.candidates[cid][src] = cp
}

// dropPath forgets src's path for candidate cid, and the candidate with its
// last path.
func (st *policyState) dropPath(cid candidateID, src bgp.PathSource) {
	delete(st.candidates[cid], src)
	if len(st.candidates[cid]) == 0 {
		delete(st.candidates, cid)
	}
}

// srPolicyTable is the in-memory SR Policy state machine. It aggregates
// candidate paths per {color, endpoint}, selects the active one (RFC 9256
// §2.9), and reflects the result into sr_policy_map with O(1) writes:
// updating or withdrawing a policy touches at most two entries regardless of
// how many routes steer onto it. A withdrawn / unusable policy simply
// deletes its map entry; the XDP lookup-miss then falls the referencing
// routes back to their bare service SID.
//
// Each policy_id is reference-counted by the steering routes that stamp it
// (ref/unref). When a key has neither references nor candidate paths it is
// garbage-collected and its id returned to freeIDs for reuse, so churn does
// not leak ids.
type srPolicyTable struct {
	pluginKeys map[policyKey]int // number of plugin owners per policy, under mu
	mu         sync.Mutex
	mapOps     policyMapOps
	nextID     uint32
	freeIDs    []uint32 // ids freed by gc, handed out before nextID grows
	byKey      map[policyKey]*policyState
	logger     *zap.Logger
	// Graceful restart state (see restart_srpolicy.go): while retaining is true,
	// gc does not delete or recycle retained policy IDs, and ensureState adopts
	// saved IDs from retainedIDs before allocating fresh ones.
	retaining        bool
	inventoryPending bool // retry a partial inventory at the next restart sweep
	retainedIDs      map[policyKey]uint32
	retainedMapIDs   map[uint32]struct{}
	// earlierMaxID is the highest id the earlier run may have used, as
	// graceful restart found it (initGracefulRestart): ids above it are this
	// run's.
	earlierMaxID uint32
	// kept are the ids up to earlierMaxID that a headend entry or an ECMP
	// path referred to when a sweep ran while some of the earlier run's VPN
	// triggers or groups remained (sweepRetained with a keep set). One of
	// them may be named by such a trigger, so gc does not free it for another
	// policy, and its sr_policy_map entry stays unless a policy of this run
	// took the id back, until a sweep no longer finds the reference.
	kept map[uint32]struct{}
	// earlierFailures is how the removal of each earlier-run entry in
	// retainedMapIDs last failed, so that one failing the same way at every
	// pass is logged once.
	earlierFailures map[uint32]failureNote
	// earlierPending asks the tracked pass to scan the earlier run's
	// entries again after a failed read or the last stale group deletion.
	earlierPending bool
	persister      *srPolicyPersister
	// byID lets each probe registration retain its policy without
	// scanning policies or refreshing the group on every policy change.
	byID map[uint32]*prober.Policy
	// failed holds the keys whose sr_policy_map entry does not match the
	// table because a write or a removal failed (a full map, for one).
	// retryFailed makes them again from the tracked pass.
	failed  map[policyKey]struct{}
	waiting roomWaiters[policyKey]
	// onWriteFailed, when set, is invoked -- outside the table lock -- after
	// a write or a removal for a key failed outside retryFailed, so the
	// applier asks for a tracked pass.
	onWriteFailed func()
	// freed records that an sr_policy_map entry was removed since the
	// last look; onRoomFreed, when set, is invoked -- outside the table
	// lock -- when that happened outside retryFailed while a key waits for
	// a write that found the map full, so the applier asks for a tracked
	// pass at once (the write may succeed in that room).
	freed       bool
	onRoomFreed func()
}

func newSRPolicyTable(mapOps policyMapOps, logger *zap.Logger) *srPolicyTable {
	t := &srPolicyTable{
		mapOps: mapOps,
		byKey:  make(map[policyKey]*policyState),
		byID:   make(map[uint32]*prober.Policy),
		failed: make(map[policyKey]struct{}),
		logger: logger.Named("srpolicy"),
	}
	// Start the id space above anything the pinned data plane still refers
	// to. Without this a restart hands a fresh policy an id that a surviving
	// headend entry already points at, and that prefix steers onto the wrong
	// transport until BGP re-advertises it. Allocation at this point is
	// purely nextID++ (freeIDs is empty until the first gc), so raising
	// nextID is enough to keep the two disjoint.
	//
	// A failure here is not fatal: with pinning off there is nothing to
	// collide with, and with pinning on the pre-restart entries keep
	// forwarding correctly on their own ids. Log and continue with an
	// unseeded allocator rather than refuse to build the applier.
	highest, err := mapOps.HighestSRPolicyIDInUse()
	if err != nil {
		t.nextID = highest
		t.logger.Error("read policy ids in use; id allocation resumes above the ids read "+
			"and may collide with entries that survived a restart", zap.Uint32("highest_read", highest), zap.Error(err))
		return t
	}
	if highest > 0 {
		t.nextID = highest
		t.logger.Info("resuming SR Policy id allocation above surviving entries",
			zap.Uint32("highest_in_use", highest))
	}
	return t
}

// reserveID returns the stable policy_id for {color, endpoint}, allocating
// the state on first use WITHOUT taking a reference. The applier stamps a
// headend entry with this id before writing it to the data plane, then
// commits the reference (ref, via steer) only once the write succeeds -- so
// a failed headend write never leaves a dangling reference pinning the id.
func (t *srPolicyTable) reserveID(color uint32, endpoint netip.Addr) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.ensureState(policyKey{color: color, endpoint: endpoint}).id
}

// ref reserves the policy_id for {color, endpoint} on behalf of one
// steering route and bumps its reference count. A route can reserve the id
// before the SR Policy itself arrives: the map entry is absent until then,
// so the XDP lookup misses and the route falls back; when the policy
// arrives the same id is populated and the route steers without being
// rewritten.
func (t *srPolicyTable) ref(color uint32, endpoint netip.Addr) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.ensureState(policyKey{color: color, endpoint: endpoint})
	st.refs++
	return st.id
}

// unref releases one steering route's reference and garbage-collects the
// policy when nothing references it and it carries no candidate paths.
// It reports when the last live reference to an id protected by the
// restart sweep went away. The sweep may now be able to release it.
func (t *srPolicyTable) unref(color uint32, endpoint netip.Addr) bool {
	key := policyKey{color: color, endpoint: endpoint}
	t.mu.Lock()
	st := t.byKey[key]
	if st == nil || st.refs == 0 {
		t.mu.Unlock()
		return false
	}
	st.refs--
	_, protected := t.kept[st.id]
	recheck := protected && st.refs == 0
	was := t.failedLocked(key)
	t.gc(key, st)
	failed := !was && t.failedLocked(key)
	freed := t.takeRoomFreedLocked()
	t.mu.Unlock()
	t.notifyWriteFailed(failed)
	t.notifyRoomFreed(freed)
	return recheck
}

// idOf returns the policy_id already reserved for {color, endpoint}, or 0
// if none. Used to re-stamp a route that re-advertises unchanged, without
// churning the reference count.
func (t *srPolicyTable) idOf(color uint32, endpoint netip.Addr) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if st := t.byKey[policyKey{color: color, endpoint: endpoint}]; st != nil {
		return st.id
	}
	return 0
}

// apply merges an SR Policy event (one candidate path) into the table and
// reconciles the data plane. The same path serves BGP reception and local
// CRUD, whose src is the zero PathSource; withdraw removes the path src sent,
// and the candidate once no source has one.
func (t *srPolicyTable) apply(p bgp.SRPolicy, src bgp.PathSource, withdraw bool) {
	key := policyKey{color: p.Color, endpoint: p.Endpoint}
	t.mu.Lock()
	was := t.failedLocked(key)
	t.applyLocked(p, src, withdraw)
	failed := !was && t.failedLocked(key)
	freed := t.takeRoomFreedLocked()
	t.mu.Unlock()
	t.notifyWriteFailed(failed)
	t.notifyRoomFreed(freed)
}

// applyLocked is apply with t.mu already held, so a caller that must decide and
// mutate atomically (applyLocalCapped) can do so under one lock acquisition.
func (t *srPolicyTable) applyLocked(p bgp.SRPolicy, src bgp.PathSource, withdraw bool) {
	key := policyKey{color: p.Color, endpoint: p.Endpoint}
	st := t.byKey[key]
	if st == nil {
		if withdraw {
			return // nothing to remove
		}
		st = t.ensureState(key)
	}
	for _, cp := range p.Candidates {
		cid := candidateID{origin: cp.Origin, distinguisher: cp.Distinguisher}
		if withdraw {
			st.dropPath(cid, src)
		} else {
			// A path whose lists were all refused is logged, once per change,
			// by logInvalidSegmentLists with the reasons instead.
			allRefused := len(cp.SegmentLists) == 0 && len(cp.InvalidSegmentLists) > 0
			if err := t.validateLists(p.Color, p.Endpoint, cp); err != nil && !allRefused {
				t.logger.Warn("SR Policy candidate path is not installable",
					zap.Uint32("color", p.Color), zap.Stringer("endpoint", p.Endpoint),
					zap.Uint32("distinguisher", cp.Distinguisher), zap.Stringer("origin", cp.Origin),
					zap.Error(err))
			}
			t.logInvalidSegmentLists(p, src, cp, st.candidates[cid][src])
			st.setPath(cid, src, cp)
		}
	}
	t.reconcile(key, st)
	if withdraw {
		// Reap the policy if that removed its last candidate and no route
		// references it; reconcile has already dropped the map entry.
		t.gc(key, st)
	}
}

// logInvalidSegmentLists logs the Segment Lists of cp, src's new path for a
// candidate, that cannot be used, once: when they differ from those of prev,
// the path src sent before (the zero path when there was none), or when the
// path has just become one for this headend. A path meant for other headends
// only is not logged: it never becomes active here.
func (t *srPolicyTable) logInvalidSegmentLists(p bgp.SRPolicy, src bgp.PathSource, cp, prev bgp.CandidatePath) {
	if cp.NotForThisHeadend || len(cp.InvalidSegmentLists) == 0 {
		return
	}
	if !prev.NotForThisHeadend && slices.Equal(cp.InvalidSegmentLists, prev.InvalidSegmentLists) {
		return
	}
	reasons := make([]string, len(cp.InvalidSegmentLists))
	for i, l := range cp.InvalidSegmentLists {
		reasons[i] = l.String()
	}
	t.logger.Warn("SR Policy candidate path has segment lists that cannot be used; they are refused",
		zap.Uint32("color", p.Color), zap.Stringer("endpoint", p.Endpoint),
		zap.Uint32("distinguisher", cp.Distinguisher), zap.Stringer("origin", cp.Origin),
		zap.Stringer("peer", src.Peer), zap.Uint32("path_id", src.PathID),
		zap.Int("valid_lists", len(cp.SegmentLists)), zap.Strings("refused", reasons))
}

// failedLocked reports whether the map entry of key still waits for a write
// or a removal that failed. Caller holds t.mu.
func (t *srPolicyTable) failedLocked(key policyKey) bool {
	_, ok := t.failed[key]
	return ok
}

// notifyWriteFailed fires the write-failed hook. Callers pass true only when
// a key went from matching the map to failing: a key already failing has a
// retry asked for. Must be called without t.mu held.
func (t *srPolicyTable) notifyWriteFailed(failed bool) {
	if failed && t.onWriteFailed != nil {
		t.onWriteFailed()
	}
}

// takeRoomFreedLocked reports whether an entry was removed since the last
// look while some key waits for a write that found the map full, and clears
// the record. A removal that failed, or a write that failed otherwise, is not
// waiting for room: the failure's own series of tracked passes retries it.
// Caller holds t.mu.
func (t *srPolicyTable) takeRoomFreedLocked() bool {
	freed := t.freed && len(t.waiting) != 0
	t.freed = false
	return freed
}

// settledLocked records that the map entry of key matches st again. Caller
// holds t.mu.
func (t *srPolicyTable) settledLocked(key policyKey, st *policyState) {
	delete(t.failed, key)
	delete(t.waiting, key)
	st.failure.clear()
}

// notifyRoomFreed fires the room-freed hook. Must be called without t.mu
// held.
func (t *srPolicyTable) notifyRoomFreed(freed bool) {
	if freed && t.onRoomFreed != nil {
		t.onRoomFreed()
	}
}

// retryFailed writes or removes again the map entries whose write or removal
// failed, and reports how many still fail. It visits only those keys, so its
// cost does not grow with the number of policies; only while the earlier
// run's entries wait for their removal (retryEarlierRun) does it read the
// maps, first, so that the room they free serves the writes.
func (t *srPolicyTable) retryFailed() int {
	pendingEarlier := t.retryEarlierRun()
	t.mu.Lock()
	for _, key := range t.failedRemovalsFirstLocked() {
		st := t.byKey[key]
		t.reconcile(key, st)
		// A policy reaped by the removal that failed goes now.
		t.gc(key, st)
	}
	n := len(t.failed) + pendingEarlier
	// What this pass removed came before its writes and served them; a
	// write still failing is in n, which asks for the next pass.
	t.freed = false
	t.mu.Unlock()
	return n
}

// failedRemovalsFirstLocked returns the keys of t.failed whose state is
// still there, those that wait for a removal (no usable candidate) before
// those that wait for a write, so that the room the removals free serves the
// writes of the same pass. It drops the keys whose state is gone. Caller
// holds t.mu.
func (t *srPolicyTable) failedRemovalsFirstLocked() []policyKey {
	var removals, writes []policyKey
	for key := range t.failed {
		st := t.byKey[key]
		if st == nil {
			delete(t.failed, key)
			delete(t.waiting, key)
			continue
		}
		if _, _, ok := bestCandidate(st.candidates); ok {
			writes = append(writes, key)
		} else {
			removals = append(removals, key)
		}
	}
	return append(removals, writes...)
}

// ErrSRPolicyLimitReached is returned by applyLocalCapped when a NEW local SR
// Policy would exceed the configured cap.
var ErrSRPolicyLimitReached = errors.New("local SR Policy limit reached")

// applyLocalCapped installs a local SR Policy candidate, rejecting a NEW local
// policy when it would push the local count past max (0 = unlimited). The count
// check and the apply happen under one lock acquisition, so concurrent creates
// cannot both pass an under-cap check and exceed the limit.
func (t *srPolicyTable) applyLocalCapped(p bgp.SRPolicy, max uint32) error {
	t.mu.Lock()
	if max > 0 && !t.hasLocalLocked(p.Color, p.Endpoint) {
		n := 0
		for _, st := range t.byKey {
			if _, ok := st.candidates[candidateID{origin: bgp.OriginLocal, distinguisher: localDistinguisher}]; ok {
				n++
			}
		}
		if uint32(n) >= max {
			t.mu.Unlock()
			return ErrSRPolicyLimitReached
		}
	}
	key := policyKey{color: p.Color, endpoint: p.Endpoint}
	was := t.failedLocked(key)
	t.applyLocked(p, bgp.PathSource{}, false)
	failed := !was && t.failedLocked(key)
	freed := t.takeRoomFreedLocked()
	t.mu.Unlock()
	// The policy is recorded either way: a write the map refused is made by
	// the tracked pass, and SrPolicyList shows it inactive until then.
	t.notifyWriteFailed(failed)
	t.notifyRoomFreed(freed)
	return nil
}

// hasLocalLocked is hasLocalCandidate with t.mu already held.
func (t *srPolicyTable) hasLocalLocked(color uint32, endpoint netip.Addr) bool {
	st := t.byKey[policyKey{color: color, endpoint: endpoint}]
	if st == nil {
		return false
	}
	_, ok := st.candidates[candidateID{origin: bgp.OriginLocal, distinguisher: localDistinguisher}]
	return ok
}

// ensureState returns the policyState for key, adopting a persisted
// graceful-restart policy_id when available or allocating a fresh one.
// Caller holds t.mu.
func (t *srPolicyTable) ensureState(key policyKey) *policyState {
	if st := t.byKey[key]; st != nil {
		return st
	}
	st := t.newStateLocked(key)
	t.markDirty()
	return st
}

// The caller queues persistence once the new state is accepted.
func (t *srPolicyTable) newStateLocked(key policyKey) *policyState {
	var id uint32
	if savedID, ok := t.retainedIDs[key]; ok {
		delete(t.retainedIDs, key)
		id = savedID
		if t.retainedMapIDs != nil {
			t.retainedMapIDs[savedID] = struct{}{}
		}
	} else {
		id = t.allocID(key)
	}
	st := &policyState{id: id, candidates: make(map[candidateID]candidatePaths)}
	t.byKey[key] = st
	if id != 0 {
		t.byID[id] = &st.probe
	}
	return st
}

// allocID hands out a policy_id, reusing one freed by gc before drawing a
// fresh one. policy_id is a uint32 (headend_entry.policy_id); the space is
// effectively inexhaustible, so the exhaustion guard is purely defensive --
// on exhaustion it returns 0 so the key simply never steers (safe
// degradation). Caller holds t.mu.
func (t *srPolicyTable) allocID(key policyKey) uint32 {
	if n := len(t.freeIDs); n > 0 {
		id := t.freeIDs[n-1]
		t.freeIDs = t.freeIDs[:n-1]
		return id
	}
	if t.nextID == ^uint32(0) {
		t.logger.Error("SR Policy id space exhausted; key will not steer",
			zap.Uint32("color", key.color), zap.Stringer("endpoint", key.endpoint))
		return 0
	}
	t.nextID++
	return t.nextID
}

// gc drops a policy that has no steering references and no candidate paths,
// returning its id to freeIDs for reuse. While graceful-restart retention is
// active (t.retaining), an id the earlier run may have used waits for the
// first sweep. After that, only ids still protected by the sweep (t.kept)
// stay out of reuse.
// Caller holds t.mu.
func (t *srPolicyTable) gc(key policyKey, st *policyState) {
	if st.cleanup || st.refs > 0 || len(st.candidates) > 0 || t.retaining && st.id <= t.earlierMaxID {
		return
	}
	if _, kept := t.kept[st.id]; kept {
		return
	}
	_, hasRetained := t.retainedMapIDs[st.id]
	if st.installed != nil || hasRetained {
		if err := t.mapOps.DeleteSRPolicy(st.id); err != nil {
			st.failure.log(t.logger, "delete sr_policy_map entry", err,
				zap.Uint32("policy_id", st.id))
			// Keep the state (and its id) so the stale map entry is never
			// orphaned under a reused id. The tracked pass (retryFailed),
			// or the graceful restart sweep for a retained id, retries.
			if st.installed != nil {
				t.failed[key] = struct{}{}
				delete(t.waiting, key)
			}
			return
		}
		st.installed = nil
		st.probe.Publish(nil)
		delete(t.retainedMapIDs, st.id)
		t.freed = true
	}
	t.releaseStateLocked(key, st)
	t.markDirty()
}

// The ID has no references, installed entry or restart protection.
func (t *srPolicyTable) releaseStateLocked(key policyKey, st *policyState) {
	t.settledLocked(key, st)
	delete(t.byKey, key)
	delete(t.byID, st.id)
	if st.id != 0 {
		t.freeIDs = append(t.freeIDs, st.id)
	}
}

// reconcile reports whether the requested change reached forwarding, even
// if a fallback or unfinished second write needs a retry. Caller holds t.mu.
func (t *srPolicyTable) reconcile(key policyKey, st *policyState) bool {
	if st.id == 0 {
		return false
	}
	best, packed, ok := bestCandidate(st.candidates)
	if !ok {
		return t.withdrawLocked(key, st)
	}
	// Different lists can produce the same map entry but different probes
	// (a NEXT container may also be advertised as a single SID).
	probe, err := packCandidateProbeTransport(packed.first)
	if err != nil {
		t.logger.Warn("cannot pack SR Policy probe transport, probing endpoint directly",
			zap.Uint32("policy_id", st.id), zap.Error(err))
	}
	bestID := candidateID{origin: best.Origin, distinguisher: best.Distinguisher}
	if t.failedLocked(key) || !packed.matches(st.installed) {
		err := t.mapOps.UpsertSRPolicyLists(st.id, packed.lists)
		fallback := ""
		if err != nil {
			st.failure.log(t.logger, "upsert sr_policy_map entry", err, zap.Uint32("policy_id", st.id))
			t.failed[key] = struct{}{}
			t.waiting.record(key, err)
			var partial *bpf.PolicyWriteError
			if !errors.As(err, &partial) {
				return false
			}
			if partial.Installed == 0 {
				// An earlier run's rows belong to the restart sweep.
				_, retained := t.retainedMapIDs[st.id]
				st.cleanup = !retained
				return false
			}
			if partial.Installed < len(packed.lists) {
				fallback = err.Error()
				packed.lists = packed.lists[:partial.Installed]
			}
		} else {
			if len(st.installed) > 1 && len(packed.lists) == 1 {
				t.freed = true
			}
			t.settledLocked(key, st)
		}
		st.installed, st.fallback, st.cleanup = packed.lists, fallback, false
		delete(t.retainedMapIDs, st.id)
	}
	st.installedFrom = bestID
	st.probe.Publish(probe)
	return true
}

func (t *srPolicyTable) withdrawLocked(key policyKey, st *policyState) bool {
	if st.installed != nil || st.cleanup {
		err := t.mapOps.DeleteSRPolicy(st.id)
		if err != nil {
			st.failure.log(t.logger, "delete sr_policy_map entry", err, zap.Uint32("policy_id", st.id))
			t.failed[key] = struct{}{}
			delete(t.waiting, key)
			var partial *bpf.PolicyWriteError
			if !errors.As(err, &partial) {
				return false
			}
		}
		st.installed, st.fallback, st.cleanup = nil, "", err != nil
		st.probe.Publish(nil)
		delete(t.retainedMapIDs, st.id)
		t.freed = true
		if err != nil {
			return true
		}
	}
	t.settledLocked(key, st)
	return true
}

func (t *srPolicyTable) probePolicy(id uint32) *prober.Policy {
	if id == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byID[id]
}

func candidateSegmentSpecs(segs []netip.Addr, meta []bgp.SRPolicySegmentMeta) ([]headend.SegmentSpec, error) {
	if len(meta) > 0 && len(meta) != len(segs) {
		return nil, fmt.Errorf("segment_meta length %d does not match segment_list length %d", len(meta), len(segs))
	}
	specs := make([]headend.SegmentSpec, len(segs))
	for i, sid := range segs {
		specs[i] = headend.SegmentSpec{SID: sid}
		if i < len(meta) {
			specs[i].Structure = meta[i].Structure
			specs[i].Behavior = meta[i].EndpointBehavior
		}
	}
	return specs, nil
}

func packCandidateTransport(c bgp.WeightedSegmentList) (headend.PackedSegments, error) {
	specs, err := candidateSegmentSpecs(c.Segments, c.SegmentMeta)
	if err != nil {
		return headend.PackedSegments{}, err
	}
	return headend.PackSegments(specs, headend.PackOptions{ForSRPolicyTransport: true})
}

// packCandidateProbeTransport takes the selected, validated candidate.
// Linux End (including next-csid) cannot forward to its own loopback.
// Drop the PE's SID before packing since it may share a container with a
// waypoint. The PE address takes the place reserved for the service SID.
func packCandidateProbeTransport(c bgp.WeightedSegmentList) ([]netip.Addr, error) {
	n := len(c.Segments) - 1
	if n <= 0 {
		return nil, nil
	}
	specs, err := candidateSegmentSpecs(c.Segments, c.SegmentMeta)
	if err != nil {
		return nil, err
	}
	packed, err := headend.PackSegments(specs[:n], headend.PackOptions{ForSRPolicyTransport: true})
	return packed.Segments, err
}

// ValidateSRPolicyCandidate succeeds if at least one transport fits
// alongside the route's service SID.
func ValidateSRPolicyCandidate(c bgp.CandidatePath) error {
	_, err := packLists(c, nil)
	return err
}

// bestCandidate selects the active candidate path (RFC 9256 §2.9 subset) and
// returns it together with its packed transport list. Each candidate is the
// path its sources select for it; it is eligible only if that path is meant
// for this headend and packs into an installable transport list. Among eligible candidates the winner is the
// strict order in betterCandidate. ok is false when none is eligible.
func bestCandidate(cands map[candidateID]candidatePaths) (bgp.CandidatePath, policySet, bool) {
	var best bgp.CandidatePath
	var bestPacked policySet
	found := false
	for _, paths := range cands {
		c := paths.selected()
		if c.NotForThisHeadend {
			continue
		}
		packed, err := packLists(c, nil)
		if err != nil {
			continue
		}
		if !found || betterCandidate(c, best) {
			best, bestPacked, found = c, packed, true
		}
	}
	return best, bestPacked, found
}

// installable reports whether c's transport list packs cleanly into 1..MaxSegments-1
// 128-bit entries (leaving room for the route's service SID composed onto the
// tail). Invalid or overflowing candidates are treated as non-installable so a
// valid lower-preference candidate can win or traffic falls back to the bare
// service SID.
func installable(c bgp.CandidatePath) bool {
	return ValidateSRPolicyCandidate(c) == nil
}

// usable reports whether c can become active here: it is meant for this
// headend (RFC 9830 Section 4.2.2) and installable. A candidate whose route
// targets name other headends only is valid and kept, so the list shows it,
// but never used.
func usable(c bgp.CandidatePath) bool {
	return !c.NotForThisHeadend && installable(c)
}

// betterCandidate reports whether a should win over b: non-stale before
// LLGR_STALE (RFC 9494 §4.4; local operator candidates are never stale), then
// higher Preference, then higher Origin (local > BGP > PCEP > plugin, RFC 9256 §2.3
// protocol-origin), then lower Originator, then higher Distinguisher (RFC 9256
// §2.9, whose optional rule to keep the installed path is not offered).
// Candidate identity ({origin, distinguisher}) is unique within a policy, so
// this is a strict total order and the result is independent of map iteration
// order.
func betterCandidate(a, b bgp.CandidatePath) bool {
	if a.LLGRStale != b.LLGRStale {
		return !a.LLGRStale
	}
	if a.Preference != b.Preference {
		return a.Preference > b.Preference
	}
	if a.Origin != b.Origin {
		return a.Origin > b.Origin
	}
	if c := a.Originator.Compare(b.Originator); c != 0 {
		return c < 0
	}
	return a.Distinguisher > b.Distinguisher
}

// SRPolicySnapshot is a read-only view of one {color, endpoint} policy,
// returned by the applier for SrPolicyService / vbctl introspection.
type SRPolicySnapshot struct {
	Color      uint32
	Endpoint   netip.Addr
	PolicyID   uint32
	Candidates []CandidateSnapshot
	Retained   []bgp.WeightedSegmentList // Packed lists still in use when no current candidate matches.
}

// CandidateSnapshot is one candidate path within an SRPolicySnapshot. One
// that several peers announce appears once, as the path selected for it.
// Active marks the path whose transport is written in sr_policy_map: none
// while the write of the selected path waits for a retry and the map holds
// no entry, the earlier path while the map still holds its transport.
type CandidateSnapshot struct {
	Origin        bgp.Origin
	Distinguisher uint32
	Preference    uint32
	Lists         []SegmentListSnapshot
	SegmentList   []netip.Addr
	SegmentMeta   []bgp.SRPolicySegmentMeta
	Active        bool
	LLGRStale     bool
	// RouteTargets and NotForThisHeadend are those of the path (see
	// bgp.CandidatePath).
	RouteTargets      []netip.Addr
	NotForThisHeadend bool
	// InvalidSegmentLists are the Segment Lists of the path that cannot be
	// used (see bgp.CandidatePath).
	InvalidSegmentLists []bgp.InvalidSegmentList
}

// list returns a snapshot of every known policy, marking the candidate whose
// transport is written in sr_policy_map per key.
func (t *srPolicyTable) list() []SRPolicySnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]SRPolicySnapshot, 0, len(t.byKey))
	for key, st := range t.byKey {
		snap := SRPolicySnapshot{Color: key.color, Endpoint: key.endpoint, PolicyID: st.id}
		active, hasActive := st.written()
		if !hasActive {
			for _, l := range st.installed {
				snap.Retained = append(snap.Retained, bgp.WeightedSegmentList{Weight: l.Weight, Segments: slices.Clone(l.Segments)})
			}
		}
		for cid, paths := range st.candidates {
			cp := paths.selected()
			lists := snapshotLists(cp, hasActive && cid == active, st.fallback)
			// Legacy readers see one transport. Never advertise a refused
			// list as the active transport to those readers.
			for _, l := range lists {
				if l.Reason == "" {
					cp.SegmentList, cp.SegmentMeta = l.Segments, l.SegmentMeta
					break
				}
			}
			snap.Candidates = append(snap.Candidates, CandidateSnapshot{
				Origin:              cp.Origin,
				Distinguisher:       cp.Distinguisher,
				Preference:          cp.Preference,
				Lists:               lists,
				SegmentList:         slices.Clone(cp.SegmentList),
				SegmentMeta:         slices.Clone(cp.SegmentMeta),
				Active:              hasActive && cid == active,
				LLGRStale:           cp.LLGRStale,
				RouteTargets:        slices.Clone(cp.RouteTargets),
				NotForThisHeadend:   cp.NotForThisHeadend,
				InvalidSegmentLists: slices.Clone(cp.InvalidSegmentLists),
			})
		}
		out = append(out, snap)
	}
	return out
}

// written returns the candidate whose transport sr_policy_map holds: the
// one written, while its path still packs to that transport, or else the
// first by betterCandidate among those whose path does (another candidate
// with the same transport, when the write that would replace it failed).
// ok is false when the map holds no entry or no candidate's transport.
func (st *policyState) written() (candidateID, bool) {
	if st.installed == nil {
		return candidateID{}, false
	}
	holds := func(paths candidatePaths) (bgp.CandidatePath, bool) {
		cp := paths.selected()
		if cp.NotForThisHeadend {
			return cp, false
		}
		packed, err := packLists(cp, nil)
		if st.fallback != "" && len(packed.lists) > 1 {
			packed.lists = packed.lists[:1]
		}
		return cp, err == nil && packed.matches(st.installed)
	}
	if paths, ok := st.candidates[st.installedFrom]; ok {
		if _, match := holds(paths); match {
			return st.installedFrom, true
		}
	}
	var best bgp.CandidatePath
	var bestID candidateID
	found := false
	for cid, paths := range st.candidates {
		cp, match := holds(paths)
		if match && (!found || betterCandidate(cp, best)) {
			best, bestID, found = cp, cid, true
		}
	}
	return bestID, found
}

// hasLocalCandidate reports whether key has an operator-defined (local)
// candidate path. Used by SrPolicyDelete to reject removing a policy that
// is only known via BGP.
func (t *srPolicyTable) hasLocalCandidate(color uint32, endpoint netip.Addr) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.hasLocalLocked(color, endpoint)
}

// ActiveSRPolicy applies the same installed-transport test as ListSRPolicies
// to a single key. A busy writer makes the query retryable.
func (a *Applier) ActiveSRPolicy(color uint32, endpoint netip.Addr) (bgp.CandidatePath, error) {
	if a == nil || a.srPolicy == nil {
		return bgp.CandidatePath{}, nil
	}
	t := a.srPolicy
	if !t.mu.TryLock() {
		return bgp.CandidatePath{}, errors.New("policy table busy")
	}
	defer t.mu.Unlock()
	if st := t.byKey[policyKey{color, endpoint}]; st != nil {
		if id, ok := st.written(); ok {
			cp := st.candidates[id].selected()
			return installedCandidate(cp, len(st.installed)), nil
		}
	}
	return bgp.CandidatePath{}, nil
}
