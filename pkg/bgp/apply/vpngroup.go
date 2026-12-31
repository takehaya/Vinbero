package apply

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Bounds on what one node will track and program. Tracking is deliberately
// wider than programming: the data plane picks 8 paths, but keeping the
// runners-up means a withdraw promotes one instead of leaving the prefix a
// path short until the next advertisement. Both are caps against a peer
// that floods paths, in the same spirit as maxTrackedESIs.
//
// A destination at maxPathsPerDest keeps the paths that come first in the
// member order (compareVPNPaths), whatever order they arrived in. A path a
// bound left out is not recorded; once a removal makes room the applier asks
// for a replay of its family (vpnGroupTable.replay), which delivers it again.
const (
	maxTrackedVPNDests = 4096
	maxPathsPerDest    = 32
	// refusedReplayBatch is the room a retirement waits for before it asks
	// for the replay of routes refused a destination, when more were
	// refused than there is room for: a table held at maxTrackedVPNDests
	// then reads the loc-rib once per refusedReplayBatch retirements, not
	// at each (see roomAfterRetire).
	refusedReplayBatch = 64
)

// refusedReplayDelay is how long routes refused a destination wait at most
// for a batch of room after a retirement: when it runs out, their families
// are replayed (Applier.armRefusedReplayLocked).
var refusedReplayDelay = 10 * time.Second

// vpnDestKey is what paths aggregate onto: one ECMP group per {VRF, family,
// prefix}. The same prefix in two VRFs is two groups, so paths that two
// tenants import never mix. RD is NOT part of it. Each PE advertising a
// prefix uses its own RD, so keying by RD is what makes the second PE's path
// a separate entry that overwrites the first instead of joining it.
type vpnDestKey struct {
	vrf    uint32
	family bgp.Family
	prefix string
}

// vpnRouteKey identifies one received path whatever VRFs it is placed in.
// A withdraw carries no route targets, so the VRFs it has to leave are
// recorded against this key (vpnGroupTable.placed) when the path is placed.
type vpnRouteKey struct {
	family bgp.Family
	prefix string
	path   vpnPathKey
}

// dest is the destination the route has in vrfID.
func (rk vpnRouteKey) dest(vrfID uint32) vpnDestKey {
	return vpnDestKey{vrf: vrfID, family: rk.family, prefix: rk.prefix}
}

type vpnPathOrigin uint8

const (
	vpnOriginL3VPN      vpnPathOrigin = 0
	vpnOriginEVPNRT5    vpnPathOrigin = 1
	vpnOriginEVPNRT2IRB vpnPathOrigin = 2
)

type vpnPathKey struct {
	origin vpnPathOrigin
	rd     string
	etag   uint32
	mac    string
	source bgp.PathSource
}

// replayFamily returns the BGP loc-rib family whose replay re-delivers a path
// of this key when a bound refused or evicted it: EVPN for EVPN-originated
// paths (such as RT5), and destFamily (vpnv4/vpnv6) for L3VPN paths.
func (pk vpnPathKey) replayFamily(destFamily bgp.Family) bgp.Family {
	if pk.origin != vpnOriginL3VPN {
		return bgp.FamilyEVPN
	}
	return destFamily
}

// vpnPath is one path's contribution: the service SID to encapsulate to,
// and the SR Policy reference it holds (nil when the path is not steered).
// The reference lives here rather than in a separate reverse index because
// a withdraw carries no color or next hop, so the only way to release the
// right policy is to have recorded it against the path that took it.
type vpnPath struct {
	sid string
	// reduced marks a NEXT-C-SID service SID (the peer's SID Structure
	// was uSID-shaped): the encap uses H.Encaps.Red, which emits no SRH
	// for the single-SID case.
	reduced             bool
	foldKind, foldSlots uint8
	steer               *policyKey
	// nh is the advertising PE's BGP next hop, the destination the
	// liveness prober terminates this path's probe at.
	nh string
	// llgrStale records RFC 9494 LLGR_STALE (65535:6) so selectVPNMembers
	// excludes stale paths whenever any non-stale path exists.
	llgrStale bool
	// stamped records that the data plane may hold this path, and so name
	// the policy of steer: it is a member of the group as last written, or of
	// a replace that failed and may have written some of its members, or the
	// trigger as last written mirrors its route (vpnDest.triggerKey). A new
	// version of a stamped path is stamped too, and so is a path whose route
	// waits for the removal from the destination of a version the data plane
	// may hold (vpnGroupTable.stuck): that version may still be written.
	stamped bool
	// grouped records the part of stamped that is the group's: the path is a
	// member of the group as last written, or of a replace that failed, or a
	// new version of such a path, or of one whose removal the group may still
	// owe (holdsGroup). A path stamped but not grouped is held by the trigger
	// alone.
	grouped bool
}

type vpnDest struct {
	groupID uint32
	paths   map[vpnPathKey]*vpnPath
	// installed is the groupFingerprint of the last reconcile that wrote
	// both the group and the trigger, used to skip reconciles that would
	// rewrite an unchanged group. It is nil from the moment a write starts
	// until one completes, so a group that holds members the trigger write
	// did not follow is never taken for unchanged.
	installed []string
	// src is the encapsulation source the group's members carry, set when
	// the group is written (hasSrc) and kept while the group may still be
	// in the data plane, including after a failed trigger write or a failed
	// retirement. While the source locator is missing a change to the group
	// is written with it, so the rewrite uses the source that is in the
	// data plane and the group never mixes two sources.
	src    [16]byte
	hasSrc bool
	// awaitingSource records that the group could not be written for lack
	// of the source locator and that this was logged, so a replay does not
	// log it again for every such prefix.
	awaitingSource bool
	// refused records the BGP families of paths left out at maxPathsPerDest
	// (refused or evicted) since the destination last had room. A single
	// destination can hold both L3VPN (vpnv4/vpnv6) and EVPN RT5 (evpn)
	// paths, so each refused family is tracked separately for replay.
	refused map[bgp.Family]struct{}
	// failure is how the last write or removal failed, so that one failing
	// the same way at every pass is logged once.
	failure failureNote
	// groupWritten and triggerWritten record that a write of the group or
	// the trigger succeeded and the entry has not been removed since, so
	// removing it frees room in the data plane.
	groupWritten, triggerWritten bool
	// groupDeleteAsked and triggerDeleteAsked record that a failed delete of
	// the group or the trigger as last written already counted as room that
	// may be freed (vpnGroupTable.deleteFailed). Another failed attempt at the
	// same entry does not count again: it may free what the first did not
	// (the first can fail before it removes anything), but asking at every
	// attempt of a delete that keeps failing would run pass after pass, and a
	// write still waiting is retried with the failure's own series anyway. A
	// write of the entry clears them.
	groupDeleteAsked, triggerDeleteAsked bool
	// triggerKey is the path the trigger as last written mirrors, and
	// triggerSteer the SR Policy that path steered onto (nil while
	// !triggerWritten): until the trigger is written again it names them,
	// whatever the group holds.
	triggerKey   vpnPathKey
	triggerSteer *policyKey
	// groupWrites counts the successful writes of the group, so a caller can
	// tell that the group was written without a path that just left it
	// (writtenWithout).
	groupWrites uint64
	// heldPolicies are SR Policies that paths no longer in paths steered
	// onto, each with one reference of those paths. The group or the trigger
	// may name their ids until a write (or the retirement) completes, so an
	// id is not released for another policy before that
	// (Applier.releaseHeldPolicies).
	heldPolicies map[policyKey]struct{}
}

// ecmpOps is the subset of bpf.MapOperations the VPN group path needs.
type ecmpOps interface {
	PutEcmpGroup(groupID uint32, paths []bpf.EcmpPath, owner bpf.OwnerTag) error
	DeleteEcmpGroup(groupID uint32, requester bpf.OwnerTag) error
	ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error)
	ListEcmpGroupOwners() (map[uint32]bpf.OwnerTag, error)
}

// vpnGroupTable aggregates the paths learned for each VPN prefix into one
// ECMP group.
//
// Before this existed a prefix was written straight to the headend map
// keyed by prefix under an RD-scoped owner, so a second PE advertising the
// same prefix did not merely lose the race -- its write failed the
// cross-owner check and the path was dropped. Worse, once the first PE
// withdrew, the surviving PE's path was never retried, so the prefix went
// dark until something re-advertised it.
//
// The applier holds vpnMu while updating the table once routes can
// arrive. The srPolicyTable it references has its own mutex.
type vpnGroupTable struct {
	large struct{ placed, dests bool }
	stats *ImportStats // guarded by vpnMu
	dests map[vpnDestKey]*vpnDest
	// placed is, for each received path, the VRFs whose destination holds
	// it, in ascending order. stuck indexes the records kept only because
	// the path's removal from that destination failed: once the destination
	// is written without the path, or retired, they are dropped (settled).
	// Its value is what in the data plane may hold the path.
	placed map[vpnRouteKey][]uint32
	stuck  map[vpnDestKey]map[vpnRouteKey]stuckHold
	ecmp   ecmpOps
	logger *zap.Logger

	localASN uint32
	nextID   uint32
	freeIDs  []uint32
	// retain keeps the earlier run's groups at reset, for graceful restart
	// (WithGracefulRestart); retainedIDs are their ids, removed by
	// Applier.SweepRetained.
	retain      bool
	retainedIDs []uint32
	// staleIDs are the earlier run's groups a start without graceful
	// restart could not delete (reset); the tracked pass deletes them
	// again (retryStaleGroupsLocked). The value is true if allocID
	// skipped the id and needs it back on freeIDs once deletion succeeds.
	staleIDs map[uint32]bool
	// heldIDs are earlier groups another owner took over before the retry
	// deleted them, above the ids allocID has handed out. allocID passes
	// over each once; reserving them one by one keeps a single high id
	// from using up the VPN range.
	heldIDs map[uint32]struct{}
	// freed records that a group or trigger was removed since the holder of
	// vpnMu last looked (Applier.flushVPNFreedLocked): a destination whose
	// write failed for want of room may now be written.
	freed   bool
	waiting roomWaiters[vpnDestKey]
	// tracking is set while ReconcileTracked runs (see deleteFailed).
	tracking bool
	// refused are the families of the routes a new destination was refused
	// for (maxTrackedVPNDests, or no group id left) since their families
	// were last asked to be replayed. replay are the families whose
	// refused routes have room now: a replay of their loc-rib delivers
	// those routes again.
	refused map[bgp.Family]struct{}
	replay  map[bgp.Family]struct{}
	// dropped counts the refusals of a new destination at
	// maxTrackedVPNDests since their families were last asked to be
	// replayed. The first is logged with its prefix, and the request logs
	// how many there were, so a replay that refuses the same prefixes
	// again logs one line, not one each. droppedDests are the destinations
	// refused meanwhile and not written since, up to refusedReplayBatch of
	// them: roomAfterRetire waits for as many free slots, and refusedTimer
	// for refusedReplayDelay after a retirement.
	dropped      int
	droppedDests map[vpnDestKey]struct{}
	refusedTimer *time.Timer
}

// stuckHold is what in the data plane may hold a path whose removal from a
// destination is still to be retried, each value covering less than the next.
type stuckHold uint8

const (
	// holdsNothing: the path was never written; the record is kept only to
	// retry a failed retirement.
	holdsNothing stuckHold = iota
	// holdsTrigger: the group was written without the path, but the trigger
	// in place mirrors it. Removing the trigger leaves nothing of the path.
	holdsTrigger
	// holdsGroup: the group, or a replace of it that failed, may hold it.
	holdsGroup
)

// vpnEvicted is a path upsert pushed out of a destination at maxPathsPerDest
// to make room for one that comes before it.
type vpnEvicted struct {
	key  vpnPathKey
	path *vpnPath
}

// deleteFailed records that a delete of an entry written to the data plane
// failed with err. The delete may have removed the entry before it failed (its
// owner record goes after it, and a group's path slots too), so it may have
// freed room. Within the tracked pass the failure is left to the pass's retry,
// which writes the waiting destinations again anyway: asking for a pass there
// would run pass after pass while the delete keeps failing. A delete refused
// for another owner removed nothing. It reports whether it recorded the room.
func (t *vpnGroupTable) deleteFailed(err error) bool {
	if t.tracking || errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		return false
	}
	t.freed = true
	return true
}

func newVPNGroupTable(ecmp ecmpOps, localASN uint32, logger *zap.Logger) *vpnGroupTable {
	return &vpnGroupTable{
		dests:    make(map[vpnDestKey]*vpnDest),
		placed:   make(map[vpnRouteKey][]uint32),
		stuck:    make(map[vpnDestKey]map[vpnRouteKey]stuckHold),
		refused:  make(map[bgp.Family]struct{}),
		replay:   make(map[bgp.Family]struct{}),
		ecmp:     ecmp,
		logger:   logger.Named("vpngroup"),
		localASN: localASN,
	}
}

// setPlaced records the VRFs that hold rk's path.
func (t *vpnGroupTable) setPlaced(rk vpnRouteKey, vrfs []uint32) {
	if len(vrfs) == 0 {
		delete(t.placed, rk)
		trimDrainedIndex(&t.placed, &t.large.placed)
		return
	}
	t.placed[rk] = slices.Sorted(slices.Values(vrfs))
}

// isStuck reports whether rk stays placed in dk only to retry its removal.
func (t *vpnGroupTable) isStuck(dk vpnDestKey, rk vpnRouteKey) bool {
	_, ok := t.stuck[dk][rk]
	return ok
}

// stuckHeld reports whether rk stays placed in dk to retry the removal of a
// path the data plane may hold.
func (t *vpnGroupTable) stuckHeld(dk vpnDestKey, rk vpnRouteKey) bool {
	return t.stuck[dk][rk] != holdsNothing
}

// stick records that rk stays placed in dk only to retry its removal, and
// what may hold the path (hold), which an earlier record that says more keeps.
func (t *vpnGroupTable) stick(dk vpnDestKey, rk vpnRouteKey, hold stuckHold) {
	if t.stuck[dk] == nil {
		t.stuck[dk] = map[vpnRouteKey]stuckHold{}
	}
	t.stuck[dk][rk] = max(t.stuck[dk][rk], hold)
}

// drop forgets the record of rk in dk and its placement there.
func (t *vpnGroupTable) drop(dk vpnDestKey, rk vpnRouteKey) {
	t.setPlaced(rk, slices.DeleteFunc(slices.Clone(t.placed[rk]), func(v uint32) bool { return v == dk.vrf }))
	t.unstick(dk, rk)
}

// dropUnheld drops the records of dk kept only to retry its retirement, those
// of paths the data plane cannot hold, now that dk has a path again.
func (t *vpnGroupTable) dropUnheld(dk vpnDestKey) {
	for rk, hold := range t.stuck[dk] {
		if hold == holdsNothing {
			t.drop(dk, rk)
		}
	}
}

// triggerRemoved drops the records of dk that only the trigger held, now that
// the trigger is gone.
func (t *vpnGroupTable) triggerRemoved(dk vpnDestKey) {
	for rk, hold := range t.stuck[dk] {
		if hold == holdsTrigger {
			t.drop(dk, rk)
		}
	}
}

// unstick forgets that: rk's removal from dk succeeded, or rk was placed
// in dk again.
func (t *vpnGroupTable) unstick(dk vpnDestKey, rk vpnRouteKey) {
	delete(t.stuck[dk], rk)
	if len(t.stuck[dk]) == 0 {
		delete(t.stuck, dk)
	}
}

// settled drops the records kept to retry a removal from dk, now that the
// data plane holds dk without those paths, or not at all. The record of a path
// keep reports, one the trigger in place still mirrors, stays as held by the
// trigger alone: the group was just written without it.
func (t *vpnGroupTable) settled(dk vpnDestKey, keep func(vpnPathKey) bool) {
	for rk, hold := range t.stuck[dk] {
		if keep != nil && keep(rk.path) {
			t.stuck[dk][rk] = min(hold, holdsTrigger)
			continue
		}
		t.drop(dk, rk)
	}
}

// groupOwner is the owner every group this table writes carries. It is
// shared by all prefixes on purpose (see OwnerBGPVPNGroup).
func (t *vpnGroupTable) groupOwner() bpf.OwnerTag {
	return bpf.OwnerBGPVPNGroup(t.localASN)
}

// reset clears state left by a previous process and seeds id allocation.
//
// ecmp_group_map and its owner table are pinned, so a restart finds the
// previous run's groups still installed. Their ids cannot be resumed: the
// owner tag deliberately does not name the prefix (it would overflow the
// tag buffer), so there is no way to tell which group belonged to which
// prefix. Delete the ones this node owns instead of leaving a new
// generation of orphans behind on every restart, and start allocating above
// whatever ids remain so a group owned by someone else -- an RPC-installed
// one, say -- is never overwritten.
//
// The pinned trigger entries keep forwarding meanwhile: each carries
// fallback segments, so a group that has just been deleted resolves to
// single-path forwarding rather than a drop, until BGP re-advertises and
// the group is rebuilt.
//
// Under graceful restart (retain) the groups stay, so the earlier run's
// triggers keep forwarding over every path, and their ids are recorded for
// the sweep. New groups are allocated above them, so none of them is handed
// to another prefix while a trigger may still name it.
// reset takes stock of the earlier run's groups at construction: it keeps them
// under graceful restart, and deletes them otherwise. It reports whether a
// deletion failed, so that the tracked pass is asked for.
func (t *vpnGroupTable) reset() bool {
	owners, err := t.ecmp.ListEcmpGroupOwners()
	if err != nil {
		t.logger.Error("list ecmp group owners; stale groups may be left behind", zap.Error(err))
		owners = nil
	}
	mine := t.groupOwner()
	for id, owner := range owners {
		if owner != mine {
			continue
		}
		if t.retain {
			t.retainedIDs = append(t.retainedIDs, id)
			continue
		}
		if err := t.ecmp.DeleteEcmpGroup(id, mine); err != nil {
			t.logger.Error("sweep stale ecmp group; retrying", zap.Uint32("group_id", id), zap.Error(err))
			if t.staleIDs == nil {
				t.staleIDs = make(map[uint32]bool)
			}
			t.staleIDs[id] = false
			continue
		}
		t.logger.Info("swept ecmp group left by a previous run", zap.Uint32("group_id", id))
	}

	// The kept groups are known from the owner table even if the group
	// table cannot be read below. A failed delete may have removed the
	// group but left its paths. Reserve that id individually in staleIDs
	// so a single high id cannot exhaust the VPN range.
	for _, id := range t.retainedIDs {
		if id < bpf.PluginGroupBase {
			t.nextID = max(t.nextID, id)
		}
	}
	groups, err := t.ecmp.ListEcmpGroups()
	if err != nil {
		t.logger.Error("list ecmp groups; id allocation may collide with surviving groups", zap.Error(err))
		return len(t.staleIDs) > 0
	}
	for id := range groups {
		// The partition at bpf.PluginGroupBase starts the plugin and EVPN ranges
		// (see evpn_alias.go); a survivor there must not drag this
		// allocator into it, or the two would collide on their next ids.
		if id >= bpf.PluginGroupBase {
			continue
		}
		// An id whose delete failed is reserved by itself (staleIDs).
		if _, stale := t.staleIDs[id]; stale {
			continue
		}
		if id > t.nextID {
			t.nextID = id
		}
	}
	if t.nextID > 0 {
		t.logger.Info("resuming ecmp group id allocation above surviving groups",
			zap.Uint32("highest_in_use", t.nextID))
	}
	return len(t.staleIDs) > 0
}

// retryStaleGroupsLocked deletes again the earlier run's groups that the start
// could not (vpnGroupTable.reset), and returns how many still fail. No
// destination of this run holds one of their ids: reset keeps them off the
// allocator. Once the last is gone, the sr_policy_map
// entries of the earlier run that only their paths named are unreferenced,
// and the SR Policy table's retry removes them as the start does
// (removeEarlierRun). Callers hold vpnMu.
func (a *Applier) retryStaleGroupsLocked() int {
	t := a.vpnGroups
	if len(t.staleIDs) == 0 {
		return 0
	}
	owner := t.groupOwner()
	for id, skipped := range t.staleIDs {
		err := t.ecmp.DeleteEcmpGroup(id, owner)
		switch {
		case errors.Is(err, bpf.ErrEntryOwnerMismatch):
			t.logger.Warn("an ECMP group of the earlier run has another owner by now; leaving it",
				zap.Uint32("group_id", id), zap.Error(err))
			// Keep allocID off it, as off another owner's surviving group
			// at reset, without passing over the ids below it.
			if !skipped && id > t.nextID {
				t.holdID(id)
			}
		case err != nil:
			t.logger.Debug("sweep stale ecmp group", zap.Uint32("group_id", id), zap.Error(err))
			continue
		default:
			t.logger.Info("swept ecmp group left by a previous run", zap.Uint32("group_id", id))
			if skipped {
				a.freeVPNGroupIDLocked(id)
			}
			t.freed = true
		}
		delete(t.staleIDs, id)
	}
	if len(t.staleIDs) == 0 {
		t.staleIDs = nil
		if _, ok := a.srPolicy.mapOps.(srPolicyRefInventory); ok {
			a.srPolicy.mu.Lock()
			a.srPolicy.earlierPending = true
			a.srPolicy.mu.Unlock()
		}
	}
	return len(t.staleIDs)
}

// reserveID keeps allocID off id, which a trigger left in place names. The
// group itself may be gone (the restart sweep removes the earlier groups while
// a prefix delivered again still waits for its write): given to another prefix,
// the id would send the trigger's traffic there. id is below bpf.PluginGroupBase.
func (t *vpnGroupTable) reserveID(id uint32) {
	if id < bpf.PluginGroupBase {
		t.nextID = max(t.nextID, id)
	}
}

// holdID keeps allocID off id, which is above nextID, until allocID
// passes it.
func (t *vpnGroupTable) holdID(id uint32) {
	if t.heldIDs == nil {
		t.heldIDs = make(map[uint32]struct{})
	}
	t.heldIDs[id] = struct{}{}
}

func (t *vpnGroupTable) allocID() (uint32, error) {
	if n := len(t.freeIDs); n > 0 {
		id := t.freeIDs[n-1]
		t.freeIDs = t.freeIDs[:n-1]
		return id, nil
	}
	// Only successfully deleted groups enter freeIDs. On the sequential
	// path skip each pending deletion once, stopping before the plugin range.
	for t.nextID < bpf.PluginGroupBase-1 {
		t.nextID++
		if _, held := t.heldIDs[t.nextID]; held {
			delete(t.heldIDs, t.nextID)
			continue
		}
		if _, stale := t.staleIDs[t.nextID]; !stale {
			return t.nextID, nil
		}
		t.staleIDs[t.nextID] = true
	}
	return 0, fmt.Errorf("ecmp group id space exhausted")
}

// upsert records one path for a prefix and returns the destination to
// reconcile, and the path it evicted to make room, if any. ok is false when
// the path was refused by a bound.
func (t *vpnGroupTable) upsert(dk vpnDestKey, pk vpnPathKey, p *vpnPath) (*vpnDest, *vpnEvicted, bool) {
	d, ok := t.dests[dk]
	if !ok {
		if d = t.newDest(dk); d == nil {
			t.refused[pk.replayFamily(dk.family)] = struct{}{}
			if t.droppedDests == nil {
				t.droppedDests = make(map[vpnDestKey]struct{})
			}
			if len(t.droppedDests) < refusedReplayBatch {
				t.droppedDests[dk] = struct{}{}
			}
			return nil, nil, false
		}
	}
	var evicted *vpnEvicted
	if _, exists := d.paths[pk]; !exists && len(d.paths) >= maxPathsPerDest {
		lastKey, last := d.lastPath()
		if compareVPNPaths(pk, p, lastKey, last) > 0 {
			d.markRefused(pk.replayFamily(dk.family))
			t.logger.Warn("path table full for prefix; dropping path",
				zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.String("source", pk.source.String()),
				zap.String("sid", p.sid), zap.Int("limit", maxPathsPerDest))
			return nil, nil, false
		}
		d.markRefused(lastKey.replayFamily(dk.family))
		t.logger.Warn("path table full for prefix; dropping the path that comes last",
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.String("source", lastKey.source.String()),
			zap.String("sid", last.sid), zap.Int("limit", maxPathsPerDest))
		if t.stats != nil {
			t.stats.path(dk.family, lastKey, last, -1)
		}
		delete(d.paths, lastKey)
		evicted = &vpnEvicted{key: lastKey, path: last}
	}
	if t.stats != nil {
		t.stats.path(dk.family, pk, p, 1)
	}
	d.paths[pk] = p
	return d, evicted, true
}

// markRefused records that a path of BGP family fam was refused or evicted on d.
func (d *vpnDest) markRefused(fam bgp.Family) {
	if d.refused == nil {
		d.refused = make(map[bgp.Family]struct{})
	}
	d.refused[fam] = struct{}{}
}

// newDest starts tracking dk, or returns nil when a bound refuses it.
func (t *vpnGroupTable) newDest(dk vpnDestKey) *vpnDest {
	if len(t.dests) >= maxTrackedVPNDests {
		if t.dropped == 0 {
			t.logger.Warn("VPN destination table full; dropping prefix and counting further refusals until replay",
				zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix),
				zap.Int("limit", maxTrackedVPNDests))
		}
		t.dropped++
		return nil
	}
	id, err := t.allocID()
	if err != nil {
		t.logger.Error("allocate ecmp group id",
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Error(err))
		return nil
	}
	d := &vpnDest{groupID: id, paths: make(map[vpnPathKey]*vpnPath)}
	t.dests[dk] = d
	delete(t.droppedDests, dk)
	return d
}

// lastPath is the path of d that comes last in the member order.
func (d *vpnDest) lastPath() (vpnPathKey, *vpnPath) {
	var lastKey vpnPathKey
	var last *vpnPath
	for k, p := range d.paths {
		if last == nil || compareVPNPaths(k, p, lastKey, last) > 0 {
			lastKey, last = k, p
		}
	}
	return lastKey, last
}

// roomAfterRemoval records, after a path was removed from dk, the families to
// replay when paths were left out of dk and dk has room now. Callers hold
// vpnMu.
func (t *vpnGroupTable) roomAfterRemoval(dk vpnDestKey) {
	d := t.dests[dk]
	if d == nil || len(d.refused) == 0 || len(d.paths) >= maxPathsPerDest {
		return
	}
	for f := range d.refused {
		t.replay[f] = struct{}{}
	}
	clear(d.refused)
}

// roomAfterMove records, after a path of dk was replaced by one that comes
// later in the member order, the families to replay when paths were left out
// of dk: one left out may come before the new one and must push it out.
// Callers hold vpnMu.
func (t *vpnGroupTable) roomAfterMove(dk vpnDestKey) {
	d := t.dests[dk]
	if d == nil || len(d.refused) == 0 {
		return
	}
	for f := range d.refused {
		t.replay[f] = struct{}{}
	}
	clear(d.refused)
}

// freeVPNGroupIDLocked returns an id to the allocator. A route refused
// the last id while a stale group held it needs the same replay as one
// waiting for a destination to retire. Callers hold vpnMu.
func (a *Applier) freeVPNGroupIDLocked(id uint32) {
	t := a.vpnGroups
	if id >= bpf.PluginGroupBase {
		return
	}
	t.freeIDs = append(t.freeIDs, id)
	if len(t.dests) < maxTrackedVPNDests && t.roomAfterRetire() {
		a.armRefusedReplayLocked()
	}
}

// roomAfterRetire records the families whose routes were refused a
// destination now that there is a free slot and id.
// When more destinations were refused than there are free slots, it waits
// for as many, or for refusedReplayBatch of them, so that each replay takes
// in a batch of the refused routes and a table held at its limit does not
// read the loc-rib at every retirement. It reports whether refused routes
// still wait, for the caller to arm the timer that ends the wait.
func (t *vpnGroupTable) roomAfterRetire() bool {
	if len(t.refused) == 0 {
		return false
	}
	free := maxTrackedVPNDests - len(t.dests)
	if free < len(t.droppedDests) {
		return true
	}
	t.replayRefused(free)
	return false
}

// stopRefusedReplay stops and clears refusedTimer so an armed or already
// spawned callback becomes a no-op once it acquires vpnMu. Callers hold vpnMu.
func (t *vpnGroupTable) stopRefusedReplay() {
	if t.refusedTimer != nil {
		t.refusedTimer.Stop()
		t.refusedTimer = nil
	}
}

// replayRefused moves the families of the refused routes to replay, with one
// line that says how many refusals there were.
func (t *vpnGroupTable) replayRefused(free int) {
	t.stopRefusedReplay()
	families := slices.Sorted(maps.Keys(t.refused))
	t.logger.Warn("VPN routes were dropped for want of a destination; requesting replay of their families",
		zap.Int("refusals", t.dropped), zap.Int("free", free), zap.Any("families", families))
	for _, f := range families {
		t.replay[f] = struct{}{}
	}
	clear(t.refused)
	clear(t.droppedDests)
	t.dropped = 0
}

// armRefusedReplayLocked ends, after refusedReplayDelay, the wait of refused
// routes for a batch of room: in a network that withdraws fewer prefixes
// than were refused, or none after a few, the routes that fit would wait
// otherwise until the next withdrawal. Their families are replayed then even
// when the table has filled up again: a refused path of a prefix written
// meanwhile needs no slot. Only another retirement arms the timer again, so a
// table held at its limit replays at most once per retirement. Callers hold
// vpnMu.
func (a *Applier) armRefusedReplayLocked() {
	t := a.vpnGroups
	if t.refusedTimer != nil {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(refusedReplayDelay, func() {
		a.vpnMu.Lock()
		defer a.vpnMu.Unlock()
		if t.refusedTimer != timer {
			return // stopped by a replay asked for meanwhile
		}
		t.refusedTimer = nil
		if len(t.refused) == 0 {
			return
		}
		t.replayRefused(maxTrackedVPNDests - len(t.dests))
		a.flushVPNFreedLocked()
	})
	t.refusedTimer = timer
}

// remove drops one path. It returns the destination when one still exists,
// along with the path removed, if any, so the caller can release the steering
// reference it held.
func (t *vpnGroupTable) remove(dk vpnDestKey, pk vpnPathKey) (*vpnDest, *vpnPath) {
	d, ok := t.dests[dk]
	if !ok {
		return nil, nil
	}
	old := d.paths[pk]
	if t.stats != nil && old != nil {
		t.stats.path(dk.family, pk, old, -1)
	}
	delete(d.paths, pk)
	return d, old
}

// stampOnly records that the group and the trigger are written with ms and no
// other path.
func (d *vpnDest) stampOnly(ms []*vpnPath) {
	for _, p := range d.paths {
		p.stamped, p.grouped = false, false
	}
	for _, m := range ms {
		m.stamped, m.grouped = true, true
	}
}

// stampGroup records, after a successful write of the group with ms, that the
// data plane holds ms, and of the other paths only the one the trigger mirrors.
func (d *vpnDest) stampGroup(ms []*vpnPath) {
	for k, p := range d.paths {
		p.stamped, p.grouped = d.triggerNames(k), false
	}
	for _, m := range ms {
		m.stamped, m.grouped = true, true
	}
}

// triggerNames reports whether the trigger in place mirrors the path of k.
func (d *vpnDest) triggerNames(k vpnPathKey) bool {
	return d.triggerWritten && d.triggerKey == k
}

// setTrigger records that the trigger is written mirroring m.
func (d *vpnDest) setTrigger(m *vpnPath) {
	for k, p := range d.paths {
		if p == m {
			d.triggerKey = k
			break
		}
	}
	d.triggerSteer = m.steer
	d.triggerWritten = true
	d.triggerDeleteAsked = false
}

// writtenWithout reports whether the group was written since the count gen
// was taken and the trigger does not mirror k: the data plane holds nothing of
// k's path, which left d before that write.
func (d *vpnDest) writtenWithout(gen uint64, k vpnPathKey) bool {
	return d.groupWrites != gen && !d.triggerNames(k)
}

// holdAfter is what may hold p, a path that left d (nil when there was none),
// after a reconcile that started at the group write count gen and did not
// complete: a group written since holds nothing of it, so only the trigger can.
func (d *vpnDest) holdAfter(gen uint64, p *vpnPath) stuckHold {
	switch {
	case p == nil || !p.stamped:
		return holdsNothing
	case p.grouped && d.groupWrites == gen:
		return holdsGroup
	default:
		return holdsTrigger
	}
}

func (d *vpnDest) members() []*vpnPath {
	return selectVPNMembers(d.paths)
}

// reconcileVPNGroup writes the destination's current member set to the data
// plane: the ECMP group holding one headend entry per member, and the
// trigger entry the dispatcher matches on.
//
// The trigger carries the first member's segments as well as the group id.
// The data plane falls back to a trigger's own segments when a group cannot
// be resolved, so this turns the two windows where that happens -- a
// reconcile mid-update, and the gap after a restart sweeps the old groups
// -- into single-path forwarding instead of a drop.
//
// It reports false when a data-plane write failed, which a later reconcile
// can fix; a group waiting for the source locator, or one whose entries
// cannot be built at all, reports true.
func (a *Applier) reconcileVPNGroup(dk vpnDestKey, d *vpnDest) bool {
	// A retirement or a different failure no longer waits for room.
	delete(a.vpnGroups.waiting, dk)
	ms := d.members()
	if len(ms) == 0 {
		return a.retireVPNGroup(dk, d)
	}
	// One source for the whole write, so the fingerprint records the
	// source the entries actually carry.
	src, err := a.encapSource()
	switch {
	case err == nil:
	case d.hasSrc:
		// Without the source locator a group in the data plane keeps the
		// source it has (deleting the locator logs that once), and a
		// change to it is written with that source: a withdrawn path must
		// not stay in the group until the locator is back. That holds for a
		// group whose last trigger write or retirement failed too.
		src = d.src
	default:
		// One never written waits, logged once, and ReconcileTracked writes
		// it when the locator is back.
		if !d.awaitingSource {
			d.awaitingSource = true
			a.logger.Warn("VPN prefix not installed until the source locator is registered",
				zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Error(err))
		}
		return true
	}
	d.awaitingSource = false
	fingerprint := groupFingerprint(ms, src)
	if slices.Equal(fingerprint, d.installed) {
		// The members may be new records of paths advertised again unchanged,
		// and the trigger mirrors the first as it was written.
		d.setTrigger(ms[0])
		d.stampOnly(ms)
		a.releaseHeldPolicies(d, nil)
		return true
	}

	// Resolve each member's steering id before building anything: the id is
	// stamped into the member's own encap entry, so paths steered onto
	// different SR Policies stay steered after aggregation.
	paths := make([]bpf.EcmpPath, 0, len(ms))
	for _, m := range ms {
		entry, err := m.headendEntry(src)
		if err != nil {
			d.failure.log(a.logger, "build ECMP member", err,
				zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.String("sid", m.sid))
			return true
		}
		if m.steer != nil {
			entry.PolicyId = a.srPolicy.idOf(m.steer.color, m.steer.endpoint)
		}
		// Equal weights: BGP multipath has no notion of relative capacity,
		// so every path carries the same share until something (a weighted
		// SR Policy, a prober) says otherwise.
		paths = append(paths, bpf.EcmpPath{Entry: entry, Weight: 1})
	}
	owner := a.vpnGroups.groupOwner()
	// From here the data plane no longer matches the last full write: the
	// group may hold the new members while the trigger write below fails.
	// Only a reconcile whose group and trigger writes both succeed records a
	// fingerprint again, so a later reconcile back to the old member set
	// rewrites the group instead of taking it for unchanged.
	d.installed = nil
	if d.groupWritten {
		for _, m := range ms {
			m.stamped, m.grouped = true, true // a failed replace may leave it written
		}
	}
	if err := a.vpnGroups.ecmp.PutEcmpGroup(d.groupID, paths, owner); err != nil {
		d.failure.log(a.logger, "install ECMP group", err,
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Uint32("group_id", d.groupID))
		// A failed replace can leave mixed-generation path slots behind (the
		// bpf layer does not roll back). The prober's registration -- and any
		// bitmap it wrote -- describes the OLD layout; over mixed slots its
		// bit positions mask the wrong members. Unregister drops the bitmap
		// and returns the group to fail-open until a retry rebuilds it.
		a.prober.Unregister(d.groupID)
		a.vpnGroups.waiting.record(dk, err)
		return a.vpnFailed()
	}
	// Registered immediately after the group write: PutEcmpGroup resets the
	// liveness bitmap (bit positions refer to the new member set), and this
	// Register -- with per-target state carried over -- is what re-imposes
	// the known down-states, so the fail-open window is these few
	// statements, not a probe interval.
	dsts := make([]string, len(ms))
	for i, m := range ms {
		dsts[i] = m.nh
	}
	a.prober.Register(d.groupID, a.probeTargets(paths, dsts))
	d.groupWritten = true
	d.groupDeleteAsked = false
	d.groupWrites++
	// The group holds ms alone now; until the trigger is written below, it
	// still names the path and policy it mirrored.
	d.stampGroup(ms)
	a.releaseHeldPolicies(d, d.triggerSteer)
	a.vpnGroups.settled(dk, d.triggerNames)
	d.src, d.hasSrc = src, true

	// The trigger mirrors the first member so the fallback forwards the same
	// way the group's first path would, steering included.
	trigger, err := ms[0].headendEntry(src)
	if err != nil {
		d.failure.log(a.logger, "build ECMP trigger", err,
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix))
		return true
	}
	if ms[0].steer != nil {
		trigger.PolicyId = a.srPolicy.idOf(ms[0].steer.color, ms[0].steer.endpoint)
	}
	trigger.GroupId = d.groupID
	if err := a.createTrigger(dk.vrf, dk.family, dk.prefix, trigger); err != nil {
		// An entry another owner holds (an operator's headend for the same
		// VRF and prefix) refuses every retry the same way: it is logged
		// once, and room freed elsewhere does not ask for a pass for it.
		d.failure.log(a.logger, "install ECMP trigger", err,
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix))
		a.vpnGroups.waiting.record(dk, err)
		return a.vpnFailed()
	}
	d.installed = fingerprint
	d.failure.clear()
	d.setTrigger(ms[0])
	d.stampOnly(ms)
	a.releaseHeldPolicies(d, nil)
	a.vpnGroups.settled(dk, nil)
	a.dropRetainedTriggerLocked(dk)
	a.logger.Info("VPN prefix programmed",
		zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Int("paths", len(ms)),
		zap.Uint32("group_id", d.groupID))
	return true
}

// groupFingerprint is what reconcileVPNGroup records as installed: the
// member set, plus the encapsulation source src every entry was written
// with. With the source in it, a source locator re-registered under another
// prefix rewrites each group on the next reconcile instead of matching the
// old write and keeping the stale source.
func groupFingerprint(ms []*vpnPath, src [16]byte) []string {
	return append(memberFingerprint(ms), "src="+netip.AddrFrom16(src).String())
}

// ReconcileTracked writes again every VPN prefix and MUP session the
// applier tracks whose data plane does not match it, and leaves the others
// alone. A route received while the source locator was missing is tracked
// but not written, and nothing else would deliver it again; one written
// earlier takes the locator's new prefix if it changed, and so do the EVPN
// peers and aliasing groups (an EVPN route that waited for the locator is not
// retried here, so the caller replays the EVPN loc-rib for those); a write or
// removal that failed is retried, including sr_policy_map entries and the
// earlier run's VPN triggers and groups the graceful restart sweep could not
// remove, except those of kernel routes (ReconcileUnicast). Without the source locator the work that
// needs no source still runs: removals, dissolves, GTP4-embed downlinks and
// membership changes of entries already written (with the source they
// carry). It returns a *TrackedWriteError when some write still failed, so
// the caller can run it again later. Safe to call from RPC goroutines.
func (a *Applier) ReconcileTracked() error {
	var vpnFailed, mupFailed, evpnFailed int
	a.vpnMu.Lock()
	release := a.vrfBindings.VRF().HoldIDs()
	a.vpnGroups.tracking = true
	for dk, d := range a.vpnGroups.dests {
		if !a.reconcileVPNGroup(dk, d) {
			vpnFailed++
		}
	}
	vpnFailed += a.retrySweepRetainedLocked()
	vpnFailed += a.retryStaleGroupsLocked()
	a.vpnGroups.tracking = false
	// Reported by the return value; nothing for flushTrackedFailure. A
	// destination visited before this pass freed room asks for another.
	a.vpnWriteFailed = false
	a.flushVPNFreedLocked()
	release()
	a.vpnMu.Unlock()

	srFailed := a.sweepDeferredSRPolicyIfReady() + a.srPolicy.retryFailed()

	a.mupMu.Lock()
	release = a.vrfBindings.VRF().HoldIDs()
	mupFailed += a.reconcileTrackedMUPLocked()
	a.mupWriteFailed = false
	release()
	a.mupMu.Unlock()

	a.evpnMu.Lock()
	// Retrying a segment teardown in reconcileEVPNSource can remove
	// several unicast peers. Include them in the pass's one FDB walk.
	a.evpn.learnedLater = true
	evpnFailed = a.reconcileEVPNSource()
	evpnFailed += a.retryEVPNRoutes()
	evpnFailed += a.retrySweepRetainedEVPNLocked()
	a.evpn.esMu.Lock()
	evpnFailed += a.retryOwedESPeersLocked()
	a.evpn.esMu.Unlock()
	a.evpn.learnedLater, a.evpn.learnedNoted = false, false
	if !a.removeLearnedBehind() {
		evpnFailed++
	}
	a.evpn.writeFailed = false
	a.evpnMu.Unlock()

	a.flushCapacityRetry()
	if vpnFailed+mupFailed+evpnFailed+srFailed > 0 {
		return &TrackedWriteError{VPN: vpnFailed, MUP: mupFailed, EVPN: evpnFailed, SRPolicy: srFailed}
	}
	return nil
}

// retireVPNGroup tears down a destination whose last path went away and
// returns its group id for reuse. It reports false when a delete failed.
func (a *Applier) retireVPNGroup(dk vpnDestKey, d *vpnDest) bool {
	owner := a.vpnGroups.groupOwner()
	// A failed retirement can remove the trigger or part of the group. An
	// unchanged re-advertisement must rebuild both instead of taking the
	// installed-fingerprint shortcut over that partially removed state.
	d.installed = nil
	err := a.deleteTrigger(dk.vrf, dk.family, dk.prefix)
	// A refusal for another owner of a trigger neither this run nor the
	// earlier one wrote (an operator's headend held the same VRF and prefix
	// all along) leaves nothing of this applier's: that entry names none of
	// its groups, and removing it again cannot succeed. One this applier
	// wrote may still name the group, so its refusal keeps the group.
	neverOurs := errors.Is(err, bpf.ErrEntryOwnerMismatch) && !d.triggerWritten && !a.hasRetainedTriggerLocked(dk)
	if err != nil && !neverOurs {
		d.failure.log(a.logger, "withdraw VPN trigger", err,
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix))
		// The old trigger still may reference this ID. Keep the group and
		// its tracking until a later withdrawal or replacement can retry;
		// reusing its ID for another prefix would redirect the old traffic.
		if (d.triggerWritten || a.retainedTriggerUnaskedLocked(dk)) && !d.triggerDeleteAsked {
			d.triggerDeleteAsked = a.vpnGroups.deleteFailed(err)
		}
		return a.vpnFailed()
	}
	if earlier := a.dropRetainedTriggerLocked(dk); d.triggerWritten || earlier {
		d.triggerWritten, d.triggerSteer = false, nil
		a.vpnGroups.freed = true
	}
	a.vpnGroups.triggerRemoved(dk)
	// The trigger goes first: while the group still exists a stale trigger
	// forwards correctly, whereas deleting the group first would leave the
	// trigger resolving to its fallback segments for no reason. The prober
	// registration outlives the group delete attempt: if the delete fails
	// the group keeps forwarding, and it should keep its liveness guard.
	if err := a.vpnGroups.ecmp.DeleteEcmpGroup(d.groupID, owner); err != nil {
		d.failure.log(a.logger, "delete ECMP group", err,
			zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Uint32("group_id", d.groupID))
		if d.groupWritten && !d.groupDeleteAsked {
			d.groupDeleteAsked = a.vpnGroups.deleteFailed(err)
		}
		return a.vpnFailed()
	}
	a.prober.Unregister(d.groupID)
	a.releaseHeldPolicies(d, nil)
	delete(a.vpnGroups.dests, dk)
	trimDrainedIndex(&a.vpnGroups.dests, &a.vpnGroups.large.dests)
	a.vpnGroups.settled(dk, nil)
	a.freeVPNGroupIDLocked(d.groupID)
	if d.groupWritten {
		a.vpnGroups.freed = true
	}
	a.logger.Info("VPN prefix withdrawn",
		zap.Uint32("vrf_id", dk.vrf), zap.String("prefix", dk.prefix), zap.Uint32("group_id", d.groupID))
	return true
}

// holdPolicy takes over the reference p, a path that left d, had on the policy
// it steered onto, until the data plane names that policy no more. It releases
// the reference at once when the data plane cannot name the policy. Callers hold
// vpnMu and reconcile d next.
func (a *Applier) holdPolicy(d *vpnDest, p *vpnPath) {
	if p.steer == nil {
		return
	}
	k := *p.steer
	// A path the group may hold can name its policy there; one only the
	// trigger mirrors names only the policy the trigger was written with.
	named := p.grouped || (p.stamped && d.triggerSteer != nil && *d.triggerSteer == k)
	if _, held := d.heldPolicies[k]; held || !named {
		a.unrefVPNPolicyLocked(k) // one held reference is enough
		return
	}
	if d.heldPolicies == nil {
		d.heldPolicies = make(map[policyKey]struct{})
	}
	d.heldPolicies[k] = struct{}{}
}

// releaseHeldPolicies gives up the references holdPolicy kept, now that d's
// group and trigger are written without the paths that had them, or are gone,
// except the one of keep, a policy the trigger in place still names. Callers
// hold vpnMu.
func (a *Applier) releaseHeldPolicies(d *vpnDest, keep *policyKey) {
	for k := range d.heldPolicies {
		if keep != nil && k == *keep {
			continue
		}
		a.unrefVPNPolicyLocked(k)
		delete(d.heldPolicies, k)
	}
}

// createTrigger writes the trigger entry of vrfID.
func (a *Applier) createTrigger(vrfID uint32, fam bgp.Family, prefix string, entry *bpf.HeadendEntry) error {
	return a.createHeadend(vrfID, fam, prefix, entry, bpf.OwnerBGPVPN(a.localASN, ""))
}

// deleteTrigger removes the trigger entry of vrfID.
func (a *Applier) deleteTrigger(vrfID uint32, fam bgp.Family, prefix string) error {
	return a.deleteHeadend(vrfID, fam, prefix, bpf.OwnerBGPVPN(a.localASN, ""))
}

// The group member and the trigger used during an update must agree.
func (m *vpnPath) headendEntry(src [16]byte) (*bpf.HeadendEntry, error) {
	entry, err := buildHeadendEntryFrom(src, m.sid, m.reduced)
	if err != nil {
		return nil, err
	}
	entry.FoldCsidLen, entry.FoldSlots = m.foldKind, m.foldSlots
	return entry, nil
}
