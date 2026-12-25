package apply

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// retainedESPeer records one earlier-run [32..63] EVPN ES aliasing bd_peer
// entry and the ECMP group id it pointed at.
type retainedESPeer struct {
	index   uint16
	groupID uint32
}

// retainedIRBNeighKey identifies one earlier-run kernel SVI
// NUD_PERMANENT | NTF_EXT_LEARNED neighbor entry.
type retainedIRBNeighKey struct {
	sviIfindex int
	ip         netip.Addr
}

// retainedEVPNState is the earlier run's EVPN forwarding state kept across
// graceful restart until SweepRetained (guarded by evpnMu after NewApplier).
type retainedEVPNState struct {
	// irbNeigh holds earlier-run kernel SVI NUD_PERMANENT | NTF_EXT_LEARNED
	// neighbors on active IRB bridges.
	irbNeigh map[retainedIRBNeighKey]struct{}
	// fdb maps earlier-run OwnerBGPEVPN FDB keys to their recorded
	// peer_index, and fdbAt indexes them by that peer, so that a peer going
	// during the restart window finds its own entries without a walk of all
	// of them. Change both with putFDB, dropFDB and clearFDB.
	fdb   map[bpf.FdbKey]uint16
	fdbAt map[bpf.BdPeerKey]map[bpf.FdbKey]struct{}
	// floodPeers maps {bdID, canonicalSID} -> index for [0..31] OwnerBGPEVPN peers.
	floodPeers map[evpnPeerKey]uint16
	// esPeers maps {bdID, ESI} -> retainedESPeer for [32..63] OwnerBGPEVPN peers.
	esPeers map[esDestKey]retainedESPeer
	// unicastPeers maps {bdID, canonicalSID} -> index for [64..127] OwnerBGPEVPN peers.
	unicastPeers map[evpnPeerKey]uint16
	// extraPeers holds OwnerBGPEVPN bd_peers that could not be keyed for
	// adoption (missing/zero SID or ESI, duplicates, or legacy ranges) -> GroupId.
	extraPeers map[bpf.BdPeerKey]uint32
	// groups holds earlier-run OwnerBGPEVPNGroup ECMP group IDs.
	groups map[uint32]struct{}
	// swept records that SweepRetained has run its EVPN pass.
	swept bool
	// danglingLearnedPending retries sweepDanglingLearnedFDB in ReconcileTracked
	// when a transient list/delete error prevented completion.
	danglingLearnedPending bool
}

func newRetainedEVPNState() *retainedEVPNState {
	return &retainedEVPNState{
		irbNeigh:     make(map[retainedIRBNeighKey]struct{}),
		fdb:          make(map[bpf.FdbKey]uint16),
		fdbAt:        make(map[bpf.BdPeerKey]map[bpf.FdbKey]struct{}),
		floodPeers:   make(map[evpnPeerKey]uint16),
		esPeers:      make(map[esDestKey]retainedESPeer),
		unicastPeers: make(map[evpnPeerKey]uint16),
		extraPeers:   make(map[bpf.BdPeerKey]uint32),
		groups:       make(map[uint32]struct{}),
	}
}

// putFDB records the earlier run's FDB entry k pointing at the peer at idx.
func (re *retainedEVPNState) putFDB(k bpf.FdbKey, idx uint16) {
	re.dropFDB(k)
	re.fdb[k] = idx
	at := bpf.BdPeerKey{BdId: k.BdId, Index: idx}
	if re.fdbAt[at] == nil {
		re.fdbAt[at] = make(map[bpf.FdbKey]struct{})
	}
	re.fdbAt[at][k] = struct{}{}
}

// dropFDB forgets the earlier run's FDB entry k.
func (re *retainedEVPNState) dropFDB(k bpf.FdbKey) {
	idx, ok := re.fdb[k]
	if !ok {
		return
	}
	delete(re.fdb, k)
	at := bpf.BdPeerKey{BdId: k.BdId, Index: idx}
	delete(re.fdbAt[at], k)
	if len(re.fdbAt[at]) == 0 {
		delete(re.fdbAt, at)
	}
}

// clearFDB forgets every FDB entry of the earlier run.
func (re *retainedEVPNState) clearFDB() {
	clear(re.fdb)
	clear(re.fdbAt)
}

func (re *retainedEVPNState) empty() bool {
	return len(re.irbNeigh) == 0 && len(re.fdb) == 0 && len(re.floodPeers) == 0 && len(re.esPeers) == 0 &&
		len(re.unicastPeers) == 0 && len(re.extraPeers) == 0 && len(re.groups) == 0 &&
		!re.danglingLearnedPending
}

func canonicalPeerSID(e *bpf.HeadendEntry) string {
	if e == nil {
		return ""
	}
	addr := netip.AddrFrom16(e.Segments[0])
	if addr.IsUnspecified() {
		return ""
	}
	return addr.String()
}

func canonicalEVPNPeerKey(pk evpnPeerKey) evpnPeerKey {
	if addr, err := netip.ParseAddr(pk.sid); err == nil {
		pk.sid = addr.Unmap().String()
	}
	return pk
}

// retainEarlierEVPN inventories the EVPN SVI permanent learned neighbors, FDB
// entries, 3-range bd_peer entries ([0..31] flood, [32..63] ES aliasing via
// ListBdPeerL2Ext, [64..127] unicast), and EVPN ECMP groups left by the
// earlier run of localASN. Runs in NewApplier before any route arrives.
func (a *Applier) retainEarlierEVPN() {
	re := newRetainedEVPNState()
	owner := bpf.OwnerBGPEVPN(a.localASN)
	a.inventoryRetainedIRBNeighbors(re)
	// The peers are swept after the FDB entries that point at them, and the
	// groups after the peers that carry them. When the FDB entries or the
	// peers cannot be read, nothing tells what still forwards over a peer
	// or a group, so none of the three is recorded and none is swept by
	// this run. The next start inventories them again.
	listed := a.inventoryRetainedEVPNFDB(re, owner) && a.inventoryRetainedEVPNPeers(re, owner)
	// The groups are read either way: that also keeps the ids this run
	// allocates clear of the ones in the map.
	a.inventoryRetainedEVPNGroups(re)
	if !listed {
		re.clearFDB()
		clear(re.groups)
	}
	if !re.empty() {
		a.evpn.retained = re
	}
	a.logger.Info("graceful restart: inventoried EVPN forwarding state of the earlier run",
		zap.Int("evpn_svi_neighbors", len(re.irbNeigh)),
		zap.Int("evpn_fdb", len(re.fdb)),
		zap.Int("evpn_flood_peers", len(re.floodPeers)),
		zap.Int("evpn_es_peers", len(re.esPeers)),
		zap.Int("evpn_unicast_peers", len(re.unicastPeers)),
		zap.Int("evpn_extra_peers", len(re.extraPeers)),
		zap.Int("evpn_groups", len(re.groups)))
}

func (a *Applier) activeIRBSVIIfindexes() []int {
	if a.vrfBindings == nil {
		return nil
	}
	seen := make(map[int]struct{})
	var out []int
	for _, v := range a.vrfBindings.VRF().List() {
		if v.Bridge == nil || v.IRB == nil || v.Bridge.Ifindex == 0 {
			continue
		}
		idx := int(v.Bridge.Ifindex)
		if _, dup := seen[idx]; dup {
			continue
		}
		seen[idx] = struct{}{}
		out = append(out, idx)
	}
	slices.Sort(out)
	return out
}

func (a *Applier) inventoryRetainedIRBNeighbors(re *retainedEVPNState) {
	if a.irbNeigh == nil {
		return
	}
	for _, sviIdx := range a.activeIRBSVIIfindexes() {
		learned, err := a.irbNeigh.ListPermanentLearnedNeigh(sviIdx)
		if err != nil {
			a.logger.Warn("graceful restart: list SVI permanent learned neighbors; those not listed are not swept",
				zap.Int("svi_ifindex", sviIdx), zap.Error(err))
			continue
		}
		for ip := range learned {
			re.irbNeigh[retainedIRBNeighKey{sviIfindex: sviIdx, ip: ip.Unmap()}] = struct{}{}
		}
	}
}

// inventoryRetainedEVPNFDB records the FDB entries owner holds with the peer
// index each points at. It reports false when it could not read them.
func (a *Applier) inventoryRetainedEVPNFDB(re *retainedEVPNState, owner bpf.OwnerTag) bool {
	fdbOwners, err := a.fdbBd.ListFdbOwners()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN FDB owners; the EVPN FDB entries, peers and groups of the earlier run are not swept", zap.Error(err))
		return false
	}
	fdbs, err := a.fdbBd.ListFdb()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN FDB entries; the EVPN FDB entries, peers and groups of the earlier run are not swept", zap.Error(err))
		return false
	}
	for k, tag := range fdbOwners {
		if tag != owner {
			continue
		}
		var peerIdx uint16
		if fe := fdbs[k]; fe != nil {
			peerIdx = fe.PeerIndex
		}
		re.putFDB(k, peerIdx)
	}
	return true
}

// inventoryRetainedEVPNPeers records the bridge-domain peers owner holds. It
// reports false when it could not read them.
func (a *Applier) inventoryRetainedEVPNPeers(re *retainedEVPNState, owner bpf.OwnerTag) bool {
	peerOwners, err := a.fdbBd.ListBdPeerOwners()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN bd_peer owners; the EVPN FDB entries, peers and groups of the earlier run are not swept", zap.Error(err))
		return false
	}
	peers, err := a.fdbBd.ListBdPeers()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN bd_peers; the EVPN FDB entries, peers and groups of the earlier run are not swept", zap.Error(err))
		return false
	}
	exts, err := a.fdbBd.ListBdPeerL2Ext()
	if err != nil {
		a.logger.Warn("graceful restart: list EVPN bd_peer_l2_ext; ES peer adoption disabled for unlisted peers", zap.Error(err))
	}
	keys := slices.SortedFunc(maps.Keys(peerOwners), func(x, y bpf.BdPeerKey) int {
		return cmp.Or(cmp.Compare(x.BdId, y.BdId), cmp.Compare(x.Index, y.Index))
	})
	for _, k := range keys {
		if peerOwners[k] != owner {
			continue
		}
		a.classifyRetainedEVPNPeer(re, k, peers[k], exts)
	}
	return true
}

func (a *Applier) classifyRetainedEVPNPeer(re *retainedEVPNState, k bpf.BdPeerKey, entry *bpf.HeadendEntry, exts map[bpf.BdPeerKey]bpf.BdPeerL2ExtVal) {
	var groupID uint32
	if entry != nil {
		groupID = entry.GroupId
		if groupID >= esGroupIDBase {
			a.evpn.nextGroupID = max(a.evpn.nextGroupID, groupID)
		}
	}
	switch {
	case bpf.EsPeerRange.Contains(k.Index):
		ext, hasExt := exts[k]
		if hasExt && ext.Esi != ([bpf.ESILen]byte{}) {
			dk := esDestKey{bdID: k.BdId, esi: ext.Esi}
			if _, dup := re.esPeers[dk]; !dup {
				re.esPeers[dk] = retainedESPeer{index: k.Index, groupID: groupID}
				return
			}
		}
		re.extraPeers[k] = groupID
	case bpf.FloodPeerRange.Contains(k.Index) && !bpf.IsFloodRangeEsPeer(k.Index, entry):
		if sid := canonicalPeerSID(entry); sid != "" {
			pk := evpnPeerKey{bdID: k.BdId, sid: sid}
			if _, dup := re.floodPeers[pk]; !dup {
				re.floodPeers[pk] = k.Index
				return
			}
		}
		re.extraPeers[k] = 0
	case bpf.UnicastPeerRange.Contains(k.Index):
		if sid := canonicalPeerSID(entry); sid != "" {
			pk := evpnPeerKey{bdID: k.BdId, sid: sid}
			if _, dup := re.unicastPeers[pk]; !dup {
				re.unicastPeers[pk] = k.Index
				return
			}
		}
		re.extraPeers[k] = 0
	default:
		re.extraPeers[k] = groupID
	}
}

func (a *Applier) inventoryRetainedEVPNGroups(re *retainedEVPNState) {
	owners, err := a.ecmp.ListEcmpGroupOwners()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN ECMP group owners; those not listed are not swept", zap.Error(err))
		return
	}
	mine := a.esGroupOwner()
	for id, o := range owners {
		if o != mine {
			continue
		}
		re.groups[id] = struct{}{}
		if id >= esGroupIDBase {
			a.evpn.nextGroupID = max(a.evpn.nextGroupID, id)
		}
	}
}

// Adoption helpers: all called while holding evpnMu.

func (a *Applier) adoptRetainedIRBNeighLocked(sviIfindex int, ip netip.Addr) {
	re := a.evpn.retained
	if re == nil || sviIfindex <= 0 || !ip.IsValid() {
		return
	}
	delete(re.irbNeigh, retainedIRBNeighKey{sviIfindex: sviIfindex, ip: ip.Unmap()})
}

func (a *Applier) clearRetainedIRBNeighForSVILocked(sviIfindex int) {
	re := a.evpn.retained
	if re == nil || sviIfindex <= 0 {
		return
	}
	for k := range re.irbNeigh {
		if k.sviIfindex == sviIfindex {
			delete(re.irbNeigh, k)
		}
	}
}

func (a *Applier) adoptRetainedFDBLocked(bdID uint16, mac net.HardwareAddr) {
	re := a.evpn.retained
	if re == nil || len(mac) != 6 {
		return
	}
	fk := bpf.FdbKey{BdId: bdID}
	copy(fk.Mac[:], mac)
	re.dropFDB(fk)
}

func (a *Applier) takeRetainedFloodPeerLocked(pk evpnPeerKey) (uint16, bool) {
	re := a.evpn.retained
	if re == nil {
		return 0, false
	}
	ck := canonicalEVPNPeerKey(pk)
	idx, ok := re.floodPeers[ck]
	if !ok {
		return 0, false
	}
	delete(re.floodPeers, ck)
	return idx, true
}

func (a *Applier) restoreRetainedFloodPeerLocked(pk evpnPeerKey, idx uint16) {
	if re := a.evpn.retained; re != nil {
		re.floodPeers[canonicalEVPNPeerKey(pk)] = idx
	}
}

func (a *Applier) takeRetainedUnicastPeerLocked(pk evpnPeerKey) (uint16, bool) {
	re := a.evpn.retained
	if re == nil {
		return 0, false
	}
	ck := canonicalEVPNPeerKey(pk)
	idx, ok := re.unicastPeers[ck]
	if !ok {
		return 0, false
	}
	delete(re.unicastPeers, ck)
	return idx, true
}

func (a *Applier) restoreRetainedUnicastPeerLocked(pk evpnPeerKey, idx uint16) {
	if re := a.evpn.retained; re != nil {
		re.unicastPeers[canonicalEVPNPeerKey(pk)] = idx
	}
}

func (a *Applier) peekRetainedESPeerLocked(dk esDestKey) (retainedESPeer, bool) {
	re := a.evpn.retained
	if re == nil {
		return retainedESPeer{}, false
	}
	rp, ok := re.esPeers[dk]
	return rp, ok
}

func (a *Applier) commitRetainedESPeerLocked(dk esDestKey) {
	if re := a.evpn.retained; re != nil {
		delete(re.esPeers, dk)
	}
}

// sweepRetainedEVPNLocked deletes un-adopted earlier-run EVPN forwarding state
// in strict dependency order:
//  1. Un-adopted kernel SVI NUD_PERMANENT | NTF_EXT_LEARNED neighbors (leaving
//     operator manual NUD_PERMANENT entries without NTF_EXT_LEARNED untouched).
//  2. Un-adopted OwnerBGPEVPN FDB entries (failures mark (bdID, peer_index) stuck).
//  3. Un-adopted & non-stuck OwnerBGPEVPN bd_peer entries across [0..31],
//     [32..63], [64..127] (failures on ES peers mark GroupId stuck) +
//     sweepDanglingLearnedFDB.
//  4. Un-adopted & non-stuck OwnerBGPEVPNGroup ECMP groups.
//
// An FDB entry whose RT2 was delivered again but could not be written yet
// stays, with its peer and group, while it points where the route says
// (retainedFDBAwaitingWriteLocked). It returns how many such entries it left
// for the tracked pass, which calls it again after the routes' retry.
//
// When it removed FDB entries it calls the hook SetEarlierFDBRemoved
// installed, and when it removed peers it owes a replay of the EVPN routes
// (handEVPNReplayOwedLocked).
//
// Caller holds evpnMu.
func (a *Applier) sweepRetainedEVPNLocked(out *RetainedSweep, errs *[]error) int {
	re := a.evpn.retained
	if re == nil {
		return 0
	}
	re.swept = true
	owner := bpf.OwnerBGPEVPN(a.localASN)
	stuckPeers := make(map[bpf.BdPeerKey]bool)
	stuckGroups := make(map[uint32]bool)
	fdbBefore, peersBefore := out.EVPNFDB, out.EVPNPeers

	a.sweepRetainedIRBNeighLocked(re, out, errs)
	waiting := a.sweepRetainedEVPNFDBLocked(re, owner, stuckPeers, out, errs)
	a.sweepRetainedEVPNPeersLocked(re, owner, stuckPeers, stuckGroups, out, errs)
	a.sweepRetainedEVPNGroupsLocked(re, stuckGroups, out, errs)

	if f := a.onEarlierFDBRemoved.Load(); f != nil && out.EVPNFDB > fdbBefore {
		(*f)()
	}
	a.evpn.replayOwed = a.evpn.replayOwed || out.EVPNPeers > peersBefore
	a.handEVPNReplayOwedLocked()

	if re.empty() {
		a.evpn.retained = nil
	}
	return waiting
}

// handEVPNReplayOwedLocked asks for the replay of the EVPN routes the
// restart sweep owes after it removed a bd_peer of the earlier run. A route
// or a segment that found every index of its range taken is not tracked:
// the replay installs it at an index that is free now. While the capacity
// retry is not installed (SetCapacityRetry) the debt stays, and is handed
// over when it is. Caller holds evpnMu.
func (a *Applier) handEVPNReplayOwedLocked() {
	f := a.onCapacityFreed.Load()
	if !a.evpn.replayOwed || f == nil {
		return
	}
	a.evpn.replayOwed = false
	(*f)([]bgp.Family{bgp.FamilyEVPN})
}

// retainedFDBBehindLocked returns the FDB entries of the earlier run that no
// route of this run has written or withdrawn, and that the earlier run left
// pointing at the peer at index of bdID. Caller holds evpnMu.
func (a *Applier) retainedFDBBehindLocked(bdID, index uint16) []bpf.FdbKey {
	re := a.evpn.retained
	if re == nil {
		return nil
	}
	at := re.fdbAt[bpf.BdPeerKey{BdId: bdID, Index: index}]
	keys := make([]bpf.FdbKey, 0, len(at))
	for fk := range at {
		keys = append(keys, fk)
	}
	return keys
}

// returnUnicastPeerToRetainedLocked keeps the peer at index, which this run
// took over and no longer references, when FDB entries of the earlier run
// still point at it: removing it would drop their traffic, and send it to
// whichever peer is given the index next. The peer is the earlier run's
// again, for a route that names its SID to take over or the sweep to remove
// after those entries. It reports whether it kept the peer. Only a peer of
// the unicast range has FDB entries behind it. Caller holds evpnMu.
func (a *Applier) returnUnicastPeerToRetainedLocked(pk evpnPeerKey, index uint16) bool {
	if !bpf.UnicastPeerRange.Contains(index) || len(a.retainedFDBBehindLocked(pk.bdID, index)) == 0 {
		return false
	}
	a.restoreRetainedUnicastPeerLocked(pk, index)
	return true
}

// removeRetainedFDBBehindLocked removes the earlier run's FDB entries that
// point at the peer at index of bdID, which is about to be removed. It
// reports false when one could not be removed. Caller holds evpnMu.
func (a *Applier) removeRetainedFDBBehindLocked(bdID, index uint16) bool {
	ok, removed := true, false
	owner := bpf.OwnerBGPEVPN(a.localASN)
	for _, fk := range a.retainedFDBBehindLocked(bdID, index) {
		mac := net.HardwareAddr(fk.Mac[:])
		err := a.fdbBd.DeleteFdbOwned(fk.BdId, mac, owner)
		if err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			a.logger.Error("graceful restart: remove an FDB entry of the earlier run behind a peer that is going",
				zap.Uint16("bd_id", fk.BdId), zap.String("mac", mac.String()), zap.Error(err))
			ok = false
			continue
		}
		a.evpn.retained.dropFDB(fk)
		if err == nil {
			removed = true
		}
	}
	if f := a.onEarlierFDBRemoved.Load(); f != nil && removed {
		(*f)()
	}
	return ok
}

// retainedFDBAwaitingWriteLocked returns the earlier run's FDB entries that
// already point at the peer an RT2 in routePending names: the route is
// here, its write failed, and the entry forwards where the route says, so
// it stays until the tracked pass has written it. An entry that points
// elsewhere does not stay for such a route: the MAC moved, and the peer it
// holds may be what the write waits for. Caller holds evpnMu.
func (a *Applier) retainedFDBAwaitingWriteLocked(re *retainedEVPNState) map[bpf.FdbKey]struct{} {
	keep := make(map[bpf.FdbKey]struct{})
	for k := range a.evpn.routePending {
		if k.typ != bgp.EVPNRouteTypeMACIP {
			continue
		}
		mac, err := net.ParseMAC(k.mac)
		if err != nil || len(mac) != 6 {
			continue
		}
		for _, p := range a.installableEVPNPaths(k) {
			fk := bpf.FdbKey{BdId: p.bdID}
			copy(fk.Mac[:], mac)
			held, earlier := re.fdb[fk]
			if !earlier {
				continue
			}
			if idx, ok := a.peerIndexNamedByLocked(re, p); ok && idx == held {
				keep[fk] = struct{}{}
			}
		}
	}
	return keep
}

// peerIndexNamedByLocked returns the index of the bd_peer the path p
// forwards over, if it is in the map: the peer of its segment's aliasing
// group, the peer of its End.DT2U SID, or the one of the earlier run a
// route can still take over for either. A segment that is not waiting to be
// formed leaves the route to the peer of its SID, as fdbTargetIndex does.
// Caller holds evpnMu.
func (a *Applier) peerIndexNamedByLocked(re *retainedEVPNState, p evpnTarget) (uint16, bool) {
	var zeroESI [bpf.ESILen]byte
	if p.route.ESI != zeroESI {
		dk := esDestKey{bdID: p.bdID, esi: p.route.ESI}
		if d, ok := a.evpn.esDests[dk]; ok && d.active {
			return d.peerIdx, true
		}
		if _, waiting := a.evpn.esPending[dk]; waiting {
			if rp, ok := re.esPeers[dk]; ok {
				return rp.index, true
			}
		}
	}
	pk := evpnPeerKey{bdID: p.bdID, sid: p.route.SRv6SID}
	if st, ok := a.evpn.peers[pk]; ok {
		return st.index, true
	}
	idx, ok := re.unicastPeers[canonicalEVPNPeerKey(pk)]
	return idx, ok
}

func sortedRetainedIRBNeighKeys(m map[retainedIRBNeighKey]struct{}) []retainedIRBNeighKey {
	return slices.SortedFunc(maps.Keys(m), func(a, b retainedIRBNeighKey) int {
		return cmp.Or(cmp.Compare(a.sviIfindex, b.sviIfindex), a.ip.Compare(b.ip))
	})
}

func (a *Applier) activeIRBNeighKeysLocked() (installed, pending map[retainedIRBNeighKey]struct{}) {
	installed = make(map[retainedIRBNeighKey]struct{}, len(a.evpn.irbNeigh))
	for nk, inst := range a.evpn.irbNeigh {
		installed[retainedIRBNeighKey{sviIfindex: inst.sviIfindex, ip: nk.ip.Unmap()}] = struct{}{}
	}
	pending = make(map[retainedIRBNeighKey]struct{}, len(a.evpn.irbNeighPending))
	for nk := range a.evpn.irbNeighPending {
		if want, wantIf, _ := a.desiredIRBNeighLocked(nk); want {
			pending[retainedIRBNeighKey{sviIfindex: wantIf, ip: nk.ip.Unmap()}] = struct{}{}
		}
	}
	return installed, pending
}

func (a *Applier) sweepRetainedIRBNeighLocked(
	re *retainedEVPNState,
	out *RetainedSweep,
	errs *[]error,
) {
	if len(re.irbNeigh) == 0 || a.irbNeigh == nil {
		clear(re.irbNeigh)
		return
	}
	installed, pending := a.activeIRBNeighKeysLocked()
	// Re-check ListPermanentLearnedNeigh per SVI so an entry replaced with an
	// operator manual NUD_PERMANENT (without NTF_EXT_LEARNED) during the GR
	// window is never deleted.
	currentBySVI := make(map[int]map[netip.Addr]net.HardwareAddr)
	failedSVI := make(map[int]bool)
	for _, k := range sortedRetainedIRBNeighKeys(re.irbNeigh) {
		if _, ok := installed[k]; ok {
			delete(re.irbNeigh, k)
			continue
		}
		if _, wait := pending[k]; wait {
			// Keep the earlier run's working neighbor in re.irbNeigh while
			// this run's SetPermanentNeigh retries: if the route withdraws
			// before install succeeds, retrySweepRetainedEVPNLocked sweeps it.
			continue
		}
		learned, listed := a.cachedPermanentLearnedNeighLocked(k.sviIfindex, currentBySVI, failedSVI, out, errs)
		if !listed {
			continue
		}
		if _, stillLearned := learned[k.ip]; !stillLearned {
			delete(re.irbNeigh, k)
			continue
		}
		if err := a.irbNeigh.DelPermanentNeigh(k.sviIfindex, k.ip); err != nil {
			a.logger.Error("graceful restart: sweep SVI permanent learned neighbor",
				zap.Int("svi_ifindex", k.sviIfindex), zap.Stringer("ip", k.ip), zap.Error(err))
			out.Failed++
			*errs = append(*errs, fmt.Errorf("EVPN SVI neighbor ifindex %d %s: %w", k.sviIfindex, k.ip, err))
			continue
		}
		delete(re.irbNeigh, k)
		out.SVINeighbors++
	}
}

func (a *Applier) cachedPermanentLearnedNeighLocked(
	sviIfindex int,
	cache map[int]map[netip.Addr]net.HardwareAddr,
	failed map[int]bool,
	out *RetainedSweep,
	errs *[]error,
) (map[netip.Addr]net.HardwareAddr, bool) {
	if failed[sviIfindex] {
		return nil, false
	}
	if learned, ok := cache[sviIfindex]; ok {
		return learned, true
	}
	learned, err := a.irbNeigh.ListPermanentLearnedNeigh(sviIfindex)
	if err != nil {
		failed[sviIfindex] = true
		out.Failed++
		*errs = append(*errs, fmt.Errorf("list SVI %d permanent learned neighbors: %w", sviIfindex, err))
		return nil, false
	}
	cache[sviIfindex] = learned
	return learned, true
}

// sweepRetainedEVPNFDBLocked removes the earlier run's FDB entries no route
// wrote again. One that waits for its route's write, or that could not be
// removed, holds its peer (stuckPeers; true marks a failed removal). It
// returns how many entries it left waiting.
func (a *Applier) sweepRetainedEVPNFDBLocked(
	re *retainedEVPNState,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]bool,
	out *RetainedSweep,
	errs *[]error,
) int {
	awaiting := a.retainedFDBAwaitingWriteLocked(re)
	for fk, peerIdx := range re.fdb {
		mac := net.HardwareAddr(fk.Mac[:])
		if _, waits := awaiting[fk]; waits {
			bk := bpf.BdPeerKey{BdId: fk.BdId, Index: peerIdx}
			if _, held := stuckPeers[bk]; !held {
				stuckPeers[bk] = false
			}
			continue
		}
		if tag, owned, oerr := a.fdbBd.GetFdbOwner(fk.BdId, mac); oerr == nil && owned && tag != owner {
			re.dropFDB(fk)
			continue
		}
		err := a.fdbBd.DeleteFdbOwned(fk.BdId, mac, owner)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			re.dropFDB(fk)
			continue
		}
		if err != nil {
			stuckPeers[bpf.BdPeerKey{BdId: fk.BdId, Index: peerIdx}] = true
			out.Failed++
			*errs = append(*errs, fmt.Errorf("EVPN FDB bd %d %s: %w", fk.BdId, mac, err))
			continue
		}
		re.dropFDB(fk)
		out.EVPNFDB++
	}
	return len(awaiting)
}

func (a *Applier) sweepRetainedEVPNPeersLocked(
	re *retainedEVPNState,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]bool,
	stuckGroups map[uint32]bool,
	out *RetainedSweep,
	errs *[]error,
) {
	activeESPeers := make(map[bpf.BdPeerKey]struct{}, len(a.evpn.esDests))
	for dk, d := range a.evpn.esDests {
		activeESPeers[bpf.BdPeerKey{BdId: dk.bdID, Index: d.peerIdx}] = struct{}{}
	}
	for pk, idx := range re.floodPeers {
		if a.sweepOneRetainedEVPNPeerLocked(pk.bdID, idx, 0, owner, stuckPeers, stuckGroups, out, errs) {
			delete(re.floodPeers, pk)
		}
	}
	for dk, rp := range re.esPeers {
		if _, reserved := activeESPeers[bpf.BdPeerKey{BdId: dk.bdID, Index: rp.index}]; reserved {
			if rp.groupID != 0 {
				stuckGroups[rp.groupID] = true
			}
			continue
		}
		if a.sweepOneRetainedEVPNPeerLocked(dk.bdID, rp.index, rp.groupID, owner, stuckPeers, stuckGroups, out, errs) {
			delete(re.esPeers, dk)
		}
	}
	for pk, idx := range re.unicastPeers {
		if a.sweepOneRetainedEVPNPeerLocked(pk.bdID, idx, 0, owner, stuckPeers, stuckGroups, out, errs) {
			delete(re.unicastPeers, pk)
		}
	}
	for bk, gid := range re.extraPeers {
		if a.sweepOneRetainedEVPNPeerLocked(bk.BdId, bk.Index, gid, owner, stuckPeers, stuckGroups, out, errs) {
			delete(re.extraPeers, bk)
		}
	}
	n, ok := a.sweepDanglingLearnedFDB()
	out.EVPNFDB += n
	re.danglingLearnedPending = !ok
	if !ok {
		// No free index is taken until the removal is done (acquireEVPNPeer).
		a.evpn.learnedDangling = true
		out.Failed++
		*errs = append(*errs, errors.New("EVPN dangling learned FDB sweep incomplete"))
	}
}

func (a *Applier) sweepOneRetainedEVPNPeerLocked(
	bdID, idx uint16,
	groupID uint32,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]bool,
	stuckGroups map[uint32]bool,
	out *RetainedSweep,
	errs *[]error,
) bool {
	bk := bpf.BdPeerKey{BdId: bdID, Index: idx}
	if failed, stuck := stuckPeers[bk]; stuck {
		// An FDB entry still points at it: one that could not be removed
		// (failed), or one that waits for its route's write.
		if groupID != 0 {
			stuckGroups[groupID] = stuckGroups[groupID] || failed
		}
		if failed {
			out.Failed++
		}
		return false
	}
	if tag, owned, oerr := a.fdbBd.GetBdPeerOwner(bdID, idx); oerr == nil && owned && tag != owner {
		return true
	}
	existed, err := a.fdbBd.DeleteBdPeerOwned(bdID, idx, owner)
	if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		return true
	}
	if err != nil && existed {
		if groupID != 0 {
			stuckGroups[groupID] = true
		}
		out.Failed++
		*errs = append(*errs, fmt.Errorf("EVPN bd_peer bd %d idx %d: %w", bdID, idx, err))
		return false
	}
	out.EVPNPeers++
	return true
}

func (a *Applier) sweepRetainedEVPNGroupsLocked(
	re *retainedEVPNState,
	stuckGroups map[uint32]bool,
	out *RetainedSweep,
	errs *[]error,
) {
	inUse := make(map[uint32]struct{}, len(a.evpn.esDests))
	for _, d := range a.evpn.esDests {
		inUse[d.groupID] = struct{}{}
		if d.retainedOldGroupID != 0 {
			stuckGroups[d.retainedOldGroupID] = true
		}
	}
	groupOwner := a.esGroupOwner()
	for gid := range re.groups {
		if _, used := inUse[gid]; used {
			delete(re.groups, gid)
			continue
		}
		if failed, stuck := stuckGroups[gid]; stuck {
			if failed {
				out.Failed++
			}
			continue
		}
		err := a.ecmp.DeleteEcmpGroup(gid, groupOwner)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			delete(re.groups, gid)
			continue
		}
		if err != nil {
			out.Failed++
			*errs = append(*errs, fmt.Errorf("EVPN ECMP group %d: %w", gid, err))
			continue
		}
		delete(re.groups, gid)
		out.EVPNGroups++
	}
}

// retrySweepRetainedEVPNLocked retries any earlier-run EVPN entries that
// SweepRetained could not remove. Caller holds evpnMu.
func (a *Applier) retrySweepRetainedEVPNLocked() int {
	re := a.evpn.retained
	if re == nil || !re.swept {
		return 0
	}
	var out RetainedSweep
	var errs []error
	waiting := a.sweepRetainedEVPNLocked(&out, &errs)
	if out.SVINeighbors+out.EVPNFDB+out.EVPNPeers+out.EVPNGroups > 0 {
		a.logger.Info("graceful restart: removed EVPN state of the earlier run that the sweep could not",
			zap.Int("evpn_svi_neighbors", out.SVINeighbors),
			zap.Int("evpn_fdb", out.EVPNFDB), zap.Int("evpn_peers", out.EVPNPeers),
			zap.Int("evpn_groups", out.EVPNGroups), zap.Int("failed", out.Failed))
	}
	if err := errors.Join(errs...); err != nil {
		a.logger.Warn("graceful restart: EVPN state of the earlier run still could not be removed", zap.Error(err))
	}
	return out.Failed + waiting
}
