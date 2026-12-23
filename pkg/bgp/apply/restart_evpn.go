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
	// fdb maps earlier-run OwnerBGPEVPN FDB keys to their recorded peer_index.
	fdb map[bpf.FdbKey]uint16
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
		floodPeers:   make(map[evpnPeerKey]uint16),
		esPeers:      make(map[esDestKey]retainedESPeer),
		unicastPeers: make(map[evpnPeerKey]uint16),
		extraPeers:   make(map[bpf.BdPeerKey]uint32),
		groups:       make(map[uint32]struct{}),
	}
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
	a.inventoryRetainedEVPNFDB(re, owner)
	a.inventoryRetainedEVPNPeers(re, owner)
	a.inventoryRetainedEVPNGroups(re)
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

// removeEarlierRunIRBNeighbors sweeps NUD_PERMANENT | NTF_EXT_LEARNED SVI
// neighbors left by an earlier killed or graceful-restart run when starting
// without graceful restart. Operator manual NUD_PERMANENT entries (without
// NTF_EXT_LEARNED) are never listed or removed.
func (a *Applier) removeEarlierRunIRBNeighbors() {
	if a.irbNeigh == nil {
		return
	}
	for _, sviIdx := range a.activeIRBSVIIfindexes() {
		if err := a.sweepPermanentLearnedNeighLocked(sviIdx); err != nil {
			a.logger.Warn("remove earlier-run SVI permanent learned neighbors",
				zap.Int("svi_ifindex", sviIdx), zap.Error(err))
		}
	}
}

func (a *Applier) inventoryRetainedEVPNFDB(re *retainedEVPNState, owner bpf.OwnerTag) {
	fdbOwners, err := a.fdbBd.ListFdbOwners()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN FDB owners; those not listed are not swept", zap.Error(err))
		return
	}
	fdbs, err := a.fdbBd.ListFdb()
	if err != nil {
		a.logger.Warn("graceful restart: list EVPN FDB entries; peer-index tracking may be incomplete", zap.Error(err))
	}
	for k, tag := range fdbOwners {
		if tag != owner {
			continue
		}
		var peerIdx uint16
		if fe := fdbs[k]; fe != nil {
			peerIdx = fe.PeerIndex
		}
		re.fdb[k] = peerIdx
	}
}

func (a *Applier) inventoryRetainedEVPNPeers(re *retainedEVPNState, owner bpf.OwnerTag) {
	peerOwners, err := a.fdbBd.ListBdPeerOwners()
	if err != nil {
		a.logger.Error("graceful restart: list EVPN bd_peer owners; those not listed are not swept", zap.Error(err))
		return
	}
	peers, err := a.fdbBd.ListBdPeers()
	if err != nil {
		a.logger.Warn("graceful restart: list EVPN bd_peers; in-place adoption disabled for unlisted peers", zap.Error(err))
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
	delete(re.fdb, fk)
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
// Caller holds evpnMu.
func (a *Applier) sweepRetainedEVPNLocked(out *RetainedSweep, errs *[]error) {
	re := a.evpn.retained
	if re == nil {
		return
	}
	re.swept = true
	owner := bpf.OwnerBGPEVPN(a.localASN)
	stuckPeers := make(map[bpf.BdPeerKey]struct{})
	stuckGroups := make(map[uint32]struct{})

	a.sweepRetainedIRBNeighLocked(re, out, errs)
	a.sweepRetainedEVPNFDBLocked(re, owner, stuckPeers, out, errs)
	a.sweepRetainedEVPNPeersLocked(re, owner, stuckPeers, stuckGroups, out, errs)
	a.sweepRetainedEVPNGroupsLocked(re, stuckGroups, out, errs)

	if re.empty() {
		a.evpn.retained = nil
	}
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

func (a *Applier) sweepRetainedEVPNFDBLocked(
	re *retainedEVPNState,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]struct{},
	out *RetainedSweep,
	errs *[]error,
) {
	for fk, peerIdx := range re.fdb {
		mac := net.HardwareAddr(fk.Mac[:])
		if tag, owned, oerr := a.fdbBd.GetFdbOwner(fk.BdId, mac); oerr == nil && owned && tag != owner {
			delete(re.fdb, fk)
			continue
		}
		err := a.fdbBd.DeleteFdbOwned(fk.BdId, mac, owner)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			delete(re.fdb, fk)
			continue
		}
		if err != nil {
			stuckPeers[bpf.BdPeerKey{BdId: fk.BdId, Index: peerIdx}] = struct{}{}
			out.Failed++
			*errs = append(*errs, fmt.Errorf("EVPN FDB bd %d %s: %w", fk.BdId, mac, err))
			continue
		}
		delete(re.fdb, fk)
		out.EVPNFDB++
	}
}

func (a *Applier) sweepRetainedEVPNPeersLocked(
	re *retainedEVPNState,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]struct{},
	stuckGroups map[uint32]struct{},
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
				stuckGroups[rp.groupID] = struct{}{}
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
		out.Failed++
		*errs = append(*errs, errors.New("EVPN dangling learned FDB sweep incomplete"))
	}
}

func (a *Applier) sweepOneRetainedEVPNPeerLocked(
	bdID, idx uint16,
	groupID uint32,
	owner bpf.OwnerTag,
	stuckPeers map[bpf.BdPeerKey]struct{},
	stuckGroups map[uint32]struct{},
	out *RetainedSweep,
	errs *[]error,
) bool {
	bk := bpf.BdPeerKey{BdId: bdID, Index: idx}
	if _, stuck := stuckPeers[bk]; stuck {
		if groupID != 0 {
			stuckGroups[groupID] = struct{}{}
		}
		out.Failed++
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
			stuckGroups[groupID] = struct{}{}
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
	stuckGroups map[uint32]struct{},
	out *RetainedSweep,
	errs *[]error,
) {
	inUse := make(map[uint32]struct{}, len(a.evpn.esDests))
	for _, d := range a.evpn.esDests {
		inUse[d.groupID] = struct{}{}
		if d.retainedOldGroupID != 0 {
			stuckGroups[d.retainedOldGroupID] = struct{}{}
		}
	}
	groupOwner := a.esGroupOwner()
	for gid := range re.groups {
		if _, used := inUse[gid]; used {
			delete(re.groups, gid)
			continue
		}
		if _, stuck := stuckGroups[gid]; stuck {
			out.Failed++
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
	a.sweepRetainedEVPNLocked(&out, &errs)
	if out.SVINeighbors+out.EVPNFDB+out.EVPNPeers+out.EVPNGroups > 0 {
		a.logger.Info("graceful restart: removed EVPN state of the earlier run that the sweep could not",
			zap.Int("evpn_svi_neighbors", out.SVINeighbors),
			zap.Int("evpn_fdb", out.EVPNFDB), zap.Int("evpn_peers", out.EVPNPeers),
			zap.Int("evpn_groups", out.EVPNGroups), zap.Int("failed", out.Failed))
	}
	if err := errors.Join(errs...); err != nil {
		a.logger.Warn("graceful restart: EVPN state of the earlier run still could not be removed", zap.Error(err))
	}
	return out.Failed
}
