package apply

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// EVPN aliasing (RFC 7432 §8.4) turns a multi-homed Ethernet Segment into an
// ECMP group: a MAC learned behind an all-active ES is reachable through
// every PE that attaches the segment, not only the one that advertised the
// RT2.
//
// The data-plane shape reuses the bd_peer escape: each {bridge domain, ESI}
// gets one synthetic "ES peer" -- a bd_peer entry parked above the BUM flood
// range whose headend_entry carries the group id -- and the FDB entry of
// every MAC on that segment points at it. l2_headend resolves the group per
// flow. The members are the per-EVI Ethernet A-D SIDs of the PEs whose
// per-ES A-D declares the segment all-active.
//
// Pointing the FDB at the segment rather than at one PE is also what fixes
// the shared-key withdraw defect: {bd, MAC} is one data-plane key however
// many PEs advertise the MAC, so with per-PE pointers the first withdrawal
// tore down an entry the surviving PEs still backed. Now a PE's withdrawal
// only shrinks the group, and the FDB entry lives until the last
// contribution is gone (see withdrawEVPNMac's survivor hand-off for the
// non-aliased remainder of that defect).

// Bounds against a peer that floods A-D routes, in the same spirit as
// maxTrackedESIs.
const (
	maxTrackedESADs  = maxTrackedESIs * maxMembersPerESI
	maxTrackedEviADs = 4096
)

// maxTrackedESDest bounds the aliased segments of all bridge domains; a
// variable so tests can reach it.
var maxTrackedESDest = 1024

// esGroupIDBase partitions the ecmp group id space: EVPN segment groups
// allocate at and above it, plugins and VPN prefixes below it.
const esGroupIDBase = bpf.PluginGroupEnd

// esDestKey identifies one aliasing target: a multi-homed segment as seen
// from one bridge domain. The per-EVI A-D routes that feed it arrive under
// per-PE RDs and resolve to the bd through the import-RT filter, like RT2.
type esDestKey struct {
	bdID uint16
	esi  [bpf.ESILen]byte
}

// esDest is the programmed state for one {bd, ESI}: the ECMP group and the
// synthetic ES bd_peer fronting it. Members are not cached here -- they are
// re-derived from the eviAD table on every reconcile, so membership can
// never drift from the route state.
type esDest struct {
	groupID uint32
	peerIdx uint16
	// active reports that the group and ES peer are installed, so FDB
	// entries may point at peerIdx. It flips on the first successful
	// reconcile; formation repoints the segment's MACs exactly once.
	active bool
	// needRepoint remembers that some MAC could not be moved onto the ES
	// peer at formation, so a later reconcile re-runs the repoint (active
	// alone would skip it).
	needRepoint bool
	// programmed reports that map state (the group, and possibly the ES
	// peer) exists for this dest and must be torn down before the dest --
	// and its group id -- may be released. It outlives active: a failed
	// reconcile can leave a dest inactive but still programmed.
	programmed bool
	// installed is the member list last written plus the encapsulation
	// source it was written with (see groupFingerprint's role in
	// vpngroup.go).
	installed []string
	// src is the source the group's entries carry once hasSrc is set (the
	// group has been written). Without the source locator a membership
	// change is written with it.
	src    [bpf.IPv6AddrLen]byte
	hasSrc bool
	// retainedPeer is set when allocESDest adopted an earlier run's [32..63]
	// ES peer index and CreateBdPeerOwned has not yet overwritten it;
	// retainedOldGroupID is that earlier ES peer's ECMP group so it is not
	// swept while the ES peer still points to it.
	retainedPeer       bool
	retainedOldGroupID uint32
}

// esADPath is one path of a per-ES Ethernet A-D route ({RD, ESI}; the Ethernet
// Tag is fixed at MAX-ET), within the ESI of the esMemberKey it attaches.
type esADPath struct {
	rd     string
	source bgp.PathSource
}

// evpnEviADKey identifies one path of a per-EVI Ethernet A-D route ({RD, ESI,
// EthernetTag} and its source), the reverse index a withdrawal -- which may
// carry no route targets -- recovers the bridge domain from.
type evpnEviADKey struct {
	rd     string
	esi    [bpf.ESILen]byte
	etag   uint32
	source bgp.PathSource
}

// eviADState records what one per-EVI A-D advertisement contributed.
type eviADState struct {
	bdID      uint16
	pe        string
	sid       string
	reduced   bool
	llgrStale bool
	rts       []string
}

// macDPKey is the data-plane identity of an FDB entry: {bd, MAC}. Several
// RT2s (one per advertising PE, each under its own RD) can share it.
type macDPKey struct {
	bdID uint16
	mac  string
}

// esMember is one PE's aliasing contribution after eligibility filtering.
type esMember struct {
	pe        string
	sid       string
	reduced   bool
	llgrStale bool
}

// allocESGroupID hands out group ids in the EVPN partition. Caller holds
// evpnMu.
func (t *evpnTable) allocESGroupID() (uint32, error) {
	if n := len(t.freeGroupIDs); n > 0 {
		id := t.freeGroupIDs[n-1]
		t.freeGroupIDs = t.freeGroupIDs[:n-1]
		return id, nil
	}
	if t.nextGroupID == ^uint32(0) {
		return 0, fmt.Errorf("EVPN ecmp group id space exhausted")
	}
	if t.nextGroupID < esGroupIDBase {
		t.nextGroupID = esGroupIDBase
		return t.nextGroupID, nil
	}
	t.nextGroupID++
	return t.nextGroupID, nil
}

// esGroupOwner is the owner every segment group carries.
func (a *Applier) esGroupOwner() bpf.OwnerTag {
	return bpf.OwnerBGPEVPNGroup(a.localASN)
}

// resetEVPNGroups sweeps the segment groups a previous run left in the
// pinned maps and seeds id allocation above whatever high-partition ids
// survive, mirroring vpnGroupTable.reset for the EVPN owner. It runs from
// NewApplier before any route arrives -- and before vpnGroups.reset(), so
// the VPN table's own high-water seed is not inflated by EVPN ids this sweep
// is about to remove.
func (a *Applier) resetEVPNGroups() {
	if _, ok := a.sweepEVPNState(); !ok {
		a.evpn.learnedDangling = true
		a.trackedRetry.ask()
		a.logger.Error("EVPN startup sweep incomplete; what could not be removed is logged above")
	}
	a.seedEVPNGroupIDs()
}

// isESSweepIndex reports whether the startup sweep treats index of bd as an
// ES peer index: the ES range, or the ES range of the earlier index layout.
// Where that one lies inside the flood slots, only an index whose peer is
// an ES peer (an ECMP group, bpf.IsFloodRangeEsPeer) counts: the others are
// flood peers. peers is the bd_peer map as the sweep found it.
func isESSweepIndex(bd, index uint16, peers map[bpf.BdPeerKey]*bpf.HeadendEntry) bool {
	if bpf.EsPeerRange.Contains(index) {
		return true
	}
	if !bpf.LegacyEsPeerRange.Contains(index) {
		return false
	}
	if !bpf.FloodPeerRange.Contains(index) {
		return true
	}
	return bpf.IsFloodRangeEsPeer(index, peers[bpf.BdPeerKey{BdId: bd, Index: index}])
}

// sweepDanglingLearnedFDB removes the remote MACs the data plane learned (no
// owner, not static) that point at a peer index no peer holds: after the
// sweep removed the peers a previous run's applier wrote, the index such a
// MAC names is handed to whichever peer is installed next -- an RT3 flood
// peer of another PE, say -- and its known unicast would go there until the
// MAC is learned again. At boot it runs before the data plane is attached;
// a MAC learned while it runs later points at a peer that exists (learning
// takes the index from the reverse entry of a live peer) and stays. It
// reports how many it removed and whether it could remove them all.
func (a *Applier) sweepDanglingLearnedFDB() (int, bool) {
	finish := a.beginPeerCleanup(nil)
	peers, err := a.fdbBd.ListBdPeers()
	if err != nil {
		a.logger.Error("list bd_peers; learned MACs of removed peers may be left behind", zap.Error(err))
		return 0, false
	}
	fdbs, err := a.fdbBd.ListFdb()
	if err != nil {
		a.logger.Error("list fdb; learned MACs of removed peers may be left behind", zap.Error(err))
		return 0, false
	}
	owners, err := a.fdbBd.ListFdbOwners()
	if err != nil {
		a.logger.Error("list fdb owners; learned MACs of removed peers may be left behind", zap.Error(err))
		return 0, false
	}
	removed, ok := 0, true
	for k, e := range fdbs {
		if e.IsRemote == 0 || e.IsStatic != 0 {
			continue
		}
		if _, owned := owners[k]; owned {
			continue
		}
		if _, held := peers[bpf.BdPeerKey{BdId: k.BdId, Index: e.PeerIndex}]; held {
			continue
		}
		gone, err := a.deleteLearnedRemote(k, e.PeerIndex)
		if err != nil {
			a.logger.Error("sweep learned MAC of a removed EVPN peer",
				zap.Uint16("bd_id", k.BdId), zap.Uint16("index", e.PeerIndex), zap.Error(err))
			ok = false
			continue
		}
		if gone {
			removed++
		}
	}
	if ok {
		finish(nil)
		if a.evpn != nil {
			clear(a.evpn.learnedBehind)
		}
	}
	return removed, ok
}

// sweepEVPNState removes the EVPN state the applier of localASN left in the
// pinned maps: its FDB entries and peers, the FDB pointers and synthetic
// peers in the ES range, and its segment groups. It reports how many entries
// it removed and whether it removed all it should; each failure is logged.
func (a *Applier) sweepEVPNState() (int, bool) {
	removed := 0
	// The synthetic ES peers live in an applier-exclusive index range (the
	// operator RPC and the other allocations never use it), so every entry
	// found there is a previous run's leftover. Sweep them: under pinned
	// maps a restart would otherwise leak one slot per generation, and a
	// stale entry keeps referencing a group id this reset is about to
	// delete and re-hand out to a different segment. The ES range of the
	// earlier index layout is swept by the same rule: a run of that layout
	// left its ES peers there.
	// FDB entries pointing into the ES range go first: with pinned maps
	// they too survive a restart, and a MAC that the replayed rib no
	// longer carries would keep aiming at an index a different segment may
	// be handed later.
	n, sweepOK := a.sweepOwnedEVPNEntries()
	removed += n
	// The peers as they are before anything below removes one: they tell
	// the ES peers of the earlier layout from flood peers.
	esPeers, perr := a.fdbBd.ListBdPeers()
	if perr != nil {
		a.logger.Error("list bd_peers; stale EVPN aliasing state may be left behind", zap.Error(perr))
		sweepOK = false
	} else {
		n, ok := a.sweepStaleESFdbPointers(esPeers)
		removed += n
		if !ok {
			sweepOK = false
		}
	}

	// The ES peers come out only after every stale FDB pointer did: a
	// surviving FDB entry may aim at one of these peers, and removing the
	// peer would break that entry's forwarding from boot. Group deletion
	// below is gated the same way; id allocation still seeds above the
	// retained generation, so nothing collides.
	if !sweepOK {
		a.logger.Error("EVPN startup sweep incomplete; leaving previous run's ES peers and groups installed")
	} else {
		n, ok := a.sweepStaleESPeers(esPeers)
		removed += n
		sweepOK = ok
	}
	if sweepOK {
		n, ok := a.sweepDanglingLearnedFDB()
		removed += n
		sweepOK = ok
	}

	owners, err := a.ecmp.ListEcmpGroupOwners()
	if err != nil {
		a.logger.Error("list ecmp group owners; stale EVPN groups may be left behind", zap.Error(err))
		return removed, false
	}
	mine := a.esGroupOwner()
	for id, owner := range owners {
		if owner != mine || !sweepOK {
			continue
		}
		if err := a.ecmp.DeleteEcmpGroup(id, mine); err != nil {
			a.logger.Error("sweep stale EVPN ecmp group", zap.Uint32("group_id", id), zap.Error(err))
			sweepOK = false
			continue
		}
		a.logger.Info("swept EVPN ecmp group left by a previous run", zap.Uint32("group_id", id))
		removed++
	}
	return removed, sweepOK
}

func (a *Applier) sweepStaleESFdbPointers(esPeers map[bpf.BdPeerKey]*bpf.HeadendEntry) (int, bool) {
	fdbs, err := a.fdbBd.ListFdb()
	if err != nil {
		a.logger.Error("list fdb; stale EVPN aliasing pointers may be left behind", zap.Error(err))
		return 0, false
	}
	removed := 0
	ok := true
	for k, e := range fdbs {
		if e.IsRemote == 0 || !isESSweepIndex(k.BdId, e.PeerIndex, esPeers) {
			continue
		}
		tag, owned, oerr := a.fdbBd.GetFdbOwner(k.BdId, net.HardwareAddr(k.Mac[:]))
		if oerr != nil {
			a.logger.Error("read EVPN FDB owner", zap.Error(oerr))
			ok = false
			continue
		}
		if owned && tag != bpf.OwnerBGPEVPN(a.localASN) {
			continue
		}
		if derr := a.fdbBd.DeleteFdbOwned(k.BdId, net.HardwareAddr(k.Mac[:]), bpf.OwnerBGPEVPN(a.localASN)); derr != nil {
			a.logger.Error("sweep stale EVPN aliasing FDB entry",
				zap.Uint16("bd_id", k.BdId), zap.Error(derr))
			ok = false
		} else {
			removed++
		}
	}
	return removed, ok
}

func (a *Applier) sweepStaleESPeers(esPeers map[bpf.BdPeerKey]*bpf.HeadendEntry) (int, bool) {
	removed := 0
	ok := true
	for k := range esPeers {
		// Only the ES ranges: an index outside them is not ours to sweep by
		// range (a flood or unicast peer is swept by owner above, and
		// something injected into the map directly must survive).
		if !isESSweepIndex(k.BdId, k.Index, esPeers) {
			continue
		}
		tag, owned, oerr := a.fdbBd.GetBdPeerOwner(k.BdId, k.Index)
		if oerr != nil {
			a.logger.Error("read EVPN peer owner", zap.Error(oerr))
			ok = false
			continue
		}
		if owned && tag != bpf.OwnerBGPEVPN(a.localASN) {
			continue
		}
		if existed, derr := a.fdbBd.DeleteBdPeerOwned(k.BdId, k.Index, bpf.OwnerBGPEVPN(a.localASN)); derr != nil && existed {
			a.logger.Error("sweep stale EVPN ES peer",
				zap.Uint16("bd_id", k.BdId), zap.Uint16("index", k.Index), zap.Error(derr))
			ok = false
			continue
		} else if derr != nil {
			// The slot is free (a concurrent delete, or a cleanup failure on
			// an already-empty slot): the sweep's goal for this index is met,
			// so it must not block the stale-group cleanup below.
			a.logger.Warn("sweep stale EVPN ES peer (slot already free)",
				zap.Uint16("bd_id", k.BdId), zap.Uint16("index", k.Index), zap.Error(derr))
		}
		a.logger.Info("swept EVPN ES peer left by a previous run",
			zap.Uint16("bd_id", k.BdId), zap.Uint16("index", k.Index))
		removed++
	}
	return removed, ok
}

// seedEVPNGroupIDs starts the segment group ids above every high-partition
// id the maps still hold.
func (a *Applier) seedEVPNGroupIDs() {
	groups, err := a.ecmp.ListEcmpGroups()
	if err != nil {
		a.logger.Error("list ecmp groups; EVPN id allocation may collide with surviving groups", zap.Error(err))
		return
	}
	for id := range groups {
		if id >= esGroupIDBase && id > a.evpn.nextGroupID {
			a.evpn.nextGroupID = id
		}
	}
}

// withdrawEVPNPerEVIAD takes a per-EVI Ethernet A-D path's contribution out of
// its segment's group. Caller holds evpnMu.
func (a *Applier) withdrawEVPNPerEVIAD(ak evpnEviADKey) {
	st, ok := a.evpn.eviAD[ak]
	if !ok {
		return
	}
	a.setEviAD(ak, nil)
	a.reconcileESKey(esDestKey{bdID: st.bdID, esi: ak.esi})
}

// setEviAD records st as what per-EVI A-D path ak contributes, or forgets ak
// when st is nil, and keeps eviADByES in line. Caller holds evpnMu.
func (a *Applier) setEviAD(ak evpnEviADKey, st *eviADState) {
	if old, ok := a.evpn.eviAD[ak]; ok {
		bds := a.evpn.eviADByES[ak.esi]
		delete(bds[old.bdID], ak)
		if len(bds[old.bdID]) == 0 {
			delete(bds, old.bdID)
		}
		if len(bds) == 0 {
			delete(a.evpn.eviADByES, ak.esi)
		}
		delete(a.evpn.eviAD, ak)
	}
	if st == nil {
		return
	}
	a.evpn.eviAD[ak] = *st
	bds := a.evpn.eviADByES[ak.esi]
	if bds == nil {
		bds = make(map[uint16]map[evpnEviADKey]struct{})
		a.evpn.eviADByES[ak.esi] = bds
	}
	if bds[st.bdID] == nil {
		bds[st.bdID] = make(map[evpnEviADKey]struct{})
	}
	bds[st.bdID][ak] = struct{}{}
}

// syncEVPNPerEVI tracks a path of a per-EVI Ethernet A-D route, the carrier of
// the aliasing SID (RFC 7432 §8.4), in bridge domain bdID; r is nil when the
// path is gone. Every path contributes the PE it names, as with the per-ES
// routes: preferring one would hide the PE of another when only that one is
// still attached. Caller holds evpnMu.
func (a *Applier) syncEVPNPerEVI(ak evpnEviADKey, r *bgp.EVPNRoute, bdID uint16, llgrStale bool) {
	if r == nil {
		a.withdrawEVPNPerEVIAD(ak)
		return
	}
	// The import surface can move an NLRI to another bridge domain (an RT
	// rebind replayed, or a re-advertisement under new RTs). That arrives
	// as an implicit replace with no withdraw for the old bd, so take the
	// contribution out of the old bd's group here.
	if old, known := a.evpn.eviAD[ak]; known && old.bdID != bdID {
		a.withdrawEVPNPerEVIAD(ak)
	}
	a.setEviAD(ak, &eviADState{bdID: bdID, pe: r.NextHop, sid: r.SRv6SID, reduced: isNextCSIDL2Route(r), llgrStale: llgrStale, rts: r.RTs})
	a.reconcileESKey(esDestKey{bdID: bdID, esi: r.ESI})
}

// aliasable reports whether m's PE is attached to a segment no per-ES route of
// which, from any PE, says Single-Active. One that does forbids aliasing the
// whole segment: in single-active mode only the DF forwards, so spreading flows
// over the PEs would black-hole those that reach a non-DF, and the MACs the
// Single-Active PE advertises must not be sent to a group of the others.
func (t *evpnTable) aliasable(m esMemberKey) bool {
	return t.esSingleActive[m.esi] == 0 && len(t.esAD[m]) > 0
}

// esADAllStale reports whether every per-ES A-D route attaching m is marked
// LLGR_STALE.
func (t *evpnTable) esADAllStale(m esMemberKey) bool {
	entries := t.esAD[m]
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !e.llgrStale {
			return false
		}
	}
	return true
}

// collectESMembers derives the aliasing member set for one {bd, ESI} from
// the route state: every PE with a per-EVI A-D for it that is attached by a
// per-ES A-D, unless a per-ES A-D of any PE says Single-Active, which leaves
// the set empty. Whenever at least one non-stale member PE is
// active, LLGR_STALE member PEs are excluded (RFC 9494 §4.4). Deterministically
// ordered and deduped by SID (two PEs advertising one anycast SID are one
// forwarding outcome), then capped at what the data plane programs -- the same
// reasoning as vpnDest.members.
func esMemberBetter(cand, cur esMember) bool {
	if cand.llgrStale != cur.llgrStale {
		return !cand.llgrStale
	}
	if cand.sid != cur.sid {
		return cand.sid < cur.sid
	}
	return cand.reduced && !cur.reduced
}

func compareESMembers(x, y esMember) int {
	if c := cmp.Compare(x.sid, y.sid); c != 0 {
		return c
	}
	if c := cmp.Compare(x.pe, y.pe); c != 0 {
		return c
	}
	if x.reduced == y.reduced {
		return 0
	}
	if x.reduced {
		return -1
	}
	return 1
}

func (a *Applier) collectESMembers(dk esDestKey) []esMember {
	if a.evpn.esSingleActive[dk.esi] > 0 {
		return nil // no member is aliasable (see aliasable)
	}
	// A PE can hold several per-EVI ADs for one {bd, ESI} (one per RD and
	// source); non-stale beats LLGR_STALE, then the lowest SID (and reduced
	// before classic on a tie) represents it deterministically.
	perPE := make(map[string]esMember)
	aliasable := make(map[string]bool)
	esStale := make(map[string]bool)
	for ak := range a.evpn.eviADByES[dk.esi][dk.bdID] {
		st := a.evpn.eviAD[ak]
		// Once per PE: it can have many routes of both kinds.
		ok, seen := aliasable[st.pe]
		if !seen {
			mk := esMemberKey{esi: ak.esi, pe: st.pe}
			ok = a.evpn.aliasable(mk)
			aliasable[st.pe] = ok
			if ok {
				esStale[st.pe] = a.evpn.esADAllStale(mk)
			}
		}
		if !ok {
			continue
		}
		if bdID, imported := a.matchEVPNBD(st.rts); !imported || bdID != dk.bdID {
			continue // its import was taken back since
		}
		cand := esMember{pe: st.pe, sid: st.sid, reduced: st.reduced, llgrStale: st.llgrStale || esStale[st.pe]}
		if cur, ok := perPE[st.pe]; !ok || esMemberBetter(cand, cur) {
			perPE[st.pe] = cand
		}
	}
	hasFresh := false
	for _, m := range perPE {
		if !m.llgrStale {
			hasFresh = true
			break
		}
	}
	out := make([]esMember, 0, len(perPE))
	for _, m := range perPE {
		if hasFresh && m.llgrStale {
			continue
		}
		out = append(out, m)
	}
	slices.SortFunc(out, compareESMembers)
	out = slices.CompactFunc(out, func(x, y esMember) bool { return x.sid == y.sid })
	if len(out) > bpf.EcmpMaxPaths {
		out = out[:bpf.EcmpMaxPaths]
	}
	return out
}

// reconcileESDestsForESI re-reconciles every bridge domain that has per-EVI
// state for the segment: a per-ES A-D arriving or leaving changes member
// eligibility in all of them. A failure is recorded by reconcileESKey.
func (a *Applier) reconcileESDestsForESI(esi [bpf.ESILen]byte) {
	// Also visit dests whose eviAD state is already gone: a dissolve that
	// had to stop halfway (sweep failure) survives with no per-EVI entry
	// left to find it, and this is its retry path. Both sets are taken
	// before the first reconcile, which may change either.
	bds := slices.Collect(maps.Keys(a.evpn.eviADByES[esi]))
	for bdID := range a.evpn.esDestsByES[esi] {
		if _, ok := a.evpn.eviADByES[esi][bdID]; !ok {
			bds = append(bds, bdID)
		}
	}
	for _, bdID := range bds {
		a.reconcileESKey(esDestKey{bdID: bdID, esi: esi})
	}
}

// esOutcome is how the reconcile of one segment, or the sync of one route,
// ended.
type esOutcome int

const (
	esDone    esOutcome = iota // in line with the member set, or not to be aliased
	esWaiting                  // waits for the source locator, whose arrival leads back here
	esFailed                   // a write or teardown failed
)

// reconcileESKey brings one {bd, ESI}'s programmed state in line with the
// derived member set (see reconcileESKeyOnce). It reports false when a
// write or teardown failed. A segment that failed or is waiting for the
// source locator stays in esPending for the next ReconcileTracked, and a
// failure is recorded for the retry. Segments that found no room and were
// waiting for what this reconcile released are reconciled after it, and a
// failure of theirs is reported as well. Caller holds evpnMu.
func (a *Applier) reconcileESKey(dk esDestKey) bool {
	ok := a.recordESOutcome(dk, a.reconcileESKeyOnce(dk))
	// A failure of a retried segment is reported here too: the tracked
	// pass counts only what its reconciles return.
	return a.retryStarvedESLocked() && ok
}

// recordESOutcome keeps a segment that failed or waits in esPending, and
// records a failure for the retry. A segment that leaves esPending ends its
// claim on the room it was to take again -- it took it, was refused, or left
// -- so the segments waiting for an index of its bridge domain or a table
// slot are tried again. Caller holds evpnMu.
func (a *Applier) recordESOutcome(dk esDestKey, outcome esOutcome) bool {
	switch outcome {
	case esFailed:
		a.evpn.esPending[dk] = struct{}{}
		a.evpn.writeFailed = true
		return false
	case esWaiting:
		a.evpn.esPending[dk] = struct{}{}
	default:
		if _, pending := a.evpn.esPending[dk]; pending {
			delete(a.evpn.esPending, dk)
			a.evpn.esStarved.released(dk.bdID, true, true)
		}
	}
	return true
}

// leaveESDestLocked takes down what a segment without members holds, and
// hands its ES peer index and table slot to the segments that found no room.
// A segment that unwound after a failed write, or dissolved for want of the
// source locator, keeps its claim instead: it takes the room again on its
// retry, and hands the claim on when it leaves esPending (recordESOutcome).
// A segment the table refused may have left an index of its bridge domain
// free behind the bound. Caller holds evpnMu.
func (a *Applier) leaveESDestLocked(dk esDestKey, d *esDest) esOutcome {
	s := &a.evpn.esStarved
	_, tableRefused := s.table[dk]
	s.forget(dk)
	if d == nil {
		// A pending segment hands on its claim when it leaves esPending
		// (recordESOutcome).
		if tableRefused {
			s.released(dk.bdID, true, false)
		}
		return esDone
	}
	retained := d.retainedPeer
	if !a.dissolveESDest(dk, d) {
		return esFailed
	}
	// A dest that adopted the earlier run's ES peer leaves it in the map for
	// the restart sweep, whose replay hands that index out.
	s.released(dk.bdID, !retained, true)
	return esDone
}

// reconcileESKeyOnce does the work of reconcileESKey: group, ES peer, and
// -- on formation -- the FDB pointers of the MACs already learned on the
// segment. Caller holds evpnMu.
func (a *Applier) reconcileESKeyOnce(dk esDestKey) esOutcome {
	members := a.collectESMembers(dk)
	d := a.evpn.esDests[dk]
	if len(members) == 0 {
		return a.leaveESDestLocked(dk, d)
	}
	src, outcome, ok := a.resolveESEncapSource(dk, d)
	if !ok {
		return outcome
	}
	if d == nil {
		if d, outcome = a.allocESDest(dk); d == nil {
			return outcome
		}
	}

	fingerprint := esFingerprint(members, src)
	if d.active && slices.Equal(fingerprint, d.installed) {
		return esDone
	}

	paths, ok := a.buildESGroupPaths(dk, src, members)
	if !ok {
		return a.unwindFailedESDest(dk, d)
	}
	if err := a.ecmp.PutEcmpGroup(d.groupID, paths, a.esGroupOwner()); err != nil {
		a.logger.Error("install EVPN aliasing group",
			zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID), zap.Error(err))
		return a.unwindFailedESDest(dk, d)
	}
	d.programmed = true
	// The group's entries carry src from here on, whatever the rest of
	// this reconcile manages.
	d.src, d.hasSrc = src, true
	// Register as soon as the group is written, mirroring the VPN side:
	// PutEcmpGroup reset the liveness bitmap, and carrying the per-target
	// down-states back in must not wait for the rest of the reconcile.
	dsts := make([]string, len(members))
	for i, m := range members {
		dsts[i] = m.pe
	}
	a.prober.Register(d.groupID, a.probeTargets(paths, dsts))

	// The ES peer mirrors the first member so the group-unresolvable
	// fallback forwards the way the first path would (same shape as the VPN
	// trigger entries). It is parked above the flood range and marked
	// flood-excluded, so BUM replication never sees it.
	trigger, err := buildL2HeadendEntryFrom(src, members[0].sid, dk.bdID, true, members[0].reduced)
	if err != nil {
		a.logger.Error("build EVPN ES peer entry",
			zap.Uint16("bd_id", dk.bdID), zap.Error(err))
		return a.unwindFailedESDest(dk, d)
	}
	trigger.GroupId = d.groupID
	var noRemoteSrc [bpf.IPv6AddrLen]byte
	if err := a.fdbBd.CreateBdPeerOwned(dk.bdID, d.peerIdx, trigger, dk.esi, noRemoteSrc, false, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
		a.logger.Error("install EVPN ES peer",
			zap.Uint16("bd_id", dk.bdID), zap.Uint16("index", d.peerIdx), zap.Error(err))
		return a.unwindFailedESDest(dk, d)
	}
	if d.retainedPeer {
		a.commitRetainedESPeerLocked(dk)
		d.retainedPeer = false
		d.retainedOldGroupID = 0
	}
	d.installed = fingerprint
	if !d.active || d.needRepoint {
		d.active = true
		// A MAC whose repoint failed still forwards through its per-PE
		// peer, so nothing is broken -- but remember the debt and clear
		// the fingerprint, so the tracked pass re-runs the repoint instead
		// of early-returning on an unchanged member set.
		d.needRepoint = !a.pointSegmentMacs(dk)
		if d.needRepoint {
			d.installed = nil
			return esFailed
		}
		a.adoptDepartedMacs(dk.esi)
	}
	a.logger.Info("EVPN segment aliased",
		zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID),
		zap.Int("members", len(members)))
	return esDone
}

// adoptDepartedMacs installs, over the group that just formed, the MACs of the
// segment whose own PE withdrew its attachment and whose RT2s are still there.
// They are the MACs the group would have kept, had it formed before the mass
// withdraw. Return the number of attachments examined before deduplication.
func (a *Applier) adoptDepartedMacs(esi [bpf.ESILen]byte) int {
	routes := map[evpnRouteKey]struct{}{}
	visited := 0
	for pe := range a.evpn.esBacked[esi] {
		visited++
		// A single NLRI can have paths over several departed PEs.
		for k := range a.evpn.rt2ByES[esMemberKey{esi: esi, pe: pe}] {
			routes[k] = struct{}{}
		}
	}
	for _, k := range sortedRouteKeys(routes) {
		a.syncEVPNRoute(k)
	}
	return visited
}

// resolveESEncapSource picks one encap source for the whole ES write, falling
// back to the existing dest's source or dissolving/waiting when the locator is
// unavailable.
func (a *Applier) resolveESEncapSource(dk esDestKey, d *esDest) ([bpf.IPv6AddrLen]byte, esOutcome, bool) {
	// One source for the whole write, recorded in the fingerprint, so a
	// source locator registered again under another prefix rewrites the
	// group and its ES peer, and an unchanged one writes nothing.
	src, err := a.encapSource()
	if err == nil {
		return src, esDone, true
	}
	switch {
	case d != nil && d.hasSrc:
		// A membership change is never deferred: without the source locator
		// the group is rewritten with the source its entries already carry, so
		// a member that left is out of it now.
		return d.src, esDone, true
	case d != nil && d.programmed:
		// Programmed state whose source is unknown: unwind to per-PE
		// forwarding, which carries its own sources.
		if !a.dissolveESDest(dk, d) {
			return [bpf.IPv6AddrLen]byte{}, esFailed, false
		}
		return [bpf.IPv6AddrLen]byte{}, esWaiting, false
	default:
		// Never formed: the segment stays on per-PE forwarding until the
		// locator is registered.
		return [bpf.IPv6AddrLen]byte{}, esWaiting, false
	}
}

// allocESDest reserves an ES peer index, a segment table slot and a group id
// for dk. A segment that finds no room -- the bridge domain's ES peer range or
// the segment table is full -- is recorded (esStarvation), logged once and
// reported done: it forwards per PE, and a segment that leaves and frees an
// index or a slot reconciles it again (retryStarvedESLocked). Until then a
// further route of the segment does not look again, except in a replay, in
// that retry or while the segment is pending (a failure keeps the record, so
// a later refusal is not logged again). The range is looked at first, so a
// segment refused by the table bound has an index waiting for it. A failure
// to read bd_peer_map or to get a group id is a failure, which the tracked
// pass retries. Caller holds evpnMu.
func (a *Applier) allocESDest(dk esDestKey) (*esDest, esOutcome) {
	s := &a.evpn.esStarved
	if _, pending := a.evpn.esPending[dk]; s.starved(dk) && !pending && !s.isRetried(dk) && !a.replaying.Load() {
		return nil, esDone
	}
	rp, retained := a.peekRetainedESPeerLocked(dk)
	idx := rp.index
	if !retained {
		var listed bool
		if idx, listed = a.freeESPeerIndex(dk.bdID); !listed {
			return nil, esFailed
		}
		if idx >= bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd {
			if s.starveRange(dk) {
				a.logger.Error("EVPN ES peer range full in bridge domain; not aliasing until an index is released",
					zap.Uint16("bd_id", dk.bdID), zap.Int("max", bpf.MaxEsPeersPerBd))
			}
			return nil, esDone
		}
	}
	if len(a.evpn.esDests) >= maxTrackedESDest {
		if s.starveTable(dk) {
			a.logger.Warn("EVPN segment table full; not aliasing until a segment is released",
				zap.Uint16("bd_id", dk.bdID), zap.Int("max", maxTrackedESDest))
		}
		return nil, esDone
	}
	id, err := a.evpn.allocESGroupID()
	if err != nil {
		a.logger.Error("allocate EVPN ecmp group id", zap.Error(err))
		return nil, esFailed
	}
	tookWaiting := s.starved(dk) && !s.isRetried(dk)
	s.forget(dk)
	if tookWaiting {
		// A waiting segment took room outside the retry, as its tracked
		// pass or a replay does: more may be free than it took, so the
		// next waiting segment gets its turn.
		s.released(dk.bdID, true, true)
	}
	d := &esDest{groupID: id, peerIdx: idx}
	if retained {
		d.retainedPeer, d.retainedOldGroupID = true, rp.groupID
	}
	a.setESDest(dk, d)
	return d, esDone
}

// setESDest records d as the dest of dk, or forgets dk's when d is nil, and
// keeps esDestsByES in line. Caller holds evpnMu.
func (a *Applier) setESDest(dk esDestKey, d *esDest) {
	if d != nil {
		a.evpn.esDests[dk] = d
		bds := a.evpn.esDestsByES[dk.esi]
		if bds == nil {
			bds = make(map[uint16]struct{})
			a.evpn.esDestsByES[dk.esi] = bds
		}
		bds[dk.bdID] = struct{}{}
		return
	}
	delete(a.evpn.esDests, dk)
	bds := a.evpn.esDestsByES[dk.esi]
	delete(bds, dk.bdID)
	if len(bds) == 0 {
		delete(a.evpn.esDestsByES, dk.esi)
	}
}

func esFingerprint(members []esMember, src [bpf.IPv6AddrLen]byte) []string {
	fingerprint := make([]string, len(members), len(members)+1)
	for i, m := range members {
		// The PE is part of it: with an anycast SID the surviving member's
		// probe destination changes even when the SID does not.
		token := m.sid + ">" + m.pe
		if m.reduced {
			token += ":red"
		}
		fingerprint[i] = token
	}
	return append(fingerprint, "src="+netip.AddrFrom16(src).String())
}

func (a *Applier) buildESGroupPaths(dk esDestKey, src [bpf.IPv6AddrLen]byte, members []esMember) ([]bpf.EcmpPath, bool) {
	paths := make([]bpf.EcmpPath, 0, len(members))
	for _, m := range members {
		entry, err := buildL2HeadendEntryFrom(src, m.sid, dk.bdID, true, m.reduced)
		if err != nil {
			a.logger.Error("build EVPN aliasing member",
				zap.Uint16("bd_id", dk.bdID), zap.String("sid", m.sid), zap.Error(err))
			return nil, false
		}
		// Equal weights, like the VPN groups: BGP has no notion of relative
		// capacity between the PEs.
		paths = append(paths, bpf.EcmpPath{Entry: entry, Weight: 1})
	}
	return paths, true
}

// unwindFailedESDest unwinds a half-done reconcile back to per-PE forwarding.
// The programmed state cannot be trusted after a failed write -- a failed
// CreateBdPeer even removes the forward entry as its own rollback, so an FDB
// entry left aimed at the ES peer might point at nothing. When the teardown
// completes the dest is dropped and rebuilt from scratch by the next event;
// while any of its state resists removal the dest -- and its group id -- stay
// reserved (fingerprint cleared), so nothing else can be handed its index or
// id in the meantime.
func (a *Applier) unwindFailedESDest(dk esDestKey, d *esDest) esOutcome {
	d.active = false
	// The registration describes the member layout this reconcile just tried
	// to replace; against whatever half-written state remains, its bitmap
	// would mask the wrong members. Drop to fail-open first, whatever else the
	// teardown manages.
	a.prober.Unregister(d.groupID)
	if !a.teardownESDest(dk, d) {
		d.installed = nil
		a.logger.Error("EVPN aliasing unwind incomplete; keeping dest for rebuild",
			zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID))
		return esFailed
	}
	a.prober.Unregister(d.groupID)
	a.releaseESDestLocked(dk, d)
	return esFailed
}

// dissolveESDest tears one {bd, ESI} back down to per-PE forwarding: the
// segment's MACs get their terminal state (see sweepSegmentMacs), then the
// ES peer and the group go. While anything resists removal the dest -- and
// its group id -- stay reserved, so a later event retries the dissolve
// (reconcileESDestsForESI visits leftover dests exactly for this, and
// ReconcileTracked through esPending). It reports false when the dest had
// to be kept. Caller holds evpnMu.
func (a *Applier) dissolveESDest(dk esDestKey, d *esDest) bool {
	// Deactivate before the sweep: withdrawEVPNMac's survivor hand-off
	// re-installs shared FDB entries through fdbTargetIndex, which must
	// already resolve to the per-PE peers, not the ES peer being removed.
	d.active = false
	if !a.teardownESDest(dk, d) {
		d.installed = nil
		a.logger.Error("EVPN segment dissolve incomplete; keeping dest for retry",
			zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID))
		return false
	}
	a.prober.Unregister(d.groupID)
	a.releaseESDestLocked(dk, d)
	a.logger.Info("EVPN segment aliasing dissolved",
		zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID))
	return true
}

// teardownESDest removes whatever programmed state the dest still holds:
// the segment's MACs are swept off the ES peer, then the peer (if it still
// exists -- a failed CreateBdPeer rolls its own entry away) and the group
// go. Returns false when something could not be removed; the caller must
// then keep the dest so its index and group id stay reserved and a later
// call can finish the job. Caller holds evpnMu and has cleared d.active.
func (a *Applier) teardownESDest(dk esDestKey, d *esDest) bool {
	if !d.programmed {
		return true
	}
	if !a.sweepSegmentMacs(dk) {
		// Some FDB entry still aims at the ES peer; removing the peer now
		// would cut it over to nothing.
		return false
	}
	if !d.retainedPeer && !a.removeRetainedFDBBehindLocked(dk.bdID, d.peerIdx) {
		// So does an FDB entry of the earlier run, when the segment took
		// its peer over from it.
		return false
	}
	if !d.retainedPeer {
		// DeleteBdPeer itself reports whether the entry existed, so no
		// pre-check listing is needed: an already-free slot (a failed
		// CreateBdPeer rolled its own entry away) is not a teardown failure.
		if existed, err := a.fdbBd.DeleteBdPeerOwned(dk.bdID, d.peerIdx, bpf.OwnerBGPEVPN(a.localASN)); err != nil && existed {
			a.logger.Error("delete EVPN ES peer",
				zap.Uint16("bd_id", dk.bdID), zap.Uint16("index", d.peerIdx), zap.Error(err))
			return false
		} else if err != nil {
			a.logger.Warn("delete EVPN ES peer (slot already free)",
				zap.Uint16("bd_id", dk.bdID), zap.Uint16("index", d.peerIdx), zap.Error(err))
		}
		// No reverse entry points at a segment's peer, so the data plane
		// learned no MAC behind it.
	}
	if err := a.ecmp.DeleteEcmpGroup(d.groupID, a.esGroupOwner()); err != nil {
		a.logger.Error("delete EVPN aliasing group",
			zap.Uint32("group_id", d.groupID), zap.Error(err))
		return false
	}
	d.programmed = false
	return true
}

// pointSegmentMacs writes the FDB entry of every MAC that was installed from a
// route on {bd, ESI} again, towards where that route's MACs go now
// (fdbTargetIndex): the ES peer once the segment is aliased, so MACs that
// arrived before the A-D routes join the group, and the advertising PE's own
// bd_peer once it is not. An entry installed from a route outside the segment
// does not depend on it and is left alone. Reports whether every write landed.
func (a *Applier) pointSegmentMacs(dk esDestKey) bool {
	ok := true
	for _, fk := range a.segmentMacs(dk) {
		st := a.evpn.fdb[fk]
		if a.evpn.fdbFrom[st.dpKey()] != fk || a.departing(st) {
			continue // not from here, or still to be removed: not towards a PE that left
		}
		idx, resolvable := a.fdbTargetIndex(st)
		if !resolvable {
			// The per-PE peer should exist for as long as the fdb ledger
			// holds the MAC; a miss means the ledgers disagree.
			a.logger.Error("EVPN MAC has no per-PE peer to fall back to",
				zap.String("mac", st.mac.String()))
			ok = false
			continue
		}
		if err := a.writeEVPNFdb(fk, st, idx); err != nil {
			a.logger.Error("repoint EVPN MAC of a segment",
				zap.String("mac", st.mac.String()), zap.Error(err))
			ok = false
		}
	}
	return ok
}

// sweepSegmentMacs hands every learned MAC on a dissolving {bd, ESI} its
// terminal state. A MAC the group only kept for a PE that withdrew its
// attachment is withdrawn, or moves to a path over another PE: pointing it back
// at the departed PE would re-create the blackhole the mass withdraw removed.
// Every other MAC falls back to its advertising PE's own bd_peer. Reports
// whether every MAC reached its terminal state -- a false return means some FDB
// entry still aims at the ES peer.
func (a *Applier) sweepSegmentMacs(dk esDestKey) bool {
	ok := true
	for _, fk := range a.segmentMacs(dk) {
		if a.syncEVPNRoute(fk.route()) != esFailed {
			continue
		}
		if _, held := a.evpn.fdb[fk]; held {
			// A map write failed; the entry may still point at the ES peer.
			ok = false
		}
	}
	return a.pointSegmentMacs(dk) && ok
}

// freeESPeerIndex picks the lowest ES-range bd_peer index that neither the
// real map nor the dest ledger holds for this bridge domain. The ledger
// matters because a dest kept for a rebuild after a failed reconcile may
// reserve an index whose map entry was rolled away -- a pure map scan would
// hand that slot to a second segment. It reports false when the map cannot
// be listed.
func (a *Applier) freeESPeerIndex(bdID uint16) (uint16, bool) {
	used := make(map[uint16]struct{})
	for k, d := range a.evpn.esDests {
		if k.bdID == bdID {
			used[d.peerIdx] = struct{}{}
		}
	}
	peers, err := a.fdbBd.ListBdPeers()
	if err != nil {
		// Fail closed: a map-only scan cannot see a ledgered index whose
		// map entry was rolled away, and handing that slot out would let
		// two segments overwrite each other's ES peer on retry.
		a.logger.Error("list bd_peers for ES index allocation; deferring aliasing", zap.Error(err))
		return 0, false
	}
	for k := range peers {
		if k.BdId == bdID {
			used[k.Index] = struct{}{}
		}
	}
	for i := uint16(bpf.EsPeerIndexBase); i < bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd; i++ {
		if _, taken := used[i]; !taken {
			return i, true
		}
	}
	return bpf.EsPeerIndexBase + bpf.MaxEsPeersPerBd, true
}

// survivingContrib picks the contribution that takes over the shared {bd, MAC}
// FDB entry mk when contribution gone withdraws: of those a path still asks
// for, the one with the latest place.
func (a *Applier) survivingContrib(mk macDPKey, gone evpnFdbKey) (evpnFdbKey, evpnFdbState, bool) {
	return a.otherContrib(mk, gone, gone)
}

// Skip the incumbent when choosing a challenger. A withdrawing route
// must also be left out of the set that determines the tie breaker.
func (a *Applier) otherContrib(mk macDPKey, skip, gone evpnFdbKey) (evpnFdbKey, evpnFdbState, bool) {
	var best evpnFdbKey
	found := false
	mixed := a.evpn.mixedSegments(mk, gone)
	for fk := range a.evpn.macContribs[mk] {
		if fk != skip && (!found || a.evpn.preferMAC(fk, a.evpn.fdb[fk], best, a.evpn.fdb[best], mk.bdID, mixed)) && a.backed(fk) {
			best, found = fk, true
		}
	}
	return best, a.evpn.fdb[best], found
}

// fdbTargetIndex resolves where a contribution's FDB entry should point: the
// segment's ES peer when its {bd, ESI} is aliased, else the advertising PE's
// own bd_peer.
func (a *Applier) fdbTargetIndex(st evpnFdbState) (uint16, bool) {
	if d := a.evpn.esDests[esDestKey{bdID: st.bdID, esi: st.esi}]; d != nil && d.active {
		return d.peerIdx, true
	}
	ps, ok := a.evpn.peers[st.peer]
	if !ok {
		return 0, false
	}
	return ps.index, true
}

// segmentMacs lists the fdb-ledger MACs learned on {bd, ESI}, across all the
// PEs that taught them, in a fixed order. It is a copy: what the callers do with a MAC can add
// and remove others in the index.
func (a *Applier) segmentMacs(dk esDestKey) []evpnFdbKey {
	var out []evpnFdbKey
	for fk := range a.evpn.macsByES[dk] {
		if _, ok := a.evpn.fdb[fk]; ok {
			out = append(out, fk)
		}
	}
	slices.SortFunc(out, func(x, y evpnFdbKey) int {
		return cmp.Or(cmp.Compare(x.rd, y.rd), cmp.Compare(x.etag, y.etag), cmp.Compare(x.mac, y.mac), cmp.Compare(x.ip, y.ip))
	})
	return out
}
