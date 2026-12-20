package apply

import (
	"cmp"
	"fmt"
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
	maxTrackedESDest = 1024
)

// esGroupIDBase partitions the ecmp group id space: EVPN segment groups
// allocate at and above it, the VPN prefix table allocates below it, and the
// two never have to share an allocator (they run on differently-locked
// paths; see vpnGroupTable's no-lock comment vs evpnMu).
const esGroupIDBase uint32 = 0x80000000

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
}

// esNLRIKey is the stable identity of a per-ES Ethernet A-D NLRI
// ({RD, ESI}; the Ethernet Tag is fixed at MAX-ET).
type esNLRIKey struct {
	rd  string
	esi [bpf.ESILen]byte
}

// evpnEviADKey is the stable identity of a per-EVI Ethernet A-D NLRI
// ({RD, ESI, EthernetTag}), the reverse index a withdrawal -- which may
// carry no route targets -- recovers the bridge domain from.
type evpnEviADKey struct {
	rd   string
	esi  [bpf.ESILen]byte
	etag uint32
}

// eviADState records what one per-EVI A-D advertisement contributed.
type eviADState struct {
	bdID uint16
	pe   string
	sid  string
}

// macDPKey is the data-plane identity of an FDB entry: {bd, MAC}. Several
// RT2s (one per advertising PE, each under its own RD) can share it.
type macDPKey struct {
	bdID uint16
	mac  string
}

// esMember is one PE's aliasing contribution after eligibility filtering.
type esMember struct {
	pe  string
	sid string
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
		if err := a.fdbBd.DeleteFdbOwned(k.BdId, net.HardwareAddr(k.Mac[:]), bpf.OwnerBGPEVPN(a.localASN)); err != nil {
			a.logger.Error("sweep learned MAC of a removed EVPN peer",
				zap.Uint16("bd_id", k.BdId), zap.Uint16("index", e.PeerIndex), zap.Error(err))
			ok = false
			continue
		}
		removed++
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

// applyEVPNPerESAD tracks a per-ES Ethernet A-D route. An advertisement
// declares the PE's attachment (and, through the ESI Label extended
// community, whether the segment may be aliased); a withdrawal is the mass
// withdraw of RFC 7432 §8.2.
//
// On withdrawal the segment's groups shrink first, so a MAC whose bridge
// domain still has a live aliasing group stays where it is -- forwarding
// converges onto the surviving PEs at group level, and the withdrawn PE's
// RT2 ledger entries drain as their own withdrawals arrive. Only a MAC with
// no surviving group left to cover it is torn down here, one route instead
// of thousands. Caller holds evpnMu.
func (a *Applier) applyEVPNPerESAD(r *bgp.EVPNRoute, withdraw bool) {
	var zeroESI [bpf.ESILen]byte
	if r.ESI == zeroESI {
		return
	}
	nk := esNLRIKey{rd: r.RD, esi: r.ESI}

	if withdraw {
		// A withdrawal arrives as MP_UNREACH: just the NLRI, no next hop
		// attribute. The PE it names is resolved through the NLRI ledger the
		// advertisement filled -- the same reverse-index shape the per-EVI
		// withdraw path uses -- with the event's next hop (a synthetic local
		// withdraw, say) taking precedence when present.
		pe := r.NextHop
		if pe == "" {
			pe = a.evpn.esADByNLRI[nk]
		}
		if pe == "" {
			// An NLRI this process never saw advertised: there is no way to
			// say whose contribution it was, and guessing would tear down
			// state that is still backed.
			return
		}
		delete(a.evpn.esADByNLRI, nk)
		a.dropESContribution(esMemberKey{esi: r.ESI, pe: pe})
		return
	}

	if r.NextHop == "" {
		// An advertisement without a next hop names no PE; without one we
		// cannot say whose contribution this is.
		return
	}
	k := esMemberKey{esi: r.ESI, pe: r.NextHop}

	// A re-advertisement of the same NLRI under a new next hop is an
	// implicit replace of the old PE's contribution -- the NLRI identity
	// carries no PE, so no withdrawal will ever name it.
	if oldPE, known := a.evpn.esADByNLRI[nk]; known && oldPE != r.NextHop {
		a.dropESContribution(esMemberKey{esi: r.ESI, pe: oldPE})
	}

	if _, known := a.evpn.esAD[k]; !known && len(a.evpn.esAD) >= maxTrackedESADs {
		a.logger.Warn("EVPN per-ES A-D table full; ignoring route",
			zap.String("pe", r.NextHop), zap.Int("max", maxTrackedESADs))
		return
	}
	// The NLRI ledger has its own bound: the aggregated esAD count above
	// does not grow when one {ESI, PE} is re-advertised under ever-new RDs,
	// but this ledger would.
	if _, known := a.evpn.esADByNLRI[nk]; !known && len(a.evpn.esADByNLRI) >= maxTrackedESADs {
		a.logger.Warn("EVPN per-ES A-D NLRI ledger full; ignoring route",
			zap.String("rd", r.RD), zap.Int("max", maxTrackedESADs))
		return
	}
	a.evpn.esADByNLRI[nk] = r.NextHop
	a.evpn.esAD[k] = r.SingleActive
	delete(a.evpn.esWithdrawn, k) // the segment is back on this PE
	a.reconcileESDestsForESI(r.ESI)
}

// dropESContribution runs the per-ES withdrawal semantics for one {ESI, PE}:
// the segment's groups shrink first, uncovered MACs are mass-withdrawn, and
// covered ones are marked for the sweep a later dissolve finishes.
func (a *Applier) dropESContribution(k esMemberKey) {
	delete(a.evpn.esAD, k)
	a.reconcileESDestsForESI(k.esi)
	a.massWithdrawUncovered(k)
	if len(a.evpn.macsByES[k]) > 0 {
		a.evpn.esWithdrawn[k] = struct{}{}
	}
}

// massWithdrawUncovered withdraws every MAC the departed PE taught on the
// segment whose bridge domain has no live aliasing group left to cover it.
func (a *Applier) massWithdrawUncovered(k esMemberKey) {
	macs := a.evpn.macsByES[k]
	if len(macs) == 0 {
		return
	}
	// withdrawEVPNMac deletes from this very map through unindexMACByES,
	// which Go permits during a range: an entry removed before it is reached
	// is simply not produced. A segment can hold thousands of MACs, so
	// copying the keys first would add an allocation proportional to the
	// convergence event for no benefit.
	n := 0
	for fk := range macs {
		st, ok := a.evpn.fdb[fk]
		if !ok {
			continue
		}
		// installed != nil: the group write is known good. A dest whose
		// last reconcile failed (installed cleared) may still list the
		// withdrawn PE, so it does not count as coverage -- tearing the
		// MAC down converges at MAC level, the pre-aliasing behavior.
		if d := a.evpn.esDests[esDestKey{bdID: st.bdID, esi: st.esi}]; d != nil && d.active && d.installed != nil {
			continue // the surviving PEs' group still forwards this MAC
		}
		a.withdrawEVPNMac(fk, st)
		n++
	}
	a.logger.Info("EVPN mass withdraw", zap.String("pe", k.pe), zap.Int("macs", n))
}

// applyEVPNPerEVIAD tracks a per-EVI Ethernet A-D route, the carrier of the
// aliasing SID (RFC 7432 §8.4). Caller holds evpnMu.
func (a *Applier) applyEVPNPerEVIAD(r *bgp.EVPNRoute, withdraw bool) {
	ak := evpnEviADKey{rd: r.RD, esi: r.ESI, etag: r.EthernetTag}

	if withdraw {
		// The bridge domain comes from the reverse index: a withdrawal may
		// carry no route targets. An unknown withdraw is a no-op.
		st, ok := a.evpn.eviAD[ak]
		if !ok {
			return
		}
		delete(a.evpn.eviAD, ak)
		a.reconcileESKey(esDestKey{bdID: st.bdID, esi: ak.esi})
		return
	}

	// dropTracked fails closed for an unusable re-advertisement of a
	// tracked NLRI: it is an implicit replace of the old path, so keeping
	// the old contribution would leave the PE in a group its route no
	// longer backs.
	dropTracked := func() {
		if old, known := a.evpn.eviAD[ak]; known {
			delete(a.evpn.eviAD, ak)
			a.reconcileESKey(esDestKey{bdID: old.bdID, esi: ak.esi})
		}
	}

	var zeroESI [bpf.ESILen]byte
	if r.ESI == zeroESI || r.NextHop == "" {
		dropTracked()
		a.logger.Warn("EVPN per-EVI A-D without ESI or next hop; skipping",
			zap.String("rd", r.RD))
		return
	}
	bdID, ok := a.matchEVPNBD(r.RTs)
	if !ok {
		dropTracked()
		a.logger.Warn("EVPN per-EVI A-D matches no bridge-domain binding; dropping",
			zap.String("rd", r.RD), zap.Strings("rts", r.RTs))
		return
	}
	if !isUsableSRv6SID(r.SRv6SID) {
		dropTracked()
		a.logger.Warn("EVPN per-EVI A-D SID is not a usable IPv6 SID; skipping",
			zap.String("rd", r.RD), zap.String("sid", r.SRv6SID))
		return
	}
	// The import surface can move an NLRI to another bridge domain (an RT
	// rebind replayed, or a re-advertisement under new RTs). That arrives
	// as an implicit replace with no withdraw for the old bd, so take the
	// contribution out of the old bd's group here.
	if old, known := a.evpn.eviAD[ak]; known && old.bdID != bdID {
		delete(a.evpn.eviAD, ak)
		a.reconcileESKey(esDestKey{bdID: old.bdID, esi: r.ESI})
	}
	if _, known := a.evpn.eviAD[ak]; !known && len(a.evpn.eviAD) >= maxTrackedEviADs {
		a.logger.Warn("EVPN per-EVI A-D table full; ignoring route",
			zap.String("rd", r.RD), zap.Int("max", maxTrackedEviADs))
		return
	}
	a.evpn.eviAD[ak] = eviADState{bdID: bdID, pe: r.NextHop, sid: r.SRv6SID}
	a.reconcileESKey(esDestKey{bdID: bdID, esi: r.ESI})
}

// collectESMembers derives the aliasing member set for one {bd, ESI} from
// the route state: every PE with a per-EVI A-D for it whose per-ES A-D
// declares the segment all-active. Deterministically ordered and deduped by
// SID (two PEs advertising one anycast SID are one forwarding outcome), then
// capped at what the data plane programs -- the same reasoning as
// vpnDest.members.
func (a *Applier) collectESMembers(dk esDestKey) []esMember {
	// A PE can hold several per-EVI ADs for one {bd, ESI} (one per RD); the
	// lowest SID represents it, deterministically.
	perPE := make(map[string]string)
	for ak, st := range a.evpn.eviAD {
		if ak.esi != dk.esi || st.bdID != dk.bdID {
			continue
		}
		single, attached := a.evpn.esAD[esMemberKey{esi: ak.esi, pe: st.pe}]
		if !attached || single {
			continue
		}
		if cur, ok := perPE[st.pe]; !ok || st.sid < cur {
			perPE[st.pe] = st.sid
		}
	}
	out := make([]esMember, 0, len(perPE))
	for pe, sid := range perPE {
		out = append(out, esMember{pe: pe, sid: sid})
	}
	slices.SortFunc(out, func(x, y esMember) int {
		if c := cmp.Compare(x.sid, y.sid); c != 0 {
			return c
		}
		return cmp.Compare(x.pe, y.pe)
	})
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
	seen := make(map[uint16]struct{})
	for ak, st := range a.evpn.eviAD {
		if ak.esi != esi {
			continue
		}
		if _, dup := seen[st.bdID]; dup {
			continue
		}
		seen[st.bdID] = struct{}{}
		a.reconcileESKey(esDestKey{bdID: st.bdID, esi: esi})
	}
	// Also visit dests whose eviAD state is already gone: a dissolve that
	// had to stop halfway (sweep failure) survives with no per-EVI entry
	// left to find it, and this is its retry path.
	for dk := range a.evpn.esDests {
		if dk.esi != esi {
			continue
		}
		if _, dup := seen[dk.bdID]; dup {
			continue
		}
		seen[dk.bdID] = struct{}{}
		a.reconcileESKey(dk)
	}
}

// esOutcome is how one segment reconcile ended.
type esOutcome int

const (
	esDone    esOutcome = iota // in line with the member set, or not to be aliased
	esWaiting                  // cannot be formed until the source locator is registered
	esFailed                   // a write or teardown failed
)

// reconcileESKey brings one {bd, ESI}'s programmed state in line with the
// derived member set (see reconcileESKeyOnce). It reports false when a
// write or teardown failed. A segment that failed or is waiting for the
// source locator stays in esPending for the next ReconcileTracked, and a
// failure is recorded for the retry. Caller holds evpnMu.
func (a *Applier) reconcileESKey(dk esDestKey) bool {
	switch a.reconcileESKeyOnce(dk) {
	case esFailed:
		a.evpn.esPending[dk] = struct{}{}
		a.evpn.writeFailed = true
		return false
	case esWaiting:
		a.evpn.esPending[dk] = struct{}{}
	default:
		delete(a.evpn.esPending, dk)
	}
	return true
}

// reconcileESKeyOnce does the work of reconcileESKey: group, ES peer, and
// -- on formation -- the FDB pointers of the MACs already learned on the
// segment. Caller holds evpnMu.
func (a *Applier) reconcileESKeyOnce(dk esDestKey) esOutcome {
	members := a.collectESMembers(dk)
	d := a.evpn.esDests[dk]
	if len(members) == 0 {
		if d != nil && !a.dissolveESDest(dk, d) {
			return esFailed
		}
		return esDone
	}
	src, outcome, ok := a.resolveESEncapSource(dk, d)
	if !ok {
		return outcome
	}
	if d == nil {
		var allocated bool
		d, allocated = a.allocESDest(dk)
		if !allocated {
			return esDone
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
	trigger, err := buildL2HeadendEntryFrom(src, members[0].sid, dk.bdID, true)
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
	d.installed = fingerprint
	if !d.active || d.needRepoint {
		d.active = true
		// A MAC whose repoint failed still forwards through its per-PE
		// peer, so nothing is broken -- but remember the debt and clear
		// the fingerprint, so the next event for this key re-runs the
		// repoint instead of early-returning on an unchanged member set.
		d.needRepoint = !a.repointSegmentMacs(dk, d.peerIdx)
		if d.needRepoint {
			d.installed = nil
		}
	}
	a.logger.Info("EVPN segment aliased",
		zap.Uint16("bd_id", dk.bdID), zap.Uint32("group_id", d.groupID),
		zap.Int("members", len(members)))
	return esDone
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

func (a *Applier) allocESDest(dk esDestKey) (*esDest, bool) {
	if len(a.evpn.esDests) >= maxTrackedESDest {
		a.logger.Warn("EVPN segment table full; not aliasing",
			zap.Uint16("bd_id", dk.bdID), zap.Int("max", maxTrackedESDest))
		return nil, false
	}
	id, err := a.evpn.allocESGroupID()
	if err != nil {
		a.logger.Error("allocate EVPN ecmp group id", zap.Error(err))
		return nil, false
	}
	idx := a.freeESPeerIndex(dk.bdID)
	if idx >= bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd {
		a.logger.Error("EVPN ES peer range full in bridge domain; not aliasing",
			zap.Uint16("bd_id", dk.bdID))
		a.evpn.freeGroupIDs = append(a.evpn.freeGroupIDs, id)
		return nil, false
	}
	d := &esDest{groupID: id, peerIdx: idx}
	a.evpn.esDests[dk] = d
	return d, true
}

func esFingerprint(members []esMember, src [bpf.IPv6AddrLen]byte) []string {
	fingerprint := make([]string, len(members), len(members)+1)
	for i, m := range members {
		// The PE is part of it: with an anycast SID the surviving member's
		// probe destination changes even when the SID does not.
		fingerprint[i] = m.sid + ">" + m.pe
	}
	return append(fingerprint, "src="+netip.AddrFrom16(src).String())
}

func (a *Applier) buildESGroupPaths(dk esDestKey, src [bpf.IPv6AddrLen]byte, members []esMember) ([]bpf.EcmpPath, bool) {
	paths := make([]bpf.EcmpPath, 0, len(members))
	for _, m := range members {
		entry, err := buildL2HeadendEntryFrom(src, m.sid, dk.bdID, true)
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
	delete(a.evpn.esDests, dk)
	a.evpn.freeGroupIDs = append(a.evpn.freeGroupIDs, d.groupID)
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
	delete(a.evpn.esDests, dk)
	a.evpn.freeGroupIDs = append(a.evpn.freeGroupIDs, d.groupID)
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
	if err := a.ecmp.DeleteEcmpGroup(d.groupID, a.esGroupOwner()); err != nil {
		a.logger.Error("delete EVPN aliasing group",
			zap.Uint32("group_id", d.groupID), zap.Error(err))
		return false
	}
	d.programmed = false
	return true
}

// repointSegmentMacs points every learned MAC on {bd, ESI} at the ES peer.
// Runs at formation, so MACs that arrived before the A-D routes join the
// group; a MAC arriving after formation targets the ES peer directly in
// applyEVPNMacIP. Reports whether every write landed.
func (a *Applier) repointSegmentMacs(dk esDestKey, toIdx uint16) bool {
	ok := true
	a.forEachSegmentMac(dk, func(fk evpnFdbKey, st evpnFdbState) {
		if err := a.writeEVPNFdb(fk, st, toIdx); err != nil {
			a.logger.Error("repoint EVPN MAC to ES peer",
				zap.String("mac", st.mac.String()), zap.Error(err))
			ok = false
		}
	})
	return ok
}

// sweepSegmentMacs hands every learned MAC on a dissolving {bd, ESI} its
// terminal state. A MAC taught by a PE whose per-ES withdrawal was deferred
// (retained because the group still covered it) is withdrawn outright: the
// PE declared the segment gone, and pointing it back at the departed PE
// would re-create the blackhole the mass withdraw removed. Every other MAC
// falls back to its advertising PE's own bd_peer. Reports whether every MAC
// reached its terminal state -- a false return means some FDB entry still
// aims at the ES peer.
func (a *Applier) sweepSegmentMacs(dk esDestKey) bool {
	ok := true
	handled := make(map[macDPKey]struct{})
	a.forEachSegmentMac(dk, func(fk evpnFdbKey, st evpnFdbState) {
		if _, gone := a.evpn.esWithdrawn[esMemberKey{esi: st.esi, pe: st.pe}]; gone {
			a.withdrawEVPNMac(fk, st)
			if _, still := a.evpn.fdb[fk]; still {
				// The withdraw kept the ledger because a map write failed;
				// the shared entry may still point at the ES peer.
				ok = false
			}
			return
		}
		// The data-plane key is shared across the MAC's contributions;
		// write it once, from the deterministic representative, so the
		// post-dissolve target does not depend on map iteration order.
		mk := st.dpKey()
		if _, done := handled[mk]; done {
			return
		}
		handled[mk] = struct{}{}
		repKey, repSt, found := a.pickContrib(mk, func(_ evpnFdbKey, cst evpnFdbState) bool {
			_, w := a.evpn.esWithdrawn[esMemberKey{esi: cst.esi, pe: cst.pe}]
			return w
		})
		if !found {
			repKey, repSt = fk, st
		}
		ps, resolvable := a.evpn.peers[repSt.peer]
		if !resolvable {
			// The per-PE peer should exist for as long as the fdb ledger
			// holds the MAC; a miss means the ledgers disagree.
			a.logger.Error("EVPN MAC has no per-PE peer to fall back to",
				zap.String("mac", repSt.mac.String()))
			ok = false
			return
		}
		if err := a.writeEVPNFdb(repKey, repSt, ps.index); err != nil {
			a.logger.Error("repoint EVPN MAC to per-PE peer",
				zap.String("mac", repSt.mac.String()), zap.Error(err))
			ok = false
		}
	})
	return ok
}

// freeESPeerIndex picks the lowest ES-range bd_peer index that neither the
// real map nor the dest ledger holds for this bridge domain. The ledger
// matters because a dest kept for a rebuild after a failed reconcile may
// reserve an index whose map entry was rolled away -- a pure map scan would
// hand that slot to a second segment. Falls back to the map-only scan when
// the map cannot be listed.
func (a *Applier) freeESPeerIndex(bdID uint16) uint16 {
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
		return bpf.EsPeerIndexBase + bpf.MaxEsPeersPerBd
	}
	for k := range peers {
		if k.BdId == bdID {
			used[k.Index] = struct{}{}
		}
	}
	for i := uint16(bpf.EsPeerIndexBase); i < bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd; i++ {
		if _, taken := used[i]; !taken {
			return i
		}
	}
	return bpf.EsPeerIndexBase + bpf.MaxEsPeersPerBd
}

// pickContrib selects a contribution of the shared {bd, MAC} data-plane
// key, deterministically (lowest {rd, etag, ip}) so every caller converges on
// the same one regardless of map iteration order. Contributions for which
// skip returns true are not considered.
func (a *Applier) pickContrib(mk macDPKey, skip func(evpnFdbKey, evpnFdbState) bool) (evpnFdbKey, evpnFdbState, bool) {
	var (
		best   evpnFdbKey
		bestSt evpnFdbState
		found  bool
	)
	for fk := range a.evpn.macContribs[mk] {
		st, ok := a.evpn.fdb[fk]
		if !ok || skip(fk, st) {
			continue
		}
		if !found || cmp.Or(cmp.Compare(fk.rd, best.rd), cmp.Compare(fk.etag, best.etag), cmp.Compare(fk.ip, best.ip)) < 0 {
			best, bestSt, found = fk, st, true
		}
	}
	return best, bestSt, found
}

// survivingContrib picks the contribution that re-installs a shared {bd,
// MAC} FDB entry after contribution fk withdraws. One behind the same bd_peer
// comes first: a PE that withdraws the MAC with one host address and still
// advertises it otherwise keeps it.
func (a *Applier) survivingContrib(mk macDPKey, fk evpnFdbKey, st evpnFdbState) (evpnFdbKey, evpnFdbState, bool) {
	if sfk, sst, ok := a.pickContrib(mk, func(k evpnFdbKey, s evpnFdbState) bool { return k == fk || s.peer != st.peer }); ok {
		return sfk, sst, true
	}
	return a.pickContrib(mk, func(k evpnFdbKey, _ evpnFdbState) bool { return k == fk })
}

// fdbFromOther reports whether the FDB entry of mk was last written from a
// contribution that is still in the ledger and is not fk.
func (a *Applier) fdbFromOther(mk macDPKey, fk evpnFdbKey) bool {
	from, written := a.evpn.fdbFrom[mk]
	if !written || from == fk {
		return false
	}
	_, held := a.evpn.fdb[from]
	return held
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

// forEachSegmentMac visits every fdb-ledger MAC learned on {bd, ESI},
// across all the PEs that taught it.
func (a *Applier) forEachSegmentMac(dk esDestKey, visit func(evpnFdbKey, evpnFdbState)) {
	for k, macs := range a.evpn.macsByES {
		if k.esi != dk.esi {
			continue
		}
		for fk := range macs {
			st, ok := a.evpn.fdb[fk]
			if !ok || st.bdID != dk.bdID {
				continue
			}
			visit(fk, st)
		}
	}
}
