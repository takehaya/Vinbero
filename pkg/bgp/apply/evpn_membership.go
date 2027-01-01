package apply

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

type esPathKey struct {
	esi    [bpf.ESILen]byte
	nlri   string
	source bgp.PathSource
}

type esPeerKey struct {
	esi    [bpf.ESILen]byte
	source [bpf.IPv6AddrLen]byte
}

func esRouteKey(ev bgp.RouteEvent) esPathKey {
	r := ev.EVPN
	key := esPathKey{esi: r.ESI, source: ev.Source}
	if ev.BGPPath != nil && len(ev.BGPPath.RouteKey) != 0 {
		key.nlri = string(ev.BGPPath.RouteKey)
	} else {
		// RT4 NLRI identifies the originating router independently of its
		// mutable MP_REACH next hop. Legacy in-process callers omit IPAddr.
		origin := r.IPAddr
		if origin == "" {
			origin = r.NextHop
		}
		key.nlri = r.RD + "\x00" + origin
	}
	return key
}

// LegacyRT4Changed runs the same election as a peer's RT4 update when
// link tracking withdraws or restores our own RT4. The operator's DF is
// local and cannot be restored consistently by peers from a returning RT4.
func (a *Applier) LegacyRT4Changed(esi [bpf.ESILen]byte, origin netip.Addr) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if a.evpn.linkRetries == nil {
		return // closed
	}
	a.finishLegacyRetryLocked(esi, "cancelled")
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		w.legacyOrigin = origin
		return
	}
	r := &legacyRetry{origin: origin}
	a.evpn.linkRetries[esi] = r
	a.tryLegacyLinkLocked(esi, r)
}

// A new pointer is a new generation. Stop alone cannot prevent a fired
// callback waiting for esMu from running after a newer operator choice.
type legacyRetry struct {
	origin netip.Addr
	timer  *time.Timer
}

// A link election has a timer only after its first failure.
func (a *Applier) finishLegacyRetryLocked(esi [bpf.ESILen]byte, outcome string) bool {
	r := a.evpn.linkRetries[esi]
	delete(a.evpn.linkRetries, esi)
	if r == nil || r.timer == nil {
		return false
	}
	r.timer.Stop()
	a.logger.Info("EVPN legacy DF retry ended", zap.String("esi", bpf.FormatESI(esi)), zap.String("outcome", outcome))
	return true
}

func (a *Applier) retryLegacyLink(esi [bpf.ESILen]byte, r *legacyRetry) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if a.evpn.linkRetries[esi] != r {
		return
	}
	// A timer predating a write must wait. Only rollback can keep it.
	if w := a.evpn.esWriting; w == nil || w.esi != esi {
		a.tryLegacyLinkLocked(esi, r)
	}
	if a.evpn.linkRetries[esi] == r {
		r.timer.Reset(time.Second)
	}
}

func matchesLegacyLink(entry *bpf.EsiEntry, origin netip.Addr) bool {
	return entry != nil && entry.IsLocalAttached() && entry.DfMode != bpf.DFRFC7432 &&
		netip.AddrFrom16(entry.LocalPeSrcAddr) == origin
}

// A missing or changed attachment retires a pending retry immediately.
// A provisional entry during an operator write says nothing about rollback.
func (a *Applier) checkLegacyRetryLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, err error) {
	r := a.evpn.linkRetries[esi]
	if r == nil || a.evpn.esWriting != nil && a.evpn.esWriting.esi == esi {
		return
	}
	if errors.Is(err, ebpf.ErrKeyNotExist) || err == nil && !matchesLegacyLink(entry, r.origin) {
		a.finishLegacyRetryLocked(esi, "cancelled")
	} else if err != nil && r.timer == nil {
		a.logger.Warn("EVPN legacy DF election failed, retrying every second", zap.String("esi", bpf.FormatESI(esi)), zap.Error(err))
		r.timer = time.AfterFunc(time.Second, func() { a.retryLegacyLink(esi, r) })
	}
}

// Retry the election only. The RT4 has already been sent or withdrawn.
func (a *Applier) tryLegacyLinkLocked(esi [bpf.ESILen]byte, r *legacyRetry) {
	entry, err := a.fdbBd.GetEsi(esi)
	a.checkLegacyRetryLocked(esi, entry, err)
	if err == nil && matchesLegacyLink(entry, r.origin) {
		a.electDF(esi, entry)
	}
}

// applyEVPNEthernetSegment retains each RT4 path separately: replay is
// idempotent, and withdrawing one RD or reflected path cannot remove another
// path's membership. esMu also serializes RPC-triggered ReelectDF.
//
// The exact IPv6 next hop is the legacy DF identity. RX membership matches
// only when the remote uses that same address as its encapsulation source
// (as in the Vinbero multihoming fixture); no locator-length guess is made.
func (a *Applier) applyEVPNEthernetSegment(ev bgp.RouteEvent) {
	r := ev.EVPN
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	// Read for every event, a duplicate or a withdrawal too, so a replay
	// brings esLocal back in line after a read that failed.
	entry, local, _ := a.refreshESLocal(r.ESI)
	defer func() {
		a.syncESPeersOf(r.ESI)
		a.electDF(r.ESI, entry)
	}()
	defer a.handESReplayOwedLocked()
	k := esRouteKey(ev)
	a.trackOriginLocked(k, ev, local)
	addr, err := netip.ParseAddr(r.NextHop)
	valid := err == nil && addr.Is6() && !addr.Is4In6() &&
		!addr.IsUnspecified() && !addr.IsMulticast() && addr.Zone() == "" && r.ESI != [bpf.ESILen]byte{}
	var peer esPeerKey
	if valid {
		peer = esPeerKey{esi: r.ESI, source: addr.As16()}
	}
	if old, exists := a.evpn.esPaths[k]; exists {
		if !ev.IsWithdraw && valid && old == peer {
			return // still retry failed map operations in the deferred sync
		}
		a.removeESPathLocked(k, old)
		a.forgetEarlierLocked(old)
	}
	if ev.IsWithdraw {
		return
	}
	if !valid {
		a.logger.Warn("EVPN RT4 has invalid ESI or IPv6 next hop, skipping source membership", zap.String("rd", r.RD), zap.String("pe", r.NextHop))
		return
	}
	if !a.esAdmits(peer, local) {
		a.esRefusedLocked(r.ESI, local)
		a.logger.Warn("EVPN RT4 membership limit reached; skipping; an EVPN replay takes it in when there is room",
			zap.String("rd", r.RD), zap.String("pe", r.NextHop), zap.Bool("local_segment", local))
		return
	}
	members := a.evpn.esMembers[r.ESI]
	if members == nil {
		members = make(map[string]struct{})
		a.evpn.esMembers[r.ESI] = members
	}
	members[addr.String()] = struct{}{}
	a.evpn.esPaths[k] = peer
	a.evpn.esRefs[peer]++
}

// removeESPathLocked removes path k of peer from the membership. Caller holds
// esMu.
func (a *Applier) removeESPathLocked(k esPathKey, peer esPeerKey) {
	delete(a.evpn.esPaths, k)
	// Room comes back on the segment's own limits only when the peer drops
	// below its path limit (paths recorded before the segment was attached
	// can hold it above), or its last path goes while the segment is at the
	// member limit.
	refs := a.evpn.esRefs[peer]
	if refs == maxPathsPerESMember || (refs == 1 && len(a.evpn.esMembers[peer.esi]) >= maxMembersPerESI) {
		a.esRoomFreedLocked(peer.esi)
	}
	a.evpn.esRefs[peer]--
	if a.evpn.esRefs[peer] > 0 {
		return
	}
	delete(a.evpn.esRefs, peer)
	// No longer a member, so syncESPeersOf does not find it among them.
	a.noteESPeerLocked(peer)
	delete(a.evpn.esMembers[peer.esi], netip.AddrFrom16(peer.source).String())
	if len(a.evpn.esMembers[peer.esi]) == 0 {
		delete(a.evpn.esMembers, peer.esi)
	}
}

// esAdmits reports whether a new path of peer may be recorded. A segment this
// PE attaches (local) is held only to its own limits, the members and the paths
// per member, so the RT4s of other segments cannot crowd out its peers and keep
// them out of DF election and esi_peer_map. Any other segment is also held to
// the limits of the whole table, which the attached ones count toward. Caller
// holds esMu.
func (a *Applier) esAdmits(peer esPeerKey, local bool) bool {
	members := a.evpn.esMembers[peer.esi]
	refs := a.evpn.esRefs[peer]
	if refs == 0 && len(members) >= maxMembersPerESI {
		return false
	}
	if local {
		return refs < maxPathsPerESMember
	}
	return len(a.evpn.esPaths) < maxESPaths &&
		(members != nil || len(a.evpn.esMembers) < maxTrackedESIs)
}

// esRefusedLocked records an RT4 of esi refused at a limit, for an EVPN replay
// to take in when there is room (see evpnTable.esRefusedForeign). Caller holds
// esMu.
func (a *Applier) esRefusedLocked(esi [bpf.ESILen]byte, local bool) {
	if local {
		a.evpn.esRefusedLocal[esi] = struct{}{}
		return
	}
	a.evpn.esRefusedForeign = true
}

// esRoomFreedLocked owes an EVPN replay when the removal of a path frees room
// on an attached segment that refused an RT4: that room may take the RT4, such
// as the new address of a member whose old one was held until now. A removal
// that frees no room asks for nothing, so a peer that keeps a segment over its
// limits cannot make every withdrawal cost a replay. Caller holds esMu.
func (a *Applier) esRoomFreedLocked(esi [bpf.ESILen]byte) {
	if _, refused := a.evpn.esRefusedLocal[esi]; !refused {
		return
	}
	delete(a.evpn.esRefusedLocal, esi)
	a.evpn.esReplayOwed = true
}

// refreshESLocal reads esi's entry from esi_map, records in esLocal whether
// this PE attaches the segment, and returns the entry (nil when there is none
// or the read failed), attachment and lookup error. A transient error keeps
// what was recorded, so a transient error does not take the segment's members
// out of esi_peer_map; the next RT4 of the segment, a replay or ReelectDF reads
// again. DF election uses the same entry, so the two cannot disagree. Caller
// holds esMu.
func (a *Applier) refreshESLocal(esi [bpf.ESILen]byte) (*bpf.EsiEntry, bool, error) {
	entry, err := a.fdbBd.GetEsi(esi)
	a.checkLegacyRetryLocked(esi, entry, err)
	switch {
	case err == nil && entry != nil && entry.LocalAttached != 0:
		a.attachedLocked(esi)
		return entry, true, nil
	case err != nil && !errors.Is(err, ebpf.ErrKeyNotExist):
		if a.evpn.linkRetries[esi] == nil {
			a.logger.Warn("read EVPN ES attachment; keeping the last one read", zap.Error(err))
		}
		_, local := a.evpn.esLocal[esi]
		return nil, local, err
	}
	if _, was := a.evpn.esLocal[esi]; was {
		delete(a.evpn.esLocal, esi)
		if _, refused := a.evpn.esRefusedLocal[esi]; refused {
			// Room that comes back while it is detached asks for nothing:
			// attaching it again does.
			delete(a.evpn.esRefusedLocal, esi)
			a.evpn.esRefusedForeign = true
		}
		a.forgetDetachedOverLimitLocked(esi)
	}
	return entry, false, err
}

// attachedLocked records that this PE attaches esi. The first time it is seen
// attached after an RT4 was refused while it was not, an EVPN replay is owed:
// the refused RT4 may be of this segment. Whichever read sees it first, es
// create's or the next RT4's after a read that failed, owes it. Caller holds
// esMu.
func (a *Applier) attachedLocked(esi [bpf.ESILen]byte) {
	if _, was := a.evpn.esLocal[esi]; was {
		return
	}
	a.evpn.esLocal[esi] = struct{}{}
	if a.evpn.esRefusedForeign {
		a.evpn.esRefusedForeign = false
		a.evpn.esReplayOwed = true
	}
}

// forgetDetachedOverLimitLocked removes the membership of esi, a segment this
// PE no longer attaches, when the table is over the limits other segments are
// held to: it was taken in past them only because it was attached, and keeping
// it would let attaching and detaching segments grow the table without bound.
// It counts as refused, so attaching the segment again replays it. The walk
// runs only when a segment is detached. Caller holds esMu.
func (a *Applier) forgetDetachedOverLimitLocked(esi [bpf.ESILen]byte) {
	if a.evpn.esOrigins.trim(esi) {
		a.evpn.esRefusedForeign = true
	}
	if _, tracked := a.evpn.esMembers[esi]; !tracked ||
		(len(a.evpn.esMembers) <= maxTrackedESIs && len(a.evpn.esPaths) <= maxESPaths) {
		return
	}
	for k, peer := range a.evpn.esPaths {
		if peer.esi == esi {
			a.removeESPathLocked(k, peer)
		}
	}
	a.evpn.esRefusedForeign = true
}

// handESReplayOwedLocked asks the capacity retry for the EVPN replay
// esReplayOwed records. Until the retry is installed the debt stays, and
// SetCapacityRetry hands it over. Caller holds esMu.
func (a *Applier) handESReplayOwedLocked() {
	f := a.onCapacityFreed.Load()
	if !a.evpn.esReplayOwed || f == nil {
		return
	}
	a.evpn.esReplayOwed = false
	(*f)([]bgp.Family{bgp.FamilyEVPN})
}

// syncESPeersOf separates desired membership from successful map writes, for
// the members of esi and the peers owed a write (esOwed, see
// noteESPeerLocked): only these can be out of line with esi_peer_map, so an
// RT4 costs the members of its own segment, not those of every segment. A
// failed write stays owed, and asks for the tracked pass, which retries the
// owed peers (retryOwedESPeersLocked).
// The map has no other writer; it does not contain unicast peer indexes. It is
// pinned with pin_maps: a start empties it, but a graceful restart, which
// records what the earlier run wrote as applied (KeepEarlierDF). Even failed
// deletions cannot grow this applied ledger without bound.
// Only the members of segments this PE attaches (esLocal) are written; those
// of a segment that is no longer attached are deleted, except the earlier
// run's members of a held segment (esHeld). Caller holds esMu.
func (a *Applier) syncESPeersOf(esi [bpf.ESILen]byte) {
	failed := a.syncESPeerSet(a.esMemberPeers(esi)) > 0
	a.flushTrackedFailure(&failed)
}

// retryOwedESPeersLocked writes the peers owed a write, for the tracked pass
// and a replay, and returns how many writes failed. Caller holds esMu.
func (a *Applier) retryOwedESPeersLocked() int {
	if len(a.evpn.esOwed) == 0 {
		return 0
	}
	return a.syncESPeerSet(nil)
}

// esMemberPeers returns the members of esi. Caller holds esMu.
func (a *Applier) esMemberPeers(esi [bpf.ESILen]byte) []esPeerKey {
	members := a.evpn.esMembers[esi]
	out := make([]esPeerKey, 0, len(members))
	for s := range members {
		if addr, err := netip.ParseAddr(s); err == nil {
			out = append(out, esPeerKey{esi: esi, source: addr.As16()})
		}
	}
	return out
}

// syncESPeerSet brings peers and the owed peers in line with esi_peer_map,
// deletions first so that they make room for the creations, and returns how
// many writes failed. A map with no room stops the creations: the peers left
// stay owed. Caller holds esMu.
func (a *Applier) syncESPeerSet(peers []esPeerKey) int {
	owed := slices.Collect(maps.Keys(a.evpn.esOwed))
	failed := 0
	for _, set := range [][]esPeerKey{peers, owed} {
		for _, peer := range set {
			if !a.deleteESPeerIfUnwanted(peer) {
				failed++
			}
		}
	}
	for _, set := range [][]esPeerKey{peers, owed} {
		for _, peer := range set {
			ok, full := a.createESPeerIfWanted(peer)
			if full {
				return failed
			}
			if !ok {
				failed++
			}
		}
	}
	return failed
}

// deleteESPeerIfUnwanted deletes peer from esi_peer_map when it is written
// there and neither wanted nor held, and reports false when the deletion
// failed. Caller holds esMu.
func (a *Applier) deleteESPeerIfUnwanted(peer esPeerKey) bool {
	defer a.noteESPeerLocked(peer)
	if _, applied := a.evpn.esApplied[peer]; !applied || a.esPeerWanted(peer) || a.esEarlierLocked(peer) {
		return true
	}
	if err := a.fdbBd.DeleteEsiPeer(peer.esi, peer.source); err != nil {
		a.logger.Error("delete EVPN RX membership; retry pending", zap.Error(err))
		return false
	}
	delete(a.evpn.esApplied, peer)
	return true
}

// createESPeerIfWanted writes peer to esi_peer_map when it is wanted there and
// not written yet. ok is false when the write failed, and full is true when
// the map has no room. Caller holds esMu.
func (a *Applier) createESPeerIfWanted(peer esPeerKey) (ok, full bool) {
	defer a.noteESPeerLocked(peer)
	if _, applied := a.evpn.esApplied[peer]; applied || !a.esPeerWanted(peer) {
		return true, false
	}
	if len(a.evpn.esApplied) >= maxESPaths {
		a.logger.Error("EVPN RX membership full; retry pending")
		return true, true
	}
	if err := a.fdbBd.CreateEsiPeer(peer.esi, peer.source); err != nil {
		a.logger.Error("create EVPN RX membership; retry pending", zap.Error(err))
		return false, false
	}
	a.evpn.esApplied[peer] = struct{}{}
	return true, false
}

// noteESPeerLocked keeps esOwed: peer is in it when esi_peer_map is not as
// wanted for it, written and neither wanted nor held, or wanted and not
// written. It is called wherever that may change for a peer that is not a
// member of its segment any more, which syncESPeersOf does not visit, and for
// each peer a sync visits. Caller holds esMu.
func (a *Applier) noteESPeerLocked(peer esPeerKey) {
	_, applied := a.evpn.esApplied[peer]
	wanted := a.esPeerWanted(peer)
	if applied && !wanted && !a.esEarlierLocked(peer) || !applied && wanted {
		a.evpn.esOwed[peer] = struct{}{}
		return
	}
	delete(a.evpn.esOwed, peer)
}

// esPeerWanted reports whether peer belongs in esi_peer_map: an RT4 path names
// it and this PE attaches its segment. Caller holds esMu.
func (a *Applier) esPeerWanted(peer esPeerKey) bool {
	if a.evpn.esRefs[peer] == 0 {
		return false
	}
	_, local := a.evpn.esLocal[peer.esi]
	return local
}
