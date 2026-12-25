package apply

import (
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// esPeerInventory lists esi_peer_map. *bpf.MapOperations satisfies it.
type esPeerInventory interface {
	ListEsiPeers() ([]bpf.EsiPeer, error)
}

var _ esPeerInventory = (*bpf.MapOperations)(nil)

// KeepEarlierDF keeps the DF and the RT4 members an earlier run left for
// esis in the pinned esi_map and esi_peer_map, under graceful restart: the
// programs that run on are taking over the earlier ones, which forward with
// them, and the RT4s the members came from are not all back before a
// peer's End-of-RIB. The hold ends at the first End-of-RIB for EVPN from
// any peer (EVPNEndOfRIB), or at the restart sweep (SweepRetained) when
// none comes. Until then an election writes the DF it elects from the RT4s
// it has when that is another PE, but does not make this PE the DF in
// place of another PE: an RT4 of a lower PE may still be on its way. (A
// partial set elects this PE only too early, never another PE wrongly as
// far as this PE's forwarding goes: it forwards BUM only as the DF.) The members the earlier run wrote stay in esi_peer_map, those of
// the RT4s received are added, and the end of the hold removes the ones no
// RT4 brought back. A segment's hold ends at once when the DF it keeps
// loses its last RT4 (that PE left the segment), and at an es create or es
// delete of it (ReelectDF). The members of a
// segment that is not held are taken as written too, so syncESPeers removes
// those no RT4 brings back. Call before the BGP session starts, also with
// no segment to hold; without graceful restart it does nothing (a start
// then begins with esi_peer_map empty).
func (a *Applier) KeepEarlierDF(esis [][bpf.ESILen]byte) {
	if a.retained == nil {
		return
	}
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if inv, ok := a.fdbBd.(esPeerInventory); ok && !a.adoptEarlierESPeersLocked(inv) {
		a.evpn.esPeersUnlisted = true
		return
	}
	if len(esis) == 0 {
		return
	}
	if a.evpn.esHeld == nil {
		a.evpn.esHeld = make(map[[bpf.ESILen]byte]struct{}, len(esis))
	}
	for _, esi := range esis {
		a.evpn.esHeld[esi] = struct{}{}
	}
	a.logger.Info("graceful restart: keeping the earlier run's EVPN DF and Ethernet Segment members until BGP has delivered the RT4s again",
		zap.Int("segments", len(a.evpn.esHeld)), zap.Int("members", len(a.evpn.esApplied)))
}

// adoptEarlierESPeersLocked records the members the earlier run left in
// esi_peer_map as written (esApplied), so syncESPeers removes those no RT4
// brings back once their segment is no longer held. It reports false when
// the map cannot be listed: the DF is then elected as at any start, and the
// end of the hold lists the map again (retryESPeerAdoptionLocked). Caller
// holds esMu.
func (a *Applier) adoptEarlierESPeersLocked(inv esPeerInventory) bool {
	peers, err := inv.ListEsiPeers()
	if err != nil {
		a.logger.Error("graceful restart: list the Ethernet Segment members of the earlier run; the DF is elected again, and the members are listed again at the first End-of-RIB for EVPN or the restart sweep", zap.Error(err))
		return false
	}
	for _, p := range peers {
		if len(a.evpn.esApplied) >= maxESPaths {
			break // esi_peer_map has room for no more
		}
		a.evpn.esApplied[esPeerKey{esi: p.Esi, source: p.Source}] = struct{}{}
	}
	return true
}

// esHeldLocked reports whether esi's DF and members are kept as the earlier
// run left them (KeepEarlierDF). Caller holds esMu.
func (a *Applier) esHeldLocked(esi [bpf.ESILen]byte) bool {
	_, held := a.evpn.esHeld[esi]
	return held
}

// keepsHeldDFLocked reports whether electDF keeps esi's DF instead of
// writing df, the DF it elected: the segment is held, df is this PE, and
// the DF the earlier run left is another PE. Caller holds esMu.
func (a *Applier) keepsHeldDFLocked(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, df netip.Addr) bool {
	if !a.esHeldLocked(esi) || df != netip.AddrFrom16(entry.LocalPeSrcAddr) {
		return false
	}
	cur := entry.DfPeSrcAddr
	return cur != [bpf.IPv6AddrLen]byte{} && cur != entry.LocalPeSrcAddr
}

// endHoldIfDFGoneLocked ends the hold of peer's segment when peer is the DF
// the hold keeps and has just lost its last RT4 path: it left the segment,
// and keeping it as DF would leave the segment with no PE forwarding BUM to
// it until the hold ends. entry is the segment's esi_map entry. Caller holds
// esMu.
func (a *Applier) endHoldIfDFGoneLocked(peer esPeerKey, entry *bpf.EsiEntry) {
	if entry == nil || !a.esHeldLocked(peer.esi) || a.evpn.esRefs[peer] > 0 || entry.DfPeSrcAddr != peer.source {
		return
	}
	delete(a.evpn.esHeld, peer.esi)
	a.logger.Info("graceful restart: the EVPN DF the earlier run elected withdrew its RT4; the segment's DF is elected again",
		zap.String("df", netip.AddrFrom16(peer.source).String()))
}

// EVPNEndOfRIB tells the applier that a peer sent End-of-RIB for EVPN, after
// the routes it ends were applied. The first one ends the hold of
// KeepEarlierDF: that peer's RT4s are all back. The demux calls it under
// graceful restart.
func (a *Applier) EVPNEndOfRIB() {
	a.releaseEarlierDF()
}

// releaseEarlierDF ends the hold of KeepEarlierDF: the members no RT4
// brought back go from esi_peer_map, and each held segment's DF is elected
// from the RT4s received. It runs at the first End-of-RIB for EVPN and at
// the restart sweep, and returns how many segments it released.
func (a *Applier) releaseEarlierDF() int {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	adopted := a.retryESPeerAdoptionLocked()
	held := a.evpn.esHeld
	if len(held) == 0 && !adopted {
		return 0
	}
	a.evpn.esHeld = nil
	entries := make(map[[bpf.ESILen]byte]*bpf.EsiEntry, len(held))
	for esi := range held {
		entries[esi], _ = a.refreshESLocal(esi)
	}
	a.syncESPeers()
	a.handESReplayOwedLocked()
	for esi, entry := range entries {
		a.electDF(esi, entry)
	}
	return len(held)
}

// retryESPeerAdoptionLocked lists esi_peer_map again when KeepEarlierDF
// could not, and reports whether it took the earlier members in now.
// Caller holds esMu.
func (a *Applier) retryESPeerAdoptionLocked() bool {
	if !a.evpn.esPeersUnlisted {
		return false
	}
	inv, ok := a.fdbBd.(esPeerInventory)
	if !ok || a.adoptEarlierESPeersLocked(inv) {
		a.evpn.esPeersUnlisted = false
		return ok
	}
	return false
}
