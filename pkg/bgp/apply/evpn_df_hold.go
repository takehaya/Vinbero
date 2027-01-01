package apply

import (
	"net/netip"
	"time"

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
// none comes, and for one segment at an es create, es delete, es df-set or
// es df-clear of it (endHoldLocked).
//
// In RFC mode the installed count and rank stay fixed during replay.
// In legacy mode the earlier run's members and its DF count as candidates of
// the election beside this PE and the RT4s received (heldDFLocked), and its
// members stay in esi_peer_map; a candidate whose RT4 this run receives and
// then sees withdrawn drops out of both (forgetEarlierLocked). So an RT4
// still on its way cannot make this PE the DF in place of a lower PE, and
// split horizon keeps the members it had. The end of the hold removes the
// members no RT4 brought back and elects from the RT4s received.
//
// The members of a segment that is not held are taken as written too, so
// syncESPeersOf removes those no RT4 brings back. Call before the BGP session
// starts, also with no segment to hold; without graceful restart it does
// nothing (a start then begins with esi_peer_map empty).
func (a *Applier) KeepEarlierDF(esis [][bpf.ESILen]byte) {
	if a.retained == nil {
		return
	}
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	if inv, ok := a.fdbBd.(esPeerInventory); ok && !a.adoptEarlierESPeersLocked(inv) {
		a.evpn.esPeersUnlisted = true
		// The installed RFC rank is independent of the peer inventory.
		for _, esi := range esis {
			if e, err := a.fdbBd.GetEsi(esi); err == nil && e.DfMode == bpf.DFRFC7432 {
				a.holdEarlierLocked(esi)
			}
		}
		return
	}
	for _, esi := range esis {
		a.holdEarlierLocked(esi)
	}
	if len(a.evpn.esHeld) == 0 {
		return
	}
	a.logger.Info("graceful restart: keeping the earlier run's EVPN DF and Ethernet Segment members until BGP has delivered the RT4s again",
		zap.Int("segments", len(a.evpn.esHeld)), zap.Int("members", len(a.evpn.esApplied)))
}

// heldES is what the earlier run left for a held segment: the DF in
// esi_map, and the candidates the election counts with the RT4s received.
type heldES struct {
	df    [bpf.IPv6AddrLen]byte
	cands map[[bpf.IPv6AddrLen]byte]struct{}
}

// holdEarlierLocked holds esi with what the earlier run left: its members
// taken in from esi_peer_map (esApplied, bounded by the map) and its DF in
// esi_map. That DF counts as a candidate unless it is the DF the operator
// recorded, which the operator's rule keeps or not as at any start (see
// electDF): it is not one an election chose. A segment that cannot be read
// is elected as at any start. Caller holds esMu.
func (a *Applier) holdEarlierLocked(esi [bpf.ESILen]byte) {
	entry, err := a.fdbBd.GetEsi(esi)
	if err != nil {
		return
	}
	h := &heldES{df: entry.DfPeSrcAddr, cands: map[[bpf.IPv6AddrLen]byte]struct{}{}}
	if df := entry.DfPeSrcAddr; df != ([bpf.IPv6AddrLen]byte{}) && df != entry.LocalPeSrcAddr && !a.isOperatorDFLocked(esi, df) {
		h.cands[df] = struct{}{}
	}
	for p := range a.evpn.esApplied {
		if p.esi == esi {
			h.cands[p.source] = struct{}{}
		}
	}
	if a.evpn.esHeld == nil {
		a.evpn.esHeld = make(map[[bpf.ESILen]byte]*heldES)
	}
	a.evpn.esHeld[esi] = h
	a.noteHeldESPeersLocked(esi, h)
}

// noteHeldESPeersLocked notes the candidates h, the hold of esi, has or had,
// whose deletion from esi_peer_map the hold puts off. Caller holds esMu.
func (a *Applier) noteHeldESPeersLocked(esi [bpf.ESILen]byte, h *heldES) {
	for src := range h.cands {
		a.noteESPeerLocked(esPeerKey{esi: esi, source: src})
	}
}

// isOperatorDFLocked reports whether df is the DF the operator recorded for
// esi, as the book keeps it. Caller holds esMu.
func (a *Applier) isOperatorDFLocked(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) bool {
	if a.evpn.esBook == nil {
		return false
	}
	op, ok := a.evpn.esBook.OperatorDF(esi)
	return ok && op == df
}

// keepsOperatorDFLocked reports whether electDF writes op, the DF the
// operator's rule keeps (keptOperatorDF): always when esi is not held, and
// while it is held only when the earlier run left op as the DF, as the
// rule kept it then. Otherwise the earlier run elected over it, and the
// hold decides. Caller holds esMu.
func (a *Applier) keepsOperatorDFLocked(esi [bpf.ESILen]byte, op [bpf.IPv6AddrLen]byte) bool {
	h, held := a.evpn.esHeld[esi]
	return !held || h.df == op
}

// adoptEarlierESPeersLocked records the members the earlier run left in
// esi_peer_map as written (esApplied), so syncESPeersOf removes those no RT4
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
		peer := esPeerKey{esi: p.Esi, source: p.Source}
		a.evpn.esApplied[peer] = struct{}{}
		a.noteESPeerLocked(peer)
	}
	return true
}

// esEarlierLocked reports whether peer is a candidate the earlier run left
// for its held segment (KeepEarlierDF). Caller holds esMu.
func (a *Applier) esEarlierLocked(peer esPeerKey) bool {
	h, held := a.evpn.esHeld[peer.esi]
	if !held {
		return false
	}
	_, ok := h.cands[peer.source]
	return ok
}

// heldDFLocked returns the DF of held esi, and true: the lowest of cands
// (this PE and the RT4 members, sorted) and the candidates the earlier run
// left. It is false when esi is not held. Caller holds esMu.
func (a *Applier) heldDFLocked(esi [bpf.ESILen]byte, cands []netip.Addr) (netip.Addr, bool) {
	h, held := a.evpn.esHeld[esi]
	if !held {
		return netip.Addr{}, false
	}
	df := cands[0]
	for src := range h.cands {
		if e := netip.AddrFrom16(src); e.Compare(df) < 0 {
			df = e
		}
	}
	return df, true
}

// endHoldLocked ends esi's hold for an operator's write of the segment (es
// create, es delete, es df-set, es df-clear): what the earlier run left no
// longer stands over it. It reports whether esi was held. Caller holds
// esMu.
func (a *Applier) endHoldLocked(esi [bpf.ESILen]byte) bool {
	h, held := a.evpn.esHeld[esi]
	if !held {
		return false
	}
	delete(a.evpn.esHeld, esi)
	a.noteHeldESPeersLocked(esi, h)
	return true
}

// forgetEarlierLocked drops peer from the candidates the earlier run left
// for its held segment once peer has lost its last RT4 path in this run: it
// left the segment, and counting it would keep the segment with a DF that
// forwards nothing, or a member that is gone. Caller holds esMu.
func (a *Applier) forgetEarlierLocked(peer esPeerKey) {
	if a.evpn.esRefs[peer] > 0 || !a.esEarlierLocked(peer) {
		return
	}
	delete(a.evpn.esHeld[peer.esi].cands, peer.source)
	a.noteESPeerLocked(peer)
	a.logger.Info("graceful restart: a PE the earlier run had on an Ethernet Segment withdrew its RT4; it no longer counts until the hold ends",
		zap.String("pe", netip.AddrFrom16(peer.source).String()))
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
	var members []esPeerKey
	for esi, h := range held {
		a.noteHeldESPeersLocked(esi, h)
		entries[esi], _, _ = a.refreshESLocal(esi)
		members = append(members, a.esMemberPeers(esi)...)
	}
	failed := a.syncESPeerSet(members) > 0
	a.flushTrackedFailure(&failed)
	a.handESReplayOwedLocked()
	for esi, entry := range entries {
		a.electDF(esi, entry)
		// A successful election removes the wait. If the map read
		// or rank write failed, resume the paused retry.
		if w := a.evpn.dfTimers[esi]; w != nil && w.elapsed {
			w.timer.Reset(time.Second)
		}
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
