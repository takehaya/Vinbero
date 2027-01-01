package apply

import (
	"maps"
	"math"
	"net"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// MAC Mobility (RFC 7432 Sec. 15). A MAC this PE learns on a local port
// replaces the entry a received RT2 installed for it, and this PE advertises
// it one above the previous maximum on a move. A learn on the same
// nonzero ESI reuses the sequence. A received
// RT2 replaces a local MAC only with a higher sequence number than the one
// this PE advertises for it (0 for a MAC it never took over), or when it is
// sticky. An RT2 whose ESI is a segment this PE attaches is not a move: the
// host is local to both PEs (RFC 7432 Sec. 14.1), so it never writes over
// a local MAC and a takeover from it counts no move. A MAC that
// moves macDupMoves times within macDupWindow is a duplicate: the RT2 holds
// it, as an RT2 always did before, until the local entry is gone or no RT2
// is left; the moves within macDupWindow still count after that.
const (
	macDupMoves  = 5
	macDupWindow = 180 * time.Second
)

// localFdbReader reads one fdb_map entry. The map operations have it; a
// writer without it reports no local entry, so every RT2 is written as it
// was before MAC Mobility.
type localFdbReader interface {
	GetFdb(bdID uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error)
}

// macMobility is the mobility state of one {bd, MAC}, kept while the MAC is
// local after a takeover, has moved within macDupWindow, or is a duplicate.
type macMobility struct {
	// claimed is set while the MAC is local after this PE took it over from
	// an RT2. The current sequence lives in mobilityTable.seqs.
	claimed bool
	// lastSeq records the takeover sequence, updated to the final advertised
	// value when the claim ends. A restore can raise it in seqs meanwhile.
	// GoBGP may still hold that RT2 after the MAC moved away (the exporter
	// withdraws it in its next pass) and refuses a local RT2 with a lower
	// number, or may have withdrawn it itself for a received RT2 with a
	// higher one; a takeover goes above it, so the exporter, which sees a
	// new number, pushes the RT2 again in either case.
	lastSeq uint32
	// moves are the times the MAC moved between a local port and another
	// PE within the last macDupWindow.
	moves []time.Time
	// duplicate is set once it moved macDupMoves times within macDupWindow.
	duplicate bool
}

// mobilityTable holds the mobility state, guarded by evpnMu, and what is
// read without evpnMu, guarded by seqMu alone: the sequence numbers the EVPN
// exporter asks for while it holds its own lock, which must not wait on
// evpnMu, and the MACs whose local entry going away is work for the applier
// (watched), so the FDB watcher does not wait on evpnMu for every other
// MAC it sees go.
type mobilityTable struct {
	macs    map[macDPKey]*macMobility
	now     func() time.Time
	seqMu   sync.Mutex
	seqs    map[macDPKey]bgp.MACClaim
	next    uint64 // generation of the last claim, under seqMu
	watched map[macDPKey]struct{}
}

func newMobilityTable() *mobilityTable {
	return &mobilityTable{
		macs:    make(map[macDPKey]*macMobility),
		now:     time.Now,
		seqs:    make(map[macDPKey]bgp.MACClaim),
		watched: make(map[macDPKey]struct{}),
	}
}

// watch marks mk as a MAC whose local entry going away the applier must
// hear of: it has mobility state, or an RT2 stands aside for it.
func (t *mobilityTable) watch(mk macDPKey) {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	t.watched[mk] = struct{}{}
}

func (t *mobilityTable) unwatch(mk macDPKey) {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	if t.seqs[mk].Sequence == 0 {
		delete(t.seqs, mk)
		delete(t.watched, mk)
	}
}

func (t *mobilityTable) isWatched(mk macDPKey) bool {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	_, ok := t.watched[mk]
	return ok
}

func (t *mobilityTable) publish(mk macDPKey, seq uint32) {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	// An attached host can own sequence zero. Release is a separate
	// state, including for a local learn a remote RT2 stood aside for.
	if m := t.macs[mk]; seq == 0 && (m == nil || !m.claimed) {
		if m != nil {
			m.lastSeq = max(m.lastSeq, t.seqs[mk].Sequence)
		}
		delete(t.seqs, mk)
		return
	}
	t.startClaimLocked(mk, seq)
}

// A table-wide counter lets us forget a released key entirely.
func (t *mobilityTable) startClaimLocked(mk macDPKey, seq uint32) {
	t.next++
	t.seqs[mk] = bgp.MACClaim{Sequence: seq, Generation: t.next}
}

// moved records a move of mk now and reports whether that makes it a
// duplicate.
func (t *mobilityTable) moved(mk macDPKey, m *macMobility) bool {
	now := t.now()
	t.prune(m, now)
	m.moves = append(m.moves, now)
	if len(m.moves) >= macDupMoves {
		m.duplicate = true
	}
	return m.duplicate
}

// wouldBeDuplicate reports whether one more move now makes m a duplicate.
func (t *mobilityTable) wouldBeDuplicate(m *macMobility) bool {
	t.prune(m, t.now())
	return len(m.moves)+1 >= macDupMoves
}

// prune forgets the moves older than macDupWindow.
func (t *mobilityTable) prune(m *macMobility, now time.Time) {
	i := 0
	for i < len(m.moves) && now.Sub(m.moves[i]) >= macDupWindow {
		i++
	}
	m.moves = m.moves[i:]
}

// get returns the state of mk, creating it.
func (t *mobilityTable) get(mk macDPKey) *macMobility {
	m := t.macs[mk]
	if m == nil {
		m = &macMobility{}
		t.macs[mk] = m
		t.watch(mk)
	}
	return m
}

// tidy drops the state of mk once nothing in it is left to remember.
func (t *mobilityTable) tidy(mk macDPKey) {
	m := t.macs[mk]
	if m == nil {
		return
	}
	t.prune(m, t.now())
	if !m.claimed && !m.duplicate && len(m.moves) == 0 {
		delete(t.macs, mk)
	}
}

// LocalMACSeq returns the MAC Mobility sequence number this PE advertises for
// a local MAC after takeover, including any increase upon restoration, or 0
// for a MAC it did not take over. The EVPN exporter reads it for
// each RT2 it pushes.
func (a *Applier) LocalMACSeq(bdID uint16, mac net.HardwareAddr) uint32 {
	return a.evpn.mobility.sequence(macDPKey{bdID: bdID, mac: mac.String()})
}

func (t *mobilityTable) sequence(mk macDPKey) uint32 {
	return t.claim(mk).Sequence
}

func (t *mobilityTable) claim(mk macDPKey) bgp.MACClaim {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	return t.seqs[mk]
}

// LocalMACClaim snapshots both the sequence and the identity of its owner.
func (a *Applier) LocalMACClaim(bdID uint16, mac net.HardwareAddr) bgp.MACClaim {
	return a.evpn.mobility.claim(macDPKey{bdID: bdID, mac: mac.String()})
}

// RecordRestoredMACSeq updates a sequence by number. For an asynchronous
// install use AdvanceLocalMACClaim with the claim taken before the install.
func (a *Applier) RecordRestoredMACSeq(bdID uint16, mac net.HardwareAddr, oldSeq, newSeq uint32) {
	if claim := a.LocalMACClaim(bdID, mac); claim.Sequence == oldSeq {
		a.AdvanceLocalMACClaim(bdID, mac, claim, newSeq)
	}
}

// AdvanceLocalMACClaim advances only the learn that started the install.
// The exporter holds its lock here, so never acquire evpnMu.
func (a *Applier) AdvanceLocalMACClaim(bdID uint16, mac net.HardwareAddr, claim bgp.MACClaim, newSeq uint32) bool {
	t := a.evpn.mobility
	mk := macDPKey{bdID: bdID, mac: mac.String()}
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	if current, held := t.seqs[mk]; held && !current.Displacing && newSeq > claim.Sequence && current == claim {
		current.Sequence = newSeq
		t.seqs[mk] = current
		return true
	}
	return false
}

// ClaimLocalMAC is how a MAC seen on a local port takes the place of the
// entry an RT2 installed for it: the FDB watcher calls it when it could not
// write the local entry over the RT2's. It removes that entry and has learn
// write the local one, both under evpnMu so no RT2 write or release comes in
// between, and records the sequence number the local RT2 is to carry. If
// learn writes nothing, the RT2's entry is put back. It refuses, and leaves
// the entry, when no RT2 of this applier holds the MAC, an RT2 for it is
// sticky, the sequence number cannot be raised, or the move makes the MAC a
// duplicate; that last move is counted. Otherwise a move counts only once the
// local entry is written.
func (a *Applier) ClaimLocalMAC(bdID uint16, mac net.HardwareAddr, learn func() bool) bool {
	return a.claimLocalMAC(bdID, mac, nil, learn)
}

// MayClaimHeldMAC rejects stale and ineligible reports before the watcher
// queries the bridge. Only ClaimHeldMAC can count a move, including the
// one that makes a MAC a duplicate. It checks everything again.
func (a *Applier) MayClaimHeldMAC(bdID uint16, mac net.HardwareAddr, peer uint16) bool {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	mk := macDPKey{bdID: bdID, mac: mac.String()}
	if _, held := a.evpn.fdbFrom[mk]; !held || !a.stillHeldLocked(bdID, mac, peer) {
		return false
	}
	_, ok := a.claimSequenceLocked(mk)
	return ok
}

// ClaimHeldMAC takes over only the RT2 entry seen on ingress. As in XDP
// mode, a queued report cannot distinguish a MAC that moved away and back
// to the same peer. The next RT2 or local frame can correct that move.
func (a *Applier) ClaimHeldMAC(bdID uint16, mac net.HardwareAddr, peer uint16, learn func() bool) bool {
	return a.claimLocalMAC(bdID, mac, &peer, learn)
}

func (a *Applier) stillHeldLocked(bdID uint16, mac net.HardwareAddr, peer uint16) bool {
	r, ok := a.fdbBd.(localFdbReader)
	if !ok {
		return false
	}
	e, err := r.GetFdb(bdID, mac)
	if err != nil || e == nil || e.IsStatic == 0 || e.IsRemote == 0 || e.PeerIndex != peer {
		return false
	}
	owner, owned, err := a.fdbBd.GetFdbOwner(bdID, mac)
	return err == nil && owned && owner == bpf.OwnerBGPEVPN(a.localASN)
}

// claimSequenceLocked reads only this MAC's paths and mobility state.
func (a *Applier) claimSequenceLocked(mk macDPKey) (uint32, bool) {
	seq, sticky := a.remoteMobility(mk)
	if m := a.evpn.mobility.macs[mk]; m != nil {
		if m.duplicate {
			return 0, false
		}
		seq = max(seq, m.lastSeq, a.evpn.mobility.sequence(mk))
	}
	return seq, !sticky && seq != math.MaxUint32
}

func (a *Applier) claimLocalMAC(bdID uint16, mac net.HardwareAddr, peer *uint16, learn func() bool) bool {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)
	mk := macDPKey{bdID: bdID, mac: mac.String()}
	holder, held := a.evpn.fdbFrom[mk]
	if !held || peer != nil && !a.stillHeldLocked(bdID, mac, *peer) {
		return false
	}
	t := a.evpn.mobility
	m := t.get(mk)
	defer a.unwatchIfIdle(mk)
	defer t.tidy(mk)
	seq, ok := a.claimSequenceLocked(mk)
	if !ok {
		return false
	}
	esi := a.evpn.fdb[holder].esi
	segment := a.attachedSegment(esi)
	moves := segment == nil
	if moves && t.wouldBeDuplicate(m) {
		t.moved(mk, m)
		a.warnDuplicate(mk)
		return false
	}
	// From here the entry is not known to be the holder's any more: a retry
	// of the holder writes it again rather than taking it as written.
	err := a.fdbBd.DeleteFdbOwned(bdID, mac, bpf.OwnerBGPEVPN(a.localASN))
	a.evpn.dropFDBSource(mk)
	if err != nil {
		a.logger.Error("remove the EVPN entry of a MAC seen on a local port", zap.String("mac", mk.mac), zap.Error(err))
		a.evpn.fdbUnknown[mk] = struct{}{}
		a.putBackLocked(holder)
		return false
	}
	delete(a.evpn.fdbUnknown, mk)
	if !learn() {
		a.putBackLocked(holder)
		return false
	}
	if moves {
		t.moved(mk, m)
	}
	// Only an automatic segment with a matching learned circuit
	// advertises the same nonzero ESI and can reuse the peer's number.
	if moves || !segment.AutoESIRoutes() || !a.learnedOnSegment(bdID, mac, esi) {
		seq++
	}
	m.claimed, m.lastSeq = true, seq
	t.publish(mk, m.lastSeq)
	a.logger.Info("EVPN MAC moved to a local port",
		zap.Uint16("bd_id", bdID), zap.String("mac", mk.mac), zap.Uint32("seq", m.lastSeq))
	return true
}

func (a *Applier) learnedOnSegment(bd uint16, mac net.HardwareAddr, esi [bpf.ESILen]byte) bool {
	reader, ok := a.fdbBd.(interface {
		LearnedOnSegment(uint16, net.HardwareAddr, [bpf.ESILen]byte) bool
	})
	return ok && reader.LearnedOnSegment(bd, mac, esi)
}

// putBackLocked writes the entry of holder again after a claim that did not
// write the local one, or leaves it to the tracked pass. Caller holds evpnMu.
func (a *Applier) putBackLocked(holder evpnFdbKey) {
	if !a.installEVPNFdb(holder, a.evpn.fdb[holder]) {
		a.evpn.routePending[holder.route()] = struct{}{}
		a.evpn.writeFailed = true
	}
}

func (a *Applier) warnDuplicate(mk macDPKey) {
	a.logger.Warn("EVPN MAC moves too often between a local port and another PE; the RT2 keeps it until the local host is gone",
		zap.Uint16("bd_id", mk.bdID), zap.String("mac", mk.mac), zap.Int("moves", macDupMoves), zap.Duration("within", macDupWindow))
}

// ReleaseLocalMAC is called when the local entry of a MAC is gone (the
// bridge or ageing removed it). If no local entry is left, the MAC is no
// longer taken over or a duplicate, and the RT2 it stood aside for, if any,
// is installed. A MAC the applier has nothing on returns at once.
func (a *Applier) ReleaseLocalMAC(bdID uint16, mac net.HardwareAddr) {
	a.releaseLocalMAC(macDPKey{bdID: bdID, mac: mac.String()}, true)
}

// ReleaseGoneLocalMACs does what ReleaseLocalMAC does for each MAC the
// applier watches whose local entry is gone, except that a duplicate stays
// one: the data plane turns a local entry remote without an event (the host
// moved to another PE), and a duplicate has no local entry while the RT2
// holds it. The FDB watcher calls it from each reconciliation pass. It
// visits only the watched MACs: those taken over, those an RT2 stands aside
// for, and those that moved within macDupWindow.
func (a *Applier) ReleaseGoneLocalMACs() {
	t := a.evpn.mobility
	t.seqMu.Lock()
	watched := slices.Collect(maps.Keys(t.watched))
	t.seqMu.Unlock()
	for _, mk := range watched {
		a.releaseLocalMAC(mk, false)
	}
}

func (a *Applier) releaseLocalMAC(mk macDPKey, endDuplicate bool) {
	t := a.evpn.mobility
	if !t.isWatched(mk) {
		return
	}
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)
	if a.localEntry(mk) {
		return
	}
	if m := t.macs[mk]; m != nil {
		m.claimed = false
		m.duplicate = m.duplicate && !endDuplicate
	}
	t.publish(mk, 0)
	t.tidy(mk)
	if _, held := a.evpn.fdbFrom[mk]; !held {
		if fk, st, ok := a.survivingContrib(mk, evpnFdbKey{}); ok && !a.installEVPNFdb(fk, st) {
			a.evpn.routePending[fk.route()] = struct{}{}
			a.evpn.writeFailed = true
		}
	}
	a.unwatchIfIdle(mk)
}

// unwatchIfIdle stops watching mk once it has no mobility state and no RT2
// stands aside for it.
func (a *Applier) unwatchIfIdle(mk macDPKey) {
	t := a.evpn.mobility
	if t.macs[mk] != nil {
		return
	}
	if _, held := a.evpn.fdbFrom[mk]; held || len(a.evpn.macContribs[mk]) == 0 {
		t.unwatch(mk)
	}
}

// forgetMobility ends what the RT2s of mk held up once none is left: a
// duplicate ends with them. A MAC taken over keeps its sequence number for
// as long as it is local. Caller holds evpnMu.
func (a *Applier) forgetMobility(mk macDPKey) {
	t := a.evpn.mobility
	if m := t.macs[mk]; m != nil {
		m.duplicate = false
		t.tidy(mk)
	}
	a.unwatchIfIdle(mk)
}

// routeMobility returns the highest MAC Mobility sequence number of the
// paths of the RT2 k, one per neighbor, and whether one of them is sticky.
// An installed RT2 carries these, not those of the path it is installed
// over: GoBGP checks the number of a local RT2 against every path it holds,
// and the paths of one NLRI are one advertisement.
func (a *Applier) routeMobility(k evpnRouteKey) (uint32, bool) {
	var seq uint32
	sticky := false
	for _, p := range a.evpn.paths[k] {
		seq = max(seq, p.route.MobilitySeq)
		sticky = sticky || p.route.Sticky
	}
	return seq, sticky
}

// remoteMobility returns the highest sequence number of the RT2s installed
// for mk and whether one of them is sticky. The paths they have now count
// too: a replacement whose write failed leaves the old state installed until
// the tracked pass. Whether taking the MAC is a move goes by the RT2 that
// holds it: one from a segment this PE attaches is not.
func (a *Applier) remoteMobility(mk macDPKey) (uint32, bool) {
	var seq uint32
	sticky := false
	for fk := range a.evpn.macContribs[mk] {
		st := a.evpn.fdb[fk]
		rseq, rsticky := a.routeMobility(fk.route())
		seq = max(seq, st.seq, rseq)
		sticky = sticky || st.sticky || rsticky
	}
	return seq, sticky
}

func (a *Applier) attachedSegment(esi [bpf.ESILen]byte) *bpf.EsiEntry {
	if esi == ([bpf.ESILen]byte{}) {
		return nil
	}
	e, err := a.fdbBd.GetEsi(esi)
	if err != nil || e == nil || e.LocalAttached == 0 {
		return nil
	}
	return e
}

func (a *Applier) localSegment(esi [bpf.ESILen]byte) bool {
	return a.attachedSegment(esi) != nil
}

// localEntry reports whether fdb_map holds a local entry for mk that no
// owner holds: one the bridge or the data plane learned.
func (a *Applier) localEntry(mk macDPKey) bool {
	r, ok := a.fdbBd.(localFdbReader)
	if !ok {
		return false
	}
	mac, err := net.ParseMAC(mk.mac)
	if err != nil {
		return false
	}
	e, err := r.GetFdb(mk.bdID, mac)
	if err != nil || e.IsRemote != 0 || e.IsStatic != 0 || e.Oif == 0 {
		return false
	}
	_, owned, err := a.fdbBd.GetFdbOwner(mk.bdID, mac)
	return err == nil && !owned
}

// standsAside reports whether the RT2 st must not write the entry of its
// MAC, because the MAC is local and st does not win over it: st is from a
// segment this PE attaches, or is not sticky and has no higher sequence
// number than the local RT2. The entry is not this applier's while it stands
// aside. overLocal reports that st wins over a local MAC: once its entry is
// written, tookLocalMAC records the move. Caller holds evpnMu.
func (a *Applier) standsAside(st evpnFdbState) (aside, overLocal bool) {
	mk := st.dpKey()
	t := a.evpn.mobility
	m := t.macs[mk]
	if m != nil && m.duplicate {
		return false, false
	}
	if _, held := a.evpn.fdbFrom[mk]; held && (m == nil || !m.claimed) {
		return false, false // the entry is this applier's
	}
	if !a.localEntry(mk) {
		return false, false
	}
	// Compare and reserve the remote win together. Do not hold seqMu
	// across the FDB write. On success tookLocalMAC releases the claim.
	attached := a.localSegment(st.esi)
	t.seqMu.Lock()
	local, held := t.seqs[mk]
	if !attached && (st.sticky || st.seq > local.Sequence) {
		if held {
			local.Displacing = true
			t.seqs[mk] = local
		}
		t.seqMu.Unlock()
		return false, true
	}
	t.watched[mk] = struct{}{}
	if !held {
		t.startClaimLocked(mk, 0)
	}
	t.seqMu.Unlock()
	a.evpn.dropFDBSource(mk)
	return true, false
}

func (t *mobilityTable) cancelDisplacement(mk macDPKey) {
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	if claim, held := t.seqs[mk]; held {
		claim.Displacing = false
		t.seqs[mk] = claim
	}
}

// tookLocalMAC records that the RT2 st wrote its entry over a local MAC: the
// MAC moved to another PE. Caller holds evpnMu.
func (a *Applier) tookLocalMAC(st evpnFdbState) {
	mk := st.dpKey()
	t := a.evpn.mobility
	m := t.get(mk)
	if t.moved(mk, m) {
		a.warnDuplicate(mk)
	}
	m.claimed = false
	t.publish(mk, 0)
	a.logger.Info("EVPN MAC moved from a local port to another PE",
		zap.Uint16("bd_id", mk.bdID), zap.String("mac", mk.mac), zap.Uint32("seq", st.seq), zap.Bool("sticky", st.sticky))
}
