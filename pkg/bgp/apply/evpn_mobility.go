package apply

import (
	"maps"
	"math"
	"net"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// MAC Mobility (RFC 7432 Sec. 15). A MAC this PE learns on a local port
// replaces the entry a received RT2 installed for it, and this PE advertises
// it with a sequence number one above the highest the RT2s carry. A received
// RT2 replaces a local MAC only with a higher sequence number than the one
// this PE advertises for it (0 for a MAC it never took over), or when it is
// sticky. An RT2 whose ESI is a segment this PE attaches is not a move: the
// host is local to both PEs (RFC 7432 Sec. 14.1), so it never writes over
// a local MAC and a takeover from it raises no sequence number. A MAC that
// moves macDupMoves times within macDupWindow is a duplicate: the RT2 holds
// it, as an RT2 always did before, until the local entry is gone or no RT2
// is left.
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
	// an RT2, and seq is the sequence number it advertises for it then.
	claimed bool
	seq     uint32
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
	seqs    map[macDPKey]uint32
	watched map[macDPKey]struct{}
}

func newMobilityTable() *mobilityTable {
	return &mobilityTable{
		macs:    make(map[macDPKey]*macMobility),
		now:     time.Now,
		seqs:    make(map[macDPKey]uint32),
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
	delete(t.watched, mk)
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
	if seq == 0 {
		delete(t.seqs, mk)
		return
	}
	t.seqs[mk] = seq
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
// a local MAC: one above the highest the RT2s carried when it took the MAC
// over, 0 for a MAC it did not take over. The EVPN exporter reads it for
// each RT2 it pushes.
func (a *Applier) LocalMACSeq(bdID uint16, mac net.HardwareAddr) uint32 {
	t := a.evpn.mobility
	t.seqMu.Lock()
	defer t.seqMu.Unlock()
	return t.seqs[macDPKey{bdID: bdID, mac: mac.String()}]
}

// ClaimLocalMAC is how a MAC seen on a local port takes the place of the
// entry an RT2 installed for it: the FDB watcher calls it when it could not
// write the local entry over the RT2's. It removes that entry, so the caller
// can write the local one, and records the sequence number the local RT2 is
// to carry. It refuses, and leaves the entry, when no RT2 of this applier
// holds the MAC, an RT2 for it is sticky, the sequence number cannot be
// raised, or the move makes the MAC a duplicate.
func (a *Applier) ClaimLocalMAC(bdID uint16, mac net.HardwareAddr) bool {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	mk := macDPKey{bdID: bdID, mac: mac.String()}
	if _, held := a.evpn.fdbFrom[mk]; !held {
		return false
	}
	t := a.evpn.mobility
	m := t.get(mk)
	defer t.tidy(mk)
	seq, sticky, moves := a.remoteMobility(mk)
	if m.duplicate || sticky || (moves && seq == math.MaxUint32) {
		return false
	}
	if moves && t.moved(mk, m) {
		a.logger.Warn("EVPN MAC moves too often between a local port and another PE; the RT2 keeps it until the local host is gone",
			zap.Uint16("bd_id", bdID), zap.String("mac", mk.mac), zap.Int("moves", macDupMoves), zap.Duration("within", macDupWindow))
		return false
	}
	if err := a.fdbBd.DeleteFdbOwned(bdID, mac, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
		a.logger.Error("remove the EVPN entry of a MAC seen on a local port", zap.String("mac", mk.mac), zap.Error(err))
		return false
	}
	delete(a.evpn.fdbFrom, mk)
	delete(a.evpn.fdbUnknown, mk)
	if moves {
		seq++
	}
	m.claimed, m.seq = true, seq
	t.publish(mk, m.seq)
	a.logger.Info("EVPN MAC moved to a local port",
		zap.Uint16("bd_id", bdID), zap.String("mac", mk.mac), zap.Uint32("seq", m.seq))
	return true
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
		if m.claimed {
			m.claimed, m.seq = false, 0
			t.publish(mk, 0)
		}
		m.duplicate = m.duplicate && !endDuplicate
	}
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

// remoteMobility returns the highest sequence number of the RT2s installed
// for mk, whether one of them is sticky, and whether one is from a segment
// this PE does not attach, so that taking the MAC from it is a move.
func (a *Applier) remoteMobility(mk macDPKey) (uint32, bool, bool) {
	var seq uint32
	sticky, moves := false, false
	for fk := range a.evpn.macContribs[mk] {
		st := a.evpn.fdb[fk]
		seq = max(seq, st.seq)
		sticky = sticky || st.sticky
		moves = moves || !a.localSegment(st.esi)
	}
	return seq, sticky, moves
}

// localSegment reports whether esi is a multi-homed segment this PE attaches.
func (a *Applier) localSegment(esi [bpf.ESILen]byte) bool {
	if esi == ([bpf.ESILen]byte{}) {
		return false
	}
	e, err := a.fdbBd.GetEsi(esi)
	return err == nil && e != nil && e.LocalAttached != 0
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
// number than the local RT2. An RT2 that wins over a local MAC counts as a
// move. The entry is not this applier's
// while it stands aside. Caller holds evpnMu.
func (a *Applier) standsAside(st evpnFdbState) bool {
	mk := st.dpKey()
	t := a.evpn.mobility
	m := t.macs[mk]
	if m != nil && m.duplicate {
		return false
	}
	if _, held := a.evpn.fdbFrom[mk]; held && (m == nil || !m.claimed) {
		return false // the entry is this applier's
	}
	if !a.localEntry(mk) {
		return false
	}
	var local uint32
	if m != nil && m.claimed {
		local = m.seq
	}
	if a.localSegment(st.esi) || (!st.sticky && st.seq <= local) {
		delete(a.evpn.fdbFrom, mk)
		t.watch(mk)
		return true
	}
	m = t.get(mk)
	if t.moved(mk, m) {
		a.logger.Warn("EVPN MAC moves too often between a local port and another PE; the RT2 keeps it until the local host is gone",
			zap.Uint16("bd_id", mk.bdID), zap.String("mac", mk.mac), zap.Int("moves", macDupMoves), zap.Duration("within", macDupWindow))
	}
	m.claimed, m.seq = false, 0
	t.publish(mk, 0)
	a.logger.Info("EVPN MAC moved from a local port to another PE",
		zap.Uint16("bd_id", mk.bdID), zap.String("mac", mk.mac), zap.Uint32("seq", st.seq), zap.Bool("sticky", st.sticky))
	return false
}
