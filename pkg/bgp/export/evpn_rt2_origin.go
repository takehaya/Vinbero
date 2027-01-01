package export

import (
	"errors"
	"maps"
	"net"
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// fdbRow is what fdb_map holds for a MAC.
type fdbRow uint8

const (
	rowAbsent fdbRow = iota
	rowRemote
	rowTied    // remote, but not a move of the host (tiedLocked)
	rowLearned // local and dynamic
	rowStatic  // local, pinned by an operator
)

func (r fdbRow) local() bool { return r == rowLearned || r == rowStatic }

// attachment is what a host's circuit means for its routes. "Segment" is
// short for a segment with the option.
type attachment uint8

const (
	atPlain   attachment = iota // on no segment
	atUnknown                   // no row, and not known to be on a segment
	atUp                        // on a segment, the circuit runs
	atMaybe                     // the circuit runs, and may be on a segment
	atDown                      // on a segment or atMaybe, but it does not run
	atLost                      // as atDown, but the circuit left the domain
)

// rt2Facts are the present facts decideRT2 depends on.
type rt2Facts struct {
	row fdbRow
	// at describes the circuit a local row names, and for any other row the
	// one the host's last local row named.
	at      attachment
	segment esiID // with atUp
	covered bool  // the segment's per-ES A-D route covers the domain
}

type rt2Decision struct {
	advertise bool
	esi       esiID
	// segment: the host is on a running circuit of a segment, even if esi is
	// zero for want of A-D coverage. Its MAC+IP routes then carry the MAC's
	// mobility sequence too, and GoBGP adds its routes as a segment's.
	segment bool
	// yield: do not take the host over from another PE that advertises it.
	yield bool
}

// decideRT2 is the one place that decides whether this PE advertises a host,
// and with which ESI. The answer is for the MAC-only route and for every
// MAC+IP route of the host's MAC, so a host's routes never differ in ESI. It
// reads nothing.
//
// A host is on the circuit its local FDB row names. Without such a row it is
// still on the last one: an SVI neighbour outlives the row of its MAC, and
// advertising it with ESI zero then looks like a move, for which the healthy
// PEs of the segment withdraw their routes.
//
//	FDB row    circuit                           advertise  ESI
//	remote     any                               no
//	any other  on no segment                     yes        zero
//	absent     unknown                           yes (*)    zero
//	any other  on a segment, up                  yes        segment
//	any other  perhaps on a segment, up          yes        zero
//	any other  on or perhaps on a segment, down  no
//	any other  the same, but it left the domain  no
//
// "Segment" is one with the option, and its ESI is zero while A-D does not
// cover the domain. A host on no segment gets what it gets without the
// option. "Perhaps" is a row that names only its port while the port's
// circuits differ (bpf.PortSegment) and one is on a segment, and a circuit
// that was on a segment when the host's row appeared, and is no longer. What
// the domain remembers ends with the next row of the host, and does not count
// for a pin, which states where the host is: on a circuit that left, both are
// on no segment.
//
// (*) "Unknown" is a neighbour without a row that the domain does not remember
// on a segment, while the PE has a segment. It may be on one all the same, as
// after a restart, but withholding it would cut off a silent host that is not.
// So it is advertised, unless another PE advertises the MAC already. A plain
// push would take the MAC over, and a member of the same segment would neither
// take it back nor repair its routes.
//
// The MAC-only route ends with its row (forgetGoneMACLocked), so for that
// route the rows for an absent one do not apply. A remote row that is no move
// (tiedLocked) counts as an absent one.
func decideRT2(f rt2Facts) rt2Decision {
	switch {
	case f.row == rowRemote, f.at == atDown, f.at == atLost:
		return rt2Decision{}
	case f.at == atUnknown:
		return rt2Decision{advertise: true, yield: true}
	case f.at == atUp && f.covered:
		return rt2Decision{advertise: true, esi: f.segment, segment: true}
	default:
		return rt2Decision{advertise: true, segment: f.at == atUp}
	}
}

// lastCircuit is what a domain remembers of a MAC whose last local row named
// a circuit that was, or perhaps was, on a segment: that circuit, and the ESI
// of its routes. It outlives the row, the neighbour and a re-enable of the
// domain, and ends with a row that puts the MAC on no segment.
type lastCircuit struct {
	at      bpf.HeadendL2Key
	rowGone bool // the row went, so a local row is a new one
	esi     esiID
	tied    time.Time // when the repair worker found the row to be a tie
}

// maxDeparted bounds the circuits a domain remembers of MACs that have
// neither an FDB row nor a neighbour any more. They matter when the
// neighbours are read again, for example after the IRB was taken away.
const maxDeparted = 1 << 14

// hostDecision is decideRT2's answer for one MAC.
type hostDecision struct {
	rt2Decision
	row       fdbRow
	changed   bool                    // all routes of the MAC need it, not only the one asked for
	claim     bgp.MACClaim            // the learn this batch must still own
	raised    bool                    // a successful install advanced this claim
	refreshed map[bgp.EVPNMACKey]bool // guarded restores in this IRB change
}

// decideLocked gathers the facts for mac, decides, and remembers the circuit
// a local row names. After a remote row the host stays on its last circuit,
// but waits for an event to be advertised again, as without the option.
func (e *EVPNExporter) decideLocked(bd uint16, st *bdState, mac string) hostDecision {
	f, at, clear := e.rt2FactsLocked(bd, st, mac)
	return e.rememberDecisionLocked(bd, st, mac, f, at, clear)
}

func (e *EVPNExporter) rememberDecisionLocked(bd uint16, st *bdState, mac string, f rt2Facts, at bpf.HeadendL2Key, clear bool) hostDecision {
	d := hostDecision{rt2Decision: decideRT2(f), row: f.row}
	elsewhere, unsettled := st.unsettled[mac]
	if f.row == rowRemote {
		st.lostRow(mac)
		if !elsewhere {
			delete(st.unsettled, mac)
		}
		return d
	}
	d.changed = unsettled || !d.advertise || d.esi != st.onSegment[mac].esi
	if d.advertise && !d.yield {
		delete(st.unsettled, mac)
	} else {
		st.unsettled[mac] = false
	}
	if f.at == atPlain || f.at == atUnknown {
		delete(st.onSegment, mac)
	} else {
		last := lastCircuit{at: at, rowGone: !f.row.local(), esi: d.esi}
		if f.row == rowTied {
			last.tied = st.onSegment[mac].tied
		}
		st.onSegment[mac] = last
	}
	if d.advertise && e.ad.enabled[bd] > 0 && f.row == rowLearned && !clear && !st.warnedAC {
		e.logger.Warn("cannot identify the learned circuit, advertising ESI zero", zap.Uint16("bd_id", bd))
		st.warnedAC = true
	}
	return d
}

// rt2FactsLocked also returns the circuit the facts are about, and whether it
// is one of the domain's and beyond doubt.
func (e *EVPNExporter) rt2FactsLocked(bd uint16, st *bdState, mac string) (f rt2Facts, at bpf.HeadendL2Key, clear bool) {
	f.row, at = e.fdbRowLocked(bd, st, mac)
	last, known := st.onSegment[mac]
	if at.Ifindex == 0 {
		at = last.at
	}
	c, found, clear := e.circuitLocked(bd, at)
	s := e.ad.segments[c.esi]
	perhaps := s != nil || !clear && e.portOnSegmentLocked(bd, at.Ifindex) || known && last.still(f.row, at, found)
	switch {
	case !perhaps && f.row == rowAbsent && len(e.ad.segments) > 0:
		f.at = atUnknown
	case !perhaps:
		f.at = atPlain
	case !found:
		f.at = atLost
	case !c.up:
		f.at = atDown
	case s == nil:
		f.at = atMaybe
	default:
		f.at, f.segment, f.covered = atUp, c.esi, s.covered[bd]
	}
	return f, at, found && clear
}

// still reports whether a row names the circuit the host was last on, which
// need not be in the domain any more (found). A MAC learned after that has
// VLAN zero in its row, so a row with a VLAN that is not found is older, even
// if the row before it is known to be gone. It can also have replaced one
// that named only the port.
func (l lastCircuit) still(row fdbRow, at bpf.HeadendL2Key, found bool) bool {
	switch {
	case !row.local():
		return true
	case row == rowStatic || l.rowGone && (found || at.VlanId == 0):
		return false
	default:
		return at == l.at || !found && l.at == bpf.HeadendL2Key{Ifindex: at.Ifindex}
	}
}

// circuitLocked returns circuit k of domain bd, and whether the domain has
// it. An FDB row has VLAN zero when its MAC was learned on the untagged
// circuit, and also when only the port is known, so k then stands for all
// circuits of the port in the domain. clear is false if they are not all on
// the same segment or all on none. Its ESI is then zero.
func (e *EVPNExporter) circuitLocked(bd uint16, k bpf.HeadendL2Key) (c circuit, found, clear bool) {
	vids := e.ad.ports[k.Ifindex]
	if k.VlanId != 0 {
		if c = vids[k.VlanId]; c.bd != bd {
			return circuit{}, false, true
		}
		return c, true, true
	}
	on := e.ad.portBD[k.Ifindex][bd]
	c.bd = bd
	c.esi, clear = bpf.PortSegment(func(yield func(esiID) bool) {
		for _, vid := range on {
			if !yield(vids[vid].esi) {
				return
			}
		}
	})
	c.up = slices.ContainsFunc(on, func(vid uint16) bool { return vids[vid].up })
	return c, len(on) > 0, clear
}

// portOnSegmentLocked reports whether a circuit of the port in domain bd is
// on a segment with the option.
func (e *EVPNExporter) portOnSegmentLocked(bd uint16, port uint32) bool {
	return slices.ContainsFunc(e.ad.portBD[port][bd], func(vid uint16) bool {
		return e.ad.segments[e.ad.ports[port][vid].esi] != nil
	})
}

// fdbEntryReader is the part of the map operations that reads one fdb_map
// entry. A SidOps without it vouches for every MAC.
type fdbEntryReader interface {
	GetFdb(bdID uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error)
}

// fdbRowLocked reads the FDB row of mac, and the circuit a local row names,
// zero for a row without a port.
func (e *EVPNExporter) fdbRowLocked(bd uint16, st *bdState, mac string) (fdbRow, bpf.HeadendL2Key) {
	r, ok := e.sidOps.(fdbEntryReader)
	if !ok {
		return rowLearned, bpf.HeadendL2Key{}
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return rowAbsent, bpf.HeadendL2Key{}
	}
	f, err := r.GetFdb(bd, hw)
	if err != nil || f == nil {
		return rowAbsent, bpf.HeadendL2Key{}
	}
	if f.IsRemote != 0 {
		if f.Esi == (esiID{}) && e.tiedLocked(st, mac) {
			return rowTied, bpf.HeadendL2Key{}
		}
		return rowRemote, bpf.HeadendL2Key{}
	}
	k := bpf.HeadendL2Key{Ifindex: f.Oif, VlanId: f.PeerIndex}
	if f.IsStatic != 0 {
		return rowStatic, k
	}
	return rowLearned, k
}

// tieWait bounds how long a remote row counts as a tie, from when the repair
// worker finds it (settleTiesLocked). It gives another member of the segment a
// few runs of its own worker.
const tieWait = 3 * repairPause

// tiedLocked reports whether the RT2 behind a remote row with ESI zero leaves
// the host on its segment here. A member that restarts advertises a silent
// host like that until its worker finds the host behind this PE
// (yieldSegmentHostsLocked), and would keep it if this PE withdrew its routes
// first. A move has a higher sequence number, for which GoBGP withdraws them.
func (e *EVPNExporter) tiedLocked(st *bdState, mac string) bool {
	r, ok := e.evpn.(macRepairer)
	last := st.onSegment[mac]
	if !ok || last.esi == (esiID{}) || !last.tied.IsZero() && time.Since(last.tied) >= tieWait {
		return false
	}
	for key := range st.hostsByMAC[mac] {
		if _, live := r.MACPublication(key, last.esi); live {
			return true
		}
	}
	return false
}

// A learned takeover needs the same atomic sequence check and boot
// reservations as a segment, even on a port with ESI zero.
func (d hostDecision) guarded(seq uint32) bool {
	return d.segment || d.row == rowLearned && seq > 0
}

// A peer can take the MAC back between two pushes. Stop the batch on
// release or replacement, even when the next learn reuses the number.
func (e *EVPNExporter) originOfLocked(bd uint16, key bgp.EVPNMACKey, d *hostDecision) (rt2Origin, bool) {
	o := rt2Origin{esi: d.esi}
	if key.IPAddr == "" || d.segment || d.row == rowLearned {
		claim := e.localMACClaimLocked(bd, key)
		if claim.Displacing || d.row == rowLearned && d.claim != (bgp.MACClaim{}) && claim != d.claim {
			return o, false
		}
		d.claim = claim
		o.seq = claim.Sequence
	}
	return o, true
}

// compareMACKeys keeps a MAC's addresses together. A refusal alone must
// not restart the entire batch for each address. The FDB can change
// independently of the exporter lock, including on a first learn at zero.
type rt2Pass struct {
	mac   string
	facts rt2Facts
	at    bpf.HeadendL2Key
	d     hostDecision
	force bool
}

func (e *EVPNExporter) prepareHostLocked(bd uint16, st *bdState, mac string, pass *rt2Pass) *hostDecision {
	f, at, clear := e.rt2FactsLocked(bd, st, mac)
	if pass.mac == mac && pass.facts == f && pass.at == at {
		return &pass.d
	}
	pass.mac, pass.facts, pass.at = mac, f, at
	pass.d = e.rememberDecisionLocked(bd, st, mac, f, at, clear)
	if pass.d.changed {
		if pass.force {
			pass.d.refreshed = make(map[bgp.EVPNMACKey]bool)
		}
		pass.d = e.putAllLocked(bd, st, mac, pass.d)
	}
	return &pass.d
}

// Force new IRB attributes except on routes already restored with them.
func (e *EVPNExporter) advertiseLocked(bd uint16, st *bdState, key bgp.EVPNMACKey, pass *rt2Pass) error {
	d := e.prepareHostLocked(bd, st, key.MAC, pass)
	return e.putLocked(bd, st, key, d, pass.force && !d.refreshed[key])
}

// putAllLocked gives every route of mac the decision d. When that fails for a
// changed one, the next decision to advertise counts as a change again. The mark
// of a route left to another PE stays, whatever happened to the others. A
// MAC-only route whose row is gone is left alone, as this can be the event of
// a neighbour. As without the option, the next pass withdraws the route if the
// MAC has no local row by then.
func (e *EVPNExporter) putAllLocked(bd uint16, st *bdState, mac string, d hostDecision) hostDecision {
	var errs []error
	if key := st.macKey(mac); st.isLocal(key) && d.row.local() {
		errs = append(errs, e.putOneLocked(bd, st, key, &d, false))
	}
	if hosts := st.hostsByMAC[mac]; len(hosts) > 0 {
		for _, key := range slices.SortedFunc(maps.Keys(hosts), compareMACKeys) {
			errs = append(errs, e.putOneLocked(bd, st, key, &d, false))
		}
	}
	e.catchUpLocked(bd, st, mac, &d)
	if d.changed && !st.unsettled[mac] && errors.Join(errs...) != nil {
		st.unsettled[mac] = false
	}
	d.raised = false
	return d
}

func (e *EVPNExporter) putLocked(bd uint16, st *bdState, key bgp.EVPNMACKey, d *hostDecision, force bool) error {
	err := e.putOneLocked(bd, st, key, d, force)
	e.catchUpLocked(bd, st, key.MAC, d)
	d.raised = false
	return err
}

// A peer can advance between any two installs. Later routes already read
// the new claim. Revisit earlier publications once, without admitting new
// keys or recursing if the peer advances again. The next FDB announcement
// retries any remaining differences using the then-current row and claim.
func (e *EVPNExporter) catchUpLocked(bd uint16, st *bdState, mac string, d *hostDecision) {
	if !d.raised || d.row != rowLearned || !d.advertise {
		return
	}
	refresh := func(key bgp.EVPNMACKey, sent map[bgp.EVPNMACKey]rt2Origin) {
		was, ok := sent[key]
		if ok && was.seq < d.claim.Sequence && st.isLocal(key) {
			_ = e.putOneLocked(bd, st, key, d, false)
		}
	}
	refresh(st.macKey(mac), st.advertised)
	for key := range st.hostsByMAC[mac] {
		refresh(key, st.advertisedHosts)
	}
}

func (e *EVPNExporter) putOneLocked(bd uint16, st *bdState, key bgp.EVPNMACKey, d *hostDecision, force bool) error {
	if key.IPAddr == "" {
		return e.putMACLocked(bd, st, key, d)
	}
	return e.putHostLocked(bd, st, key, d, force)
}

// recheckLocked decides the host of an advertised RT2 again, for the
// periodic pass: "fdb create", "fdb delete" and the data plane change a row
// without an event. As without the option, the pass withdraws a route whose
// MAC is a remote entry, and leaves the sequence of a host on no segment to
// the event that announces it. With it, the pass also withdraws a route whose
// MAC, neighbour or IRB left, or that is held back, and rewrites one with
// another ESI than decided, if that failed before. The caller holds e.mu.
func (e *EVPNExporter) recheckLocked(bd uint16, st *bdState, key bgp.EVPNMACKey, pass *rt2Pass) {
	d := e.prepareHostLocked(bd, st, key.MAC, pass)
	host, stale := key.IPAddr != "", st.sentESI(key) != d.esi
	left := !st.isLocal(key) || host && !irbExportReady(e.irbCfg[bd])
	gone := d.row == rowRemote || !host && !d.row.local() || left && (stale || e.usesSegmentsLocked(bd, st))
	// Once the learn is gone there may be no further announcement
	// of this neighbour to replace the old SID.
	retry := host && !left && d.row != rowLearned && st.retryIRB[key]
	switch {
	case gone && host:
		_ = e.withdrawHostLocked(bd, st, key)
	case gone:
		st.forgetMAC(key)
		_ = e.withdrawMACLocked(bd, st, key)
	case !d.changed && (d.segment || stale || retry):
		_ = e.putLocked(bd, st, key, d, false)
	case host && !d.segment && d.row != rowLearned:
		// A plain neighbour can outlive the learned row. Retire the
		// takeover used for deduplication without sending an UPDATE.
		if was, ok := st.advertisedHosts[key]; ok && was.esi == (esiID{}) && was.seq != 0 {
			was.seq = 0
			st.advertisedHosts[key] = was
		}
	}
}

// recheckUnsettledLocked decides the hosts again whose routes the option
// holds back, as a pin can appear for one without an event, those whose last
// change failed, and those that may have been left to another PE.
func (e *EVPNExporter) recheckUnsettledLocked(bd uint16, st *bdState) {
	for _, mac := range slices.Sorted(maps.Keys(st.unsettled)) {
		if !st.present(mac) {
			delete(st.unsettled, mac)
			continue
		}
		d := e.decideLocked(bd, st, mac)
		if !d.row.local() {
			st.forgetMAC(st.macKey(mac))
		}
		if d.changed {
			e.putAllLocked(bd, st, mac, d)
		}
	}
}

// usesSegmentsLocked reports whether the ESI of a host in the domain can
// depend on a segment with the option. Any other domain keeps the timing it
// has without the option.
func (e *EVPNExporter) usesSegmentsLocked(bd uint16, st *bdState) bool {
	return e.ad.enabled[bd] > 0 || len(st.onSegment) > 0
}

func (st *bdState) macKey(mac string) bgp.EVPNMACKey {
	return bgp.EVPNMACKey{RD: st.binding.RD, MAC: mac}
}

// isLocal reports whether the bridge still holds the MAC of a MAC-only key,
// or the SVI the neighbour of a MAC+IP key.
func (st *bdState) isLocal(key bgp.EVPNMACKey) bool {
	local := st.local
	if key.IPAddr != "" {
		local = st.localHosts
	}
	_, ok := local[key]
	return ok
}

// sentESI is the ESI the advertised RT2 key carries.
func (st *bdState) sentESI(key bgp.EVPNMACKey) esiID {
	if key.IPAddr != "" {
		return st.advertisedHosts[key].esi
	}
	return st.advertised[key].esi
}

// present reports whether mac has a route to advertise or to hold back.
func (st *bdState) present(mac string) bool {
	return st.isLocal(st.macKey(mac)) || len(st.hostsByMAC[mac]) > 0
}

// hostAdvertised reports whether a MAC+IP route of a neighbour with mac is
// advertised.
func (st *bdState) hostAdvertised(mac string) bool {
	for key := range st.hostsByMAC[mac] {
		if _, ok := st.advertisedHosts[key]; ok {
			return true
		}
	}
	return false
}

// lostRow records that the row that named mac's last circuit is gone.
func (st *bdState) lostRow(mac string) {
	if last, ok := st.onSegment[mac]; ok {
		last.rowGone = true
		st.onSegment[mac] = last
	}
}

// forgetMAC drops what the exporter follows of a MAC the bridge no longer
// holds. Its last circuit stays for the MAC+IP routes.
func (st *bdState) forgetMAC(key bgp.EVPNMACKey) {
	st.lostRow(key.MAC)
	delete(st.local, key)
	st.waiting.remove(key)
	delete(st.refused, key)
}

// trimDeparted keeps the memory of departed MACs within maxDeparted.
func (st *bdState) trimDeparted() {
	if len(st.onSegment) <= maxDeparted {
		return
	}
	departed := 0
	for mac := range st.onSegment {
		if st.present(mac) {
			continue
		}
		if departed++; departed > maxDeparted {
			delete(st.onSegment, mac)
		}
	}
}
