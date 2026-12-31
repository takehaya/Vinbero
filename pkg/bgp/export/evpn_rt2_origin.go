package export

import (
	"net"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// fdbRow is what fdb_map holds for a MAC.
type fdbRow uint8

const (
	rowAbsent fdbRow = iota
	rowRemote
	rowLearned // local and dynamic
	rowStatic  // local, pinned by an operator
)

// acState is the state of a circuit as one bridge domain sees it.
type acState uint8

const (
	acNone  acState = iota // nothing is remembered
	acUp                   // in the domain
	acDown                 // in the domain
	acGone                 // no such circuit, for example a plain bridge port
	acMoved                // in another domain
)

type acFacts struct {
	state acState
	// segment is zero unless the circuit's segment has the option. It is
	// zero too for a row that cannot tell the circuits of its port apart.
	segment esiID
	covered bool // the segment's per-ES A-D route covers the domain
}

// rt2Facts are the present facts decideRT2 depends on.
type rt2Facts struct {
	auto bool // the domain has a circuit on a segment with the option
	row  fdbRow
	// at is the circuit a local row names. A static row may name only a
	// port: it is up there while any circuit of the domain on the port is.
	at   acFacts
	last acFacts // the remembered circuit
	here bool    // the row names the remembered circuit, or only its port
}

type acMemory uint8

const (
	memoryKeep acMemory = iota
	memorySet           // remember the circuit the row names
	memoryRelease
)

type rt2Decision struct {
	advertise bool
	esi       esiID
	// sequence puts the MAC's mobility sequence on a MAC+IP route too. The
	// host has a circuit on a segment with the option, even if esi is zero
	// for want of A-D coverage or for a pin.
	sequence bool
	memory   acMemory
}

// decideRT2 is the one place that decides whether a local MAC or MAC+IP is
// advertised, with which ESI, and what becomes of the circuit remembered for
// it: the last one on a segment with the option that the host was learned
// on. It reads nothing.
//
// An SVI neighbour outlives the FDB row of its MAC. Advertising it with ESI
// zero then looks like a move, and the healthy PEs of the segment withdraw
// their routes. So a missing row alone changes nothing: a host leaves its
// segment on a learn or a pin elsewhere, on opt-out or on loss of A-D
// coverage, and is withheld once its circuit is lost (down, removed or in
// another domain).
//
//	FDB row                           remembered  advertise  ESI      memory
//	(option off, row not read)        none        yes        zero     none
//	remote                            any         no                  release
//	absent                            none        yes        zero     none
//	absent                            up          yes        segment  keep
//	absent                            lost        no                  keep
//	learned, same circuit             lost        no                  keep
//	learned, same circuit             up          yes        segment  keep
//	learned, other circuit, up        any         yes        segment  set
//	learned, other circuit, down      any         no                  set
//	learned, same, no segment         up          yes        zero     keep
//	learned, other, no segment        any         yes        zero     release
//	static, same circuit or port      up          yes        zero     keep
//	static, same circuit or port      down        no                  keep
//	static, same circuit or port      gone        yes        zero     release
//	static, other                     any         yes        zero     release
//
// "Option off" is a domain without a circuit on a segment with the option,
// and a host without a remembered circuit. Such a host is treated as if the
// option did not exist. "segment" is zero while A-D does not cover the
// domain. "No segment" is a circuit on a segment without the option, a plain
// port, or a port whose circuits the row cannot tell apart. "Gone" is
// removed or in another domain: a pin there is an ordinary pin on a port
// without a circuit. A pin that names only the port of a circuit that is
// down counts as other while another circuit of the domain runs there.
//
// A MAC-only route never gets here without a local row
// (forgetGoneMACLocked), so the rows for an absent one are for MAC+IP.
func decideRT2(f rt2Facts) rt2Decision {
	onSegment := f.row == rowLearned && f.at.segment != esiID{}
	switch {
	case !f.auto && f.last.state == acNone:
		return rt2Decision{advertise: true}
	case f.row == rowRemote:
		return rt2Decision{memory: memoryRelease}
	case f.row == rowAbsent && f.last.state == acNone:
		return rt2Decision{advertise: true}
	case f.row == rowAbsent && f.last.state == acUp:
		return f.last.advertise(memoryKeep)
	case f.row == rowAbsent,
		f.here && f.at.state != acUp && (f.row == rowLearned || f.last.state == acDown):
		return rt2Decision{memory: memoryKeep}
	case onSegment && f.at.state == acUp:
		return f.at.advertise(memorySet)
	case onSegment && f.at.state == acDown:
		return rt2Decision{memory: memorySet}
	case f.here && f.last.state == acUp:
		return rt2Decision{advertise: true, sequence: f.last.segment != esiID{}, memory: memoryKeep}
	default:
		return rt2Decision{advertise: true, memory: memoryRelease}
	}
}

func (c acFacts) advertise(m acMemory) rt2Decision {
	d := rt2Decision{advertise: true, sequence: c.segment != esiID{}, memory: m}
	if c.covered {
		d.esi = c.segment
	}
	return d
}

// originLocked gathers the facts for key, applies the decision to the memory
// and returns the origin to advertise, or false to withhold the route.
func (e *EVPNExporter) originLocked(bd uint16, st *bdState, key bgp.EVPNMACKey) (rt2Origin, bool) {
	f, at, known := e.rt2FactsLocked(bd, st, key)
	d := decideRT2(f)
	switch d.memory {
	case memorySet:
		if st.learnedOn == nil {
			st.learnedOn = make(map[bgp.EVPNMACKey]bpf.HeadendL2Key)
		}
		st.learnedOn[key] = at
	case memoryRelease:
		delete(st.learnedOn, key)
	}
	if d.advertise && !known && !st.warnedAC {
		e.logger.Warn("cannot identify the learned circuit, advertising ESI zero", zap.Uint16("bd_id", bd))
		st.warnedAC = true
	}
	o := rt2Origin{esi: d.esi}
	if key.IPAddr == "" || d.sequence {
		o.seq = e.localMACSeqLocked(bd, key)
	}
	return o, d.advertise
}

// rt2FactsLocked also returns the circuit the row names, and whether the
// circuit that decides (for an absent row the remembered one) is known. With
// the option off it reads nothing, so an ordinary PE pays nothing here.
func (e *EVPNExporter) rt2FactsLocked(bd uint16, st *bdState, key bgp.EVPNMACKey) (f rt2Facts, at bpf.HeadendL2Key, known bool) {
	last, tracked := st.learnedOn[key]
	f.auto = e.ad.enabled[bd] > 0
	if !f.auto && !tracked {
		return f, at, true
	}
	lastKnown := false
	if tracked {
		f.last, lastKnown = e.acFactsLocked(bd, last)
	}
	at, f.row = e.fdbRowLocked(bd, key.MAC)
	if f.row == rowAbsent {
		return f, at, lastKnown
	}
	f.at, known = e.acFactsLocked(bd, at)
	if at.VlanId == 0 && e.ad.portBD[at.Ifindex][bd] > 1 {
		// A row learned on a port with several circuits has VLAN zero, as
		// has one learned on the untagged circuit.
		f.at.segment, f.at.covered, known = esiID{}, false, false
	}
	f.here = at == last // never with nothing remembered: a local row names a port
	if f.row == rowStatic {
		known = true // a pin needs no circuit
		if at.VlanId == 0 {
			f.here = at.Ifindex == last.Ifindex
			if e.livePortInBDLocked(at.Ifindex, bd) {
				f.at.state = acUp
			}
		}
	}
	return f, at, known
}

// acFactsLocked describes circuit k for bd, and reports whether it is one of
// the domain's.
func (e *EVPNExporter) acFactsLocked(bd uint16, k bpf.HeadendL2Key) (acFacts, bool) {
	c, found := e.ad.ports[k.Ifindex][k.VlanId]
	f := acFacts{state: acUp}
	switch {
	case !found:
		f.state = acGone
	case c.bd != bd:
		f.state = acMoved
	case !c.up:
		f.state = acDown
	}
	known := c.bd == bd
	if s := e.ad.segments[c.esi]; known && s != nil {
		f.segment, f.covered = c.esi, s.covered[bd]
	}
	return f, known
}

func (e *EVPNExporter) livePortInBDLocked(port uint32, bd uint16) bool {
	for _, c := range e.ad.ports[port] {
		if c.up && c.bd == bd {
			return true
		}
	}
	return false
}

// fdbRowLocked reads the FDB row of mac, and the circuit a local row names.
func (e *EVPNExporter) fdbRowLocked(bd uint16, mac string) (bpf.HeadendL2Key, fdbRow) {
	r, ok := e.sidOps.(fdbEntryReader)
	if !ok {
		return bpf.HeadendL2Key{}, rowAbsent
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return bpf.HeadendL2Key{}, rowAbsent
	}
	f, err := r.GetFdb(bd, hw)
	switch {
	case err != nil:
		return bpf.HeadendL2Key{}, rowAbsent
	case f.IsRemote != 0:
		return bpf.HeadendL2Key{}, rowRemote
	case f.Oif == 0:
		return bpf.HeadendL2Key{}, rowAbsent
	}
	k := bpf.HeadendL2Key{Ifindex: f.Oif, VlanId: f.PeerIndex}
	if f.IsStatic != 0 {
		return k, rowStatic
	}
	return k, rowLearned
}
