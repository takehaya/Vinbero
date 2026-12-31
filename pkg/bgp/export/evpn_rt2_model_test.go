package export

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// esiModel drives two exporters through the same events over one fdb_map. on
// has segments with the option, off has the same segments without it. The
// model keeps its own circuits, and derives from them what on may advertise.
type esiModel struct {
	t       *testing.T
	on, off *EVPNExporter
	fdb     map[string]*bpf.FdbEntry
	circ    map[bpf.HeadendL2Key]circuit
	down    map[uint32]bool
	option  map[esiID]bool
	neigh   map[string]map[netip.Addr]bool
	log     []string
}

var modelSegments = []esiID{{0, 1}, {0, 2}}

// Hosts 0 and 1 are single-homed: they only appear on port 9, whose circuits
// are on no segment, and on port 6, which has none. The others go anywhere.
// Port 7 has two circuits, and the segment of the second one varies.
var (
	singleHomed = []bpf.HeadendL2Key{{Ifindex: 9, VlanId: 10}, {Ifindex: 9, VlanId: 20}, {Ifindex: 9}, {Ifindex: 6}}
	multihomed  = []bpf.HeadendL2Key{{Ifindex: 7, VlanId: 10}, {Ifindex: 7, VlanId: 20}, {Ifindex: 7}, {Ifindex: 8, VlanId: 10}, {Ifindex: 8}}
)

const modelSingle = 2

func modelMAC(i int) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, byte(i + 1)} }

func newESIModel(t *testing.T) *esiModel {
	m := &esiModel{t: t, fdb: map[string]*bpf.FdbEntry{}, circ: map[bpf.HeadendL2Key]circuit{},
		down: map[uint32]bool{}, option: map[esiID]bool{}, neigh: map[string]map[netip.Addr]bool{}}
	seqs := fakeMobility{}
	for i := range 5 {
		seqs[modelMAC(i).String()] = uint32(i)
		m.neigh[modelMAC(i).String()] = map[netip.Addr]bool{}
	}
	for _, e := range []**EVPNExporter{&m.on, &m.off} {
		x, _, ops := newTestEVPNExporter(t)
		x.sidOps = &fdbEntrySidOps{fakeSidOps: ops, entries: m.fdb}
		x.evpn, x.mobility = new(adRecorder), seqs
		*e = x
	}
	for _, id := range modelSegments {
		m.setOption(id, true)
	}
	m.setCircuit(bpf.HeadendL2Key{Ifindex: 7, VlanId: 10}, circuit{bd: 100, esi: modelSegments[0]})
	m.setCircuit(bpf.HeadendL2Key{Ifindex: 8, VlanId: 10}, circuit{bd: 100, esi: modelSegments[1]})
	m.setCircuit(bpf.HeadendL2Key{Ifindex: 9, VlanId: 10}, circuit{bd: 100, esi: esiID{}})
	m.setCircuit(bpf.HeadendL2Key{Ifindex: 9, VlanId: 20}, circuit{bd: 100, esi: esiID{}})
	m.each(func(e *EVPNExporter) {
		e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
		if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
			t.Fatal(err)
		}
	})
	return m
}

func (m *esiModel) each(f func(*EVPNExporter)) { f(m.on); f(m.off) }

// setCircuit changes a circuit. With the option that reconciles the domain,
// which drops a MAC whose row went without an event before the pass does. Here
// and at the other changes below, off gets a pass to drop it too.
func (m *esiModel) setCircuit(k bpf.HeadendL2Key, c circuit) {
	c.up = c != (circuit{}) && !m.down[k.Ifindex]
	m.circ[k] = c
	m.each(func(e *EVPNExporter) { e.CircuitChanged(k.Ifindex, k.VlanId, c.bd, c.esi, c.up) })
	m.off.WithdrawGoneMACs()
}

func (m *esiModel) setOption(id esiID, on bool) {
	m.option[id] = on
	rd := fmt.Sprintf("10.0.0.1:%d", id[1])
	if err := m.on.ConfigureES(id, rd, testLocalPE, false, on); err != nil {
		m.t.Fatal(err)
	}
	if err := m.off.EnableES(id, rd, testLocalPE); err != nil {
		m.t.Fatal(err)
	}
	m.off.WithdrawGoneMACs()
}

// step does one random event and reports whether it was the FDB pass.
func (m *esiModel) step(rng *rand.Rand) (pass bool) {
	i := rng.IntN(5)
	hw, mac := modelMAC(i), modelMAC(i).String()
	places := singleHomed
	if i >= modelSingle {
		places = append(slices.Clone(singleHomed), multihomed...)
	}
	k := places[rng.IntN(len(places))]
	ip := netip.MustParseAddr([]string{"192.0.2.", "2001:db8::"}[rng.IntN(2)] + fmt.Sprint(i+1))
	logf := func(f string, a ...any) { m.log = append(m.log, fmt.Sprintf(f, a...)) }
	switch r := rng.IntN(100); {
	case r < 20:
		m.fdb[mac] = &bpf.FdbEntry{Oif: k.Ifindex, PeerIndex: k.VlanId}
		m.each(func(e *EVPNExporter) { e.OnLocalMAC(100, hw, true) })
		logf("learn %s on %+v", mac, k)
	case r < 30:
		delete(m.fdb, mac)
		event := rng.IntN(2) == 0
		if event {
			m.each(func(e *EVPNExporter) { e.OnLocalMAC(100, hw, false) })
		}
		logf("row of %s gone, event %t", mac, event)
	case r < 35:
		m.fdb[mac] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: 3}
		logf("%s remote", mac)
	case r < 40:
		m.fdb[mac] = &bpf.FdbEntry{Oif: k.Ifindex, PeerIndex: k.VlanId, IsStatic: 1}
		logf("pin %s on %+v", mac, k)
	case r < 60:
		add := rng.IntN(3) != 0
		m.neigh[mac][ip] = add
		m.each(func(e *EVPNExporter) { e.OnLocalNeigh(100, hw, ip, add) })
		logf("neighbour %s %s %t", mac, ip, add)
	case r < 66:
		port, up := uint32(7+rng.IntN(3)), rng.IntN(2) == 0
		m.down[port] = !up
		for k, c := range m.circ {
			if k.Ifindex == port && c != (circuit{}) {
				c.up = up
				m.circ[k] = c
			}
		}
		m.each(func(e *EVPNExporter) { e.CircuitPortChanged(port, up) })
		m.off.WithdrawGoneMACs()
		logf("port %d up %t", port, up)
	case r < 74:
		k := []bpf.HeadendL2Key{{Ifindex: 7, VlanId: 10}, {Ifindex: 7, VlanId: 20}, {Ifindex: 8, VlanId: 10}, {Ifindex: 9, VlanId: 20}}[rng.IntN(4)]
		c := circuit{bd: 100, esi: append(slices.Clone(modelSegments), esiID{})[rng.IntN(3)]}
		if k.Ifindex == 9 {
			c.esi = esiID{}
		}
		switch rng.IntN(4) {
		case 0:
			c = circuit{}
		case 1:
			c.bd = 101
		}
		m.setCircuit(k, c)
		logf("circuit %+v %+v", k, c)
	case r < 78:
		id := modelSegments[rng.IntN(2)]
		m.setOption(id, !m.option[id])
		logf("option %x %t", id[1], m.option[id])
	case r < 83:
		// The IRB or the binding is set again, and the server replays the
		// kernel's bridge entries and neighbours.
		b := evpnTestBinding()
		b.RD = fmt.Sprintf("65000:%d", 100+rng.IntN(3))
		irb := rng.IntN(2) == 0
		m.each(func(e *EVPNExporter) { m.replay(e, irb, b) })
		logf("replay, IRB %t, RD %s", irb, b.RD)
	default:
		m.each(func(e *EVPNExporter) {
			for i := range 5 {
				if f := m.fdb[modelMAC(i).String()]; f != nil && f.IsRemote == 0 && f.IsStatic == 0 {
					e.OnLocalMAC(100, modelMAC(i), true)
				}
			}
			e.WithdrawGoneMACs()
		})
		logf("pass")
		return true
	}
	return false
}

func (m *esiModel) replay(e *EVPNExporter, irb bool, b vrfbgp.Binding) {
	if irb {
		e.ClearBDIRB(100)
		e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	} else if err := e.EnableBD(b, 100, 10); err != nil {
		m.t.Fatal(err)
	}
	for i := range 5 {
		hw := modelMAC(i)
		if f := m.fdb[hw.String()]; f != nil && f.IsRemote == 0 && f.IsStatic == 0 {
			e.OnLocalMAC(100, hw, true)
		}
		for ip, ok := range m.neigh[hw.String()] {
			if ok {
				e.OnLocalNeigh(100, hw, ip, true)
			}
		}
	}
}

// want is what on may advertise for a host with a local row, or without any
// row. known is false after the segment of its circuit gave up the option or
// the circuit left, which TestRT2Facts covers.
func (m *esiModel) want(mac string) (advertise bool, id esiID, known bool) {
	k := bpf.HeadendL2Key{}
	last, seen := m.on.bds[100].seen.byMAC[mac]
	if f := m.fdb[mac]; f != nil {
		k = bpf.HeadendL2Key{Ifindex: f.Oif, VlanId: f.PeerIndex}
	} else if seen {
		k = last.at
	} else {
		for _, c := range m.circ {
			if c.bd == 100 && m.option[c.esi] {
				return false, id, true
			}
		}
		return true, id, true
	}
	var on []circuit
	option := 0
	for c, v := range m.circ {
		if v.bd == 100 && c.Ifindex == k.Ifindex && (k.VlanId == 0 || k.VlanId == c.VlanId) {
			on = append(on, v)
			if m.option[v.esi] {
				option++
			}
		}
	}
	if option == 0 {
		return true, id, !last.segment
	}
	same := !slices.ContainsFunc(on, func(c circuit) bool { return c.esi != on[0].esi })
	if on[0].up && same {
		id = on[0].esi
	}
	return on[0].up, id, true
}

// routes are the RT2s e advertises for mac, by address.
func (m *esiModel) routes(e *EVPNExporter, mac string) map[string]rt2Origin {
	out := map[string]rt2Origin{}
	st := e.bds[100]
	for _, sent := range []map[bgp.EVPNMACKey]rt2Origin{st.advertised, st.advertisedHosts} {
		for k, o := range sent {
			if k.MAC == mac {
				out[k.IPAddr] = o
			}
		}
	}
	return out
}

func (m *esiModel) check(pass bool) {
	m.t.Helper()
	for i := range 5 {
		mac := modelMAC(i).String()
		on, off := m.routes(m.on, mac), m.routes(m.off, mac)
		fail := func(why string) {
			m.t.Helper()
			m.t.Fatalf("%s: %s\nwith the option %+v\nwithout %+v\nrow %+v, seen %+v\n%s", mac, why, on, off,
				m.fdb[mac], m.on.bds[100].seen.byMAC[mac], strings.Join(m.log[max(0, len(m.log)-25):], "\n"))
		}
		var esis []esiID
		for _, o := range on {
			esis = append(esis, o.esi)
		}
		if len(slices.Compact(esis)) > 1 {
			fail("the routes of one host differ in ESI")
		}
		if f := m.fdb[mac]; !pass || f != nil && f.IsRemote != 0 {
			continue
		}
		advertise, id, known := m.want(mac)
		for ip, o := range on {
			if known && (!advertise || o.esi != id) {
				fail(fmt.Sprintf("%q advertised with ESI %x, want %t, %x", ip, o.esi, advertise, id))
			}
			if i < modelSingle && o != off[ip] && off[ip] != (rt2Origin{}) {
				fail("a single-homed host differs")
			}
		}
		if !known || !advertise {
			continue
		}
		for ip := range off {
			if _, ok := on[ip]; !ok {
				fail("the option lost a route")
			}
		}
	}
}

// TestAutoESIHostModel checks the per-host decision over random sequences of
// FDB, neighbour, circuit, segment and domain events: the routes of one host
// never differ in ESI; the ESI is the one its circuits give it; a neighbour
// nobody saw waits; and every route that exists without the option exists
// with it, unchanged for a host that never was on a segment.
func TestAutoESIHostModel(t *testing.T) {
	for seed := range uint64(300) {
		m := newESIModel(t)
		rng := rand.New(rand.NewPCG(seed, 11))
		for range 300 {
			m.check(m.step(rng))
		}
	}
}
