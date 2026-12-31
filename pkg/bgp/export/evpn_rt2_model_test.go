package export

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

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
	// remote holds the hosts that had a remote row since their last learn. An
	// event withdraws one last seen on a segment, a pass the others.
	remote map[string]bool
	// waits holds the hosts whose row went or turned remote since on and off
	// last heard of a local one. A change of the circuits withdraws such a
	// host or brings it back in only one of the two: off has a pass then, and
	// on reconciles the domain.
	waits map[string]bool
	// reported tells whether the last loss of a host's row sent an event.
	reported map[string]bool
	known    map[string]bool // on remembered a segment circuit at the last check
	// elsewhere holds the hosts another PE advertises, without a row for it. A
	// remote row of a moved host stands for a higher sequence number.
	elsewhere, moved map[string]bool
	// failures lets some RT2 pushes and withdrawals fail. unsettled tells
	// whether one did since the last pass.
	failures, unsettled bool
	log                 []string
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

// modelWire is what on advertises to. It refuses to take over a host that
// another PE advertises, and has lost the routes of one that moved.
type modelWire struct {
	*adRecorder
	m *esiModel
}

func (w modelWire) PushUnclaimedMAC(r bgp.EVPNRoute) error {
	if w.m.elsewhere[r.MAC] {
		return bgp.ErrMACElsewhere
	}
	return w.PushEVPNMac(context.Background(), r)
}

func (w modelWire) MACPublication(k bgp.EVPNMACKey, _ esiID) (uuid.UUID, bool) {
	_, sent := w.m.on.bds[100].advertisedHosts[k]
	return uuid.Nil, sent && !w.m.moved[k.MAC]
}

func (w modelWire) RestoreMAC(bgp.EVPNRoute, esiID, uuid.UUID) (uint32, bool, error) {
	return 0, false, nil
}

func modelMAC(i int) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, byte(i + 1)} }

func newESIModel(t *testing.T) *esiModel {
	m := &esiModel{t: t, fdb: map[string]*bpf.FdbEntry{}, circ: map[bpf.HeadendL2Key]circuit{},
		down: map[uint32]bool{}, option: map[esiID]bool{}, neigh: map[string]map[netip.Addr]bool{}, remote: map[string]bool{}, waits: map[string]bool{}, reported: map[string]bool{}, known: map[string]bool{},
		elsewhere: map[string]bool{}, moved: map[string]bool{}}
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
	m.on.evpn = modelWire{m.on.evpn.(*adRecorder), m}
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

func (m *esiModel) failRT2s(err error) {
	m.on.evpn.(modelWire).macErr = err
	m.off.evpn.(*adRecorder).macErr = err
}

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
	r := rng.IntN(100)
	if m.failures && r < 83 && rng.IntN(8) == 0 {
		m.failRT2s(errors.New("busy"))
		defer m.failRT2s(nil)
		m.unsettled = true
		logf("RT2s fail:")
	}
	switch {
	case r < 20:
		// A new row names the port only, or a circuit the domain has.
		if m.circ[k].bd != 100 {
			k.VlanId = 0
		}
		before := m.fdb[mac]
		m.fdb[mac] = &bpf.FdbEntry{Oif: k.Ifindex, PeerIndex: k.VlanId}
		delete(m.remote, mac)
		if rng.IntN(5) == 0 {
			logf("learn %s on %+v without an event", mac, k)
			return false
		}
		delete(m.waits, mac)
		m.each(func(e *EVPNExporter) { e.OnLocalMAC(100, hw, true) })
		logf("learn %s on %+v", mac, k)
		// A new row ends what the exporter remembers.
		_, on := m.circuitsOf(k)
		if _, known := m.on.bds[100].onSegment[mac]; before == nil && m.reported[mac] && on == 0 && known {
			m.t.Fatalf("%s is still taken for a segment host\n%s", mac, strings.Join(m.log[max(0, len(m.log)-25):], "\n"))
		}
	case r < 30:
		delete(m.fdb, mac)
		m.waits[mac] = true
		event := rng.IntN(2) == 0
		if event {
			m.each(func(e *EVPNExporter) { e.OnLocalMAC(100, hw, false) })
		}
		m.reported[mac] = event
		logf("row of %s gone, event %t", mac, event)
	case r < 35:
		if rng.IntN(2) == 0 {
			m.each(func(e *EVPNExporter) { e.OnLocalMAC(100, hw, false) })
		}
		m.fdb[mac], m.remote[mac], m.waits[mac] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: 3}, true, true
		m.moved[mac] = rng.IntN(2) == 0
		logf("%s remote, moved %t", mac, m.moved[mac])
		if rng.IntN(2) == 0 {
			for range 1 + tieWait/repairPause {
				m.on.repairMACs(m.t.Context())
				time.Sleep(repairPause)
			}
			logf("repair worker for %v", tieWait)
			m.checkTies()
		}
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
		irb, bridge := rng.IntN(2) == 0, uint32(10+rng.IntN(2))
		m.each(func(e *EVPNExporter) { m.replay(e, irb, b, bridge) })
		logf("replay, IRB %t, RD %s, bridge %d", irb, b.RD, bridge)
	case r < 87:
		m.elsewhere[mac] = !m.elsewhere[mac]
		logf("another PE has %s %t", mac, m.elsewhere[mac])
	case r < 90:
		m.on.repairMACs(m.t.Context())
		logf("repair worker")
		m.checkRetried()
	default:
		m.each(func(e *EVPNExporter) {
			for i := range 5 {
				if f := m.fdb[modelMAC(i).String()]; f != nil && f.IsRemote == 0 && f.IsStatic == 0 {
					delete(m.waits, modelMAC(i).String())
					e.OnLocalMAC(100, modelMAC(i), true)
				}
			}
			e.WithdrawGoneMACs()
		})
		logf("pass")
		m.unsettled = false
		return true
	}
	return false
}

func (m *esiModel) replay(e *EVPNExporter, irb bool, b vrfbgp.Binding, bridge uint32) {
	if irb {
		e.ClearBDIRB(100)
		e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	} else if err := e.EnableBD(b, 100, bridge); err != nil {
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

// circuitsOf returns the circuits an FDB row that names k can stand for, and
// how many of them are on a segment with the option.
func (m *esiModel) circuitsOf(k bpf.HeadendL2Key) (on []circuit, option int) {
	for c, v := range m.circ {
		if v.bd == 100 && c.Ifindex == k.Ifindex && (k.VlanId == 0 || k.VlanId == c.VlanId) {
			on = append(on, v)
			if m.option[v.esi] {
				option++
			}
		}
	}
	return on, option
}

// want is what on may advertise for a host with a local row, or without any
// row. known is false after the segment of its circuit gave up the option or
// the circuit left, which TestRT2Facts covers.
func (m *esiModel) want(mac string) (advertise bool, id esiID, known bool) {
	var k bpf.HeadendL2Key
	last, remembered := m.on.bds[100].onSegment[mac]
	if f := m.fdb[mac]; f != nil {
		k = bpf.HeadendL2Key{Ifindex: f.Oif, VlanId: f.PeerIndex}
	} else {
		k = last.at
	}
	on, option := m.circuitsOf(k)
	if option == 0 {
		return true, id, !remembered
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

// checkRetried requires, after a run of the repair worker, that the option
// holds back no address of a single-homed host without a row, unless another
// PE advertises the host.
func (m *esiModel) checkRetried() {
	m.t.Helper()
	for i := range modelSingle {
		mac := modelMAC(i).String()
		if m.fdb[mac] != nil || m.elsewhere[mac] || m.failures {
			continue
		}
		on := m.routes(m.on, mac)
		for ip := range m.routes(m.off, mac) {
			if _, ok := on[ip]; !ok && ip != "" {
				m.t.Fatalf("%s: %q is held back\n%s", mac, ip, strings.Join(m.log[max(0, len(m.log)-25):], "\n"))
			}
		}
	}
}

// checkTies requires, once the repair worker has run for long enough, that no
// host known to have lost its row is advertised on a segment while fdb_map has
// it behind another PE without one. A moved host is left to the pass, and so is
// a failed withdrawal.
func (m *esiModel) checkTies() {
	m.t.Helper()
	if m.unsettled {
		return
	}
	st := m.on.bds[100]
	for mac, last := range st.onSegment {
		if f := m.fdb[mac]; f == nil || f.IsRemote == 0 || m.moved[mac] || !last.rowGone || last.esi == (esiID{}) {
			continue
		}
		for k := range st.advertisedHosts {
			if k.MAC == mac {
				m.t.Fatalf("%s is still advertised\n%s", mac, strings.Join(m.log[max(0, len(m.log)-25):], "\n"))
			}
		}
	}
}

func (m *esiModel) check(pass bool) {
	m.t.Helper()
	for i := range 5 {
		mac := modelMAC(i).String()
		on, off := m.routes(m.on, mac), m.routes(m.off, mac)
		fail := func(why string) {
			m.t.Helper()
			m.t.Fatalf("%s: %s\nwith the option %+v\nwithout %+v\nrow %+v, on a segment %+v\n%s", mac, why, on, off,
				m.fdb[mac], m.on.bds[100].onSegment[mac], strings.Join(m.log[max(0, len(m.log)-25):], "\n"))
		}
		var esis []esiID
		for _, o := range on {
			esis = append(esis, o.esi)
		}
		_, known := m.on.bds[100].onSegment[mac]
		if m.known[mac] && !known && m.fdb[mac] == nil {
			fail("its circuit is forgotten")
		}
		m.known[mac] = known
		if len(m.off.bds[100].onSegment) != 0 || i < modelSingle && known {
			fail("a host on no segment is remembered")
		}
		if len(slices.Compact(esis)) > 1 && !m.unsettled {
			fail("the routes of one host differ in ESI")
		}
		if pass && i < modelSingle && !m.failures && !m.elsewhere[mac] {
			if m.waits[mac] {
				maps.DeleteFunc(on, func(ip string, _ rt2Origin) bool { _, ok := off[ip]; return !ok })
			}
			if !maps.Equal(on, off) {
				fail("a single-homed host differs")
			}
		}
		if f := m.fdb[mac]; !pass || f != nil && f.IsRemote != 0 {
			continue
		}
		advertise, id, known := m.want(mac)
		for ip, o := range on {
			if known && (!advertise || o.esi != id) {
				fail(fmt.Sprintf("%q advertised with ESI %x, want %t, %x", ip, o.esi, advertise, id))
			}
		}
		if !known || !advertise || m.failures || m.elsewhere[mac] || i >= modelSingle && m.remote[mac] {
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
// never differ in ESI; the ESI is the one its circuits give it; every route
// that exists without the option exists with it; and a host that never was on
// a segment has the same routes, whether it was seen or not. In every other
// sequence some RT2 updates fail, and the ESIs must be right after the next
// pass.
func TestAutoESIHostModel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for seed := range uint64(300) {
			m := newESIModel(t)
			m.failures = seed%2 == 1
			rng := rand.New(rand.NewPCG(seed, 11))
			for range 300 {
				m.check(m.step(rng))
			}
		}
	})
}
