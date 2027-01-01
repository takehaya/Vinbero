package apply

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// segmentMesh is three speakers in a full mesh. PE1 and PE2 attach one
// all-active segment on port 7 with automatic routes and IRB, and share a
// host, mobilityMAC with ip. The third only receives, unless a test makes it
// advertise.
type segmentMesh struct {
	t      *testing.T
	mu     sync.Mutex // the demultiplexer applies one event at a time
	heard  time.Time  // when the last route arrived anywhere
	s      [3]*gobgp.Session
	pe     [2]*esiSpeaker
	obs    *fakeHeadend
	ip, v6 netip.Addr
	peer   func()
}

const meshNH1, meshNH2 = "2001:db8::1", "2001:db8::2"

func newSegmentMesh(t *testing.T) *segmentMesh {
	return newHostMesh(t, true)
}

func newHostMesh(t *testing.T, auto bool) *segmentMesh {
	t.Helper()
	m := &segmentMesh{t: t, ip: netip.MustParseAddr("10.0.0.1"), v6: netip.MustParseAddr("2001:db8:99::1")}
	var port [3]int
	for i := range m.s {
		m.s[i], port[i] = segmentSpeaker(t, i+1)
	}
	m.peer = func() {
		for i := range 3 {
			for j := i + 1; j < 3; j++ {
				a, b := fmt.Sprintf("127.0.0.%d", i+1), fmt.Sprintf("127.0.0.%d", j+1)
				segmentPeer(t, m.s[i], b, a, 0)
				segmentPeer(t, m.s[j], a, b, port[i])
			}
		}
	}
	var a *Applier
	a, m.obs = evpnApplier(t)
	for i := range m.pe {
		p := newESISpeakerWith(t, i+1, auto, m.s[i].AsEVPNProducer(gobgp.ProducerExport))
		p.esis[testESI].RedundancyMode = uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE)
		p.exp.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true})
		t.Cleanup(p.exp.StartMACRepair(t.Context()))
		m.pe[i] = p
	}
	for i, a := range []*Applier{m.pe[0].a, m.pe[1].a, a} {
		stop, err := m.s[i].Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			// The demultiplexer drops a node's own routes too.
			if ev.EVPN != nil && !ev.Source.IsLocal() {
				m.mu.Lock()
				defer m.mu.Unlock()
				m.heard = time.Now()
				a.Apply(ev)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}
	return m
}

func (m *segmentMesh) do(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

// quiet waits until no route has arrived for a while. A frame that crosses
// the routes of the event before it is covered by TestEVPNCrossingTakeover.
func (m *segmentMesh) quiet() {
	start := time.Now()
	for idle := time.Duration(0); idle < 300*time.Millisecond; {
		time.Sleep(20 * time.Millisecond)
		m.do(func() { idle = min(time.Since(m.heard), time.Since(start)) })
	}
}

// neigh reports the host's neighbour entry on the SVI of p.
func (m *segmentMesh) neigh(p *esiSpeaker, added bool) {
	p.exp.OnLocalNeigh(100, hw(m.t), m.ip, added)
}

// learn has the host send a frame to p, whose SVI knows it.
func (m *segmentMesh) learn(p *esiSpeaker) {
	m.do(func() {
		p.frame(m.t)
		m.neigh(p, true)
	})
}

// local reports whether the host's row on p is a local one.
func (m *segmentMesh) local(p *esiSpeaker) bool {
	f, err := p.GetFdb(100, hw(m.t))
	return err == nil && f.IsRemote == 0
}

// dropRow removes p's local row, without the events of its removal.
func (m *segmentMesh) dropRow(p *esiSpeaker) {
	m.t.Helper()
	if !m.local(p) {
		m.t.Fatal("no local row")
	}
	if err := p.DeleteFdb(100, hw(m.t)); err != nil {
		m.t.Fatal(err)
	}
}

// age is the bridge ageing the row p has, unless the host's move to the other
// PE replaced it. The SVI keeps the neighbour.
func (m *segmentMesh) age(p *esiSpeaker) {
	m.t.Helper()
	m.quiet()
	defer m.quiet()
	m.do(func() {
		if m.local(p) {
			m.dropRow(p)
			p.exp.OnLocalMAC(100, hw(m.t), false)
			p.a.ReleaseLocalMAC(100, hw(m.t))
		}
	})
}

// pass is the periodic FDB pass of both PEs (netlinkwatch.FDBWatcher): it
// announces the MACs the bridge learned again, then has the exporter and the
// applier look for those that went.
func (m *segmentMesh) pass() {
	m.do(func() {
		for _, p := range m.pe {
			if m.local(p) && p.fdb[fdbKey{100, mobilityMAC}].IsStatic == 0 {
				p.exp.OnLocalMAC(100, hw(m.t), true)
			}
			p.exp.WithdrawGoneMACs()
			p.a.ReleaseGoneLocalMACs()
		}
	})
}

// addCircuit gives port 7 of p a second circuit in the domain.
func (m *segmentMesh) addCircuit(p *esiSpeaker, esi [bpf.ESILen]byte) {
	m.do(func() {
		p.moreCircuits = append(p.moreCircuits, esi)
		p.exp.CircuitChanged(7, 20, 100, esi, true)
	})
}

// routes are the host's RT2s in the RIB of speaker i, as "next hop, address,
// ESI on the segment or zero".
func (m *segmentMesh) routes(i int) []string {
	var out []string
	if err := m.s[i].ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		r := ev.EVPN
		if r == nil || r.MAC != mobilityMAC {
			return
		}
		out = append(out, meshRoute(r.NextHop, r.IPAddr, r.ESI))
	}); err != nil {
		m.t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

func meshRoute(nh, ip string, esi [bpf.ESILen]byte) string {
	return fmt.Sprintf("%s %q esi %x", nh, ip, esi)
}

func (m *segmentMesh) waitFor(desc string, ready func() bool) {
	m.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			m.t.Fatalf("waiting for %s, PE1 holds %v, PE2 holds %v", desc, m.routes(0), m.routes(1))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// sequences reads the RT2s received from nh, independently of when the
// subscriber delivers them to the applier.
func (m *segmentMesh) sequences(i int, nh string) map[string]uint32 {
	m.t.Helper()
	out := make(map[string]uint32)
	if err := m.s[i].ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; r != nil && r.MAC == mobilityMAC && r.NextHop == nh {
			if r.ESI != ([bpf.ESILen]byte{}) {
				m.t.Errorf("unexpected ESI %x from %s for %q", r.ESI, nh, r.IPAddr)
			}
			out[r.IPAddr] = r.MobilitySeq
		}
	}); err != nil {
		m.t.Fatal(err)
	}
	return out
}

// PE3 raises its sequence after PE2 learned of its first route but before
// the applier processes the second. PE1 observes PE2's advertisements.
func TestEVPNCrossingTakeover(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		ipFirst, noIP, mixed bool
	}{
		{name: "MAC first"},
		{name: "neighbours first", ipFirst: true},
		{name: "no neighbour", noIP: true},
		{name: "mixed port", mixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newHostMesh(t, tc.mixed)
			p := m.pe[1]
			if tc.mixed {
				m.addCircuit(p, [bpf.ESILen]byte{})
			}
			m.peer()
			remote := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "10.0.0.3:100", RTs: []string{"65000:100"},
				MAC: mobilityMAC, SRv6SID: "fd00:3:1:10::", NextHop: "2001:db8::3"}
			send := func(seq uint32) {
				remote.MobilitySeq = seq
				if err := m.s[2].PushEVPNMac(t.Context(), remote); err != nil {
					t.Fatal(err)
				}
			}
			remoteRow := func() bool {
				f, err := p.GetFdb(100, hw(t))
				return err == nil && f.IsRemote != 0
			}
			send(0)
			m.waitFor("PE3 in PE2's FDB", remoteRow)
			learn := func() {
				mac := func() { p.exp.OnLocalMAC(100, hw(t), true) }
				if !tc.ipFirst {
					mac()
				}
				if !tc.noIP {
					m.neigh(p, true)
					p.exp.OnLocalNeigh(100, hw(t), m.v6, true)
				}
				if tc.ipFirst {
					mac()
				}
			}
			m.do(func() {
				send(1)
				m.waitFor("advance in PE2's RIB", func() bool {
					return m.sequences(1, remote.NextHop)[""] == 1
				})
				if !claim(t, p.a, p.fakeHeadend) || p.a.LocalMACSeq(100, hw(t)) != 1 {
					t.Fatal("expected PE2 to take over from its earlier view")
				}
				learn()
			})
			check := func(seq uint32) {
				t.Helper()
				want := map[string]uint32{"": seq}
				if !tc.noIP {
					want[m.ip.String()], want[m.v6.String()] = seq, seq
				}
				m.waitFor(fmt.Sprintf("PE1 to receive %v from PE2", want), func() bool {
					return maps.Equal(m.sequences(0, meshNH2), want)
				})
				for range 3 {
					m.pass()
				}
				m.quiet()
				if got := m.sequences(0, meshNH2); !maps.Equal(got, want) || p.a.LocalMACSeq(100, hw(t)) != seq {
					t.Fatalf("after retries PE1 got %v, PE2 holds %d, want %v", got, p.a.LocalMACSeq(100, hw(t)), want)
				}
			}
			check(2)
			for _, seq := range []uint32{3, 5} {
				send(seq)
				m.waitFor("PE3 to win back the MAC", remoteRow)
				m.do(func() {
					p.exp.WithdrawGoneMACs()
					p.a.ReleaseGoneLocalMACs()
					if got := claim(t, p.a, p.fakeHeadend); got != (seq == 3) {
						t.Fatalf("after remote sequence %d, accepted takeover = %t", seq, got)
					}
					if seq == 3 {
						learn()
					}
				})
				if seq == 3 {
					check(4)
				}
			}
			m.waitFor("fifth move suppressed", func() bool {
				return len(m.sequences(0, meshNH2)) == 0 && remoteRow()
			})
		})
	}
}

// host is what a PE advertises for the host: its MAC and its address.
func (m *segmentMesh) host(nh string, esi [bpf.ESILen]byte) []string {
	return []string{meshRoute(nh, "", esi), meshRoute(nh, m.ip.String(), esi)}
}

// want waits until the third speaker holds exactly the given routes and sends
// the host's frames to via.
func (m *segmentMesh) want(when string, via []string, routes ...[]string) {
	m.t.Helper()
	m.wantWithin(15*time.Second, when, via, routes...)
}

func (m *segmentMesh) wantWithin(timeout time.Duration, when string, via []string, routes ...[]string) {
	m.t.Helper()
	want := slices.Sorted(slices.Values(slices.Concat(routes...)))
	deadline := time.Now().Add(timeout)
	for {
		got := m.routes(2)
		var paths []string
		m.do(func() { paths = segmentPaths(m.obs) })
		if slices.Equal(got, want) && slices.Equal(paths, via) {
			return
		}
		if time.Now().After(deadline) {
			m.t.Fatalf("%s:\n got %s\nvia %v\nwant %s\nvia %v\nPE1 holds %v\nPE2 holds %v", when,
				strings.Join(got, "\n    "), paths, strings.Join(want, "\n     "), via, m.routes(0), m.routes(1))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// settle lets a few passes and one interval of the repair worker go by. GoBGP
// refuses a route whose sequence number does not beat the other PE's, so a
// pass may only get it in after the other PE's pass withdrew its own.
func (m *segmentMesh) settle() {
	m.pass()
	time.Sleep(5500 * time.Millisecond)
	for range 2 {
		m.pass()
		m.quiet()
	}
}

// displace has the third speaker claim the host for a moment.
func (m *segmentMesh) displace() {
	m.t.Helper()
	other := m.s[2].AsEVPNProducer(gobgp.ProducerExport)
	r := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "10.0.0.3:100", RTs: []string{"65000:100"}, MAC: mobilityMAC, SRv6SID: "fd00:3:1:10::", NextHop: "2001:db8::3"}
	if err := other.PushEVPNMac(m.t.Context(), r); err != nil {
		m.t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	if err := other.WithdrawEVPNMac(m.t.Context(), bgp.EVPNMACKey{RD: r.RD, MAC: r.MAC}); err != nil {
		m.t.Fatal(err)
	}
}

// TestAutoESIHostMesh follows a host that PE1 and PE2 share through events on
// PE1, and checks where the third PE ends up sending its frames.
func TestAutoESIHostMesh(t *testing.T) {
	const sid1, sid2 = "fd00:1:1:10::", "fd00:2:1:10::"
	both := []string{sid1, sid2}
	one, two := []string{sid1}, []string{sid2}
	zero := [bpf.ESILen]byte{}

	ageOnPE1 := func(m *segmentMesh, pe1 *esiSpeaker) {
		m.t.Helper()
		m.age(pe1)
		if f, err := pe1.GetFdb(100, hw(m.t)); err != nil || f.IsRemote == 0 || f.Esi != testESI {
			m.t.Fatalf("want PE2's row on PE1, got %+v, %v", f, err)
		}
		m.pass()
		m.want("only PE2 advertises", both, m.host(meshNH2, testESI))
	}
	// Once PE1 leaves the segment, it must stay silent through PE2's
	// link flap. An ESI-zero route from PE1 would look like a move.
	checkRecovery := func(m *segmentMesh, pe2 *esiSpeaker, flush bool) {
		m.t.Helper()
		want := m.host(meshNH2, testESI)
		m.want("PE1 left the segment", two, want)
		if flush {
			m.age(pe2)
			want = want[1:] // only the neighbour survives the flap
		}
		m.do(func() { pe2.exp.CircuitPortChanged(7, false) })
		m.want("PE2 withdrew", nil)
		time.Sleep(5500 * time.Millisecond) // let PE1's repair worker run
		if got := m.routes(2); len(got) != 0 {
			m.t.Errorf("while PE2's link was down, PE3 received %v", got)
		}
		m.do(func() { pe2.exp.CircuitPortChanged(7, true) })
		m.want("PE2 recovered", two, want)
	}

	for _, tc := range []struct {
		name string
		run  func(m *segmentMesh, pe1, pe2 *esiSpeaker)
	}{
		// PE1 still has the neighbour when PE2 loses its link. Give the
		// repair worker two runs, with no frame or neighbour refresh.
		{"quiet neighbour after peer link failure", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			ageOnPE1(m, pe1)
			m.do(func() { pe2.exp.CircuitPortChanged(7, false) })
			m.wantWithin(10*time.Second, "PE2 withdrew", one, m.host(meshNH1, testESI)[1:])
		}},
		{"quiet neighbour after circuit leaves segment", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			ageOnPE1(m, pe1)
			m.do(func() { pe1.exp.CircuitChanged(7, 0, 100, zero, true) })
			checkRecovery(m, pe2, true)
		}},
		{"quiet neighbour after circuit leaves segment, peer keeps row", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			ageOnPE1(m, pe1)
			m.do(func() { pe1.exp.CircuitChanged(7, 0, 100, zero, true) })
			checkRecovery(m, pe2, false)
		}},
		{"quiet neighbour after opt-out", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			ageOnPE1(m, pe1)
			m.do(func() {
				if err := pe1.exp.ConfigureES(testESI, "10.0.0.1:1", netip.MustParseAddr(meshNH1).As16(), false, false); err != nil {
					m.t.Fatal(err)
				}
			})
			checkRecovery(m, pe2, true)
		}},
		// The neighbour comes back alone, before the applier takes PE2's
		// route. PE1's link is down, so only PE2 can deliver.
		{"neighbour again on a lost circuit", func(m *segmentMesh, pe1, _ *esiSpeaker) {
			m.do(func() {
				m.dropRow(pe1)
				pe1.exp.OnLocalMAC(100, hw(m.t), false)
				pe1.exp.CircuitPortChanged(7, false)
				m.neigh(pe1, false)
				m.neigh(pe1, true)
				pe1.a.ReleaseLocalMAC(100, hw(m.t))
			})
			m.settle()
			m.want("end", two, m.host(meshNH2, testESI))
		}},
		{"IRB again on a lost circuit", func(m *segmentMesh, pe1, _ *esiSpeaker) {
			m.do(func() {
				m.dropRow(pe1)
				pe1.exp.OnLocalMAC(100, hw(m.t), false)
				pe1.exp.CircuitPortChanged(7, false)
				pe1.exp.ClearBDIRB(100)
				pe1.exp.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true})
				m.neigh(pe1, true)
				pe1.a.ReleaseLocalMAC(100, hw(m.t))
			})
			m.settle()
			m.want("end", two, m.host(meshNH2, testESI))
		}},
		// The SVI of PE1 learns the host's second address after the row aged.
		{"second address without a row", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.do(func() { pe2.exp.OnLocalNeigh(100, hw(m.t), m.v6, true) })
			v6 := func(nh string) []string { return []string{meshRoute(nh, m.v6.String(), testESI)} }
			m.want("PE2 has both", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI), v6(meshNH2))
			m.do(func() {
				m.dropRow(pe1)
				pe1.exp.OnLocalMAC(100, hw(m.t), false)
				pe1.exp.OnLocalNeigh(100, hw(m.t), m.v6, true)
			})
			time.Sleep(5500 * time.Millisecond)
			m.want("end", both, m.host(meshNH1, testESI)[1:], v6(meshNH1), m.host(meshNH2, testESI), v6(meshNH2))
		}},
		// A second circuit on no segment takes the port's hosts off the
		// segment on both members. A host is then at one PE at a time, as it
		// is without the option.
		{"mixed port, learned again", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.addCircuit(pe1, zero)
			m.addCircuit(pe2, zero)
			m.age(pe1)
			m.pass()
			m.do(func() { pe1.frame(m.t) })
			m.settle()
			m.want("a frame to PE1", one, m.host(meshNH1, zero))
			m.do(func() { pe2.frame(m.t) })
			m.settle()
			m.want("a frame to PE2", two, m.host(meshNH2, zero))
		}},
		{"mixed port, aged and down", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.addCircuit(pe1, zero)
			m.addCircuit(pe2, zero)
			m.age(pe1)
			m.pass()
			m.do(func() { pe1.frame(m.t) })
			m.settle()
			m.age(pe1)
			m.do(func() { pe1.exp.CircuitPortChanged(7, false) })
			m.want("PE1's link is down", nil)
			m.do(func() { pe2.frame(m.t) })
			m.settle()
			m.want("the next frame", two, m.host(meshNH2, zero))
		}},
		// Only PE1 has the second circuit, so its routes take the host over.
		// PE2 is back when they go.
		{"mixed port on one member", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.addCircuit(pe1, zero)
			m.age(pe1)
			m.do(func() { pe1.frame(m.t) })
			m.settle()
			m.want("a frame to PE1", one, m.host(meshNH1, zero))
			m.do(func() { pe1.exp.CircuitPortChanged(7, false) })
			m.settle()
			m.want("PE1's link is down", two, m.host(meshNH2, testESI))
		}},
		// With both circuits on the segment nothing changes.
		{"port with two circuits on the segment", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.addCircuit(pe1, testESI)
			m.addCircuit(pe2, testESI)
			m.age(pe1)
			m.pass()
			m.do(func() { pe1.frame(m.t) })
			m.settle()
			m.want("end", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI))
		}},
		{"port with two circuits on the segment, displaced", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.addCircuit(pe1, testESI)
			m.addCircuit(pe2, testESI)
			m.displace()
			m.settle()
			m.settle()
			m.want("end", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI))
		}},
		// "fdb create" on the segment's port sends no event.
		{"pin", func(m *segmentMesh, pe1, pe2 *esiSpeaker) {
			m.pin(pe1)
			m.settle()
			m.do(func() { pe2.frame(m.t) })
			m.pass()
			m.want("end", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI))
		}},
		{"pin, displaced", func(m *segmentMesh, pe1, _ *esiSpeaker) {
			m.pin(pe1)
			m.pass()
			m.displace()
			m.settle()
			m.settle()
			m.want("end", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := newSegmentMesh(t)
			m.peer()
			m.learn(m.pe[0])
			m.learn(m.pe[1])
			// Each PE needs the other's routes, or its own win later.
			deadline := time.Now().Add(15 * time.Second)
			for len(m.routes(0)) != 2 || len(m.routes(1)) != 2 {
				if time.Now().After(deadline) {
					t.Fatalf("PE1 holds %v, PE2 %v", m.routes(0), m.routes(1))
				}
				time.Sleep(20 * time.Millisecond)
			}
			m.want("start", both, m.host(meshNH1, testESI), m.host(meshNH2, testESI))
			tc.run(m, m.pe[0], m.pe[1])
		})
	}

	// Only PE1 knows the host when its port gets the second circuit.
	t.Run("mixed port, second member learns later", func(t *testing.T) {
		t.Parallel()
		m := newSegmentMesh(t)
		m.peer()
		pe1, pe2 := m.pe[0], m.pe[1]
		m.learn(pe1)
		m.want("start", both, m.host(meshNH1, testESI))
		m.addCircuit(pe1, zero)
		m.addCircuit(pe2, zero)
		m.age(pe1)
		m.do(func() { pe1.frame(m.t) })
		m.want("learned again", one, m.host(meshNH1, zero))
		m.quiet()
		m.learn(pe2)
		m.settle()
		m.want("end", two, m.host(meshNH2, zero))
	})

	// PE1 starts with its link down. The kernel still has the neighbour, and
	// reports it before or after the sessions are up. PE1 does not know that
	// the host is on the segment. Before the sessions, that makes it advertise
	// the host with ESI zero, and the third speaker can prefer that next hop
	// until PE1's repair worker finds the host behind PE2. No pass is needed.
	for _, early := range []bool{true, false} {
		t.Run(fmt.Sprintf("restart, neighbour before the sessions %t", early), func(t *testing.T) {
			t.Parallel()
			m := newSegmentMesh(t)
			pe1, pe2 := m.pe[0], m.pe[1]
			pe1.exp.CircuitPortChanged(7, false)
			m.learn(pe2)
			if early {
				m.do(func() { m.neigh(pe1, true) })
			}
			m.peer()
			time.Sleep(time.Second)
			m.want("PE2 only", two, m.host(meshNH2, testESI))
			m.do(func() { m.neigh(pe1, true) })
			m.settle()
			m.want("end", two, m.host(meshNH2, testESI))
		})
	}

	// The same, but PE2's own entry of the host has aged, so PE1's route takes
	// its place, and PE2's pass finds that before PE1's repair worker finds the
	// host behind PE2. If PE2 left the host to PE1 then, nobody could deliver.
	t.Run("restart, silent host, PE2's pass first", func(t *testing.T) {
		t.Parallel()
		m := newSegmentMesh(t)
		pe1, pe2 := m.pe[0], m.pe[1]
		pe1.exp.CircuitPortChanged(7, false)
		m.learn(pe2)
		m.age(pe2)
		m.do(func() { m.neigh(pe1, true) })
		m.peer()
		deadline := time.Now().Add(15 * time.Second)
		for passed := false; !passed; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("PE2 has no entry from PE1's route")
			}
			m.do(func() {
				if f, err := pe2.GetFdb(100, hw(t)); err == nil && f.IsRemote != 0 {
					pe2.exp.WithdrawGoneMACs()
					pe2.a.ReleaseGoneLocalMACs()
					passed = true
				}
			})
		}
		time.Sleep(5500 * time.Millisecond)
		m.settle()
		m.want("end", two, m.host(meshNH2, testESI)[1:])
	})
}

// TestAutoESIHostMeshRebind removes PE1's binding and adds it again while the
// sessions are up. PE1's own row of the host has aged. A bind reads the
// neighbours before the applier imports PE2's routes again, so PE1 finds the
// host without any entry. It must not take the host over from PE2, which
// would keep its local entry and could not repair its routes.
func TestAutoESIHostMeshRebind(t *testing.T) {
	const sid2 = "fd00:2:1:10::"
	for _, up := range []bool{true, false} {
		t.Run(fmt.Sprintf("link up %t", up), func(t *testing.T) {
			t.Parallel()
			m := newSegmentMesh(t)
			m.peer()
			pe1, pe2 := m.pe[0], m.pe[1]
			m.learn(pe1)
			m.learn(pe2)
			m.quiet()
			m.do(func() { pe1.exp.CircuitPortChanged(7, up) })
			m.age(pe1)
			m.pass()
			m.quiet()
			bindings := pe1.a.vrfBindings
			b, _ := bindings.Get("evi-100")
			replay := func() {
				m.do(func() {
					if err := pe1.a.ReplayEVPN(func(h bgp.RouteHandler) error { return m.s[0].ListRoutes(bgp.FamilyEVPN, h) }); err != nil {
						t.Error(err)
					}
				})
			}
			m.do(func() {
				if err := bindings.Unbind(b.VRFName); err != nil {
					t.Error(err)
				}
				pe1.exp.DisableBD(100)
			})
			replay()
			m.want("unbound", []string{sid2}, m.host(meshNH2, testESI))
			if _, err := pe1.GetFdb(100, hw(t)); err == nil {
				t.Fatal("PE1 still has an entry")
			}
			m.do(func() {
				pe1.enable(t)
				m.neigh(pe1, true)
				if err := bindings.Bind(b); err != nil {
					t.Error(err)
				}
			})
			m.quiet()
			replay()
			m.settle()
			via := []string{sid2}
			if up {
				via = []string{netip.MustParsePrefix(pe1.exp.SIDsForBD(100)[0]).Addr().String(), sid2}
			}
			m.want("bound again", via, m.host(meshNH2, testESI))
		})
	}
}

// pin writes the static entry of "fdb create" on p's port 7.
func (m *segmentMesh) pin(p *esiSpeaker) {
	p.fdbMu.Lock()
	defer p.fdbMu.Unlock()
	p.fdb[fdbKey{100, mobilityMAC}] = &bpf.FdbEntry{Oif: 7, BdId: 100, IsStatic: 1}
}

// The host moves back to PE1. PE2 learns of a neighbour or an IRB change
// before its applier sees PE1's new route. Neither event is a local frame.
func TestEVPNMoveBackBeforeApply(t *testing.T) {
	for _, event := range []string{"new neighbour", "IRB change"} {
		t.Run(event, func(t *testing.T) {
			m := newHostMesh(t, false)
			m.peer()
			pe1, pe2 := m.pe[0], m.pe[1]
			move := func(to, from *esiSpeaker) {
				t.Helper()
				m.learn(to)
				m.waitFor("remote FDB entry", func() bool {
					f, err := from.GetFdb(100, hw(t))
					return err == nil && f.IsRemote != 0
				})
				m.quiet()
				m.pass()
				m.quiet()
			}
			move(pe1, pe2)
			move(pe2, pe1)
			if !m.local(pe2) || pe2.a.LocalMACSeq(100, hw(t)) != 1 {
				t.Fatal("PE2 did not take over at 1")
			}
			m.do(func() {
				pe1.frame(t)
				m.neigh(pe1, true)
				m.waitFor("PE1's new route in PE2's RIB", func() bool {
					return m.sequences(1, meshNH1)[""] == 2
				})
				if event == "new neighbour" {
					pe2.exp.OnLocalNeigh(100, hw(t), m.v6, true)
				} else {
					pe2.exp.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:00:99"})
				}
			})
			m.quiet()
			for range 3 {
				m.pass()
				m.quiet()
			}
			if seq, routes := pe2.a.LocalMACSeq(100, hw(t)), m.sequences(2, meshNH2); m.local(pe2) || seq != 0 || len(routes) != 0 {
				t.Fatalf("PE2 kept the host without a frame, claim %d, PE3 sees %v", seq, routes)
			}
		})
	}
}

// PE2 has already advertised the takeover at 1. Replaying that claim
// while its applier waits for PE1's 2 must not move the host back to PE2.
func TestEVPNReplayAfterMoveBack(t *testing.T) {
	for _, event := range []string{"cap_refill", "pass_after_cap_refill", "rebind_replay", "announce_again"} {
		t.Run(event, func(t *testing.T) {
			m := newHostMesh(t, false)
			m.peer()
			pe1, pe2 := m.pe[0], m.pe[1]
			m.moveMAC(pe1, pe2)
			m.moveMAC(pe2, pe1)
			m.waitFor("PE2's takeover at 1", func() bool {
				return m.local(pe2) && pe2.a.LocalMACSeq(100, hw(t)) == 1 && m.sequences(2, meshNH2)[""] == 1
			})

			// A lower MAC keeps the one slot when the cap drops.
			early := net.HardwareAddr{2, 0, 0, 0, 0, 1}
			m.do(func() {
				pe2.fdbMu.Lock()
				pe2.fdb[fdbKey{100, early.String()}] = &bpf.FdbEntry{Oif: 7, BdId: 100, LastSeen: 1}
				pe2.fdbMu.Unlock()
				pe2.exp.OnLocalMAC(100, early, true)
			})
			m.quiet()
			m.do(func() {
				pe1.frame(t)
				m.waitFor("PE1's new route in PE2's RIB", func() bool {
					return m.sequences(1, meshNH1)[""] == 2
				})
				switch event {
				case "cap_refill", "pass_after_cap_refill":
					pe2.rebindMACs(t, 1, false)
					pe2.rebindMACs(t, 0, false)
				case "rebind_replay":
					pe2.rebindMACs(t, 0, true)
				case "announce_again":
					// The exporter lost its route but the claim is still held.
					pe2.exp.OnLocalMAC(100, hw(t), false)
				}
				if event != "cap_refill" {
					pe2.exp.OnLocalMAC(100, hw(t), true)
				}
			})
			m.wantHostBack(2)
		})
	}
}

func (p *esiSpeaker) rebindMACs(t *testing.T, limit uint32, addRT bool) {
	t.Helper()
	rts := []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}
	if addRT {
		rts = append(rts, vrfbgp.RouteTarget{RT: "65000:101", Direction: vrfbgp.DirectionExport})
	}
	b := vrfbgp.Binding{VRFName: "evi-100", VRFID: 3, VRFSaved: true, RD: fmt.Sprintf("10.0.0.%d:100", p.n),
		DefaultLocator: "LOC1", MaxPrefixes: limit, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: rts},
		}}
	if enabled, err := p.exp.ApplyBD(b, 100, 5); err != nil || enabled != addRT {
		t.Fatalf("rebind with limit %d, extra RT %t returned enabled %t, error %v", limit, addRT, enabled, err)
	}
}

func (m *segmentMesh) moveMAC(to, from *esiSpeaker) {
	m.t.Helper()
	m.do(func() { to.frame(m.t) })
	m.waitFor("remote FDB entry", func() bool {
		f, err := from.GetFdb(100, hw(m.t))
		return err == nil && f.IsRemote != 0
	})
	m.quiet()
	m.pass()
	m.quiet()
}

func (m *segmentMesh) wantHostBack(seq uint32) {
	m.t.Helper()
	m.quiet()
	for range 3 {
		m.pass()
		m.quiet()
	}
	pe1, pe2 := m.pe[0], m.pe[1]
	seq1, seq2 := pe1.a.LocalMACSeq(100, hw(m.t)), pe2.a.LocalMACSeq(100, hw(m.t))
	r1, r2 := m.sequences(2, meshNH1), m.sequences(2, meshNH2)
	if !m.local(pe1) || seq1 != seq || m.local(pe2) || seq2 != 0 || r1[""] != seq || len(r2) != 0 {
		m.t.Fatalf("PE1 claim %d, PE2 claim %d, PE3 sees %v from PE1 and %v from PE2", seq1, seq2, r1, r2)
	}
	m.want("host back on PE1", []string{"fd00:1:1:10::"}, []string{meshRoute(meshNH1, "", [bpf.ESILen]byte{})})
}

// PE2's neighbour takes the only slot before the MAC-only attempt.
// Lifting the cap after the host returns to PE1 is not another learn.
func TestEVPNMACAfterCappedTakeover(t *testing.T) {
	m := newHostMesh(t, false)
	m.peer()
	pe1, pe2 := m.pe[0], m.pe[1]
	m.moveMAC(pe2, pe1)
	pe2.rebindMACs(t, 1, false)
	m.moveMAC(pe1, pe2)
	m.do(func() {
		if !claim(t, pe2.a, pe2.fakeHeadend) || pe2.a.LocalMACSeq(100, hw(t)) != 2 {
			t.Fatal("expected PE2 to take over at 2")
		}
		m.neigh(pe2, true)
		pe2.exp.OnLocalMAC(100, hw(t), true)
	})
	m.waitFor("PE2's MAC+IP alone at 2", func() bool {
		f, err := pe1.GetFdb(100, hw(t))
		return err == nil && f.IsRemote != 0 && maps.Equal(m.sequences(2, meshNH2), map[string]uint32{m.ip.String(): 2})
	})
	m.quiet()

	// Observe even a short-lived MAC-only advertisement from the old PE.
	var stale atomic.Bool
	stop, err := m.s[2].Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; !ev.IsWithdraw && r != nil && r.MAC == mobilityMAC && r.NextHop == meshNH2 && r.IPAddr == "" {
			stale.Store(true)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	m.do(func() {
		pe1.frame(t)
		m.waitFor("PE1 at 3 before PE2 applies it", func() bool {
			return m.sequences(1, meshNH1)[""] == 3 && m.sequences(2, meshNH1)[""] == 3
		})
		pe2.rebindMACs(t, 0, false)
	})
	m.wantHostBack(3)
	if stale.Load() {
		t.Fatal("PE3 received a MAC-only route from PE2 after the host moved back")
	}
}
