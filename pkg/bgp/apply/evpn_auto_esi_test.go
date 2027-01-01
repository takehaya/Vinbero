package apply

import (
	"context"
	"fmt"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// Queue the updates so both possible serial orders and simultaneous first
// learns are deterministic. The exporter and receiver share the PE's FDB.
type esiSpeaker struct {
	*fakeHeadend
	a       *Applier
	exp     *export.EVPNExporter
	n       int
	updates []bgp.RouteEvent
	sent    int
}

func (*esiSpeaker) CreateSidFunctionAs(string, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, bpf.OwnerTag, sidhold.Identity) error {
	return nil
}
func (*esiSpeaker) DeleteSidFunction(string, bpf.OwnerTag) error { return nil }

func (p *esiSpeaker) queue(r bgp.EVPNRoute, withdraw bool) error {
	p.updates = append(p.updates, bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &r, IsWithdraw: withdraw})
	p.sent++
	return nil
}
func (p *esiSpeaker) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error { return p.queue(r, false) }
func (p *esiSpeaker) WithdrawEVPNMac(_ context.Context, k bgp.EVPNMACKey) error {
	return p.queue(bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: k.RD, MAC: k.MAC}, true)
}
func (p *esiSpeaker) PushEVPNEthernetAD(_ context.Context, r bgp.EVPNRoute) error {
	return p.queue(r, false)
}
func (p *esiSpeaker) WithdrawEVPNEthernetAD(_ context.Context, k bgp.EVPNADKey) error {
	return p.queue(bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, RD: k.RD, ESI: k.ESI, EthernetTag: k.EthernetTag}, true)
}
func (*esiSpeaker) PushEVPNInclusiveMulticast(context.Context, bgp.EVPNRoute) error { return nil }
func (*esiSpeaker) WithdrawEVPNInclusiveMulticast(context.Context, bgp.EVPNMcastKey) error {
	return nil
}
func (*esiSpeaker) PushEVPNEthernetSegment(context.Context, bgp.EVPNRoute) error     { return nil }
func (*esiSpeaker) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error { return nil }

func newESISpeaker(t *testing.T, n int, on bool) *esiSpeaker {
	t.Helper()
	return newESISpeakerWith(t, n, on, nil)
}
func newESISpeakerWith(t *testing.T, n int, on bool, wire export.EVPNAdvertiser) *esiSpeaker {
	t.Helper()
	a, f := evpnApplier(t)
	p := &esiSpeaker{fakeHeadend: f, a: a, n: n}
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{Name: "LOC1", Prefix: netip.MustParsePrefix(fmt.Sprintf("fd00:%d:1::/48", n)), BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 16, FunctionAutoEnd: 65534}); err != nil {
		t.Fatal(err)
	}
	nh := fmt.Sprintf("2001:db8::%d", n)
	seedLocalEsi(f, testESI, nh)
	f.esis[testESI].SetAutoESIRoutes(on)
	if wire == nil {
		wire = p
	}
	p.exp = export.NewEVPNExporter(wire, p, locs, nh, zap.NewNop())
	p.exp.SetMACMobility(a)
	p.exp.CircuitChanged(7, 0, 100, testESI, true)
	if err := p.exp.ConfigureES(testESI, fmt.Sprintf("10.0.0.%d:1", n), netip.MustParseAddr(nh).As16(), false, on); err != nil {
		t.Fatal(err)
	}
	p.enable(t)
	return p
}

// enable has the exporter advertise bridge domain 100, as a bind does.
func (p *esiSpeaker) enable(t *testing.T) {
	t.Helper()
	b := vrfbgp.Binding{VRFName: "evi-100", VRFID: 3, VRFSaved: true, RD: fmt.Sprintf("10.0.0.%d:100", p.n), DefaultLocator: "LOC1", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}}}}
	if err := p.exp.EnableBD(b, 100, 5); err != nil {
		t.Fatal(err)
	}
}

func (p *esiSpeaker) deliver(a *Applier) {
	for _, ev := range p.updates {
		a.Apply(ev)
	}
	p.updates = nil
}

func (p *esiSpeaker) frame(t *testing.T) {
	t.Helper()
	p.fdbMu.Lock()
	f := p.fdb[fdbKey{100, mobilityMAC}]
	p.fdbMu.Unlock()
	if f == nil {
		learnLocal(p.fakeHeadend)
	} else if f.IsRemote != 0 && !claim(t, p.a, p.fakeHeadend) {
		t.Fatal("failed local takeover")
	}
	p.exp.OnLocalMAC(100, hw(t), true)
}

func TestAutoESIFirstFrames(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		for _, order := range []string{"ab", "ba", "both"} {
			t.Run(fmt.Sprintf("%s/mixed=%t", order, mixed), func(t *testing.T) {
				a, b := newESISpeaker(t, 1, true), newESISpeaker(t, 2, !mixed)
				a.deliver(b.a)
				b.deliver(a.a)
				if order == "ba" {
					a, b = b, a
				}
				a.frame(t)
				if order != "both" {
					a.deliver(b.a)
				}
				b.frame(t)
				b.deliver(a.a)
				a.deliver(b.a)
				for range 2 {
					a.frame(t)
					a.deliver(b.a)
					b.frame(t)
					b.deliver(a.a)
				}
				before := a.sent + b.sent
				seq := func(p *esiSpeaker) uint32 { return p.a.LocalMACSeq(100, hw(t)) }
				x, y := seq(a), seq(b)
				if !mixed {
					if x != 0 || y != 0 {
						t.Fatalf("first learns raised sequences to %d and %d", x, y)
					}
				}
				for range 12 {
					for _, p := range []*esiSpeaker{a, b} {
						p.frame(t)
						for _, q := range []*esiSpeaker{a, b} {
							if p != q {
								p.deliver(q.a)
							}
						}
						f := mobilityEntry(t, p.fakeHeadend)
						if f.IsRemote != 0 || f.Oif != 7 {
							t.Fatalf("no path to local host: %+v", f)
						}
						m := p.a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]
						if m != nil && (m.duplicate || !mixed && len(m.moves) > 0) {
							t.Fatalf("false move: %+v", m)
						}
					}
				}
				if seq(a) != x || seq(b) != y || a.sent+b.sent != before {
					t.Fatalf("unstable routes: %d/%d -> %d/%d, %d more updates", x, y, seq(a), seq(b), a.sent+b.sent-before)
				}
			})
		}
	}
}

func TestAutoESIThirdPE(t *testing.T) {
	a, b := newESISpeaker(t, 1, true), newESISpeaker(t, 2, true)
	receiver, f := evpnApplier(t)
	a.deliver(receiver)
	b.deliver(receiver)
	a.frame(t)
	a.deliver(receiver)
	check := func(n int) {
		t.Helper()
		idx, es := esPeerOf(t, f)
		paths := f.ecmpGroups[es.GroupId]
		if len(paths) != n || mobilityEntry(t, f).PeerIndex != idx {
			t.Fatalf("alias paths=%+v, want %d", paths, n)
		}
		if n == 2 && paths[0].Entry.Segments[0] == paths[1].Entry.Segments[0] {
			t.Fatal("identical alias SIDs")
		}
	}
	check(2)
	a.exp.CircuitPortChanged(7, false)
	if len(a.updates) < 3 || !a.updates[0].IsWithdraw || !a.updates[0].EVPN.IsPerES() {
		t.Fatalf("no mass withdrawal first: %v", a.updates)
	}
	receiver.Apply(a.updates[0])
	a.updates = a.updates[1:]
	check(1)
	a.deliver(receiver)
	if f.fdb[fdbKey{100, mobilityMAC}] != nil {
		t.Fatal("no MAC origin remains")
	}
	a.exp.CircuitPortChanged(7, true)
	a.frame(t)
	a.deliver(receiver)
	check(2)
	b.frame(t)
	b.deliver(receiver)
	a.exp.CircuitPortChanged(7, false)
	a.deliver(receiver)
	check(1)
}

// The old wire contract (including v0.2.1) sends a zero ESI and has no
// automatic A-D. A third PE must have a usable path at each upgrade step.
func TestAutoESIRollingUpgrade(t *testing.T) {
	for _, mode := range [][2]bool{{false, false}, {true, false}, {false, true}, {true, true}} {
		a, b := newESISpeaker(t, 1, mode[0]), newESISpeaker(t, 2, mode[1])
		r, f := evpnApplier(t)
		for _, p := range []*esiSpeaker{a, b} {
			p.frame(t)
			for _, ev := range p.updates {
				if ev.EVPN.Type == bgp.EVPNRouteTypeMACIP && (ev.EVPN.ESI == testESI) != p.esis[testESI].AutoESIRoutes() {
					t.Fatal("incorrect wire ESI")
				}
			}
			p.deliver(r)
			entry := mobilityEntry(t, f)
			if entry.IsRemote != 1 || f.bdPeers[bdPeerKey{100, entry.PeerIndex}] == nil {
				t.Fatalf("%v lost remote forwarding", mode)
			}
		}
	}
}

func TestAutoESILiveUpgrade(t *testing.T) {
	// Switch the two PEs on one by one with the existing MACs still
	// installed. The third PE must have a next hop after every update.
	a, b := newESISpeaker(t, 1, false), newESISpeaker(t, 2, false)
	r, f := evpnApplier(t)
	deliver := func(p *esiSpeaker) {
		t.Helper()
		for _, ev := range p.updates {
			r.Apply(ev)
			e := mobilityEntry(t, f)
			if e.IsRemote != 1 || f.bdPeers[bdPeerKey{100, e.PeerIndex}] == nil {
				t.Fatalf("forwarding lost on update %+v", ev.EVPN)
			}
		}
		p.updates = nil
	}
	for _, p := range []*esiSpeaker{a, b} {
		p.frame(t)
		deliver(p)
	}
	for i, p := range []*esiSpeaker{a, b} {
		nh := netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1))
		if err := p.exp.ConfigureES(testESI, fmt.Sprintf("10.0.0.%d:1", i+1), nh.As16(), false, true); err != nil {
			t.Fatal(err)
		}
		if len(p.updates) != 3 || !p.updates[0].EVPN.IsPerES() || p.updates[2].EVPN.ESI != testESI {
			t.Fatal("missing A-D pair or RT2 replacement")
		}
		deliver(p)
	}
	_, es := esPeerOf(t, f)
	if len(f.ecmpGroups[es.GroupId]) != 2 {
		t.Fatal("both PEs should now be in the group")
	}
}

func TestAutoESIReceiverFallback(t *testing.T) {
	p := newESISpeaker(t, 1, true)
	r, f := evpnApplier(t)
	p.frame(t)
	p.deliver(r)
	src := netip.MustParseAddr("2001:db8::1").As16()
	for _, step := range []struct {
		rd   string
		auto bool
	}{{"10.0.0.1:2", true}, {"10.0.0.1:2", false}, {"10.0.0.1:2", true}} {
		if err := p.exp.ConfigureES(testESI, step.rd, src, false, step.auto); err != nil {
			t.Fatal(err)
		}
		if len(p.updates) == 0 {
			t.Fatal("missing transition")
		}
		first := p.updates[0]
		if step.auto && (!first.EVPN.IsPerES() || first.IsWithdraw) {
			t.Fatal("replacement per-ES route must be first")
		}
		if !step.auto && (first.EVPN.Type != bgp.EVPNRouteTypeMACIP || first.EVPN.ESI != ([10]byte{}) || first.IsWithdraw) {
			t.Fatal("per-ES coverage retired before fallback")
		}
		for _, ev := range p.updates {
			r.Apply(ev)
			row := mobilityEntry(t, f)
			if row.IsRemote != 1 || f.bdPeers[bdPeerKey{100, row.PeerIndex}] == nil {
				t.Fatalf("lost forwarding after %+v", ev)
			}
		}
		p.updates = nil
	}
}

func TestAutoESIPETie(t *testing.T) {
	var table evpnTable
	a, b := evpnFdbKey{rd: "10.0.0.9:1"}, evpnFdbKey{rd: "10.0.0.1:1"}
	x := evpnFdbState{pe: "2001:db8::2", seq: 7, esi: testESI}
	y := evpnFdbState{pe: "2001:db8::10", seq: 7}
	if !table.laterState(a, x, b, y, 100) || table.laterState(b, y, a, x, 100) {
		t.Fatal("RD beat the lower PE next hop")
	}
	y.seq++
	if table.laterState(a, x, b, y, 100) {
		t.Fatal("PE beat sequence")
	}
	y.llgrStale = true
	if !table.laterState(a, x, b, y, 100) {
		t.Fatal("stale peer beat fresh route")
	}
}

// The first install fails. By the refill a peer is ahead, so only a
// guarded install could take the MAC back.
type failedTakeover struct {
	*esiSpeaker
	guarded  int
	ordinary []uint32
}

func (w *failedTakeover) PushSegmentMAC(bgp.EVPNRoute) (uint32, error) {
	w.guarded++
	if w.guarded == 1 {
		return 0, fmt.Errorf("temporary install failure")
	}
	return 3, nil
}

func (w *failedTakeover) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	w.ordinary = append(w.ordinary, r.MobilitySeq)
	if r.MobilitySeq < 2 {
		return fmt.Errorf("peer already advertises 2")
	}
	return w.queue(r, false)
}

func TestEVPNRefillAfterFailedTakeover(t *testing.T) {
	wire := &failedTakeover{esiSpeaker: &esiSpeaker{}}
	p := newESISpeakerWith(t, 2, false, wire)
	applyRT2(p.a, mobilityRT2("65000:1", "fd00:1:1:d2::", meshNH1, 0))
	p.frame(t)
	if wire.guarded != 1 || len(wire.ordinary) != 0 {
		t.Fatalf("first attempt used %d guarded adds and ordinary sequences %v", wire.guarded, wire.ordinary)
	}
	p.rebindMACs(t, 0, false)
	if seq := p.a.LocalMACSeq(100, hw(t)); seq != 1 || wire.guarded != 1 || len(wire.ordinary) != 1 || wire.ordinary[0] != 1 {
		t.Fatalf("after refill claim %d, %d guarded adds and ordinary sequences %v", seq, wire.guarded, wire.ordinary)
	}
}
