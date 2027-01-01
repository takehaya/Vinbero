package netlinkwatch

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type tcCircuit struct {
	*routeHeldOps
	index uint32
	bd    uint16
}

func (m *tcCircuit) GetHeadendL2(index uint32, vid uint16) (*bpf.HeadendEntry, error) {
	if index != m.index || vid != 100 {
		return nil, unix.ENOENT
	}
	return &bpf.HeadendEntry{BdId: m.bd}, nil
}

type tcClaimer struct {
	*fakeClaimer
	peer uint16
}

func (c *tcClaimer) MayClaimHeldMAC(_ uint16, mac net.HardwareAddr, peer uint16) bool {
	return c.ops.held[mac.String()] && peer == c.peer
}

func (c *tcClaimer) ClaimHeldMAC(bd uint16, mac net.HardwareAddr, peer uint16, learn func() bool) bool {
	return c.MayClaimHeldMAC(bd, mac, peer) && c.ClaimLocalMAC(bd, mac, learn)
}

type expiryDuringReturn struct {
	*tcCircuit
	w      *FDBWatcher
	arrive func()
}

// Run the return just after the expiry reads the old row, if it can
// acquire localMu there. Otherwise it must wait until the expiry finishes.
func (m *expiryDuringReturn) LocalFdbSeen(bd uint16, mac net.HardwareAddr, within uint64) bool {
	seen := m.tcCircuit.LocalFdbSeen(bd, mac, within)
	if within != 0 && m.w.localMu.TryLock() {
		m.w.localMu.Unlock()
		m.arrive()
	}
	return seen
}

func TestBridgeExpiryCannotUndoTCHeldReturn(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	ops.markGone(mac) // the RT2 holds the MAC, so there is no local row
	w.SetLocalMACClaimer(&tcClaimer{fakeClaimer: c, peer: 95})
	ev := bpf.FdbEvent{Kind: bpf.FdbEventTCHeld, BdID: 100, Oif: 3, MAC: mac, PeerIndex: 95, VLAN: 100}
	arrive := sync.OnceFunc(func() {
		w.learnTCHeld(ev, func(bpf.FdbEvent) int { return 10 })
	})
	w.mapOps = &expiryDuringReturn{&tcCircuit{ops, ev.Oif, ev.BdID}, w, arrive}
	w.handleNeighUpdate(bridgeUpdate(unix.RTM_DELNEIGH, mac, netlink.NUD_STALE))
	arrive()
	if !ops.LocalFdbSeen(100, mac, 0) || len(sink.events) == 0 || !sink.events[len(sink.events)-1].added {
		t.Fatalf("return lost: learns %v, deletes %v, advertisements %+v", ops.created, ops.deleted, sink.events)
	}
}

func TestTCHeldChecksBeforeAndAfterNetlink(t *testing.T) {
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	guard := &tcClaimer{fakeClaimer: c, peer: 95}
	ev := bpf.FdbEvent{Kind: bpf.FdbEventTCHeld, BdID: 100, Oif: 3, MAC: mac, PeerIndex: 94, VLAN: 100}
	w.mapOps = &tcCircuit{routeHeldOps: ops, index: ev.Oif, bd: 100}
	w.SetLocalMACClaimer(guard)
	w.learnTCHeld(ev, func(bpf.FdbEvent) int {
		t.Fatal("queried the bridge for the wrong peer")
		return 0
	})

	ev.PeerIndex = 95
	lookups := 0
	lookup := func(bpf.FdbEvent) int {
		lookups++
		if !w.localMu.TryLock() {
			t.Fatal("bridge query holds localMu")
		}
		w.localMu.Unlock()
		switch lookups {
		case 1:
			w.UnregisterBridge(10)
		case 2:
			guard.peer++
		}
		return 10
	}
	w.learnTCHeld(ev, lookup)
	w.RegisterBridge(10, 100)
	w.learnTCHeld(ev, lookup)
	if lookups != 2 || len(c.claims)+len(sink.events)+len(ops.created) != 0 {
		t.Fatalf("stale report: %d lookups, claims %v, events %v", lookups, c.claims, sink.events)
	}
}

func checkCoreHeldAdmission(t *testing.T, master int, ev bpf.FdbEvent) {
	t.Helper()
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	w.UnregisterBridge(10)
	ev.CoreHeld = true
	check := func(reason string, want int) {
		t.Helper()
		w.handleXDPEvent(ev)
		if len(ops.created) != want || len(sink.events) != want {
			t.Fatalf("%s: got writes %v, advertisements %v, want %d each", reason, ops.created, sink.events, want)
		}
	}
	check("detached bridge", 0)
	w.RegisterBridge(master, 101)
	check("rebound bridge", 0)
	w.RegisterBridge(master, 100)
	ev.VLAN = 103
	check("tc excluded VLAN", 0)
	ev.VLAN = 100
	w.SetXDPLearnedBDs(xdpBD100)
	check("tc report in XDP mode", 0)
	w.SetXDPLearnedBDs(nil)
	check("tc admitted", 1)
	ev.Kind = bpf.FdbEventRemoteHeld
	check("XDP report in tc mode", 1)
	w.SetXDPLearnedBDs(xdpBD100)
	ev.VLAN = 103
	check("XDP does not need bridge admission", 2)
}

// Make a real VLAN-aware bridge in the watcher's namespace. No forwarding
// or test traffic is needed to check which reports it would admit.
func TestTCHeldBridgeKernel(t *testing.T) {
	inTestNetns(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	filter := true
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", HardwareAddr: net.HardwareAddr{2, 1, 1, 1, 1, 1}}, VlanFiltering: &filter}
	check(netlink.LinkAdd(br))
	check(netlink.LinkSetUp(br))
	add := func(name string) netlink.Link {
		check(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}))
		l, err := netlink.LinkByName(name)
		check(err)
		check(netlink.LinkSetMaster(l, br))
		check(netlink.LinkSetUp(l))
		return l
	}
	ac, other := add("ac0"), add("ac1")
	index := ac.Attrs().Index
	check(netlink.BridgeVlanAddRange(ac, 99, 102, false, false, false, true))
	mac := net.HardwareAddr{2, 3, 4, 5, 6, 7}
	ev := bpf.FdbEvent{Kind: bpf.FdbEventTCHeld, BdID: 100, Oif: uint32(index), MAC: mac, PeerIndex: 95, VLAN: 100}
	admitted := func(reason string, addr net.HardwareAddr, vid uint16, want bool) {
		t.Helper()
		e := ev
		e.MAC, e.VLAN = addr, vid
		if got := learningBridge(e); (got == br.Index) != want {
			t.Fatalf("%s: bridge %d, want admitted=%t", reason, got, want)
		}
	}
	admitted("tag in range", mac, 100, true)
	admitted("tag excluded", mac, 103, false)
	checkCoreHeldAdmission(t, br.Index, ev)
	admitted("PVID", mac, 0, true)
	check(netlink.BridgeVlanDel(ac, 1, true, true, false, true))
	admitted("no PVID", mac, 0, false)
	ev.Dot1AD = true
	admitted("802.1ad on an 802.1Q bridge needs a PVID", mac, 100, false)
	ev.Dot1AD = false
	admitted("bridge", br.HardwareAddr, 100, false)
	admitted("ingress device", ac.Attrs().HardwareAddr, 100, false)
	admitted("sibling", other.Attrs().HardwareAddr, 100, false)
	check(netlink.LinkSetLearning(ac, false))
	admitted("learning off", mac, 100, false)
	check(netlink.LinkSetLearning(ac, true))
	setPort := func(k int, v byte) {
		req := nl.NewNetlinkRequest(unix.RTM_SETLINK, unix.NLM_F_ACK)
		msg := nl.NewIfInfomsg(unix.AF_BRIDGE)
		msg.Index = int32(index)
		req.AddData(msg)
		attrs := nl.NewRtAttr(unix.IFLA_PROTINFO|unix.NLA_F_NESTED, nil)
		attrs.AddRtAttr(k, []byte{v})
		req.AddData(attrs)
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		check(err)
	}
	// Without STP the kernel can move BLOCKING back to FORWARDING
	// immediately. DISABLED keeps the link up without forwarding.
	setPort(unix.IFLA_BRPORT_STATE, 0)
	admitted("reflected on disabled port", mac, 100, false)
	setPort(unix.IFLA_BRPORT_STATE, bridgeForwarding)
	setPort(unix.IFLA_BRPORT_LOCKED, 1)
	admitted("locked", mac, 100, false)
	setPort(unix.IFLA_BRPORT_LOCKED, 0)
	for _, row := range []struct {
		name         string
		state, flags int
		want         bool
	}{
		{"dynamic", netlink.NUD_REACHABLE, 0, true},
		{"permanent", netlink.NUD_PERMANENT, 0, false},
		{"static", netlink.NUD_NOARP, 0, false},
		{"sticky", netlink.NUD_REACHABLE, netlink.NTF_STICKY, false},
		{"external", netlink.NUD_REACHABLE, netlink.NTF_EXT_LEARNED, false},
	} {
		n := &netlink.Neigh{LinkIndex: index, Family: unix.AF_BRIDGE, HardwareAddr: mac, Vlan: 100, State: row.state, Flags: netlink.NTF_MASTER | row.flags}
		check(netlink.NeighSet(n))
		admitted(row.name, mac, 100, row.want)
		check(netlink.NeighDel(n))
	}

	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	guard := &tcClaimer{fakeClaimer: c, peer: 95}
	circuit := &tcCircuit{routeHeldOps: ops, index: ev.Oif, bd: 100}
	w.mapOps = circuit
	w.SetLocalMACClaimer(guard)
	w.UnregisterBridge(10)
	refused := func(reason string) {
		t.Helper()
		w.learnTCHeld(ev, learningBridge)
		if len(c.claims)+len(sink.events)+len(ops.created) != 0 {
			t.Fatalf("%s: claim or advertisement", reason)
		}
	}
	refused("detached bridge")
	w.RegisterBridge(br.Index, 101)
	refused("rebound bridge")
	w.RegisterBridge(br.Index, 100)
	w.SetXDPLearnedBDs(xdpBD100)
	refused("XDP BD")
	w.SetXDPLearnedBDs(nil)
	circuit.bd = 101
	refused("different AC")
	circuit.bd = 100
	ev.VLAN = 101
	refused("missing circuit")
	ev.VLAN = 100
	ops.full = []uint16{100}
	refused("learning cap")
	ops.full = nil
	w.SetLocalMACClaimer(nil)
	refused("no claimer")
	w.SetLocalMACClaimer(guard)
	w.learnTCHeld(ev, learningBridge)
	w.learnTCHeld(ev, learningBridge)
	if len(c.claims) != 1 || len(sink.events) != 1 || len(ops.created) != 1 {
		t.Fatal("want one guarded claim, write and advertisement")
	}
	check(netlink.LinkSetDown(ac))
	admitted("down", mac, 100, false)
	check(netlink.LinkSetNoMaster(ac))
	check(netlink.LinkSetUp(ac))
	admitted("detached port", mac, 100, false)
	check(netlink.LinkDel(ac))
	admitted("gone", mac, 100, false)
}

// This source has no events. Only Close can end the pending read.
type blockedFDBReader struct {
	*chanFdbEvents
	reading chan struct{}
}

func (r *blockedFDBReader) Read() (bpf.FdbEvent, error) {
	close(r.reading)
	return r.chanFdbEvents.Read()
}

func TestTCReaderStops(t *testing.T) {
	w, _ := newSinkTestWatcher(nil)
	src := &blockedFDBReader{chanFdbEvents: newChanFdbEvents(), reading: make(chan struct{})}
	if err := w.StartXDPEvents(src); err != nil {
		t.Fatal(err)
	}
	select {
	case <-src.reading:
	case <-time.After(time.Second):
		w.Stop()
		t.Fatal("reader did not start")
	}
	done := make(chan struct{})
	go func() { w.Stop(); close(done) }()
	select {
	case <-done:
		select {
		case <-src.closed:
		default:
			t.Fatal("reader still open")
		}
	case <-time.After(time.Second):
		t.Fatal("Stop did not join the blocked reader")
	}
}
