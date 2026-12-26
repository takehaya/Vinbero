package netlinkwatch

import (
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// The MACs learned on a lost port are withdrawn from every sink and released
// to the claimer, so an RT2 that stood aside for them is installed again.
// Those of other ports stay, and the ones removed before an error are
// withdrawn too.
func TestForgetPortMACsWithdrawsTheLostPortsMACs(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	claimer := &fakeClaimer{ops: &routeHeldOps{fakeFdbMapOps: ops}}
	w.SetLocalMACClaimer(claimer)
	a := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	b := bpf.FdbKey{BdId: 200, Mac: [6]byte{2, 0, 0, 0, 0, 2}}
	other := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 3}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {a, b}, 6: {other}}
	ops.portErr = errors.New("map error")

	n, err := w.ForgetPortMACs(func(oif uint32) bool { return oif == 5 })
	if n != 2 || err == nil {
		t.Fatalf("ForgetPortMACs = %d, %v; want 2 and the error", n, err)
	}
	want := []macEvent{
		{bdID: 100, mac: net.HardwareAddr(a.Mac[:]).String(), added: false},
		{bdID: 200, mac: net.HardwareAddr(b.Mac[:]).String(), added: false},
	}
	if !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
	if len(claimer.releases) != 2 {
		t.Errorf("claimer releases = %v, want both MACs", claimer.releases)
	}
	if len(ops.onPort[6]) != 1 {
		t.Errorf("the MAC of another port was removed: %+v", ops.onPort)
	}
}

// A BD that reaches its learning cap is logged once, and again only after it
// fell below it.
func TestRecountLearnCapsLogsABDAtItsCapOnce(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ops := &fakeFdbMapOps{full: []uint16{100}}
	w := &FDBWatcher{mapOps: ops, logger: zap.New(core), done: make(chan struct{})}
	full := w.recountLearnCaps(nil)
	full = w.recountLearnCaps(full)
	ops.full = nil
	full = w.recountLearnCaps(full)
	ops.full = []uint16{100}
	w.recountLearnCaps(full)
	if n := logs.FilterMessageSnippet("learning cap reached").Len(); n != 2 {
		t.Errorf("logged %d times, want 2", n)
	}
}

// In a tc-mode BD a MAC the bridge still holds stays: the bridge keeps an
// operator's static entry over a loss of carrier and would never write it
// back, and it reports the removal of a dynamic one itself.
func TestForgetPortMACsKeepsWhatATCModeBridgeHolds(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	pinned := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	xdpOnly := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 2}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {pinned, xdpOnly}}
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		return []netlink.Neigh{{LinkIndex: 5, MasterIndex: 10, HardwareAddr: net.HardwareAddr(pinned.Mac[:]),
			State: netlink.NUD_NOARP, Flags: netlink.NTF_MASTER}}, nil
	}
	n, err := w.ForgetPortMACs(func(oif uint32) bool { return oif == 5 })
	if n != 1 || err != nil {
		t.Fatalf("ForgetPortMACs = %d, %v; want 1, nil", n, err)
	}
	if !slices.Equal(ops.onPort[5], []bpf.FdbKey{pinned}) {
		t.Errorf("left on port 5: %+v, want the bridge's entry only", ops.onPort[5])
	}
	want := []macEvent{{bdID: 100, mac: net.HardwareAddr(xdpOnly.Mac[:]).String(), added: false}}
	if !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
}

// A MAC the bridge holds on another port than the lost one goes: XDP saw the
// host move to the lost port without the bridge, and the bridge's later
// removal of its old port's entry leaves the entry on the lost port and its
// RT2.
func TestForgetPortMACsRemovesWhatTheBridgeHoldsOnAnotherPort(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	moved := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 3}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {moved}}
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		return []netlink.Neigh{{LinkIndex: 3, MasterIndex: 10, HardwareAddr: net.HardwareAddr(moved.Mac[:]),
			State: netlink.NUD_REACHABLE, Flags: netlink.NTF_MASTER}}, nil
	}
	n, err := w.ForgetPortMACs(func(oif uint32) bool { return oif == 5 })
	if n != 1 || err != nil {
		t.Fatalf("ForgetPortMACs = %d, %v; want 1, nil", n, err)
	}
	want := []macEvent{{bdID: 100, mac: net.HardwareAddr(moved.Mac[:]).String(), added: false}}
	if !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
}

// When the bridges' FDB cannot be read, the MACs of tc-mode BDs stay and the
// caller is told to try again.
func TestForgetPortMACsAsksForARetryWithoutTheBridgeFDB(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	k := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {k}}
	w.neighList = func(int, int) ([]netlink.Neigh, error) { return nil, errors.New("dump failed") }
	n, err := w.ForgetPortMACs(func(oif uint32) bool { return oif == 5 })
	if n != 0 || err == nil {
		t.Fatalf("ForgetPortMACs = %d, %v; want 0 and an error", n, err)
	}
	if !slices.Equal(ops.onPort[5], []bpf.FdbKey{k}) || len(sink.events) != 0 {
		t.Errorf("left %+v, sink events %+v; want the entry kept and nothing withdrawn", ops.onPort[5], sink.events)
	}
}

// The scan of fdb_map for a lost port runs without localMu: a bridge
// notification is learned during it rather than after it.
func TestForgetPortMACsLearnsDuringItsScan(t *testing.T) {
	w, ops := newSinkTestWatcher(&fakeMACSink{})
	ops.onPort = map[uint32][]bpf.FdbKey{5: {{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}}}
	learned := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	ops.findHook = func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, learned, netlink.NUD_REACHABLE))
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("a bridge notification waited for the scan of fdb_map")
		}
	}
	n, err := w.ForgetPortMACs(func(oif uint32) bool { return oif == 5 })
	if n != 1 || err != nil {
		t.Fatalf("ForgetPortMACs = %d, %v; want 1, nil", n, err)
	}
	if !slices.Contains(ops.created, learned.String()) {
		t.Errorf("learned %v, want %s", ops.created, learned)
	}
}

// A removed circuit takes along the MACs learned on its port in its bridge
// domain only; those of the port's other bridge domains stay, and in a
// tc-mode bridge domain so do the ones the bridge holds on that port.
func TestForgetCircuitMACsKeepsOtherBridgeDomains(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	learned := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	held := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 2}}
	otherBD := bpf.FdbKey{BdId: 200, Mac: [6]byte{2, 0, 0, 0, 0, 3}}
	otherPort := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 4}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {learned, held, otherBD}, 6: {otherPort}}
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		return []netlink.Neigh{{LinkIndex: 5, MasterIndex: 10, HardwareAddr: net.HardwareAddr(held.Mac[:]), State: netlink.NUD_REACHABLE}}, nil
	}
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 5, BdID: 100})
	w.forgetQueuedCircuits()
	want := []macEvent{{bdID: 100, mac: net.HardwareAddr(learned.Mac[:]).String()}}
	if !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
	if !slices.Equal(ops.onPort[5], []bpf.FdbKey{held, otherBD}) || len(ops.onPort[6]) != 1 {
		t.Errorf("left %v, want the held MAC, the other BD's and the other port's", ops.onPort)
	}
}

// The circuits queued before a pass are removed in one scan of fdb_map, and
// a pass with nothing queued scans nothing.
func TestForgetCircuitMACsQueuesForOneScan(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	a := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	b := bpf.FdbKey{BdId: 200, Mac: [6]byte{2, 0, 0, 0, 0, 2}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {a}, 6: {b}}
	scans := 0
	ops.findHook = func() { scans++ }
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 5, BdID: 100})
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 6, BdID: 200})
	w.forgetQueuedCircuits()
	w.forgetQueuedCircuits()
	if scans != 1 || len(sink.events) != 2 || len(ops.onPort[5])+len(ops.onPort[6]) != 0 {
		t.Errorf("%d scans, events %+v, left %v; want one scan removing both", scans, sink.events, ops.onPort)
	}
}

// Started, the watcher removes the queued circuits' MACs on its own.
func TestForgetCircuitMACsRunsAfterStart(t *testing.T) {
	sink := newChanMACSink()
	w, ops := newSinkTestWatcher(nil)
	w.AddMACSink(sink)
	w.subscribe = func(chan<- netlink.NeighUpdate, <-chan struct{}, netlink.NeighSubscribeOptions) error { return nil }
	ops.onPort = map[uint32][]bpf.FdbKey{5: {{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}}}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 5, BdID: 100})
	if got := sink.next(t); got.added || got.bdID != 100 {
		t.Errorf("event %+v, want the withdraw of the circuit's MAC", got)
	}
}

// A second VLAN can survive in pinned maps without a state record, or a
// circuit can be recreated before the watcher drains its queue.
func TestForgetCircuitMACsKeepsLiveCircuits(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	key := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {key}}
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 5, BdID: 100})
	ops.circuits = map[bpf.HeadendL2Key]*bpf.HeadendEntry{
		{Ifindex: 5, VlanId: 30}: {BdId: 100},
	}
	ops.findHook = func() { t.Error("scanned fdb_map with no removed circuits left") }
	w.forgetQueuedCircuits()
	if len(sink.events) != 0 || len(ops.onPort[5]) != 1 {
		t.Errorf("live circuit lost a MAC: events %+v, ports %v", sink.events, ops.onPort)
	}
}

// Once a pass has checked the live circuits, a new circuit on the same
// port can refresh a MAC before the pass reaches its entry.
func TestForgetCircuitMACsKeepsMACsRefreshedDuringScan(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	key := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 1}}
	ops.onPort = map[uint32][]bpf.FdbKey{5: {key}}
	ops.findHook = func() { ops.lastSeen = map[bpf.FdbKey]uint64{key: bpf.CurrentKtimeNs()} }
	w.ForgetCircuitMACs(CircuitPort{Ifindex: 5, BdID: 100})
	w.forgetQueuedCircuits()
	if len(sink.events) != 0 || len(ops.onPort[5]) != 1 {
		t.Errorf("refreshed MAC removed: events %+v, ports %v", sink.events, ops.onPort)
	}
}
