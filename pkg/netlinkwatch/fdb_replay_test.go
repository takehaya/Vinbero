package netlinkwatch

import (
	"net"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A bridge removes a MAC while a replay of its FDB that listed the MAC is
// under way: the removal is applied after the replay's add, so the MAC ends
// up removed and withdrawn rather than written back and advertised.
func TestDumpBridgeAppliesARemovalDuringItAfterIt(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x51}
	entry := netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac, State: netlink.NUD_REACHABLE}
	removed := make(chan struct{})
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		go func() {
			defer close(removed)
			w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: entry})
		}()
		select {
		case <-removed:
		case <-time.After(200 * time.Millisecond):
		}
		return []netlink.Neigh{entry}, nil
	}
	if err := w.DumpBridge(10); err != nil {
		t.Fatal(err)
	}
	<-removed
	if n := len(sink.events); n == 0 || sink.events[n-1] != (macEvent{bdID: 100, mac: mac.String(), added: false}) {
		t.Errorf("sink events = %+v, want the withdraw last", sink.events)
	}
	if len(ops.created) != 1 || len(ops.deleted) != 1 || !ops.gone[mac.String()] {
		t.Errorf("created %v, deleted %v: want the add, then the removal", ops.created, ops.deleted)
	}
}

// In a tc-mode BD a replay also announces the local MACs only fdb_map holds,
// as the reconciliation pass does: XDP learned them and the bridge aged them
// while XDP still saw them. A device's own address is not announced, and a
// MAC the bridge holds goes through the bridge's path once.
func TestDumpBridgeAnnouncesWhatOnlyFdbMapHolds(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	w.deviceAddr = func(int) (net.HardwareAddr, error) { return ownMAC, nil }
	inBridge := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x61}
	onlyMap := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x62}
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		return []netlink.Neigh{
			{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: inBridge, State: netlink.NUD_REACHABLE},
			{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: ownMAC, State: netlink.NUD_PERMANENT},
		}, nil
	}
	ops.local = map[uint16][]net.HardwareAddr{100: {inBridge, onlyMap, ownMAC}}
	if err := w.DumpBridge(10); err != nil {
		t.Fatal(err)
	}
	if got, want := addsOf(sink), []string{inBridge.String(), onlyMap.String()}; !slices.Equal(got, want) {
		t.Errorf("announced %v, want %v", got, want)
	}
}

// A replay of several bridges lists the bridge FDB and fdb_map once for all
// of them, whatever their mode, and still replays the others when one is not
// registered.
func TestDumpBridgeListsOncePerReplay(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	w.RegisterBridge(20, 200)
	w.RegisterBridge(30, 300)
	w.SetXDPLearnedBDs(func(bd uint16) bool { return bd == 300 })
	tcMAC := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x71}
	tcMAC2 := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x72}
	xdpMAC := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x73}
	dumps := 0
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		dumps++
		return []netlink.Neigh{
			{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: tcMAC, State: netlink.NUD_REACHABLE},
			{Family: unix.AF_BRIDGE, MasterIndex: 20, LinkIndex: 4, HardwareAddr: tcMAC2, State: netlink.NUD_REACHABLE},
		}, nil
	}
	ops.local = map[uint16][]net.HardwareAddr{300: {xdpMAC}}
	if err := w.DumpBridge(10, 20, 30, 99); err == nil {
		t.Error("an unregistered bridge was not reported")
	}
	if dumps != 1 || ops.localLists != 1 {
		t.Errorf("%d bridge FDB listings and %d fdb_map listings, want one of each", dumps, ops.localLists)
	}
	got := addsOf(sink)
	slices.Sort(got)
	if want := []string{tcMAC.String(), tcMAC2.String(), xdpMAC.String()}; !slices.Equal(got, want) {
		t.Errorf("announced %v, want %v", got, want)
	}
}

// A replay holds the bridge's notifications back only while it lists the
// bridge FDB and writes its adds: not while it lists fdb_map, and not at all
// when it replays xdp-mode BDs alone.
func TestDumpBridgeHoldsNotificationsOnlyForTheBridgeListing(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	w.RegisterBridge(30, 300)
	w.SetXDPLearnedBDs(func(bd uint16) bool { return bd == 300 })
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		if w.applyMu.TryLock() {
			w.applyMu.Unlock()
			t.Error("the bridge FDB was listed without holding the notifications back")
		}
		return nil, nil
	}
	held := 0
	ops.listHook = func() {
		if !w.applyMu.TryLock() {
			held++
			return
		}
		w.applyMu.Unlock()
	}
	for _, bridge := range []int{10, 30} {
		if err := w.DumpBridge(bridge); err != nil {
			t.Fatal(err)
		}
	}
	if held != 0 || ops.localLists != 2 {
		t.Errorf("%d of %d fdb_map listings held the notifications back, want none", held, ops.localLists)
	}
}

// A circuit flush can withdraw a MAC after the replay listed it. Sinks
// must not see a new add for that stale snapshot.
func TestDumpBridgeSkipsWithdrawnXDPMAC(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	w.SetXDPLearnedBDs(func(bd uint16) bool { return bd == 100 })
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	ops.local = map[uint16][]net.HardwareAddr{100: {mac}}
	ops.listHook = func() { ops.gone = map[string]bool{mac.String(): true} }
	if err := w.DumpBridge(10); err != nil {
		t.Fatal(err)
	}
	if len(sink.events) != 0 {
		t.Fatalf("replayed a withdrawn MAC: %+v", sink.events)
	}
}
