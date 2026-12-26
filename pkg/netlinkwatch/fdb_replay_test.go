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
