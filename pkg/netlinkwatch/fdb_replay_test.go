package netlinkwatch

import (
	"net"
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
