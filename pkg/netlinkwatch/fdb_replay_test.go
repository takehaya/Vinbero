package netlinkwatch

import (
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A replay of several bridges lists the bridge FDB and fdb_map once for all
// of them, whatever their mode, and still replays the others when one is not
// registered.
func TestDumpBridgeListsOncePerReplay(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink) // bridge 10 of BD 100, tc mode
	w.RegisterBridge(20, 200)
	w.RegisterBridge(30, 300)
	w.RegisterBridge(40, 400)
	w.SetXDPLearnedBDs(func(bd uint16) bool { return bd == 300 || bd == 400 })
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
	ops.local = map[uint16][]net.HardwareAddr{100: {ownMAC}, 300: {xdpMAC}}
	if err := w.DumpBridge(10, 20, 30, 40, 99); err == nil {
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
