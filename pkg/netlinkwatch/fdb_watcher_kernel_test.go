package netlinkwatch

import (
	"bytes"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Linux can report a port's permanent MAC only on the bridge that
// adopted it. Exercise both orders of the netlink delete and veth removal.
func TestFDBWatcherBridgeMACRemovalKernel(t *testing.T) {
	for _, tt := range []struct {
		name                            string
		release, deleteNow, deleteLater bool
	}{
		{name: "delete port", deleteNow: true},
		{name: "release and delete immediately", release: true, deleteNow: true},
		{name: "release then delete after notification (CNI DEL)", release: true, deleteLater: true},
		{name: "release only (bridge-member-remove)", release: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inTestNetns(t)
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
			check(netlink.LinkAdd(br))
			check(netlink.LinkSetUp(br))
			w, maps := newTestFDBWatcherOnBridge(t, br.Index)
			sink := &syncSink{}
			w.SetMACSink(sink)
			check(w.Start(t.Context()))
			defer w.Stop()

			addPort := func(name string, mac net.HardwareAddr) *netlink.Veth {
				t.Helper()
				port := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: name, HardwareAddr: mac}, PeerName: name + "peer"}
				check(netlink.LinkAdd(port))
				check(netlink.LinkSetMaster(port, br))
				check(netlink.LinkSetUp(port))
				return port
			}
			// A second pod with a higher MAC stays on the bridge.
			other := addPort("vb2", net.HardwareAddr{6, 0, 0, 0, 0, 9})
			mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
			port := addPort("vb1", mac)
			bridge, err := netlink.LinkByIndex(br.Index)
			check(err)
			if !bytes.Equal(bridge.Attrs().HardwareAddr, mac) {
				t.Fatalf("bridge MAC = %s, want %s", bridge.Attrs().HardwareAddr, mac)
			}
			eventually(t, "the port's own MAC in fdb_map", func() bool {
				entry, err := maps.GetFdb(100, mac)
				return err == nil && entry.Oif == uint32(port.Index)
			})

			if tt.release {
				check(netlink.LinkSetNoMaster(port))
			}
			if tt.deleteNow {
				check(netlink.LinkDel(port))
			}
			// A later event on the same subscription tells us the watcher
			// has handled the release, even if it kept the stale entry.
			marker := net.HardwareAddr{2, 0, 0, 0, 0, 3}
			check(netlink.NeighAppend(&netlink.Neigh{
				LinkIndex: other.Index, Family: unix.AF_BRIDGE, HardwareAddr: marker,
				State: netlink.NUD_NOARP, Flags: netlink.NTF_MASTER,
			}))
			eventually(t, "the FDB update after removal", func() bool {
				return maps.LocalFdbSeen(100, marker, 0)
			})
			if tt.deleteLater {
				check(netlink.LinkDel(port))
			}

			if maps.LocalFdbSeen(100, mac, 0) {
				t.Errorf("fdb_map kept MAC %s after the port left", mac)
			}
			w.ageAndWithdraw(300e9)
			for _, event := range sink.snapshot() {
				if event.added && event.mac == mac.String() {
					t.Errorf("advertised port MAC %s", mac)
				}
			}
		})
	}
}
