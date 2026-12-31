package netlinkwatch

import (
	"bytes"
	"net"
	"testing"
	"time"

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

// Hold back the old bridge's notification until RegisterBridge has
// replayed the port on the replacement, as can happen during reattach.
func TestFDBWatcherBridgeReplacementKernel(t *testing.T) {
	t.Run("reported on bridge", func(t *testing.T) { testBridgeReplacement(t, true, nil) })
	t.Run("reported on port", func(t *testing.T) { testBridgeReplacement(t, false, nil) })
	t.Run("learned host on port", func(t *testing.T) { testBridgeReplacement(t, false, otherMAC) })
}

func testBridgeReplacement(t *testing.T, adopted bool, host net.HardwareAddr) {
	inTestNetns(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	old := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}
	if !adopted {
		old.HardwareAddr = net.HardwareAddr{2, 0, 0, 0, 0, 2}
	}
	next := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br1"}}
	for _, br := range []*netlink.Bridge{old, next} {
		check(netlink.LinkAdd(br))
		check(netlink.LinkSetUp(br))
	}
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	port := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "vb1", HardwareAddr: mac}, PeerName: "peer"}
	check(netlink.LinkAdd(port))
	check(netlink.LinkSetMaster(port, old))
	check(netlink.LinkSetUp(port))
	addHost := func() {
		t.Helper()
		// Carrier and bridge port state can lag LinkSetUp and a change
		// of master. Linux rejects a dynamic FDB add before learning.
		deadline := time.Now().Add(5 * time.Second)
		for {
			attrs := bridgeQuery(nil).link(uint32(port.Index), host)
			if attrs.linkData(unix.IFLA_INFO_SLAVE_DATA).hasByte(unix.IFLA_BRPORT_STATE, bridgeForwarding) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("bridge port did not reach forwarding state")
			}
			time.Sleep(10 * time.Millisecond)
		}
		check(netlink.NeighSet(&netlink.Neigh{
			LinkIndex: port.Index, Family: unix.AF_BRIDGE, HardwareAddr: host,
			State: netlink.NUD_REACHABLE, Flags: netlink.NTF_MASTER,
		}))
	}
	state := unix.NUD_PERMANENT
	if host != nil {
		peer, err := netlink.LinkByName(port.PeerName)
		check(err)
		check(netlink.LinkSetUp(peer))
		addHost()
		mac, state = host, unix.NUD_REACHABLE
	}
	w, maps := newTestFDBWatcherOnBridge(t, old.Index)
	updates, stop, err := w.subscribeFDB()
	check(err)
	defer close(stop)
	w.started = true // replay registrations, deliver notifications by hand
	check(netlink.LinkSetNoMaster(port))
	check(netlink.LinkSetMaster(port, next))
	if host != nil {
		addHost()
	}
	w.RegisterBridge(next.Index, 100)
	assertPort := func() {
		t.Helper()
		entry, err := maps.GetFdb(100, mac)
		if err != nil || entry.Oif != uint32(port.Index) {
			t.Fatalf("FDB entry for %s = %+v, %v, want port %d", mac, entry, err, port.Index)
		}
	}
	assertPort()
	reported := port.Index
	if adopted {
		reported = old.Index
	}
	timeout := time.After(5 * time.Second)
	for {
		select {
		case u, ok := <-updates:
			if !ok {
				t.Fatal("FDB subscription closed")
			}
			if u.Type == unix.RTM_DELNEIGH && u.MasterIndex == old.Index && u.LinkIndex == reported &&
				u.State&state != 0 && bytes.Equal(u.HardwareAddr, mac) {
				w.handleNeighUpdate(u)
				assertPort()
				return
			}
		case <-timeout:
			t.Fatalf("missing delete for %s on ifindex %d", mac, reported)
		}
	}
}
