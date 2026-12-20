package cni

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// addBridgePort creates a veth pair in the current namespace, enslaves the
// first end to br and brings both up. It returns the peer end, which sends
// into the bridge.
func addBridgePort(t *testing.T, br netlink.Link, port, peer string) netlink.Link {
	t.Helper()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: port}, PeerName: peer}); err != nil {
		t.Fatalf("add veth %s: %v", port, err)
	}
	pl, err := netlink.LinkByName(port)
	if err != nil {
		t.Fatal(err)
	}
	if br != nil {
		if err := netlink.LinkSetMaster(pl, br); err != nil {
			t.Fatalf("enslave %s: %v", port, err)
		}
	}
	pe, err := netlink.LinkByName(peer)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []netlink.Link{pl, pe} {
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatalf("up %s: %v", l.Attrs().Name, err)
		}
	}
	return pe
}

// waitOperUp waits until the bridge ports have carrier, so the bridge
// forwards and learns on them.
func waitOperUp(t *testing.T, names ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for _, name := range names {
		for {
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			if l.Attrs().OperState == netlink.OperUp {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s has no carrier: %s", name, l.Attrs().OperState)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
}

// sendFrom sends one broadcast Ethernet frame with source address src out
// of link, so the bridge behind it sees src on that port.
func sendFrom(t *testing.T, link netlink.Link, src net.HardwareAddr) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()
	frame := make([]byte, 60)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], src)
	binary.BigEndian.PutUint16(frame[12:14], 0x88b5) // local experimental ethertype
	sa := &unix.SockaddrLinklayer{Ifindex: link.Attrs().Index, Halen: 6}
	copy(sa.Addr[:], frame[0:6])
	if err := unix.Sendto(fd, frame, 0, sa); err != nil {
		t.Fatalf("send frame: %v", err)
	}
}

// fdbPorts returns the ifindex of the port of every entry the bridge holds
// for mac, one per VLAN (a bridge adds a static entry without a VLAN for VLAN
// 0 and for each VLAN of the port, here the default PVID 1).
func fdbPorts(t *testing.T, br netlink.Link, mac net.HardwareAddr) []int {
	t.Helper()
	entries, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		t.Fatalf("list bridge FDB: %v", err)
	}
	var ports []int
	for _, n := range entries {
		if n.MasterIndex == br.Attrs().Index && bytes.Equal(n.HardwareAddr, mac) {
			ports = append(ports, n.LinkIndex)
		}
	}
	return ports
}

// onlyOn reports whether ports is not empty and every entry is on ifindex.
func onlyOn(ports []int, ifindex int) bool {
	for _, p := range ports {
		if p != ifindex {
			return false
		}
	}
	return len(ports) > 0
}

// TestStaticFDBStaysOnPodPort: another port of the bridge domain that sends
// with the pod's MAC as its source must not take the pod's static entry
// over, or DEL would find nothing on the pod's port and leave the entry,
// and its RT2, behind.
func TestStaticFDBStaysOnPodPort(t *testing.T) {
	_ = withHostAndPodNetns(t)
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br-fdb"}}); err != nil {
		t.Fatalf("add bridge: %v", err)
	}
	br, err := netlink.LinkByName("br-fdb")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		t.Fatal(err)
	}
	_ = addBridgePort(t, br, "vbpod", "vbpodp")
	other := addBridgePort(t, br, "vbother", "vbotherp")
	pod, err := netlink.LinkByName("vbpod")
	if err != nil {
		t.Fatal(err)
	}
	mac := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x20, 0x30}
	k := kernelNetops{}
	if err := k.AddStaticFDB("vbpod", mac); err != nil {
		t.Fatalf("AddStaticFDB: %v", err)
	}
	waitOperUp(t, "vbpod", "vbother")
	// The frames do move an entry that is not sticky.
	plainMAC := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x20, 0x32}
	plain, _, err := fdbNeigh(netlink.LinkByName, "vbpod", plainMAC)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.NeighSet(plain); err != nil {
		t.Fatal(err)
	}
	otherPort, err := netlink.LinkByName("vbother")
	if err != nil {
		t.Fatal(err)
	}
	if got := fdbPorts(t, br, plainMAC); !onlyOn(got, pod.Attrs().Index) {
		t.Fatalf("entries that are not sticky are on ifindexes %v before any frame", got)
	}
	for i := 0; !slices.Contains(fdbPorts(t, br, plainMAC), otherPort.Attrs().Index); i++ {
		if i == 200 {
			t.Fatal("frames from another port never moved an entry that is not sticky")
		}
		sendFrom(t, other, plainMAC)
		time.Sleep(10 * time.Millisecond)
	}
	// Learning is asynchronous to the send: keep sending for a while, and
	// fail as soon as the entry has moved.
	for range 20 {
		sendFrom(t, other, mac)
		time.Sleep(10 * time.Millisecond)
		if !onlyOn(fdbPorts(t, br, mac), pod.Attrs().Index) {
			break
		}
	}
	if got := fdbPorts(t, br, mac); !onlyOn(got, pod.Attrs().Index) {
		t.Fatalf("static entries for %s are on ifindexes %v after frames from another port, want all on the pod port %d", mac, got, pod.Attrs().Index)
	}
	if err := k.DelStaticFDB("vbpod", mac); err != nil {
		t.Fatalf("DelStaticFDB: %v", err)
	}
	if got := fdbPorts(t, br, mac); len(got) != 0 {
		t.Errorf("entries for %s still on ifindexes %v after DelStaticFDB", mac, got)
	}
}

// TestDelStaticFDBNotBridgePort: an ADD that failed before the host veth
// joined the bridge undoes a static entry that was never added, on a port
// that is no bridge port; that leaves nothing to remove.
func TestDelStaticFDBNotBridgePort(t *testing.T) {
	_ = withHostAndPodNetns(t)
	_ = addBridgePort(t, nil, "vblone", "vblonep")
	mac := net.HardwareAddr{0x02, 0x00, 0x5e, 0x10, 0x20, 0x31}
	if err := (kernelNetops{}).DelStaticFDB("vblone", mac); err != nil {
		t.Errorf("DelStaticFDB on a veth outside any bridge: %v", err)
	}
}
