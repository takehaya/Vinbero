package cni

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
)

// addBridgePort creates a veth pair in the current namespace, enslaves the
// first end to br (unless br is nil) and brings both up. It returns the peer end, which sends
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
