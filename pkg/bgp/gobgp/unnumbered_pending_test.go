package gobgp

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// ambiguousNeighborLink builds a netns whose veth has a link-local address
// and two IPv6 link-local neighbour entries, fe80::a and fe80::b, so that
// GoBGP cannot single out the neighbor of an unnumbered peer on it. The other
// end has IPv6 disabled and adds no entry of its own. It returns the netns
// and the interface.
func ambiguousNeighborLink(t *testing.T, tag string) (string, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for Linux netns live test")
	}
	pid := os.Getpid() % 100000
	ns1 := fmt.Sprintf("vb-%s1-%d", tag, pid)
	ns2 := fmt.Sprintf("vb-%s2-%d", tag, pid)
	veth1 := fmt.Sprintf("vb%sa%d", tag, pid)
	veth2 := fmt.Sprintf("vb%sb%d", tag, pid)
	runIP(t, "netns", "add", ns1)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns1).Run() })
	runIP(t, "netns", "add", ns2)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns2).Run() })
	runIP(t, "link", "add", veth1, "type", "veth", "peer", "name", veth2)
	runIP(t, "link", "set", veth1, "netns", ns1)
	runIP(t, "link", "set", veth2, "netns", ns2)
	runIP(t, "-n", ns1, "link", "set", "lo", "up")
	runNetnsCmd(t, ns1, "sysctl", "-q", "-w", "net.ipv6.conf."+veth1+".accept_dad=0")
	runNetnsCmd(t, ns2, "sysctl", "-q", "-w", "net.ipv6.conf."+veth2+".disable_ipv6=1")
	runIP(t, "-n", ns1, "link", "set", veth1, "up")
	runIP(t, "-n", ns2, "link", "set", veth2, "up")
	runIP(t, "-n", ns1, "-6", "neigh", "replace", "fe80::a", "lladdr", "02:00:00:00:00:0a", "dev", veth1, "nud", "permanent")
	runIP(t, "-n", ns1, "-6", "neigh", "replace", "fe80::b", "lladdr", "02:00:00:00:00:0b", "dev", veth1, "nud", "permanent")
	return ns1, veth1
}

// waitHelperLinkLocalAddress waits until iface in ns has a link-local
// address that is no longer tentative, which GoBGP needs as the peer's local
// address.
func waitHelperLinkLocalAddress(t *testing.T, ns, iface string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out, err := exec.Command("ip", "-n", ns, "-6", "addr", "show", "dev", iface, "scope", "link").CombinedOutput()
		if err == nil && strings.Contains(string(out), "fe80::") && !strings.Contains(string(out), "tentative") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no link-local address on %s in %s", iface, ns)
}

// An unnumbered peer whose link has two link-local neighbours is refused by
// PeerAdd, but at start it is queued as pending, so that one link does not
// keep vinberod from starting, and it is added once one neighbour is left.
func TestBootUnnumberedPeerWithTwoLinkLocalNeighborsIsPending(t *testing.T) {
	ns, iface := ambiguousNeighborLink(t, "am")
	waitHelperLinkLocalAddress(t, ns, iface)

	sp := startNetnsSpeaker(t, ns)
	sp.mustCall(t, liveHelperCmd{Op: "start", ASN: 65301, RouterID: "10.210.0.1", ListenPort: 179, DeferListen: true})
	peer := &bgp.PeerConfig{NeighborInterface: iface, PeerASN: 65302, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1}

	resp := sp.call(t, liveHelperCmd{Op: "add_peer", Peer: peer})
	if !strings.Contains(resp.Err, "found 2 link-local neighbors") {
		t.Fatalf("AddPeer err = %q, want the two-neighbor refusal", resp.Err)
	}
	if got := sp.call(t, liveHelperCmd{Op: "get_peer", Neighbor: iface}); got.Err == "" {
		t.Fatalf("refused peer is known: %+v", got.PeerStatus)
	}

	sp.mustCall(t, liveHelperCmd{Op: "add_boot_peer", Peer: peer})
	st := sp.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: iface}).PeerStatus
	if st == nil || st.NeighborInterface != iface || st.Neighbor != "" {
		t.Fatalf("boot peer status = %+v, want pending on %s", st, iface)
	}
	sp.mustCall(t, liveHelperCmd{Op: "start_listening"})

	runIP(t, "-n", ns, "-6", "neigh", "del", "fe80::b", "dev", iface)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		got := sp.call(t, liveHelperCmd{Op: "get_peer", Neighbor: iface})
		if got.PeerStatus != nil && strings.HasPrefix(got.PeerStatus.Neighbor, "fe80::a%") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("pending peer on %s was not added to fe80::a once fe80::b was gone", iface)
}
