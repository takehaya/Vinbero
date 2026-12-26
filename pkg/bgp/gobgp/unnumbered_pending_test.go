package gobgp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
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
	if st == nil || st.NeighborInterface != iface || st.Neighbor != "" || !strings.Contains(st.PendingReason, "found 2 link-local neighbors") {
		t.Fatalf("boot peer status = %+v, want pending on %s with the two-neighbor reason", st, iface)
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

// A pending unnumbered peer whose tries fail with an error that stays (here
// an MD5 secret file that is gone) is logged once per reason, tried again
// after a wait that grows, and shows the reason in its status. A hard reset
// tries it again at once.
func TestPendingUnnumberedPeerLogsEachReasonOnceAndBacksOff(t *testing.T) {
	// The retry worker needs an up interface, and the pending reason
	// depends on both its addresses and its neighbour table.
	const child = "VINBERO_PENDING_RETRY_NETNS"
	if os.Getenv(child) == "" {
		if os.Geteuid() != 0 {
			t.Skip("requires root for the network namespace")
		}
		ns := fmt.Sprintf("vb-retry-%d", os.Getpid())
		runIP(t, "netns", "add", ns)
		t.Cleanup(func() { runIP(t, "netns", "del", ns) })
		runIP(t, "-n", ns, "link", "set", "lo", "up")
		runIP(t, "-n", ns, "-6", "addr", "add", "fe80::1/64", "dev", "lo", "nodad")
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", ns, exe, "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pending peer in %s: %v\n%s", ns, err, out)
		}
		return
	}

	core, logs := observer.New(zapcore.WarnLevel)
	s := NewSession(zap.New(core))
	s.unnumberedRetryInterval = 20 * time.Millisecond
	ctx := context.Background()
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })

	secret := filepath.Join(t.TempDir(), "md5.key")
	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// lo is up and has no IPv6 link-local neighbor, so the peer is queued
	// as pending.
	peer := bgp.PeerConfig{
		NeighborInterface: "lo", PeerASN: 65001,
		Auth: auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:" + secret)},
	}
	if err := s.AddPeer(ctx, peer); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	st, err := s.GetPeer(ctx, "lo")
	if err != nil || !strings.Contains(st.PendingReason, noLinkLocalNeighMsg) {
		t.Fatalf("pending status = %+v, %v; want the reason %q", st, err, noLinkLocalNeighMsg)
	}

	if err := os.Remove(secret); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)

	var secretLogs int
	for _, e := range logs.All() {
		if e.ContextMap()["neighbor_interface"] == "lo" && strings.Contains(fmt.Sprint(e.ContextMap()["error"]), secret) {
			secretLogs++
		}
	}
	if secretLogs != 1 {
		t.Fatalf("logged the gone secret %d times, want once: %v", secretLogs, logs.All())
	}
	s.dynMu.Lock()
	r := s.pendingRetries["lo"]
	s.dynMu.Unlock()
	// Without a growing wait the worker tries every 20 ms plus 25 ms of
	// settle time, some 30 times in 1.5 s; doubling from 40 ms it tries
	// about 6 times.
	if r.failures == 0 || r.failures > 9 {
		t.Fatalf("retry state after 1.5 s = %+v, want a few failures", r)
	}
	st, err = s.GetPeer(ctx, "lo")
	if err != nil || !strings.Contains(st.PendingReason, secret) {
		t.Fatalf("pending status = %+v, %v; want the reason to name %s", st, err, secret)
	}

	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Push the next try far out, so that only the reset can bring it.
	s.dynMu.Lock()
	r = s.pendingRetries["lo"]
	r.next = time.Now().Add(time.Hour)
	s.pendingRetries["lo"] = r
	s.dynMu.Unlock()
	if err := s.ResetPeer(ctx, "lo", bgp.ResetHard, ""); err != nil {
		t.Fatalf("ResetPeer: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		st, err = s.GetPeer(ctx, "lo")
		if err == nil && strings.Contains(st.PendingReason, noLinkLocalNeighMsg) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pending status after the secret is back and a reset = %+v, %v; want the reason %q", st, err, noLinkLocalNeighMsg)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// An edit of an Established unnumbered peer whose neighbour entry is missing
// while its link is up fails, and the session stays up; before, the peer was
// deleted and added again, which reset the session.
func TestEstablishedUnnumberedPeerIsNotDemotedForAMissingNeighborEntry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for Linux netns live test")
	}
	pid := os.Getpid() % 100000
	ns1 := fmt.Sprintf("vb-es1-%d", pid)
	ns2 := fmt.Sprintf("vb-es2-%d", pid)
	veth1 := fmt.Sprintf("vbesa%d", pid)
	veth2 := fmt.Sprintf("vbesb%d", pid)
	runIP(t, "netns", "add", ns1)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns1).Run() })
	runIP(t, "netns", "add", ns2)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns2).Run() })
	runIP(t, "link", "add", veth1, "type", "veth", "peer", "name", veth2)
	runIP(t, "link", "set", veth1, "netns", ns1)
	runIP(t, "link", "set", veth2, "netns", ns2)
	for _, nv := range [][2]string{{ns1, veth1}, {ns2, veth2}} {
		runIP(t, "-n", nv[0], "link", "set", "lo", "up")
		runNetnsCmd(t, nv[0], "sysctl", "-q", "-w", "net.ipv6.conf."+nv[1]+".accept_dad=0")
		runIP(t, "-n", nv[0], "link", "set", nv[1], "up")
	}

	sp1 := startNetnsSpeaker(t, ns1)
	sp2 := startNetnsSpeaker(t, ns2)
	sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65301, RouterID: "10.211.0.1", ListenPort: 179, DeferListen: true})
	sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65302, RouterID: "10.211.0.2", ListenPort: 179, DeferListen: true})
	// Long timers: no keepalive refills the flushed entry during the edits.
	group := bgp.PeerGroupConfig{Name: "pg-es", PeerASN: 65301, HoldTimeSec: 180, KeepaliveSec: 60, ConnectRetrySec: 1, Description: "v1"}
	sp2.mustCall(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &group})
	member := &bgp.PeerConfig{NeighborInterface: veth2, PeerGroup: "pg-es", Passive: true}
	sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: member})
	sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})
	sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
		NeighborInterface: veth1, PeerASN: 65302, HoldTimeSec: 180, KeepaliveSec: 60, ConnectRetrySec: 1,
	}})
	sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})
	waitHelperPeerState(t, sp1, veth1, "established", 15*time.Second)
	before := waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)
	// Let the first UPDATEs and their ACKs go, which would bring the entry
	// back after the flush.
	time.Sleep(time.Second)

	runIP(t, "-n", ns2, "-6", "neigh", "flush", "dev", veth2)
	group.Description = "v2"
	if resp := sp2.call(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &group}); !strings.Contains(resp.Err, noLinkLocalNeighMsg) {
		t.Fatalf("PutPeerGroup with the entry missing: err = %q, want %q", resp.Err, noLinkLocalNeighMsg)
	}
	runIP(t, "-n", ns2, "-6", "neigh", "flush", "dev", veth2)
	member.Description = "edited"
	if resp := sp2.call(t, liveHelperCmd{Op: "update_peer", Peer: member}); !strings.Contains(resp.Err, noLinkLocalNeighMsg) {
		t.Fatalf("UpdatePeer with the entry missing: err = %q, want %q", resp.Err, noLinkLocalNeighMsg)
	}

	after := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
	if after == nil || after.SessionState != "established" || after.Neighbor != before.Neighbor ||
		after.UptimeUnixSec != before.UptimeUnixSec || after.Flops != before.Flops {
		t.Fatalf("session after the failed edits = %+v, want the session of %+v", after, before)
	}
	// The group update was refused before GoBGP was asked and did not reach
	// the rollback, whose GoBGP update would fail on the held member.
	if logged := sp2.mustCall(t, liveHelperCmd{Op: "logged_peers", LogMessage: "failed to roll back GoBGP peer group after member update error"}).LoggedPeers; len(logged) != 0 {
		t.Fatalf("rolled back the refused group update: %v", logged)
	}

	// With the carrier lost the link is dead although veth2 is still set
	// up: the edit is accepted and the peer goes back to pending.
	runIP(t, "-n", ns1, "link", "set", veth1, "down")
	// The kernel updates the operational state that RUNNING reflects
	// after the carrier change; wait for it.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		out, _ := exec.Command("ip", "-n", ns2, "link", "show", "dev", veth2).CombinedOutput()
		if strings.Contains(string(out), "NO-CARRIER") && !strings.Contains(string(out), "state UP") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s kept its carrier: %s", veth2, out)
		}
	}
	member.Description = "edited-without-carrier"
	sp2.mustCall(t, liveHelperCmd{Op: "update_peer", Peer: member})
	pending := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
	if pending == nil || pending.Neighbor != "" || pending.Description != "edited-without-carrier" {
		t.Fatalf("peer after an edit without carrier = %+v, want it pending with the edit", pending)
	}
}

// A change of a peer group tries its pending members again at the next
// tick, as a change of the peer itself does, instead of after their wait.
func TestPeerGroupChangeRetriesPendingMembersNow(t *testing.T) {
	s := NewSession(zap.NewNop())
	s.unnumberedRetryInterval = time.Hour
	ctx := context.Background()
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	group := bgp.PeerGroupConfig{Name: "pg-retry", PeerASN: 65001, Description: "v1"}
	if err := s.PutPeerGroup(ctx, group); err != nil {
		t.Fatalf("PutPeerGroup: %v", err)
	}
	// lo has no IPv6 link-local neighbor: the member is queued as pending.
	if err := s.AddPeer(ctx, bgp.PeerConfig{NeighborInterface: "lo", PeerGroup: "pg-retry"}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	// Let the worker's first try, woken by AddPeer, finish; with an
	// interval of an hour it then waits.
	time.Sleep(200 * time.Millisecond)
	s.dynMu.Lock()
	s.pendingRetries["lo"] = pendingRetry{reason: "held", failures: 5, next: time.Now().Add(time.Hour)}
	s.dynMu.Unlock()

	group.Description = "v2"
	if err := s.PutPeerGroup(ctx, group); err != nil {
		t.Fatalf("PutPeerGroup v2: %v", err)
	}
	s.dynMu.Lock()
	r := s.pendingRetries["lo"]
	s.dynMu.Unlock()
	if r.failures != 0 || !r.next.IsZero() {
		t.Fatalf("retry state after the group change = %+v, want the next try at the next tick", r)
	}
}
