package apply

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type sweepLog struct {
	mu      sync.Mutex
	reasons []string
	ran     chan struct{}
}

func newSweepLog() *sweepLog { return &sweepLog{ran: make(chan struct{}, 4)} }

func (s *sweepLog) sweep(reason string, _ time.Duration) {
	s.mu.Lock()
	s.reasons = append(s.reasons, reason)
	s.mu.Unlock()
	s.ran <- struct{}{}
}

func (s *sweepLog) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reasons)
}

var (
	peerA = netip.MustParseAddr("2001:db8::1")
	peerB = netip.MustParseAddr("2001:db8::2")
)

func twoPeers() []RestartPeer {
	return []RestartPeer{
		{Peer: peerA, Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6}},
		{Peer: peerB, Families: []bgp.Family{bgp.FamilyVPNv4}},
	}
}

// The sweep waits for every marker of every peer, ignores markers it does
// not wait for, and runs once.
func TestRestartSyncSweepsAfterEveryEndOfRIB(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(twoPeers(), time.Hour, s.sweep, zap.NewNop())
	defer r.Stop()
	r.Arm()
	r.EndOfRIB(peerA, bgp.FamilyVPNv4)
	r.EndOfRIB(peerA, bgp.FamilyEVPN)                               // not waited for
	r.EndOfRIB(netip.MustParseAddr("2001:db8::9"), bgp.FamilyVPNv4) // not a peer
	r.EndOfRIB(peerB, bgp.FamilyVPNv4)
	if s.count() != 0 {
		t.Fatalf("swept before peer A's vpnv6 marker: %v", s.reasons)
	}
	r.EndOfRIB(peerA, bgp.FamilyVPNv6)
	r.EndOfRIB(peerA, bgp.FamilyVPNv6)
	r.Stop()
	if s.count() != 1 || s.reasons[0] != "End-of-RIB from every peer" {
		t.Fatalf("sweeps = %v, want one after the last marker", s.reasons)
	}
}

// Markers that all arrive before the start is complete only make the sweep
// due: it runs at Arm.
func TestRestartSyncWaitsForArm(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(twoPeers(), time.Hour, s.sweep, zap.NewNop())
	defer r.Stop()
	r.EndOfRIB(peerA, bgp.FamilyVPNv4)
	r.EndOfRIB(peerA, bgp.FamilyVPNv6)
	r.EndOfRIB(peerB, bgp.FamilyVPNv4)
	if s.count() != 0 {
		t.Fatal("swept before Arm")
	}
	r.Arm()
	r.Arm()
	if s.count() != 1 {
		t.Fatalf("sweeps after Arm = %d, want 1", s.count())
	}
}

// A peer that never sends its markers is waited for until the restart time.
func TestRestartSyncTimer(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(twoPeers(), 20*time.Millisecond, s.sweep, zap.NewNop())
	defer r.Stop()
	r.Arm()
	r.EndOfRIB(peerA, bgp.FamilyVPNv4)
	select {
	case <-s.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the restart timer did not sweep")
	}
	if s.reasons[0] != "restart time expired" {
		t.Errorf("reason = %q", s.reasons[0])
	}
	r.EndOfRIB(peerA, bgp.FamilyVPNv6)
	r.EndOfRIB(peerB, bgp.FamilyVPNv4)
	if s.count() != 1 {
		t.Errorf("sweeps = %d, want 1", s.count())
	}
}

// Stop ends the wait for good: neither the timer nor a marker sweeps after.
func TestRestartSyncStop(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(twoPeers(), 10*time.Millisecond, s.sweep, zap.NewNop())
	r.Stop()
	r.Arm()
	r.EndOfRIB(peerA, bgp.FamilyVPNv4)
	r.EndOfRIB(peerA, bgp.FamilyVPNv6)
	r.EndOfRIB(peerB, bgp.FamilyVPNv4)
	time.Sleep(50 * time.Millisecond)
	if s.count() != 0 {
		t.Fatalf("swept after Stop: %v", s.reasons)
	}
}

// With no peer to wait for, the sweep is due at once and runs at Arm.
func TestRestartSyncNoPeers(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(nil, time.Hour, s.sweep, zap.NewNop())
	defer r.Stop()
	r.Arm()
	if s.count() != 1 {
		t.Fatalf("sweeps = %d, want 1", s.count())
	}
}

// Stop waits for a sweep that already started: none runs once it returns.
func TestRestartSyncStopWaitsForSweep(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	finished := false
	r := NewRestartSync(nil, time.Hour, func(string, time.Duration) {
		close(entered)
		<-release
		finished = true
	}, zap.NewNop())
	go r.Arm()
	<-entered
	stopped := make(chan struct{})
	go func() {
		r.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while the sweep was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the sweep finished")
	}
	if !finished {
		t.Error("the sweep did not finish before Stop returned")
	}
}

// The restart time counts from Arm: the time the daemon takes to start
// before it (the auto-advertise replay, adding the peers) does not use it up.
// No timer runs before Arm; the one Arm starts sweeps when it runs out.
func TestRestartSyncTimerStartsAtArm(t *testing.T) {
	s := newSweepLog()
	r := NewRestartSync(twoPeers(), 30*time.Millisecond, s.sweep, zap.NewNop())
	defer r.Stop()
	r.mu.Lock()
	before := r.timer
	r.mu.Unlock()
	if before != nil {
		t.Fatal("the restart timer runs before Arm")
	}
	r.Arm()
	r.mu.Lock()
	after := r.timer
	r.mu.Unlock()
	if after == nil {
		t.Fatal("Arm started no restart timer")
	}
	select {
	case <-s.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("the restart timer did not sweep after Arm")
	}
	if s.reasons[0] != "restart time expired" {
		t.Errorf("reason = %q", s.reasons[0])
	}
}

func TestDeferredRestartSync_EarlyEORAndZonedLinkLocal(t *testing.T) {
	s := newSweepLog()
	llPeer := netip.MustParseAddr("fe80::2%veth0")
	r := NewDeferredRestartSync(time.Hour, s.sweep, zap.NewNop())
	defer r.Stop()

	// Marker arrives between AddPeer and Configure.
	r.EndOfRIB(llPeer, bgp.FamilyIPv6Unicast)
	r.Configure([]RestartPeer{{
		Peer:     llPeer,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast},
	}}, false)
	r.Arm()
	if s.count() != 0 {
		t.Fatalf("swept before ipv4_unicast marker arrived: %v", s.reasons)
	}
	r.EndOfRIB(llPeer, bgp.FamilyIPv4Unicast)
	r.Stop()
	if s.count() != 1 || s.reasons[0] != "End-of-RIB from every peer" {
		t.Fatalf("sweeps = %v, want End-of-RIB from every peer", s.reasons)
	}
}

func TestDeferredRestartSync_HoldUntilTimeoutPreventsEarlySweep(t *testing.T) {
	s := newSweepLog()
	r := NewDeferredRestartSync(30*time.Millisecond, s.sweep, zap.NewNop())
	defer r.Stop()

	// Mixed case: numbered peerA sends EoR, but an unresolved unnumbered peer
	// sets holdUntilTimeout=true so retained state stays until timer expires.
	r.Configure([]RestartPeer{{Peer: peerA, Families: []bgp.Family{bgp.FamilyVPNv4}}}, true)
	r.Arm()
	r.EndOfRIB(peerA, bgp.FamilyVPNv4)
	if s.count() != 0 {
		t.Fatalf("swept early on numbered peer EoR despite unresolved peer: %v", s.reasons)
	}
	select {
	case <-s.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("restart timer did not fire")
	}
	if s.reasons[0] != "restart time expired" {
		t.Fatalf("reason = %q, want restart time expired", s.reasons[0])
	}
}
