package apply

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestRestartFSM_PhaseTransitionsAndLockFreeCallbacks(t *testing.T) {
	p1 := netip.MustParseAddr("2001:db8::1")
	p2 := netip.MustParseAddr("2001:db8::2")

	var sweepCalled atomic.Int32
	var transitions []string
	var fsm *RestartStateMachine
	fsm = NewRestartStateMachine(
		[]RestartPeer{
			{Peer: p1, Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}},
			{Peer: p2, Families: []bgp.Family{bgp.FamilyVPNv4}},
		},
		time.Minute,
		func(reason string, _ time.Duration) {
			// Re-enter Phase() and PendingCount() inside sweep callback to prove
			// mu was released before invoking sweep (Tier-3 lock hygiene).
			if fsm.PendingCount() != 0 {
				t.Errorf("PendingCount inside sweep = %d, want 0", fsm.PendingCount())
			}
			if ph, ok := fsm.Phase(p1, bgp.FamilyEVPN); !ok || ph != SyncConverged {
				t.Errorf("Phase(p1, evpn) inside sweep = (%v, %v), want converged", ph, ok)
			}
			sweepCalled.Add(1)
		},
		zap.NewNop(),
	)
	t.Cleanup(fsm.Stop)

	fsm.SetPhaseCallback(func(peer netip.Addr, fam bgp.Family, from, to SyncPhase) {
		// Re-enter Phase() inside onPhaseChange callback to prove mu is NOT held.
		got, ok := fsm.Phase(peer, fam)
		if !ok || got != to {
			t.Errorf("Phase(%s, %s) inside callback = (%v, %v), want %v", peer, fam, got, ok, to)
		}
		transitions = append(transitions, fmt.Sprintf("%s/%s:%s->%s", peer, fam, from, to))
	})
	fsm.Arm()

	if ph, ok := fsm.Phase(p1, bgp.FamilyVPNv4); !ok || ph != SyncPending {
		t.Fatalf("initial Phase = (%v, %v), want pending", ph, ok)
	}
	if !fsm.MarkLLGRStale(p2, bgp.FamilyVPNv4) {
		t.Fatal("MarkLLGRStale returned false")
	}
	if ph, _ := fsm.Phase(p2, bgp.FamilyVPNv4); ph != SyncLLGRStale {
		t.Fatalf("Phase after MarkLLGRStale = %v, want llgr_stale", ph)
	}
	if !fsm.Expire(p2, bgp.FamilyVPNv4) {
		t.Fatal("Expire returned false")
	}
	if ph, _ := fsm.Phase(p2, bgp.FamilyVPNv4); ph != SyncExpired {
		t.Fatalf("Phase after Expire = %v, want expired", ph)
	}
	if sweepCalled.Load() != 0 {
		t.Fatalf("sweep ran before p1 converged")
	}

	fsm.EndOfRIB(p1, bgp.FamilyVPNv4)
	if sweepCalled.Load() != 0 {
		t.Fatalf("sweep ran while p1/evpn still pending")
	}
	fsm.EndOfRIB(p1, bgp.FamilyEVPN)
	fsm.Stop()
	if sweepCalled.Load() != 1 {
		t.Fatalf("sweep count = %d, want 1", sweepCalled.Load())
	}
	if len(transitions) != 4 {
		t.Fatalf("transitions = %v, want 4", transitions)
	}
}

func TestRestartFSM_EndOfRIBZeroAllocs(t *testing.T) {
	fams := []bgp.Family{
		bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyEVPN,
		bgp.FamilySRPolicyIPv6, bgp.FamilyMUPIPv4, bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast,
	}
	peers := make([]RestartPeer, 10)
	addrs := make([]netip.Addr, 10)
	for i := range peers {
		addrs[i] = netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})
		peers[i] = RestartPeer{Peer: addrs[i], Families: fams}
	}
	fsm := NewRestartStateMachine(peers, time.Hour, func(string, time.Duration) {}, zap.NewNop())
	t.Cleanup(fsm.Stop)
	fsm.Arm()

	allocs := testing.AllocsPerRun(50, func() {
		fsm.mu.Lock()
		for k := range fsm.states {
			fsm.states[k] = SyncPending
		}
		fsm.pendingCount = len(fsm.states)
		fsm.done = false
		fsm.reason = ""
		fsm.mu.Unlock()

		for _, addr := range addrs {
			for _, f := range fams {
				fsm.EndOfRIB(addr, f)
			}
		}
		fsm.sweeping.Wait()
	})
	if allocs != 0 {
		t.Fatalf("EndOfRIB allocs/run = %.1f, want 0", allocs)
	}
}

func BenchmarkRestartFSM_100Peers_7Families(b *testing.B) {
	fams := []bgp.Family{
		bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyEVPN,
		bgp.FamilySRPolicyIPv6, bgp.FamilyMUPIPv4, bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast,
	}
	const numPeers = 100
	peers := make([]RestartPeer, numPeers)
	addrs := make([]netip.Addr, numPeers)
	for i := range numPeers {
		addrs[i] = netip.AddrFrom4([4]byte{10, 1, byte(i / 256), byte(i % 256)})
		peers[i] = RestartPeer{Peer: addrs[i], Families: fams}
	}
	var sweeps atomic.Int64
	fsm := NewRestartStateMachine(peers, time.Hour, func(string, time.Duration) {
		sweeps.Add(1)
	}, zap.NewNop())
	b.Cleanup(fsm.Stop)
	fsm.Arm()

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		fsm.mu.Lock()
		for k := range fsm.states {
			fsm.states[k] = SyncPending
		}
		fsm.pendingCount = len(fsm.states)
		fsm.done = false
		fsm.reason = ""
		fsm.mu.Unlock()
		b.StartTimer()

		for _, addr := range addrs {
			for _, f := range fams {
				fsm.EndOfRIB(addr, f)
			}
		}
		fsm.sweeping.Wait()
	}
	if sweeps.Load() != int64(b.N) {
		b.Fatalf("sweeps = %d, want %d", sweeps.Load(), b.N)
	}
}

func TestRestartFSM_LastMarkerReturnsDuringSweep(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	r := NewRestartStateMachine([]RestartPeer{{Peer: peerA, Families: []bgp.Family{bgp.FamilyVPNv4}}},
		time.Hour, func(string, time.Duration) {
			close(entered)
			<-release
		}, nil)
	defer r.Stop()
	defer close(release)
	r.Arm()
	returned := make(chan struct{})
	go func() {
		r.EndOfRIB(peerA, bgp.FamilyVPNv4)
		close(returned)
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("last marker did not start the sweep")
	}
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("last marker blocked dispatch until the sweep finished")
	}
}
