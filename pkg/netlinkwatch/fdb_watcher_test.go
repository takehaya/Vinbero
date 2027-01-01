package netlinkwatch

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

func newTestFDBWatcher(t *testing.T) (*FDBWatcher, *bpf.MapOperations) {
	t.Helper()
	return newTestFDBWatcherOnBridge(t, 10)
}

func newTestFDBWatcherOnBridge(t *testing.T, index int) (*FDBWatcher, *bpf.MapOperations) {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("Failed to load BPF objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	mapOps := bpf.NewMapOperations(objs)
	logger := zap.NewNop()

	w := NewFDBWatcher(mapOps, logger)
	w.RegisterBridge(index, 100)

	return w, mapOps
}

func TestFDBWatcherHandleNeighUpdate(t *testing.T) {
	w, mapOps := newTestFDBWatcher(t)

	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}

	t.Run("AF_BRIDGE + allowed MasterIndex + RTM_NEWNEIGH → fdb_map add", func(t *testing.T) {
		w.handleNeighUpdate(netlink.NeighUpdate{
			Type: unix.RTM_NEWNEIGH,
			Neigh: netlink.Neigh{
				Family:       unix.AF_BRIDGE,
				MasterIndex:  10,
				LinkIndex:    3,
				HardwareAddr: mac,
			},
		})

		entry, err := mapOps.GetFdb(100, mac)
		if err != nil {
			t.Fatalf("Expected fdb entry after RTM_NEWNEIGH, got error: %v", err)
		}
		if entry.Oif != 3 {
			t.Errorf("Expected oif=3, got %d", entry.Oif)
		}
		t.Logf("SUCCESS: RTM_NEWNEIGH → fdb_map[(bd_id=100, %s)] = {oif=3}", mac)
	})

	t.Run("RTM_DELNEIGH → fdb_map delete", func(t *testing.T) {
		w.handleNeighUpdate(netlink.NeighUpdate{
			Type: unix.RTM_DELNEIGH,
			Neigh: netlink.Neigh{
				Family:       unix.AF_BRIDGE,
				MasterIndex:  10,
				LinkIndex:    3,
				HardwareAddr: mac,
			},
		})

		_, err := mapOps.GetFdb(100, mac)
		if err == nil {
			t.Errorf("Expected fdb entry to be deleted, but it still exists")
		} else {
			t.Logf("SUCCESS: RTM_DELNEIGH → fdb entry deleted")
		}
	})

	t.Run("disallowed MasterIndex → skip", func(t *testing.T) {
		unknownMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x99}
		w.handleNeighUpdate(netlink.NeighUpdate{
			Type: unix.RTM_NEWNEIGH,
			Neigh: netlink.Neigh{
				Family:       unix.AF_BRIDGE,
				MasterIndex:  99, // not in allowed
				LinkIndex:    5,
				HardwareAddr: unknownMAC,
			},
		})

		_, err := mapOps.GetFdb(100, unknownMAC)
		if err == nil {
			t.Errorf("Expected no fdb entry for disallowed bridge, but entry exists")
		} else {
			t.Logf("SUCCESS: disallowed MasterIndex → skipped")
		}
	})

	t.Run("AF_INET (not bridge) → skip", func(t *testing.T) {
		inetMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x88}
		w.handleNeighUpdate(netlink.NeighUpdate{
			Type: unix.RTM_NEWNEIGH,
			Neigh: netlink.Neigh{
				Family:       unix.AF_INET,
				MasterIndex:  10,
				LinkIndex:    3,
				HardwareAddr: inetMAC,
			},
		})

		_, err := mapOps.GetFdb(100, inetMAC)
		if err == nil {
			t.Errorf("Expected no fdb entry for AF_INET, but entry exists")
		} else {
			t.Logf("SUCCESS: AF_INET → skipped")
		}
	})

	t.Run("multicast MAC → skip", func(t *testing.T) {
		multicastMAC := net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}
		w.handleNeighUpdate(netlink.NeighUpdate{
			Type: unix.RTM_NEWNEIGH,
			Neigh: netlink.Neigh{
				Family:       unix.AF_BRIDGE,
				MasterIndex:  10,
				LinkIndex:    3,
				HardwareAddr: multicastMAC,
			},
		})

		_, err := mapOps.GetFdb(100, multicastMAC)
		if err == nil {
			t.Errorf("Expected no fdb entry for multicast MAC, but entry exists")
		} else {
			t.Logf("SUCCESS: multicast MAC → skipped")
		}
	})
}

// When the bridge takes a port's MAC, the kernel can report its deletion
// only on the bridge. Ageing must not advertise a port that has left.
func TestFDBWatcherBridgeMACRemoval(t *testing.T) {
	t.Run("bridge unregistered after the first registration check", func(t *testing.T) {
		w, maps := newTestFDBWatcher(t)
		del := bridgeUpdate(unix.RTM_DELNEIGH, ownMAC, netlink.NUD_PERMANENT)
		w.UnregisterBridge(del.MasterIndex)
		if ok, err := maps.LearnFdb(100, ownMAC, uint32(del.LinkIndex), true); err != nil || !ok {
			t.Fatalf("learn on replacement: %v, %v", ok, err)
		}
		w.forgetFromBridge(nil, 100, &del.Neigh)
		if !maps.LocalFdbSeen(100, ownMAC, 0) {
			t.Error("removed entry after unregister")
		}
	})
	w, maps := newTestFDBWatcher(t)
	w.neighList = func(int, int) ([]netlink.Neigh, error) { return nil, nil }
	w.RegisterBridge(11, 200)
	for _, tt := range []struct {
		name    string
		state   int
		master  int
		portErr error
		keep    bool
	}{
		{"gone port", netlink.NUD_PERMANENT, 0, netlink.LinkNotFoundError{}, false},
		{"live port still on bridge", netlink.NUD_PERMANENT, 10, nil, true},
		{"port moved to another BD", netlink.NUD_PERMANENT, 11, nil, false},
		{"live port left the bridge", netlink.NUD_PERMANENT, 0, nil, false},
		{"lookup failed", netlink.NUD_PERMANENT, 0, errors.New("busy"), true},
		{"learned MAC", netlink.NUD_REACHABLE, 0, netlink.LinkNotFoundError{}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sink := &fakeMACSink{}
			w.SetMACSink(sink)
			w.deviceAttrs = bridgePortAttrs
			w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, ownMAC, tt.state))
			if entry, err := maps.GetFdb(100, ownMAC); err != nil || entry.Oif != 3 {
				t.Fatalf("initial port entry = %+v, %v", entry, err)
			}

			w.deviceAttrs = func(index int) (*netlink.LinkAttrs, error) {
				if index != 3 {
					t.Fatalf("looked up ifindex %d, want port 3", index)
				}
				return &netlink.LinkAttrs{MasterIndex: tt.master, HardwareAddr: ownMAC}, tt.portErr
			}
			del := bridgeUpdate(unix.RTM_DELNEIGH, ownMAC, tt.state)
			del.LinkIndex = del.MasterIndex
			w.handleNeighUpdate(del)
			if got := maps.LocalFdbSeen(100, ownMAC, 0); got != tt.keep {
				t.Errorf("port entry present = %v, want %v", got, tt.keep)
			}
			if !tt.keep {
				w.ageAndWithdraw(300e9)
				if got := addsOf(sink); len(got) != 0 {
					t.Errorf("advertised port MACs %v", got)
				}
			}
		})
	}

	t.Run("XDP learned the MAC on a circuit outside the bridge", func(t *testing.T) {
		sink := &fakeMACSink{}
		w.SetMACSink(sink)
		if ok, err := maps.LearnFdb(100, otherMAC, 4, true); err != nil || !ok {
			t.Fatalf("learn MAC on circuit: %v, %v", ok, err)
		}
		w.deviceAttrs = func(index int) (*netlink.LinkAttrs, error) {
			return &netlink.LinkAttrs{Index: index, HardwareAddr: ownMAC}, nil
		}
		del := bridgeUpdate(unix.RTM_DELNEIGH, otherMAC, netlink.NUD_PERMANENT)
		del.LinkIndex = del.MasterIndex
		w.handleNeighUpdate(del)
		if entry, err := maps.GetFdb(100, otherMAC); err != nil || entry.Oif != 4 || len(sink.events) != 0 {
			t.Fatalf("circuit entry = %+v, %v, events = %+v", entry, err, sink.events)
		}
	})
}

// The real watcher must not reserve rpc:v1 for kernel learning. BGP must
// replace that unowned observation, and later kernel NEW/DEL must preserve it.
func TestFDBWatcherBGPReplacesKernelLearning(t *testing.T) {
	w, maps := newTestFDBWatcher(t)
	sink := &fakeMACSink{}
	w.SetMACSink(sink)
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0, 0, 0x30}
	update := netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac}}
	w.handleNeighUpdate(update)
	if tag, owned, err := maps.GetFdbOwner(100, mac); err != nil || owned {
		t.Errorf("kernel observation claimed managed owner: %q %v %v", tag, owned, err)
	}
	if len(sink.events) != 1 || !sink.events[0].added {
		t.Fatalf("successful local learning did not advertise: %+v", sink.events)
	}
	owner := bpf.OwnerBGPEVPN(65100)
	if err := maps.CreateFdbOwned(100, mac, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 7}, owner); err != nil {
		t.Fatalf("BGP import blocked after kernel learning: %v", err)
	}
	w.handleNeighUpdate(update)
	if len(sink.events) != 1 {
		t.Fatalf("protected remote route advertised as new local MAC: %+v", sink.events)
	}
	update.Type = unix.RTM_DELNEIGH
	w.handleNeighUpdate(update)
	if entry, err := maps.GetFdb(100, mac); err != nil || entry.IsRemote != 1 || entry.PeerIndex != 7 || entry.IsStatic != 1 {
		t.Fatalf("kernel notification changed managed forwarding: %+v %v", entry, err)
	}
	if tag, owned, err := maps.GetFdbOwner(100, mac); err != nil || !owned || tag != owner {
		t.Fatalf("kernel notification changed BGP owner: %q %v %v", tag, owned, err)
	}
	// The kernel local disappearance must still withdraw any locally
	// originated RT2, even when another producer now owns BPF forwarding.
	if len(sink.events) != 2 || sink.events[1].added {
		t.Fatalf("kernel DEL lost local withdrawal notification: %+v", sink.events)
	}
}

// A replacement bridge can replay a host on the same port before the
// old bridge's delete reaches the watcher. The host MAC differs from the
// port's own MAC, so checking device addresses alone cannot protect it.
func TestFDBWatcherLearnedDelete(t *testing.T) {
	for _, tt := range []struct {
		name   string
		state  int
		master int
		err    error
		keep   bool
	}{
		{"replacement", unix.NUD_REACHABLE, 11, nil, true},
		{"old permanent, new dynamic", unix.NUD_PERMANENT, 11, nil, true},
		{"old permanent, lookup failed", unix.NUD_PERMANENT, 0, unix.EBUSY, true},
		{"original", unix.NUD_REACHABLE, 10, nil, false},
		{"detached", unix.NUD_REACHABLE, 0, nil, false},
		{"other domain", unix.NUD_REACHABLE, 12, nil, false},
		{"gone", unix.NUD_REACHABLE, 0, netlink.LinkNotFoundError{}, false},
		{"lookup failed", unix.NUD_REACHABLE, 0, unix.EBUSY, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			host := bridgeEntry(otherMAC, unix.NUD_REACHABLE)
			host.MasterIndex = 11
			w, ops, sink := newBridgeTestWatcher(t, host)
			c := &fakeClaimer{}
			w.SetLocalMACClaimer(c)
			w.RegisterBridge(12, 200)
			w.RegisterBridge(11, 100)
			if err := w.DumpBridge(11); err != nil {
				t.Fatal(err)
			}
			if len(ops.created) != 1 || len(addsOf(sink)) != 1 {
				t.Fatalf("replay: created %v, events %+v", ops.created, sink.events)
			}
			lookups := 0
			w.deviceAttrs = func(i int) (*netlink.LinkAttrs, error) {
				lookups++
				if i != host.LinkIndex {
					t.Fatalf("looked up %d, want port %d", i, host.LinkIndex)
				}
				return &netlink.LinkAttrs{Index: i, MasterIndex: tt.master, HardwareAddr: ownMAC}, tt.err
			}
			logs, observed := observer.New(zap.WarnLevel)
			w.logger = zap.New(logs)
			w.handleNeighUpdate(bridgeUpdate(unix.RTM_DELNEIGH, otherMAC, tt.state))
			if lookups != 1 || (observed.Len() > 0) != (tt.err == unix.EBUSY) {
				t.Errorf("lookups = %d, warnings = %d", lookups, observed.Len())
			}
			want := 1
			if tt.keep {
				want = 0
			}
			if len(ops.deleted) != want || len(c.releases) != want || len(sink.events) != 1+want || want == 1 && sink.events[1].added {
				t.Fatalf("keep=%v: deleted %v, releases %v, events %+v", tt.keep, ops.deleted, c.releases, sink.events)
			}
		})
	}
}

func TestFDBWatcherLearnedDeleteBridgeCount(t *testing.T) {
	w, ops, sink := newBridgeTestWatcher(t)
	lookups := 0
	w.deviceAttrs = func(i int) (*netlink.LinkAttrs, error) {
		lookups++
		return &netlink.LinkAttrs{Index: i, MasterIndex: 11, HardwareAddr: ownMAC}, nil
	}
	del := bridgeUpdate(unix.RTM_DELNEIGH, otherMAC, unix.NUD_REACHABLE)
	check := func(wantLookups, wantDeletes int) {
		t.Helper()
		lookups = 0
		ops.deleted = nil
		w.handleNeighUpdate(del)
		if lookups != wantLookups || len(ops.deleted) != wantDeletes {
			t.Fatalf("lookups/deletes = %d/%d, want %d/%d", lookups, len(ops.deleted), wantLookups, wantDeletes)
		}
	}
	w.RegisterBridge(10, 100)
	w.RegisterBridge(11, 200)
	check(0, 1)
	w.RegisterBridge(11, 100)
	w.RegisterBridge(11, 100)
	check(1, 0)
	w.RegisterBridge(11, 200)
	check(0, 1)
	w.RegisterBridge(11, 100)
	w.UnregisterBridge(11)
	w.UnregisterBridge(11)
	check(0, 1)
	// An old delete arriving just before replay must not withdraw
	// the host either. The new bridge already owns its port.
	w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, otherMAC, unix.NUD_REACHABLE))
	w.RegisterBridge(11, 100)
	before := len(sink.events)
	check(1, 0)
	if len(sink.events) != before {
		t.Fatal("withdrew host before replay")
	}
	w.UnregisterBridge(10)
	check(0, 0)
}

// When the applier rejected the local learn as a duplicate, a remote RT2
// still owns the MAC. Only an explicit release can end duplicate status
// while that route remains. There is no replayed local entry to protect.
func TestFDBWatcherLearnedDeleteAfterRefusedClaim(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, otherMAC)
	// A route replaced the original local learn before the bridge
	// reported the MAC again. The sink still needs its withdrawal.
	delete(ops.held, otherMAC.String())
	w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, otherMAC, unix.NUD_REACHABLE))
	ops.held[otherMAC.String()] = true
	c.refuse = true
	ops.markGone(otherMAC)
	w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, otherMAC, unix.NUD_REACHABLE))
	w.RegisterBridge(11, 100)
	w.deviceAttrs = func(i int) (*netlink.LinkAttrs, error) {
		return &netlink.LinkAttrs{Index: i, MasterIndex: 11, HardwareAddr: ownMAC}, nil
	}
	w.handleNeighUpdate(bridgeUpdate(unix.RTM_DELNEIGH, otherMAC, unix.NUD_REACHABLE))
	if len(sink.events) != 2 || !sink.events[0].added || sink.events[1].added {
		t.Errorf("want add then withdrawal, got %+v", sink.events)
	}
	claims, releases := c.snapshot()
	if len(claims) != 1 || len(releases) != 1 || releases[0] != otherMAC.String() || len(ops.deleted) != 0 {
		t.Fatalf("claims %v, releases %v, deletes %v", claims, releases, ops.deleted)
	}
}

func TestFDBWatcherOverlapLookupWarning(t *testing.T) {
	w, ops, sink := newBridgeTestWatcher(t)
	var flush []netlink.NeighUpdate
	for i := range 64 {
		mac := net.HardwareAddr{0xaa, 0, 0, 0, 1, byte(i)}
		w.handleNeighUpdate(bridgeUpdate(unix.RTM_NEWNEIGH, mac, unix.NUD_REACHABLE))
		flush = append(flush, bridgeUpdate(unix.RTM_DELNEIGH, mac, unix.NUD_REACHABLE))
	}
	w.RegisterBridge(11, 100)
	core, logs := observer.New(zap.WarnLevel)
	w.logger = zap.New(core)
	calls := 0
	w.deviceAttrs = func(int) (*netlink.LinkAttrs, error) {
		calls++
		return nil, unix.EMFILE
	}
	for _, del := range flush {
		w.handleNeighUpdate(del)
	}
	if calls != len(flush) || logs.Len() != 1 || len(ops.deleted) != 0 || len(sink.events) != len(flush) {
		t.Fatalf("lookups %d warnings %d deletes %v events %d", calls, logs.Len(), ops.deleted, len(sink.events))
	}
	w.lastPortLookupWarning = w.lastPortLookupWarning.Add(-30 * time.Second)
	w.handleNeighUpdate(flush[0])
	if logs.Len() != 2 {
		t.Fatalf("got %d warnings, want another after 30 seconds", logs.Len())
	}
	w.deviceAttrs = bridgePortAttrs
	w.handleNeighUpdate(flush[0])
	if len(ops.deleted) != 1 || len(sink.events) != len(flush)+1 {
		t.Fatal("warning limit suppressed a genuine delete after recovery")
	}
}

func TestFDBWatcherPreloadedBridgeCounts(t *testing.T) {
	for _, op := range []string{"unregister", "rebind"} {
		t.Run(op, func(t *testing.T) {
			w := &FDBWatcher{logger: zap.NewNop(), allowed: map[int]uint16{5: 10, 6: 10}}
			if op == "rebind" {
				w.RegisterBridge(5, 20)
				if w.bridgeCount[20] != 1 {
					t.Fatal("missed new domain on rebind")
				}
			} else {
				w.UnregisterBridge(5)
			}
			if w.bridgeCount[10] != 1 {
				t.Fatal("lost the other bridge in the original domain")
			}
			w.UnregisterBridge(6)
			if _, ok := w.bridgeCount[10]; ok {
				t.Fatal("empty domain retained a bridge count")
			}
		})
	}
}
