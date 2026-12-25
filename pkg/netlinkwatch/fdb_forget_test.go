package netlinkwatch

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A detached bridge domain's MACs learned on its bridge's ports leave
// fdb_map, and the sinks and the claimer hear that each is gone, as from
// the bridge's RTM_DELNEIGH, which the watcher no longer takes once the
// bridge is unregistered. Another bridge domain's MACs and those on other
// ports stay.
func TestForgetBridgeDomainFlushesItsLearnedMACs(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	claimer := &fakeClaimer{}
	w.SetLocalMACClaimer(claimer)
	key := func(bd uint16, last byte) bpf.FdbKey {
		return bpf.FdbKey{BdId: bd, Mac: [6]byte{0xaa, 0, 0, 0, 0, last}}
	}
	ops.onPort = map[uint32][]bpf.FdbKey{
		3: {key(100, 1), key(200, 3)}, // a bridge port, also a port of bridge domain 200
		4: {key(100, 2)},              // a bridge port
		5: {key(100, 4)},              // a circuit of bridge domain 100 that is no bridge port
	}

	w.UnregisterBridge(10)
	if err := w.ForgetBridgeDomain(100, func(oif uint32) bool { return oif == 3 || oif == 4 }); err != nil {
		t.Fatalf("ForgetBridgeDomain: %v", err)
	}
	want := map[uint32][]bpf.FdbKey{3: {key(200, 3)}, 4: nil, 5: {key(100, 4)}}
	for oif, keys := range want {
		if !slices.Equal(ops.onPort[oif], keys) {
			t.Errorf("port %d keeps %v, want %v", oif, ops.onPort[oif], keys)
		}
	}
	gone := []string{"aa:00:00:00:00:01", "aa:00:00:00:00:02"}
	var got []string
	for _, e := range sink.events {
		if e.bdID != 100 || e.added {
			t.Errorf("sink event %+v, want a removal in bridge domain 100", e)
		}
		got = append(got, e.mac)
	}
	slices.Sort(got)
	if !slices.Equal(got, gone) {
		t.Errorf("sink heard %v gone, want %v", got, gone)
	}
	_, released := claimer.snapshot()
	slices.Sort(released)
	if !slices.Equal(released, gone) {
		t.Errorf("claimer released %v, want %v", released, gone)
	}

	// Without a port filter, every port of the bridge domain is flushed.
	if err := w.ForgetBridgeDomain(100, nil); err != nil {
		t.Fatalf("ForgetBridgeDomain(nil): %v", err)
	}
	if len(ops.onPort[5]) != 0 || len(ops.onPort[3]) != 1 {
		t.Errorf("after a flush of every port: %v, want only bridge domain 200's entry", ops.onPort)
	}
}

// A failed flush still reports the MACs it removed before failing.
func TestForgetBridgeDomainReportsAFailedFlush(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	ops.onPort = map[uint32][]bpf.FdbKey{3: {{BdId: 100, Mac: [6]byte{0xaa, 0, 0, 0, 0, 1}}}}
	ops.portErr = errors.New("boom")
	if err := w.ForgetBridgeDomain(100, nil); err == nil {
		t.Fatal("a failed flush returned no error")
	}
	if want := []macEvent{{100, "aa:00:00:00:00:01", false}}; !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
}

// A replay of a bridge's FDB that listed it before the bridge was detached
// writes none of its entries: the flush of the detach has run, and an entry
// written after it would stay in fdb_map for good and be advertised again
// when the bd_id is attached once more. The replay at a registration goes
// through the same check.
func TestBridgeReplayLearnsNothingAfterADetach(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	entry := netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac}
	replays := map[string]func(w *FDBWatcher) error{
		"DumpBridge": func(w *FDBWatcher) error { return w.DumpBridge(10) },
		"syncBridge": func(w *FDBWatcher) error { w.syncBridge(10, 100); return nil },
	}
	for name, replay := range replays {
		t.Run(name, func(t *testing.T) {
			sink := &fakeMACSink{}
			w, ops := newSinkTestWatcher(sink)
			w.neighList = func(int, int) ([]netlink.Neigh, error) {
				// The detach runs between the list and the learning.
				w.UnregisterBridge(10)
				if err := w.ForgetBridgeDomain(100, nil); err != nil {
					t.Errorf("ForgetBridgeDomain: %v", err)
				}
				return []netlink.Neigh{entry}, nil
			}
			if err := replay(w); err != nil {
				t.Fatalf("replay: %v", err)
			}
			if len(ops.created) != 0 || len(sink.events) != 0 {
				t.Errorf("a detached bridge's entry was learned: created %v, sink %+v", ops.created, sink.events)
			}
		})
	}
}

// A bridge whose ifindex now serves another bridge domain does not learn
// into the old one.
func TestBridgeReplayLearnsOnlyIntoTheRegisteredBridgeDomain(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		w.RegisterBridge(10, 200)
		return []netlink.Neigh{{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac}}, nil
	}
	w.syncBridge(10, 100)
	if len(ops.created) != 0 {
		t.Errorf("an entry of bridge domain 200's bridge was learned into 100: %v", ops.created)
	}
}
