package netlinkwatch

import (
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A detached bridge domain's learned MACs leave fdb_map, and the sinks and
// the claimer hear that each is gone, as from the bridge's RTM_DELNEIGH,
// which the watcher no longer takes once the bridge is unregistered. Another
// bridge domain's MACs stay.
func TestForgetBridgeDomainFlushesItsLearnedMACs(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	claimer := &fakeClaimer{}
	w.SetLocalMACClaimer(claimer)
	a := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	b := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	other := net.HardwareAddr{0xaa, 0, 0, 0, 0, 3}
	ops.local = map[uint16][]net.HardwareAddr{100: {a, b}, 200: {other}}

	w.UnregisterBridge(10)
	if err := w.ForgetBridgeDomain(100, nil); err != nil {
		t.Fatalf("ForgetBridgeDomain: %v", err)
	}
	if want := []string{a.String(), b.String()}; !slices.Equal(ops.flushed, want) {
		t.Errorf("flushed = %v, want %v", ops.flushed, want)
	}
	if got := ops.local[200]; len(got) != 1 {
		t.Errorf("bridge domain 200 lost its MACs: %v", ops.local)
	}
	want := []macEvent{{100, a.String(), false}, {100, b.String(), false}}
	if !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
	if _, released := claimer.snapshot(); !slices.Equal(released, []string{a.String(), b.String()}) {
		t.Errorf("claimer released %v, want both MACs", released)
	}
}

// A failed flush still reports the MACs it removed before failing.
func TestForgetBridgeDomainReportsAFailedFlush(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	a := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	w.mapOps = &flushErrOps{fakeFdbMapOps: ops, removed: []net.HardwareAddr{a}, err: errors.New("boom")}
	if err := w.ForgetBridgeDomain(100, nil); err == nil {
		t.Fatal("a failed flush returned no error")
	}
	if want := []macEvent{{100, a.String(), false}}; !slices.Equal(sink.events, want) {
		t.Errorf("sink events = %+v, want %+v", sink.events, want)
	}
}

type flushErrOps struct {
	*fakeFdbMapOps
	removed []net.HardwareAddr
	err     error
}

func (f *flushErrOps) FlushLearnedLocalFdb(uint16, func(uint32) bool) ([]net.HardwareAddr, error) {
	return f.removed, f.err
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
