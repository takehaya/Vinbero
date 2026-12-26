package netlinkwatch

import (
	"net"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

const fdbFullLog = "FDB map is full"

// fullTestWatcher is a watcher whose ageing passes run (a tc-mode bridge is
// registered) and whose logs are captured.
func fullTestWatcher(ops *fakeFdbMapOps, capacity int) (*FDBWatcher, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.InfoLevel)
	ops.capacity = capacity
	return &FDBWatcher{
		mapOps:    ops,
		logger:    zap.New(core),
		allowed:   map[int]uint16{5: 10},
		neighList: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		done:      make(chan struct{}),
	}, logs
}

// A count at capacity warns once, not on every ageing pass, and the room that
// comes back is logged once; the map filling again warns again.
func TestFdbMapFullWarnsOnceAndLogsRoomAgain(t *testing.T) {
	ops := &fakeFdbMapOps{entries: 4}
	w, logs := fullTestWatcher(ops, 4)
	w.ageLocal(uint64(localAgingDefault))
	w.ageLocal(uint64(localAgingDefault))
	if n := logs.FilterMessageSnippet(fdbFullLog).Len(); n != 1 {
		t.Fatalf("warned %d times while full, want 1", n)
	}
	msg := logs.FilterMessageSnippet(fdbFullLog).All()[0].Message
	for _, want := range []string{"free unused entries", "settings.entries.fdb.capacity", "planned rebuild", "persistence.md#rebuilding-pinned-maps"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning lacks %q: %s", want, msg)
		}
	}
	if got := logs.FilterMessageSnippet(fdbFullLog).All()[0].ContextMap()["entries"]; got != int64(4) {
		t.Errorf("warning entry count = %v, want the 4 the pass counted", got)
	}

	ops.entries = 3
	w.ageLocal(uint64(localAgingDefault))
	if n := logs.FilterMessageSnippet("has room again").Len(); n != 1 {
		t.Fatalf("logged room %d times, want 1", n)
	}

	ops.entries = 4
	w.ageLocal(uint64(localAgingDefault))
	if n := logs.FilterMessageSnippet(fdbFullLog).Len(); n != 2 {
		t.Fatalf("warned %d times after filling again, want 2", n)
	}
}

// The default ageing pass (settings.fdb_aging_seconds) reports the same.
func TestFdbMapFullFromTheDefaultAgeingPass(t *testing.T) {
	ops := &fakeFdbMapOps{entries: 4}
	w, logs := fullTestWatcher(ops, 4)
	w.ageAndWithdraw(1e9)
	if n := logs.FilterMessageSnippet(fdbFullLog).Len(); n != 1 {
		t.Fatalf("the default ageing pass warned %d times about a full map, want 1", n)
	}
}

// A bridge sync the full map refused (E2BIG) warns once, however many MACs it
// turns away.
func TestFdbMapFullFromBridgeSyncWarnsOnce(t *testing.T) {
	ops := &fakeFdbMapOps{createErr: unix.E2BIG}
	w, logs := fullTestWatcher(ops, 1024)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	w.syncAndNotify(nil, 10, mac, 1, false)
	w.syncAndNotify(nil, 10, net.HardwareAddr{2, 0, 0, 0, 0, 2}, 1, false)
	warns := logs.FilterMessageSnippet(fdbFullLog).All()
	if len(warns) != 1 {
		t.Fatalf("warned %d times for a full map, want 1", len(warns))
	}
	if _, ok := warns[0].ContextMap()["entries"]; ok {
		t.Errorf("the bridge-sync warning reports an entry count nothing measured: %v", warns[0].ContextMap())
	}
}

func TestFdbMapOtherErrorsDoNotWarnFull(t *testing.T) {
	w, logs := fullTestWatcher(&fakeFdbMapOps{createErr: unix.ENOMEM, entries: 1024}, 1024)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	w.syncAndNotify(nil, 10, mac, 1, false)
	if n := logs.FilterMessageSnippet(fdbFullLog).Len(); n != 0 {
		t.Fatalf("ENOMEM triggered %d full-map warnings, want none", n)
	}
}

type delayedAgeOps struct {
	*fakeFdbMapOps
	afterWalk func()
}

func (d delayedAgeOps) AgeFdbEntries(ns uint64, keep func(bpf.FdbKey, uint32) bool) ([]bpf.AgedFdbEntry, error) {
	aged, err := d.fakeFdbMapOps.AgeFdbEntries(ns, keep)
	d.afterWalk()
	return aged, err
}

func TestFdbMapOldWalkCannotClearNewerFailure(t *testing.T) {
	ops := &fakeFdbMapOps{entries: 1, createErr: unix.E2BIG}
	w, logs := fullTestWatcher(ops, 2)
	reject := func() {
		w.syncAndNotify(nil, 10, net.HardwareAddr{2, 0, 0, 0, 0, 1}, 1, false)
	}
	// The walk found room, then a bridge insert failed before the watcher
	// could log the result of the walk.
	w.mapOps = delayedAgeOps{ops, reject}
	w.ageAndWithdraw(1e9)
	reject()
	if logs.FilterMessageSnippet(fdbFullLog).Len() != 1 || logs.FilterMessageSnippet("has room again").Len() != 0 {
		t.Fatalf("stale recovery after failed insert: %v", logs.All())
	}
	w.mapOps = ops
	ops.entries = 1
	w.ageAndWithdraw(1e9)
	if logs.FilterMessageSnippet("has room again").Len() != 1 {
		t.Fatalf("missing recovery from a later walk: %v", logs.All())
	}
}

type delayedLearnOps struct {
	*fakeFdbMapOps
	afterInsert func()
}

func (d delayedLearnOps) LearnFdb(bd uint16, mac net.HardwareAddr, oif uint32, moved bool) (bool, error) {
	local, err := d.fakeFdbMapOps.LearnFdb(bd, mac, oif, moved)
	d.afterInsert()
	return local, err
}

func TestFdbMapRecoveryBeforeFailedInsertReturns(t *testing.T) {
	ops := &fakeFdbMapOps{createErr: unix.E2BIG}
	w, logs := fullTestWatcher(ops, 2)
	w.mapOps = delayedLearnOps{ops, func() {
		ops.entries = 1
		w.ageAndWithdraw(1e9)
	}}
	w.syncAndNotify(nil, 10, net.HardwareAddr{2, 0, 0, 0, 0, 1}, 1, false)
	got := logs.All()
	if len(got) != 2 || !strings.Contains(got[0].Message, fdbFullLog) || !strings.Contains(got[1].Message, "has room again") {
		t.Fatalf("want one warning followed by recovery, got %v", got)
	}
}
