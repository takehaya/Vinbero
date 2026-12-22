package vinbero

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
)

var releaseOwner = bpf.OwnerPluginBundle("release")

// changedInPlace creates a SID at prefix and changes it in place, and
// returns the index it was switched away from.
func changedInPlace(t *testing.T, m *bpf.MapOperations, prefix string) uint32 {
	t.Helper()
	entry := &bpf.SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunctionAs(prefix, entry, bpf.NewSidAuxPluginRaw([]byte{1}), releaseOwner, "test:release"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, bpf.NewSidAuxPluginRaw([]byte{2}), 0); err != nil {
		t.Fatal(err)
	}
	return uint32(entry.AuxIndex)
}

// StartAuxRelease frees the old aux index of an in-place change once its
// grace period has passed, and frees nothing after it is stopped, also when
// it was started twice: the second start stops the first, whose context is
// still live, and runs until its own context is done, not the first one's.
// The end of a start's context stops its release as a stop does.
func TestStartAuxRelease(t *testing.T) {
	grace := bpf.AuxReleaseGrace
	bpf.AuxReleaseGrace = 20 * time.Millisecond
	t.Cleanup(func() { bpf.AuxReleaseGrace = grace })
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)
	v := &Vinbero{mapOps: m, logger: zap.NewNop()}
	released := func(old uint32) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); m.AuxIndexOwner(old) != ""; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				v.stopAuxRelease()
				t.Fatal("the old index of an in-place change was not released")
			}
		}
	}
	kept := func(old uint32) {
		t.Helper()
		time.Sleep(5 * bpf.AuxReleaseGrace)
		if m.AuxIndexOwner(old) != bpf.AuxOwnerBuiltin {
			t.Fatal("an index was released after the stop")
		}
	}

	// The first start's context stays live: a first release left running
	// would free the index after the stop.
	first, endFirst := context.WithCancel(context.Background())
	t.Cleanup(endFirst)
	v.StartAuxRelease(first)
	v.StartAuxRelease(context.Background())
	released(changedInPlace(t, m, "fd00:1:a19::1/128"))
	v.stopAuxRelease()
	kept(changedInPlace(t, m, "fd00:1:a19::2/128"))

	// The end of the first start's context does not end the second's; the
	// end of the second's does.
	again, endAgain := context.WithCancel(context.Background())
	second, endSecond := context.WithCancel(context.Background())
	v.StartAuxRelease(again)
	v.StartAuxRelease(second)
	endAgain()
	released(changedInPlace(t, m, "fd00:1:a19::3/128"))
	endSecond()
	kept(changedInPlace(t, m, "fd00:1:a19::4/128"))
	v.stopAuxRelease()
}

// The release frees an index soon after its grace period, whenever in the
// release's own period the change was made: well before a whole grace
// period late, during which a full pool refuses changes.
func TestStartAuxReleaseFreesSoonAfterTheGrace(t *testing.T) {
	grace := bpf.AuxReleaseGrace
	bpf.AuxReleaseGrace = 200 * time.Millisecond
	t.Cleanup(func() { bpf.AuxReleaseGrace = grace })
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)
	v := &Vinbero{mapOps: m, logger: zap.NewNop()}
	v.StartAuxRelease(context.Background())
	t.Cleanup(func() { v.stopAuxRelease() })
	// A fifth into a period of the grace's length: with one release per
	// grace period, the index would wait until the end of the next one.
	time.Sleep(bpf.AuxReleaseGrace / 5)
	old := changedInPlace(t, m, "fd00:1:a19::3/128")
	changed := time.Now()
	for m.AuxIndexOwner(old) != "" {
		if time.Since(changed) > 3*bpf.AuxReleaseGrace {
			t.Fatal("the old index of an in-place change was not released")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if late := time.Since(changed); late > bpf.AuxReleaseGrace*3/2 {
		t.Fatalf("old index released %v after the change, want within %v", late, bpf.AuxReleaseGrace*3/2)
	}
}

// Close stops the release and leaves what waits to the next start: under
// graceful restart the programs stay attached after Close, and a packet that
// copied the entry before an in-place change may still read the old index.
func TestCloseKeepsTheGraceOfAnInPlaceChange(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	// Close closes v.obj; the maps stay open in objs, so that a release
	// still running after Close would show by freeing an index.
	closed, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	m := bpf.NewMapOperations(objs)
	before := changedInPlace(t, m, "fd00:1:a1d::1/128") // due in a second, after Close
	grace := bpf.AuxReleaseGrace
	bpf.AuxReleaseGrace = 100 * time.Millisecond
	t.Cleanup(func() { bpf.AuxReleaseGrace = grace })
	v := &Vinbero{cfg: &config.Config{}, obj: closed, mapOps: m, logger: zap.NewNop()}
	v.StartAuxRelease(context.Background())
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	after := changedInPlace(t, m, "fd00:1:a1d::2/128")
	time.Sleep(15 * bpf.AuxReleaseGrace) // both due well before the end
	for _, idx := range []uint32{before, after} {
		if got := m.AuxIndexOwner(idx); got != bpf.AuxOwnerBuiltin {
			t.Fatalf("owner of old index %d after Close = %q, want it kept to the next start", idx, got)
		}
	}
}

// A start, a graceful one included, can install its SIDs whatever the run
// before it left: the aux indices of the SIDs it removed or changed in
// place before it was killed are free again before anything is installed.
func TestStartAfterAKilledRunHasItsAuxIndices(t *testing.T) {
	const sids = 200 // of the 511 indices sid_aux_map has
	for _, graceful := range []bool{false, true} {
		for name, tc := range map[string]struct {
			leave func(*testing.T, *bpf.MapOperations, string)
			kept  int // indices the SIDs left refer to
		}{
			"removed": {func(t *testing.T, m *bpf.MapOperations, prefix string) {
				changedInPlace(t, m, prefix)
				if err := m.DeleteSidFunction(prefix, releaseOwner); err != nil {
					t.Fatal(err)
				}
			}, 0},
			"changed in place": {func(t *testing.T, m *bpf.MapOperations, prefix string) { changedInPlace(t, m, prefix) }, sids},
		} {
			t.Run(fmt.Sprintf("graceful %v, %s", graceful, name), func(t *testing.T) {
				objs, err := bpf.ReadCollection(nil, nil)
				if err != nil {
					t.Skipf("BPF collection load failed (needs sudo): %v", err)
				}
				t.Cleanup(func() { _ = objs.Close() })
				cfg := &config.Config{}
				cfg.Setting.GracefulRestart.Enabled = graceful
				m, _, err := recoverPinnedCollectionState(cfg, objs, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}
				for i := range sids {
					tc.leave(t, m, fmt.Sprintf("fd00:1:a1c::%x/128", i+1))
				}
				// Each SID's old index waits for its grace period.
				if n := m.CountAuxByOwner(bpf.AuxOwnerBuiltin); n != tc.kept+sids {
					t.Fatalf("%d indices allocated before the kill, want %d", n, tc.kept+sids)
				}
				_ = m.CloseSidIdentities() // killed: nothing else runs
				next, _, err := recoverPinnedCollectionState(cfg, objs, zap.NewNop())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = next.CloseSidIdentities() })
				if n := next.CountAuxByOwner(bpf.AuxOwnerBuiltin); n != tc.kept {
					t.Fatalf("%d indices allocated after the start, want only the %d the SIDs left refer to", n, tc.kept)
				}
				for i := range sids {
					if err := next.CreateSidFunctionAs(fmt.Sprintf("fd00:1:a1e::%x/128", i+1), &bpf.SidFunctionEntry{Action: 33},
						bpf.NewSidAuxPluginRaw([]byte{1}), releaseOwner, "test:release"); err != nil {
						t.Fatalf("SID %d of the next start: %v", i, err)
					}
				}
			})
		}
	}
}
