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

// StartAuxRelease frees the aux index of a removed SID once its grace period
// has passed, and frees nothing after it is stopped.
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
	removeSID := func() {
		t.Helper()
		const prefix = "fd00:1:a19::1/128"
		if err := m.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: 33}, bpf.NewSidAuxPluginRaw([]byte{1}), bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if err := m.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	v := &Vinbero{mapOps: m, logger: zap.NewNop()}
	v.StartAuxRelease(context.Background())
	removeSID()
	for deadline := time.Now().Add(10 * time.Second); m.CountAuxByOwner(bpf.AuxOwnerBuiltin) != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			v.stopAuxRelease()
			t.Fatal("the index of a removed SID was not released")
		}
	}
	v.stopAuxRelease()
	removeSID()
	time.Sleep(5 * bpf.AuxReleaseGrace)
	if m.CountAuxByOwner(bpf.AuxOwnerBuiltin) != 1 {
		t.Fatal("an index was released after the stop")
	}
}

// A start can install its SIDs whatever the runs before it removed at their
// end: the aux indices of those SIDs do not pile up in the pinned maps.
func TestAuxIndicesDoNotPileUpOverRestarts(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	const sids = 300 // of the 511 indices sid_aux_map has
	prefix := func(i int) string { return fmt.Sprintf("fd00:1:a1c::%x/128", i+1) }
	for _, closed := range []bool{true, false} { // false: the run was killed after its removals
		for run := range 2 {
			m, _, err := recoverPinnedCollectionState(&config.Config{}, objs, zap.NewNop())
			if err != nil {
				t.Fatal(err)
			}
			for i := range sids {
				if err := m.CreateSidFunctionAs(prefix(i), &bpf.SidFunctionEntry{Action: 33}, bpf.NewSidAuxPluginRaw([]byte{1}),
					bpf.OwnerBuiltin, "test:pile-up"); err != nil {
					t.Fatalf("closed %v, run %d, SID %d: %v", closed, run, i, err)
				}
			}
			for i := range sids {
				if err := m.DeleteSidFunction(prefix(i), bpf.OwnerBuiltin); err != nil {
					t.Fatal(err)
				}
			}
			if closed {
				m.ReleaseAllAux() // as Close does
				if n := m.CountAuxByOwner(bpf.AuxOwnerBuiltin); n != 0 {
					t.Fatalf("%d indices left by a closed run", n)
				}
			}
			_ = m.CloseSidIdentities()
		}
	}
}

// Close releases what the last removals queued: the exporter removes its
// SIDs when the daemon stops, after the release has ended.
func TestCloseReleasesQueuedAux(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	m := bpf.NewMapOperations(objs)
	const prefix = "fd00:1:a1d::1/128"
	if err := m.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: 33}, bpf.NewSidAuxPluginRaw([]byte{1}), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if n := m.CountAuxByOwner(bpf.AuxOwnerBuiltin); n != 1 {
		t.Fatalf("%d indices waiting, want 1", n)
	}
	v := &Vinbero{cfg: &config.Config{}, obj: objs, mapOps: m, logger: zap.NewNop()}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if n := m.CountAuxByOwner(bpf.AuxOwnerBuiltin); n != 0 {
		t.Fatalf("%d indices left after Close, want 0", n)
	}
}
