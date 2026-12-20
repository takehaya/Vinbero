package vinbero

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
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
