package wasm

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A WASI sleep wakes when the budget ends. Disable wazero's asynchronous
// close here so free always returns normally before the module closes.
func TestFreeReturningAfterItsBudgetFailsTheInstance(t *testing.T) {
	ctx := t.Context()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithCloseOnContextDone(false))
	defer func() { _ = rt.Close(ctx) }()
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	inst := &Instance{logger: zap.New(core), limits: Limits{CallTimeout: time.Millisecond}}
	mod, err := rt.InstantiateWithConfig(ctx, fixture(t, "freetrap"), wazero.NewModuleConfig().WithNanosleep(inst.sleep))
	if err != nil {
		t.Fatal(err)
	}
	inst.mod = mod
	inst.freeGuest(ctx, 1024, 1)
	if n := logs.FilterMessage("plugin free failed").Len(); n != 1 {
		t.Errorf("got %d warnings for the late free, want 1", n)
	}
	err = inst.Tick(ctx, 1)
	if !errors.Is(err, ErrFailed) || !errors.Is(err, ErrCallTimeout) ||
		!errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), ExportFree+": ") {
		t.Fatalf("next call error = %v, want ErrFailed naming free and its timeout", err)
	}
}

// A free that runs out of time is logged as a warning even when the plugin
// has spent its log budget: it is the line that says why the plugin stops.
func TestFreeThatRunsOutOfTimeIsLoggedPastTheBudget(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	inst := mustInstantiate(t, "freetrap", Config{Logger: zap.New(core)})
	// A short budget only now, so that instantiation is not held to it.
	inst.limits.CallTimeout = 50 * time.Millisecond
	inst.logMu.Lock()
	inst.logWindow, inst.logCount = time.Now(), logBurst
	inst.logMu.Unlock()
	if _, err := inst.HandleEvents(context.Background(), []byte{1, 2}); err != nil {
		t.Fatalf("handle events: %v", err)
	}
	if !inst.mod.IsClosed() {
		t.Fatal("the free that ran out of time left the module open")
	}
	if n := logs.FilterMessage("plugin free failed").Len(); n != 1 {
		t.Fatalf("%d warnings for the free that ran out of time, want 1", n)
	}
	if _, err := inst.HandleEvents(context.Background(), []byte{1}); !errors.Is(err, ErrFailed) || !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("next call error = %v, want ErrFailed with the free's ErrCallTimeout", err)
	}
}
