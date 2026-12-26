package wasm

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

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
