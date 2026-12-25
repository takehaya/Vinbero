package wasm

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// A free that closes the module is logged even when the plugin has spent
// its log budget: it is the only line that says why the next call fails.
func TestFreeThatClosesTheModuleIsLoggedPastTheBudget(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	inst := mustInstantiate(t, "freetrap", Config{Logger: zap.New(core), Limits: Limits{CallTimeout: 50 * time.Millisecond}})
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
		t.Fatalf("%d warnings for the free that closed the module, want 1", n)
	}
}
