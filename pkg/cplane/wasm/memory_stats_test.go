package wasm

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The host reports the guest's linear memory after every call, so an
// operator can see a plugin approach its limit before it runs out.
func TestMemoryStatsFollowGrowth(t *testing.T) {
	inst := mustInstantiate(t, "grow", Config{Limits: Limits{MaxMemoryPages: 16}})
	if got := inst.MemoryStats(); got != (MemoryStats{Pages: 1, MaxPages: 16}) {
		t.Fatalf("after instantiation: %+v, want 1 of 16 pages", got)
	}
	if _, err := inst.HandleEvents(context.Background(), []byte{3}); err != nil {
		t.Fatalf("grow by 3: %v", err)
	}
	if got := inst.MemoryStats(); got != (MemoryStats{Pages: 4, MaxPages: 16}) {
		t.Fatalf("after growing by 3 pages: %+v, want 4 of 16", got)
	}
	// A call that does not grow leaves the figure where it was: linear
	// memory never shrinks.
	if _, err := inst.HandleEvents(context.Background(), []byte{0}); err != nil {
		t.Fatalf("grow by 0: %v", err)
	}
	if got := inst.MemoryStats().Pages; got != 4 {
		t.Fatalf("pages after an idle call = %d, want 4", got)
	}
}

// A guest that runs out of memory traps. The figure it reached is what an
// operator needs to see, so the call that failed is sampled too.
func TestMemoryStatsSurviveAFailedGrowth(t *testing.T) {
	inst := mustInstantiate(t, "grow", Config{Limits: Limits{MaxMemoryPages: 8}})
	if _, err := inst.HandleEvents(context.Background(), []byte{6}); err != nil {
		t.Fatalf("grow to 7 pages: %v", err)
	}
	_, err := inst.HandleEvents(context.Background(), []byte{2})
	if err == nil {
		t.Fatal("growing past the limit succeeded")
	}
	if errors.Is(err, ErrCallTimeout) {
		t.Fatalf("a refused growth was reported as a timeout: %v", err)
	}
	if got := inst.MemoryStats(); got != (MemoryStats{Pages: 7, MaxPages: 8}) {
		t.Fatalf("after the refused growth: %+v, want 7 of 8 pages", got)
	}
}

// A module may declare a maximum below the host's. That lower figure is
// the limit it actually has.
func TestMemoryStatsReportTheModulesOwnMaximum(t *testing.T) {
	inst := mustInstantiate(t, "growmax", Config{Limits: Limits{MaxMemoryPages: 256}})
	if got := inst.MemoryStats(); got != (MemoryStats{Pages: 1, MaxPages: 8}) {
		t.Fatalf("stats = %+v, want 1 of the module's 8 pages", got)
	}
	if _, err := inst.HandleEvents(context.Background(), []byte{8}); err == nil {
		t.Fatal("growing past the module's own maximum succeeded")
	}
}

// The default is 1,024 pages (64 MiB), as the configuration docs state.
func TestDefaultMemoryLimitIs64MiB(t *testing.T) {
	if got := DefaultLimits().MaxMemoryPages; got != 1024 {
		t.Fatalf("default memory limit = %d pages, want 1024 (64 MiB)", got)
	}
}

// The default limit applies when the configuration leaves it unset.
func TestMemoryStatsReportTheDefaultLimit(t *testing.T) {
	inst := mustInstantiate(t, "grow", Config{})
	if got, want := inst.MemoryStats().MaxPages, DefaultLimits().MaxMemoryPages; got != want {
		t.Fatalf("max pages = %d, want the default %d", got, want)
	}
}

// A call stopped by its budget is sampled as well, after wazero has closed
// the module.
func TestMemoryStatsAfterATimeout(t *testing.T) {
	inst := mustInstantiate(t, "spin", Config{Limits: Limits{CallTimeout: 50 * time.Millisecond}})
	before := inst.MemoryStats()
	if before.Pages == 0 || before.MaxPages == 0 {
		t.Fatalf("stats before the call = %+v, want both set", before)
	}
	if _, err := inst.HandleEvents(context.Background(), []byte("x")); !errors.Is(err, ErrCallTimeout) {
		t.Fatalf("error = %v, want ErrCallTimeout", err)
	}
	if got := inst.MemoryStats(); got != before {
		t.Fatalf("stats after the timeout = %+v, want %+v", got, before)
	}
}

// A limit above the WebAssembly maximum is refused, not passed to wazero.
func TestMemoryLimitAboveTheMaximumIsRefused(t *testing.T) {
	if _, err := instantiate(t, "grow", Config{Limits: Limits{MaxMemoryPages: 65537}}); !errors.Is(err, ErrAdmission) {
		t.Fatalf("error = %v, want an admission error", err)
	}
	inst := mustInstantiate(t, "grow", Config{Limits: Limits{MaxMemoryPages: 65536}})
	if got := inst.MemoryStats().MaxPages; got != 65536 {
		t.Fatalf("max pages = %d, want the 65536 maximum", got)
	}
}
