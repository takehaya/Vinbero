package cplane

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// growModule grows its linear memory on every delivery and traps when the
// limit refuses it. Its source is wasm/testdata/grow.wat: it grows by the
// value of the batch's first byte, which for every encoded batch with an
// event is the field tag 0x0a, so each delivery costs 10 pages.
func growModule(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("wasm", "testdata", "grow.wasm"))
	if err != nil {
		t.Fatalf("read grow fixture: %v", err)
	}
	return b
}

// An instance lost to running out of memory takes its memory with it. The
// figure it reached is what tells an operator why it restarted, so the peak
// survives the restart while the current figure describes the new instance.
func TestStatsKeepTheMemoryPeakOfARestartedInstance(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManager(t, src, newFakeClaims())
	const limit = 48
	if err := m.Register(context.Background(), Registration{
		Name: "grow", Module: growModule(t),
		Capabilities: testCaps(), Scope: testScope(),
		Limits: wasm.Limits{MaxMemoryPages: limit},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	waitDelivered(t, m, "grow")
	st, ok := m.StatsFor("grow")
	if !ok {
		t.Fatal("no stats for a registered plugin")
	}
	if st.MemoryMaxPages != limit || st.MemoryPages == 0 || st.MemoryPeakPages != st.MemoryPages {
		t.Fatalf("after registration: pages=%d peak=%d max=%d, want a running figure, peak equal to it and max %d",
			st.MemoryPages, st.MemoryPeakPages, st.MemoryMaxPages, limit)
	}
	since := st.Since

	// Grow until a delivery is refused and the instance is replaced.
	deadline := time.Now().Add(10 * time.Second)
	for {
		src.emit("grow", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
		waitDelivered(t, m, "grow")
		st, _ = m.StatsFor("grow")
		if st.Since.After(since) && st.MemoryPeakPages > st.MemoryPages {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the instance never ran out of memory: pages=%d peak=%d max=%d",
				st.MemoryPages, st.MemoryPeakPages, st.MemoryMaxPages)
		}
	}
	if st.MemoryPeakPages > limit || st.MemoryPeakPages+10 <= limit {
		t.Fatalf("peak = %d pages, want the failed instance's last figure, within one growth of the limit %d",
			st.MemoryPeakPages, limit)
	}
	if st.MemoryMaxPages != limit {
		t.Fatalf("max = %d after the restart, want %d", st.MemoryMaxPages, limit)
	}
	if st.Dead {
		t.Fatal("one failure left the plugin stopped")
	}
}

// A native controller has no bounded guest memory to report.
func TestStatsReportNoMemoryForAnInstanceWithoutIt(t *testing.T) {
	if got := instanceMemory(fakeInstance{}); got != (wasm.MemoryStats{}) {
		t.Fatalf("memory of an instance that reports none = %+v, want zero", got)
	}
}

type fakeInstance struct{}

func (fakeInstance) HandleEvents(context.Context, []byte) ([]byte, error) { return nil, nil }
func (fakeInstance) Tick(context.Context, int64) error                    { return nil }
func (fakeInstance) Close(context.Context) error                          { return nil }
