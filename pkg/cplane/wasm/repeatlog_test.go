package wasm

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestRepeatLogSaysAFailureOnceAMinuteAndEveryChange(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)
	now := time.Unix(1000, 0)
	r := &RepeatLog{Now: func() time.Time { return now }}

	for range 100 {
		r.Warn(logger, "plugin apply_commit failed", "quota")
	}
	if logs.Len() != 1 {
		t.Fatalf("100 equal failures wrote %d lines, want 1", logs.Len())
	}
	r.Warn(logger, "plugin apply_commit failed", "another owner holds the key")
	if logs.Len() != 2 {
		t.Fatalf("a changed failure wrote no line")
	}
	if ctx := logs.All()[1].ContextMap(); ctx["unlogged_before"] != int64(99) || ctx["repeated"] != nil {
		t.Fatalf("the line of a changed failure says %v, want the 99 earlier ones as unlogged_before", ctx)
	}
	r.Warn(logger, "plugin apply_put failed", "quota")
	if logs.Len() != 3 {
		t.Fatalf("a failure of another kind wrote no line")
	}
	for i := range 100 {
		r.Warn(logger, "plugin apply_put failed", fmt.Sprintf("no open transaction %d", i))
	}
	if logs.Len() != 4 {
		t.Fatalf("100 failures that differ in a number wrote %d lines, want 1", logs.Len()-3)
	}
	for range 10 {
		r.Warn(logger, "plugin apply_commit failed", "another owner holds the key")
	}
	now = now.Add(RepeatInterval)
	r.Warn(logger, "plugin apply_commit failed", "another owner holds the key")
	all := logs.All()
	if len(all) != 5 {
		t.Fatalf("a failure repeated past the interval wrote %d lines in all, want 5", len(all))
	}
	if got := all[4].ContextMap()["repeated"]; got != int64(10) {
		t.Fatalf("the line after the interval says repeated=%v, want 10", got)
	}
}

func TestRepeatLogSpendsThePluginLogBudgetOnChanges(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	budget := 5
	r := &RepeatLog{Allow: func() bool { budget--; return budget >= 0 }}
	for i := range 1000 {
		r.Warn(zap.New(core), "plugin apply_put failed", strings.Repeat("x", i))
	}
	if logs.Len() != 5 {
		t.Fatalf("1000 different failures wrote %d lines on a budget of 5", logs.Len())
	}
}

type failingOps struct{ err error }

func (o *failingOps) Log(int32, string)                 {}
func (o *failingOps) ApplyBegin(uint32) (uint64, error) { return 0, o.err }
func (o *failingOps) ApplyPut(uint64, []byte) error     { return o.err }
func (o *failingOps) ApplyCommit(uint64) error          { return o.err }
func (o *failingOps) ApplyAbort(uint64)                 {}

// A plugin retrying a refused declaration at every tick, and one quoting a
// long key in it, cost the daemon log one short line.
func TestRefusedApplyCallsDoNotFloodTheLog(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	inst := &Instance{logger: zap.New(core), ops: &failingOps{err: errors.New("apply commit: " + strings.Repeat("k", 1<<20))}}
	inst.applyLog.Allow = inst.logAllowed
	for range 1000 {
		inst.hostApplyBegin(context.Background(), 1)
		inst.hostApplyCommit(context.Background(), 1)
	}
	if logs.Len() != 2 {
		t.Fatalf("1000 refused begins and commits wrote %d lines, want one for each kind", logs.Len())
	}
	for _, e := range logs.All() {
		if msg, _ := e.ContextMap()["error"].(string); len(msg) > MaxQuotedBytes+32 {
			t.Fatalf("a line quotes %d bytes of the plugin's error", len(msg))
		}
	}
}

func TestTruncateCutsAtARuneBoundary(t *testing.T) {
	got := Truncate(strings.Repeat("é", 10), 5)
	if !strings.HasPrefix(got, "éé...") {
		t.Fatalf("Truncate = %q", got)
	}
	if Truncate("short", 5) != "short" {
		t.Fatal("Truncate changed a string within the bound")
	}
}

type refusalRecorder struct {
	failingOps
	refused []uint64
}

func (r *refusalRecorder) RefusePut(generation uint64, _ string) {
	r.refused = append(r.refused, generation)
}

// A chunk over max_buffer_bytes is refused with a line that names the
// limit and the SDK's chunk, and recorded like a refusal of ApplyPut.
func TestAChunkOverTheBufferLimitIsSaidAndRecorded(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	ops := &refusalRecorder{}
	inst := &Instance{logger: zap.New(core), ops: ops, limits: Limits{MaxBufferBytes: 16 << 10}}
	for range 100 {
		if st := inst.hostApplyPut(context.Background(), nil, 7, 0, 20<<10); st != StatusInvalid {
			t.Fatalf("status %d for a chunk over the limit", st)
		}
	}
	if len(ops.refused) != 100 || ops.refused[0] != 7 {
		t.Fatalf("refusals recorded: %v", ops.refused)
	}
	if logs.Len() != 1 || !strings.Contains(logs.All()[0].ContextMap()["error"].(string), "Go SDK") {
		t.Fatalf("lines: %v", logs.All())
	}
}

func TestInvalidLengthRefusesTheOpenDeclaration(t *testing.T) {
	ops := &refusalRecorder{}
	inst := &Instance{ops: ops}
	if st := inst.hostApplyPut(context.Background(), nil, 13, 0, -1); st != StatusInvalid {
		t.Fatalf("invalid length returned %d", st)
	}
	if len(ops.refused) != 1 || ops.refused[0] != 13 {
		t.Fatalf("refusals recorded: %v", ops.refused)
	}
}
