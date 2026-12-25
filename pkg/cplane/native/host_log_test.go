package native

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type refusingOps struct{ err error }

func (o *refusingOps) Log(int32, string)                 {}
func (o *refusingOps) ApplyBegin(uint32) (uint64, error) { return 0, o.err }
func (o *refusingOps) ApplyPut(uint64, []byte) error     { return o.err }
func (o *refusingOps) ApplyCommit(uint64) error          { return o.err }
func (o *refusingOps) ApplyAbort(uint64)                 {}

// A native controller retrying a refused declaration costs the daemon log
// one line per kind of failure, not one per call.
func TestNativeRefusedApplyCallsDoNotFloodTheLog(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	h := &host{ops: &refusingOps{err: errors.New(strings.Repeat("k", 1<<20))}, logger: zap.New(core), limit: 1 << 20, active: context.Background()}
	h.applyLog.Allow = h.logAllowed
	for range 1000 {
		h.Begin(cplane.HeadendV4)
		h.Put(1, []byte{1})
		h.Commit(1)
	}
	if logs.Len() != 3 {
		t.Fatalf("1000 refused begins, puts and commits wrote %d lines, want one for each kind", logs.Len())
	}
}

type chunkOps struct {
	refusingOps
	gen  uint64
	puts []int
}

func (o *chunkOps) ApplyBegin(uint32) (uint64, error) { o.gen++; return o.gen, nil }
func (o *chunkOps) ApplyPut(_ uint64, chunk []byte) error {
	o.puts = append(o.puts, len(chunk))
	return nil
}
func (o *chunkOps) ApplyCommit(uint64) error { return nil }

// A native controller's chunks fit a buffer limit below the SDK's default
// chunk, so its declaration is not refused for their size.
func TestNativeChunksFitTheBufferLimit(t *testing.T) {
	ops := &chunkOps{}
	h := &host{ops: ops, logger: zap.NewNop(), limit: 4 << 10, active: context.Background()}
	var entries []cplane.HeadendEntry
	for i := range 200 {
		entries = append(entries, cplane.HeadendEntry{TriggerPrefix: fmt.Sprintf("10.0.%d.0/24", i), Segments: []string{"2001:db8::1", "2001:db8::2"}})
	}
	if err := h.client().ApplyHeadendV4(entries); err != nil {
		t.Fatalf("a declaration under a 4 KiB buffer limit: %v", err)
	}
	total := 0
	for _, n := range ops.puts {
		if n > h.limit {
			t.Fatalf("a chunk of %d bytes over the limit of %d", n, h.limit)
		}
		total += n
	}
	if total <= h.limit {
		t.Fatalf("the declaration is %d bytes; the test needs it over the limit", total)
	}
}
