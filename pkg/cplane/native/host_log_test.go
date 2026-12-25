package native

import (
	"context"
	"errors"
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
