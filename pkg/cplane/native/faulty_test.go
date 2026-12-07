//go:build faultinject

package native

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/bench/rq1/plugins/faulty"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"google.golang.org/protobuf/proto"
)

type faultyOps struct {
	mu   sync.Mutex
	logs []string
	gen  uint64
}

func (o *faultyOps) Log(_ int32, msg string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.logs = append(o.logs, msg)
}
func (o *faultyOps) ApplyBegin(uint32) (uint64, error) { o.gen++; return o.gen, nil }
func (o *faultyOps) ApplyPut(uint64, []byte) error     { return nil }
func (o *faultyOps) ApplyCommit(uint64) error          { return nil }
func (o *faultyOps) ApplyAbort(uint64)                 {}

func (o *faultyOps) count(substr string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, line := range o.logs {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func newFaulty(t *testing.T, config string, limits wasm.Limits) (*Instance, *faultyOps) {
	t.Helper()
	grants, err := proto.Marshal(&v1.PluginGrants{Version: 1, Capabilities: []string{"headend"},
		Behaviors: []uint32{faulty.DefaultBehavior}, HeadendPrefixes: []string{"10.99.0.0/16"}})
	if err != nil {
		t.Fatal(err)
	}
	ops := &faultyOps{}
	inst, err := Instantiate(context.Background(), Config{Config: wasm.Config{
		Name: "faulty", ConfigBlob: []byte(config), Grants: grants, Limits: limits, Ops: ops,
		Capabilities: wasm.Capabilities{wasm.CapHeadend: {}},
	}, Implementation: Faulty, Version: ImplementationVersion})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	return inst, ops
}

func faultyBatch(t *testing.T) []byte {
	t.Helper()
	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 1,
		Route: &v1.PluginRoute{Family: "vpnv4", Peer: "192.0.2.1", Rd: "65000:1",
			EndpointBehavior: faulty.DefaultBehavior, Prefix: "10.99.1.0/24", Srv6Sid: "fd00:2::100"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFaultyIsInTheTaggedCatalog(t *testing.T) {
	d, ok := Lookup(Faulty)
	if !ok || !d.Write || d.Version != ImplementationVersion {
		t.Fatalf("Lookup(%q) = %+v, %t; want a writing implementation", Faulty, d, ok)
	}
}

// A native panic is recovered by the host and costs the instance.
func TestFaultyNativePanicIsRecovered(t *testing.T) {
	inst, _ := newFaulty(t, `{"schema_version":1,"fault":{"kind":"panic"}}`, wasm.Limits{})
	if _, err := inst.HandleEvents(context.Background(), faultyBatch(t)); !errors.Is(err, ErrPanic) {
		t.Fatalf("error = %v, want ErrPanic", err)
	}
	if _, err := inst.HandleEvents(context.Background(), faultyBatch(t)); !errors.Is(err, ErrClosed) {
		t.Fatalf("error after the panic = %v, want ErrClosed", err)
	}
}

// The native call deadline is cooperative: a busy loop runs to its end and
// the deadline is only observed afterwards.
func TestFaultyNativeBusyLoopOverrunsTheDeadline(t *testing.T) {
	inst, _ := newFaulty(t, `{"schema_version":1,"fault":{"kind":"busy","duration_ms":300}}`,
		wasm.Limits{CallTimeout: 50 * time.Millisecond})
	start := time.Now()
	_, err := inst.HandleEvents(context.Background(), faultyBatch(t))
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("the busy loop was stopped after %s; a native call cannot be interrupted", elapsed)
	}
	if err == nil || !strings.Contains(err.Error(), "cooperative call deadline") {
		t.Fatalf("error = %v, want the cooperative deadline", err)
	}
}

// The native host applies the same log burst as the WASM host.
func TestFaultyNativeLogFloodIsRateLimited(t *testing.T) {
	inst, ops := newFaulty(t, `{"schema_version":1,"fault":{"kind":"logflood","lines":1000}}`, wasm.Limits{})
	if _, err := inst.HandleEvents(context.Background(), faultyBatch(t)); err != nil {
		t.Fatalf("a log flood failed the call: %v", err)
	}
	if got := ops.count("faulty: flood"); got == 0 || got > 64 {
		t.Fatalf("host received %d flood lines, want between 1 and the burst of 64", got)
	}
}
