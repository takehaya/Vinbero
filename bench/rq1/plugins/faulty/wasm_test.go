package faulty_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/bench/rq1/plugins/faulty"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplaneharness"
)

const trigger = "10.99.200.0/24"

// The module is built once from ./wasm and its compiled code shared, so each
// test pays for an instance rather than a compilation.
var (
	moduleOnce  sync.Once
	module      []byte
	moduleErr   error
	compileOnce sync.Once
	compiled    wazero.CompilationCache
)

func faultyModule(t *testing.T) []byte {
	t.Helper()
	moduleOnce.Do(func() {
		dir, err := os.MkdirTemp("", "faulty-wasm")
		if err != nil {
			moduleErr = err
			return
		}
		defer os.RemoveAll(dir)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		out := filepath.Join(dir, "faulty.wasm")
		build := exec.CommandContext(ctx, "go", "build", "-buildmode=c-shared", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", out, "./wasm")
		build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
		if data, err := build.CombinedOutput(); err != nil {
			moduleErr = fmt.Errorf("build the faulty module: %w\n%s", err, data)
			return
		}
		module, moduleErr = os.ReadFile(out)
	})
	if moduleErr != nil {
		t.Fatal(moduleErr)
	}
	return module
}

func compilationCache() wazero.CompilationCache {
	compileOnce.Do(func() { compiled = wazero.NewCompilationCache() })
	return compiled
}

func TestMain(m *testing.M) {
	code := m.Run()
	if compiled != nil {
		_ = compiled.Close(context.Background())
	}
	os.Exit(code)
}

// hostOps records what the module asked the host for.
type hostOps struct {
	mu      sync.Mutex
	logs    []string
	gen     uint64
	open    map[uint64]int
	commits []int
}

func (h *hostOps) Log(_ int32, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logs = append(h.logs, msg)
}

func (h *hostOps) ApplyBegin(uint32) (uint64, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.open == nil {
		h.open = map[uint64]int{}
	}
	h.gen++
	h.open[h.gen] = 0
	return h.gen, nil
}

func (h *hostOps) ApplyPut(gen uint64, chunk []byte) error {
	var msg v1.PluginApplyChunk
	if err := proto.Unmarshal(chunk, &msg); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.open[gen] += len(msg.GetHeadendEntries())
	return nil
}

func (h *hostOps) ApplyCommit(gen uint64) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.commits = append(h.commits, h.open[gen])
	delete(h.open, gen)
	return nil
}

func (h *hostOps) ApplyAbort(gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.open, gen)
}

func (h *hostOps) count(substr string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, line := range h.logs {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func instantiate(t *testing.T, config string, limits wasm.Limits) (*wasm.Instance, *hostOps) {
	t.Helper()
	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapHeadend)})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := proto.Marshal(&v1.PluginGrants{
		Version: 1, Capabilities: caps.Names(), Behaviors: []uint32{faulty.DefaultBehavior},
		HeadendPrefixes: []string{"10.99.0.0/16"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ops := &hostOps{}
	inst, err := wasm.Instantiate(context.Background(), wasm.Config{
		Name: "faulty", Module: faultyModule(t), ConfigBlob: []byte(config), Grants: grants,
		Limits: limits, Ops: ops, Capabilities: caps, CompilationCache: compilationCache(), Logger: zap.NewNop(),
	})
	if err != nil {
		t.Fatalf("instantiate: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close(context.Background()) })
	return inst, ops
}

func routeEvent(prefix string) *v1.PluginEvent {
	return &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{
		Family: "vpnv4", Peer: "192.0.2.1", Rd: "65000:1", EndpointBehavior: faulty.DefaultBehavior,
		Prefix: prefix, Srv6Sid: "fd00:2::100",
	}}
}

func replayEvents(events ...*v1.PluginEvent) []*v1.PluginEvent {
	out := []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: cplane.ReplaySourceBGP}}
	out = append(out, events...)
	return append(out, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: cplane.ReplaySourceBGP})
}

func deliver(t *testing.T, inst *wasm.Instance, events ...*v1.PluginEvent) error {
	t.Helper()
	for i, ev := range events {
		ev.Sequence = uint64(i + 1)
	}
	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
	if err != nil {
		t.Fatal(err)
	}
	_, err = inst.HandleEvents(context.Background(), raw)
	return err
}

func faultConfig(kind, extra string) string {
	return fmt.Sprintf(`{"schema_version":1,"fault":{"kind":%q,"trigger_prefix":%q%s}}`, kind, trigger, extra)
}

// spin is stopped by the call budget and costs the instance; a restarted
// instance, replayed the trigger, recovers.
func TestWASMSpinIsStoppedByTheCallBudget(t *testing.T) {
	// Long enough for the Go runtime of the guest to start under -race.
	limits := wasm.Limits{CallTimeout: time.Second}
	inst, _ := instantiate(t, faultConfig("spin", ""), limits)
	if err := deliver(t, inst, replayEvents(routeEvent("10.99.1.0/24"))...); err != nil {
		t.Fatalf("replay: %v", err)
	}
	if err := deliver(t, inst, routeEvent(trigger)); !errors.Is(err, wasm.ErrCallTimeout) {
		t.Fatalf("error = %v, want the call budget to stop the spin", err)
	}
	restarted, _ := instantiate(t, faultConfig("spin", ""), limits)
	if err := deliver(t, restarted, replayEvents(routeEvent("10.99.1.0/24"), routeEvent(trigger))...); err != nil {
		t.Fatalf("the restarted instance did not recover: %v", err)
	}
}

// trap fails the call without a timeout, and a restarted instance recovers.
func TestWASMTrapFailsOnceAndRecovers(t *testing.T) {
	inst, _ := instantiate(t, faultConfig("trap", ""), wasm.Limits{})
	err := deliver(t, inst, routeEvent(trigger))
	if err == nil || errors.Is(err, wasm.ErrCallTimeout) {
		t.Fatalf("error = %v, want a trap", err)
	}
	restarted, _ := instantiate(t, faultConfig("trap", ""), wasm.Limits{})
	if err := deliver(t, restarted, replayEvents(routeEvent(trigger))...); err != nil {
		t.Fatalf("the restarted instance did not recover: %v", err)
	}
}

// oom grows linear memory until the limit refuses it. The guest runtime
// reports the failure on stderr and the stats show how far it got. Which
// allocation is the one refused -- a heap span ("out of memory") or the
// runtime's own metadata ("cannot allocate memory") -- depends on the Go
// release that built the module and on where its collector stood.
func TestWASMOutOfMemoryStopsAtTheLimit(t *testing.T) {
	const pages = 128
	inst, _ := instantiate(t, faultConfig("oom", ""), wasm.Limits{MaxMemoryPages: pages})
	err := deliver(t, inst, routeEvent(trigger))
	if err == nil || errors.Is(err, wasm.ErrCallTimeout) {
		t.Fatalf("error = %v, want the allocation to fail", err)
	}
	if !strings.Contains(err.Error(), "out of memory") && !strings.Contains(err.Error(), "cannot allocate memory") {
		t.Fatalf("error = %v, want the guest's out-of-memory report", err)
	}
	if got := inst.MemoryStats(); got.MaxPages != pages || got.Pages <= pages/2 {
		t.Fatalf("memory = %+v, want most of the %d pages used", got, pages)
	}
}

// A crash loop fails again in every restarted instance that is replayed the
// trigger.
func TestWASMCrashLoopFailsEveryInstance(t *testing.T) {
	inst, _ := instantiate(t, faultConfig("crashloop", ""), wasm.Limits{})
	if err := deliver(t, inst, routeEvent(trigger)); err == nil {
		t.Fatal("the first instance survived the trigger")
	}
	for restart := 1; restart <= 3; restart++ {
		next, _ := instantiate(t, faultConfig("crashloop", ""), wasm.Limits{})
		if err := deliver(t, next, replayEvents(routeEvent(trigger))...); err == nil {
			t.Fatalf("restart %d survived the replayed trigger", restart)
		}
	}
}

// The host passes at most its burst of log lines per second; the rest of
// the flood is dropped without stopping the plugin.
func TestWASMLogFloodIsRateLimited(t *testing.T) {
	inst, ops := instantiate(t, `{"schema_version":1,"fault":{"kind":"logflood","lines":1000}}`, wasm.Limits{})
	if err := deliver(t, inst, routeEvent("10.99.1.0/24")); err != nil {
		t.Fatalf("a log flood failed the call: %v", err)
	}
	if got := ops.count("faulty: flood"); got == 0 || got > 64 {
		t.Fatalf("host received %d flood lines, want between 1 and the burst of 64", got)
	}
	if err := deliver(t, inst, routeEvent("10.99.2.0/24")); err != nil {
		t.Fatalf("the plugin stopped after a flood: %v", err)
	}
}

// quota declares one entry more than the daemon's default quota, every
// entry inside the registration's scope, so only the quota can refuse it.
// The harness applies the daemon's scope checks to what is declared.
func TestWASMQuotaDeclaresInScope(t *testing.T) {
	h := cplaneharness.New(t, faultyModule(t), cplaneharness.Options{
		Config:       []byte(`{"schema_version":1,"fault":{"kind":"quota"}}`),
		Capabilities: []string{string(wasm.CapHeadend)},
		Scope:        cplane.ScopeSpec{HeadendPrefixes: []string{"10.99.0.0/16"}},
		Behaviors:    []uint16{faulty.DefaultBehavior},
	})
	if err := h.Tick(time.Second); err != nil {
		t.Fatalf("tick: %v", err)
	}
	decl, ok := h.LastDeclaration()
	if !ok || len(decl.Entries) != faulty.DefaultEntries {
		t.Fatalf("declared %d entries, want %d", len(decl.Entries), faulty.DefaultEntries)
	}
}
