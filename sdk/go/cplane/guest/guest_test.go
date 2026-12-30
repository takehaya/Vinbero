package guest_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"google.golang.org/protobuf/proto"
)

type logHost struct {
	wasm.HostOps // Write methods must never be reachable without a capability.
	messages     []string
}

func (h *logHost) Log(_ int32, message string) { h.messages = append(h.messages, message) }

func TestGuestExportsWorkWithoutWriteCapabilities(t *testing.T) {
	for _, tinygo := range []bool{false, true} {
		name := "Go"
		if tinygo {
			name = "TinyGo"
		}
		t.Run(name, func(t *testing.T) {
			testObserver(t, buildGuest(t, "observer.go", tinygo))
		})
	}
}

func buildGuest(t *testing.T, sourceName string, tinygo bool) []byte {
	t.Helper()
	compiler, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mod := "module observer\n\ngo 1.26.0\n\nrequire github.com/takehaya/vinbero v0.0.0\n\nreplace github.com/takehaya/vinbero => " + strconv.Quote(root) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(filepath.Join("testdata", sourceName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, compiler, "build", "-buildmode=c-shared", "-trimpath", "-ldflags=-s -w", "-o", "observer.wasm", ".")
	if tinygo {
		compiler, err = exec.LookPath("tinygo")
		if err != nil {
			t.Skip("optional TinyGo compatibility test requires TinyGo")
		}
		build = exec.CommandContext(ctx, compiler, "build", "-o", "observer.wasm", "-target=wasm-unknown", "-scheduler=none", "-gc=conservative", "-panic=trap", "-no-debug", ".")
	}
	build.Dir = dir
	build.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false")
	if !tinygo {
		build.Env = append(build.Env, "GOOS=wasip1", "GOARCH=wasm")
	}
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	module, err := os.ReadFile(filepath.Join(dir, "observer.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	return module
}

func testObserver(t *testing.T, module []byte) {
	t.Helper()
	host := &logHost{}
	inst, err := wasm.Instantiate(t.Context(), wasm.Config{
		Name: "observer", Module: module, Ops: host, ConfigBlob: []byte("configured"),
		NowMonotonic: func() int64 { return 123 },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close(context.Background()) })
	if inst.GuestFeatures() != 0 {
		t.Fatal("rebuilding a guest without Observe opted it in")
	}
	batch, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 7,
		Route: &v1.PluginRoute{Family: "vpnv4", Prefix: "10.0.0.0/24"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := inst.HandleEvents(t.Context(), batch)
	if err != nil {
		t.Fatal(err)
	}
	var status v1.PluginEventStatus
	if err := proto.Unmarshal(raw, &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Results) != 1 || status.Results[0].Sequence != 7 || status.Results[0].Disposition != v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE || status.Results[0].Reason != "observation only" {
		t.Fatalf("wrong returned status: %v", &status)
	}
	if len(host.messages) != 2 || host.messages[0] != "configured" || host.messages[1] != "10.0.0.0/24" {
		t.Fatalf("logs: %v", host.messages)
	}
	if err := inst.Tick(t.Context(), 123); err != nil {
		t.Fatal(err)
	}
}

// No Go code runs between export calls, and other goroutines run during one
// only when the goroutine serving it blocks or yields. The adapter yields once
// per call, so a goroutine such as the garbage collector's background mark
// worker makes progress even when the plugin's callbacks never block.
// Without that a collection that starts during a call is never finished and
// the heap grows on every call until the memory limit.
func TestOtherGoroutinesRunDuringEveryCall(t *testing.T) {
	module := buildGuest(t, "yield.go", false)
	host := &logHost{}
	inst, err := wasm.Instantiate(t.Context(), wasm.Config{Name: "yield", Module: module, Ops: host})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close(context.Background()) })
	batch, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE}}})
	if err != nil {
		t.Fatal(err)
	}
	// Each value is read before its own call yields, so it shows that the
	// previous call -- configure, then alternately an event batch and a
	// tick -- let the goroutine run. The last call is an event batch, so
	// every tick's yield is observed.
	for call := 0; call < 7; call++ {
		var err error
		if call%2 == 0 {
			_, err = inst.HandleEvents(t.Context(), batch)
		} else {
			err = inst.Tick(t.Context(), int64(call))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(host.messages) != 7 {
		t.Fatalf("logs: %v", host.messages)
	}
	previous := int64(0)
	for call, message := range host.messages {
		seen, err := strconv.ParseInt(message, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if seen <= previous {
			t.Fatalf("call %d: the background goroutine had run %d times, %d before; it did not run between calls (%v)",
				call, seen, previous, host.messages)
		}
		previous = seen
	}
}

// This guest uses standard library services that require WASI. It also tries
// resource access from inside the sandbox, where host environment and files
// must remain unavailable even though their WASI functions can be imported.
func TestStandardGoRuntime(t *testing.T) {
	t.Setenv("VINBERO_WASI_HOST_ONLY", "must not be inherited")
	module := buildGuest(t, "standard_go.go", false)
	t.Setenv("GOMEMLIMIT", "2GiB") // Must not be inherited by the guest.
	newInstance := func(t *testing.T, config string) (*wasm.Instance, error) {
		t.Helper()
		inst, err := wasm.Instantiate(t.Context(), wasm.Config{
			Name: "go-runtime", Module: module, Ops: &logHost{},
			// The budget also covers the start of the Go runtime, which takes
			// about 0.1 s for a Go 1.26 guest under the race detector.
			ConfigBlob: []byte(config), Limits: wasm.Limits{CallTimeout: time.Second},
		})
		if inst != nil {
			t.Cleanup(func() { _ = inst.Close(context.Background()) })
		}
		return inst, err
	}
	t.Run("services and isolation", func(t *testing.T) {
		inst, err := newInstance(t, "check")
		if err != nil {
			t.Fatal(err)
		}
		batch, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inst.HandleEvents(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("failed export keeps bounded stderr", func(t *testing.T) {
		inst, err := newInstance(t, "panic")
		if err != nil {
			t.Fatal(err)
		}
		batch, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE}}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = inst.HandleEvents(t.Context(), batch)
		if err == nil || errors.Is(err, wasm.ErrCallTimeout) {
			t.Fatalf("want guest trap, got %v", err)
		}
		message := err.Error()
		if !strings.Contains(message, "retained panic diagnostic") || !strings.Contains(message, "truncated") ||
			strings.Contains(message, "configuration-only diagnostic") || strings.Contains(message, strings.Repeat("x", 4097)) {
			t.Fatalf("missing or stale guest diagnostics: %v", err)
		}
	})
	t.Run("configure sleep respects budget", func(t *testing.T) {
		// Compilation precedes the call budget and is much slower under
		// the race detector. Only guest execution must report a timeout.
		_, err := newInstance(t, "sleep")
		if !errors.Is(err, wasm.ErrCallTimeout) {
			t.Fatalf("want timeout, got %v", err)
		}
	})
	t.Run("tick sleep respects budget", func(t *testing.T) {
		inst, err := newInstance(t, "")
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		err = inst.Tick(t.Context(), 0)
		if !errors.Is(err, wasm.ErrCallTimeout) {
			t.Fatalf("want timeout, got %v", err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("WASI sleep outlived the call budget")
		}
	})
	t.Run("tick sleep respects caller cancellation", func(t *testing.T) {
		inst, err := newInstance(t, "")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		timer := time.AfterFunc(20*time.Millisecond, cancel)
		defer timer.Stop()
		err = inst.Tick(ctx, 0)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want cancellation, got %v", err)
		}
	})
}

// A guest that calls Grants reads the registration through vinbero.grants,
// including a message larger than the accessor's first buffer. A guest that
// never calls it must not import it, so it still runs on hosts without it.
func TestGuestGrants(t *testing.T) {
	grants := &v1.PluginGrants{Version: 1, Capabilities: []string{"headend", "local_sid"},
		Families: []string{"vpnv4"}, Behaviors: []uint32{0x8001}, Vrfs: []string{"vpn-a"},
		HeadendPrefixes: []string{"10.2.0.0/16"}, HeadendV4Slots: []uint32{16}, EndpointSlots: []uint32{33, 34}}
	for i := 0; i < 40; i++ {
		grants.Locators = append(grants.Locators, "locator-"+strconv.Itoa(i))
	}
	raw, err := proto.Marshal(grants)
	if err != nil || len(raw) <= 256 {
		t.Fatalf("grants fixture must exceed the first buffer: %d %v", len(raw), err)
	}
	want := "caps=headend,local_sid families=vpnv4 behaviors=[32769] locators=40 vrfs=vpn-a prefixes=10.2.0.0/16 v4=[16] v6=[] endpoint=[33 34]"
	for _, tinygo := range []bool{false, true} {
		name := "Go"
		if tinygo {
			name = "TinyGo"
		}
		t.Run(name, func(t *testing.T) {
			module := buildGuest(t, "grants.go", tinygo)
			for config, result := range map[string]string{
				``: "behavior=0x8001 locator= slot=0 prefixes=[10.2.0.0/16]",
				`{"schema_version":1,"routing":{"locator":"locator-3","slot":33}}`: "behavior=0x8001 locator=locator-3 slot=33 prefixes=[10.2.0.0/16]",
				`{"schema_version":1,"routing":{"slot":33}}`:                       "error: routing.locator is required: the registration grants several locators",
				`{"schema_version":1,"routing":{"locator":"main"}}`:                "error: routing.locator main is outside the registration's locators",
				`{"schema_version":1,"routing":{"lcator":"main"}}`:                 `error: configuration: unknown key "routing.lcator"`,
				`{"schema_version":1,"routing":{"Locator":"main"}}`:                `error: configuration: unknown key "routing.Locator"`,
				`{"schema_version":1,"routing":{"slot":33},"routing":{}}`:          `error: configuration: duplicate key "routing"`,
				`{"schema_version":1,"routing":{"locator":"locator-3","slot":0}}`:  "error: routing.slot must be in [32,64) to allocate a SID (got 0)",
				`{"schema_version":1,"routing":{"slot":null}}`:                     "error: configuration: null values are not supported",
				"\x08\x81\xfc\x03": "error: configuration must be a JSON object",
			} {
				host := &logHost{}
				inst, err := wasm.Instantiate(t.Context(), wasm.Config{
					Name: "grants", Module: module, Ops: host, Grants: raw, ConfigBlob: []byte(config),
				})
				if err != nil {
					t.Fatal(err)
				}
				_ = inst.Close(context.Background())
				if len(host.messages) != 2 || host.messages[0] != want || !strings.HasPrefix(host.messages[1], result) {
					t.Fatalf("config %q: logs: %q", config, host.messages)
				}
			}
			imports := guestImports(t, buildGuest(t, "observer.go", tinygo))
			if imports[wasm.HostGrants] {
				t.Fatal("a guest that never reads its grants imports vinbero.grants")
			}
		})
	}
}

func guestImports(t *testing.T, module []byte) map[string]bool {
	t.Helper()
	rt := wazero.NewRuntime(t.Context())
	defer func() { _ = rt.Close(context.Background()) }()
	compiled, err := rt.CompileModule(t.Context(), module)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, fn := range compiled.ImportedFunctions() {
		if module, name, ok := fn.Import(); ok && module == wasm.HostModule {
			out[name] = true
		}
	}
	return out
}

// Model an ABI 1 host with just the observer's old imports. It does not
// even inspect the feature export before calling the guest.
func TestObservationLegacyWASMHost(t *testing.T) {
	ctx := t.Context()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()
	wasi_snapshot_preview1.MustInstantiate(ctx, rt)
	b := rt.NewHostModuleBuilder("vinbero")
	b.NewFunctionBuilder().WithFunc(func(int32, int32, int32) {}).Export("log")
	b.NewFunctionBuilder().WithFunc(func() int64 { return 123 }).Export("now_monotonic")
	if _, err := b.Instantiate(ctx); err != nil {
		t.Fatal(err)
	}
	m, err := rt.InstantiateWithConfig(ctx, buildGuest(t, "observer.go", false), wazero.NewModuleConfig().WithStartFunctions())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ExportedFunction("_initialize").Call(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ExportedFunction("on_tick").Call(ctx, 123); err != nil {
		t.Fatal(err)
	}
	if m.ExportedFunction("vinbero_guest_features") == nil {
		t.Fatal("expected a new guest")
	}
}

func TestObservationCallbacks(t *testing.T) {
	host := &logHost{}
	inst, err := wasm.Instantiate(t.Context(), wasm.Config{
		Name: "observing", Module: buildGuest(t, "observe.go", false), Ops: host,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close(t.Context()) }()
	if inst.GuestFeatures() != wasm.FeatureObservation {
		t.Fatal("host did not see Observe registered by the reactor initializer")
	}
	for _, event := range []*v1.PluginEvent{
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: "self"},
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: "future", Observation: &v1.PluginObservation{Topic: "future"}},
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION, Observation: &v1.PluginObservation{Topic: "future", Key: "a"}},
		{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: "future", Observation: &v1.PluginObservation{Topic: "future"}},
	} {
		raw, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{event}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inst.HandleEvents(t.Context(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(host.messages, ","); got != "input self,observe future,observe future,observe future" {
		t.Fatal(got)
	}
}
