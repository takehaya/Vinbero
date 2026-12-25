package cplane

import (
	"context"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

// The envelope states the call timeout a WASM instance runs under, so that
// the guest can size its work to it, and states none for a native controller.
func TestEnvelopeCallTimeoutMs(t *testing.T) {
	for _, tc := range []struct {
		name    string
		backend string
		timeout time.Duration
		want    uint32
	}{
		{"wasm takes the runtime's default", BackendWASM, 0, 2000},
		{"wasm takes the default for a negative timeout", BackendWASM, -time.Second, 2000},
		{"wasm raised", BackendWASM, 10 * time.Second, 10000},
		{"wasm lowered", BackendWASM, 500 * time.Millisecond, 500},
		{"wasm rounds a part of a millisecond down, as the store does", BackendWASM, 2*time.Second + 500*time.Microsecond, 2000},
		{"wasm keeps a timeout below a millisecond", BackendWASM, time.Microsecond, 1},
		{"wasm clamps a timeout beyond the field", BackendWASM, time.Duration(math.MaxInt64), math.MaxUint32},
		{"native states none", BackendNative, 0, 0},
		{"native states none for a raised timeout", BackendNative, 10 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := Registration{Backend: tc.backend, Limits: wasm.Limits{CallTimeout: tc.timeout}}
			if got := envelopeCallTimeoutMs(reg); got != tc.want {
				t.Fatalf("call timeout %d ms, want %d", got, tc.want)
			}
		})
	}
	if got := wasm.DefaultLimits().CallTimeout; got != 2*time.Second {
		t.Fatalf("the runtime's default call timeout is %s; the cases above assume 2s", got)
	}
}

// A registered plugin's envelope carries the call timeout in effect: the
// daemon's, the registration's own where it states one, or the runtime's
// default. A native controller's carries none, so the guest keeps the work
// bound that grows with its View.
func TestRegisteredEnvelopeCarriesTheCallTimeout(t *testing.T) {
	for _, tc := range []struct {
		name          string
		backend       string
		daemon, given time.Duration
		want          uint32
	}{
		{"wasm default", BackendWASM, 0, 0, 2000},
		{"wasm daemon raised", BackendWASM, 8 * time.Second, 0, 8000},
		{"wasm registration lowered", BackendWASM, 8 * time.Second, 500 * time.Millisecond, 500},
		{"native default", BackendNative, 0, 0, 0},
		{"native daemon raised", BackendNative, 8 * time.Second, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(),
				Headend: newFakeHeadendOps(), EncapSource: testEncapSource, LocatorInfo: testLocators(),
				VRFBindings: testBindings(), DefaultLimits: wasm.Limits{CallTimeout: tc.daemon}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close(context.Background()) })
			reg := timeoutRegistration(t, tc.backend, customGroupsConfig)
			reg.Limits.CallTimeout = tc.given
			if err := m.Register(context.Background(), reg); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			p := m.plugins[reg.Name]
			m.mu.Unlock()
			input, err := sdk.DecodeInputConfig(p.config, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
			if err != nil {
				t.Fatal(err)
			}
			if input.CallTimeoutMs != tc.want {
				t.Fatalf("envelope call timeout %d ms, want %d", input.CallTimeoutMs, tc.want)
			}
		})
	}
}

// timeoutRegistration is customRegistration on the backend asked for, whatever
// backend the example tests are set to run on.
func timeoutRegistration(t *testing.T, backend, config string) Registration {
	t.Helper()
	reg := customRegistration(t, BackendNative, config)
	if backend == BackendWASM {
		mod, err := os.ReadFile("../../sdk/examples/cplane-custom-behavior/plugin.wasm")
		if err != nil {
			t.Fatal(err)
		}
		reg.Backend, reg.NativeID, reg.NativeVersion, reg.Module = BackendWASM, "", "", mod
	}
	return reg
}

// The call timeout adds three bytes to the envelope. A registration whose
// envelope without it fills the buffer limit exactly, as one stored before
// the field was sent may, still registers: the timeout is left out and the
// guest keeps the work bound of a host that does not send one.
func TestEnvelopeAtTheBufferLimitLeavesTheTimeoutOut(t *testing.T) {
	config := customGroupsConfig + strings.Repeat(" ", 4000)
	policy, err := parseInputPolicy(customInputPolicy(16, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	without, err := policy.configure([]byte(config), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit int
		want  uint32
	}{
		{len(without), 0},
		{len(without) + 2, 0},
		{len(without) + 3, 2000},
	} {
		t.Run(fmt.Sprint(tc.limit-len(without)), func(t *testing.T) {
			m, err := NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(),
				Headend: newFakeHeadendOps(), EncapSource: testEncapSource, LocatorInfo: testLocators(),
				VRFBindings: testBindings()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close(context.Background()) })
			reg := timeoutRegistration(t, BackendWASM, config)
			reg.Limits.MaxBufferBytes = tc.limit
			if err := m.Register(context.Background(), reg); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			p := m.plugins[reg.Name]
			m.mu.Unlock()
			input, err := sdk.DecodeInputConfig(p.config, sdk.FeatureBGPPath|sdk.FeatureInputContexts)
			if err != nil {
				t.Fatal(err)
			}
			if input.CallTimeoutMs != tc.want || len(p.config) > tc.limit {
				t.Fatalf("envelope of %d bytes with call timeout %d ms at a limit of %d, want %d ms", len(p.config), input.CallTimeoutMs, tc.limit, tc.want)
			}
		})
	}
}
