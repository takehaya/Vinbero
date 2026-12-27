package cplane

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/tetratelabs/wazero"
)

const (
	BackendWASM   = "wasm"
	BackendNative = "native"
)

var ErrNativeDisabled = errors.New("cplane: native controllers are disabled")

type pluginInstance interface {
	HandleEvents(context.Context, []byte) ([]byte, error)
	Tick(context.Context, int64) error
	Close(context.Context) error
}

func (m *Manager) validateBackend(reg *Registration) error {
	if reg.Backend == "" {
		reg.Backend = BackendNative
		// A supplied module remains an explicit WASM choice for older clients.
		if len(reg.Module) != 0 {
			reg.Backend = BackendWASM
		}
	}
	switch reg.Backend {
	case BackendWASM:
		if reg.NativeID != "" || reg.NativeVersion != "" || reg.NativeIdentity != "" {
			return fmt.Errorf("%w: WASM registration has native identity", wasm.ErrAdmission)
		}
	case BackendNative:
		if !m.allowNative {
			return ErrNativeDisabled
		}
		if len(reg.Module) != 0 {
			return fmt.Errorf("%w: native registration contains a WASM module", wasm.ErrAdmission)
		}
		if reg.NativeID == "" {
			reg.NativeID = reg.Name
		}
		desc, _ := native.Lookup(reg.NativeID)
		if reg.NativeVersion == "" {
			reg.NativeVersion = desc.Version
		}
		if err := native.ValidateIdentity(reg.NativeID, reg.NativeVersion); err != nil {
			return err
		}
		if reg.NativeIdentity != "" && reg.NativeIdentity != desc.Identity {
			return fmt.Errorf("%w: native implementation identity changed", wasm.ErrAdmission)
		}
		reg.NativeIdentity = desc.Identity
	default:
		return fmt.Errorf("%w: unknown backend %q", wasm.ErrAdmission, reg.Backend)
	}
	return nil
}

// envelopeCallTimeoutMs is the call timeout a WASM instance of reg runs
// under, in whole milliseconds and at least one, as its input envelope states
// it so the guest can size its work to it. It rounds down, as the store does
// when it saves the timeout, so a restored registration states the same. The runtime takes the default for a
// timeout that is not positive, and so does this. A native controller gets
// zero and keeps the guest's bound that grows with its View: a unit of its
// work costs much less than in WASM, so a bound sized at WASM speed would
// refuse work it finishes in time.
func envelopeCallTimeoutMs(reg Registration) uint32 {
	if reg.Backend != BackendWASM {
		return 0
	}
	timeout := reg.Limits.CallTimeout
	if timeout <= 0 {
		timeout = wasm.DefaultLimits().CallTimeout
	}
	ms := max(int64(timeout/time.Millisecond), 1)
	return uint32(min(ms, math.MaxUint32))
}

// inputEnvelope is the configure blob of reg. The contexts' MUP output
// scope, and then the call timeout, are left out when they would take the
// blob past the instance's buffer limit, so a registration whose envelope
// fitted before those fields were sent still registers and restores. Its
// guest then works as under a host that does not send what was left out:
// without the scope it cannot leave out an uplink outside the context's
// ST2 delegation, endpoint or TEID scope, and without the timeout it keeps the work bound
// that grows with its View.
func inputEnvelope(policy *inputPolicy, reg Registration) ([]byte, error) {
	timeout := envelopeCallTimeoutMs(reg)
	config, err := policy.configure(reg.Config, timeout, true)
	if err != nil || len(config) <= envelopeBufferLimit(reg) {
		return config, err
	}
	config, err = policy.configure(reg.Config, timeout, false)
	if err != nil || len(config) <= envelopeBufferLimit(reg) {
		return config, err
	}
	return policy.configure(reg.Config, 0, false)
}

// envelopeBufferLimit is the most bytes the runtime hands the guest's
// configure, applying its default the same way.
func envelopeBufferLimit(reg Registration) int {
	if reg.Limits.MaxBufferBytes > 0 {
		return reg.Limits.MaxBufferBytes
	}
	return wasm.DefaultLimits().MaxBufferBytes
}

// One factory is used for initial registration, replacement and restart.
func (m *Manager) instantiate(ctx context.Context, reg Registration, config []byte, ops *PluginOps, cache wazero.CompilationCache) (pluginInstance, error) {
	grants, err := EncodeGrants(reg.Capabilities, reg.Families, reg.Behaviors, reg.Scope)
	if err != nil {
		return nil, err
	}
	cfg := wasm.Config{NowMonotonic: m.nowMonotonic, Name: reg.Name, Module: reg.Module, ConfigBlob: config, Grants: grants, Limits: reg.Limits, Ops: ops, Capabilities: reg.Capabilities, Logger: m.logger}
	var inst pluginInstance
	if reg.Backend == BackendNative {
		inst, err = native.Instantiate(ctx, native.Config{Config: cfg, Implementation: reg.NativeID, Version: reg.NativeVersion})
	} else {
		cfg.CompilationCache = cache
		inst, err = wasm.Instantiate(ctx, cfg)
	}
	if err != nil {
		return nil, err
	}
	if len(reg.Scope.Observe) > 0 {
		var features uint64
		if f, ok := inst.(interface{ GuestFeatures() uint64 }); ok {
			features = f.GuestFeatures()
		}
		if err := reg.Scope.CheckObservationGuest(reg.Limits, features); err != nil {
			_ = inst.Close(ctx)
			return nil, err
		}
	}
	return inst, nil
}
