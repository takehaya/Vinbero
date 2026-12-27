package wasm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"go.uber.org/zap"
)

// Limits bound what one plugin instance may consume. Zero fields take the
// defaults from DefaultLimits.
type Limits struct {
	// MaxModuleBytes caps the compiled module's source size.
	MaxModuleBytes int
	// MaxMemoryPages caps linear memory, in 64 KiB pages.
	MaxMemoryPages uint32
	// CallTimeout bounds one call into the guest: the time the guest's
	// code runs and the host works for it, but not the time a commit waits
	// for another plugin's reconcile or the host's own (PausingCommitter).
	//
	// wazero has no fuel metering: the only way to stop a running guest is
	// to cancel its context, which closes the module. wazero notices that at
	// the head of a loop. The host charges a counter at the start of every
	// function that does not start with a loop and after every call of the
	// module's own code, and checks when it runs out, and checks after every
	// call of a host function and before memory.grow, ref.func, every table
	// instruction that copies, fills, grows or initializes, and every bulk
	// memory instruction whose length is not a small constant
	// (terminationCheck), so code without loops is stopped too. A call
	// that overruns therefore costs the instance, not just the call, and
	// the plugin is re-instantiated and replayed. Budgets are per call
	// rather than per batch of work for that reason -- a long replay is
	// delivered in chunks so each chunk gets its own budget, instead of one
	// deadline that a large RIB is guaranteed to blow.
	CallTimeout time.Duration
	// MaxBufferBytes caps a single buffer handed to or returned by the
	// guest.
	MaxBufferBytes int
}

// DefaultLimits are deliberately modest: a control-plane plugin reacts to
// route events, and one that needs more than this is doing something the
// design did not anticipate, which is worth surfacing as an error rather
// than absorbing silently. The memory limit is what the MUP composition
// controller uses for about 8,192 sessions; it is a ceiling, not a
// reservation, since linear memory grows only as the guest uses it.
func DefaultLimits() Limits {
	return Limits{
		MaxModuleBytes: 16 << 20, // 16 MiB
		MaxMemoryPages: 1024,     // 64 MiB of linear memory
		CallTimeout:    2 * time.Second,
		MaxBufferBytes: 4 << 20, // 4 MiB
	}
}

// maxMemoryPages is the WebAssembly maximum of 4 GiB.
const maxMemoryPages = 65536

// withDefaults fills zero fields from DefaultLimits.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxModuleBytes <= 0 {
		l.MaxModuleBytes = d.MaxModuleBytes
	}
	if l.MaxMemoryPages == 0 {
		l.MaxMemoryPages = d.MaxMemoryPages
	}
	if l.CallTimeout <= 0 {
		l.CallTimeout = d.CallTimeout
	}
	if l.MaxBufferBytes <= 0 {
		l.MaxBufferBytes = d.MaxBufferBytes
	}
	return l
}

// Errors the admission and call paths return. They are sentinels so the
// RPC layer can map a rejected module to InvalidArgument and a runaway one
// to something an operator reads differently.
var (
	// ErrAdmission means the module was refused before it was delivered an
	// event, or refused the config it was registered with.
	ErrAdmission = errors.New("wasm: module rejected")
	// ErrCallTimeout means a call exceeded its budget; the instance is
	// gone and must be re-instantiated.
	ErrCallTimeout = errors.New("wasm: call exceeded its budget")
	// ErrClosed means the instance was closed.
	ErrClosed = errors.New("wasm: instance closed")
	// ErrFailed means an earlier call into the guest trapped or ran out of
	// time. The guest's memory is whatever the failed call left, so the
	// instance is not called again and must be re-instantiated.
	ErrFailed = errors.New("wasm: instance failed in an earlier call")
)

// HostOps is what a plugin can reach through host functions. The runtime
// itself knows nothing about routes or BPF maps: it moves bytes and
// enforces budgets, and this interface is where the capability surface
// (pkg/cplane) is plugged in.
type HostOps interface {
	// Log records a message from the plugin under its own name.
	Log(level int32, msg string)
	// ApplyBegin opens a desired-set transaction, returning its id.
	ApplyBegin(kind uint32) (uint64, error)
	// ApplyPut appends a serialized chunk to an open transaction.
	ApplyPut(generation uint64, chunk []byte) error
	// ApplyCommit reconciles what the transaction accumulated.
	ApplyCommit(generation uint64) error
	// ApplyAbort discards an open transaction.
	ApplyAbort(generation uint64)
}

// PausingCommitter is a HostOps whose commit may wait for work of other
// plugins or of the host before it applies. It calls pause before such a
// wait and the function pause returns after it, so the call budget does not
// count the wait. When that function reports that the budget ended, the
// commit applies nothing: the call is a timeout whatever it does next.
type PausingCommitter interface {
	ApplyCommitPausing(generation uint64, pause func() (resume func() bool)) error
}

// ApplyCommit commits through ops for a call running under ctx. Through a
// PausingCommitter, the time the commit waits for others is left out of the
// call's budget.
func ApplyCommit(ctx context.Context, ops HostOps, generation uint64) error {
	if pc, ok := ops.(PausingCommitter); ok {
		return pc.ApplyCommitPausing(generation, func() func() bool { return PauseBudget(ctx) })
	}
	return ops.ApplyCommit(generation)
}

// Instance is one running plugin module.
//
// It owns a wazero Runtime of its own rather than sharing one across
// plugins. Host functions are then closed over this instance's identity,
// so a plugin cannot name another plugin's owner tag in a call -- the
// identity is not a parameter it can forge, it is bound at link time.
type Instance struct {
	guestFeatures uint64

	name         string
	caps         Capabilities
	grants       []byte
	limits       Limits
	logger       *zap.Logger
	ops          HostOps
	started      time.Time
	nowMonotonic func() int64
	runtime      wazero.Runtime
	compiled     wazero.CompiledModule

	mu     sync.Mutex
	mod    api.Module
	closed bool

	// logMu guards the log rate limiter below. The guest can write from
	// any call, and calls are serialized, but the tick and the event path
	// reach this through different goroutines over an instance's life.
	logMu      sync.Mutex
	logWindow  time.Time
	logCount   int
	logDropped int
	// configuring is set while configure runs; configureReason then holds
	// the last warning or error line the guest wrote, which a refused
	// configuration is reported with.
	configuring     bool
	configureReason string
	// applyLog bounds the warnings a refused apply call writes.
	applyLog RepeatLog

	// callMu serializes every call into the guest.
	//
	// wazero's Function.Call is not goroutine-safe, and a plugin has one
	// linear memory and one allocator behind it: two concurrent calls
	// would have alloc hand out the same offset twice and let one event
	// batch overwrite another. Concurrency is real here rather than
	// theoretical -- a snapshot replay runs on the goroutine that
	// registered the plugin while live updates arrive on the BGP watch
	// goroutine -- so the lock is what makes the instance safe to share.
	callMu sync.Mutex
	// activeCall is used by WASI sleep, whose wazero hook has no context
	// parameter. It is set only during initialization or under callMu.
	activeCall context.Context
	// failure is the first error a call into the guest returned (a trap or
	// an expired budget). Once set, HandleEvents and Tick refuse with
	// ErrFailed rather than run the guest on memory the failure left
	// undefined. Written by classify, which runs during initialization or
	// under callMu, and read under callMu.
	failure error
	stderr  guestStderr

	// memoryPages and memoryMaxPages are sampled on the calling goroutine
	// after each call into the guest and read from any goroutine.
	memoryPages    atomic.Uint32
	memoryMaxPages atomic.Uint32
}

// MemoryStats describes an instance's linear memory, in 64 KiB pages.
//
// Linear memory never shrinks, so Pages is also the most this instance has
// held. A guest whose Pages reaches MaxPages has no room left to grow: its
// next allocation that needs more memory fails, which a Go guest reports as
// an out-of-memory fatal error and the host sees as a trap.
type MemoryStats struct {
	// Pages is the size of linear memory when the last call into the guest
	// returned, including a call that trapped or ran out of time.
	Pages uint32
	// MaxPages is the most the memory may grow to: the host's
	// MaxMemoryPages, or the module's own declared maximum if lower.
	MaxPages uint32
}

// MemoryStats reports the instance's linear memory as of the last call into
// the guest. It is safe to call concurrently with calls into the guest.
func (i *Instance) MemoryStats() MemoryStats {
	return MemoryStats{Pages: i.memoryPages.Load(), MaxPages: i.memoryMaxPages.Load()}
}

// sampleMemory records the guest's linear-memory size. It runs on the
// goroutine that made the call, so it never reads the memory while the
// guest may be growing it.
func (i *Instance) sampleMemory() {
	if i.mod == nil {
		return
	}
	mem := i.mod.Memory()
	if mem == nil {
		return
	}
	// Grow(0) reports the size in pages without changing it; Size() in
	// bytes overflows to zero at the 4 GiB maximum.
	pages, _ := mem.Grow(0)
	i.memoryPages.Store(pages)
	if limit, _ := mem.Definition().Max(); limit != 0 {
		i.memoryMaxPages.Store(limit)
	}
}

// Config describes one plugin to instantiate.
type Config struct {
	// NowMonotonic supplies the clock also used for on_tick. Nil uses an
	// instance-relative clock. A manager shares one epoch across restarts;
	// a harness supplies its simulated clock here.
	NowMonotonic func() int64
	// Name identifies the plugin; it appears in logs and is the identity
	// host functions are bound to.
	Name string
	// Module is the WebAssembly binary.
	Module []byte
	// ConfigBlob is the operator's configuration, passed to the guest's
	// configure export. Deployment-specific settings ride here so changing
	// them does not mean rebuilding the module.
	ConfigBlob []byte
	// Grants is the encoded PluginGrants message the guest reads through
	// vinbero.grants. It describes the registration for the plugin's
	// benefit and grants nothing by itself: Capabilities and Ops still
	// decide what the plugin can do.
	Grants []byte
	// CompilationCache is borrowed from the registration owner. It shares
	// compiled code only; admission, host bindings and guest state stay local
	// to each instance. The owner must close all instances before the cache.
	// Nil keeps compilation scoped to this instance's runtime.
	CompilationCache wazero.CompilationCache
	// Limits bound this instance. Zero fields take defaults.
	Limits Limits
	// Ops is the capability surface host functions call into.
	Ops HostOps
	// Capabilities are what this plugin was granted. Only the host
	// functions they cover are linked, so an ungranted one is not a call
	// that fails but a function the module cannot reach.
	Capabilities Capabilities
	// Logger receives the runtime's own messages and the plugin's.
	Logger *zap.Logger
}

// Merge fills this limit set's zero fields from other, so a daemon-wide
// default can stand behind a per-plugin one without either having to know
// about the other.
func (l Limits) Merge(over Limits) Limits {
	if over.MaxModuleBytes != 0 {
		l.MaxModuleBytes = over.MaxModuleBytes
	}
	if over.MaxMemoryPages != 0 {
		l.MaxMemoryPages = over.MaxMemoryPages
	}
	if over.CallTimeout != 0 {
		l.CallTimeout = over.CallTimeout
	}
	if over.MaxBufferBytes != 0 {
		l.MaxBufferBytes = over.MaxBufferBytes
	}
	return l
}

// Instantiate compiles, admits, and starts a plugin module.
//
// The order matters: the module is compiled and checked before anything of
// it runs. wazero would otherwise call a module's start function during
// instantiation, so a module could execute before it had been admitted.
func Instantiate(ctx context.Context, cfg Config) (*Instance, error) {
	if cfg.Name == "" {
		return nil, fmt.Errorf("%w: empty plugin name", ErrAdmission)
	}
	if cfg.Ops == nil {
		return nil, fmt.Errorf("wasm: instantiate %q: nil host ops", cfg.Name)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	logger = logger.With(zap.String("plugin", cfg.Name))
	limits, bounded, err := admitSource(cfg)
	if err != nil {
		return nil, err
	}
	rt := wazero.NewRuntimeWithConfig(ctx, runtimeConfig(limits, cfg.CompilationCache))

	inst := &Instance{
		name:    cfg.Name,
		caps:    cfg.Capabilities,
		grants:  append([]byte(nil), cfg.Grants...),
		limits:  limits,
		logger:  logger,
		ops:     cfg.Ops,
		started: time.Now(),
		runtime: rt,
	}
	inst.applyLog.Allow = inst.logAllowed
	inst.nowMonotonic = cfg.NowMonotonic
	if inst.nowMonotonic == nil {
		inst.nowMonotonic = func() int64 { return monotonicSince(inst.started) }
	}

	compiled, err := rt.CompileModule(ctx, bounded)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("%w: compile: %w", ErrAdmission, err)
	}
	inst.compiled = compiled

	// Link trusted WASI host code before checking imports. No guest code
	// runs here; admission compares imports with these exact signatures.
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasm: link WASI: %w", err)
	}
	if err := admit(compiled, cfg.Capabilities, rt.Module(wasi_snapshot_preview1.ModuleName)); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}
	if err := inst.linkHost(ctx); err != nil {
		_ = rt.Close(ctx)
		return nil, err
	}

	// WithStartFunctions() clears the default _start: a reactor-style
	// plugin has no main, and running one before the host is ready would
	// execute guest code outside any call budget.
	//
	// It does not cover the WebAssembly start section, which the spec has
	// the runtime invoke during instantiation itself. That is guest code
	// too, so instantiation runs under the same call budget as any other
	// call: without it a module whose start section loops forever hangs
	// registration, and the operator's RPC never returns.
	modCfg := wazero.NewModuleConfig().
		WithName(cfg.Name).
		WithStderr(&inst.stderr).
		WithStartFunctions().
		WithSysWalltime().
		WithSysNanotime().
		WithNanosleep(inst.sleep).
		WithRandSource(rand.Reader)
	// No environment, arguments, filesystem mounts or sockets; stdin is EOF
	// and stdout is discarded. A bounded stderr prefix is attached only to failed
	// WASM executions. Normal plugin logs use vinbero.log and its rate limit.
	instCtx, cancelInst := inst.callContext(ctx)
	mod, err := rt.InstantiateModule(instCtx, compiled, modCfg)
	failed := callFailed(instCtx, err)
	cancelInst()
	if failed {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("wasm: instantiate %q: %w", cfg.Name, inst.classify(instCtx, err))
	}
	inst.mod = mod
	inst.sampleMemory()

	// Language runtimes that need to initialize do it here. Go, TinyGo and
	// Rust emit a reactor initializer, and calling an exported
	// function before it has run finds uninitialized globals and traps --
	// which is exactly what a plugin author sees if the host forgets this.
	if err := inst.initialize(ctx); err != nil {
		_ = inst.Close(ctx)
		return nil, err
	}

	// The version is read after initialization, because a language runtime
	// may compute it, and before anything else, so a module built against
	// a different ABI is refused rather than left to trap on the first
	// call into a function whose signature moved.
	if err := inst.checkABIVersion(ctx); err != nil {
		_ = inst.Close(ctx)
		return nil, err
	}

	if err := inst.configure(ctx, cfg.ConfigBlob); err != nil {
		_ = inst.Close(ctx)
		return nil, err
	}
	logger.Info("control-plane plugin instantiated",
		zap.Int("module_bytes", len(cfg.Module)),
		zap.Int("config_bytes", len(cfg.ConfigBlob)),
		zap.Strings("capabilities", cfg.Capabilities.Names()))
	return inst, nil
}

// Compile compiles cfg.Module into cfg.CompilationCache as Instantiate
// would, and runs nothing of it. An Instantiate with the same cache and
// limits then finds the code compiled. It is how a caller keeps a compile,
// which no limit bounds in time or memory, out of a lock it holds while it
// instantiates.
func Compile(ctx context.Context, cfg Config) error {
	if cfg.CompilationCache == nil {
		return errors.New("wasm: compile needs a compilation cache to keep the code in")
	}
	limits, bounded, err := admitSource(cfg)
	if err != nil {
		return err
	}
	rt := wazero.NewRuntimeWithConfig(ctx, runtimeConfig(limits, cfg.CompilationCache))
	// Closing the runtime leaves the compiled code in the cache: only
	// closing the compiled module or the cache removes it.
	defer func() { _ = rt.Close(ctx) }()
	if _, err := rt.CompileModule(ctx, bounded); err != nil {
		return fmt.Errorf("%w: compile: %w", ErrAdmission, err)
	}
	return nil
}

// admitSource checks what a module is before anything compiles it and
// returns the limits it runs under and the bounded module that compiles.
func admitSource(cfg Config) (Limits, []byte, error) {
	limits := cfg.Limits.withDefaults()
	if len(cfg.Module) == 0 {
		return limits, nil, fmt.Errorf("%w: empty module", ErrAdmission)
	}
	// WebAssembly memory is at most 65,536 pages (4 GiB); wazero panics on
	// a larger limit, so a misconfigured one is refused here instead.
	if limits.MaxMemoryPages > maxMemoryPages {
		return limits, nil, fmt.Errorf("%w: memory limit %d pages exceeds %d", ErrAdmission, limits.MaxMemoryPages, maxMemoryPages)
	}
	if len(cfg.Module) > limits.MaxModuleBytes {
		return limits, nil, fmt.Errorf("%w: module is %d bytes, limit %d",
			ErrAdmission, len(cfg.Module), limits.MaxModuleBytes)
	}
	// wazero allocates what a module declares, such as the size of its
	// tables, before anything else limits it, so the declarations are
	// checked and bounded first and the bounded module is what compiles.
	bounded, err := boundModule(cfg.Module)
	if err != nil {
		return limits, nil, err
	}
	return limits, bounded, nil
}

// runtimeConfig is the runtime a module of these limits compiles and runs
// in. Compile and Instantiate share it, so code one compiles into a cache is
// code the other may run.
//
// The bounded module's code is not at the offsets a DWARF section of the
// original describes. DWARF would name the wrong source lines in a trap's
// stack trace, so it is not used.
func runtimeConfig(limits Limits, cache wazero.CompilationCache) wazero.RuntimeConfig {
	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(limits.MaxMemoryPages).
		WithCloseOnContextDone(true).
		WithDebugInfoEnabled(false)
	if cache != nil {
		rtCfg = rtCfg.WithCompilationCache(cache)
	}
	return rtCfg
}

// Name is the plugin's identity.
func (i *Instance) Name() string { return i.name }

// Capabilities are what this plugin was granted.
func (i *Instance) Capabilities() Capabilities { return i.caps }

// Close tears the instance and its runtime down. Safe to call twice.
func (i *Instance) Close(ctx context.Context) error {
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		return nil
	}
	i.closed = true
	i.mu.Unlock()
	return i.runtime.Close(ctx)
}

// initialize runs the guest's reactor initializer, if it has one.
//
// A module without it is fine: a hand-written module with no runtime to
// set up has nothing to do here.
func (i *Instance) initialize(ctx context.Context) error {
	fn := i.mod.ExportedFunction(ExportInitialize)
	if fn == nil {
		return nil
	}
	callCtx, cancel := i.callContext(ctx)
	defer cancel()
	if _, err := fn.Call(callCtx); callFailed(callCtx, err) {
		return fmt.Errorf("wasm: %s: %w", ExportInitialize, i.classify(callCtx, err))
	}
	return nil
}

// GuestFeatures reports what this instance can receive.
func (i *Instance) GuestFeatures() uint64 { return i.guestFeatures }

// checkABIVersion refuses a module built against an ABI this host does not
// implement.
func (i *Instance) checkABIVersion(ctx context.Context) error {
	fn := i.mod.ExportedFunction(ExportABIVersion)
	if fn == nil {
		return fmt.Errorf("%w: module exports no %q", ErrAdmission, ExportABIVersion)
	}
	callCtx, cancel := i.callContext(ctx)
	defer cancel()
	res, err := fn.Call(callCtx)
	if callFailed(callCtx, err) {
		return fmt.Errorf("%w: %s: %w", ErrAdmission, ExportABIVersion, i.classify(callCtx, err))
	}
	if len(res) == 0 {
		return fmt.Errorf("%w: %s returned nothing", ErrAdmission, ExportABIVersion)
	}
	if got := int32(res[0]); got != ABIVersion {
		return fmt.Errorf("%w: module declares ABI version %d, this daemon implements %d",
			ErrAdmission, got, ABIVersion)
	}
	if features := i.mod.ExportedFunction(ExportGuestFeatures); features != nil {
		bits, err := features.Call(callCtx)
		if callFailed(callCtx, err) {
			return fmt.Errorf("%w: %s: %w", ErrAdmission, ExportGuestFeatures, i.classify(callCtx, err))
		}
		i.guestFeatures = bits[0]
	}
	return nil
}

// configure hands the operator's config blob to the guest before any event
// is delivered. A guest without the export is accepted: a plugin that
// needs no configuration should not have to carry an empty function.
func (i *Instance) configure(ctx context.Context, blob []byte) error {
	fn := i.mod.ExportedFunction(ExportConfigure)
	if fn == nil {
		if len(blob) > 0 {
			return fmt.Errorf("%w: config supplied but the module exports no %s",
				ErrAdmission, ExportConfigure)
		}
		return nil
	}
	if len(blob) > i.limits.MaxBufferBytes {
		return fmt.Errorf("%w: config is %d bytes, limit %d", ErrAdmission, len(blob), i.limits.MaxBufferBytes)
	}
	var reason string
	rc, err := i.callWithBuffer(ctx, fn, blob, &reason)
	if err != nil {
		if reason != "" {
			return fmt.Errorf("wasm: %s: %w (the plugin last logged: %s)", ExportConfigure, err, reason)
		}
		return fmt.Errorf("wasm: %s: %w", ExportConfigure, err)
	}
	if rc == 0 {
		return nil
	}
	if reason == "" {
		return fmt.Errorf("%w: %s rejected the config (status %d)", ErrAdmission, ExportConfigure, int32(rc))
	}
	return fmt.Errorf("%w: %s rejected the config (status %d): %s", ErrAdmission, ExportConfigure, int32(rc), reason)
}

// watchConfigureReason starts or stops keeping the guest's last warning or
// error line, and returns the line kept so far.
func (i *Instance) watchConfigureReason(on bool) string {
	i.logMu.Lock()
	defer i.logMu.Unlock()
	reason := i.configureReason
	i.configuring, i.configureReason = on, ""
	return reason
}

// HandleEvents delivers a serialized event batch and returns the guest's
// serialized status, which is nil when the guest reported nothing.
func (i *Instance) HandleEvents(ctx context.Context, batch []byte) ([]byte, error) {
	i.callMu.Lock()
	defer i.callMu.Unlock()
	if err := i.refuseAfterFailure(ExportHandleEvents); err != nil {
		return nil, err
	}
	fn := i.mod.ExportedFunction(ExportHandleEvents)
	if fn == nil {
		return nil, fmt.Errorf("wasm: module exports no %s", ExportHandleEvents)
	}
	packed, err := i.callWithBuffer(ctx, fn, batch, nil)
	if err != nil {
		return nil, fmt.Errorf("wasm: %s: %w", ExportHandleEvents, err)
	}
	ptr, length := unpackPtrLen(packed)
	if length == 0 {
		return nil, nil
	}
	if int(length) > i.limits.MaxBufferBytes {
		// Give the region back even though the call failed: a plugin that
		// keeps returning an oversized status would otherwise leak its own
		// linear memory once per batch until its allocator gives up.
		i.freeGuest(ctx, ptr, length)
		return nil, fmt.Errorf("wasm: %s returned %d bytes, limit %d",
			ExportHandleEvents, length, i.limits.MaxBufferBytes)
	}
	out, ok := i.mod.Memory().Read(ptr, length)
	if !ok {
		return nil, fmt.Errorf("wasm: %s returned an out-of-range buffer (ptr=%d len=%d)",
			ExportHandleEvents, ptr, length)
	}
	// Copy before the guest may reuse or grow the region: a Go slice into
	// linear memory stops being valid the moment the guest allocates.
	status := append([]byte(nil), out...)
	i.freeGuest(ctx, ptr, length)
	return status, nil
}

// Tick invokes the periodic callback with a monotonic timestamp. A module
// without the export is a no-op, so a purely event-driven plugin need not
// define one.
func (i *Instance) Tick(ctx context.Context, nowNs int64) error {
	i.callMu.Lock()
	defer i.callMu.Unlock()
	if err := i.refuseAfterFailure(ExportOnTick); err != nil {
		return err
	}
	fn := i.mod.ExportedFunction(ExportOnTick)
	if fn == nil {
		return nil
	}
	callCtx, cancel := i.callContext(ctx)
	defer cancel()
	if _, err := fn.Call(callCtx, uint64(nowNs)); callFailed(callCtx, err) {
		return fmt.Errorf("wasm: %s: %w", ExportOnTick, i.classify(callCtx, err))
	}
	return nil
}

// refuseAfterFailure refuses a call into a guest an earlier call left
// failed. The caller holds callMu.
func (i *Instance) refuseAfterFailure(export string) error {
	if i.failure == nil {
		return nil
	}
	return fmt.Errorf("wasm: %s: %w: %w", export, ErrFailed, i.failure)
}

// callWithBuffer copies buf into guest memory, calls fn(ptr, len), and
// frees the region afterwards. For configure, capture only what fn logs:
// alloc and free can each log unrelated warnings of their own.
//
// The guest allocates and the host writes: the alternative, letting the
// host pick an address, would mean the host deciding what is free inside
// an allocator it does not own.
func (i *Instance) callWithBuffer(ctx context.Context, fn api.Function, buf []byte, configureReason *string) (uint64, error) {
	if len(buf) > i.limits.MaxBufferBytes {
		return 0, fmt.Errorf("buffer is %d bytes, limit %d", len(buf), i.limits.MaxBufferBytes)
	}
	callCtx, cancel := i.callContext(ctx)
	defer cancel()

	var ptr uint32
	if len(buf) > 0 {
		allocFn := i.mod.ExportedFunction(ExportAlloc)
		if allocFn == nil {
			return 0, fmt.Errorf("module exports no %s", ExportAlloc)
		}
		res, err := allocFn.Call(callCtx, uint64(len(buf)))
		if callFailed(callCtx, err) {
			return 0, fmt.Errorf("alloc: %w", i.classify(callCtx, err))
		}
		if len(res) == 0 || res[0] == 0 {
			return 0, errors.New("alloc returned a null pointer")
		}
		ptr = uint32(res[0])
		if !i.mod.Memory().Write(ptr, buf) {
			return 0, fmt.Errorf("writing %d bytes at %d is out of range", len(buf), ptr)
		}
		defer i.freeGuest(ctx, ptr, uint32(len(buf)))
	}

	i.stderr.reset()
	if configureReason != nil {
		i.watchConfigureReason(true)
	}
	res, err := fn.Call(callCtx, uint64(ptr), uint64(len(buf)))
	if configureReason != nil {
		*configureReason = i.watchConfigureReason(false)
	}
	if callFailed(callCtx, err) {
		return 0, i.classify(callCtx, err)
	}
	if len(res) == 0 {
		return 0, nil
	}
	return res[0], nil
}

// freeGuest returns a region to the guest allocator, best effort: the call
// is already over, so a failing free is logged rather than returned. Like
// any failed call it leaves the instance failed, and the next call is
// refused with an error that names the free. After a call that failed, the
// guest is not called at all: its allocator is in whatever state the trap
// left it. The log is a warning, written at most once per instance, since
// it says why the plugin stops.
func (i *Instance) freeGuest(ctx context.Context, ptr, length uint32) {
	if ptr == 0 || length == 0 || i.failure != nil {
		return
	}
	freeFn := i.mod.ExportedFunction(ExportFree)
	if freeFn == nil {
		return
	}
	callCtx, cancel := i.callContext(ctx)
	defer cancel()
	_, err := freeFn.Call(callCtx, uint64(ptr), uint64(length))
	if !callFailed(callCtx, err) {
		return
	}
	if err == nil {
		err = callCtx.Err()
	}
	i.logger.Warn("plugin free failed", zap.Error(i.classify(callCtx, fmt.Errorf("%s: %w", ExportFree, err))))
}

// callContext applies the per-call budget. Cancelling it closes the
// module, which is why a timeout is reported as an instance-level failure.
func (i *Instance) callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	i.stderr.reset()
	callCtx, cancel := NewCallBudget(ctx, i.limits.CallTimeout)
	previous := i.activeCall
	i.activeCall = callCtx
	return callCtx, func() {
		cancel()
		i.activeCall = previous
		i.sampleMemory()
	}
}

// sleep keeps a WASI poll inside the current call budget. time.Sleep alone
// would let a guest block the host beyond cancellation while in host code.
func (i *Instance) sleep(ns int64) {
	timer := time.NewTimer(time.Duration(ns))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-i.activeCall.Done():
	}
}

// callFailed reports whether a call into the guest failed: it returned an
// error, or it returned after its budget ran out. wazero closes the module
// when the budget ends, on a goroutine of its own, so a guest that returns
// just then can return normally from a call that was already over; that
// call is a timeout too, and classify reports it as one.
func callFailed(callCtx context.Context, err error) bool {
	return err != nil || callCtx.Err() != nil
}

// classify turns a wazero error into ErrCallTimeout when the deadline is
// what stopped it, so the caller can tell "this plugin is too slow" from
// "this plugin trapped".
//
// Every error it classifies came out of the guest, so it also marks the
// instance failed: a trap can stop the guest in the middle of its allocator
// or of a host call, and nothing it holds can be trusted afterwards.
func (i *Instance) classify(callCtx context.Context, err error) error {
	if err == nil {
		err = callCtx.Err()
	}
	err = i.stderr.annotate(err)
	if callCtx.Err() != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%w after %s: %w", ErrCallTimeout, i.limits.CallTimeout, err)
	}
	if i.failure == nil {
		i.failure = err
	}
	return err
}
