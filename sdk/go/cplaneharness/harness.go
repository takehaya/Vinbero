// Package cplaneharness runs a control-plane plugin without a daemon.
//
// A plugin author otherwise has to deploy into a live vinberod with BGP
// peers to find out whether their module works at all, and the failures
// that matter most -- a runtime that traps before it is initialized, a
// declaration the host refuses, a module that dies on one poisoned event
// -- are exactly the ones that are painful to reproduce that way.
//
// So this drives the same runtime the daemon uses, with a recording stand
// -in for the capability surface. What a plugin declares comes back as
// ordinary Go values to assert on, and the sequences a plugin has to
// survive in production (a replay, a restart, a refused commit) are
// methods here rather than situations to engineer.
package cplaneharness

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// Declaration is one desired set a plugin committed. Which field is
// populated follows from Kind.
type Declaration struct {
	// Kind says which set was declared.
	Kind v1.PluginApplyKind
	// Entries are the headend entries the plugin asked for, in the order
	// it declared them.
	Entries      []*v1.PluginHeadendEntry
	Publications []*v1.PluginPublication
	SRPolicies   []*v1.PluginSrPolicyCandidate
	MapEntries   []*v1.PluginMapEntry
	// Routes are the routes it asked to have originated.
	Routes []*v1.PluginAdvertisedRoute
	// LocalSIDs are the SIDs it asked the host to allocate.
	LocalSIDs []*v1.PluginLocalSid
}

// Harness runs one plugin instance.
type Harness struct {
	tb     testing.TB
	module []byte
	config []byte
	limits wasm.Limits
	caps   wasm.Capabilities
	grants []byte
	// cache shares the compiled module between the instances of one
	// harness, as the daemon does between those of one registration.
	cache wazero.CompilationCache
	now   atomic.Int64

	mu sync.Mutex
	// inst is replaced by Restart, so a test can check that a plugin
	// converges after losing its memory.
	inst *wasm.Instance
	ops  *recorder
	seq  uint64
	self map[string]*v1.PluginObservation
}

// QueryFunc supplies test data after the harness has checked the grant.
// For an active policy, set Lists in candidate order and Segments to the
// first installed list, as the daemon does for older guests.
type QueryFunc func(context.Context, *v1.PluginQuery, int) (*v1.PluginQueryResult, int64)

// Options configure a harness.
type Options struct {
	Query QueryFunc
	// Config is the operator config blob handed to the plugin.
	Config []byte
	// Limits bound the instance; zero fields take the runtime's defaults.
	Limits wasm.Limits
	// DenyCommits makes every commit fail as though another owner held a
	// declared key, so a test can check what the plugin does when the host
	// refuses it.
	DenyCommits bool
	// Capabilities defaults to headend, advertise and local_sid. Name
	// map, sr_policy or publish explicitly to test those declarations. Use the same
	// capability list and scope that the operator will grant.
	Capabilities []string
	// Scope is where those capabilities may be exercised, as the
	// registration will state it. It is given in the operator-facing form
	// -- the same strings the CLI and the wire carry -- and parsed through
	// ParseScope, so a scope the daemon would refuse (a 4-in-6 prefix, a
	// slot outside the plugin range) is refused here too. Taking a raw
	// cplane.Scope would let a plugin pass conformance under a scope that
	// cannot be registered, which is the divergence this harness exists to
	// close.
	//
	// The zero value skips the check rather than denying everything, which
	// is the one place this harness is deliberately more forgiving than
	// the daemon: the scope is the operator's decision and a plugin author
	// writing a module does not always know it yet. A daemon registration
	// with no scope refuses shared writes, so a plugin that is meant
	// to write anything should be exercised here with the scope it will be
	// given.
	//
	// The parts that need a running daemon -- whether a locator actually
	// contains a prefix, whether a VRF has a binding -- stay the daemon's
	// either way.
	Scope cplane.ScopeSpec
	// Behaviors are the endpoint behavior codepoints the registration
	// claims, and Families the BGP families it subscribes to (empty means
	// every family). A family the daemon negotiates with peers but never
	// delivers to a plugin (ipv4_unicast) fails the test, as the daemon
	// refuses the registration. Any other name is taken as written: an opaque
	// family is defined by the daemon's configuration, which the harness does
	// not have. The harness delivers whatever events a test gives it;
	// these shape the grants the plugin reads, together with Capabilities
	// and Scope. When Scope is given, Behaviors also bound what the plugin
	// may advertise, as they do in the daemon: a claimed codepoint or the
	// family default.
	Behaviors []uint16
	Families  []string
}

// New starts a plugin from a compiled module. It fails the test if the
// module does not pass admission, which is the check most plugin bugs show
// up in first.
func New(tb testing.TB, module []byte, opts Options) *Harness {
	tb.Helper()
	caps, err := capabilitiesFor(opts.Capabilities)
	if err != nil {
		tb.Fatalf("capabilities: %v", err)
	}
	scope, err := cplane.ParseScope(opts.Scope)
	if err != nil {
		tb.Fatalf("scope: %v", err)
	}
	// The scope must cover the capabilities, the same check the daemon's
	// Register makes: a plugin whose non-empty scope names nothing a granted
	// capability can act on would start here but be refused in production. The
	// check itself exempts the empty scope (the startable deny-all case), so
	// this is unconditional.
	if err := cplane.ScopeCoversCapabilities(caps, scope); err != nil {
		tb.Fatalf("scope does not cover the capabilities: %v", err)
	}
	families := make([]bgp.Family, 0, len(opts.Families))
	for _, f := range opts.Families {
		if err := bgp.CheckDeliverableFamily(bgp.Family(f)); errors.Is(err, bgp.ErrFamilyNotDelivered) {
			tb.Fatalf("families: %v", err)
		}
		families = append(families, bgp.Family(f))
	}
	grants, err := cplane.EncodeGrants(caps, families, opts.Behaviors, scope)
	if err != nil {
		tb.Fatalf("grants: %v", err)
	}
	h := &Harness{tb: tb, module: module, config: opts.Config, limits: opts.Limits, caps: caps, grants: grants,
		cache: wazero.NewCompilationCache()}
	// Registered before any instance's cleanup, so it runs after them all.
	tb.Cleanup(func() { _ = h.cache.Close(context.Background()) })
	// The recorder is given the same capabilities as the instance, because
	// the daemon checks the declaration kind against them when a
	// transaction is opened. Without that here, a plugin granted only
	// advertise could open a headend transaction, pass conformance, and
	// be refused in production.
	h.ops = &recorder{query: opts.Query, denyCommits: opts.DenyCommits, caps: caps, scope: scope,
		behaviors: append([]uint16(nil), opts.Behaviors...)}
	h.inst = h.instantiate()
	h.self = make(map[string]*v1.PluginObservation)
	if h.limits.MaxBufferBytes <= 0 {
		h.limits.MaxBufferBytes = wasm.DefaultLimits().MaxBufferBytes
	}
	// A plugin may declare local SIDs from configure. Answer those before
	// the test does anything else, as the daemon does once the plugin is
	// live.
	if err := h.flushAllocated(); err != nil {
		tb.Fatalf("plugin declared local SIDs during configure: %v", err)
	}
	h.replaySelf()
	return h
}

func (h *Harness) instantiate() *wasm.Instance {
	h.tb.Helper()
	inst, err := wasm.Instantiate(context.Background(), wasm.Config{
		NowMonotonic: h.now.Load,
		Name:         "harness",
		Capabilities: h.caps,
		Module:       h.module,
		// The config goes back in: the daemon re-instantiates with it too,
		// and a harness that dropped it would model a restart the daemon
		// never performs -- a plugin coming back on defaults, or refusing
		// an empty blob it never received the first time.
		ConfigBlob: h.config,
		Grants:     h.grants,
		Limits:     h.limits,
		Ops:        h.ops,
		// Compiled once: a restart starts a new instance of the same code.
		CompilationCache: h.cache,
		Logger:           zap.NewNop(),
	})
	if err != nil {
		h.tb.Fatalf("plugin was refused: %v", err)
	}
	h.tb.Cleanup(func() { _ = inst.Close(context.Background()) })
	if err := h.ops.scope.CheckObservationGuest(h.limits, inst.GuestFeatures()); err != nil {
		h.tb.Fatalf("plugin was refused: %v", err)
	}
	return inst
}

// Observe injects a self update and retains the latest values for Restart.
// As in the daemon, a guest without the feature receives nothing.
func (h *Harness) Observe(o *v1.PluginObservation) error {
	h.tb.Helper()
	if o.GetTopic() != "self" || o.Key == "" {
		return fmt.Errorf("expected self observation with a key")
	}
	o = proto.Clone(o).(*v1.PluginObservation)
	ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION, Observation: o}
	if cplane.FitSelfEvent(ev, h.limits.MaxBufferBytes) == 0 {
		return nil
	}
	h.mu.Lock()
	if o.Removed {
		delete(h.self, o.Key)
	} else {
		h.self[o.Key] = o
	}
	enabled := h.observesSelfLocked()
	h.mu.Unlock()
	if !enabled {
		return nil
	}
	_, err := h.Deliver(ev)
	return err
}

func selfMarker(kind v1.PluginEventKind) *v1.PluginEvent {
	return &v1.PluginEvent{Kind: kind, ReplaySource: "self", Observation: &v1.PluginObservation{Topic: "self"}}
}

func (h *Harness) observesSelfLocked() bool {
	start := selfMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY)
	return h.inst.GuestFeatures()&wasm.FeatureObservation != 0 && cplane.FitSelfEvent(start, h.limits.MaxBufferBytes) != 0
}

func (h *Harness) replaySelf() {
	h.mu.Lock()
	if !h.observesSelfLocked() {
		h.mu.Unlock()
		return
	}
	events := []*v1.PluginEvent{selfMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY)}
	for _, o := range h.self {
		events = append(events, &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION, Observation: o})
	}
	h.mu.Unlock()
	for _, e := range append(events, selfMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY)) {
		if _, err := h.Deliver(e); err != nil {
			h.tb.Fatalf("self replay: %v", err)
		}
	}
}

// Deliver hands the plugin a batch of events and returns what it reported.
func (h *Harness) Deliver(events ...*v1.PluginEvent) (*v1.PluginEventStatus, error) {
	h.tb.Helper()
	h.mu.Lock()
	for _, ev := range events {
		if ev.GetSequence() == 0 {
			h.seq++
			ev.Sequence = h.seq
		}
	}
	inst := h.inst
	h.mu.Unlock()

	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
	if err != nil {
		return nil, fmt.Errorf("encode batch: %w", err)
	}
	out, err := inst.HandleEvents(context.Background(), raw)
	if err != nil {
		return nil, err
	}
	if err := h.flushAllocated(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return &v1.PluginEventStatus{}, nil
	}
	var status v1.PluginEventStatus
	if err := proto.Unmarshal(out, &status); err != nil {
		return nil, fmt.Errorf("plugin returned an undecodable status: %w", err)
	}
	return &status, nil
}

// flushAllocated delivers the addresses the host chose for local SIDs the
// plugin declared, as an event, which is how the daemon answers too.
func (h *Harness) flushAllocated() error {
	for {
		allocated := h.ops.takeAllocated()
		if len(allocated) == 0 {
			return nil
		}
		events := make([]*v1.PluginEvent, 0, len(allocated))
		for _, a := range allocated {
			h.mu.Lock()
			h.seq++
			seq := h.seq
			inst := h.inst
			h.mu.Unlock()
			events = append(events, &v1.PluginEvent{
				Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID,
				Sequence: seq,
				LocalSid: a,
			})
			_ = inst
		}
		raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
		if err != nil {
			return fmt.Errorf("encode local-SID batch: %w", err)
		}
		h.mu.Lock()
		inst := h.inst
		h.mu.Unlock()
		if _, err := inst.HandleEvents(context.Background(), raw); err != nil {
			return fmt.Errorf("delivering local-SID answers: %w", err)
		}
	}
}

// Route is shorthand for delivering one route event.
func (h *Harness) Route(route *v1.PluginRoute) (*v1.PluginEventStatus, error) {
	return h.Deliver(&v1.PluginEvent{
		Kind:  v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Route: route,
	})
}

// Tick invokes the plugin's periodic callback.
func (h *Harness) Tick(elapsed time.Duration) error {
	h.now.Store(int64(elapsed))
	h.mu.Lock()
	inst := h.inst
	h.mu.Unlock()
	if err := inst.Tick(context.Background(), int64(elapsed)); err != nil {
		return err
	}
	return h.flushAllocated()
}

// SetDenyCommits changes the simulated refusal without replacing the instance,
// so a test can verify recovery when a transient conflict disappears.
func (h *Harness) SetDenyCommits(deny bool) {
	h.ops.mu.Lock()
	defer h.ops.mu.Unlock()
	h.ops.denyCommits = deny
}

// Restart replaces the instance with a fresh one, as the daemon does after
// a plugin traps or overruns its budget.
//
// It is the sequence worth testing most: the new instance has no memory of
// anything, so whatever the plugin declares afterwards has to come from
// the events it is replayed. A plugin that quietly depends on state from
// before the restart passes every other test and fails here.
func (h *Harness) Restart() {
	h.tb.Helper()
	h.mu.Lock()
	old := h.inst
	h.mu.Unlock()

	// The addresses it holds survive the restart; being told about them
	// does not, which is what the daemon does when it replaces an
	// instance.
	h.ops.beginInstance()

	inst := h.instantiate()
	_ = old.Close(context.Background())

	h.mu.Lock()
	h.inst = inst
	h.mu.Unlock()
	if err := h.flushAllocated(); err != nil {
		h.tb.Fatalf("plugin declared local SIDs during configure: %v", err)
	}
	h.replaySelf()
}

// Reconfigure replaces the instance with new configuration while retaining its
// owner state and grants, as a same-name module upgrade does.
func (h *Harness) Reconfigure(config []byte) {
	h.config = append([]byte(nil), config...)
	h.Restart()
}

// Declarations returns every set the plugin has committed, oldest first.
func (h *Harness) Declarations() []Declaration {
	return h.ops.declarations()
}

// LastDeclaration returns the most recent committed set, and whether there
// was one.
func (h *Harness) LastDeclaration() (Declaration, bool) {
	all := h.ops.declarations()
	if len(all) == 0 {
		return Declaration{}, false
	}
	return all[len(all)-1], true
}

// MemoryStats reports the running instance's linear memory, in 64 KiB
// pages, as of its last call. Linear memory never shrinks, so Pages is the
// instance's high-water mark; a plugin that holds more state as routes
// arrive can be checked against the limit it will run under. Restart
// starts a new instance, whose figure starts again from its initial size.
func (h *Harness) MemoryStats() wasm.MemoryStats {
	h.mu.Lock()
	inst := h.inst
	h.mu.Unlock()
	return inst.MemoryStats()
}

// Logs returns the lines the plugin wrote through the log host function.
func (h *Harness) Logs() []string { return h.ops.logLines() }

// Aborted is how many transactions the plugin opened and then abandoned.
// A plugin that aborts when the host refuses a chunk is behaving well; one
// that leaves transactions open is leaking them.
func (h *Harness) Aborted() int { return h.ops.abortCount() }

// Keep the original defaults so existing scopes still cover them.
func capabilitiesFor(names []string) (wasm.Capabilities, error) {
	if len(names) == 0 {
		return wasm.ParseCapabilities([]string{
			string(wasm.CapHeadend), string(wasm.CapAdvertise), string(wasm.CapLocalSID),
		})
	}
	return wasm.ParseCapabilities(names)
}

// recorder stands in for the daemon's capability surface, keeping what the
// plugin asked for instead of applying it.
func (r *recorder) Query(ctx context.Context, data []byte, limit int) ([]byte, int64) {
	return r.scope.RunQuery(ctx, data, limit, r.query)
}

type recorder struct {
	query       QueryFunc
	denyCommits bool

	mu        sync.Mutex
	logs      []string
	open      map[uint64]*v1.PluginApplyChunk
	openKinds map[uint64]v1.PluginApplyKind
	committed []Declaration
	aborts    int
	nextGen   uint64
	// allocated holds the local-SID answers a commit produced, waiting to
	// be handed to the plugin.
	allocated []*v1.PluginLocalSidAllocated
	// sidByName is the address each declared name holds, so a name keeps
	// the address it was given. The daemon answers a redeclaration with the
	// address it already allocated; a harness that handed out a new one
	// every time would let a plugin pass here and then, against the real
	// daemon, advertise an address that had moved under it.
	sidByName map[string]string
	// sidDeclarations tracks the locator associated with each live address.
	// Moving a name to another locator requires a new allocation, as on the host.
	sidDeclarations map[string]*v1.PluginLocalSid
	// nextSIDs indexes the current NEXT declarations by advertised address.
	nextSIDs map[string]bool
	// notifiedSIDs is which allocations the running instance has been told
	// about. The addresses outlive an instance; being told does not. The
	// daemon resets this when it replaces an instance, so a harness that
	// carried it over would let a plugin that cannot re-advertise after a
	// restart pass -- which is the failure this harness exists to catch.
	notifiedSIDs map[string]struct{}
	nextSID      int
	caps         wasm.Capabilities
	scope        cplane.Scope
	behaviors    []uint16
}

// beginInstance puts the recorder back into the state a fresh instance
// starts from, matching the daemon.
func (r *recorder) beginInstance() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.notifiedSIDs = nil
}

func (r *recorder) Log(level int32, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logs = append(r.logs, fmt.Sprintf("%d: %s", level, msg))
}

func (r *recorder) ApplyBegin(kind uint32) (uint64, error) {
	applyKind := v1.PluginApplyKind(kind)
	// One apply_begin serves every kind, so the capability that covers the
	// kind is checked here -- exactly as the daemon does, or a plugin
	// declaring something it was not granted passes conformance and is
	// refused in production.
	switch applyKind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_MAP:
		if !r.caps.Has(wasm.CapMap) {
			return 0, fmt.Errorf("apply begin: missing map capability")
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH:
		if !r.caps.Has(wasm.CapPublish) {
			return 0, fmt.Errorf("apply begin: missing publish capability")
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_SR_POLICY:
		if !r.caps.Has(wasm.CapSRPolicy) {
			return 0, fmt.Errorf("apply begin: missing sr_policy capability")
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6:
		if !r.caps.Has(wasm.CapHeadend) {
			return 0, fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapHeadend)
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		if !r.caps.Has(wasm.CapAdvertise) {
			return 0, fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapAdvertise)
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		if !r.caps.Has(wasm.CapLocalSID) {
			return 0, fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapLocalSID)
		}
	default:
		return 0, fmt.Errorf("unknown apply kind %d", kind)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.open == nil {
		r.open = map[uint64]*v1.PluginApplyChunk{}
		r.openKinds = map[uint64]v1.PluginApplyKind{}
	}
	r.nextGen++
	r.open[r.nextGen] = &v1.PluginApplyChunk{}
	r.openKinds[r.nextGen] = applyKind
	return r.nextGen, nil
}

// A refused chunk must not turn a replacement into a partial set.
func (r *recorder) RefusePut(generation uint64, _ string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if kind := r.openKinds[generation]; kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_MAP || kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_SR_POLICY || kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH {
		delete(r.open, generation)
		delete(r.openKinds, generation)
	}
}

func (r *recorder) ApplyPut(generation uint64, chunk []byte) (err error) {
	defer func() {
		if err != nil {
			r.RefusePut(generation, err.Error())
		}
	}()
	var msg v1.PluginApplyChunk
	if err := proto.Unmarshal(chunk, &msg); err != nil {
		return fmt.Errorf("undecodable chunk: %w", err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	acc, ok := r.open[generation]
	if !ok {
		return fmt.Errorf("no open transaction %d", generation)
	}
	// The daemon's own checks, not a second copy of them. What a plugin
	// declares is refused here for the same reasons and with the same
	// words it would be refused in production -- a missing next hop, a
	// mode with nothing behind it, a prefix in the wrong family. A harness
	// more forgiving than the daemon passes plugins that then go silent,
	// which is the one thing it exists to prevent.
	kind := r.openKinds[generation]
	validate := cplane.ValidateChunk
	if !r.scope.Empty() {
		validate = func(k v1.PluginApplyKind, m *v1.PluginApplyChunk) error {
			if err := cplane.ValidateChunkInScope(k, m, r.scope); err != nil {
				return err
			}
			return r.checkClaimedBehaviors(m)
		}
	}
	if err := validate(kind, &msg); err != nil {
		return err
	}
	acc.MapEntries = append(acc.MapEntries, msg.MapEntries...)
	acc.Publications = append(acc.Publications, msg.Publications...)
	acc.SrPolicies = append(acc.SrPolicies, msg.SrPolicies...)
	acc.HeadendEntries = append(acc.HeadendEntries, msg.GetHeadendEntries()...)
	acc.AdvertisedRoutes = append(acc.AdvertisedRoutes, msg.GetAdvertisedRoutes()...)
	acc.LocalSids = append(acc.LocalSids, msg.GetLocalSids()...)
	return nil
}

// checkClaimedBehaviors is the daemon's check that each advertised route
// carries a behavior the registration claimed or its family default.
func (r *recorder) checkClaimedBehaviors(m *v1.PluginApplyChunk) error {
	for _, raw := range m.GetAdvertisedRoutes() {
		route, err := cplane.DecodeAdvertisedRoute(raw)
		if err != nil {
			return err
		}
		check := cplane.CheckAdvertisedBehavior
		if sid, err := netip.ParseAddr(route.SRv6SID); err == nil && r.nextSIDs[sid.String()] {
			check = cplane.CheckNextSIDBehavior
		}
		if err := check(route, r.behaviors); err != nil {
			return err
		}
	}
	return nil
}

func (r *recorder) ApplyCommit(generation uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	acc, ok := r.open[generation]
	if !ok {
		return fmt.Errorf("no open transaction %d", generation)
	}
	delete(r.open, generation)
	kind := r.openKinds[generation]
	delete(r.openKinds, generation)
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH || kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_MAP || kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_SR_POLICY {
		if err := cplane.ValidateChunk(kind, acc); err != nil {
			return err
		}
	}
	if r.denyCommits {
		return deniedError{}
	}
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
		if err := validateHarnessLocalSIDs(acc.GetLocalSids()); err != nil {
			return err
		}
	}
	decl := Declaration{
		Kind:         kind,
		Publications: acc.Publications,
		SRPolicies:   acc.SrPolicies,
		Entries:      acc.GetHeadendEntries(),
		Routes:       acc.GetAdvertisedRoutes(),
		LocalSIDs:    acc.GetLocalSids(),
		MapEntries:   acc.MapEntries,
	}
	r.committed = append(r.committed, decl)

	// A declared local SID is answered with an address, as the daemon
	// does: the plugin named it, the host chose the value, and a plugin
	// that is never told cannot advertise it. Without this the harness
	// could not exercise the half of a plugin that originates anything.
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
		r.recordLocalSIDCommit(acc.GetLocalSids())
	}
	return nil
}

// validateHarnessLocalSIDs enforces the harness's simulated 32/16/16/64
// locator layout before any committed state is mutated.
func validateHarnessLocalSIDs(sids []*v1.PluginLocalSid) error {
	for _, sid := range sids {
		if f := sid.GetExpectedCsidFormat(); f != "" && f != "F3216" {
			return fmt.Errorf("local sid %q: expected %s, harness locator uses F3216", sid.GetName(), f)
		}
		if sid.GetArgumentLen() > 64 {
			return fmt.Errorf("local sid %q: argument_len %d exceeds harness locator argument_len 64",
				sid.GetName(), sid.GetArgumentLen())
		}
	}
	return nil
}

func (r *recorder) recordLocalSIDCommit(sids []*v1.PluginLocalSid) {
	if r.sidByName == nil {
		r.sidByName = map[string]string{}
	}
	if r.sidDeclarations == nil {
		r.sidDeclarations = map[string]*v1.PluginLocalSid{}
	}
	if r.notifiedSIDs == nil {
		r.notifiedSIDs = map[string]struct{}{}
	}
	r.pruneUndeclaredSIDs(sids)
	clear(r.nextSIDs)
	for _, sid := range sids {
		r.allocateAndNotifySID(sid)
	}
}

// pruneUndeclaredSIDs releases any local SID the plugin stopped declaring,
// matching the daemon's desired-set semantics.
func (r *recorder) pruneUndeclaredSIDs(sids []*v1.PluginLocalSid) {
	declared := make(map[string]struct{}, len(sids))
	for _, sid := range sids {
		declared[sid.GetName()] = struct{}{}
	}
	for name := range r.sidByName {
		if _, still := declared[name]; !still {
			delete(r.sidByName, name)
			delete(r.sidDeclarations, name)
			delete(r.notifiedSIDs, name)
		}
	}
}

// allocateAndNotifySID mints or keeps the harness address for sid and queues a
// local-SID notification only when the address or argument layout changed.
func (r *recorder) allocateAndNotifySID(sid *v1.PluginLocalSid) {
	name := sid.GetName()
	addr, held := r.sidByName[name]
	if !held || r.sidDeclarations[name].GetLocator() != sid.GetLocator() || r.sidDeclarations[name].GetCsidFlavor() != sid.GetCsidFlavor() {
		r.nextSID++
		// Mint a 32/16/16/64 SID (function in bits 48..63, argument tail zero)
		// for parameterized SIDs and NEXT containers.
		if sid.GetArgumentLen() > 0 || sid.GetCsidFlavor() == cplane.CSIDFlavorNext {
			addr = fmt.Sprintf("fd00:bb:0:%x::", r.nextSID)
		} else {
			addr = fmt.Sprintf("fd00:%d::%d", 0xbb, r.nextSID)
		}
		r.sidByName[name] = addr
		delete(r.notifiedSIDs, name)
	} else if r.sidDeclarations[name].GetArgumentLen() != sid.GetArgumentLen() {
		delete(r.notifiedSIDs, name)
	}
	if sid.GetCsidFlavor() == cplane.CSIDFlavorNext {
		if r.nextSIDs == nil {
			r.nextSIDs = make(map[string]bool)
		}
		r.nextSIDs[addr] = true
	}
	r.sidDeclarations[name] = proto.Clone(sid).(*v1.PluginLocalSid)
	if _, told := r.notifiedSIDs[name]; told {
		return
	}
	r.notifiedSIDs[name] = struct{}{}
	r.allocated = append(r.allocated, &v1.PluginLocalSidAllocated{
		Name:    name,
		Sid:     addr,
		Locator: sid.GetLocator(),
		SidStructure: &v1.PluginSidStructure{
			LocatorBlockLen: 32,
			LocatorNodeLen:  16,
			FunctionLen:     16,
			ArgumentLen:     sid.GetArgumentLen(),
		},
	})
}

// takeAllocated returns the local-SID answers owed to the plugin.
func (r *recorder) takeAllocated() []*v1.PluginLocalSidAllocated {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.allocated
	r.allocated = nil
	return out
}

func (r *recorder) ApplyAbort(generation uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.open[generation]; ok {
		r.aborts++
	}
	delete(r.open, generation)
	delete(r.openKinds, generation)
}

func (r *recorder) declarations() []Declaration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Declaration(nil), r.committed...)
}

func (r *recorder) logLines() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.logs...)
}

func (r *recorder) abortCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.aborts
}

// deniedError is a policy refusal, which the runtime distinguishes from a
// host failure by behavior rather than by identity.
type deniedError struct{}

func (deniedError) Error() string { return "denied: a key is held by another owner" }
func (deniedError) Denied() bool  { return true }
