package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// EventSource is the demux a plugin subscribes to. Only what the manager
// needs is named here, so a test can drive registration without a BGP
// session.
type EventSource interface {
	Register(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error)
}

// BuiltinRetractor is a source that can tell Vinbero's own appliers to let
// go of routes whose behavior a plugin has claimed. *demux.Demux provides
// it.
//
// A claim only decides where later routes go. One that arrived first has
// already been installed by the built-in appliers as an ordinary service
// SID, under their owner, so the plugin's write to that prefix is refused
// and the entry with the wrong meaning is the one carrying traffic.
type BuiltinRetractor interface {
	RetractClaimedFromBuiltins()
}

// BuiltinClaimRefresher restores the current built-in view when a registration
// rolls back claims that live updates may already have observed.
type BuiltinClaimRefresher interface {
	RefreshBuiltinClaims()
}

// BuiltinClaimReleaser gives the built-in appliers, once a plugin's claims
// on codepoints are released, the routes of the same prefixes those claims
// kept from them, and keeps withholding the paths that carry a released
// codepoint. *demux.Demux provides it.
type BuiltinClaimReleaser interface {
	ReleaseBuiltinClaims(codepoints []uint16)
}

// QuietSource can add a consumer without replaying to it, for a consumer
// that takes its own snapshot instead. The manager prefers it: the replay
// a source performs on registration goes through the live path, where a
// plugin that is behind drops events, and a dropped snapshot leaves it
// declaring a set that prunes the routes it never saw.
type QuietSource interface {
	RegisterQuiet(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error)
}

// SnapshotSource can replay the current rib to one consumer. The demux
// implements it. It is separate from EventSource because a source that
// only streams live updates is still usable -- the plugin just cannot have
// its view rebuilt, which is worth knowing rather than assuming.
type SnapshotSource interface {
	SnapshotTo(families []bgp.Family, handler bgp.RouteHandler) error
}

// BehaviorClaims is the registry that records which SRv6 endpoint
// behaviors belong to a plugin. The demux's ClaimRegistry satisfies it.
type BehaviorClaims interface {
	// Replace sets a plugin's claims to exactly codepoints, atomically.
	Replace(plugin string, codepoints []uint16) error
	Release(plugin string)
	Claims(plugin string) []uint16
}

// ErrAlreadyRegistered is returned when a name is taken. A plugin is
// replaced through Register with the same name, which is an upgrade; two
// different bundles cannot share one name.
var ErrAlreadyRegistered = errors.New("cplane: plugin already registered")

// maxRestarts bounds how many times a plugin is re-instantiated before it
// is left stopped.
//
// A plugin whose instance dies is restarted rather than flushed: it comes
// back and re-declares, which is cheaper than blackholing traffic for the
// length of a restart. But a module that dies on every event would restart
// forever, so after this many consecutive failures it is left alone with
// its state intact, for an operator to look at.
const maxRestarts = 5

// Registration describes a plugin to run.
type Registration struct {
	mapHandles map[string]PluginMap
	// Backend defaults to native; a supplied Module selects WASM for older callers.
	Backend string
	// NativeID defaults to Name and NativeVersion to the linked catalog version.
	NativeID, NativeVersion, NativeIdentity string
	Input                                   *v1.CplaneInputPolicy
	// Name identifies the plugin. It becomes the owner tag its writes
	// carry, so it must survive the fixed-width owner buffer.
	Name string
	// Module is the WebAssembly binary.
	Module []byte
	// Config is the operator's configuration blob, opaque to the host.
	Config []byte
	// Families restricts which BGP families the plugin is delivered.
	// Empty means the default families, plus LS if granted by Input.
	Families []bgp.Family
	// Behaviors are the SRv6 endpoint behavior codepoints the plugin
	// claims. Routes naming one are withheld from the built-in appliers.
	Behaviors []uint16
	// Capabilities are what the plugin is allowed to do. An empty set
	// leaves it able to observe and to log, which is a real way to run a
	// plugin and the safe default for one that asked for nothing.
	Capabilities wasm.Capabilities
	// Scope bounds which keys those capabilities may be exercised on. A
	// capability says what kind of thing may be declared and the scope
	// says which ones, and both are needed to write anything: the zero
	// value permits nothing.
	Scope Scope
	// Limits bound the instance; zero fields take defaults.
	Limits wasm.Limits
	// TickInterval asks for the plugin's periodic callback to be driven at
	// this rate. Zero leaves it undriven, which is right for a purely
	// event-driven plugin. The manager clamps it up to MinTickInterval: a
	// plugin cannot ask to be woken faster than the daemon is willing to
	// call into a sandbox.
	TickInterval time.Duration
}

// MinTickInterval is the fastest a plugin's periodic callback is driven.
// A tick is a call into the guest under the same budget as an event, so a
// plugin asking for a millisecond would spend the daemon's time rather
// than its own.
const MinTickInterval = v1.MinTickInterval

// Manager owns the running control-plane plugins.
type Manager struct {
	feed                   *HostFeed
	mapBook                mapBook
	publications           publicationBook
	policies               policyBook
	allowNative            bool
	resolveInputTarget     func(bgp.RouteEvent) (string, uint16, bool)
	retryForwardingCleanup func()
	services               *compositionMaps
	resolveMUPInstance     func(string) (uint32, error)
	vrfs                   vrf.Directory
	source                 EventSource
	sidHoldTime            time.Duration
	snapshots              SnapshotSource
	claims                 BehaviorClaims
	headend                *headend.Reconciler
	paths                  *pathPool
	headendHolds           map[bpf.OwnerTag]*headendHold // guarded by applyMu
	quotas                 Quotas
	store                  *Store
	leases                 *Leases
	advertise              *AdvertiseSet
	localSIDs              *LocalSIDSet
	encapSource            func() (netip.Addr, error)
	onClaimedSIDChange     func(vrfName string, behaviors []uint16) error
	// locatorInfo and vrfBindings are what a scope is stated in terms of.
	locatorInfo LocatorSource
	vrfBindings VRFBindingSource
	// limits are what a plugin costs to run when its registration is
	// silent about it.
	limits wasm.Limits
	logger *zap.Logger
	// groupResyncDelay is the first wait before a replay that repairs a
	// refused groups declaration: groupResyncDelay unless a test shortens
	// it before registering a plugin.
	groupResyncDelay time.Duration

	// unrestored holds the plugins the store had but that would not come
	// back, keyed by name.
	//
	// They are kept because the daemon is still holding something of
	// theirs: the state they wrote is pinned in the maps, and their
	// behaviors stay claimed so nothing installs those routes with the
	// wrong meaning. Neither is visible from the running set, so without
	// this an operator sees a plugin that is simply absent, with routes
	// going nowhere and nothing saying why.
	unrestoredMu sync.Mutex
	unrestored   map[string]UnrestoredPlugin

	// applyMu serializes reconciles across every plugin this manager runs.
	applyMu sync.Mutex
	// endtVRFGrantLease serializes a plugin's decap-grant install against a
	// concurrent VrfDelete. The LocalSIDSet holds it while resolving a VRF and
	// writing the grant; VrfServer takes the same instance while checking for
	// grants and tearing the device down. It is exposed so the server can wire
	// it into the VRF handler. It is a leaf lock (see LocalSIDSet.grantLease).
	endtVRFGrantLease sync.Mutex
	// registerMu serializes registration against unregistration.
	//
	// The two touch the same owner tag from opposite ends: unregister
	// flushes everything under it after removing the plugin, and a
	// registration landing in that window would publish a new instance
	// whose state the older call then wipes.
	registerMu sync.Mutex
	// compileSlot lets one registration compile a module at a time. The
	// compile runs before registerMu, which it would otherwise hold for as
	// long as it takes; one at a time it costs no more CPU and memory at
	// once than when that lock serialized it.
	compileSlot chan struct{}
	// beforeCompile, when set, runs on the compile's goroutine before it
	// compiles. Tests only.
	beforeCompile func()

	// started is the epoch the monotonic clock a plugin sees counts from.
	// It is per daemon rather than per instance so a plugin's readings
	// stay comparable across a restart.
	started time.Time

	mu      sync.Mutex
	plugins map[string]*plugin
	// ran holds every plugin name started in this daemon run (under mu):
	// such a plugin may have routes naming its drains even after it
	// stopped, so the drain loop never advances its drains without routes.
	ran map[string]bool
	// Under registerMu, only while a failed prune or unregister has left
	// the owner without a running generation.
	detachedCleanup map[string]cleanupDebt
	// ownerFlushes counts the successful flushes of each name's owner state,
	// and the takeovers that kept its outputs only until a new declaration. A
	// loss a replaced generation reports late escalates only while none ran
	// since it was replaced: either one ended what it handed on
	// (replacedUnhandled). Guarded by mu.
	ownerFlushes map[string]uint64
	// routelessFrom is when a drain may first advance without routes:
	// ManagerConfig.PeerRoutesHeldUntil.
	routelessFrom time.Time
	// routelessClassified, when a test sets it, runs between classifying
	// the owners that have not run and advancing their drains. Nil
	// otherwise.
	routelessClassified func()
	// refusals is the shown groups refusal of each plugin name (see
	// groups_refusal.go). Guarded by mu; a successful unregister removes
	// the name's entry.
	refusals        map[string]*groupRefusal
	tentativeClaims *tentativeClaimView
	closed          bool
	seq             atomic.Uint64
	// restartDecided: graceful restart's synchronization decided, or it is
	// off. Guarded by mu.
	restartDecided bool
	restartAt      time.Time
	// beforeLateLoss, when set, runs in the late escalation before the
	// generation it read as current is marked lost. Tests only.
	beforeLateLoss func(current *plugin)

	// drainStop ends the loop that advances draining local SIDs
	// (drainLoop); drainDone is closed when it has returned. Both are nil
	// without a store: only a tracker with an inventory hands over.
	drainStop     chan struct{}
	drainDone     chan struct{}
	drainStopOnce sync.Once
}

// plugin is one registered and running module.
//
// Everything mutable on it is guarded by the manager's lock: registration,
// unregistration and a restart can all touch the same plugin from
// different goroutines.
type plugin struct {
	feed       *publicationFeed // guarded by publications.mu
	input      *inputDelivery
	config     []byte
	name       string
	firstStart bool
	reg        Registration
	inst       pluginInstance
	// Compatible replacements share compiled code, never a guest instance.
	// Each generation owns a lease until its worker and runtime have closed.
	compilationCache wazero.CompilationCache
	cacheLease       *compilationCacheLease
	ops              *PluginOps
	worker           *worker
	cancel           func()
	restarts         int
	// tickFailures counts the periodic callback's consecutive failures
	// (m.mu). Only a successful tick resets it: a plugin whose tick always
	// fails still handles the events between two ticks, and each of those
	// resets restarts, so restarts alone would never reach maxRestarts and
	// the instance would be rebuilt and replayed every tick.
	tickFailures int
	// replayed is set once the current instance has been replayed the rib
	// and published (m.mu). Until then a successful delivery does not reset
	// restarts: the replay's own markers succeed even for an instance that
	// fails on a route it is replayed, which would otherwise keep the
	// counter below maxRestarts and restart it forever.
	replayed bool
	// counters holds this plugin's observable statistics.
	counters *counters
	// statusLog bounds the lines its statuses cost the log (reportStatus).
	statusLog wasm.RepeatLog
	// snapshotting is set while a rib replay is in flight for this plugin.
	//
	// Replays must not overlap. Two of them push into one queue with no
	// order between them, so an older copy of a route can land after the
	// newer one and leave the plugin holding the stale value -- and a
	// plugin that is dropping events is by definition slow, so a replay
	// per drop would pile up without bound.
	snapshotting bool
	// pendingSnapshots covers restart/registration and the handoff to an
	// asynchronous replay before its goroutine sets snapshotting.
	// Guarded by Manager.mu.
	pendingSnapshots int
	// replaysUnbegun counts the replays launched or running whose start
	// the worker has not handled yet. Each such replay begins after
	// whatever asked for it, which is all an input recovery needs, so the
	// replay a recovery asks for waits until none is left
	// (repayInputRecoveryLocked): beginInputReplay then drops the request,
	// or keeps it when the replay cannot publish.
	// Guarded by Manager.mu.
	replaysUnbegun int
	// A failed source read reserves one delayed retry. Live events cannot
	// bypass this deadline, and stopping the worker cancels the wait.
	snapshotRetryAt time.Time
	snapshotBackoff time.Duration
	// resyncs counts the replays in a row started because the host did not
	// take a groups declaration, resyncTimer is the one scheduled,
	// resyncStopped that no further one is started, and resyncWholeAt when
	// a replay was last taken whole. See groups_resync.go. Guarded by
	// Manager.mu.
	resyncs       int
	resyncTimer   *time.Timer
	resyncStopped bool
	resyncWholeAt time.Time
	// recoveryTimer starts the replay a strict input failure asked for
	// when its wait is over (input_recovery.go). Guarded by Manager.mu.
	recoveryTimer *time.Timer
	// flushesAtReplace is Manager.ownerFlushes for the name when a
	// registration replaced this generation. Guarded by Manager.mu.
	flushesAtReplace uint64
}

// ManagerConfig builds a Manager.
type ManagerConfig struct {
	HostFeed     *HostFeed
	Maps         MapRegistry
	SRPolicies   SRPolicyWriter
	SRPolicyPool int
	// AllowNative permits trusted controllers statically linked into this daemon.
	AllowNative            bool
	ResolveInputTarget     func(bgp.RouteEvent) (string, uint16, bool)
	RetryForwardingCleanup func()
	ForwardingMaps         ForwardingMapOps
	ResolveMUPInstance     func(string) (uint32, error)
	// PathMaps uses the same trigger maps as HeadendReconciler.
	// ForwardingMaps implementations need only supply service maps.
	PathMaps   pathMaps
	PathProber pathProber
	// Source delivers route events. May be nil, in which case plugins run
	// but receive nothing -- useful for a daemon started without BGP.
	Source EventSource
	// SIDHoldTime is settings.sid_hold_time_sec: how long a removed SID's
	// address is kept from reuse. It bounds an input policy's T_stale
	// (staleAllowed). Zero, the default, means no hold.
	SIDHoldTime time.Duration
	// AwaitRestartDecision: graceful restart is on, so the restored groups
	// of the earlier run's plugins stay until RestartDecided. Without it the
	// restart is decided at the start.
	AwaitRestartDecision bool
	// EVPNEntriesRemoved is called after FDB entries a plugin of the
	// earlier run left were removed because no declaration took them over.
	// A MAC behind a local bridge port is refused while such an entry
	// stands, so the daemon runs the bridge FDB through the RT2 path again.
	// It must not block or call back into the manager. May be nil.
	EVPNEntriesRemoved func()
	// Claims records behavior claims. May be nil when there is no demux.
	Claims BehaviorClaims
	// VRFs resolves the VRF a headend declaration names. Nil refuses every
	// VRF but the global one.
	VRFs vrf.Directory
	// Headend is the map surface plugin declarations reconcile into.
	Headend HeadendMapOps
	// HeadendReconciler is the shared host writer. Supply it instead of Headend
	// when built-in appliers use the same maps. The manager adopts its leases.
	HeadendReconciler *headend.Reconciler
	// Advertiser is the send side a plugin originates through. Nil leaves
	// plugins unable to advertise, which is honest on a daemon with no
	// BGP session.
	//
	Advertiser Advertiser
	// PeerRoutesHeldUntil is when no BGP peer can still hold a route this
	// node advertised before it restarted: after a graceful restart a peer
	// keeps those routes as stale (RFC 4724). Zero when no route of an
	// earlier run can still be held. No drain advances without routes
	// before it.
	PeerRoutesHeldUntil time.Time
	// AdvertiserFor names each plugin's send side, so the BGP session can
	// tell one plugin's routes from another's. Optional: without it every
	// plugin shares one identity.
	//
	// The lease is the first barrier between two plugins originating one
	// NLRI; the producer name is the second, and the two fail differently.
	// A lease conflict is refused before anything is sent. A producer
	// conflict is what stops one plugin's withdraw from deleting a route
	// another plugin still wants -- which matters exactly when the lease
	// has been given up by mistake.
	AdvertiserFor func(producer string) Advertiser
	// Locators allocates the SIDs a plugin points at its data-plane half.
	Locators SIDAllocator
	// LocatorInfo and VRFBindings are what a plugin's scope is stated in
	// terms of. Both are resolved when a declaration is applied rather
	// than captured here, because an operator registers locators and VRF
	// bindings over RPC after the daemon is up. Nil leaves declarations
	// that would need them refused rather than waved through.
	LocatorInfo LocatorSource
	VRFBindings VRFBindingSource
	// SIDFunctions installs the dispatch entries for those SIDs.
	SIDFunctions SIDFunctionOps
	// EndtVRFGrants records the VRF a plugin-dispatched End.DT4/DT6/DT46 may
	// decapsulate into, and ResolveVRF turns a scoped VRF name into the
	// kernel ifindex it records and the vrf_id of its VRF object (DecapVRF).
	// Both nil leaves a DecapVRF local SID refused rather than installed as
	// one the data plane drops on.
	EndtVRFGrants EndtVRFGrantOps
	ResolveVRF    func(vrfName string) (DecapVRF, error)
	// Quotas bound how much any one plugin may hold. Zero fields take the
	// defaults.
	Quotas Quotas
	// DefaultLimits bound what a plugin costs to run when its registration
	// does not say. The registration wins where it sets a field, so an
	// operator can raise one plugin without loosening the rest.
	DefaultLimits wasm.Limits
	// Store keeps registrations across a daemon restart. Nil runs the
	// daemon without one, which means every plugin has to be registered
	// again after a restart -- and the state a plugin wrote outlives the
	// process, so that state comes back owned by nobody until it does.
	Store *Store
	// EncapSource resolves the daemon's encap source when a plugin
	// declares an entry that names none. Called at apply time, because a
	// locator registered over RPC after startup is the common case.
	EncapSource func() (netip.Addr, error)
	// OnClaimedSIDChange is called whenever the manager changes the answer
	// of ResolveClaimedVRFSID: it installed a plugin's local SID or is about
	// to remove one, or a behavior claim moved. A dispatch entry deleted
	// from the map outside the manager is not reported. The
	// daemon points it at the VRF auto-advertise path, which then follows
	// the plugin whatever order the two start in. A non-nil error returned
	// before SID removal keeps the dispatch entry live until routes naming
	// it have been withdrawn. It runs on the goroutine that made the change,
	// inside its reconcile, so it must not call back into the manager except
	// through ResolveClaimedVRFSID. Nil tells nobody.
	OnClaimedSIDChange func(vrfName string, behaviors []uint16) error
	// drainTicks, when set, drives the drain loop instead of a ticker
	// every drainInterval (tests).
	drainTicks <-chan time.Time
	// localSIDNow, when set, is the local SID tracker's clock, from before
	// the inventory is read (tests).
	localSIDNow func() time.Time
	// EndpointSlotReady reports whether a plugin XDP program is currently
	// loaded in the given endpoint PROG_ARRAY slot. When non-nil,
	// ResolveClaimedVRFSID withholds a DecapVRF SID until its slot is ready.
	EndpointSlotReady func(slot uint32) bool
	// EndpointSlotReadyChecked is EndpointSlotReady for a source that can fail
	// to read the slot. A non-nil error makes ResolveClaimedVRFSIDChecked
	// return that error instead of reporting the SID absent: the exporter
	// still withdraws, and it retries the VRF until a read succeeds and the
	// route can be advertised again. It takes precedence over
	// EndpointSlotReady when both are set.
	EndpointSlotReadyChecked func(slot uint32) (bool, error)
	Logger                   *zap.Logger
}

// NewManager builds an empty manager.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	reconciler := cfg.HeadendReconciler
	if reconciler != nil {
		if cfg.Headend != nil {
			return nil, fmt.Errorf("cplane manager: conflicting headend configuration")
		}
	} else {
		var err error
		reconciler, err = headend.NewReconciler(cfg.Headend, nil)
		if err != nil {
			return nil, fmt.Errorf("cplane manager: %w", err)
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	if n := cfg.DefaultLimits.MaxBufferBytes; n > 0 && n < wasm.SDKChunkBytes {
		logger.Warn("max_buffer_bytes is below the chunk the Go SDK puts; a WASM plugin built on it is refused "+
			"each declaration larger than the limit", zap.Int("max_buffer_bytes", n), zap.Int("sdk_chunk_bytes", wasm.SDKChunkBytes))
	}
	if cfg.RetryForwardingCleanup != nil {
		cfg.RetryForwardingCleanup()
	}
	services, err := restoreCompositionMaps(cfg.ForwardingMaps, reconciler, logger)
	if err != nil {
		return nil, fmt.Errorf("forwarding inventory: %w", err)
	}
	services.fdbRemoved = cfg.EVPNEntriesRemoved
	leases := reconciler.Leases()
	snapshots, _ := cfg.Source.(SnapshotSource)
	m := &Manager{
		compileSlot:        make(chan struct{}, 1),
		feed:               cfg.HostFeed,
		allowNative:        cfg.AllowNative,
		resolveInputTarget: cfg.ResolveInputTarget, retryForwardingCleanup: cfg.RetryForwardingCleanup,
		services: services, resolveMUPInstance: cfg.ResolveMUPInstance,
		vrfs:             cfg.VRFs,
		advertise:        newNamedAdvertiseSet(cfg, leases),
		localSIDs:        NewLocalSIDSet(cfg.Locators, cfg.SIDFunctions, cfg.EndtVRFGrants, cfg.ResolveVRF),
		source:           cfg.Source,
		sidHoldTime:      cfg.SIDHoldTime,
		restartDecided:   !cfg.AwaitRestartDecision,
		snapshots:        snapshots,
		claims:           cfg.Claims,
		headend:          reconciler,
		mapBook:          mapBook{registry: cfg.Maps},
		policies:         policyBook{writer: cfg.SRPolicies, pool: cfg.SRPolicyPool, store: cfg.Store, syncDir: syncDir},
		headendHolds:     make(map[bpf.OwnerTag]*headendHold),
		quotas:           cfg.Quotas.withDefaults(),
		limits:           cfg.DefaultLimits,
		store:            cfg.Store,
		leases:           leases,
		encapSource:      cfg.EncapSource,
		locatorInfo:      cfg.LocatorInfo,
		vrfBindings:      cfg.VRFBindings,
		logger:           logger,
		started:          time.Now(),
		groupResyncDelay: groupResyncDelay,
		plugins:          make(map[string]*plugin),
		ran:              make(map[string]bool),
		detachedCleanup:  make(map[string]cleanupDebt),
		ownerFlushes:     make(map[string]uint64),
		routelessFrom:    cfg.PeerRoutesHeldUntil,
		unrestored:       make(map[string]UnrestoredPlugin),
	}
	if cfg.OnClaimedSIDChange != nil {
		m.onClaimedSIDChange = cfg.OnClaimedSIDChange
		m.localSIDs.SetChangeHook(cfg.OnClaimedSIDChange)
		if m.claims != nil {
			m.claims = notifyingClaims{BehaviorClaims: m.claims, changed: cfg.OnClaimedSIDChange}
		}
	}
	if cfg.EndpointSlotReadyChecked != nil {
		m.localSIDs.SetCheckedEndpointSlotChecker(cfg.EndpointSlotReadyChecked)
	} else if cfg.EndpointSlotReady != nil {
		m.localSIDs.SetEndpointSlotChecker(cfg.EndpointSlotReady)
	}
	// Share the grant lease with the local-SID tracker so install serializes
	// against VrfDelete on the same lock the server also takes.
	m.localSIDs.grantLease = &m.endtVRFGrantLease
	m.localSIDs.logger = logger.Named("localsid")
	m.localSIDs.peerRoutesHeldUntil = cfg.PeerRoutesHeldUntil
	if cfg.localSIDNow != nil {
		m.localSIDs.now = cfg.localSIDNow
	}
	if cfg.PathMaps != nil {
		m.paths = &pathPool{logger: logger, maps: cfg.PathMaps, store: cfg.Store, prober: cfg.PathProber}
	}
	if err := m.localSIDs.enablePersistence(cfg.Store); err != nil {
		return nil, fmt.Errorf("cplane manager: %w", err)
	}
	// Nothing writes the entries an earlier run left before the restore,
	// so one listing of the headend maps serves every record made here.
	slotsLeft := m.headendSlotsLeft()
	if err := m.recordInventoryOwners(slotsLeft); err != nil {
		return nil, err
	}
	if cfg.Store != nil {
		for _, u := range cfg.Store.Unloadable() {
			reg := Registration{Name: u.Name, Input: u.Input, Scope: u.Scope, Behaviors: u.Behaviors}
			m.recordUnrestoredWith(reg, u.Reason, slotsLeft(u.Name))
			m.reserveInputDelegation(reg)
		}
		regs, _ := cfg.Store.List()
		for _, reg := range regs {
			m.recordUnrestored(reg, fmt.Errorf("registration awaiting restore"))
			m.reserveInputDelegation(reg)
		}
		m.drainStop, m.drainDone = make(chan struct{}), make(chan struct{})
		ticks, stopTicks := cfg.drainTicks, func() {}
		if ticks == nil {
			ticker := time.NewTicker(drainInterval)
			ticks, stopTicks = ticker.C, ticker.Stop
		}
		go m.drainLoop(ticks, stopTicks)
	}
	return m, nil
}

// recordInventoryOwners records the owners of the local SID and forwarding
// inventories as not restored. A crash during first publication can leave
// inventory before the registration manifest exists: this keeps those owners
// visible and their grants reserved, including when their WASM cannot be
// loaded. slotsLeft reads the slots their headend entries point at.
func (m *Manager) recordInventoryOwners(slotsLeft func(string) headendSlotsRead) error {
	if r := m.mapBook.registry; r != nil {
		for name, ids := range r.MapOwners() {
			m.recordUnrestored(Registration{Name: name, Scope: mapScope(ids)}, fmt.Errorf("pinned maps awaiting plugin registration"))
		}
	}
	for name, scope := range m.localSIDs.inventoryScopes() {
		m.recordUnrestored(Registration{Name: name, Scope: scope}, fmt.Errorf("local SID inventory awaiting plugin registration"))
	}
	owners, err := m.forwardingOwners()
	if err != nil {
		return err
	}
	for owner := range owners {
		if parsed, ok, e := bpf.ParsePluginOwnerTag(string(owner)); e == nil && ok && parsed.IsBundle() {
			m.recordUnrestoredWith(Registration{Name: parsed.Bundle}, fmt.Errorf("forwarding inventory awaiting plugin registration"),
				slotsLeft(parsed.Bundle))
		}
	}
	return nil
}

// drainInterval is how often draining local SIDs are advanced.
const drainInterval = 5 * time.Second

// drainLoop advances every running plugin's draining local SIDs until Close.
func (m *Manager) drainLoop(ticks <-chan time.Time, stopTicks func()) {
	defer close(m.drainDone)
	defer stopTicks()
	for {
		select {
		case <-m.drainStop:
			return
		case now := <-ticks:
			m.DrainLocalSIDs(context.Background(), now)
		}
	}
}

// DrainLocalSIDs advances every running plugin's draining local SIDs to now.
// Failures are logged per plugin and retried on the next call.
func (m *Manager) DrainLocalSIDs(ctx context.Context, now time.Time) {
	m.mu.Lock()
	plugins := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		plugins = append(plugins, p)
	}
	m.mu.Unlock()
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].name < plugins[j].name })
	running := make(map[bpf.OwnerTag]bool, len(plugins))
	for _, p := range plugins {
		running[p.ops.owner] = true
		if err := p.ops.DrainLocalSIDs(ctx, now); err != nil {
			m.logger.Warn("could not advance a plugin's draining local SIDs; retrying",
				zap.String("plugin", p.name), zap.Error(err))
		}
	}
	// A drain advances without routes only when its owner has not run in
	// this daemon run (recorded as not restored and never started since)
	// and no peer can still hold a route naming it. Such an owner
	// originates no route in this run, and once the routes a peer kept
	// from before a graceful restart are gone, its drains end at their
	// deadline. Any other owner not running -- being unregistered or
	// restored, or stopped after it ran (a failed scope prune) -- may have
	// routes naming its drains, which are left as they are until it runs
	// again or is unregistered.
	m.drainRoutelessOwners(running, now)
}

// drainRoutelessOwners advances the drains of the owners that have not run
// in this daemon run. Under registerMu, so no such owner starts between
// being classified and being advanced.
func (m *Manager) drainRoutelessOwners(running map[bpf.OwnerTag]bool, now time.Time) {
	if now.Before(m.routelessFrom) {
		return
	}
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	routeless := m.ownersThatHaveNotRun()
	if m.routelessClassified != nil {
		m.routelessClassified()
	}
	for _, owner := range m.localSIDs.DrainingOwners() {
		if running[owner] || !routeless[owner] {
			continue
		}
		// Under applyMu, as every inventory write is: none lands between a
		// plugin's inventory catch-up and the route withdrawal it guards.
		m.applyMu.Lock()
		err := m.localSIDs.DrainWithoutRoutes(owner, now)
		m.applyMu.Unlock()
		if err != nil {
			m.logger.Warn("could not advance draining local SIDs of a plugin that is not running; retrying",
				zap.String("owner", string(owner)), zap.Error(err))
		}
	}
}

// stopDrainLoop ends drainLoop and waits for it to return.
func (m *Manager) stopDrainLoop() {
	if m.drainStop == nil {
		return
	}
	m.drainStopOnce.Do(func() { close(m.drainStop) })
	<-m.drainDone
}

// EndtVRFGrantLease is the lock a plugin's decap-grant install and a VrfDelete
// share so a grant can never be written for an ifindex being freed. The server
// wires it into the VRF delete handler.
func (m *Manager) EndtVRFGrantLease() *sync.Mutex {
	return &m.endtVRFGrantLease
}

// newNamedAdvertiseSet builds the advertise tracker, naming each owner's
// send side when the daemon supplied a way to.
func newNamedAdvertiseSet(cfg ManagerConfig, leases *Leases) *AdvertiseSet {
	set := NewAdvertiseSet(cfg.Advertiser, leases)
	if cfg.AdvertiserFor != nil {
		set.NameProducers(cfg.AdvertiserFor)
	}
	return set
}

// ReconcileAdvertised re-derives what every plugin originates.
//
// A plugin names a VRF and the host fills in the route distinguisher, the
// route targets and the cap from that VRF's binding. Those are stamped
// when the declaration is applied, so an operator editing a binding
// afterwards would otherwise leave the plugin's paths on the wire carrying
// what the binding used to say -- until the plugin next happened to
// redeclare, which an event-driven plugin may not do for a long time.
//
// The daemon calls it after a binding changes. Failures are logged per
// plugin rather than returned: one plugin that cannot reconcile must not
// stop the others from following the edit.
func (m *Manager) ReconcileAdvertised(ctx context.Context, vrfs ...string) {
	m.reconcileRoutes(ctx, "", vrfs)
}

// ReconcileLocator refreshes routes covered by a locator grant after its
// registration or removal.
func (m *Manager) ReconcileLocator(ctx context.Context, name string) {
	m.reconcileRoutes(ctx, name, nil)
}

func (m *Manager) reconcileRoutes(ctx context.Context, locator string, vrfs []string) {
	for _, p := range m.markRouteEdits(locator, vrfs) {
		withdrawn, err := p.ops.reconcileRouteEdits(ctx)
		if err != nil {
			m.logger.Error("could not re-derive what a plugin advertises after a VRF binding changed",
				zap.String("plugin", p.name), zap.Error(err))
			continue
		}
		if withdrawn > 0 {
			m.logger.Info("withdrew plugin routes a changed VRF binding no longer covers",
				zap.String("plugin", p.name), zap.Int("withdrawn", withdrawn))
		}
	}
}

func (m *Manager) markRouteEdits(locator string, vrfs []string) []*plugin {
	m.mu.Lock()
	plugins := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		if locator != "" && (p.ops.guard == nil || !slices.Contains(p.ops.guard.scope.Locators, locator)) {
			continue
		}
		p.ops.edits.mark(vrfs)
		plugins = append(plugins, p)
	}
	m.mu.Unlock()
	sort.Slice(plugins, func(i, j int) bool { return plugins[i].name < plugins[j].name })
	return plugins
}

// ErrPluginNotRegistered is a name the manager does not hold. It is the
// caller's to fix, so callers can tell it from a daemon failure.
var ErrPluginNotRegistered = errors.New("plugin is not registered")

// ErrPluginInUse is Forget refusing a plugin that still runs or still holds
// forwarding or local SID state. Nothing is wrong with the request; the
// plugin has to be unregistered first, which tears that state down.
var ErrPluginInUse = errors.New("plugin is in use")

// ErrGrantHeld is a data-plane slot or a locator another plugin already
// holds. Like a behavior claim, it is the caller's to resolve, so the RPC
// boundary maps it to a failed-precondition code. A delegation another plugin
// holds is one too.
var ErrGrantHeld = errors.New("scope grant is held by another plugin")

// checkGrantsExclusive refuses reg's slots and locators if another
// registered plugin already holds any of them. Slots must be exclusive
// because one PROG_ARRAY slot is one program; locators must be exclusive
// because a locator is the plugin's SID space, and advertising a SID is
// bounded to it -- two plugins sharing a locator would let one advertise a
// prefix pointing at a SID the other allocated there. Registering the same
// name again is an upgrade and does not conflict with itself. Called with
// registerMu held.
func (m *Manager) checkGrantsExclusive(name string, scope Scope) error {
	if err := m.checkLivePrefixes(name, scope.AdvertisePrefixes); err != nil {
		return err
	}
	if err := m.checkAdvertisementSpace(scope.AdvertisePrefixes); err != nil {
		return err
	}
	if r := m.mapBook.registry; r != nil {
		for owner, ids := range r.MapOwners() {
			if owner != name {
				if err := grantsOf(owner, mapScope(ids)).conflictsWith(scope); err != nil {
					return err
				}
			}
		}
	}
	for _, h := range m.heldGrantsExcept(name) {
		if err := h.conflictsWith(scope); err != nil {
			return err
		}
	}
	return nil
}

// heldGrants is one owner's reserved regions, indexed for membership tests.
type heldGrants struct {
	owner    string
	v4, v6   map[uint32]struct{}
	ep       map[uint32]struct{}
	locators map[string]struct{}
	prefixes []string
}

func grantsOf(owner string, s Scope) heldGrants {
	return heldGrants{
		owner:    owner,
		v4:       slotSet(s.HeadendV4Slots),
		v6:       slotSet(s.HeadendV6Slots),
		ep:       slotSet(s.EndpointSlots),
		locators: stringSet(s.Locators),
		prefixes: s.AdvertisePrefixes,
	}
}

// heldGrantsExcept returns the grants every registered plugin other than name
// holds, taken from the live registry, the unrestored records and the SID
// inventory in that order. Map iteration order is left as the maps give it, so
// among several held grants the one reported first is not stable across runs
// when the collisions come from a map. Called with registerMu held.
func (m *Manager) heldGrantsExcept(name string) []heldGrants {
	m.mu.Lock()
	held := make([]heldGrants, 0, len(m.plugins))
	for other, p := range m.plugins {
		if other == name {
			continue
		}
		held = append(held, grantsOf(other, p.reg.Scope))
	}
	m.mu.Unlock()

	// A plugin whose prune or restore failed is out of m.plugins but still
	// holds its state and claim until the registration is removed, so
	// its slots and locators stay reserved. Otherwise another plugin could
	// take the same grant and collide with that residual state. Reusing the
	// same name is the upgrade path and does not conflict with itself.
	m.unrestoredMu.Lock()
	for other, u := range m.unrestored {
		if other == name {
			continue
		}
		held = append(held, grantsOf(other+" (unrestored)", u.scope))
		// The slots its headend entries left in the maps point at can lie
		// outside that scope: a narrowing whose prune failed records the
		// narrowed scope, and the entries it could not remove still send
		// packets to the slots it gave up.
		if len(u.headendSlots.HeadendV4Slots)+len(u.headendSlots.HeadendV6Slots) > 0 {
			held = append(held, grantsOf(other+" (headend entries left in the maps)", u.headendSlots))
		}
	}
	m.unrestoredMu.Unlock()

	// Inventory can retain grants missing from an unreadable or narrowed
	// manifest, including records left before first publication was saved.
	for other, scope := range m.localSIDs.inventoryScopes() {
		if other == name {
			continue
		}
		held = append(held, grantsOf(other+" (SID inventory)", scope))
	}
	return held
}

// conflictsWith returns the first grant in scope that h holds, checking v4
// slots, then v6 slots, endpoint slots and locators in that order.
func (h heldGrants) conflictsWith(scope Scope) error {
	if err := h.conflictingPrefix(scope.AdvertisePrefixes); err != nil {
		return err
	}
	if s, ok := firstSlotIn(scope.HeadendV4Slots, h.v4); ok {
		return fmt.Errorf("cplane: %w: headend v4 slot %d is held by plugin %q", ErrGrantHeld, s, h.owner)
	}
	if s, ok := firstSlotIn(scope.HeadendV6Slots, h.v6); ok {
		return fmt.Errorf("cplane: %w: headend v6 slot %d is held by plugin %q", ErrGrantHeld, s, h.owner)
	}
	if s, ok := firstSlotIn(scope.EndpointSlots, h.ep); ok {
		return fmt.Errorf("cplane: %w: endpoint slot %d is held by plugin %q", ErrGrantHeld, s, h.owner)
	}
	if loc, ok := firstStringIn(scope.Locators, h.locators); ok {
		return fmt.Errorf("cplane: %w: locator %q is held by plugin %q", ErrGrantHeld, loc, h.owner)
	}
	return nil
}

// firstSlotIn returns the first slot in want that held contains.
func firstSlotIn(want []uint32, held map[uint32]struct{}) (uint32, bool) {
	for _, s := range want {
		if _, ok := held[s]; ok {
			return s, true
		}
	}
	return 0, false
}

// firstStringIn returns the first string in want that held contains.
func firstStringIn(want []string, held map[string]struct{}) (string, bool) {
	for _, s := range want {
		if _, ok := held[s]; ok {
			return s, true
		}
	}
	return "", false
}

// stringSet indexes a string list for membership tests.
func stringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		out[s] = struct{}{}
	}
	return out
}

// slotSet indexes a slot list for membership tests.
func slotSet(slots []uint32) map[uint32]struct{} {
	out := make(map[uint32]struct{}, len(slots))
	for _, s := range slots {
		out[s] = struct{}{}
	}
	return out
}

// sameInputAuthority is deliberately conservative: any authorization or limit
// change keeps the existing fail-closed prune. Backend, module and business
// configuration do not define authority. Retention also requires unchanged
// opaque configuration; an observer may never re-declare output. Caller holds m.mu.
//
// A replay in progress does not prevent retention. Outputs are applied only
// by a published, ready instance, so what is installed while the old one
// replays is its last published set (or nothing, after an input fault
// removed it); a fault or a pending cleanup still flushes (inputHandoffClean).
func sameInputAuthority(old *plugin, reg Registration) bool {
	if old == nil || old.isDead() || old.reg.Input == nil || reg.Input == nil {
		return false
	}
	return sameInputPolicy(old.reg.Input, reg.Input) &&
		reflect.DeepEqual(old.reg.Families, reg.Families) &&
		reflect.DeepEqual(old.reg.Behaviors, reg.Behaviors) &&
		reflect.DeepEqual(old.reg.Capabilities, reg.Capabilities) &&
		reflect.DeepEqual(old.reg.Scope, reg.Scope) && old.reg.Limits == reg.Limits
}

func (m *Manager) releaseUnpublishedIntent(name string) {
	m.mu.Lock()
	registered := m.plugins[name] != nil
	m.mu.Unlock()
	if !registered {
		m.advertise.releaseIntent(bpf.OwnerPluginBundle(name), true)
	}
}

// InvalidRegistrationError is a registration refused for what it asks, as
// opposed to a daemon failure or to something another plugin holds. It is
// refused until the request, or the daemon configuration it relies on, is
// changed, so the RPC boundary reports it as an invalid argument.
type InvalidRegistrationError struct{ Err error }

func (e *InvalidRegistrationError) Error() string { return e.Err.Error() }
func (e *InvalidRegistrationError) Unwrap() error { return e.Err }

// prepareRegistration checks a registration on its own, before anything another
// plugin holds is looked at. What it asks for comes first and the backend that
// would run it last: a mistake in the families, the input policy or the scope
// is reported as that mistake also on a daemon that runs no native controllers.
func (m *Manager) prepareRegistration(reg *Registration) (*inputPolicy, error) {
	if err := bpf.ValidatePluginBundleName(reg.Name); err != nil {
		return nil, &InvalidRegistrationError{err}
	}
	policy, err := m.validateRegistration(reg)
	if err != nil {
		return nil, &InvalidRegistrationError{err}
	}
	// Its errors carry their own meaning: ErrNativeDisabled is the daemon's
	// policy, the rest are wasm.ErrAdmission.
	if err := m.validateBackend(reg); err != nil {
		return nil, err
	}
	if policy != nil && m.snapshots == nil {
		return nil, fmt.Errorf("context input API requires a snapshot source")
	}
	return policy, nil
}

// validateRegistration checks what a registration asks against the rules that
// hold whatever else is registered. Every error is the caller's to fix.
func (m *Manager) validateRegistration(reg *Registration) (*inputPolicy, error) {
	// The demux refuses a subscription to such a family too, but only when
	// the plugin subscribes: by then its claims are taken, it is built, and the exports
	// of the behaviors an upgrade drops are withdrawn.
	if err := checkDeliveredFamilies(reg); err != nil {
		return nil, err
	}
	reg.Families = uniqueFamilies(reg.Families)
	policy, err := parseInputPolicy(reg.Input, reg.Families)
	if err != nil {
		return nil, err
	}
	if policy != nil {
		if allowed := staleAllowed(m.sidHoldTime); policy.stale > allowed {
			return nil, fmt.Errorf("input: stale_seconds %d exceeds the %d s that settings.sid_hold_time_sec (%d s) covers: "+
				"T_stale may be at most the hold minus %d s, and is always allowed up to %d s",
				int(policy.stale.Seconds()), int(allowed.Seconds()), int(m.sidHoldTime.Seconds()),
				int(sidHoldPropagation.Seconds()), int(defaultStale.Seconds()))
		}
		for _, c := range policy.contexts {
			if err := checkContextDelegation(*reg, c); err != nil {
				return nil, fmt.Errorf("input %q: %w", c.spec.Name, err)
			}
		}
		reg.Input = policy.spec
	}
	// A capability with nothing in the scope to exercise it on is an inert
	// registration: it runs, declares, and has every declaration refused,
	// which reads as a broken plugin. Refused here rather than at the RPC
	// so the restore path is held to it too -- a stored registration gone
	// incoherent is refused instead of restored into that state.
	if err := validateAdvertisements(reg.Scope.AdvertisePrefixes); err != nil {
		return nil, err
	}
	reg.Scope.AdvertisePrefixes = dedupeStrings(reg.Scope.AdvertisePrefixes)
	hostTopics, _ := reg.Scope.observationSources()
	if _, err := m.feed.filters(hostTopics, m.quotas.MaxObservedKeys); err != nil {
		return nil, err
	}

	if err := reg.Scope.validateMaps(); err != nil {
		return nil, err
	}
	if len(reg.Scope.Maps) > 0 && m.mapBook.registry == nil {
		return nil, fmt.Errorf("map registry unavailable")
	}
	if reg.Capabilities.Has(wasm.CapSRPolicy) && m.policies.writer == nil {
		return nil, fmt.Errorf("SR Policy applier unavailable")
	}
	if err := reg.Scope.validateSRPolicyScope(); err != nil {
		return nil, err
	}
	if err := ScopeCoversCapabilities(reg.Capabilities, reg.Scope); err != nil {
		return nil, err
	}
	return policy, nil
}

// acquirePluginClaims reserves union(previousClaims, reg.Behaviors) before
// building so a behavior another plugin holds stops registration early while
// keeping any dropped behaviors withheld from built-ins across build and
// dropped-claim export withdrawal. The raw claims switch to reg.Behaviors
// immediately before subscribePlugin (as required by
// TestFailedRegistrationRestoresBuiltinLiveClaims), and restoreClaims puts
// previousClaims back on any failure.
func (m *Manager) acquirePluginClaims(reg Registration) ([]uint16, error) {
	if raw := m.rawClaims(); raw != nil {
		previousClaims := slices.Clone(raw.Claims(reg.Name))
		// Pin the export view BEFORE mutating raw so a concurrent
		// ResolveClaimedVRFSID cannot observe newly added claims (or revive a
		// dead/absent plugin's kept claims) before build, subscribe, and prune
		// succeed.
		if m.isPluginLive(reg.Name) {
			m.setTentativeClaims(reg.Name, previousClaims)
		} else {
			m.setTentativeClaims(reg.Name, nil)
		}
		union := unionCodepoints(previousClaims, reg.Behaviors)
		if err := raw.Replace(reg.Name, union); err != nil {
			m.clearTentativeClaims()
			return nil, err
		}
		return previousClaims, nil
	}
	if len(reg.Behaviors) > 0 {
		return nil, fmt.Errorf("cplane: plugin %q claims behaviors but no claim registry is configured", reg.Name)
	}
	return nil, nil
}

func (m *Manager) subscribePlugin(reg Registration) (func(), error) {
	if m.source == nil {
		return nil, nil
	}
	subscribe := m.source.Register
	if qs, ok := m.source.(QuietSource); ok {
		subscribe = qs.RegisterQuiet
	}
	// The handler resolves the plugin by name at delivery time, so until the
	// swap in Register it still reaches the version that is running. The
	// overlap costs a duplicate event, which a consumer declaring desired sets
	// absorbs.
	return subscribe(reg.Name, reg.subscribedFamilies(), m.handlerFor(reg.Name))
}

func (m *Manager) prepareClaimsForSubscribe(ctx context.Context, reg Registration, p *plugin, previousClaims []uint16) error {
	if err := m.withdrawDroppedClaims(ctx, reg, p, previousClaims); err != nil {
		return err
	}
	if raw := m.rawClaims(); raw != nil {
		if err := raw.Replace(reg.Name, reg.Behaviors); err != nil {
			m.teardown(ctx, p)
			m.restoreClaims(reg.Name, previousClaims)
			return err
		}
	}
	return nil
}

func (m *Manager) installPluginGeneration(
	reg Registration,
	p *plugin,
	cancel func(),
) (old *plugin, existed bool, wasInactive bool, preserveInput bool, inst pluginInstance) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, existed = m.plugins[reg.Name]
	wasInactive = !existed || old.isDead()
	if wasInactive && m.tentativeClaims != nil && m.tentativeClaims.plugin == reg.Name {
		// Determine visibility at the generation swap itself: if old died
		// asynchronously during build or subscribe, pin tentativeClaims to
		// nil before installing the live replacement so kept claims remain
		// hidden until PruneOutOfScope succeeds.
		m.tentativeClaims = &tentativeClaimView{plugin: reg.Name, claims: nil}
	}
	preserveInput = sameInputAuthority(old, reg) && bytes.Equal(old.reg.Config, reg.Config)
	// Reserve registration replay before the new generation becomes observable.
	p.pendingSnapshots++
	// So is the name's refusal record, so that no read of the plugin's
	// stats sees this generation without a refusal its predecessor shows.
	m.shareRefusalLocked(reg.Name, p.ops)
	m.plugins[reg.Name] = p
	if existed {
		old.flushesAtReplace = m.ownerFlushes[reg.Name]
	}
	p.firstStart = !m.ran[reg.Name]
	m.ran[reg.Name] = true
	p.cancel = cancel
	handOverSources(old, p, preserveInput)
	return old, existed, wasInactive, preserveInput, p.inst
}

// Register starts a plugin.
//
// Registering a name that is already running replaces it in place: the old
// instance is stopped and the new one starts against the same owner tag. What
// the old one installed and the new registration still allows stays until the
// new instance has declared its own state, for a bounded time
// (outputs_kept.go); what it no longer allows goes at once. A predecessor
// whose input failed leaves nothing: its state is flushed before the replay.
func (m *Manager) Register(ctx context.Context, reg Registration) error {
	policy, err := m.prepareRegistration(&reg)
	if err != nil {
		return err
	}
	reg.Limits = m.limits.Merge(reg.Limits)
	if err := validateTopics(reg.Scope.Observe); err != nil {
		return &InvalidRegistrationError{err}
	}
	// The running generation must not borrow bytes an API caller can mutate
	// after registration: every restart uses the same module and config.
	reg.Module = bytes.Clone(reg.Module)
	reg.Config = bytes.Clone(reg.Config)
	ownRegistrationAuthority(&reg)
	// What refuses it cheaply refuses it before the compile too, and again
	// under registerMu, since it may change meanwhile.
	if err := m.checkRegistrable(reg, policy); err != nil {
		return err
	}
	// Compiled before registerMu: nothing bounds how long a compile takes,
	// and Unregister, Forget, other registrations and Close take that lock.
	cache, lease, err := m.compile(ctx, reg)
	if err != nil {
		return err
	}
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	if err := m.checkRegistrable(reg, policy); err != nil {
		_ = lease.release(ctx)
		return err
	}
	// Slots and locators are exclusive across plugins. A slot holds one
	// program, so two plugins granted one slot would have one's SID dispatch
	// into the other's program and read its aux under the wrong layout. A
	// locator is a plugin's SID space, and advertising a SID is bounded to it,
	// so two plugins sharing a locator would let one advertise a prefix
	// pointing at the other's SID. Refused here, the same way a behavior claim
	// another plugin holds is, so a region granted twice is caught before
	// anything is installed.
	if err := m.checkGrantsExclusive(reg.Name, reg.Scope); err != nil {
		_ = lease.release(ctx)
		return err
	}
	rollback, err := m.bindMaps(&reg)
	if err != nil {
		_ = lease.release(ctx)
		return err
	}
	installed := false
	defer func() {
		if !installed {
			rollback()
		}
	}()
	previousClaims, err := m.acquirePluginClaims(reg)
	if err != nil {
		_ = lease.release(ctx)
		return err
	}

	defer m.releaseUnpublishedIntent(reg.Name)
	p, err := m.build(ctx, reg, cache, lease)
	if err != nil {
		m.restoreClaims(reg.Name, previousClaims)
		return err
	}
	if err := m.prepareClaimsForSubscribe(ctx, reg, p, previousClaims); err != nil {
		return err
	}

	// Everything that can still fail happens before the running plugin is
	// touched. Subscribing is the last of those, and on an upgrade it used to
	// run after the old instance had already been stopped -- so a subscription
	// the demux refused left the operator with neither version registered, the
	// old one closed and unrecoverable, and its state sitting in the maps.
	cancel, err := m.subscribePlugin(reg)
	if err != nil {
		// Nothing has been published, so tearing the new one down leaves no
		// trace of it, and the version that was running is still running.
		m.teardown(ctx, p)
		m.restoreClaims(reg.Name, previousClaims)
		return fmt.Errorf("cplane: subscribe plugin %q: %w", reg.Name, err)
	}

	old, existed, wasInactive, preserveInput, inst := m.installPluginGeneration(reg, p, cancel)
	installed = true
	unstopped := old
	if !existed {
		unstopped = nil
	}
	windowEnded := false
	defer func() {
		// An exit that did not end the window, a panic, leaves the
		// generation dead rather than half taken over, and no predecessor
		// running outside the registry. A window handOver ended is left as
		// it ended.
		if !windowEnded {
			m.endRegistration(ctx, p, unstopped)
		}
		m.mu.Lock()
		p.pendingSnapshots--
		m.mu.Unlock()
	}()

	if ds, ok := m.source.(delegationSource); ok {
		if policy.hasDelegation() {
			ds.SetDelegation(reg.Name, m.delegationMatcher(policy))
		} else {
			ds.SetDelegation(reg.Name, nil)
		}
	}
	if existed {
		// Stop the old instance without flushing: the new one inherits the
		// owner tag and re-declares over the same state. This also cancels its
		// subscription, ending the overlap. It stays the exit's to stop until
		// the teardown returns: each step of it is safe to repeat, so the
		// exit finishes one that panicked part way.
		m.teardown(ctx, old)
		unstopped = nil
	}
	// The new instance's first headend apply reads the maps in full rather
	// than diffing against the reconciler's record of its predecessor's, as
	// a restarted instance's does. Nothing of the old instance can apply any
	// more, so nothing re-creates that record before the new one publishes.
	p.ops.headend.ForgetApplied(p.ops.owner)

	err = m.handOver(ctx, reg, p, old, preserveInput)
	windowEnded = true
	if err != nil && !errors.Is(err, ErrStoppedBeforeTakeover) {
		return err
	}
	// A plugin stopped before it took over still holds what it was
	// granted, as a dead holder does. One that keeps its predecessor's
	// outputs -- without an input policy, or with one whose removal
	// failed and waits for its retry -- holds the behaviors its
	// predecessor claimed as well: those outputs may carry them. The
	// second case is read from the record diedTakingOver made, not from
	// the generation again, which the retry timer may have moved since.
	claims := reg.Behaviors
	recorded := err != nil && m.isUnrestored(reg.Name)
	if err != nil && (p.ops.generation() == genDeadKept || recorded) {
		claims = m.keepPredecessorClaims(reg.Name, previousClaims, reg.Behaviors)
	}
	m.commitClaims(claims, policy, previousClaims, wasInactive)
	if recorded {
		m.setUnrestoredBehaviors(reg.Name, claims)
	}
	if err != nil {
		return err
	}

	if m.snapshots != nil {
		// The replay runs on a goroutine of its own, as a restart's does,
		// not under registerMu: it waits for room in the queue of a plugin
		// that may be slow, for as long as the rib takes to replay, and an
		// Unregister, a Forget, another registration or Close would wait
		// behind it.
		m.launchRegistrationReplay(p)
	} else {
		m.publishAfterObservations(p, inst, 0)
	}

	if err := m.store.Save(reg); err != nil {
		m.logger.Error("a plugin is running but could not be persisted; "+
			"it will not survive a restart",
			zap.String("plugin", reg.Name), zap.Error(err))
		return fmt.Errorf("cplane: plugin %q is running but could not be persisted, "+
			"so it will not survive a restart: %w", reg.Name, err)
	}

	m.clearUnrestored(reg.Name)

	m.logger.Info("control-plane plugin registered",
		zap.String("plugin", reg.Name),
		zap.Bool("replaced", existed),
		zap.Int("behaviors", len(reg.Behaviors)),
		zap.Strings("capabilities", reg.Capabilities.Names()))
	return nil
}

// checkRegistrable refuses a registration the manager cannot take now: it
// is closed, or the plugin's input policy is held.
func (m *Manager) checkRegistrable(reg Registration, policy *inputPolicy) error {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return errManagerClosed
	}
	return m.checkInputRegistration(reg, policy)
}

// commitClaims makes claims a registration's claims in force, keeps the
// built-in appliers off what it claims or has delegated, and gives them
// what the codepoints it dropped kept from them.
func (m *Manager) commitClaims(claims []uint16, policy *inputPolicy, previousClaims []uint16, wasInactive bool) {
	m.exposeCommittedClaims(previousClaims, claims, wasInactive)
	m.releaseToBuiltins(droppedCodepoints(previousClaims, claims))
	if (m.claims != nil && len(claims) > 0) || (policy != nil && policy.hasDelegation()) {
		if r, ok := m.source.(BuiltinRetractor); ok {
			r.RetractClaimedFromBuiltins()
		}
	}
}

// keepPredecessorClaims claims for name, a plugin whose new instance stopped
// before it took over and that keeps its predecessor's outputs, the
// behaviors its predecessor claimed as well as those its registration asks
// for, and returns them. What the predecessor declared for a behavior the
// registration drops may still be installed, and the stopped plugin cannot
// remove it, so the paths carrying the behavior stay away from the
// built-in appliers until the plugin is registered again or unregistered,
// either of which releases them. The registration persisted names only
// its own behaviors, so a restart does not keep them.
func (m *Manager) keepPredecessorClaims(name string, previousClaims, behaviors []uint16) []uint16 {
	raw := m.rawClaims()
	union := unionCodepoints(previousClaims, behaviors)
	if raw == nil || len(union) == len(behaviors) {
		return behaviors
	}
	if err := raw.Replace(name, union); err != nil {
		m.logger.Error("could not keep the behaviors of a plugin that stopped before it took over; "+
			"routes carrying them reach the built-in appliers",
			zap.String("plugin", name), zap.Error(err))
		return behaviors
	}
	return union
}

// takeOverOwnerState decides what a new generation does with the state
// under its owner tag before its replay publishes.
//
// The state under this owner is inherited whether it came from the
// instance just torn down or from before a daemon restart, and a
// registration must remove what its capabilities or scope no longer cover.
// The plugin cannot do this itself: its own declaration of that state is
// now refused, and refused whole, so it would simply stop reconciling with
// the old entries still installed.
//
// Not gated on having replaced something: a restore goes through here with
// nothing in the registry and its predecessor's writes still pinned in the
// maps, which is the same situation. An unchanged input authority and
// byte-identical configuration let the new generation inherit the last
// complete forwarding set; with either changed the host keeps what is still
// allowed until the new one declares it (outputs_kept.go). Recheck after
// closing the old worker: its final in-flight call may have discovered an
// input/output fault.
func (m *Manager) takeOverOwnerState(ctx context.Context, reg Registration, p, old *plugin, preserveInput bool) error {
	// What the source handoff kept for the adoption of the groups goes
	// whether they were taken over or not.
	defer p.ops.groups.sources.adopt(nil)
	if debt := p.ops.handoverCleanup(); debt != cleanupNone {
		return m.flushPendingOwner(ctx, reg, p, debt)
	}
	restore := false
	if old == nil && p.firstStart {
		// Until graceful restart's decision the EVPN entries the earlier
		// run left stay, whichever way the rest of the owner's state is
		// taken over below.
		if m.awaitsRestartDecision() {
			restore = !p.ops.strictInputs
			p.ops.keepRestoredEVPN(true)
			defer m.endKeepRestoredEVPN(p)
		}
		if m.adoptRestored(ctx, reg, p) {
			return nil
		}
	}
	if old != nil && p.ops.strictInputs {
		if m.inheritPredecessor(reg, p, old, preserveInput) || m.keepPredecessor(ctx, reg, p, old) {
			return nil
		}
		return m.flushPendingOwner(ctx, reg, p, cleanupFull)
	}
	if removed, err := p.ops.pruneOutOfScope(ctx, restore, p.worker); err != nil {
		return m.failPrune(ctx, reg, p, removed, err)
	} else if removed > 0 {
		m.logger.Info("removed the state outside a plugin's new capabilities or scope",
			zap.String("plugin", reg.Name), zap.Int("removed", removed))
	}
	if !restore && p.ops.headendSweeper != nil {
		m.settleRestartDecision(p)
	}
	if p.ops.pruneFlushesOwner() {
		m.ownerFlushed(reg.Name)
	}
	return nil
}

// inheritPredecessor hands old's groups to p when the registration changed
// nothing (preserveInput) and what is installed is what old declared last. It
// reports whether it did.
//
// The old instance's groups stay installed, so the new one takes them over:
// its first epoch removes those it does not declare. What is installed is
// made what the groups record, since no epoch would repair a difference a
// failed apply left. What an earlier instance left that old had not declared
// has a bound, which only keepPredecessor carries on.
func (m *Manager) inheritPredecessor(reg Registration, p, old *plugin, preserveInput bool) bool {
	if !old.ops.decideHandoff(preserveInput && !old.ops.holdsLeft()) {
		return false
	}
	removed, err := old.ops.matchInheritedGroups()
	if err != nil {
		old.ops.handoffFlushed()
		m.logger.Warn("could not make the headends match the groups of the previous instance; keeping them until the new one declares its own",
			zap.String("plugin", reg.Name), zap.Error(err))
		return false
	}
	p.ops.inheritGroups(old.ops)
	// So is what old declared to advertise, and a binding edit old had not
	// applied yet.
	p.ops.prepareOwnerRoutes()
	m.settleRestartDecision(p)
	if removed > 0 {
		m.logger.Info("removed headends no group of the previous instance held",
			zap.String("plugin", reg.Name), zap.Int("removed", removed))
	}
	return true
}

// endKeepRestoredEVPN ends what keepRestoredEVPN(true) began. A decision
// made while the takeover ran found nothing restored to decide for, so it
// is made for the plugin here.
func (m *Manager) endKeepRestoredEVPN(p *plugin) {
	p.ops.keepRestoredEVPN(false)
	m.settleRestartDecision(p)
}

// settleRestartDecision makes the restart's decision for p if it was made
// while p was taking over, when RestartDecided could miss what p holds.
func (m *Manager) settleRestartDecision(p *plugin) {
	m.mu.Lock()
	decided, at := m.restartDecided, m.restartAt
	m.mu.Unlock()
	if decided {
		if at.IsZero() {
			at = time.Now()
		}
		p.ops.decideRestored(at)
	}
}

// awaitsRestartDecision reports whether graceful restart's decision is
// still to come (RestartDecided).
func (m *Manager) awaitsRestartDecision() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.restartDecided
}

func (m *Manager) flushPendingOwner(ctx context.Context, reg Registration, p *plugin, debt cleanupDebt) error {
	if err := p.ops.flush(debt, false); err != nil {
		return m.failPrune(ctx, reg, p, 0, err)
	}
	m.ownerFlushed(reg.Name)
	return nil
}

// failPrune handles a registration whose authorization prune could not be
// applied: some state the new capabilities or scope forbid is still installed.
// The plugin cannot clear it itself because its declaration is now refused whole.
//
// Reporting success here would claim an authorization boundary is in force
// when it is not, so it returns an error. But it first makes the store, the
// claims and the registry agree on one outcome rather than three, which the
// earlier version did not:
//
//   - The new registration is persisted. It is what the operator asked for,
//     and a restore replays it and re-runs the prune instead of reverting
//     to the old wider grants.
//   - The behavior claims stay as the new set. The plugin is dead but its
//     leftover state is still in the maps, so routes carrying its codepoint
//     must keep being withheld from the built-in appliers rather than
//     installed over that state with the wrong meaning.
//   - The plugin is removed from the running registry and recorded as
//     unrestored with this reason, so it is reported once, not as both
//     running and unrestored. Unregister retries the cleanup.
func (m *Manager) failPrune(ctx context.Context, reg Registration, p *plugin, removed int, cause error) error {
	m.teardown(ctx, p)
	// Include any escalation that arrived during adoption.
	p.ops.mu.Lock()
	if p.ops.cleanup != cleanupNone {
		m.detachedCleanup[p.name] = p.ops.cleanup
	}
	p.ops.mu.Unlock()
	m.publications.remove(reg.Name)
	m.mu.Lock()
	// Only drop the entry this call installed; a concurrent re-register
	// that already replaced it must win.
	if cur, ok := m.plugins[reg.Name]; ok && cur == p {
		delete(m.plugins, reg.Name)
	}
	m.tentativeClaims = nil
	m.mu.Unlock()
	_ = m.notifyClaimedSIDChange("", nil)

	// Persist the narrowing so a restart retries the prune rather than
	// bringing back the wider grants. A store failure here is logged, not
	// returned over the prune error: the prune failure is the one the
	// operator has to act on.
	if err := m.store.Save(reg); err != nil {
		m.logger.Error("could not persist the reduced capabilities or scope of a plugin whose prune failed; "+
			"a restart may bring back the wider grants",
			zap.String("plugin", reg.Name), zap.Error(err))
	}

	m.recordStopped(reg, fmt.Errorf("capability or scope reduction could not be applied: %w", cause))
	m.logger.Error("could not remove the state a plugin held outside its new capabilities or scope; "+
		"the plugin is stopped and that state is still installed",
		zap.String("plugin", reg.Name), zap.Int("removed", removed), zap.Error(cause))
	return fmt.Errorf("cplane: plugin %q holds state outside its new capabilities or scope that could not be removed, "+
		"so the plugin was stopped because the new grants could not be enforced: %w",
		reg.Name, cause)
}

// ReserveClaims takes the behavior claims of every stored plugin, before
// any route has been delivered.
//
// The daemon starts the demux -- and with it the built-in appliers and the
// replay of everything already in the rib -- before it restores plugins.
// A route carrying a stored plugin's behavior would therefore reach the
// built-in appliers first, which read a codepoint they do not know as an
// ordinary service SID and install an entry with the wrong meaning under
// their own owner; the plugin's own write to that prefix then collides
// with it. Claiming first closes that window, because the claim is what
// the demux consults, not the plugin's existence.
//
// A plugin that then fails to restore keeps its reservation (see Restore),
// until it is registered again, unregistered or forgotten.
func (m *Manager) ReserveClaims() error {
	return ReserveStoredClaims(m.store, m.claims, m.logger)
}

// ReserveStoredClaims is ReserveClaims for a daemon that has not built its
// manager yet. The reservation has to happen before the demux starts.
func ReserveStoredClaims(store *Store, claims BehaviorClaims, logger *zap.Logger) error {
	if store == nil || claims == nil {
		return nil
	}
	if logger == nil {
		logger = zap.NewNop()
	}
	// Read from the manifests alone. A registration whose module is
	// missing or corrupt will fail to restore, and its codepoints are
	// precisely the ones that must stay claimed -- reading the modules
	// here would drop it from the list and reserve nothing for it.
	stored, listErr := store.ListClaims()
	for _, claim := range stored {
		if err := claims.Replace(claim.Name, claim.Behaviors); err != nil {
			logger.Error("could not reserve the behaviors of a stored plugin",
				zap.String("plugin", claim.Name), zap.Error(err))
		}
	}
	return listErr
}

// Restore brings back the plugins a previous run registered.
//
// It is deliberately not fatal when one fails: a daemon that refuses to
// finish starting because a plugin is broken has turned a plugin problem
// into an outage. The failure is logged with the name, and the rest come
// up.
func (m *Manager) Restore(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	// List returns what it could read alongside the error, and that
	// partial list is the point: one unreadable manifest must not stop
	// every other plugin from coming back, or a single bad file leaves
	// the daemon holding their pinned state under owners nothing can
	// reconcile.
	regs, listErr := m.store.List()
	restoring := m.publications.beginRestore(regs)
	for _, reg := range regs {
		delegates := m.reserveInputDelegation(reg)
		err := m.Register(ctx, reg)
		if err != nil {
			m.publications.replaceIf(reg.Name, restoring, nil)
		}
		m.restoreOne(reg, delegates, err)
	}

	// A manifest that would not even load -- an older format, most often --
	// is recorded as unrestored too, so it is visible in stats rather than
	// only in a startup log line, and its state stays pinned. Its claims
	// were already reserved by ListClaims, which reads behaviors regardless
	// of version, so routes carrying its codepoint are still withheld from
	// the built-in appliers.
	// No plugin writes the entries of one whose manifest would not load,
	// so one listing serves them all.
	slotsLeft := m.headendSlotsLeft()
	for _, u := range m.store.Unloadable() {
		m.logger.Warn("a stored plugin could not be restored; its state is left in place",
			zap.String("plugin", u.Name), zap.Error(u.Reason))
		reg := Registration{Name: u.Name, Input: u.Input, Behaviors: u.Behaviors, Scope: u.Scope}
		// The record supplies the policy that was read when the manager was
		// built, if the manifest can no longer be read.
		reg = m.recordUnrestoredWith(reg, u.Reason, slotsLeft(u.Name))
		// Reserved when the manager was built, unless the manifest could
		// not be read then. A plugin restored above, whose files went
		// missing since, holds its own.
		if !m.isPluginLive(u.Name) && m.reserveInputDelegation(reg) {
			m.warnDelegationKept(u.Name)
		}
	}
	m.logWaitingDrains()
	return listErr
}

// restoreOne ends the restore of reg, whose registration returned err:
// delegates reports whether its input delegation was reserved.
func (m *Manager) restoreOne(reg Registration, delegates bool, err error) {
	if errors.Is(err, ErrStoppedBeforeTakeover) {
		// Registered, as a stopped plugin that holds its state and
		// claims. It is also listed as unrestored when the removal of
		// its state failed (diedTakingOver), until it is registered
		// again or unregistered, even if a retry succeeds meanwhile.
		m.logger.Error("a restored plugin stopped before it took over",
			zap.String("plugin", reg.Name), zap.Error(err))
		return
	}
	if err != nil {
		m.logger.Error("could not restore a plugin from the store",
			zap.String("plugin", reg.Name), zap.Error(err))
		// One that is running and only could not be saved applies
		// its routes itself.
		if delegates && !m.isPluginLive(reg.Name) {
			m.warnDelegationKept(reg.Name)
		}
		// Its behaviors are re-reserved. Register rolls its own claim
		// back when it fails -- which is right for an operator's
		// registration, where nothing was reserved before it -- but a
		// restore is the other case: the reservation was taken before
		// the demux started, precisely so routes carrying a codepoint
		// nothing implements are withheld from the built-in appliers.
		// Letting the rollback stand would hand them over to be
		// installed as ordinary service SIDs, which is forwarding that
		// is silently wrong rather than visibly absent.
		if len(reg.Behaviors) > 0 && m.claims != nil {
			if err := m.claims.Replace(reg.Name, reg.Behaviors); err != nil {
				m.logger.Error("could not keep the behaviors of a plugin that failed to restore; "+
					"routes carrying them will be installed with the wrong meaning",
					zap.String("plugin", reg.Name), zap.Error(err))
			} else {
				m.logger.Warn("keeping the behaviors of a plugin that could not be restored; "+
					"routes carrying them are not installed until it is registered again",
					zap.String("plugin", reg.Name), zap.Uint16s("behaviors", reg.Behaviors))
			}
		}
		// Recorded so it is visible. The daemon is still holding its
		// state and its claim; an operator who cannot see that has no
		// way to connect the routes going nowhere to the plugin that
		// failed to start.
		m.recordStopped(reg, err)
		return
	}
	m.clearUnrestored(reg.Name)
	m.logger.Info("restored a control-plane plugin from the store",
		zap.String("plugin", reg.Name))
}

// warnDelegationKept logs that the routes delegated to a plugin that could not
// be restored are still withheld from the built-in appliers.
func (m *Manager) warnDelegationKept(name string) {
	m.logger.Warn("keeping the MUP and EVPN routes delegated to a plugin that could not be restored away from the built-in appliers; "+
		"they are not updated until it is restored or unregistered",
		zap.String("plugin", name))
}

// UnrestoredPlugin is a plugin the store held that would not start.
type UnrestoredPlugin struct {
	input *v1.CplaneInputPolicy
	Name  string
	// Behaviors are the codepoints still claimed on its behalf, which is
	// why routes carrying them reach nothing.
	Behaviors []uint16
	// Reason is why it would not start, in the operator's words.
	Reason string
	// Since is when the attempt failed.
	Since time.Time
	// Waiting are its draining local SIDs (Unrestored fills them in).
	Waiting []WaitingDrain
	// scope is the grant the failed registration held. Its slots and
	// locators stay reserved against another plugin taking them while this
	// one's state is still pinned in the maps. Empty for a manifest that
	// would not even load, since its scope was never parsed.
	scope Scope
	// headendSlots holds the plugin slots the headend entries it left in
	// the maps point at, as headend v4 and v6 slots, read when it was
	// recorded after a failure. They stay reserved as its scope does.
	headendSlots Scope
}

// recordUnrestored records reg as not restored and returns it with the scope
// and the input policy of the name's previous record where it has none.
func (m *Manager) recordUnrestored(reg Registration, cause error) Registration {
	return m.recordUnrestoredWith(reg, cause, headendSlotsRead{})
}

// recordStopped is recordUnrestored for a plugin whose state stays in the
// maps after a failure: a failed prune, a restore that failed, a removal
// that waits for its retry. The slots its headend entries point at stay
// reserved with the record. Reading them lists the headend maps once per
// family; it runs on those failures only, not on the paths a running plugin
// takes. A start records the plugins whose manifest would not load and the
// owners of forwarding state from one listing instead (headendSlotsLeft).
func (m *Manager) recordStopped(reg Registration, cause error) Registration {
	return m.recordUnrestoredWith(reg, cause, m.headendSlotsInUse(reg.Name))
}

func (m *Manager) recordUnrestoredWith(reg Registration, cause error, read headendSlotsRead) Registration {
	headendSlots := read.slots
	m.unrestoredMu.Lock()
	defer m.unrestoredMu.Unlock()
	if old, ok := m.unrestored[reg.Name]; ok {
		if reg.Scope.Empty() {
			reg.Scope = old.scope
		}
		if reg.Input == nil {
			reg.Input = old.input
		}
		// A family whose maps were not read -- a registration awaiting
		// restore reads none, a failed listing leaves one out -- keeps the
		// slots an earlier record read: the entries may still be there.
		if !read.v4 {
			headendSlots.HeadendV4Slots = old.headendSlots.HeadendV4Slots
		}
		if !read.v6 {
			headendSlots.HeadendV6Slots = old.headendSlots.HeadendV6Slots
		}
	}
	m.unrestored[reg.Name] = UnrestoredPlugin{
		Name:         reg.Name,
		input:        reg.Input,
		Behaviors:    append([]uint16(nil), reg.Behaviors...),
		Reason:       cause.Error(),
		Since:        time.Now(),
		scope:        reg.Scope,
		headendSlots: headendSlots,
	}
	return reg
}

// headendSlotsRead is what headendSlotsInUse read: the slots, and for each
// family whether its maps were read.
type headendSlotsRead struct {
	slots  Scope
	v4, v6 bool
}

// headendSlotsInUse returns the plugin slots the headend entries owned by
// name point at, as the headend slots of a scope. A family whose maps
// cannot be read is left out, marked unread, and the failure logged: the
// record keeps that family's slots from the name's earlier record, and
// still reserves the plugin's scope.
func (m *Manager) headendSlotsInUse(name string) headendSlotsRead {
	var out headendSlotsRead
	owner := bpf.OwnerPluginBundle(name)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		held, err := m.headend.OwnedEntries(owner, af)
		if err != nil {
			m.logger.Warn("could not read the headend entries a stopped plugin left; "+
				"the slots they use are reserved only as far as its scope covers them",
				zap.String("plugin", name), zap.Error(err))
			continue
		}
		out.set(af, pluginHeadendSlots(held))
	}
	return out
}

// headendSlotsLeft lists the headend maps once, at its first call, and
// returns what headendSlotsInUse would return for a plugin, from that
// listing. It is for the records of a start, where many plugins are
// recorded and nothing writes their entries in between.
func (m *Manager) headendSlotsLeft() func(name string) headendSlotsRead {
	var (
		listed  bool
		byOwner [2]map[bpf.OwnerTag][]HeadendDesired
		read    [2]bool
	)
	families := [2]AddressFamily{AFv4, AFv6}
	return func(name string) headendSlotsRead {
		if !listed {
			listed = true
			for i, af := range families {
				held, err := m.headend.EntriesByOwner(af)
				if err != nil {
					m.logger.Warn("could not read the headend entries the stopped plugins left; "+
						"the slots they use are reserved only as far as their scopes cover them", zap.Error(err))
					continue
				}
				byOwner[i], read[i] = held, true
			}
		}
		var out headendSlotsRead
		owner := bpf.OwnerPluginBundle(name)
		for i, af := range families {
			if read[i] {
				out.set(af, pluginHeadendSlots(byOwner[i][owner]))
			}
		}
		return out
	}
}

// set records the slots read for one family.
func (r *headendSlotsRead) set(af AddressFamily, slots []uint32) {
	if af == AFv4 {
		r.slots.HeadendV4Slots, r.v4 = slots, true
	} else {
		r.slots.HeadendV6Slots, r.v6 = slots, true
	}
}

// pluginHeadendSlots returns the plugin slots held entries point at, sorted.
func pluginHeadendSlots(held []HeadendDesired) []uint32 {
	slots := map[uint32]struct{}{}
	for _, d := range held {
		if d.Entry != nil && isPluginHeadendSlot(d.Entry.Mode) {
			slots[uint32(d.Entry.Mode)] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(slots))
}

// isUnrestored reports whether name is recorded as unrestored.
func (m *Manager) isUnrestored(name string) bool {
	m.unrestoredMu.Lock()
	defer m.unrestoredMu.Unlock()
	_, ok := m.unrestored[name]
	return ok
}

// setUnrestoredBehaviors records behaviors as the codepoints claimed on
// behalf of name's unrestored record.
func (m *Manager) setUnrestoredBehaviors(name string, behaviors []uint16) {
	m.unrestoredMu.Lock()
	defer m.unrestoredMu.Unlock()
	if u, ok := m.unrestored[name]; ok {
		u.Behaviors = slices.Clone(behaviors)
		m.unrestored[name] = u
	}
}

func (m *Manager) clearUnrestored(name string) {
	m.unrestoredMu.Lock()
	defer m.unrestoredMu.Unlock()
	delete(m.unrestored, name)
}

// Unrestored lists the plugins recorded as not restored, sorted by name:
// those that would not start or that a failed prune stopped, and those the
// store or an inventory holds that have not been started yet. One that runs
// again is still listed when that registration could not be persisted. The
// entries are the caller's own copies, without the input policy and scope the
// manager keeps reserved for the plugin.
func (m *Manager) Unrestored() []UnrestoredPlugin {
	m.unrestoredMu.Lock()
	out := make([]UnrestoredPlugin, 0, len(m.unrestored))
	for _, u := range m.unrestored {
		u.Behaviors = slices.Clone(u.Behaviors)
		u.input, u.scope, u.headendSlots = nil, Scope{}, Scope{}
		out = append(out, u)
	}
	m.unrestoredMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	for i := range out {
		out[i].Waiting = m.WaitingDrains(out[i].Name)
	}
	return out
}

// Forget removes a plugin that would not start: it drops it from the store,
// releases the claim and the delegation it was holding, and stops reporting it.
// When the store cannot drop it, everything stays held and Forget can be retried.
//
// It is the counterpart of Unregister for something that never ran. The
// state it left in the maps is not touched. Plugins with tracked forwarding
// state must use Unregister, which can clean up without loading their WASM.
func (m *Manager) Forget(name string) error {
	return m.forget(name, false)
}

// ForceForget allows an operator to release the claims of an unrestored
// plugin when its headends cannot be removed. All other guards still apply.
func (m *Manager) ForceForget(name string) error {
	return m.forget(name, true)
}

func (m *Manager) forget(name string, force bool) error {
	m.registerMu.Lock()
	defer m.registerMu.Unlock()

	// A running plugin is refused first, whether or not it is also recorded
	// unrestored, so a caller is not told that a plugin that runs is gone.
	// It can be both: a re-registration that published the new instance but
	// then failed to persist it returns before clearing the old unrestored
	// record. Forgetting it would release its claim and store entry and drop
	// it from the registry without tearing the worker down, leaking a running
	// instance. Unregister stops it cleanly.
	m.mu.Lock()
	_, running := m.plugins[name]
	m.mu.Unlock()
	if running {
		return fmt.Errorf("cplane: %w: %q is running; Unregister it rather than Forget", ErrPluginInUse, name)
	}
	m.unrestoredMu.Lock()
	record, held := m.unrestored[name]
	m.unrestoredMu.Unlock()
	if !held {
		return fmt.Errorf("cplane: %w: %q is not one that failed to restore",
			ErrPluginNotRegistered, name)
	}
	owners, err := m.forwardingOwners()
	if err != nil {
		return err
	}
	if m.mapBook.registry != nil && len(m.mapBook.registry.OwnerMaps(name)) != 0 {
		return fmt.Errorf("%w: unregister %q to remove maps", ErrPluginInUse, name)
	}
	if s := m.policies.owners[name]; s != nil && len(s.installed) > 0 {
		return fmt.Errorf("%w: unregister %q to remove SR Policies", ErrPluginInUse, name)
	}
	if owners[bpf.OwnerPluginBundle(name)] {
		return fmt.Errorf("cplane: %w: %q holds forwarding inventory; Unregister it to clean up", ErrPluginInUse, name)
	}
	owner := bpf.OwnerPluginBundle(name)
	hasHeadends, readErr := m.headend.HasOwner(owner)
	if readErr != nil && !force {
		return readErr
	}
	if hasHeadends && !force {
		return fmt.Errorf("%w: unregister %q to remove its headends", ErrPluginInUse, name)
	}
	if m.localSIDs.LiveCount(owner) > 0 || m.localSIDs.HoldsDraining(owner) {
		return fmt.Errorf("cplane: %w: %q still holds local SID inventory; Unregister it to clean up its state",
			ErrPluginInUse, name)
	}
	if err := m.store.Remove(name); err != nil {
		return fmt.Errorf("cplane: remove plugin %q from the store: %w", name, err)
	}
	m.applyMu.Lock()
	m.policies.forget(name)
	delete(m.headendHolds, bpf.OwnerPluginBundle(name))
	m.applyMu.Unlock()
	// A refresh sends routes that did not change again too, so there is none
	// for a plugin that kept no route away from the built-in appliers.
	m.releaseReservations(name, slices.ContainsFunc(record.input.GetContexts(), contextDelegates))
	// Belt and suspenders: a plugin recorded as unrestored should not also be
	// in the running registry (the guard above refuses that), and failPrune
	// removes the dead entry before recording. This delete covers any residual
	// path that left a dead entry behind, so Forget cannot leave one reporting
	// the plugin through List.
	m.mu.Lock()
	delete(m.plugins, name)
	m.mu.Unlock()
	if readErr != nil {
		m.logger.Warn("forced forget left any headends and their owner records in place because ownership could not be read",
			zap.String("plugin", name), zap.String("owner", string(owner)), zap.Error(readErr))
	} else if hasHeadends {
		m.logger.Warn("forced forget left headends or their owner records in the maps",
			zap.String("plugin", name), zap.String("owner", string(owner)))
	}
	m.logger.Info("forgot a control-plane plugin that could not be restored",
		zap.String("plugin", name))
	return nil
}

// build instantiates a plugin and its delivery worker without publishing
// it. The plugin takes over the compilation cache lease; on an error build
// releases it.
func (m *Manager) build(ctx context.Context, reg Registration, cache wazero.CompilationCache, lease *compilationCacheLease) (*plugin, error) {
	p, err := m.buildPlugin(ctx, reg, cache, lease)
	if err != nil {
		_ = lease.release(ctx)
	}
	return p, err
}

func (m *Manager) buildPlugin(ctx context.Context, reg Registration, cache wazero.CompilationCache, lease *compilationCacheLease) (*plugin, error) {
	policy, err := parseInputPolicy(reg.Input, reg.Families)
	if err != nil {
		return nil, err
	}
	config, err := inputEnvelope(policy, reg)
	if err != nil {
		return nil, err
	}
	// Local SIDs declared from configure are answered through the worker
	// like any other event. configure runs during instantiation, before
	// there is a worker, but nothing it declares is applied until
	// publication -- which happens after the worker exists -- so the reply
	// is queued rather than lost.
	var built *plugin
	onLocalSIDs := func(sids []AllocatedSID, handed, lost func()) bool {
		if built == nil {
			return false
		}
		return m.deliverLocalSIDs(built, sids, handed, lost)
	}

	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:    bpf.OwnerPluginBundle(reg.Name),
		Services: m.services, Policy: policy, ResolveMUPInstance: m.resolveMUPInstance,
		VRFs:              m.vrfs,
		HeadendReconciler: m.headend,
		Leases:            m.leases,
		EncapSource:       m.encapSource,
		Logger:            m.logger.Named("plugin." + reg.Name),
		ApplyMutex:        &m.applyMu,
		takingOver:        true,
		Capabilities:      reg.Capabilities,
		Guard:             NewGuard(reg.Scope, m.locatorInfo, m.vrfBindings),
		Behaviors:         reg.Behaviors,
		Quotas:            m.quotas,
		Advertise:         m.advertise,
		LocalSIDs:         m.localSIDs,
		OnLocalSIDNotice:  onLocalSIDs,
		StrictInputs:      policy != nil,
	})
	if err != nil {
		return nil, err
	}
	ops.headendHolds = m.headendHolds
	ops.paths = m.paths
	ops.mapBook, ops.mapHandles = &m.mapBook, reg.mapHandles
	if reg.Capabilities.Has(wasm.CapPublish) {
		ops.publications = &m.publications
	}
	ops.policies, ops.policyName = &m.policies, reg.Name
	var sources *sourceTracker
	if policy != nil {
		sources = newSourceTracker(policy, ops.logger)
		ops.groups.sources = sources
		if m.store != nil {
			ops.markGroups = func() error { return m.store.MarkGroups(reg.Name) }
		}
	}
	inst, err := m.instantiate(ctx, reg, config, ops, cache)
	if err != nil {
		// Instantiate closed its failed runtime; build releases only this
		// candidate's lease.
		return nil, err
	}
	p := &plugin{name: reg.Name, reg: reg, inst: inst, ops: ops, counters: newCounters(), config: config, compilationCache: cache, cacheLease: lease}
	onFail := func(err error) { m.instanceFailed(p, err) }
	if policy != nil {
		p.input = &inputDelivery{policy: policy, sources: sources, skipped: func(r *v1.PluginRoute) { m.noteUnnamedRoute(p, r) }}
		onFail = sweepBeforeFail(ops, onFail)
	}
	interval := reg.TickInterval
	if interval > 0 && interval < MinTickInterval {
		interval = MinTickInterval
	}
	p.worker = newWorker(reg.Name, m.logger, inst.HandleEvents,
		onFail,
		func(status *v1.PluginEventStatus) { m.delivered(p, status) },
		func() error { return m.tick(p) },
		interval,
		// Declarations that could not be applied when the plugin went live
		// are retried here, on the worker rather than the watch goroutine.
		// A restored plugin declares from configure, before an operator
		// has registered the locator it names; this is what lets the first
		// event afterwards repair that instead of leaving it lost.
		func() {
			if m.retryForwardingCleanup != nil {
				m.retryForwardingCleanup()
			}
			ops.RetryPending()
			ops.RetryLocalSIDNotices()
			ops.sweepCondemned(false, true)
			m.mu.Lock()
			m.repayInputRecoveryLocked(p)
			m.mu.Unlock()
		})

	ops.observations = m.newObservations(p, inst)
	// What is still queued when the plugin is stopped goes nowhere: a
	// stopped plugin's instance is not called again.
	ops.routeWake = p.worker.routeWake
	p.worker.halted = p.isDead
	if policy != nil {
		p.worker.maxBatchEvents = policy.maxBatchEvents
		p.worker.maxBatchBytes = reg.Limits.MaxBufferBytes
		if p.worker.maxBatchBytes <= 0 {
			p.worker.maxBatchBytes = wasm.DefaultLimits().MaxBufferBytes
		}
		contexts := &v1.PluginRoute{}
		for _, c := range policy.spec.Contexts {
			contexts.Contexts = append(contexts.Contexts, c.Name)
		}
		p.worker.contextBytes = proto.Size(contexts)
		p.worker.afterBatch = ops.sweepDelivered
		p.worker.onDrop = func(batch *v1.PluginEventBatch) { m.dropInput(p, batch) }
		p.worker.onSuperseded = func(batch *v1.PluginEventBatch) {
			sources.superseded(batch.Events[0].GetSequence())
		}
		p.worker.replaceable = func(batch *v1.PluginEventBatch) bool {
			return policy.shows(batch.Events[0].GetRoute())
		}
		p.worker.onUnhandled = func() { m.replacedUndelivered(p) }
		p.input.sweeper = startSweeper(func() time.Time { return m.sweepSources(p) })
		sources.wake = p.input.sweeper.wake
	}
	p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
		for _, ev := range batch.Events {
			if ev.Kind == v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY && ev.ReplaySource == ReplaySourceBGP {
				ops.beginInputReplay()
				// A replay that began during a cleanup asked for another.
				m.mu.Lock()
				m.replayBegunLocked(p)
				m.armInputRecoveryLocked(p)
				m.mu.Unlock()
			}
		}
		return p.input.prepare(batch)
	}
	p.worker.onInputError = func(err error) {
		if cleanupErr := m.failInputStrictly(p, err.Error()); cleanupErr != nil {
			m.logger.Error("input cleanup failed", zap.Error(cleanupErr))
		}
	}
	built = p
	return p, nil
}

// restoreClaims puts a plugin's previous behaviors back after a failed
// registration.
func (m *Manager) restoreClaims(name string, behaviors []uint16) {
	raw := m.rawClaims()
	if raw == nil {
		m.clearTentativeClaims()
		return
	}
	err := raw.Replace(name, behaviors)
	m.clearTentativeClaims()
	if err != nil {
		// Nothing else can hold them -- they were this plugin's a moment
		// ago -- so this should not happen; say so loudly if it does,
		// because the running instance is now unprotected.
		m.logger.Error("could not restore the behavior claims of a running plugin",
			zap.String("plugin", name), zap.Error(err))
		return
	}
	_ = m.notifyClaimedSIDChange("", nil)
	if source, ok := m.source.(BuiltinClaimRefresher); ok {
		source.RefreshBuiltinClaims()
	}
}

// Unregister stops a plugin and removes the state it owns.
//
// Unlike a crash, this is deliberate: the operator is taking the plugin
// away, so its entries go with it rather than being left for a restart to
// reclaim.
func (m *Manager) Unregister(ctx context.Context, name string) error {
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	m.mu.Lock()
	p, ok := m.plugins[name]
	delete(m.plugins, name)
	m.mu.Unlock()
	if !ok {
		return m.unregisterUnrestored(name)
	}

	// Order matters. Delivery stops first so nothing new is declared, then
	// the instance closes, then what it owns is removed. Removing state
	// while the plugin can still write would race with a declaration
	// already in flight.
	m.teardown(ctx, p)
	m.publications.remove(name)

	// The flush comes before anything is given up, because a failed flush
	// has to stay retryable. Releasing the claim first would hand the
	// routes back to the built-in appliers while the plugin's state is
	// still installed, and removing it from the store first would mean a
	// restart does not even bring back the plugin whose state was left
	// behind.
	m.detachedCleanup[name] = cleanupFull
	err := p.ops.Flush()
	if err == nil {
		err = m.releaseMaps(name)
	}
	if err != nil {
		// It is out of the registry and its instance is closed, so it is
		// no longer running; the state it could not remove is what is left
		// to deal with. Put it back so the operator can retry.
		p.ops.removalFailed()
		m.mu.Lock()
		if _, taken := m.plugins[name]; !taken {
			// Removal failed, a dead state: the instance is closed and the
			// worker stopped, so nothing about it is running. It is back in
			// the registry only so the operator can see the state it could
			// not remove and retry the removal.
			m.plugins[name] = p
		}
		m.mu.Unlock()
		m.notifyPluginClaimsOffline(name)
		return fmt.Errorf("cplane: flush plugin %q: %w", name, err)
	}
	m.ownerFlushed(name)
	m.applyMu.Lock()
	m.policies.forget(name)
	m.applyMu.Unlock()

	if err := m.store.Remove(name); err != nil {
		// Keep a stopped registration and its claims until the durable
		// removal succeeds, so an operator can see the failure and retry.
		p.ops.removalFailed()
		m.mu.Lock()
		m.plugins[name] = p
		m.mu.Unlock()
		m.notifyPluginClaimsOffline(name)
		return fmt.Errorf("cplane: remove plugin %q from store: %w", name, err)
	}
	m.releaseReservations(name, true)
	m.logger.Info("control-plane plugin unregistered", zap.String("plugin", name))
	return nil
}

// releaseReservations gives up what is held for a plugin that is gone: its
// delegation, its behavior claims, what is remembered of its refused outputs
// and of a flush it still owed, and the record of a failed restore, which
// reserves its grants and input policy. A running plugin still has that record
// when the registration that started it could not be saved. Every way a plugin
// leaves ends here, once the store has dropped it, so a restart reserves
// nothing either. With refresh, the built-in appliers get back what the
// delegation kept from them.
func (m *Manager) releaseReservations(name string, refresh bool) {
	m.advertise.releaseIntent(bpf.OwnerPluginBundle(name), false)
	if ds, ok := m.source.(delegationSource); ok {
		ds.SetDelegation(name, nil)
		if source, ok := m.source.(BuiltinClaimRefresher); ok && refresh {
			source.RefreshBuiltinClaims()
		}
	}
	if m.claims != nil {
		// Keep behavior claims through the refresh above so it cannot
		// re-advertise retained paths matching those claims. After release,
		// live updates, refreshes and RIB replay use the current claims and
		// delegation; they may deliver those paths with built-in semantics.
		// The release itself hands over only the other paths of their
		// prefixes, which the claims kept from the built-in appliers.
		released := m.claims.Claims(name)
		m.claims.Release(name)
		m.releaseToBuiltins(released)
	}
	m.dropRefusal(name)
	delete(m.detachedCleanup, name)
	m.clearUnrestored(name)
}

// releaseToBuiltins tells the source that the claims on codepoints were
// released.
func (m *Manager) releaseToBuiltins(codepoints []uint16) {
	if len(codepoints) == 0 {
		return
	}
	if r, ok := m.source.(BuiltinClaimReleaser); ok {
		r.ReleaseBuiltinClaims(codepoints)
	}
}

// teardown stops delivery and closes an instance without touching the
// state it wrote. Each step is safe to repeat, so a teardown that panicked
// part way can be run again to finish it (a registration's exit does).
func (m *Manager) teardown(ctx context.Context, p *plugin) {
	m.mu.Lock()
	cancel := p.cancel
	p.cancel = nil
	m.cancelGroupResyncLocked(p)
	m.cancelInputRecoveryLocked(p)
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if p.worker != nil {
		// Waits for the batch already inside the guest, so the instance is
		// not closed out from under a running call.
		p.worker.close()
		if o := p.ops.observations; o != nil {
			o.mu.Lock()
			o.stopSourcesLocked()
			o.mu.Unlock()
		}
		m.publications.unsubscribe(p)
		if p.worker.abandon() {
			// Accepted and never delivered: a successor must not inherit
			// what these ops installed.
			p.ops.markUndelivered()
		}
		// No late hand can follow it to a successor any more.
		p.input.tracker().detach()
	}
	if p.input != nil && p.input.sweeper != nil {
		// No delivery will return any more: every condemned group goes
		// now, before a successor can take the groups over.
		p.input.sweeper.close()
		p.ops.settleCondemned()
	}
	if p.ops.mapSweeper != nil {
		p.ops.mapSweeper.close()
	}
	if p.ops.policySweeper != nil {
		p.ops.policySweeper.close()
	}
	if p.ops.headendSweeper != nil {
		p.ops.headendSweeper.close()
	}
	if err := p.inst.Close(ctx); err != nil {
		m.logger.Warn("closing plugin instance", zap.String("plugin", p.name), zap.Error(err))
	}
	if err := p.cacheLease.release(ctx); err != nil {
		m.logger.Warn("closing plugin compilation cache", zap.String("plugin", p.name), zap.Error(err))
	}
	p.ops.retire()
}

// Close stops every plugin. It does not flush: a daemon shutting down
// leaves the data plane as it stands, and only an explicit unregister
// means the state should go away. Close is terminal: later registrations fail.
func (m *Manager) Close(ctx context.Context) {
	// The drain loop is stopped first and waited for, so no plugin is
	// advanced while, or after, it is torn down.
	m.stopDrainLoop()
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	m.mu.Lock()
	m.closed = true
	plugins := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		plugins = append(plugins, p)
	}
	m.plugins = make(map[string]*plugin)
	m.mu.Unlock()

	for _, p := range plugins {
		m.teardown(ctx, p)
		m.publications.remove(p.name)
	}
}

// List returns the registered plugin names.
func (m *Manager) List() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.plugins))
	for name := range m.plugins {
		out = append(out, name)
	}
	return out
}

// instanceFailed handles a call into the guest that did not return
// normally: a trap, or a budget overrun.
//
// Either way the instance is gone -- wazero closes the module when its
// context is cancelled, and a trap leaves it unusable -- so the plugin is
// re-instantiated rather than left in place. Its state is kept: the
// replacement re-declares over it, which is why a crash costs nothing but
// the events in flight.
func (m *Manager) instanceFailed(p *plugin, cause error) {
	m.mu.Lock()
	current, ok := m.plugins[p.name]
	if !ok || current != p {
		// Already replaced or removed; nothing to restart. The call it
		// failed was not processed.
		m.mu.Unlock()
		m.replacedUnhandled(p)
		return
	}
	switch p.ops.generation() {
	case genHolds:
	case genTakingOver, genHandingOver:
		// It does not hold the owner yet: neither a restart nor an input
		// cleanup may touch what its predecessor may still write. It dies.
		m.mu.Unlock()
		m.markPluginDead(p)
		m.logger.Error("a replacing control-plane plugin failed before it took over; it is stopped, not restarted",
			zap.String("plugin", p.name), zap.Error(cause))
		return
	default:
		// Dead already (a second failure queued behind the first) or
		// retired: nothing to restart.
		m.mu.Unlock()
		return
	}
	// A failed tick need not have an outstanding delivery. Reserve recovery
	// before rebuilding or closing the old instance can expose a false idle.
	// The restart's replay is reserved as unbegun too: the replay the trap
	// asks for (handleTrapInput) is that one, so the sweeper must not
	// launch another meanwhile. The launch counts its own, and this
	// goroutine is the worker's, so the replay cannot begin before the
	// reservation goes.
	p.pendingSnapshots++
	p.replaysUnbegun++
	defer func() {
		m.mu.Lock()
		p.pendingSnapshots--
		m.replayBegunLocked(p)
		m.mu.Unlock()
	}()
	p.restarts++
	if errors.As(cause, new(tickFailure)) {
		p.tickFailures++
	}
	restarts := p.restartCountLocked()
	reg := p.reg
	m.mu.Unlock()

	p.ops.DiscardTransactions()
	m.publications.unsubscribe(p)
	if p.reg.Input == nil {
		p.ops.invalidatePublications(true)
	}
	if !m.handleTrapInput(p, restarts, cause) {
		return
	}
	if m.replaced(p) {
		m.replacedUnhandled(p)
		return
	}

	m.logger.Warn("restarting a control-plane plugin after a failed call",
		zap.String("plugin", p.name),
		zap.Int("restart", restarts),
		zap.Error(cause))

	// The ops outlive the instance -- the owner tag and the state under it
	// belong to the registration -- but two things do not, and this is
	// where they are reset.
	//
	// The record of which SID addresses the plugin has been told is one:
	// the replacement knows nothing, and suppressing the notification
	// because its predecessor had it would leave it holding SIDs it cannot
	// advertise. Publication is the other: what the replacement declares
	// from configure is held until it is running, so an instantiation that
	// fails halfway cannot prune the state its predecessor left behind on
	// its way out.
	p.ops.BeginInstance()

	ctx := context.Background()
	inst, err := m.instantiate(ctx, reg, p.config, p.ops, p.compilationCache)
	if err != nil {
		m.markPluginDead(p)
		if m.replaced(p) {
			m.replacedUnhandled(p)
		}
		m.logger.Error("could not re-instantiate a control-plane plugin",
			zap.String("plugin", p.name), zap.Error(err))
		return
	}

	m.mu.Lock()
	if current, ok := m.plugins[p.name]; !ok || current != p {
		// Replaced while we were rebuilding; drop what we just made and
		// escalate the unhandled trap to the active generation.
		m.mu.Unlock()
		_ = inst.Close(ctx)
		m.replacedUnhandled(p)
		return
	}
	old := p.inst
	// The failed instance's memory figure outlives it: an instance lost to
	// running out of memory is the one an operator most needs to see. It is
	// kept before the swap so no stats read sees the peak go down.
	p.counters.retired(instanceMemory(old))
	p.inst = inst
	p.replayed = false
	p.worker.handler = inst.HandleEvents
	m.mu.Unlock()
	m.observeRestart(p, inst)
	p.counters.restarted()

	if err := old.Close(ctx); err != nil {
		m.logger.Debug("closing the failed instance", zap.String("plugin", p.name), zap.Error(err))
	}

	// The replacement remembers nothing, so it has to be told what the
	// network looks like before anything it declares is applied. Its
	// declarations stay held until then: the queue still holds events
	// meant for the instance that died, and a set built from those alone
	// would prune everything else this plugin owns before the replay could
	// restate it.
	//
	// It runs on a goroutine of its own because this is the worker
	// goroutine: the snapshot is delivered through the same queue and
	// would deadlock against itself.
	m.mu.Lock()
	m.launchSnapshotLocked(p, func() {
		if m.snapshots == nil {
			m.publishAfterObservations(p, inst, 0)
		}
	})
	m.mu.Unlock()
}

// handleTrapInput runs the input-policy cleanup or final death transition
// after a failed plugin call. It reports whether instanceFailed should
// continue restarting the instance.
func (m *Manager) handleTrapInput(p *plugin, restarts int, cause error) bool {
	if restarts > maxRestarts {
		m.markPluginDeadOf(p, cause.Error())
		m.logger.Error("control-plane plugin stopped after repeated failures; "+deadStateFate(p.reg),
			zap.String("plugin", p.name),
			zap.Int("restarts", restarts-1),
			zap.Error(cause))
		return false
	}
	if p.reg.Input == nil {
		return true
	}
	if err := p.ops.failInputSparing(cause.Error()); err != nil {
		if !p.ops.perGroup() {
			m.markPluginDeadOf(p, cause.Error())
			return false
		}
		m.logger.Warn("sparing input cleanup after a failed call could not finish; retrying",
			zap.String("plugin", p.name), zap.Error(err))
	}
	return true
}

// launchSnapshotLocked publishes the pending work before starting its
// goroutine. The caller holds m.mu, so stats cannot observe an idle gap.
func (m *Manager) launchSnapshotLocked(p *plugin, after func()) {
	p.pendingSnapshots++
	p.replaysUnbegun++
	go func() {
		defer func() {
			m.mu.Lock()
			p.pendingSnapshots--
			m.mu.Unlock()
		}()
		m.runSnapshot(p)
		if after != nil {
			after()
		}
	}()
}

// launchRegistrationReplay starts the replay of a registration on a
// goroutine of its own. It begins here, before Register returns: from then
// on live events are held behind the replay, as they were when Register
// queued the whole replay itself, so none reaches the new plugin ahead of
// the start of the replay that would clear it. It is reserved under m.mu
// before the registration's own reservation goes, so no stats read sees the
// plugin idle between, and in the worker until the replay has queued all it
// replays, so WaitIdle and WaitRestored after Register still cover it. It
// is counted in replaysUnbegun from then on, as every launched replay is,
// so a recovery asked for before the worker handles its start waits for it
// rather than launching a second.
func (m *Manager) launchRegistrationReplay(p *plugin) {
	m.mu.Lock()
	p.pendingSnapshots++
	p.replaysUnbegun++
	m.mu.Unlock()
	p.worker.reserve()
	inst, epoch, begun := m.beginReplay(p)
	go func() {
		defer func() {
			p.worker.settle()
			m.mu.Lock()
			p.pendingSnapshots--
			m.mu.Unlock()
		}()
		if begun {
			m.replay(p, inst, epoch)
		}
	}()
}

// repayInputRecoveryLocked transfers completed cleanup's replay request to
// pending delivery atomically with stats. While a replay launched before
// has not begun, or a drop owes one that is about to be launched, the
// request stays: that replay begins after the request was made, and
// another launched now would leave it unpublished (snapshot owes the
// next). Every loss owes its replay before it makes the request, and
// every debt has a repayer to come (deliverLocalSIDs's too). The caller
// holds m.mu.
func (m *Manager) repayInputRecoveryLocked(p *plugin) {
	if m.plugins[p.name] != p || p.isDead() || p.replaysUnbegun > 0 || p.worker.owesReplay() || !p.ops.takeInputRecoveryReplay() {
		return
	}
	m.launchSnapshotLocked(p, nil)
}

// replayBegunLocked records that the worker handled a replay's start, or
// that a replay ended without one. A recovery request it held back is
// taken now if it still stands. The caller holds m.mu.
func (m *Manager) replayBegunLocked(p *plugin) {
	if p.replaysUnbegun > 0 {
		p.replaysUnbegun--
	}
	m.repayInputRecoveryLocked(p)
}

// repaySnapshotDebt transfers debt to pending work under the same lock used
// by stats. Clearing the worker's debt before this handoff would falsely
// report a complete view until the replay goroutine was scheduled.
func (m *Manager) repaySnapshotDebt(p *plugin) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.plugins[p.name] != p || p.isDead() || !p.worker.takeSnapshotDebt() {
		return
	}
	m.launchSnapshotLocked(p, nil)
}

const (
	snapshotRetryMin = 100 * time.Millisecond
	snapshotRetryMax = 5 * time.Second
)

// snapshot rebuilds a plugin's view from the rib.
//
// A plugin that declares desired sets cannot work from a partial view: its
// next declaration is a statement about the whole set, so a route it never
// saw is a route it prunes. Anything that leaves a hole -- a restart, a
// dropped batch -- therefore has to be followed by this rather than by the
// next live update.
//
// Delivery blocks rather than dropping, which is safe because this does
// not run on the BGP watch goroutine.
func (m *Manager) snapshot(p *plugin) {
	m.mu.Lock()
	p.replaysUnbegun++
	m.mu.Unlock()
	m.runSnapshot(p)
}

// runSnapshot is snapshot for a replay counted in replaysUnbegun: the
// worker's handling of its start ends the count, or the replay does when
// it queues none.
func (m *Manager) runSnapshot(p *plugin) {
	if inst, epoch, begun := m.beginReplay(p); begun {
		m.replay(p, inst, epoch)
	}
}

// beginReplay starts holding live events for a replay of p, counted in
// replaysUnbegun, and reports the instance and snapshot epoch it replays
// to. It reports false when no replay is to run, and then ends the count:
// p is replaced, dead or not yet holding its owner, another replay runs
// (which owes this one), or the worker stopped while it waited out a retry
// delay. Otherwise replay must follow, which ends the hold.
func (m *Manager) beginReplay(p *plugin) (pluginInstance, uint64, bool) {
	m.mu.Lock()
	if current := m.plugins[p.name]; current != p || p.ops.generation() != genHolds {
		m.replayBegunLocked(p)
		m.mu.Unlock()
		return nil, 0, false
	}
	if p.snapshotting {
		// One is already running. Ask for another afterwards while holding
		// m.mu so the finishing snapshot's repaySnapshotDebt cannot miss it.
		p.worker.owe()
		m.replayBegunLocked(p)
		m.mu.Unlock()
		return nil, 0, false
	}
	p.snapshotting = true
	for {
		if m.plugins[p.name] != p || p.isDead() {
			p.snapshotting = false
			m.replayBegunLocked(p)
			m.mu.Unlock()
			return nil, 0, false
		}
		delay := time.Until(p.snapshotRetryAt)
		if delay <= 0 {
			break
		}
		m.mu.Unlock()
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-p.worker.stop:
			timer.Stop()
			m.mu.Lock()
			p.snapshotting = false
			m.replayBegunLocked(p)
			m.mu.Unlock()
			return nil, 0, false
		}
		m.mu.Lock()
	}
	inst := p.inst
	m.mu.Unlock()
	// Live events are held until this finishes, so the snapshot arrives as
	// an uninterrupted prefix rather than interleaved with updates that
	// supersede parts of it.
	p.ops.holdInputReplay()
	return inst, p.worker.beginSnapshot(), true
}

// replay replays the rib to the instance a beginReplay began a replay for
// and ends its hold.
func (m *Manager) replay(p *plugin, inst pluginInstance, epoch uint64) {
	// Only worker callbacks touch replayOK. The publication barrier follows
	// both the EOR and all held live events, so an incomplete drain cannot
	// prune inherited state through an earlier EOR completion.
	replayOK := false
	readOK := false
	defer func() {
		p.worker.endSnapshot()
		p.worker.submitBarrier(func() {
			if replayOK && p.worker.snapshotCurrent(epoch) {
				m.publishAfterObservations(p, inst, epoch)
			}
			// Even a replacement can have staged output from this replay.
			// The next start marker cannot overtake this barrier.
			if p.ops.strictInputs {
				p.ops.mu.Lock()
				p.ops.inputReplaying = false
				p.ops.mu.Unlock()
			}
		})
		// A replay whose hold overflowed is not published and owes the
		// next one, which would otherwise start at once under the same
		// churn and end the same way, rebuilding the plugin's view
		// back to back: the next one waits, longer each time.
		overflowed := p.worker.takeHoldOverflow()
		m.mu.Lock()
		p.snapshotting = false
		if readOK {
			if overflowed {
				p.backOffSnapshotLocked()
			} else {
				p.snapshotBackoff = 0
			}
		}
		m.mu.Unlock()
		// A drop while this one was running left the view incomplete
		// again. Repay it now rather than waiting for an event that may
		// not come.
		m.repaySnapshotDebt(p)
	}()

	if m.snapshots == nil {
		// Without a rib to read there is nothing to rebuild from. Say so:
		// the plugin's view stays incomplete and that is worth knowing.
		m.logger.Warn("cannot rebuild a plugin's view: the event source serves no snapshot",
			zap.String("plugin", p.name))
		m.mu.Lock()
		m.replayBegunLocked(p)
		m.mu.Unlock()
		return
	}
	// The reset goes first. What follows is the whole of the source, so
	// anything the plugin still holds from before is either restated here
	// or was withdrawn while it was not listening -- and a replay cannot
	// tell it about the second kind.
	p.input.tracker().replayQueued()
	if !p.worker.submitBlocking(m.startOfReplayBatch(ReplaySourceBGP)) {
		// The worker stopped: an unregistration, a replacement or Close
		// came first, which for a registration's replay no longer waits
		// for it. Nothing of the rib would reach the plugin, so none is
		// read.
		p.input.tracker().replayNotQueued()
		m.mu.Lock()
		m.replayBegunLocked(p)
		m.mu.Unlock()
		return
	}
	batcher := newSnapshotBatcher(p.worker)
	err := m.snapshots.SnapshotTo(p.reg.subscribedFamilies(), func(ev bgp.RouteEvent) {
		if p.acceptsRoute(ev) {
			batcher.add(m.routeBatch(ev))
		}
	})
	count := batcher.flush()
	if err != nil {
		// The view is still incomplete; ask for another one on the next
		// opportunity rather than leaving the plugin to prune what it
		// could not see.
		m.mu.Lock()
		p.backOffSnapshotLocked()
		m.mu.Unlock()
		p.worker.owe()
		m.logger.Warn("replaying the rib to a plugin failed",
			zap.String("plugin", p.name), zap.Error(err))
		return
	}
	m.mu.Lock()
	p.snapshotRetryAt = time.Time{}
	m.mu.Unlock()
	readOK = true
	p.worker.enqueueBlocking(delivery{batch: m.endOfReplayBatch(ReplaySourceBGP), replayEnd: epoch, complete: func() { replayOK = true }})
	p.counters.addSnapshot()
	m.logger.Info("replayed the rib to a plugin",
		zap.String("plugin", p.name), zap.Int("routes", count))
}

// backOffSnapshotLocked makes the next replay wait, twice as long as the
// last wait up to snapshotRetryMax. The caller holds m.mu.
func (p *plugin) backOffSnapshotLocked() {
	if p.snapshotBackoff == 0 {
		p.snapshotBackoff = snapshotRetryMin
	} else {
		p.snapshotBackoff = min(p.snapshotBackoff*2, snapshotRetryMax)
	}
	p.snapshotRetryAt = time.Now().Add(p.snapshotBackoff)
}

// publish is called on the worker after its replay barrier. An end marker
// queued for a failed instance must never publish its replacement's state.
func (m *Manager) publish(p *plugin, inst pluginInstance) {
	m.mu.Lock()
	live := m.plugins[p.name] == p && p.inst == inst && !p.isDead()
	m.mu.Unlock()
	if !live {
		return
	}
	if err := p.ops.finishInputReplay(); err != nil {
		return
	}
	m.noteInputRecovered(p)
	m.mu.Lock()
	if m.plugins[p.name] == p && p.inst == inst {
		p.replayed = true
	}
	m.mu.Unlock()
	if err := p.ops.Publish(); err != nil {
		m.logger.Warn("applying what a plugin declared before replay completed",
			zap.String("plugin", p.name), zap.Error(err))
	}
	// A binding edit during the replay was left owed (ReconcileAdvertised).
	m.reconcileOwedBindings(context.Background(), p)
	if p.input != nil && p.input.sources != nil {
		// Wake the sweeper so a periodic group repair that came due during
		// the replay runs now that the groups reach the maps again.
		p.input.sources.wake()
	}
	p.ops.observeKinds(true)
	m.subscribePublications(p)
	m.noteReplayPublished(p)
}

// snapshotFor rebuilds one plugin's view on the calling goroutine,
// reporting why it could not when it could not.
//
// The background paths log and move on -- there is nobody to return an
// error to on a worker goroutine -- so this exists for a caller that can
// act on the outcome.
func (m *Manager) snapshotFor(name string) error {
	m.mu.Lock()
	p, ok := m.plugins[name]
	if ok {
		p.pendingSnapshots++
		defer func() {
			m.mu.Lock()
			p.pendingSnapshots--
			m.mu.Unlock()
		}()
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("cplane: %w: %q", ErrPluginNotRegistered, name)
	}
	if m.snapshots == nil {
		return fmt.Errorf("cplane: the event source serves no snapshot")
	}
	m.mu.Lock()
	p.replaysUnbegun++
	m.mu.Unlock()
	p.input.tracker().replayQueued()
	if !p.worker.submitBlocking(m.startOfReplayBatch(ReplaySourceBGP)) {
		p.input.tracker().replayNotQueued()
		m.mu.Lock()
		m.replayBegunLocked(p)
		m.mu.Unlock()
		return fmt.Errorf("cplane: plugin %q stopped during replay submission", name)
	}
	stopped := false
	if err := m.snapshots.SnapshotTo(p.reg.subscribedFamilies(), func(ev bgp.RouteEvent) {
		if !stopped && p.acceptsRoute(ev) && !p.worker.submitBlocking(m.routeBatch(ev)) {
			stopped = true
		}
	}); err != nil {
		return err
	}
	if stopped || !p.worker.submitBlocking(m.endOfReplayBatch(ReplaySourceBGP)) {
		return fmt.Errorf("cplane: plugin %q stopped during replay submission", name)
	}
	return nil
}

// tick fires the plugin's periodic callback with the host's monotonic
// clock, reading the instance under the lock because a restart may have
// replaced it since the worker started.
func (m *Manager) tick(p *plugin) error {
	m.mu.Lock()
	inst := p.inst
	dead := p.isDead()
	m.mu.Unlock()
	if dead {
		return nil
	}
	if err := inst.Tick(context.Background(), m.nowMonotonic()); err != nil {
		return tickFailure{err}
	}
	// A successful tick shows a replayed instance working, as a delivery
	// does: a plugin that only ticks must not have its rare failures
	// add up over its lifetime. It also ends a run of failed ticks, but
	// only once the instance holds its replay: a tick that fails on what
	// the plugin holds succeeds on the empty instance a failure left.
	m.mu.Lock()
	if p.inst == inst && p.replayed {
		p.tickFailures = 0
		p.restarts = 0
	}
	m.mu.Unlock()
	m.repairRefusedGroups(p)
	p.ops.observeKinds(false)
	return nil
}

// tickFailure is a failure of the periodic callback, which instanceFailed
// counts in tickFailures as well as in restarts.
type tickFailure struct{ err error }

func (e tickFailure) Error() string { return e.err.Error() }
func (e tickFailure) Unwrap() error { return e.err }

func (m *Manager) nowMonotonic() int64 { return int64(time.Since(m.started)) }

// ReplaySourceBGP names the BGP rib in an end-of-replay event. Sources are
// named rather than counted so a plugin subscribing to more of them later
// does not have to guess which one finished.
const ReplaySourceBGP = "bgp"

// endOfReplayBatch tells a plugin that one source has finished replaying.
//
// A plugin that makes aggregate decisions -- composing a SID list from
// several routes, withdrawing on a health signal -- has to know when it
// has seen enough to decide. Without this it draws its first conclusions
// from a partial view, and the churn is visible to its peers.
// startOfReplayBatch tells a plugin to discard what it knows from one
// source, because a full replay of it follows.
func (m *Manager) startOfReplayBatch(source string) *v1.PluginEventBatch {
	return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:         v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY,
		Sequence:     m.seq.Add(1),
		ReplaySource: source,
	}}}
}

func (m *Manager) endOfReplayBatch(source string) *v1.PluginEventBatch {
	return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:         v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
		Sequence:     m.seq.Add(1),
		ReplaySource: source,
	}}}
}

// deliverLocalSIDs tells a plugin the addresses its declared local SIDs
// were given.
//
// The plugin chose the names and the host chose the addresses, so this is
// the only way it learns what to advertise. Delivery is queued like any
// other event, which keeps it in order behind whatever else the plugin is
// being told.
// It reports whether the batch was queued; handed or lost runs once it was
// given to the plugin or never will be. A dropped one is not repaired by a
// later snapshot -- the rib replays routes, not SID allocations -- so the
// caller records an address as told only once it was handed.
func (m *Manager) deliverLocalSIDs(p *plugin, sids []AllocatedSID, handed, lost func()) bool {
	events := make([]*v1.PluginEvent, 0, len(sids))
	for _, s := range sids {
		events = append(events, &v1.PluginEvent{
			Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID,
			Sequence: m.seq.Add(1),
			LocalSid: &v1.PluginLocalSidAllocated{
				Name:         s.Name,
				Sid:          s.SID.String(),
				Locator:      s.Locator,
				SidStructure: encodeSIDStructure(s.Structure),
			},
		})
	}
	if len(events) == 0 {
		handed()
		return true
	}
	// Queued without blocking: this runs inside the guest call that
	// declared the set, and waiting on the queue the same worker drains
	// would deadlock.
	return p.worker.submitNotice(&v1.PluginEventBatch{Events: events}, handed, lost)
}

// routeBatch wraps one route event as a batch for delivery.
func (m *Manager) routeBatch(ev bgp.RouteEvent) *v1.PluginEventBatch {
	return &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: m.seq.Add(1),
		Route:    EncodeRouteEvent(ev),
	}}}
}

// delivered runs after a batch the plugin handled without failing.
//
// Once the instance has completed its replay it resets the restart
// counter, so maxRestarts bounds consecutive failures rather than a
// plugin's lifetime total: a plugin that recovers and then fails again
// months later should not be treated as one that cannot start. A batch
// handled during the replay does not count as recovering, so a plugin that
// fails on what it is replayed is stopped by the limit.
func (m *Manager) delivered(p *plugin, status *v1.PluginEventStatus) {
	m.mu.Lock()
	if p.replayed {
		p.restarts = 0
	}
	m.mu.Unlock()
	m.reportStatus(p, status)
	m.repairRefusedGroups(p)
	p.ops.observeKinds(false)
}

// reportStatus records what a plugin said about the events it was given.
//
// The status holds at most one result per event of the batch and one
// more (worker.boundStatus). Its INPUT_INCOMPLETE results fail the input once,
// with the reason of the first: each failure would remove the same
// outputs again under applyMu and count as another failure in a row.
// Its QUARANTINE results are counted, and said in one line for the batch.
func (m *Manager) reportStatus(p *plugin, status *v1.PluginEventStatus) {
	var incomplete, quarantine *v1.PluginEventResult
	quarantined := 0
	for _, r := range status.GetResults() {
		switch r.GetDisposition() {
		case v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE:
			if incomplete == nil {
				incomplete = r
			}
		case v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_QUARANTINE:
			if quarantine == nil {
				quarantine = r
			}
			quarantined++
		}
	}
	if incomplete != nil && p.reg.Input != nil {
		reason := wasm.Truncate(incomplete.GetReason(), wasm.MaxQuotedBytes)
		if reason == "" {
			reason = "the plugin reported its input incomplete"
		}
		if err := m.failInputStrictly(p, reason); err != nil {
			p.statusLog.Warn(m.logger, "input cleanup pending", err.Error(), zap.String("plugin", p.name))
		}
	}
	if quarantine != nil {
		// The plugin declined these events on purpose. Recording it is
		// the whole value of having a polite refusal: the alternative
		// signal is a trap, which costs the instance and repeats.
		p.counters.addQuarantined(quarantined)
		p.statusLog.WarnAs(m.logger, "plugin quarantined events", "reason", quarantine.GetReason(),
			zap.String("plugin", p.name),
			zap.Uint64("sequence", quarantine.GetSequence()),
			zap.Int("events", quarantined))
	}
}

// handlerFor builds the demux handler that carries route events to one
// plugin.
//
// It only queues: the call into the guest happens on the plugin's own
// worker. This handler runs on the BGP watch goroutine, which must never
// block.
func (m *Manager) handlerFor(name string) bgp.RouteHandler {
	return func(ev bgp.RouteEvent) {
		// A plugin replaced after it was resolved hands the event to the
		// generation that replaced it.
		for m.routeTo(name, ev) {
		}
	}
}

// sweepSources runs on a plugin's sweeper. An input its source tracker
// lost is reported here, off the BGP watch goroutine, as a dropped event's
// is: the input is lost and a snapshot owed. Then the condemned groups that
// are due are removed.
func (m *Manager) sweepSources(p *plugin) time.Time {
	if p.input.sources.report() {
		p.worker.owe()
		p.ops.noteStrictInputLoss()
		m.repaySnapshotDebt(p)
	}
	next := p.ops.sweepCondemned(false, false)
	m.mu.Lock()
	m.repayInputRecoveryLocked(p)
	m.mu.Unlock()
	// Expiry and repair can wait for the apply lock or write the maps.
	// Count that time against every deadline already set.
	repair := func() time.Duration { return p.ops.repairGroups(time.Now()) }
	for _, expire := range []func() time.Duration{p.ops.expireRestored, p.ops.expireKept, repair} {
		if at := dueAt(expire); !at.IsZero() && (next.IsZero() || at.Before(next)) {
			next = at
		}
	}
	return next
}

// routeTo queues one route event for the named plugin. It reports whether
// the plugin it resolved had already been torn down.
func (m *Manager) routeTo(name string, ev bgp.RouteEvent) (gone bool) {
	m.mu.Lock()
	p, ok := m.plugins[name]
	dead := ok && p.isDead()
	m.mu.Unlock()
	if !ok || dead || !p.acceptsRoute(ev) {
		return false
	}
	batch := m.routeBatch(ev)
	seq, r := batch.Events[0].Sequence, batch.Events[0].Route
	if p.input != nil && unnamedRoute(r) {
		// The input skips it (prepareRoute): counted here, it cannot
		// fill the queue.
		m.noteUnnamedRoute(p, r)
		return false
	}
	// Seen before it is queued, so a drop still counts.
	gone, unseen := p.input.tracker().see(r, seq)
	if gone {
		return true
	}
	if unseen {
		// A route no grant matches, of a path the plugin was not shown.
		return false
	}
	if !p.worker.submitLiveRoute(batch) {
		m.dropInput(p, batch)
	}
	return false
}

// dropInput handles every drop of a live event the plugin will never be
// handed: the live submit's, and the hold's at the end of its drain.
func (m *Manager) dropInput(p *plugin, batch *v1.PluginEventBatch) {
	unidentified, identified := false, false
	for _, ev := range batch.Events {
		r := ev.GetRoute()
		p.input.tracker().dropped(r, ev.Sequence)
		switch {
		case r == nil:
			unidentified = true
		case unnamedRoute(r):
			// The worker would have skipped it: nothing is lost.
		default:
			if _, ok := inputSDKRoute(r).BGPKey(); ok {
				identified = true
			} else {
				unidentified = true
			}
		}
	}
	if m.replaced(p) {
		m.replacedUndelivered(p)
		return
	}
	// A dead plugin's input state does not change, but the loss still makes
	// a takeover unclean (failedAfterStopLocked).
	switch {
	case p.reg.Input == nil:
	case unidentified:
		p.ops.noteStrictInputLoss()
	case identified:
		p.ops.noteInputLoss()
	}
	if m.replaced(p) {
		// Replaced between the two reads: the loss may have reached
		// these ops after the successor read the handoff.
		m.replacedUndelivered(p)
		return
	}
	m.repaySnapshotDebt(p)
}

// noteUnnamedRoute counts a route the plugin's input skipped because the
// host could not encode it and cannot name it, and says so at intervals.
func (m *Manager) noteUnnamedRoute(p *plugin, r *v1.PluginRoute) {
	n := p.counters.addUnnamed()
	if n == 1 || n%1000 == 0 {
		m.logger.Warn("skipped a route the host could not encode and cannot name; the plugin is not shown it",
			zap.String("plugin", p.name), zap.String("family", r.GetFamily()), zap.String("peer", r.GetPeer()),
			zap.String("encoding_error", r.GetBgpPath().GetEncodingError()), zap.Uint64("unnamed_routes", n))
	}
}

// replaced reports whether the registry holds another generation, or none,
// under p's name.
func (m *Manager) replaced(p *plugin) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.plugins[p.name] != p
}

// ownerFlushed records a successful flush of the name's owner state.
func (m *Manager) ownerFlushed(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ownerFlushes[name]++
}

// replacedUnhandled handles a trap of a replaced generation: before the
// handoff decision it makes the handoff unclean so the successor flushes;
// after a decision that let the successor inherit the groups it marks the
// current generation strictly lost and follows any further replacement. A
// flush of the owner state since p was replaced (an unregistration, say), or
// a takeover that kept it only until a new declaration, ended what p handed
// on, so nothing is marked: a registration after it inherits nothing of p.
// The count is read once, so a flush counted after the read does not stop
// this mark.
func (m *Manager) replacedUnhandled(p *plugin) {
	if p.reg.Input != nil && p.ops.markUnclean() {
		m.escalateToCurrent(p)
	}
}

// replacedUndelivered is replacedUnhandled for an event, a drop or an
// accepted delivery that never reached the replaced generation: before the
// decision the successor may still keep the outputs until its own replay,
// which begins after the event (outputs_kept.go).
func (m *Manager) replacedUndelivered(p *plugin) {
	if p.reg.Input != nil && p.ops.markUndelivered() {
		m.escalateToCurrent(p)
	}
}

// escalateToCurrent marks the generation that inherited p's groups strictly
// lost.
func (m *Manager) escalateToCurrent(p *plugin) {
	m.mu.Lock()
	current := m.plugins[p.name]
	flushed := m.ownerFlushes[p.name] != p.flushesAtReplace
	hook := m.beforeLateLoss
	m.mu.Unlock()
	if flushed || current == nil || current == p || current.reg.Input == nil {
		return
	}
	if hook != nil {
		hook(current)
	}
	current.worker.owe()
	current.ops.noteStrictInputLoss()
	if m.replaced(current) {
		m.replacedUnhandled(current)
		return
	}
	m.repaySnapshotDebt(current)
}

// WaitIdle blocks until every event accepted for the named plugin has been
// delivered, or the timeout elapses. It reports whether delivery caught up.
//
// Delivery is asynchronous -- a plugin call must not run on the BGP watch
// goroutine -- which leaves callers that need to observe the result of an
// event with no moment to look at. Tests are the obvious user; an operator
// tool that pushes a config and then reads back the data plane is another.
func (m *Manager) WaitIdle(name string, timeout time.Duration) bool {
	m.mu.Lock()
	p, ok := m.plugins[name]
	m.mu.Unlock()
	if !ok {
		return true
	}
	deadline := time.Now().Add(timeout)
	for {
		if p.worker.caughtUp() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// WaitRestored blocks until every running plugin has handled everything it
// was given so far and holds no declaration for retry, at most bound in
// total, or until ctx ends. For a plugin just restored that covers the
// replay Register queued and the first declaration published after it, so
// its local SIDs are installed (or kept) by then. It reports whether all of
// them got there.
//
// The daemon calls it after Restore and before it adds the BGP neighbors:
// the VRF routes that name a plugin's SID then reach the rib before this
// node's End-of-RIB can be sent.
func (m *Manager) WaitRestored(ctx context.Context, bound time.Duration) bool {
	m.mu.Lock()
	running := make([]*plugin, 0, len(m.plugins))
	for _, p := range m.plugins {
		if !p.isDead() {
			running = append(running, p)
		}
	}
	m.mu.Unlock()
	deadline := time.Now().Add(bound)
	nextRetry := make([]time.Time, len(running))
	for {
		applied := true
		for i, p := range running {
			if !restoredApplied(p, &nextRetry[i]) {
				applied = false
			}
		}
		if applied {
			return true
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// restoreRetryInterval is how often WaitRestored has a caught-up plugin
// retry a declaration it could not apply.
const restoreRetryInterval = 200 * time.Millisecond

// restoredApplied reports whether p's worker has caught up and p holds no
// declaration for retry. A caught-up plugin that holds one has its worker
// retry it, at most every restoreRetryInterval (tracked in nextRetry), not
// only at the worker's own slow retry, so a transient failure (a map read,
// a grant write) does not outlast the wait. Every plugin is checked on each
// pass, so one that never gets there does not keep the others from
// retrying.
func restoredApplied(p *plugin, nextRetry *time.Time) bool {
	if !p.worker.caughtUp() {
		return false
	}
	if p.ops.PendingDeclarations() == 0 {
		return true
	}
	if now := time.Now(); now.After(*nextRetry) && p.worker.beforeBatch != nil {
		p.worker.submitBarrier(p.worker.beforeBatch)
		*nextRetry = now.Add(restoreRetryInterval)
	}
	return false
}

// DroppedEvents is how many event batches were discarded because the named
// plugin could not keep up.
//
// A plugin falling behind is otherwise invisible: its declarations simply
// stop reflecting the routes it never saw, which looks like a plugin bug
// rather than a plugin that is too slow. Reporting the count is what tells
// the two apart.
func (m *Manager) DroppedEvents(name string) uint64 {
	m.mu.Lock()
	p, ok := m.plugins[name]
	m.mu.Unlock()
	if !ok {
		return 0
	}
	return p.worker.droppedCount()
}
