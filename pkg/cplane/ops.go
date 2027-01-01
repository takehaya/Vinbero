package cplane

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/ownership"
	"github.com/takehaya/vinbero/pkg/vrf"
)

type notifiedSID struct {
	sid       netip.Addr
	structure bgp.SIDStructure
}

// PluginOps is the capability surface behind one plugin's host functions.
//
// It is built per plugin and closed over that plugin's owner tag, so the
// identity a write is attributed to is fixed when the plugin is
// registered. A plugin cannot name an owner in a call, which is what keeps
// one plugin from writing as another.
type PluginOps struct {
	paths           *pathPool
	usage           pathUsage                // applyMu
	admitted        map[string]*pendingGroup // accepted keys awaiting installation, applyMu
	unprobed        [2]bool
	groupCapacity   bool // mu
	forwardCapacity bool // applyMu
	queryTail       atomic.Pointer[hashTail]
	mapBook         *mapBook
	mapHandles      map[string]PluginMap
	mapSweeper      *sweeper
	mapReplay       *worker
	mapEpoch        uint64
	mapPending      bool
	mapCounts       map[string]int // current registration only, under mu
	publications    *publicationBook

	policies      *policyBook
	policyName    string
	policySweeper *sweeper
	policyReplay  *worker
	policyEpoch   uint64
	policyPending bool // derived at the end of the candidate pass, under mu

	observations                     *observations
	services                         *compositionMaps
	policy                           *inputPolicy
	resolveMUPInstance               func(string) (uint32, error)
	vrfs                             vrf.Directory
	desiredRevision, appliedRevision uint64
	outputFailure                    string
	*routeIntent
	serviceEntries int
	routeWake      chan struct{}
	releases       ownership.Notifications
	rowReleases    ownership.Notifications // wake RetryPending without forcing a route pass
	lastDesired    map[v1.PluginApplyKind]uint64
	// publishingAdvertise is the newest ADVERTISE commit among the staged
	// ones a Publish is applying, 0 outside one
	// (newerAdvertiseCommittedLocked). Guarded by mu.
	publishingAdvertise uint64
	// retrying is the held declarations a RetryPending is applying, nil
	// outside one (newerAdvertiseCommittedLocked). Guarded by mu.
	retrying map[v1.PluginApplyKind]*applyTxn
	// The staged LOCAL_SID remains visible until applied or held for
	// retry. The route pass checks the same set in either state.
	publishingSIDs        *applyTxn // guarded by mu
	publishingComposition *applyTxn // for takeover expiry, guarded by mu

	strictInputs               bool
	inputReady, inputReplaying bool
	inputFault                 string
	cleanup                    cleanupDebt
	// Group selection is independent of standing sets. Both a trap and
	// a loss can remove all groups or only those without a source.
	removeAllGroups bool
	// inputCleanedStrictly: a strict cleanup removed every output of the
	// owner since the last replay began. Nothing writes one while the input
	// is not ready, so a further input failure before the next replay owes
	// no cleanup (failInputAs). Guarded by mu.
	inputCleanedStrictly bool
	// handoffUnclean, handoffDecided, handoffKept coordinate the handoff
	// decision with late reports from a replaced generation. Guarded by mu.
	handoffUnclean bool
	// A trap survives BeginInstance until the recovery replay publishes.
	trapPending bool
	// handoffUndelivered: an event or a delivery meant for this replaced
	// generation never reached the plugin. A successor may not inherit its
	// groups, which only that event would have ended, but may keep them until
	// its own replay, which begins after the event (outputs_kept.go).
	// Guarded by mu.
	handoffUndelivered  bool
	handoffDecided      bool
	handoffKept         bool
	inputRecoveryReplay bool
	inputEpoch          uint64
	owner               bpf.OwnerTag
	headend             *headend.Reconciler
	headendHolds        map[bpf.OwnerTag]*headendHold
	headendSweeper      *sweeper
	headendReplay       *worker // non-nil only while holding standalone headends, guarded by mu
	caps                wasm.Capabilities

	// recovery is the run of strict input failures and the wait before
	// the replay one asked for (input_recovery.go). Guarded by mu.
	recovery inputRecovery

	// behaviors are the endpoint behavior codepoints the registration
	// claimed, which bound what an advertisement may carry.
	behaviors []uint16
	// groups is what the plugin's composition and GROUPS declarations
	// applied. It is read and changed under applyMu.
	groups            groupStore
	groupsRepairEvery time.Duration
	groupsRepairAt    time.Time
	// markGroups records in the store that the plugin declares keyed
	// groups (Store.MarkGroups); nil without a store. groupsMarked: it did.
	// Guarded by applyMu.
	markGroups   func() error
	groupsMarked bool
	// restoredState is when the restored groups go (groups_restored.go).
	// Guarded by mu.
	restoredState restoredState
	// restoredHoldOverride replaces restoredHold in tests.
	// Guarded by applyMu.
	restoredHoldOverride time.Duration
	// Like group and SID holds, these belong to the installed outputs,
	// independent of the retry queue. Guarded by applyMu.
	keptRoutes   outputHolds[string]
	keptServices outputHolds[serviceOutput]
	// takeoverKeepsEVPN: the takeover of a first start under graceful
	// restart is running, and its service flushes keep the owner's EVPN
	// entries as restored (flushServicesLocked). Guarded by applyMu.
	takeoverKeepsEVPN bool
	// groupDecl is the GROUPS declarations not applied yet, by key, and
	// groupEntries and groupBytes what they hold. groupEpoch is whether a
	// replay began whose undeclared keyed groups have not been removed yet,
	// groupEpochKeys the keys declared since it began, and groupComplete
	// whether the plugin stated that declaration complete. groupFailure is
	// why the last apply left some pending. See groups_apply.go. Guarded by
	// mu.
	groupDecl                map[string]*pendingGroup
	groupEntries, groupBytes int
	groupEpoch               bool
	groupEpochKeys           map[string]bool
	groupComplete            bool
	groupFailure             string
	groupCleanupFailure      string
	oversized                map[string]oversizedGroup
	// groupRefused is why the host did not take a GROUPS transaction since
	// the current replay began ("" when it took them all), groupRefusalNew
	// whether the manager has yet to hear of it. refusal is what the output
	// state shows of it, shared by every instance of the plugin's name (see
	// groups_refusal.go); the pointer is replaced only before the instance
	// is visible. Guarded by mu.
	groupRefused    string
	groupRefusalNew bool
	refusal         *groupRefusal
	// groupUnstated is set when a replay was published and the plugin, which
	// holds keyed groups, has not stated its declaration complete since; it
	// stays set across later replays until a statement is taken. Guarded by
	// mu.
	groupUnstated bool
	// guard bounds which keys this plugin may name, and derives the parts
	// of an advertisement that are not the plugin's to spell. A nil guard
	// permits nothing: a plugin whose operator said nothing about where it
	// may write is one that observes and logs.
	guard       *Guard
	leases      *Leases
	advertise   *AdvertiseSet
	localSIDs   *LocalSIDSet
	quotas      Quotas
	onLocalSIDs func([]AllocatedSID) bool
	// onLocalSIDNotice, when set, queues the notice instead and calls
	// handed once the worker gave it to the plugin, or lost when it never
	// will (localsid_notice.go).
	onLocalSIDNotice func(sids []AllocatedSID, handed, lost func()) bool
	// The notices of this instance's local SIDs (localsid_notice.go),
	// guarded by mu. notifiedSIDs is what the instance was handed,
	// queuedSIDs what is on its way to it, both by name with the address
	// and SID structure; liveSIDs tracks confirmed allocations,
	// including partial installs. noticeOwed is set when a live allocation is in neither,
	// because its notice could not be queued or was lost, and noticeEpoch
	// changes with the instance, so a notice the previous one queued
	// records nothing for the next.
	notifiedSIDs map[string]notifiedSID
	queuedSIDs   map[string]notifiedSID
	liveSIDs     map[string]AllocatedSID
	noticeOwed   bool
	noticeEpoch  uint64
	encapSource  func() (netip.Addr, error)
	logger       *zap.Logger
	// applyMu is shared by every plugin under one manager, and is held for
	// the whole of a reconcile.
	//
	// Keep the existing cross-kind plugin lifecycle ordering here. Headend
	// itself serializes each owner in the shared reconciler, so built-in
	// writes do not take this lock. Splitting guest calls from asynchronous
	// host application is a later migration step.
	applyMu *sync.Mutex

	mu sync.Mutex
	// gen is the generation's life (lifecycle.go): whether it is fenced,
	// dead, holds the owner or owes the removal of the owner's state. It is
	// guarded by genMu, a leaf lock, and written only by moveLocked, whose
	// caller holds mu, so a reader holding mu may read it directly.
	genMu sync.Mutex
	gen   generationState
	// deadCleanupFailed is whether a failure of that removal was logged.
	deadCleanupFailed bool
	// open holds the transactions the plugin has begun but not finished.
	open map[uint64]*applyTxn
	// nextGen numbers transactions. It never restarts within an instance,
	// so a stale generation from before a re-instantiation cannot be
	// mistaken for a live one.
	nextGen uint64
	// maxOpen caps concurrent transactions so a plugin that begins without
	// ever committing cannot grow the host's memory without bound.
	maxOpen int
	// maxEntries, when set, caps how many entries any transaction may
	// accumulate; zero derives the cap from the quotas per kind
	// (entryLimit). maxBytes, when set, caps how large they may be between
	// them; zero derives it from the entry limit (byteLimit).
	maxEntries int
	maxBytes   int
	// staged holds commits made before the plugin is published.
	//
	// A plugin may declare state from configure, which runs during
	// instantiation. Applying it there would be wrong twice over: an
	// instantiation that then fails would leave state behind that no
	// registered plugin can remove, and on an upgrade the failed new
	// instance shares its owner tag with the old one that is still
	// running, so its declaration would prune the live plugin's entries.
	// So commits are held until the manager publishes the plugin, and
	// discarded if it never does.
	staged    []*applyTxn
	published bool
	// pending holds the declaration of each kind that failed at
	// publication and is worth retrying, because what it depended on may
	// not have existed yet. One per kind: a newer declaration replaces the
	// one it supersedes rather than queueing behind it.
	pending map[v1.PluginApplyKind]*applyTxn
	// The last refused sets at retirement. Only a timed takeover can use them.
	retiredSets map[v1.PluginApplyKind]*applyTxn
	// Last applied owner order by declaration kind.
	lastApplied map[v1.PluginApplyKind]uint64
	// reportedPending remembers which kinds have already been reported as
	// stuck, so the log says it once instead of every retry.
	reportedPending map[v1.PluginApplyKind]struct{}
}

// applyTxn is one open desired-set declaration.
type applyTxn struct {
	mapItems         []*v1.PluginMapEntry
	maps             mapDeclaration
	publicationItems []*v1.PluginPublication
	values           map[string]string
	declarationErr   error

	policyItems []*v1.PluginSrPolicyCandidate
	policies    srSet
	policyEpoch uint64
	// A refused ADVERTISE can share publication with an earlier
	// composition. Only the paths authorized then may finish during
	// this hold, even if bindings change. Protected by applyMu.
	fallback    map[string]AdvertisedRoute
	inherited   time.Time // first registration that kept this work
	composition *v1.PluginApplyChunk
	inputEpoch  uint64
	kind        v1.PluginApplyKind
	// The owner numbers live commits immediately and staged ones at
	// publication, before a later live commit can overtake the batch.
	seq uint64
	// bytes is what this transaction is holding, so the cap is on the
	// memory rather than only on the number of things in it.
	bytes int
	// entries carry the VRF name each declares; it is resolved to an id
	// when the set is applied, as locators are.
	entries              []declaredHeadend
	pathDenied, staged   bool
	pathCapacity         bool // the current pending reason for a family
	releasing            bool // retry a failed release or capacity wait across a guest restart
	accepted             bool // passed quota before restart expiry or a composition retry
	routes               []AdvertisedRoute
	sids                 []LocalSID
	groups               []*v1.PluginGroupReplace
	oversized            []oversizedGroup
	oversizedSourceBytes int
	// For standalone headends the host infers completeness at commit.
	// For GROUPS this is the guest's statement that it has
	// declared every group it wants since its last replay began.
	complete bool
}

// PluginOpsConfig builds a PluginOps.
type PluginOpsConfig struct {
	Services           *compositionMaps
	Policy             *inputPolicy
	ResolveMUPInstance func(string) (uint32, error)
	// VRFs resolves the VRF a headend declaration names. Nil refuses every
	// VRF but the global one.
	VRFs         vrf.Directory
	StrictInputs bool
	// takingOver starts the ops as a generation a registration is replacing
	// the owner's holder with, rather than as the holder.
	takingOver bool
	// Owner is the tag every write by this plugin carries.
	Owner bpf.OwnerTag
	// Headend is the map surface the plugin's declarations reconcile into.
	Headend HeadendMapOps
	// HeadendReconciler shares headend writes with built-in appliers. When set,
	// Headend must be nil and Leases must be nil or the reconciler's table.
	HeadendReconciler *headend.Reconciler
	// Leases arbitrates keys across owners.
	Leases *Leases
	// Capabilities are what this plugin was granted. The apply functions
	// are shared by every kind of declaration, so linking cannot separate
	// them: the kind is checked here instead.
	Capabilities wasm.Capabilities
	// Guard bounds which keys the plugin may name. Nil permits nothing,
	// which is the right default for a registration that named no scope.
	Guard *Guard
	// Behaviors are the endpoint behavior codepoints the registration
	// claimed. An advertisement may carry one of them or its family's
	// default, nothing else.
	Behaviors []uint16
	// Advertise is the send side. Nil leaves a plugin unable to originate,
	// which is what a daemon without BGP can honestly offer.
	Advertise *AdvertiseSet
	// LocalSIDs allocates the SIDs a plugin points at its data-plane half.
	LocalSIDs *LocalSIDSet
	// Quotas bound how much this plugin may hold. Zero fields take the
	// defaults.
	Quotas Quotas
	// OnLocalSIDs is called with what a local-SID declaration resolved to,
	// so the plugin can be told the addresses it was given.
	OnLocalSIDs func([]AllocatedSID) bool
	// OnLocalSIDNotice replaces OnLocalSIDs where the notice is handed to
	// the plugin later than it is queued: handed or lost is called once it
	// was given to the plugin or never will be.
	OnLocalSIDNotice func(sids []AllocatedSID, handed, lost func()) bool
	// EncapSource resolves the daemon's encap source for a declared entry
	// that names none.
	//
	// It is a function rather than a value because locators are registered
	// over RPC after the daemon starts: an address captured at startup is
	// usually the one that did not exist yet, and an entry written with a
	// zero source blackholes silently.
	EncapSource func() (netip.Addr, error)
	// Logger receives the plugin's own log lines.
	Logger *zap.Logger
	// MaxOpenTransactions, MaxEntriesPerTransaction and
	// MaxBytesPerTransaction bound what one plugin can accumulate; zero
	// takes a default.
	//
	// The byte cap exists because the entry count bounds nothing on its
	// own: the repeated and string fields inside an entry have no length
	// of their own, so a guest can respect every other limit and still
	// make the host hold gigabytes by never committing.
	MaxOpenTransactions      int
	MaxEntriesPerTransaction int
	MaxBytesPerTransaction   int
	// ApplyMutex serializes reconciles across the plugins that share a
	// data plane. Nil gives this plugin one of its own, which is only
	// right when it is the sole writer.
	ApplyMutex *sync.Mutex
}

// NewPluginOps builds the capability surface for one plugin.
func NewPluginOps(cfg PluginOpsConfig) (*PluginOps, error) {
	if cfg.Owner == "" {
		return nil, bpf.ErrEmptyOwner
	}
	reconciler := cfg.HeadendReconciler
	if reconciler != nil {
		if cfg.Headend != nil || (cfg.Leases != nil && cfg.Leases != reconciler.Leases()) {
			return nil, fmt.Errorf("plugin ops: conflicting headend configuration")
		}
	} else {
		var err error
		reconciler, err = headend.NewReconciler(cfg.Headend, cfg.Leases)
		if err != nil {
			return nil, fmt.Errorf("plugin ops: %w", err)
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = zap.NewNop()
	}
	maxOpen := cfg.MaxOpenTransactions
	if maxOpen <= 0 {
		maxOpen = 4
	}
	maxEntries := max(cfg.MaxEntriesPerTransaction, 0)
	maxBytes := max(cfg.MaxBytesPerTransaction, 0)
	applyMu := cfg.ApplyMutex
	if applyMu == nil {
		applyMu = &sync.Mutex{}
	}
	gen := genHolds
	if cfg.takingOver {
		gen = genTakingOver
	}
	return &PluginOps{
		gen:         gen,
		routeIntent: cfg.Advertise.intent(cfg.Owner),
		owner:       cfg.Owner,
		services:    cfg.Services, policy: cfg.Policy, resolveMUPInstance: cfg.ResolveMUPInstance,
		vrfs:              cfg.VRFs,
		strictInputs:      cfg.StrictInputs,
		groupsRepairEvery: headend.DefaultFullApplyInterval,
		inputReplaying:    cfg.StrictInputs,
		applyMu:           applyMu,
		refusal:           &groupRefusal{},
		caps:              cfg.Capabilities,
		guard:             cfg.Guard,
		behaviors:         slices.Clone(cfg.Behaviors),
		advertise:         cfg.Advertise,
		localSIDs:         cfg.LocalSIDs,
		quotas:            cfg.Quotas.withDefaults(),
		onLocalSIDs:       cfg.OnLocalSIDs,
		onLocalSIDNotice:  cfg.OnLocalSIDNotice,
		notifiedSIDs:      make(map[string]notifiedSID),
		queuedSIDs:        make(map[string]notifiedSID),
		encapSource:       cfg.EncapSource,
		headend:           reconciler,
		leases:            reconciler.Leases(),
		logger:            logger,
		open:              make(map[uint64]*applyTxn),
		maxOpen:           maxOpen,
		maxEntries:        maxEntries,
		maxBytes:          maxBytes,
	}, nil
}

// Owner is the tag this plugin's writes carry.
func (p *PluginOps) Owner() bpf.OwnerTag { return p.owner }

// Log records a message the plugin emitted. Levels outside the known range
// are treated as info: a plugin that miscounts its log levels should not
// lose the message.
func (p *PluginOps) Log(level int32, msg string) {
	switch level {
	case 0:
		p.logger.Debug(msg)
	case 2:
		p.logger.Warn(msg)
	case 3:
		p.logger.Error(msg)
	default:
		p.logger.Info(msg)
	}
}

// ApplyBegin opens a desired-set transaction.
func (p *PluginOps) ApplyBegin(kind uint32) (uint64, error) {
	applyKind := v1.PluginApplyKind(kind)
	if err := p.validateApplyKind(applyKind, kind); err != nil {
		return 0, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen.fenced() {
		return 0, fmt.Errorf("plugin registration retired")
	}
	if p.strictInputs && p.inputFault != "" {
		return 0, fmt.Errorf("input incomplete: %s", p.inputFault)
	}
	if err := p.openLimitLocked(applyKind); err != nil {
		return 0, err
	}
	p.nextGen++
	gen := p.nextGen
	epoch := p.inputEpoch
	if p.headendReplay != nil {
		epoch = p.headendReplay.replayEnd.Load()
	}
	p.open[gen] = &applyTxn{kind: applyKind, inputEpoch: epoch}
	if applyKind == mapKind && p.mapReplay != nil {
		p.open[gen].policyEpoch = p.mapReplay.replayEnd.Load()
	}
	if applyKind == policyKind && p.policyReplay != nil {
		p.open[gen].policyEpoch = p.policyReplay.replayEnd.Load()
	}
	return gen, nil
}

func (p *PluginOps) validateApplyKind(applyKind v1.PluginApplyKind, raw uint32) error {
	// The kind is checked against the granted capabilities here because
	// one apply_begin serves them all: a plugin granted only advertise
	// would otherwise open a headend transaction through the same door.
	switch applyKind {
	case mapKind:
		if !p.caps.Has(wasm.CapMap) || p.mapHandles == nil {
			return fmt.Errorf("apply begin: missing map capability or binding")
		}
	case publishKind:
		if !p.caps.Has(wasm.CapPublish) || p.publications == nil {
			return fmt.Errorf("apply begin: publish capability unavailable")
		}
	case policyKind:
		if !p.caps.Has(wasm.CapSRPolicy) {
			return fmt.Errorf("apply begin: missing sr_policy capability")
		}
		if p.policies == nil || p.policies.writer == nil {
			return fmt.Errorf("apply begin: SR Policy applier unavailable")
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		return p.validateCompositionKind()
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:
		if !p.strictInputs || p.policy == nil {
			return fmt.Errorf("groups require explicit input policy")
		}
		if !p.caps.Has(wasm.CapHeadend) {
			return fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapHeadend)
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6:
		if p.strictInputs {
			return fmt.Errorf("context input requires composition output")
		}
		if !p.caps.Has(wasm.CapHeadend) {
			return fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapHeadend)
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		if !p.caps.Has(wasm.CapAdvertise) {
			return fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapAdvertise)
		}
		if p.advertise == nil {
			return fmt.Errorf("apply begin: this daemon cannot originate routes")
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		if !p.caps.Has(wasm.CapLocalSID) {
			return fmt.Errorf("apply begin: plugin was not granted the %q capability", wasm.CapLocalSID)
		}
		if p.localSIDs == nil {
			return fmt.Errorf("apply begin: this daemon cannot allocate SIDs")
		}
	default:
		return fmt.Errorf("apply begin: unknown kind %d", raw)
	}
	return nil
}

func (p *PluginOps) validateCompositionKind() error {
	if !p.strictInputs || p.policy == nil {
		return fmt.Errorf("composition requires explicit input policy")
	}
	if !p.caps.Has(wasm.CapHeadend) && !p.caps.Has(wasm.CapMUP) && !p.caps.Has(wasm.CapEVPN) && !p.caps.Has(wasm.CapAdvertise) {
		return fmt.Errorf("composition requires write capability")
	}
	return nil
}

func (p *PluginOps) decodeChunkHeadends(kind v1.PluginApplyKind, raw []*v1.PluginHeadendEntry) ([]declaredHeadend, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var src netip.Addr
	if p.encapSource != nil {
		if resolved, err := p.encapSource(); err != nil {
			p.logger.Debug("resolving the encap source for a plugin declaration", zap.Error(err))
		} else {
			src = resolved
		}
	}
	af := AFv4
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	entries := make([]declaredHeadend, 0, len(raw))
	for _, e := range raw {
		d, err := decodeHeadend(e, af, src)
		if err != nil {
			return nil, fmt.Errorf("apply put: %w", err)
		}
		entries = append(entries, d)
	}
	return entries, nil
}

// Bounds on the entries one transaction may carry when the configuration
// does not set them. The byte limit alone does not bound host memory: an
// entry of a few wire bytes decodes into a much larger message.
const (
	minTransactionEntries = 4096
	maxTransactionEntries = 1 << 17
)

// A transaction's memory is capped as well as its entry count. The byte
// limit is generous next to any real desired set and small next to what an
// unbounded one costs a daemon that must not be restarted to recover. A
// chunk is charged what decoding it allocates (chunkCost), not its wire
// bytes, which bound nothing: an empty entry is two bytes on the wire and
// over a hundred decoded.
//
// The limit was once on the wire bytes alone: 512 per entry the entry
// limit allows, never below 16 MiB. An entry the host takes, in the form
// a protobuf encoder writes, costs at most twice its wire bytes and 6144
// more, in a chunk of its own as well (a headend with ten full-length
// segments about 1.2 KiB for 514 wire bytes; a route with 32 large
// communities and 16 sub-sub-TLVs of one byte, among the costliest per
// wire byte, about 4.6 KiB for 269), so the limit on the cost is twice
// that wire limit and 6144 per entry: nothing the wire limit took is
// refused for its size. Only forms no encoder writes (unknown fields, a
// field given more than once, packed values split over records) and a
// group without headends naming small numbers as sources, where the host
// hands out only large ones, cost more. At the
// default quotas the limit is 56 MiB, 80 MiB for a composition; at the
// entry ceiling 896 MiB.
const (
	minTransactionWireBytes   = 16 << 20
	transactionWireEntryBytes = 512
	transactionEntryBytes     = 6144
)

// byteLimit is how many bytes a transaction of kind may hold, as
// chunkCost charges them.
func (p *PluginOps) byteLimit(kind v1.PluginApplyKind) int {
	if p.maxBytes > 0 {
		return p.maxBytes
	}
	entries := p.entryLimit(kind)
	return 2*max(minTransactionWireBytes, entries*transactionWireEntryBytes) + entries*transactionEntryBytes
}

// entryLimit is how many entries a transaction of kind may carry.
func (p *PluginOps) entryLimit(kind v1.PluginApplyKind) int {
	if p.maxEntries > 0 {
		return p.maxEntries
	}
	limit := transactionEntryLimit(p.quotas, kind)
	// A plugin above a lowered local-SID quota may still declare as many
	// SIDs as it holds (checkLocalSIDQuota), so its transaction may carry
	// that many.
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID && p.localSIDs != nil {
		limit = min(max(limit, p.localSIDs.LiveCount(p.owner)), maxTransactionEntries)
	}
	return limit
}

// transactionEntryLimit derives a transaction's entry limit from the quota
// it is charged against. A desired set is declared whole, in one
// transaction, and a composition carries forwarding entries and
// advertisements together, so its limit is the two quotas added. The
// result is never below 4,096 and never above 131,072, which is also what
// an unbounded quota allows in one declaration.
func transactionEntryLimit(q Quotas, kind v1.PluginApplyKind) int {
	quota := func(n int) int {
		if n < 0 {
			return maxTransactionEntries
		}
		return min(n, maxTransactionEntries)
	}
	var n int
	switch kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:
		n = quota(q.MaxHeadendEntries)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		n = quota(q.MaxAdvertisedRoutes)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		n = quota(q.MaxLocalSIDs)
	case mapKind:
		n = quota(q.MaxMapEntries)
	case policyKind:
		n = quota(q.MaxSRPolicyCandidates)
	case publishKind:
		n = min(quota(q.MaxPublications), maxPublicationKeys)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		n = quota(q.MaxHeadendEntries) + quota(q.MaxAdvertisedRoutes)
	}
	return min(max(n, minTransactionEntries), maxTransactionEntries)
}

// ApplyPut accumulates a chunk into an open transaction. Nothing reaches
// the data plane here: a chunk that arrives and is then followed by a trap
// must leave no trace.
func (p *PluginOps) ApplyPut(generation uint64, chunk []byte) error {
	err := p.applyPut(generation, chunk)
	if err != nil {
		p.RefusePut(generation, err.Error())
	}
	return err
}

func (p *PluginOps) applyPut(generation uint64, chunk []byte) error {
	// The transaction and the cost of the chunk are checked before it is
	// decoded: decoding is what allocates, and a chunk is refused for
	// what it would cost, not after the host has paid for it.
	checked, err := p.chunkFits(generation, chunk)
	if err != nil {
		return err
	}
	var msg v1.PluginApplyChunk
	size := checked.size
	if err := proto.Unmarshal(checked.raw, &msg); err != nil {
		return fmt.Errorf("apply put: decode chunk: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	txn, ok := p.open[generation]
	if !ok {
		return fmt.Errorf("apply put: no open transaction %d", generation)
	}
	declared := len(msg.MapEntries) + len(msg.Publications) + len(msg.SrPolicies) + len(msg.GetHeadendEntries()) + len(msg.GetAdvertisedRoutes()) + len(msg.GetLocalSids()) + compositionCount(&msg) + groupsCount(msg.GetGroupReplaces())
	held := len(txn.mapItems) + len(txn.publicationItems) + len(txn.policyItems) + groupsCount(txn.groups)
	if txn.composition != nil {
		held += compositionCount(txn.composition)
	}
	if limit := p.entryLimit(txn.kind); len(txn.entries)+len(txn.routes)+len(txn.sids)+held+declared > limit {
		return fmt.Errorf("apply put: transaction %d would hold %d entries, limit %d",
			generation, len(txn.entries)+len(txn.routes)+len(txn.sids)+held+declared, limit)
	}
	if limit := p.byteLimit(txn.kind); txn.bytes+size > limit {
		return fmt.Errorf("apply put: transaction %d would hold %d bytes, limit %d",
			generation, txn.bytes+size, limit)
	}
	if err := checkChunkKind(txn.kind, &msg); err != nil {
		return fmt.Errorf("apply put: %w", err)
	}

	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS {
		if limit := oversizedLimit(p.entryLimit(txn.kind), p.byteLimit(txn.kind)); len(txn.oversized)+len(checked.oversized) > limit {
			return fmt.Errorf("apply put: too many oversized groups, limit %d", limit)
		}
		if limit := p.byteLimit(txn.kind); txn.oversizedSourceBytes+checked.sourceBytes > limit {
			return fmt.Errorf("apply put: oversized group sources exceed %d bytes", limit)
		}
		txn.oversizedSourceBytes += checked.sourceBytes
		txn.oversized = append(txn.oversized, checked.oversized...)
		txn.groups = append(txn.groups, msg.GroupReplaces...)
		txn.complete = txn.complete || msg.GroupsComplete
		txn.bytes += size
		return nil
	}
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		if txn.composition != nil && msg.DesiredRevision != 0 && msg.DesiredRevision != txn.composition.DesiredRevision {
			return fmt.Errorf("composition revision changed within transaction")
		}
		if txn.composition == nil {
			txn.composition = &v1.PluginApplyChunk{}
		}
		proto.Merge(txn.composition, &msg)
		txn.bytes += size
		return nil
	}

	entries, err := p.decodeChunkHeadends(txn.kind, msg.GetHeadendEntries())
	if err != nil {
		return err
	}
	var routes []AdvertisedRoute
	for _, r := range msg.GetAdvertisedRoutes() {
		route, err := DecodeAdvertisedRoute(r)
		if err != nil {
			return fmt.Errorf("apply put: %w", err)
		}
		routes = append(routes, route)
	}
	var sids []LocalSID
	for _, s := range msg.GetLocalSids() {
		sid, err := DecodeLocalSID(s)
		if err != nil {
			return fmt.Errorf("apply put: %w", err)
		}
		sids = append(sids, sid)
	}
	txn.bytes += size
	txn.mapItems = append(txn.mapItems, msg.MapEntries...)
	txn.publicationItems = append(txn.publicationItems, msg.Publications...)
	txn.policyItems = append(txn.policyItems, msg.SrPolicies...)
	txn.entries = append(txn.entries, entries...)
	txn.routes = append(txn.routes, routes...)
	txn.sids = append(txn.sids, sids...)
	return nil
}

// chunkFits measures a chunk for an open transaction without decoding it,
// and refuses one the transaction cannot take.
func (p *PluginOps) chunkFits(generation uint64, chunk []byte) (checkedChunk, error) {
	p.mu.Lock()
	txn, ok := p.open[generation]
	var kind v1.PluginApplyKind
	held := 0
	if ok {
		kind, held = txn.kind, txn.bytes
	}
	p.mu.Unlock()
	if !ok {
		return checkedChunk{}, fmt.Errorf("apply put: no open transaction %d", generation)
	}
	size, err := chunkCost(chunk)
	if err != nil {
		return checkedChunk{}, fmt.Errorf("apply put: %w", err)
	}
	c := checkedChunk{raw: chunk, size: size}
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS {
		if err := c.splitGroups(p.entryLimit(kind), p.byteLimit(kind)); err != nil {
			return checkedChunk{}, fmt.Errorf("apply put: %w", err)
		}
	}
	if limit := p.byteLimit(kind); held+c.size > limit {
		return checkedChunk{}, fmt.Errorf("apply put: transaction %d would hold %d bytes, limit %d", generation, held+c.size, limit)
	}
	return c, nil
}

// Publish applies whatever the plugin declared before it was registered,
// and lets later commits through directly.
//
// The manager calls it once the plugin is live. Until then a declaration
// is only recorded: see the staged field.
func (p *PluginOps) Publish() error {
	p.mu.Lock()
	if p.gen.fenced() {
		p.mu.Unlock()
		return fmt.Errorf("plugin registration retired")
	}
	if p.published && !p.trapPending && len(p.staged) == 0 && len(p.groupDecl) == 0 && !p.groupSweepDueLocked() {
		p.mu.Unlock()
		return nil
	}
	recovering := p.trapPending && p.inputReady
	epoch := p.inputEpoch
	p.published = true
	p.numberStagedLocked()
	staged := applyOrder(p.staged)
	p.staged = nil
	for _, txn := range staged {
		if txn.kind == mapKind {
			p.chargeMapsLocked(txn, nil)
		}
		if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
			p.publishingAdvertise = max(p.publishingAdvertise, txn.seq)
		} else if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
			p.publishingSIDs = txn
		} else if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
			p.publishingComposition = txn
		}
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.publishingAdvertise = 0
		p.publishingSIDs = nil
		p.publishingComposition = nil
		p.mu.Unlock()
	}()

	// Every staged declaration is applied, not just up to the first
	// failure: they are separate statements about separate sets, and
	// dropping the rest would leave a plugin live with part of what it
	// declared never applied and nothing to retry it.
	//
	// Only the newest failure of each kind is kept for retry. Two staged
	// declarations of one kind are two statements about the same set, so
	// retrying the older one after the newer succeeded would put back the
	// set the plugin had already replaced.
	var firstErr error
	for i, txn := range staged {
		err := p.applySuperseding(txn)
		if err != nil {
			if acceptedWaiting(err) {
				// Accepted: its waiting routes go out on their own.
				p.logger.Info("a staged declaration was applied with routes waiting", zap.Error(err))
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			if statesRoutes(txn.kind) {
				commitOrder(staged[i+1:])
			}
		}
	}
	if err := p.applyPendingGroups(); err != nil && firstErr == nil {
		firstErr = err
	}
	if recovering {
		p.mu.Lock()
		if !p.gen.fenced() && p.inputReady && p.inputEpoch == epoch {
			p.trapPending = false
		}
		p.mu.Unlock()
	}
	return firstErr
}

// applyOrder orders declarations applied together, staged ones at the
// publication or held ones at a retry, given in commit order.
//
// ADVERTISE and COMPOSITION both state the owner's routes. Of the two, the
// kind committed last goes first, in the places the two kinds take. Once it
// applied, the older one finds the routes taken: an older ADVERTISE is stale
// (isStale) and an older composition writes only its forwarding
// (applyCompositionTxnLocked). Its routes therefore do not go out to be
// replaced at once, and the routes that leave are withdrawn before an older
// composition prunes the forwarding they lead to. If the newer one is
// refused, the older one states the routes, as it would had the newer one
// been committed later and refused, and the newer one replaces them at its
// retry. The rest keep commit order: a route statement committed before a
// local SID set is applied before it (retainedForRoutesLocked), so a route the plugin
// moves off a SID it then gives up is updated in place.
func applyOrder(txns []*applyTxn) []*applyTxn {
	out := slices.Clone(txns)
	var slots []int
	var newer, older []*applyTxn
	last, lastSeq := v1.PluginApplyKind_PLUGIN_APPLY_KIND_UNSPECIFIED, uint64(0)
	for i, txn := range out {
		if statesRoutes(txn.kind) {
			slots = append(slots, i)
			if txn.seq >= lastSeq {
				last, lastSeq = txn.kind, txn.seq
			}
		}
	}
	for _, i := range slots {
		if out[i].kind == last {
			newer = append(newer, out[i])
		} else {
			older = append(older, out[i])
		}
	}
	for j, txn := range append(newer, older...) {
		out[slots[j]] = txn
	}
	return out
}

func statesRoutes(kind v1.PluginApplyKind) bool {
	return kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE || kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
}

// If the newer route statement was refused, put the earlier one back
// before any SID release that followed it. Each batch holds at most
// one transaction per kind.
func commitOrder(txns []*applyTxn) {
	slices.SortFunc(txns, func(a, b *applyTxn) int { return cmp.Compare(a.seq, b.seq) })
}

// Derive the addresses a validated LOCAL_SID statement will keep once
// per pass. The same rule applies before publication reaches the release,
// while a failed withdrawal holds it and during the retry. An invalid set
// cannot defer any routes. The caller holds applyMu.
func (p *PluginOps) retainedForRoutesLocked() map[netip.Addr]struct{} {
	if p.localSIDs == nil {
		return nil
	}
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID
	p.mu.Lock()
	var release *applyTxn
	for _, t := range []*applyTxn{p.publishingSIDs, p.pending[kind], p.retrying[kind]} {
		if t != nil && t.seq > p.lastApplied[kind] && t.seq >= p.lastDesired[kind] {
			release = t
			break
		}
	}
	p.mu.Unlock()
	if release == nil || p.isStale(release) || p.checkScope(release) != nil {
		return nil
	}
	retained, err := p.retainedAddressesLocked(release.sids)
	if err != nil {
		return nil
	}
	return retained
}

func deferPath(r AdvertisedRoute, retained map[netip.Addr]struct{}) bool {
	if retained == nil || r.SRv6SID == "" {
		return false
	}
	sid, _ := netip.ParseAddr(r.SRv6SID)
	_, ok := retained[sid]
	return !ok
}

// holdForRetry keeps one failed declaration, replacing any older one of
// the same kind.
func (p *PluginOps) holdForRetry(txn *applyTxn) {
	if !p.strictInputs || txn.kind == mapKind || txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
		return
	}
	p.holdRefused(txn)
}

// A path quota refusal ends this commit. Other staged or held declarations
// remain pending until they apply or a newer commit replaces them.
func (p *PluginOps) holdRefused(txn *applyTxn) {
	if txn.pathDenied {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen.fenced() {
		return
	}
	if p.pending == nil {
		p.pending = make(map[v1.PluginApplyKind]*applyTxn)
	}
	if held, ok := p.pending[txn.kind]; ok && held.seq > txn.seq {
		return
	}
	// A newer commit of the kind replaced it meanwhile (recordCommitLocked).
	if txn.seq < p.lastDesired[txn.kind] || txn.seq < p.clearOrder.Load() {
		return
	}
	p.pending[txn.kind] = txn
}

// A live refusal can go back to the guest without leaving work to retry.
func (p *PluginOps) watchHeldHeadend(txn *applyTxn, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending[txn.kind] == txn {
		p.watchHeadend(err, &p.rowReleases)
	}
}

// Watch only actual lease conflicts. A map owner alone leaves the lease
// free, so watching it would wake the worker again on every retry.
// A shared MUP gate can hit the plugin's own lease if its row disappeared
// from the map. Watching our own lease would also wake us immediately.
// Repeated watches share one entry per key until release or retirement.
func (p *PluginOps) watchHeadend(err error, n *ownership.Notifications) {
	var conflict *LeaseError
	if p.routeWake == nil || p.leases == nil || !errors.As(err, &conflict) || conflict.Holder == p.owner {
		return
	}
	if conflict.Kind == LeaseHeadendV4 || conflict.Kind == LeaseHeadendV6 {
		p.leases.WatchRelease(conflict.Kind, conflict.Key, p.owner, n, p.routeWake)
	}
}

// RetryPending reapplies declarations that could not be applied when the
// plugin went live.
//
// A plugin declares from configure, and a restored plugin does that while
// the daemon is still coming up: a local SID naming a locator an operator
// registers over RPC a moment later fails, and the plugin has already said
// everything it intends to say. Nothing would retry it, and the SIDs and
// the routes behind them would simply never come back from a restart.
//
// Retried before each batch, so the first event after the missing piece
// arrives is what repairs it.
func (p *PluginOps) RetryPending() {
	defer p.observeKinds(false)
	p.mu.Lock()
	if p.gen.fenced() {
		p.mu.Unlock()
		// A dead plugin's worker keeps running for this: its timer is
		// what retries the removal of the state the plugin left.
		_ = p.cleanupDead()
		return
	}
	if p.strictInputs && !p.inputReady {
		owed := p.gen == genHolds && p.cleanup != cleanupNone
		p.mu.Unlock()
		// Only a cleanup owed or failed runs again. One that succeeded
		// removed what the failure left, and nothing is written while the
		// input is not ready: running it again before every batch would
		// read both headend maps under the apply lock all plugins share.
		if owed {
			p.retryInputCleanup()
		}
		// Accepted outputs follow changes even during replay.
		p.retryOwnerRoutes()
		return
	}
	if !p.published {
		p.mu.Unlock()
		// A generation that stopped and keeps its state follows binding
		// edits unpublished.
		p.retryOwnerRoutes()
		return
	}
	pending := p.pending
	p.pending = nil
	held := make([]*applyTxn, 0, len(pending))
	for _, txn := range pending {
		held = append(held, txn)
	}
	commitOrder(held)
	// Still to be applied while they are retried, as held ones are
	// (newerAdvertiseCommittedLocked).
	p.retrying = pending
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.retrying = nil
		p.mu.Unlock()
	}()
	held = applyOrder(held)
	for i, txn := range held {
		err := p.retryHeld(txn)
		if acceptedWaiting(err) {
			p.logger.Warn("accepted a held declaration with work waiting", zap.String("kind", kindName(txn.kind)), zap.Error(err))
			continue
		}
		if err != nil {
			if statesRoutes(txn.kind) {
				commitOrder(held[i+1:])
			}
			// Said once at a level an operator watches, then quietly.
			// A declaration naming something that does not exist retries
			// forever; the first line is what connects the missing thing
			// to the plugin waiting on it, and repeating it every interval
			// would bury the log.
			if p.notePendingFailure(txn.kind) {
				p.logger.Warn("a plugin's declaration cannot be applied and will keep being retried",
					zap.String("kind", kindName(txn.kind)), zap.Error(err))
			} else {
				p.logger.Debug("a declaration held from before the plugin was live still cannot be applied",
					zap.Error(err))
			}
			continue
		}
		p.logger.Info("applied a declaration that was held from before the plugin was live",
			zap.String("kind", kindName(txn.kind)))
	}

	p.retryOwnerRoutes()
	p.retryPendingGroups(nil)
}

// retryHeld applies a declaration held for retry, and holds it again if it
// is refused once more, under one hold of applyMu: a binding edit in between
// would find no newer declaration held. A declaration accepted with routes
// waiting is not held again. Called without applyMu.
func (p *PluginOps) retryHeld(txn *applyTxn) error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.inheritedExpired(txn) {
		return nil
	}
	err := p.applyTransactionLocked(txn)
	if err != nil && !acceptedWaiting(err) {
		p.holdRefused(txn)
		p.watchHeldHeadend(txn, err)
	}
	return err
}

// notePendingFailure reports whether this is the first failure of its kind
// since one last succeeded, so the log says it once rather than forever.
func (p *PluginOps) notePendingFailure(kind v1.PluginApplyKind) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reportedPending == nil {
		p.reportedPending = make(map[v1.PluginApplyKind]struct{})
	}
	if _, said := p.reportedPending[kind]; said {
		return false
	}
	p.reportedPending[kind] = struct{}{}
	return true
}

// PendingDeclarations is how many declarations are waiting on something
// that does not exist yet.
//
// It is what tells an operator that a plugin is not idle but stuck: the
// counters that describe delivery all look healthy while a declaration
// naming a missing locator retries in the background forever.
func (p *PluginOps) PendingDeclarations() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	// A condemned group still installed waits on its removal.
	n := len(p.pending) + p.groups.sources.pendingRemovals()
	if p.pathRetry.Load() != 0 {
		n++
	}
	if p.mapPending {
		n++
	}
	if p.policyPending {
		n++
	}
	// All waiting routes and outstanding forwarding share one owner.
	if !p.gen.fenced() && (p.forwardPending.Load() || p.edits.scheduled() || p.waiting.Load() > 0 || p.withdrawalOwed()) {
		n++
	}
	if p.groupsLiveLocked() {
		n += len(p.groupDecl)
		if p.groupSweepDueLocked() {
			n++
		}
	}
	return n
}

// ApplyCommit reconciles what the transaction accumulated. This is the
// only point at which a plugin's declaration reaches the data plane.
//
// The transaction is closed whatever the outcome: a failed commit leaves
// the plugin to declare the set again rather than to retry a
// half-consumed one, which is the same convergence path a restart takes.
func (p *PluginOps) ApplyCommit(generation uint64) error {
	return p.ApplyCommitPausing(generation, nil)
}

// ApplyCommitPausing is ApplyCommit for a call into the plugin whose budget
// pause stops (wasm.PausingCommitter). The reconcile waits for applyMu,
// which every plugin of the manager and the host's own repairs take, and
// that wait is the work of others: pause, when not nil, stops the budget
// for it. The reconcile itself counts. A budget that ended by the time
// the wait did makes the commit apply nothing and hold nothing for retry
// (errBudgetEnded): the call is a timeout and the instance restarts, and
// applying first would restart it over a declaration it just applied.
// What it recorded before the wait stays recorded, so a host rebuild of
// the composition that held applyMu meanwhile may have applied it; the
// restart's cleanup treats that as it treats a budget that ends during
// the reconcile itself.
func (p *PluginOps) ApplyCommitPausing(generation uint64, pause func() func() bool) error {
	p.mu.Lock()
	txn, ok := p.open[generation]
	if !ok {
		p.mu.Unlock()
		return fmt.Errorf("apply commit: no open transaction %d", generation)
	}
	delete(p.open, generation)
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS {
		return p.commitGroupsLocked(txn, pause)
	}
	if txn.kind == mapKind {
		if err := p.checkMapsLocked(txn); err != nil {
			p.mu.Unlock()
			return err
		}
	}
	if txn.kind == publishKind {
		if txn.declarationErr == nil {
			txn.values, txn.declarationErr = decodePublications(txn.publicationItems, p.quotas.MaxPublications)
		}
		if txn.declarationErr != nil {
			p.mu.Unlock()
			return txn.declarationErr
		}
		txn.publicationItems = nil
	}
	if txn.kind == policyKind {
		if err := p.checkPolicies(txn); err != nil {
			p.mu.Unlock()
			return err
		}
		if w := p.policyReplay; w != nil && p.restoredState.decided && txn.policyEpoch > p.policyEpoch {
			txn.complete = w.completeReplay(txn.policyEpoch)
		}
	}
	if p.isStaleCompositionLocked(txn) {
		p.mu.Unlock()
		return fmt.Errorf("composition revision is missing or stale")
	}
	published := p.recordCommitLocked(txn)
	p.mu.Unlock()
	if !published {
		return nil
	}
	// This declaration supersedes anything of the same kind still waiting
	// to be retried (applySuperseding).
	return p.applySupersedingPausing(txn, pause, p.holdForRetry)
}

// errBudgetEnded: the budget of the call committing ended while the commit
// waited for applyMu, so it applied nothing (lockApply).
var errBudgetEnded = errors.New("apply commit: the call ran out of its budget while it waited to apply")

func (p *PluginOps) isStaleCompositionLocked(txn *applyTxn) bool {
	return txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION &&
		(txn.composition == nil || txn.composition.DesiredRevision == 0 || txn.composition.DesiredRevision < p.desiredRevision)
}

func (p *PluginOps) recordCommitLocked(txn *applyTxn) bool {
	// Only publication hands a staged declaration to the owner. A
	// predecessor can still commit while its successor is being built.
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID && p.advertiseDeclHeld.Load() && (p.pending[txn.kind] != nil || p.retrying[txn.kind] != nil) {
		// A pass already holding applyMu may have deferred routes on
		// this release. Its retry deadline must not erase the cancellation.
		p.edits.markRoutes()
	}
	if txn.kind != mapKind && txn.kind != policyKind && p.headendReplay != nil && p.restoredSweepDueLocked(txn.inputEpoch) {
		txn.complete = p.headendReplay.completeReplay(txn.inputEpoch)
	}
	if p.strictInputs && txn.composition != nil {
		p.desiredRevision = txn.composition.DesiredRevision
	}
	published := p.published && (!p.strictInputs || p.inputReady)
	if !published {
		p.stageCommitLocked(txn)
	} else {
		p.numberCommitLocked(txn)
	}
	return published
}

func (p *PluginOps) numberCommitLocked(txn *applyTxn) {
	// An instance that traps before publication never supersedes a retry.
	delete(p.pending, txn.kind)
	txn.seq = p.order.Add(1)
	if p.lastDesired == nil {
		p.lastDesired = map[v1.PluginApplyKind]uint64{}
	}
	p.lastDesired[txn.kind] = txn.seq
}

// Number the whole batch before a live commit can pass publication.
// Replay may have already done so when the input became ready.
func (p *PluginOps) numberStagedLocked() {
	for _, txn := range p.staged {
		if txn.seq == 0 {
			p.numberCommitLocked(txn)
		}
	}
	// Replay kept only inherited retries. Restore their watches on this worker.
	if p.strictInputs && len(p.pending) != 0 {
		select {
		case p.routeWake <- struct{}{}:
		default:
		}
	}
}

func (p *PluginOps) stageCommitLocked(txn *applyTxn) {
	txn.staged = true
	// Declared before the plugin is live: hold it rather than apply
	// it, so an instantiation that fails leaves nothing behind.
	// Each kind declares a complete set. Keeping its older commits
	// would retain unbounded host memory during configure or replay,
	// despite the limits on open transactions. Move the replacement
	// to the end so the surviving kinds retain their commit order.
	for i, previous := range p.staged {
		if previous.kind == txn.kind {
			p.staged = append(p.staged[:i], p.staged[i+1:]...)
			break
		}
	}
	p.staged = append(p.staged, txn)
}

// dropPending discards the held declaration of one kind, because a
// declaration of that kind committed as seq or later has been applied. One
// committed after seq stays: seq was stale, and applying it did nothing.
func (p *PluginOps) dropPending(kind v1.PluginApplyKind, seq uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if held, ok := p.pending[kind]; ok && held.seq > seq {
		return
	}
	delete(p.pending, kind)
	// It applied, so the next time it does not is worth saying again.
	delete(p.reportedPending, kind)
}

// settleReleased lets a local SID set release the held drains of the names
// it leaves out before the scope check or the withdrawal can refuse it.
// First the inventory catches up after a failed write (CatchUp), so no
// route is withdrawn while it may be past memory.
func (p *PluginOps) settleReleased(txn *applyTxn) error {
	if txn.kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID || p.localSIDs == nil {
		return nil
	}
	if err := p.localSIDs.CatchUp(); err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	if err := p.localSIDs.SettleReleased(p.owner, txn.sids); err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	return nil
}

// lockApply returns with applyMu held. Pause excludes the wait from the
// call budget. The result says whether time remains to apply the declaration.
func (p *PluginOps) lockApply(pause func() func() bool) bool {
	if pause == nil {
		p.applyMu.Lock()
		return true
	}
	if p.applyMu.TryLock() {
		return true
	}
	resume := pause()
	p.applyMu.Lock()
	return resume()
}

// applyTransaction is the reconcile itself, shared by a live commit and by
// one replayed at publication.
func (p *PluginOps) applyTransaction(txn *applyTxn) error {
	// The whole reconcile runs under applyMu, and the staleness check runs
	// inside it. Checking outside would let two applies of one kind pass
	// the check together and then land in either order.
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.applyTransactionLocked(txn)
}

// applySuperseding applies txn and, once it applied, drops what is held for
// retry of its kind: retrying that afterwards would put back a set the plugin
// has since replaced. Both run under applyMu, so a retry a binding edit holds
// after txn applied is not dropped with them.
func (p *PluginOps) applySuperseding(txn *applyTxn) error {
	return p.applySupersedingPausing(txn, nil, p.holdRefused)
}

// applySupersedingPausing is applySuperseding for a live commit; pause is
// lockApply's.
func (p *PluginOps) applySupersedingPausing(txn *applyTxn, pause func() func() bool, onRefusal func(*applyTxn)) error {
	running := p.lockApply(pause)
	defer p.applyMu.Unlock()
	// Publication supersedes an older wait even if this call times out.
	// A surviving overlay must still be able to retry its release.
	if af := slices.Index(headendKinds, txn.kind); af >= 0 {
		if h := p.headendHolds[p.owner]; h != nil {
			h.seq[af] = max(h.seq[af], txn.seq)
		}
		if old := p.usage.waiting[af]; old != nil && old.seq < txn.seq {
			p.usage.waiting[af] = nil
			defer func() { p.usage.replace(&p.usage.family[af], p.familyPaths(AddressFamily(af))) }()
		}
	}
	if !running {
		return errBudgetEnded
	}
	if err := p.applyTransactionLocked(txn); err != nil {
		// Publish a failed release before an intervening binding edit
		// can restore a sibling that was already withdrawn.
		if !acceptedWaiting(err) {
			onRefusal(txn)
			p.watchHeldHeadend(txn, err)
		}
		return err
	}
	p.dropPending(txn.kind, txn.seq)
	return nil
}

func (p *PluginOps) applyTransactionLocked(txn *applyTxn) error {
	if p.isStale(txn) {
		// A newer declaration of this kind has already been applied, so
		// this one describes a set the plugin has moved on from.
		return nil
	}

	// The scope is checked here rather than where the chunk was decoded,
	// because locators and VRF bindings can be registered after startup.
	// An eligible advertisement waits for them. Other outputs, such as
	// a local SID allocation, can fail and need a declaration retry.
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		return p.applyCompositionTxnLocked(txn)
	}
	if txn.kind == mapKind {
		return p.declareMapsLocked(txn)
	}
	if txn.kind == policyKind {
		return p.declarePoliciesLocked(txn)
	}
	if txn.kind == publishKind {
		p.declarePublications(txn)
		return nil
	}
	settleErr := p.settleReleased(txn)
	if err := p.checkScope(txn); err != nil {
		if settleErr != nil {
			return settleErr
		}
		return err
	}
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID && p.localSIDs != nil {
		// Whatever fails from here on.
		p.localSIDs.ConfirmDeclared(p.owner, txn.sids, p.quotas.MaxLocalSIDs)
	}
	if settleErr != nil {
		return settleErr
	}
	switch txn.kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		return p.applyLocalSIDTxnLocked(txn)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		return p.applyAdvertiseTxnLocked(txn)
	default:
		return p.applyHeadendTxnLocked(txn)
	}
}

var errSIDHeadends = errors.New("remove headends targeting departing SIDs")

func (p *PluginOps) applyLocalSIDTxnLocked(txn *applyTxn) error {
	_, keep, err := p.withdrawSIDReferencesLocked(context.Background(), txn.sids, nil, sidChange)
	if err != nil {
		if errors.Is(err, errSIDHeadends) {
			txn.releasing = true
			p.holdRefused(txn)
		}
		return fmt.Errorf("apply commit: %w", err)
	}
	before := p.localSIDs.installs.Load()
	allocated, res, err := p.localSIDs.Apply(p.owner, txn.sids, p.quotas.MaxLocalSIDs)
	if err != nil {
		if p.localSIDs.inventory != nil {
			p.noticePartialLocalSIDs(txn.sids)
			// SID waits have no timer. Recheck after queuing the refused set
			// so routes through addresses being released stay off the wire.
			if p.waiting.Load() > 0 && p.localSIDs.installs.Load() != before {
				p.edits.markRoutes()
			}
		}
		return fmt.Errorf("apply commit: %w", err)
	}
	p.logger.Info("plugin local SID set applied",
		zap.Int("declared", len(txn.sids)),
		zap.Int("allocated", res.Created),
		zap.Int("kept", res.Updated),
		zap.Int("released", res.Pruned))
	// The plugin picked the names; the host picked the addresses. It
	// cannot advertise what it has not been told.
	//
	// Only what this instance has not already been told is sent. Apply
	// returns the whole live set, and a plugin that redeclares its set
	// on every event -- which is the model this asks for -- would
	// otherwise be handed an event for each redeclaration, redeclare in
	// response, and never stop. A fresh instance has an empty record,
	// so a restart still learns every address it holds.
	//
	// An address counts as told once the plugin was handed the event, not
	// when it was queued: the BGP snapshot replays routes, not SID
	// allocations, so a notice dropped on the way is sent again
	// (RetryLocalSIDNotices) rather than suppressed for good.
	p.noticeLocalSIDs(allocated)
	// Only a completed release ends the old declaration. A replacement
	// can reuse the same address for a different dispatch entry.
	owned := p.sidSnapshot()
	p.filterRoutesLocked(func(r AdvertisedRoute) bool { return keep(r) && owned.allows(r) })
	p.markApplied(txn)
	p.afterSIDChangeLocked()
	return nil
}

// Even if no live path left, the set may have allocated a waiting SID
// or changed the winner at a shared key.
func (p *PluginOps) afterSIDChangeLocked() {
	if p.advertise == nil || !p.advertiseDeclHeld.Load() {
		return
	}
	if _, err := p.reconcileAdvertisedLocked(context.Background(), sidChange); err != nil {
		p.logger.Debug("some routes still wait after a local SID change", zap.Error(err))
	}
}

// newerAdvertiseHeldLocked returns an ADVERTISE declaration committed
// after the kept one is held for retry (holdRefused), refused at the
// publication, or being retried. A binding edit then only withdraws: the
// held one may leave out what the kept one declares, for as long as it is
// refused. Called with applyMu held; it takes p.mu.
func (p *PluginOps) newerAdvertiseHeldLocked() *applyTxn {
	p.mu.Lock()
	defer p.mu.Unlock()
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE
	for _, held := range []*applyTxn{p.pending[kind], p.retrying[kind]} {
		if held != nil && held.seq > p.advertiseDeclSeq {
			return held
		}
	}
	return nil
}

// newerAdvertiseCommittedLocked reports whether an ADVERTISE declaration
// committed after the kept one is still to be applied: one a Publish is
// applying, one staged, or one held for retry (holdRefused). Called with
// applyMu held; it takes p.mu.
func (p *PluginOps) newerAdvertiseCommittedLocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE
	if p.publishingAdvertise > p.advertiseDeclSeq {
		return true
	}
	for _, held := range []*applyTxn{p.pending[kind], p.retrying[kind]} {
		if held != nil && held.seq > p.advertiseDeclSeq {
			return true
		}
	}
	for _, txn := range p.staged {
		if txn.kind == kind && (txn.seq == 0 || txn.seq > p.advertiseDeclSeq) {
			return true
		}
	}
	return false
}

func (p *PluginOps) applyAdvertiseTxnLocked(txn *applyTxn) error {
	// The declaration is accepted: it replaces the one the routes came
	// from, whatever part of it can go out now.
	p.holdAdvertiseDeclLocked(txn.routes, txn.seq)

	p.composed = false
	p.routeHoldsForLocked(txn)
	p.markRoutesReplayed()
	p.markApplied(txn)
	return p.applyStandingRoutesLocked()
}

func (p *PluginOps) applyStandingRoutesLocked() error {
	n, err := p.reconcileAdvertisedLocked(context.Background(), standingRoutes)

	waiting := int(p.waiting.Load())
	p.logger.Info("plugin advertisement set applied",
		zap.Int("declared", len(p.advertiseDecl)),
		zap.Int("waiting", waiting),
		zap.Int64("suppressed", p.suppressed.Load()),
		zap.Int("withdrawn", n))

	if waiting > 0 || err != nil {
		reason := errors.Join(p.advertiseWaitReason, err)
		if reason == nil {
			reason = errors.New("advertise: routes wait for forwarding")
		}
		return &RoutesWaitingError{Declared: len(p.advertiseDecl), Waiting: waiting, Err: reason}
	}
	return nil
}

func (p *PluginOps) applyHeadendTxnLocked(txn *applyTxn) (err error) {
	af := AddressFamily(slices.Index(headendKinds, txn.kind))
	var quotaErr error
	if !txn.accepted && !txn.releasing {
		var next pathView
		next.include(txn.entries)
		quotaErr = p.checkPathQuota(p.usage.family[af], next)
		txn.pathDenied = quotaErr != nil
	}
	// A staged set can wait for its VRF before the first map operation.
	defer func() {
		txn.pathCapacity = errors.Is(err, errPathCapacity)
		if err == nil {
			p.usage.waiting[af] = nil
		} else if !txn.pathDenied && (txn.pathCapacity || txn.staged || txn.releasing) {
			p.waitForFamily(af, txn)
		}
		p.usage.replace(&p.usage.family[af], p.familyPaths(af))
	}()
	if err := p.countServicesLocked(); err != nil {
		return errors.Join(quotaErr, err)
	}
	h := p.headendHolds[p.owner]
	if h != nil && p.vrfs != nil && !namesVRF(txn.entries) {
		// The hold can add keys in VRFs the declaration does not name.
		defer p.vrfs.HoldIDs()()
	}
	resolved, release, err := holdDeclared(p.vrfs, txn.entries)
	if err != nil {
		return fmt.Errorf("apply commit: %w", errors.Join(quotaErr, err))
	}
	defer release()
	var res ApplyResult
	err = quotaErr
	if err == nil {
		err = p.preparePathsLocked([][]declaredHeadend{txn.entries}, resolved)
	}
	if err == nil {
		res, err = p.applyHeadendSetLocked(h, af, txn, resolved[0])
	} else if errors.Is(err, errPathCapacity) || errors.As(err, new(*QuotaError)) {
		res, err = p.prunePathRefusalLocked(h, af, txn, resolved[0], err)
	}
	p.retirePathsLocked()
	if err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	if p.forward != nil && !p.forward.abandoned {
		p.forwardPending.Store(true)
		p.edits.retry(1)
	}
	p.logger.Info("plugin desired set applied",
		zap.String("family", af.String()),
		zap.Int("declared", len(txn.entries)),
		zap.Int("created", res.Created),
		zap.Int("updated", res.Updated),
		zap.Int("unchanged", res.Unchanged),
		zap.Int("pruned", res.Pruned))
	p.markApplied(txn)
	return nil
}

// checkScope refuses a declaration naming something outside what this
// plugin was given, and fills in the parts of an advertisement that are
// derived rather than declared.
//
// The whole set is refused rather than the offending member dropped. A
// declaration is a statement about a set, so applying the rest of it would
// install something the plugin did not ask for -- and silently narrowing
// what a plugin declared is how a plugin ends up believing it holds state
// it does not.
//
// Called with applyMu held, so a resolved route cannot be overtaken by the
// reconcile that consumes it.
func (p *PluginOps) checkScope(txn *applyTxn) error {
	switch txn.kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		for _, sid := range txn.sids {
			if err := p.guard.checkLocalSID(sid); err != nil {
				return fmt.Errorf("apply commit: %w", err)
			}
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		// Checked as the plugin wrote it, and kept that way: the parts
		// derived from the bindings and the SIDs are resolved route by
		// route when the declaration is applied, and again whenever they
		// change.
		if err := p.checkAdvertiseDeclLocked(txn.routes, false); err != nil {
			return fmt.Errorf("apply commit: %w", err)
		}
	default:
		af := AFv4
		if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
			af = AFv6
		}
		for _, e := range txn.entries {
			if e.Entry == nil {
				// A nil entry is unreachable on the apply path -- decode
				// never returns one and ApplyHeadendSet refuses it -- but an
				// authorization function must not have a branch that means
				// "could not check, so it passes". Refuse it.
				return fmt.Errorf("apply commit: headend entry with no encap for %q", e.TriggerPrefix)
			}
			if err := p.guard.checkHeadendIn(af, e.VRFName, e.TriggerPrefix, e.Entry.Mode); err != nil {
				return fmt.Errorf("apply commit: %w", err)
			}
			if err := e.paths.checkProbes(p.guard.scope); err != nil {
				return err
			}
		}
	}
	return nil
}

type sidLayout struct {
	structure bgp.SIDStructure
	flavor    v1.PluginCSIDFlavor
}

// An unconfirmed entry still reserves its address but cannot serve a
// path. Keep a nil layout for it until removal or repair is confirmed.
type sidLayouts map[netip.Addr]*sidLayout

// Snapshot under the SID lock once per pass. A draining address is
// usable only in the phases in which the owner still serves it.
func (p *PluginOps) sidSnapshot() sidLayouts {
	l := p.localSIDs
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	owned := make(sidLayouts, len(l.live[p.owner])+len(l.draining[p.owner]))
	for _, s := range l.draining[p.owner] {
		if !s.stranded && s.drain.phase.owned() {
			owned[s.SID] = &sidLayout{s.Structure, s.csidFlavor}
		}
	}
	for _, s := range l.live[p.owner] {
		if s.stranded {
			owned[s.SID] = nil
			continue
		}
		owned[s.SID] = &sidLayout{s.Structure, s.csidFlavor}
	}
	return owned
}

func (owned sidLayouts) allows(r AdvertisedRoute) bool {
	if r.SRv6SID == "" {
		return true
	}
	sid, _ := netip.ParseAddr(r.SRv6SID)
	return owned[sid] != nil
}

// bind checks the installed layout. ADVERTISE can omit the structure,
// but a raw Prefix-SID must already encode a parameterized or NEXT SID.
func (layout *sidLayout) bind(r AdvertisedRoute, rawPacket bool) (AdvertisedRoute, error) {
	sid := r.SRv6SID
	if layout == nil {
		return r, fmt.Errorf("advertise: %s %s SRv6 SID %s is not one this plugin was allocated; a plugin may advertise only its own SIDs, not another party's SID that shares its locator", r.Family, r.Prefix, r.SRv6SID)
	}
	st, flavor := layout.structure, layout.flavor
	if st.IsZero() {
		return r, nil
	}
	if flavor == CSIDFlavorNext && rawPacket && r.SIDStructure.IsZero() {
		return r, fmt.Errorf("advertise: raw Prefix-SID for NEXT local SID %s must carry SID Structure", sid)
	}
	if r.SIDStructure.IsZero() {
		if rawPacket && st.ArgumentLen > 0 {
			return r, fmt.Errorf("advertise: %s %s raw Prefix-SID for parameterized local SID %s must carry SID Structure %d/%d/%d/%d",
				r.Family, r.Prefix, r.SRv6SID, st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen)
		}
		if !rawPacket {
			r.SIDStructure = st
		}
		return r, nil
	}
	if r.SIDStructure != st {
		return r, fmt.Errorf("advertise: %s %s SID Structure %d/%d/%d/%d does not match local SID %s layout %d/%d/%d/%d",
			r.Family, r.Prefix,
			r.SIDStructure.LocatorBlockLen, r.SIDStructure.LocatorNodeLen, r.SIDStructure.FunctionLen, r.SIDStructure.ArgumentLen,
			r.SRv6SID, st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen)
	}
	return r, nil
}

// ValidateChunk refuses a chunk the host would not apply.
//
// It is exported because the conformance harness runs it too: a harness
// that accepted what the daemon refuses would pass a plugin and let it go
// silent in production, and a second copy of these rules would drift from
// this one. Everything a declaration is checked against before it reaches
// a map or a peer belongs here.
func ValidateChunk(kind v1.PluginApplyKind, msg *v1.PluginApplyChunk) error {
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		return fmt.Errorf("composition validation requires host input policy; use the manager integration harness")
	}
	if err := checkChunkKind(kind, msg); err != nil {
		return err
	}
	if kind == mapKind {
		_, err := decodeMaps(msg.MapEntries, nil, nil)
		return err
	}
	if kind == publishKind {
		_, err := decodePublications(msg.Publications, DefaultQuotas().MaxPublications)
		return err
	}
	if kind == policyKind {
		_, err := decodePolicies(msg.SrPolicies, nil)
		return err
	}
	af := AFv4
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	// A source address the daemon would lend is not known here, so one is
	// supplied: the entry's own source is what is being checked, and a
	// declaration that names none is valid either way.
	lent := netip.MustParseAddr("fd00::1")
	for _, e := range msg.GetHeadendEntries() {
		if _, err := decodeHeadend(e, af, lent); err != nil {
			return err
		}
	}
	for _, r := range msg.GetAdvertisedRoutes() {
		if _, err := DecodeAdvertisedRoute(r); err != nil {
			return err
		}
	}
	for _, sid := range msg.GetLocalSids() {
		if _, err := DecodeLocalSID(sid); err != nil {
			return err
		}
	}
	return nil
}

// ValidateChunkInScope is ValidateChunk plus the parts of a scope that can
// be decided without a daemon.
//
// The conformance harness runs it so a plugin declaring outside the scope
// it will be registered with fails there rather than in production.
// Containment in a locator and the existence of a VRF binding are not
// decidable outside a daemon, so those stay the daemon's; naming a locator,
// a VRF or a slot the plugin was not given is decidable here.
func ValidateChunkInScope(kind v1.PluginApplyKind, msg *v1.PluginApplyChunk, scope Scope) error {
	if kind == mapKind {
		if err := checkChunkKind(kind, msg); err != nil {
			return err
		}
		_, err := decodeMaps(msg.MapEntries, &scope, nil)
		return err
	}
	if kind == policyKind {
		if err := checkChunkKind(kind, msg); err != nil {
			return err
		}
		_, err := decodePolicies(msg.SrPolicies, &scope)
		return err
	}
	if err := ValidateChunk(kind, msg); err != nil {
		return err
	}
	af := AFv4
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	lent := netip.MustParseAddr("fd00::1")
	for _, e := range msg.GetHeadendEntries() {
		d, err := decodeHeadend(e, af, lent)
		if err != nil {
			return err
		}
		if err := d.paths.checkProbes(scope); err != nil {
			return err
		}
		if err := scope.CheckHeadendIn(af, e.GetVrf(), d.TriggerPrefix, d.Entry.Mode); err != nil {
			return err
		}
	}
	for _, r := range msg.GetAdvertisedRoutes() {
		route, err := DecodeAdvertisedRoute(r)
		if err != nil {
			return err
		}
		if err := scope.CheckAdvertised(route); err != nil {
			return err
		}
	}
	for _, s := range msg.GetLocalSids() {
		sid, err := DecodeLocalSID(s)
		if err != nil {
			return err
		}
		if err := scope.CheckLocalSID(sid); err != nil {
			return err
		}
	}
	return nil
}

// checkChunkKind refuses a chunk whose contents do not match the kind the
// transaction was opened for.
func checkChunkKind(kind v1.PluginApplyKind, msg *v1.PluginApplyChunk) error {
	var unexpected []string
	if len(msg.MapEntries) > 0 && kind != mapKind {
		unexpected = append(unexpected, "map entries")
	}
	if len(msg.Publications) > 0 && kind != publishKind {
		unexpected = append(unexpected, "publications")
	}
	if len(msg.SrPolicies) > 0 && kind != policyKind {
		unexpected = append(unexpected, "SR Policy candidates")
	}
	if (compositionCount(msg) > 0 || msg.DesiredRevision != 0 || msg.PruneMupOnRefusal) && kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		unexpected = append(unexpected, "composition outputs")
	}
	if len(msg.GetHeadendEntries()) > 0 &&
		kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4 &&
		kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		unexpected = append(unexpected, "headend entries")
	}
	if len(msg.GetAdvertisedRoutes()) > 0 && kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
		unexpected = append(unexpected, "advertised routes")
	}
	if len(msg.GetLocalSids()) > 0 && kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
		unexpected = append(unexpected, "local SIDs")
	}
	if (len(msg.GetGroupReplaces()) > 0 || msg.GetGroupsComplete()) && kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS {
		unexpected = append(unexpected, "group replaces")
	}
	if len(unexpected) > 0 {
		return fmt.Errorf("a %s transaction cannot carry %s", kindName(kind), strings.Join(unexpected, " or "))
	}
	return nil
}

// kindName renders an apply kind the way a plugin author names it.
func kindName(kind v1.PluginApplyKind) string {
	switch kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4:
		return "headend_v4"
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6:
		return "headend_v6"
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		return "advertise"
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		return "local_sid"
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:
		return "groups"
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		return "composition"
	case mapKind:
		return "map"
	case policyKind:
		return "sr_policy"
	case publishKind:
		return "publish"
	default:
		return kind.String()
	}
}

// isStale reports whether a newer declaration of this kind has already been
// applied. It only reads: the high-water mark is advanced by markApplied,
// after the reconcile succeeds.
//
// Recording the mark here, before the apply, was a silent-loss bug: a
// transaction that then failed -- a scope refusal, a missing binding --
// still raised the mark, so an older declaration of the same kind sitting
// in pending became stale and was dropped on the next retry as though it
// had been applied. The read and the mark are separate for exactly that
// reason.
//
// Called with applyMu held.
func (p *PluginOps) isStale(txn *applyTxn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.isStaleLocked(txn)
}

// The caller holds applyMu and mu.
func (p *PluginOps) isStaleLocked(txn *applyTxn) bool {
	if p.gen.fenced() || (p.strictInputs && (txn.inputEpoch != p.inputEpoch || !p.inputReady)) {
		return true
	}
	// MAP replaces only named tables. Each table tracks its own sequence.
	if txn.kind != mapKind && (txn.seq < p.lastDesired[txn.kind] || txn.seq != 0 && txn.seq < p.lastApplied[txn.kind]) {
		return true
	}
	return (txn.seq != 0 && txn.seq < p.clearOrder.Load()) ||
		(txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE && txn.seq != 0 && txn.seq < p.advertiseDeclSeq)
}

// markApplied records this transaction as the newest of its kind, once its
// reconcile has actually succeeded. Called with applyMu held, so the
// read in isStale and this write cannot interleave for one kind.
func (p *PluginOps) markApplied(txn *applyTxn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.lastApplied == nil {
		p.lastApplied = make(map[v1.PluginApplyKind]uint64)
	}
	if txn.seq > p.lastApplied[txn.kind] {
		p.lastApplied[txn.kind] = txn.seq
	}
}

// ApplyAbort discards an open transaction.
func (p *PluginOps) ApplyAbort(generation uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.open, generation)
}

// OpenTransactions is how many declarations the plugin has begun and not
// finished, for tests and diagnostics.
func (p *PluginOps) OpenTransactions() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.open)
}

// BeginInstance puts the ops back into the state a fresh instance starts
// from, and must be called before that instance runs.
//
// Two things belong to the instance rather than to the registration. The
// record of which SID addresses it has been told is one: an instance that
// replaced a trapped one knows nothing, and suppressing the notification
// because its predecessor had it would leave it holding SIDs it cannot
// advertise. The other is publication: declarations made while the
// instance is being built are held, so an instantiation that then fails
// leaves the state its predecessor wrote untouched instead of pruning it
// on the way out.
//
// The instance's first headend declaration is applied in full against the
// maps rather than as a diff against what the reconciler recorded of the
// last one, so starting an instance also repairs entries changed behind
// the host's back.
func (p *PluginOps) BeginInstance() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.headend.ForgetApplied(p.owner)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen.fenced() {
		return
	}
	p.open = make(map[uint64]*applyTxn)
	p.staged = nil
	if w := cmp.Or(p.headendReplay, p.policyReplay, p.mapReplay); w != nil {
		// Even a replay end queued for the failed instance is now stale.
		w.mu.Lock()
		w.snapshotEpoch++
		w.mu.Unlock()
	}
	if !p.strictInputs {
		if p.advertiseDeclHeld.Load() && p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID] != nil {
			p.edits.retry(1)
		}
		for kind, txn := range p.pending {
			if !txn.releasing {
				delete(p.pending, kind)
			}
		}
	}
	p.resetLocalSIDNoticesLocked()
	p.published = false
	if p.strictInputs {

		if p.cleanup == cleanupNone {
			p.dropRecoveryRequestLocked()
		}
		delete(p.lastApplied, v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION)
		p.desiredRevision = 0
		p.appliedRevision = 0
		p.outputFailure = ""

		p.inputEpoch++
		p.resetReplayQueueLocked()
		p.inputReady = false
		p.inputReplaying = true
		p.inputFault = ""
		p.inputCleanedStrictly = false
		p.startGroupEpochLocked()
		p.releaseGroupPathsLocked()
	}
}

// DiscardTransactions drops every open transaction. The instance running
// them is gone -- it trapped, or its budget ran out -- so what they
// accumulated describes a declaration nobody will finish.
func (p *PluginOps) DiscardTransactions() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.open = make(map[uint64]*applyTxn)
}

// perGroup reports whether this plugin's input policy uses per-group
// input-loss handling (keep or remove) rather than strict whole-owner removal.
func (p *PluginOps) perGroup() bool {
	return p.groups.sources != nil && p.groups.sources.policy.perGroup
}

// inputHandoffClean can also be checked after retirement, when inputReady has
// been cleared. Registration separately requires readiness before teardown.
//
// An open groups epoch does not make it unclean: the groups installed are
// ones the plugin declared, and the successor's own epoch removes those it
// does not declare again. An epoch stays open until the plugin states its
// declaration complete, so requiring it closed would flush a plugin that
// had a declaration refused, or has not stated one, at every replacement.
//
// Neither does a group declaration still pending, or one that failed: it
// is a difference between what the plugin declared last and what is
// installed, and the successor's replay restates every group it wants.
// Flushing instead would remove every output the successor is about to
// declare again. A group its sources condemned that could not be removed
// does make it unclean: that group is withdrawn state, which a successor
// that took it over would keep installed until a replay it may not get.
func (p *PluginOps) inputHandoffClean() bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.handoffCleanLocked()
}

// handoffCleanLocked reports whether the predecessor's state may be
// inherited without flushing. The caller holds applyMu and p.mu.
func (p *PluginOps) handoffCleanLocked() bool {
	return p.followedInputLocked() && !p.handoffUndelivered &&
		p.outputFailure == "" && p.desiredRevision == p.appliedRevision && len(p.pending) == 0 && len(p.retiredSets) == 0 && !p.forwardPending.Load()
}

// followedInputLocked reports whether what p installed rests on an input it
// followed to where it stopped: nothing of it failed, was lost or waits to be
// removed. What it was never handed is not counted. The caller holds applyMu
// and p.mu.
func (p *PluginOps) followedInputLocked() bool {
	return p.strictInputs && !p.handoffUnclean && !p.trapPending && p.inputFault == "" && p.cleanup == cleanupNone &&
		p.groups.sources.pendingRemovals() == 0 && !p.groups.sources.lossAffects(p.groups.groups)
}

// decideHandoff is the successor's one read of the handoff: whether it
// keeps this generation's outputs. allow carries the caller's policy and
// restored-group preconditions.
func (p *PluginOps) decideHandoff(allow bool) bool {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handoffDecided = true
	p.handoffKept = allow && p.handoffCleanLocked()
	return p.handoffKept
}

// handoffFlushed records that the successor did not inherit the outputs after
// decideHandoff returned true (for example because matchInheritedGroups
// failed), so a later report on this retired generation does not escalate.
func (p *PluginOps) handoffFlushed() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handoffKept = false
}

// markUnclean records that this replaced generation failed a call or left an
// input loss unrepaired. Before the handoff is decided it makes the handoff
// unclean so the successor flushes. After a decision that let the successor
// inherit the outputs it returns true so the caller escalates to the current
// generation.
func (p *PluginOps) markUnclean() (late bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handoffUnclean = true
	return p.handoffDecided && p.handoffKept
}

// markUndelivered is markUnclean for an event or an accepted delivery the
// plugin was never handed: the successor does not inherit the outputs, but
// may keep them until its own replay (handoffUndelivered).
func (p *PluginOps) markUndelivered() (late bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handoffUndelivered = true
	return p.handoffDecided && p.handoffKept
}

// matchInheritedGroups makes the headends under the owner exactly what the
// groups a successor will take over record, and reports how many it removed.
// Every headend a plugin with an input policy installs belongs to a group
// (the composition's is the group ""), but a group apply that fails partway
// keeps what it already wrote while the store keeps the group as it was: an
// entry no group records, or a recorded entry holding another value; a
// delete that removed an entry but not its owner record leaves a bare
// reservation. The instance that failed applies its next declaration in
// full, which repairs all of that; a successor may apply nothing, and its
// epoch removes only the groups recorded. Called by the registration that
// hands the groups over, before it does (inheritGroups). A full apply of
// the recorded set removes every other key the owner holds, a bare owner
// record included. Nothing is written when they match.
func (p *PluginOps) matchInheritedGroups() (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if err := p.recheckRemovedLocked(); err != nil {
		return 0, err
	}
	p.headend.ForgetApplied(p.owner)
	want := recordedHeadends(&p.groups)
	var (
		removed  int
		firstErr error
	)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		held, err := p.headend.OwnedEntries(p.owner, af)
		var reserved int
		if err == nil {
			// OwnedEntries lists only keys whose entry is present.
			reserved, err = p.headend.OwnedCount(p.owner, af)
		}
		if err == nil && reserved == len(held) && headendsMatch(af, held, want[af]) {
			p.recordFamily(af, held)
			continue
		}
		if err == nil {
			var res ApplyResult
			res, err = p.writeFamilyLocked(af, desiredHeadends(want[af]), -1)
			removed += res.Pruned
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// The successor's first apply still reads the maps in full.
	p.headend.ForgetApplied(p.owner)
	p.retirePathsLocked()
	return removed, firstErr
}

// recordedHeadends is every headend the store's groups record, by family.
func recordedHeadends(s *groupStore) map[AddressFamily]map[headendOutput]bpf.HeadendEntry {
	return recordedHeadendsOf(s.groups, nil)
}

// recordedHeadendsOf is every headend the given groups record (all of them
// with a nil keys), by family.
func recordedHeadendsOf(groups map[string]*outputGroup, keys map[string]bool) map[AddressFamily]map[headendOutput]bpf.HeadendEntry {
	out := map[AddressFamily]map[headendOutput]bpf.HeadendEntry{AFv4: {}, AFv6: {}}
	for key, g := range groups {
		if keys != nil && !keys[key] {
			continue
		}
		for o, e := range g.headends {
			out[o.af][o] = e
		}
	}
	return out
}

// headendsMatch reports whether held is exactly want.
func headendsMatch(af AddressFamily, held []HeadendDesired, want map[headendOutput]bpf.HeadendEntry) bool {
	if len(held) != len(want) {
		return false
	}
	for _, e := range held {
		id, err := headend.Key(af, e)
		w, ok := want[headendOutput{af: af, id: id}]
		if err != nil || !ok || e.Entry == nil || *e.Entry != w {
			return false
		}
	}
	return true
}

func desiredHeadends(set map[headendOutput]bpf.HeadendEntry) []HeadendDesired {
	out := make([]HeadendDesired, 0, len(set))
	for o, e := range set {
		out = append(out, o.desired(&e))
	}
	return out
}

// retire fences saved callbacks and transactions before the owner is handed off.
// Flush remains available so failed cleanup can be retried. Whoever retires
// the ops takes the owner over, so a dead plugin's own cleanup ends here.
func (p *PluginOps) retire() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gen.dead() {
		// What a stopped plugin or a failed unregistration left was to be
		// removed: a successor keeps none of it.
		p.handoffUnclean = true
	}
	// Interrupting a recoverable restart prevents group inheritance, but
	// the trap alone does not revoke standing sets. A completed death
	// cleanup stays complete. Unregister has a record with the manager.
	if p.strictInputs && !p.gen.dead() {
		switch {
		case p.trapPending:
			p.cleanup = max(p.cleanup, cleanupSpare)
		case p.handoffUnclean:
			p.cleanup = cleanupFull
		}
	}
	// A loss may still be waiting for the sweeper that teardown stopped.
	if p.gen.removesOwnerState() && p.cleanup == cleanupFull {
		p.invalidatePublications(false)
	}
	p.saveRetiredSetsLocked()
	p.fenceLocked()
	if p.leases != nil {
		p.leases.Unwatch(&p.rowReleases, &p.releases)
	}
	p.moveLocked(genRetired)
}

// removalFailed records an unregistration whose removal failed.
func (p *PluginOps) removalFailed() {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.moveLocked(genRemovalFailed)
}

// fenceLocked drops what the plugin declared and has not applied, for a
// move into a fenced state. The caller holds applyMu and p.mu.
func (p *PluginOps) fenceLocked() {
	if p.gen.followsBindings() {
		p.stopWatchingLocked()
	}
	p.inputEpoch++
	p.inputReady = false
	p.inputReplaying = false
	p.published = false

	p.open = make(map[uint64]*applyTxn)
	p.staged = nil
	p.pending = nil
	// The group declarations stay for the output state, but are never
	// applied (groupsLiveLocked): a successor's replay restates them.
}

// With a snapshot, also drop bare owner records so the retained entries
// can be adopted as groups. AdoptHeld independently checks the maps and
// leases under the reconciler's owner lock.
func (p *PluginOps) pruneOutOfScopeHeadendsLocked(snapshot *[2][]HeadendDesired) (int, error) {
	if err := p.recoverPathsLocked(); err != nil {
		return 0, err
	}
	var (
		removed  int
		firstErr error
	)
	// keep is read from the maps, so it is applied against the maps too: a
	// diff against the reconciler's record would leave an out-of-scope entry
	// the record does not know about.
	p.headend.ForgetApplied(p.owner)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		held, err := p.headend.OwnedEntries(p.owner, af)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		keep := make([]HeadendDesired, 0, len(held))
		for _, e := range held {
			if e.Entry == nil {
				continue
			}
			name, named := heldVRFName(p.vrfs, e.VRF)
			if named && p.mayKeepHeadend(e, af, name) {
				keep = append(keep, e)
			}
		}
		reserved := len(held)
		if snapshot != nil {
			snapshot[af] = keep
		}
		if snapshot != nil && p.strictInputs {
			reserved, err = p.headend.OwnedCount(p.owner, af)
			if err != nil {
				return removed, err
			}
		}
		if len(keep) == reserved && len(keep) == len(held) {
			p.recordFamily(af, held)
			continue
		}
		res, err := p.writeFamilyLocked(af, keep, -1)
		removed += res.Pruned
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	p.retirePathsLocked()
	return removed, firstErr
}

func (p *PluginOps) pruneOutOfScopeLocalSIDsLocked(ctx context.Context) (int, bool, error) {
	if p.localSIDs == nil {
		return 0, false, nil
	}
	allowed := func(s LocalSID) bool { return p.caps.Has(wasm.CapLocalSID) && p.guard.checkLocalSID(s) == nil }
	held := p.localSIDs.LiveSIDs(p.owner)
	keep := make([]LocalSID, 0, len(held))
	for _, s := range held {
		if allowed(s) {
			keep = append(keep, s)
		}
	}
	// A draining SID out of scope goes too, with the routes naming it,
	// whether or not any current SID does.
	drop := make(map[netip.Addr]struct{})
	for sid, s := range p.localSIDs.drainingDeclarations(p.owner) {
		if !allowed(s) {
			drop[sid] = struct{}{}
		}
	}
	if len(keep) == len(held) && len(drop) == 0 {
		return 0, false, nil
	}
	// No route is withdrawn while the inventory may be past memory.
	if err := p.localSIDs.CatchUp(); err != nil {
		return 0, true, err
	}
	removed, allowedRoute, err := p.withdrawSIDReferencesLocked(ctx, keep, drop, checkLiveScope)
	if err != nil {
		return removed, true, err
	}
	p.filterRoutesLocked(allowedRoute)
	res, err := p.localSIDs.PruneExcept(p.owner, keep)
	removed += res.Pruned
	if err != nil {
		return removed, false, err
	}
	drained, err := p.localSIDs.pruneDraining(p.owner, drop)
	return removed + drained, false, err
}

// pruneFlushesOwner reports whether PruneOutOfScope removes all of the
// owner's state (Flush): a plugin with an input policy and no persistent
// local SIDs to keep.
func (p *PluginOps) pruneFlushesOwner() bool {
	return p.strictInputs && (p.localSIDs == nil || p.localSIDs.inventory == nil)
}

// PruneOutOfScope removes state this owner's capabilities or scope no longer
// cover, and reports how much it removed. Revoking a capability must retract its
// state here: the replacement guest cannot declare even an empty set of that kind.
//
// Narrowing a scope also needs host intervention. The apply path refuses a
// declaration naming anything outside the scope, and refuses it whole -- so
// a plugin that goes on declaring
// what it declared before the change never reconciles, and what it wrote
// under the wider scope stays installed. Withdrawing that here is what
// makes the narrowing mean something immediately, rather than at the mercy
// of a plugin that may never be updated.
//
// It is expressed as a reconcile of the subset that is still allowed,
// because that is the operation the sets already implement: what is not
// declared is pruned.
func (p *PluginOps) PruneOutOfScope(ctx context.Context) (int, error) {
	return p.pruneOutOfScope(ctx, false, nil)
}

func (p *PluginOps) pruneOutOfScope(ctx context.Context, restore bool, w *worker) (int, error) {
	if p.strictInputs {
		if !p.pruneFlushesOwner() {
			return p.pruneStrictPreservingPersistentLocalSIDs(ctx)
		}
		if err := p.flush(cleanupSpare, false); err != nil {
			return 0, err
		}
		return 0, nil
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	// Even a failed prune persists the narrower registration. A later
	// widening must not revive routes this registration disallowed.
	defer p.restrictOwnerRoutesLocked()

	// Service entries that cannot be removed do not keep the headends
	// forwarding: both are removed, and the first failure is returned.
	servicesErr := p.flushServicesLocked()
	var snapshot *[2][]HeadendDesired
	if restore || p.headendHolds[p.owner] != nil {
		snapshot = new([2][]HeadendDesired)
	}
	removed, firstErr := p.pruneOutOfScopeHeadendsLocked(snapshot)
	if firstErr == nil && snapshot != nil {
		firstErr = p.restoreHeadendsLocked(*snapshot, w)
	} else {
		p.rebuildPaths()
	}
	if servicesErr != nil {
		firstErr = servicesErr
	}

	sidRemoved, abort, err := p.pruneOutOfScopeLocalSIDsLocked(ctx)
	removed += sidRemoved
	if err != nil && firstErr == nil {
		firstErr = err
	}
	if abort {
		return removed, firstErr
	}

	if pruned, err := p.reconcileAdvertisedLocked(ctx, checkLiveScope); err != nil {
		if firstErr == nil {
			firstErr = err
		}
	} else {
		removed += pruned
	}
	return removed, firstErr
}

// pruneStrictPreservingPersistentLocalSIDs flushes advertisements, services
// and headends for a plugin with an input policy that starts over what an
// earlier run of the daemon left and does not take the headends over
// (adoptRestored), while pruning only out-of-scope persistent local SIDs.
// In-scope ones stay installed so the plugin can adopt them in place or hand
// them over make-before-break without blackholing traffic from peers that
// have not yet converged.
func (p *PluginOps) pruneStrictPreservingPersistentLocalSIDs(ctx context.Context) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.discardForwardingLocked()
	p.mu.Lock()
	p.clearGroupsLocked()
	p.mu.Unlock()
	if err := p.localSIDs.CatchUp(); err != nil {
		return 0, err
	}
	if err := p.withdrawAllLocked(ctx); err != nil {
		return 0, err
	}
	firstErr := p.flushServicesLocked()
	p.headend.ForgetApplied(p.owner)
	p.groups.reset()
	defer p.rebuildPaths()
	removed, err := p.pruneFamiliesLocked()
	firstErr = errors.Join(firstErr, err)
	p.retirePathsLocked()
	if firstErr == nil {
		sidRemoved, _, err := p.pruneOutOfScopeLocalSIDsLocked(ctx)
		removed += sidRemoved
		if err != nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		if err := p.localSIDs.SweepLeftovers(p.owner); err != nil {
			firstErr = err
		}
	}
	if p.leases != nil && firstErr == nil {
		p.leases.ReleaseOwner(p.owner)
	}
	if firstErr == nil {
		p.localSIDs.MarkAwaitingRedeclare(p.owner, time.Time{})
		p.mu.Lock()
		p.endGroupStateLocked()
		if !p.takeoverKeepsEVPN {
			// Otherwise graceful restart's decision is still to come
			// (Manager.RestartDecided), and the kept EVPN entries wait
			// for it.
			p.decideRestoredLocked(time.Now())
		}
		p.mu.Unlock()
		if p.hasUnadoptedSIDs() && p.groups.sources != nil {
			p.groups.sources.wake()
		}
	}
	return removed, firstErr
}

func (p *PluginOps) retainedAddressesLocked(desired []LocalSID) (map[netip.Addr]struct{}, error) {
	if _, _, err := p.localSIDs.prepareDesired(p.owner, desired, p.quotas.MaxLocalSIDs); err != nil {
		return nil, err
	}
	return p.localSIDs.unchangedAddresses(p.owner, desired)
}

// Return the filter to apply to the declaration once the release is
// confirmed. Actions after the withdrawal can still fail. Revoking scope
// is final as soon as the withdrawal succeeds. The caller holds applyMu.
func (p *PluginOps) withdrawSIDReferencesLocked(ctx context.Context, desired []LocalSID, drop map[netip.Addr]struct{}, mode routeCheck) (int, func(AdvertisedRoute) bool, error) {
	addresses, err := p.retainedAddressesLocked(desired)
	if err != nil {
		return 0, nil, err
	}
	for sid := range drop {
		delete(addresses, sid)
	}
	leaves := func(sid netip.Addr) bool {
		_, kept := addresses[sid]
		return !kept
	}
	removed, err := p.withdrawSIDsLocked(ctx, leaves, mode)
	if err != nil {
		return removed, nil, err
	}
	if err := p.removeSIDHeadendsLocked(func(got AllocatedSID) bool { return leaves(got.SID) }); err != nil {
		return removed, nil, fmt.Errorf("%w: %w", errSIDHeadends, err)
	}
	before := p.sidSnapshot()
	return removed, func(r AdvertisedRoute) bool {
		// A previously unallocated address may be supplied by this apply.
		return !before.allows(r) || !deferPath(r, addresses)
	}, nil
}

func (p *PluginOps) withdrawAddressesLocked(ctx context.Context, drop map[netip.Addr]struct{}) error {
	if len(drop) == 0 {
		return nil
	}
	leaves := func(sid netip.Addr) bool { _, gone := drop[sid]; return gone }
	if _, err := p.withdrawSIDsLocked(ctx, leaves, sidChange); err != nil {
		return err
	}
	p.filterRoutesLocked(func(r AdvertisedRoute) bool {
		sid, err := netip.ParseAddr(r.SRv6SID)
		return err != nil || !leaves(sid)
	})
	return nil
}

// Check every live reference, including a previous value left by a
// failed update. A departing address cannot wait for the worker.
func (p *PluginOps) withdrawSIDsLocked(ctx context.Context, drop func(netip.Addr) bool, mode routeCheck) (int, error) {
	if p.advertise == nil {
		return 0, nil
	}
	var keys []string
	for _, r := range p.advertise.routes(p.owner) {
		if sid, err := netip.ParseAddr(r.SRv6SID); err == nil && drop(sid) {
			keys = append(keys, r.key())
		}
	}
	n, _, err := p.withdrawRoutesLocked(ctx, keys, mode)
	if n > 0 {
		p.edits.retry(1)
	}
	return n, err
}

func (p *PluginOps) bindingEditWaitsLocked() bool {
	return p.strictInputs && !p.inputReady &&
		(p.inputFault != "" || p.cleanup != cleanupNone)
}

// ReconcileAdvertised re-derives what this plugin originates and applies
// the result, reporting how many routes it withdrew.
//
// A VPN route's route distinguisher, its route targets and the cap it is
// measured against all come from the binding of the VRF it names, and a
// binding is a thing an operator edits while plugins are running. Nothing
// re-reads it on its own: the values were stamped when the declaration was
// applied, so an export RT changed afterwards would leave the plugin's
// paths on the wire carrying the old one until the plugin next happened to
// redeclare -- which an event-driven plugin may not do for a long time,
// and a quiet one may never do.
//
// It is called when a binding changes, so the derived values follow the
// operator's edit rather than the plugin's schedule.
//
// The last accepted declaration follows binding changes even during replay.
func (p *PluginOps) ReconcileAdvertised(ctx context.Context, vrfs ...string) (int, error) {
	p.mu.Lock()
	if !p.gen.fenced() {
		p.edits.mark(vrfs)
	}
	p.mu.Unlock()
	return p.reconcileRouteEdits(ctx)
}

func (p *PluginOps) reconcileRouteEdits(ctx context.Context) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	follows := p.gen.followsBindings() && !p.bindingEditWaitsLocked()
	p.mu.Unlock()
	if !follows || !p.edits.pending() {
		return 0, nil
	}
	full := p.edits.next.Swap(0) == -2
	if full {
		return p.reconcileAdvertisedLocked(ctx, refreshHost)
	}
	return p.reconcileBindingAdvertisedLocked(ctx)
}

type routeCheck uint8

const (
	standingRoutes routeCheck = iota
	checkLiveScope
	sidChange
	refreshHost
	retryOwner
	applyComposition
)

// declaredLiveLocked is the live routes the held declaration names. A check
// of the live routes only takes routes away: one the declaration no longer
// names, left on the wire by a withdrawal that failed, goes rather than
// being re-derived, say under a VRF's new RD, and withdrawn afterwards.
// It is one pass over the declaration, for a scope change, a replacement or
// a SID drain. Called with applyMu held.
func (p *PluginOps) declaredLiveLocked(live []AdvertisedRoute) []AdvertisedRoute {
	ids := make(map[string]struct{}, len(p.advertiseDecl))
	for _, r := range p.advertiseDecl {
		ids[r.id()] = struct{}{}
	}
	return slices.DeleteFunc(slices.Clone(live), func(r AdvertisedRoute) bool {
		_, named := ids[r.id()]
		return !named
	})
}

// noteSIDsBoundLocked records the routes on the wire as advertised with
// their SID (advertisedSIDOnce). Called with applyMu held.
func (p *PluginOps) noteSIDsBoundLocked(live []AdvertisedRoute) {
	if p.advertiseSIDBound == nil {
		p.advertiseSIDBound = make(map[string]struct{}, len(live))
	}
	for _, r := range live {
		if r.SRv6SID != "" {
			p.advertiseSIDBound[unownedKey(r)] = struct{}{}
		}
	}
}

// Resolve the whole declaration. Only an actual loss of permission
// removes a route. During a scope check the input is the old live values,
// which can differ from the declaration that will be checked separately.
func (p *PluginOps) resolveDeclaredLocked(declared []AdvertisedRoute, owned sidLayouts, held []AdvertisedRoute, mode routeCheck, problems issues) ([]AdvertisedRoute, []AdvertisedRoute, []error, []error) {
	var capped []AdvertisedRoute
	keep := make([]AdvertisedRoute, 0, len(declared))
	denied := make(map[string]struct{})
	p.noteSIDsBoundLocked(held)
	var waits, errs []error
	for i, r := range declared {
		resolved, state, err := p.routeEligibilityLocked(r, owned, p.advertiseGuard, p.composed)
		declared[i].locatorGrant = resolved.locatorGrant
		switch state {
		case routeDenied:
			if mode != checkLiveScope {
				denied[unownedKey(r)] = struct{}{}
			}
			continue
		case routeWaiting, bindingWaiting:
			if problems != nil {
				problems[routeItem(r, p.composed)] = waitReason(state, err)
			}
			if len(waits) < maxWaitReasons {
				waits = append(waits, err)
			}
			continue
		}
		// Match the canonical keys in the ledger. A binding that makes
		// a route unencodable cannot take a shared key from another VRF.
		resolved, err = p.advertise.canonicalize(resolved)
		if err == nil {
			_, err = normalizeAdvertised(resolved)
		}
		if err != nil {
			if problems != nil {
				problems[routeItem(r, p.composed)] = v1.PluginItemStatus_REASON_ENCODING
			}
			errs = append(errs, err)
			continue
		}
		keep = append(keep, resolved)
	}
	// The cap is the binding's, so a binding that lowered it makes the set
	// the plugin already holds too large. Refusing here would leave every
	// route in place, which is the opposite of what the operator asked
	// for, so the set is trimmed to the cap instead and what that drops is
	// withdrawn. A declaration over the cap is refused when it is made
	// (checkAdvertiseDeclLocked), which is where the plugin learns.
	keep, capped = p.guard.trimToVRFCaps(keep)

	if len(denied) > 0 {
		p.filterRoutesLocked(func(r AdvertisedRoute) bool {
			_, gone := denied[unownedKey(r)]
			return !gone
		})
	}
	return keep, capped, waits, errs
}

// maxWaitReasons bounds the reasons a re-derivation keeps for the routes
// that wait, which a commit returns to the plugin.
const maxWaitReasons = 8

// joinBounded joins the first maxWaitReasons of errs and counts the rest, so
// a commit's error and the log lines that quote it stay the same size however
// many routes fail.
func joinBounded(errs []error) error {
	var kept []error
	for _, err := range errs {
		if err != nil {
			kept = append(kept, err)
		}
	}
	if len(kept) <= maxWaitReasons {
		return errors.Join(kept...)
	}
	return errors.Join(append(kept[:maxWaitReasons:maxWaitReasons], fmt.Errorf("and %d more", len(kept)-maxWaitReasons))...)
}

func (p *PluginOps) advertisedSIDOnce(r AdvertisedRoute) bool {
	_, bound := p.advertiseSIDBound[unownedKey(r)]
	return bound
}

// withdrawnPrefixes counts what the plugin no longer originates at all, by
// NLRI regardless of RD: a route that only moved RD is advertised again and
// does not count, so this is the held NLRIs absent from keep, not what the
// first phase withdrew, which would count every move twice.
func withdrawnPrefixes(held, keep []AdvertisedRoute) int {
	kept := make(map[string]struct{}, len(keep))
	for _, r := range keep {
		kept[r.Family.String()+"\x1f"+r.Prefix] = struct{}{}
	}
	pruned := 0
	for _, r := range held {
		if _, ok := kept[r.Family.String()+"\x1f"+r.Prefix]; !ok {
			pruned++
		}
	}
	return pruned
}

// errInputLostDuringMove: the plugin's input was lost, so its routes are not
// advertised under the new values; the input's cleanup withdraws them.
var errInputLostDuringMove = errors.New("advertise: the plugin's input was lost while its routes were re-derived")

// inputLost reports whether the input of a plugin with an input policy
// failed. It takes p.mu.
func (p *PluginOps) inputLost() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.strictInputs && p.inputFault != ""
}

// onePerKey keeps one route per advertisement key: the one of the VRF whose
// route is live (held) under it, or with none of the candidates live -- as
// after a rebuild withdrew every route, or when the VRF live under it lost
// its route -- the one of the VRF whose name sorts first, so the choice does
// not depend on the order of the declaration. Two VRFs an operator gave one
// RD resolve a prefix both declare to one key, and Apply refuses such a set
// whole, which would keep every route an edit withdraws on the wire too. It
// runs after the caps, so a route its VRF's cap drops does not displace one
// another VRF keeps.
func onePerKey(keep, held []AdvertisedRoute) []AdvertisedRoute {
	liveVRF := make(map[string]string, len(held))
	for _, r := range held {
		liveVRF[r.key()] = r.VRF
	}
	at := make(map[string]int, len(keep))
	out := keep[:0:0]
	for _, r := range keep {
		k := r.key()
		i, dup := at[k]
		if !dup {
			at[k] = len(out)
			out = append(out, r)
			continue
		}
		live, isLive := liveVRF[k]
		if prefersRoute(r, out[i], live, isLive) {
			out[i] = r
		}
	}
	return out
}

// prefersRoute reports whether r, rather than cur, is the route of their key
// (onePerKey): the one of the VRF live under it, or with neither live, the
// one of the VRF whose name sorts first.
func prefersRoute(r, cur AdvertisedRoute, live string, isLive bool) bool {
	switch {
	case isLive && cur.VRF == live:
		return false
	case isLive && r.VRF == live:
		return true
	}
	return r.VRF < cur.VRF
}

// Flush removes every entry this plugin owns and releases its leases. It
// is what unregistering runs, and it is deliberately not what a trap runs:
// a plugin that dies is restarted and re-declares, so flushing there would
// blackhole traffic for the length of a restart.
func (p *PluginOps) Flush() error { return p.flush(cleanupFull, true) }
func (p *PluginOps) flush(debt cleanupDebt, explicit bool) error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	defer p.rebuildPaths()
	delete(p.headendHolds, p.owner)
	p.discardForwardingLocked()
	p.keptRoutes, p.keptServices = nil, nil
	// Nothing declared before the flush may come back after it.
	p.mu.Lock()
	debt = max(debt, p.cleanup)
	if p.gen == genHandingOver { // unregister already owns the detached debt
		p.cleanup = debt
	}
	p.clearGroupsLocked()
	p.mu.Unlock()
	if debt == cleanupFull {
		p.invalidatePublications(false)
	}
	var firstErr error
	if p.localSIDs != nil {
		// No route is withdrawn while the local SID inventory may be past
		// memory: the removals after the withdrawal would refuse anyway.
		if err := p.localSIDs.CatchUp(); err != nil {
			return err
		}
	}
	// Withdraw before removing the data plane behind it: a route left
	// advertised for state that is gone is a blackhole its peers keep
	// sending into.
	if err := p.withdrawAllLocked(context.Background()); err != nil {
		return err
	}
	// Service entries that cannot be removed do not keep the headends
	// forwarding: the headends are removed even so.
	if debt == cleanupFull {
		if err := p.flushPoliciesLocked(); err != nil {
			return err
		}
	}
	firstErr = p.flushServicesLocked()
	// A failed edit may have kept old groups for replay. No replay
	// follows a flush, so release that protection before the sweeps.
	p.groups.reset()
	p.usage.waiting = [2]*applyTxn{}
	_, err := p.pruneFamiliesLocked()
	// An automatic takeover leaves retirement to the successor's worker.
	if explicit && p.pathRetry.Load() != 0 {
		p.pathRetry.Store(1)
	}
	if retirement := p.sweepPathsLocked(); explicit {
		err = errors.Join(err, retirement)
	}
	firstErr = errors.Join(firstErr, err)
	// Local SIDs last, and only once everything before them was removed,
	// as the death's and the input's cleanups release them.
	if p.localSIDs != nil && firstErr == nil {
		if err := p.localSIDs.ReleaseOwner(p.owner); err != nil {
			firstErr = err
		}
	}
	if firstErr == nil && debt == cleanupFull {
		firstErr = p.flushMapsLocked()
	}
	if p.leases != nil {
		if firstErr != nil {
			// Something is still installed. The steps above each keep the
			// lease on whatever they could not remove, and releasing the
			// owner wholesale here would undo exactly that: a route still
			// advertised, or an entry still in the map, would be left with
			// no lease, and the next plugin to declare that key would take
			// it and overwrite state that is still live.
			return firstErr
		}
		p.leases.ReleaseOwner(p.owner)
	}
	if firstErr == nil {
		// Only now is nothing left that the groups states describe; a
		// failed flush keeps them, as what they describe may still be
		// installed. Nor is an input cleanup owed any more: an
		// unregistration whose store removal fails after this keeps the
		// plugin without showing a cleanup pending.
		p.mu.Lock()
		p.endGroupStateLocked()
		if p.cleanup <= debt {
			p.cleanup, p.removeAllGroups = cleanupNone, false
		}
		p.mu.Unlock()
	}
	return firstErr
}
