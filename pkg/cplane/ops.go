package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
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
	services                         *compositionMaps
	policy                           *inputPolicy
	resolveMUPInstance               func(string) (uint32, error)
	vrfs                             vrf.Directory
	desiredRevision, appliedRevision uint64
	outputFailure                    string
	compositionHash                  [32]byte
	compositionValid                 bool
	// advertisedIndependently is true when the owner's current live routes in
	// p.advertise were installed by PLUGIN_APPLY_KIND_ADVERTISE rather than
	// PLUGIN_APPLY_KIND_COMPOSITION. Guarded by applyMu.
	advertisedIndependently bool
	// advertiseDecl is the ADVERTISE declaration the owner's routes came
	// from, as the scope check resolved it, and advertiseDeclHeld whether
	// there is one. A binding edit re-derives from it rather than from the
	// live routes, so a route an unbind or a failed RD move withdrew comes
	// back once the binding allows it again. Guarded by applyMu.
	advertiseDecl     []AdvertisedRoute
	advertiseDeclHeld bool
	// advertiseDeclSeq is the commit sequence (applyTxn.seq) of the
	// declaration advertiseDecl came from; 0 when it was taken from the
	// live routes. Guarded by applyMu.
	advertiseDeclSeq uint64
	// advertiseReconcileOwed: a binding edit's re-derivation of the
	// ADVERTISE routes failed, and RetryPending runs it again. Guarded by
	// mu.
	advertiseReconcileOwed     bool
	lastDesired                map[v1.PluginApplyKind]uint64
	latestComposition          *applyTxn
	strictInputs               bool
	inputReady, inputReplaying bool
	inputFault                 string
	inputCleanupPending        bool
	// inputCleanupStrict: the owed cleanup removes every headend, not only
	// outputs without a source.
	inputCleanupStrict bool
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
	handoffUndelivered bool
	handoffDecided     bool
	handoffKept        bool
	// bindingReconcileOwed: a binding edit arrived while the generation
	// took over or was handed over to; the handover\'s end applies it.
	bindingReconcileOwed bool
	inputRecoveryReplay  bool
	inputEpoch           uint64
	owner                bpf.OwnerTag
	headend              *headend.Reconciler
	caps                 wasm.Capabilities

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
	// and SID structure; liveSIDs is the set the last applied declaration
	// resolved to. noticeOwed is set when a live allocation is in neither,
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
	// commits numbers transactions in commit order, and lastApplied is the
	// highest number reconciled for each kind. Together they stop an older
	// declaration from overwriting a newer one -- which a retry, or a
	// staged declaration draining alongside a live commit, would otherwise
	// do.
	commits     uint64
	lastApplied map[v1.PluginApplyKind]uint64
	// reportedPending remembers which kinds have already been reported as
	// stuck, so the log says it once instead of every retry.
	reportedPending map[v1.PluginApplyKind]struct{}
}

// applyTxn is one open desired-set declaration.
type applyTxn struct {
	composition *v1.PluginApplyChunk
	inputEpoch  uint64
	kind        v1.PluginApplyKind
	// seq is this transaction's position in commit order, stamped at
	// commit. A declaration is a statement about a whole set, so applying
	// an older one after a newer one of the same kind puts back a set the
	// plugin has already replaced -- which is what a retry, or a staged
	// declaration draining alongside a live commit, would otherwise do.
	seq uint64
	// bytes is what this transaction is holding, so the cap is on the
	// memory rather than only on the number of things in it.
	bytes int
	// entries carry the VRF name each declares; it is resolved to an id
	// when the set is applied, as locators are.
	entries              []declaredHeadend
	routes               []AdvertisedRoute
	sids                 []LocalSID
	groups               []*v1.PluginGroupReplace
	oversized            []oversizedGroup
	oversizedSourceBytes int
	// complete is a GROUPS transaction's statement that the plugin has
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
		gen:      gen,
		owner:    cfg.Owner,
		services: cfg.Services, policy: cfg.Policy, resolveMUPInstance: cfg.ResolveMUPInstance,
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
	p.open[gen] = &applyTxn{kind: applyKind, inputEpoch: p.inputEpoch}
	return gen, nil
}

func (p *PluginOps) validateApplyKind(applyKind v1.PluginApplyKind, raw uint32) error {
	// The kind is checked against the granted capabilities here because
	// one apply_begin serves them all: a plugin granted only advertise
	// would otherwise open a headend transaction through the same door.
	if p.strictInputs &&
		applyKind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION &&
		applyKind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID &&
		applyKind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS &&
		applyKind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
		return fmt.Errorf("context input requires composition output")
	}
	switch applyKind {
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
		prefix, entry, err := DecodeHeadendEntry(e, af, src)
		if err != nil {
			return nil, fmt.Errorf("apply put: %w", err)
		}
		entries = append(entries, declaredHeadend{
			HeadendDesired: HeadendDesired{TriggerPrefix: prefix, Entry: entry},
			VRFName:        e.GetVrf(),
		})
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
		p.refuseGroupsOf(generation, err.Error())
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
	declared := len(msg.GetHeadendEntries()) + len(msg.GetAdvertisedRoutes()) + len(msg.GetLocalSids()) + compositionCount(&msg) + groupsCount(msg.GetGroupReplaces())
	held := groupsCount(txn.groups)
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
	staged := p.staged
	p.staged = nil
	p.mu.Unlock()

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
	for _, txn := range staged {
		if err := p.applySuperseding(txn); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			p.holdForRetry(txn)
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

// holdForRetry keeps one failed declaration, replacing any older one of
// the same kind.
func (p *PluginOps) holdForRetry(txn *applyTxn) {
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
	p.pending[txn.kind] = txn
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
	p.mu.Lock()
	if p.gen.fenced() {
		p.mu.Unlock()
		// A dead plugin's worker keeps running for this: its timer is
		// what retries the removal of the state the plugin left.
		_ = p.cleanupDead()
		return
	}
	if p.strictInputs && !p.inputReady {
		owed := p.inputCleanupPending
		p.mu.Unlock()
		// Only a cleanup owed or failed runs again. One that succeeded
		// removed what the failure left, and nothing is written while the
		// input is not ready: running it again before every batch would
		// read both headend maps under the apply lock all plugins share.
		if owed {
			p.retryInputCleanup()
		}
		// A plugin whose routes come from ADVERTISE alone re-derives
		// them during a replay too (bindingEditWaitsLocked).
		p.retryAdvertiseReconcile()
		return
	}
	p.mu.Unlock()
	p.mu.Lock()
	if !p.published {
		p.mu.Unlock()
		// A generation that stopped and keeps its state follows binding
		// edits unpublished.
		p.retryRebuildWithdraw()
		p.retryAdvertiseReconcile()
		return
	}
	pending := p.pending
	p.pending = nil
	p.mu.Unlock()
	for _, txn := range pending {
		if err := p.applyTransaction(txn); err != nil {
			p.holdForRetry(txn)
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
	p.retryRebuildWithdraw()
	p.retryAdvertiseReconcile()
	p.retryPendingGroups(nil)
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
	// A fenced generation owes them to its successor, if any
	// (inheritAdvertiseDecl), not to its own worker.
	if p.advertiseReconcileOwed && !p.gen.fenced() {
		n++
	}
	if !p.gen.fenced() && p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION] == nil && p.withdrawalOwed() {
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
	if err := p.applySupersedingPausing(txn, pause); err != nil {
		if p.strictInputs && !errors.Is(err, errBudgetEnded) {
			p.holdForRetry(txn)
		}
		return err
	}
	return nil
}

// errBudgetEnded: the budget of the call committing ended while the commit
// waited for applyMu, so it applied nothing (lockApply).
var errBudgetEnded = errors.New("apply commit: the call ran out of its budget while it waited to apply")

func (p *PluginOps) isStaleCompositionLocked(txn *applyTxn) bool {
	return txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION &&
		(txn.composition == nil || txn.composition.DesiredRevision == 0 || txn.composition.DesiredRevision < p.desiredRevision)
}

func (p *PluginOps) recordCommitLocked(txn *applyTxn) bool {
	// Numbered in commit order, which is the order the plugin meant.
	// Everything downstream -- staged drains, retries -- compares this
	// rather than trusting the order it happens to run in.
	p.commits++
	txn.seq = p.commits
	if p.strictInputs {
		if p.lastDesired == nil {
			p.lastDesired = map[v1.PluginApplyKind]uint64{}
		}
		p.lastDesired[txn.kind] = txn.seq
		delete(p.pending, txn.kind)
		if txn.composition != nil {
			p.desiredRevision = txn.composition.DesiredRevision
			p.latestComposition = txn
		}
	}
	published := p.published && (!p.strictInputs || p.inputReady)
	if !published {
		p.stageCommitLocked(txn)
	}
	return published
}

func (p *PluginOps) stageCommitLocked(txn *applyTxn) {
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

// lockApply takes applyMu. Held, it is the work of another plugin or of the
// host, which pause, when not nil, leaves out of the budget of the call
// waiting for it. It reports false, with applyMu not held, when that
// budget ended by the time applyMu was free.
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
	if !resume() {
		p.applyMu.Unlock()
		return false
	}
	return true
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
	return p.applySupersedingPausing(txn, nil)
}

// applySupersedingPausing is applySuperseding for a live commit; pause is
// lockApply's.
func (p *PluginOps) applySupersedingPausing(txn *applyTxn, pause func() func() bool) error {
	if !p.lockApply(pause) {
		return errBudgetEnded
	}
	defer p.applyMu.Unlock()
	if err := p.applyTransactionLocked(txn); err != nil {
		return err
	}
	p.dropPending(txn.kind, txn.seq)
	return nil
}

func (p *PluginOps) applyTransactionLocked(txn *applyTxn) error {
	// checkScope replaces routes with a freshly resolved slice. Keep the
	// guest's transaction (including each zero RD) intact for a retry.
	attempt := *txn
	txn = &attempt
	if p.isStale(txn) {
		// A newer declaration of this kind has already been applied, so
		// this one describes a set the plugin has moved on from.
		return nil
	}

	// The scope is checked here rather than where the chunk was decoded,
	// because part of what it is stated in terms of is registered over RPC
	// after the daemon starts. A restored plugin declaring before its
	// locator or its VRF binding exists fails, and this is the point the
	// retry machinery covers; failing at decode time would leave that
	// declaration with nothing to repair it.
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		return p.applyCompositionTxnLocked(txn)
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

func (p *PluginOps) applyCompositionTxnLocked(txn *applyTxn) error {
	// The composition is what is retried; a failed re-derivation of a later
	// declaration is retried on its own (advertiseReconcileOwed).
	_, err := p.applyCompositionTxnWithLocked(txn, p.advertiseDeclStateLocked())
	return err
}

// applyCompositionTxnWithLocked applies txn, with saved the ADVERTISE
// declaration held before anything was withdrawn. A composition applied
// after a later ADVERTISE declaration -- a retry, or a rebuild for a binding
// edit -- leaves its routes to that declaration, and the declaration's routes
// are advertised again whether or not the rest of it could be applied. It
// reports the failure of that re-derivation (restoreErr) apart from the
// composition's own.
func (p *PluginOps) applyCompositionTxnWithLocked(txn *applyTxn, saved advertiseDeclState) (restoreErr, err error) {
	superseded := saved.held && saved.seq > txn.seq
	err = p.applyComposition(txn, superseded)
	if headend.ChangedMaps(err) {
		p.groups.unsureCompositionSeq = txn.seq
	}
	if superseded {
		_, restoreErr = p.restoreNewerAdvertiseLocked(saved, txn.seq)
	}
	p.mu.Lock()
	if err != nil {
		p.outputFailure = err.Error()
	} else {
		p.outputFailure = ""
		p.appliedRevision = txn.composition.DesiredRevision
	}
	p.mu.Unlock()
	if err == nil {
		p.markRoutesReplayed()
		p.markApplied(txn)
	}
	return restoreErr, err
}

func (p *PluginOps) applyLocalSIDTxnLocked(txn *applyTxn) error {
	if _, err := p.withdrawSIDReferencesLocked(context.Background(), txn.sids); err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	allocated, res, err := p.localSIDs.Apply(p.owner, txn.sids, p.quotas.MaxLocalSIDs)
	if err != nil {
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
	p.markApplied(txn)
	return nil
}

func (p *PluginOps) applyAdvertiseTxnLocked(txn *applyTxn) error {
	res, err := p.advertise.Apply(context.Background(), p.owner, txn.routes, p.quotas.MaxAdvertisedRoutes)
	if err != nil {
		p.partlyAdvertisedLocked(txn, res, err)
		return fmt.Errorf("apply commit: %w", err)
	}
	p.holdAdvertiseDeclLocked(txn.routes, txn.seq)
	// The set replaced every route of the owner, so a withdrawal still owed
	// has nothing left to take.
	p.advertise.replacedAll(p.owner)
	p.logger.Info("plugin advertisement set applied",
		zap.Int("declared", len(txn.routes)),
		zap.Int("created", res.Created),
		zap.Int("updated", res.Updated),
		zap.Int("withdrawn", res.Pruned))
	p.advertisedIndependently = len(txn.routes) > 0
	p.keptRoutes = nil
	p.markRoutesReplayed()
	p.markApplied(txn)
	return nil
}

// partlyAdvertisedLocked records what a set of routes that failed with err
// left on the wire. The caller holds applyMu.
func (p *PluginOps) partlyAdvertisedLocked(txn *applyTxn, res ApplyResult, err error) {
	changed := res.Created > 0 || res.Updated > 0 || res.Pruned > 0
	var partly *partlyAdvertisedError
	partial := len(p.keptRoutes) != 0 && errors.As(err, &partly)
	if !changed && !partial {
		return
	}
	// A binding edit re-derives what is there now, not the declaration that
	// failed: the plugin was told it failed. A re-derivation still owed is
	// owed for what is there now.
	p.mu.Lock()
	owed := p.advertiseReconcileOwed
	p.mu.Unlock()
	if p.withdrawalOwed() {
		// What is left is owed withdrawing, not declared.
		p.forgetAdvertiseDeclLocked()
	} else {
		live := p.advertise.LiveRoutes(p.owner)
		if partial {
			live = p.confirmRoutesLocked(live, partly.desired)
		}
		p.holdAdvertiseDeclLocked(live, txn.seq)
		p.advertisedIndependently = len(live) > 0
	}
	p.setAdvertiseReconcileOwed(owed)
}

func (p *PluginOps) applyHeadendTxnLocked(txn *applyTxn) error {
	af := AFv4
	if txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	resolved, release, err := holdDeclared(p.vrfs, txn.entries)
	if err != nil {
		return fmt.Errorf("apply commit: %w", err)
	}
	res, err := p.headend.ApplySet(p.owner, af, resolved[0], p.quotas.MaxHeadendEntries)
	release()
	if err != nil {
		return fmt.Errorf("apply commit: %w", err)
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
		// Resolved in a copy first. A failure partway would otherwise
		// leave the transaction half derived, and the retry would apply a
		// set built from two different readings of the bindings.
		resolved := make([]AdvertisedRoute, 0, len(txn.routes))
		for _, r := range txn.routes {
			out, err := p.guard.resolveAdvertised(r)
			if err != nil {
				return fmt.Errorf("apply commit: %w", err)
			}
			// The guard held the SID inside a granted locator, but a locator
			// can also hold the built-in exporter's or an operator's service
			// SIDs. A plugin may advertise only a SID it was itself allocated,
			// so it cannot point a prefix at another party's SID that happens
			// to share its locator. Checked here, where the owner's live SID
			// set is known; a SID not yet allocated fails and the reconcile
			// retries once the local-SID declaration has been applied. The
			// behavior and SID Structure are checked and bound with it.
			out, err = p.bindOwnedAdvertisementSID(out, false)
			if err != nil {
				return fmt.Errorf("apply commit: %w", err)
			}
			resolved = append(resolved, out)
		}
		if err := p.guard.checkAdvertiseSet(resolved); err != nil {
			return fmt.Errorf("apply commit: %w", err)
		}
		txn.routes = resolved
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
		}
	}
	return nil
}

// bindOwnedAdvertisementSID enforces SID ownership and claimed behavior, then
// binds or checks the route's SID Structure against the local SID's installed
// layout. For high-level advertisements (rawPacket=false), an unset structure
// is derived from the owned local SID; for raw composition advertisements
// (rawPacket=true), a parameterized or NEXT local SID must carry its matching
// SID Structure explicitly so the wire matches what the guest serialized.
func (p *PluginOps) bindOwnedAdvertisementSID(r AdvertisedRoute, rawPacket bool) (AdvertisedRoute, error) {
	if err := p.checkOwnAdvertisement(r); err != nil {
		return r, err
	}
	if r.SRv6SID == "" || p.localSIDs == nil {
		return r, nil
	}
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil {
		return r, fmt.Errorf("advertise: %s %s SRv6 SID %q: %w", r.Family, r.Prefix, r.SRv6SID, err)
	}
	st, flavor, ok := p.localSIDs.sidLayout(p.owner, sid)
	if !ok || st.IsZero() {
		return r, nil
	}
	if flavor == CSIDFlavorNext {
		if !slices.Contains(p.behaviors, r.EndpointBehavior) || isStandardCSIDBehavior(r.EndpointBehavior) {
			return r, fmt.Errorf("advertise: NEXT local SID %s requires the plugin's own claimed behavior, got 0x%04X", sid, r.EndpointBehavior)
		}
		if rawPacket && r.SIDStructure.IsZero() {
			return r, fmt.Errorf("advertise: raw Prefix-SID for NEXT local SID %s must carry SID Structure", sid)
		}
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

// checkOwnAdvertisement refuses an advertisement naming what is not this
// plugin's: an SRv6 SID it was not allocated, or an endpoint behavior it
// did not claim. Every path that originates a plugin's route runs it.
func (p *PluginOps) checkOwnAdvertisement(r AdvertisedRoute) error {
	if err := p.sidIsOwned(r); err != nil {
		return err
	}
	return CheckAdvertisedBehavior(r, p.behaviors)
}

// sidIsOwned refuses a VPN advertisement whose SRv6 SID is not one this
// plugin was allocated. A route with no SID (an ipv6-unicast advertisement)
// carries none to check.
func (p *PluginOps) sidIsOwned(r AdvertisedRoute) error {
	if r.SRv6SID == "" {
		return nil
	}
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil {
		// resolveAdvertised already parsed it; a failure here is defensive.
		return fmt.Errorf("advertise: %s %s SRv6 SID %q: %w", r.Family, r.Prefix, r.SRv6SID, err)
	}
	if p.localSIDs == nil || !p.localSIDs.OwnsSID(p.owner, sid) {
		return fmt.Errorf("advertise: %s %s SRv6 SID %s is not one this plugin was allocated; "+
			"a plugin may advertise only its own SIDs, not another party's SID that shares its locator",
			r.Family, r.Prefix, r.SRv6SID)
	}
	return nil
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
	af := AFv4
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	// A source address the daemon would lend is not known here, so one is
	// supplied: the entry's own source is what is being checked, and a
	// declaration that names none is valid either way.
	lent := netip.MustParseAddr("fd00::1")
	for _, e := range msg.GetHeadendEntries() {
		if _, _, err := DecodeHeadendEntry(e, af, lent); err != nil {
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
	if err := ValidateChunk(kind, msg); err != nil {
		return err
	}
	af := AFv4
	if kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6 {
		af = AFv6
	}
	lent := netip.MustParseAddr("fd00::1")
	for _, e := range msg.GetHeadendEntries() {
		trigger, entry, err := DecodeHeadendEntry(e, af, lent)
		if err != nil {
			return err
		}
		if err := scope.CheckHeadendIn(af, e.GetVrf(), trigger, entry.Mode); err != nil {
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
	if (compositionCount(msg) > 0 || msg.DesiredRevision != 0) && kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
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
	return p.gen.fenced() || (p.strictInputs && (txn.inputEpoch != p.inputEpoch || !p.inputReady || txn.seq < p.lastDesired[txn.kind])) || (txn.seq != 0 && txn.seq < p.lastApplied[txn.kind]) ||
		p.supersededByComposition(txn)
}

// supersededByComposition reports whether txn is an ADVERTISE declaration
// committed before a composition that was applied or committed since: the
// composition is the newer statement of the routes, and a retry of txn would
// undo it, also over one that failed part way. The caller holds p.mu.
func (p *PluginOps) supersededByComposition(txn *applyTxn) bool {
	return txn.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE && txn.seq != 0 &&
		txn.seq < p.newestCompositionLocked()
}

// newestCompositionLocked is the commit sequence of the newest composition
// applied, or committed and still to be applied (latestComposition: a replay
// that began discarded the ones before it). The caller holds p.mu.
func (p *PluginOps) newestCompositionLocked() uint64 {
	seq := p.lastApplied[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION]
	if p.latestComposition != nil {
		seq = max(seq, p.latestComposition.seq)
	}
	return seq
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
	p.pending = nil
	p.resetLocalSIDNoticesLocked()
	p.published = false
	if p.strictInputs {
		p.latestComposition = nil
		if !p.inputCleanupPending {
			p.dropRecoveryRequestLocked()
		}
		p.desiredRevision = 0
		p.appliedRevision = 0
		p.outputFailure = ""
		p.compositionValid = false
		p.inputEpoch++
		p.inputReady = false
		p.inputReplaying = true
		p.inputFault = ""
		p.inputCleanedStrictly = false
		p.startGroupEpochLocked()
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
		p.outputFailure == "" && p.desiredRevision == p.appliedRevision && len(p.pending) == 0
}

// followedInputLocked reports whether what p installed rests on an input it
// followed to where it stopped: nothing of it failed, was lost or waits to be
// removed. What it was never handed is not counted. The caller holds applyMu
// and p.mu.
func (p *PluginOps) followedInputLocked() bool {
	return p.strictInputs && !p.handoffUnclean && !p.trapPending && p.inputFault == "" && !p.inputCleanupPending &&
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
			continue
		}
		if err == nil {
			var res ApplyResult
			res, err = p.headend.ApplySet(p.owner, af, desiredHeadends(want[af]), -1)
			removed += res.Pruned
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// The successor's first apply still reads the maps in full.
	p.headend.ForgetApplied(p.owner)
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
	p.fenceLocked()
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
	p.inputEpoch++
	p.inputReady = false
	p.inputReplaying = false
	p.published = false
	p.compositionValid = false
	p.latestComposition = nil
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
			if named && p.caps.Has(wasm.CapHeadend) && p.guard.checkHeadendIn(af, name, e.TriggerPrefix, e.Entry.Mode) == nil {
				keep = append(keep, e)
			}
		}
		reserved := len(held)
		if snapshot != nil {
			snapshot[af] = keep
			reserved, err = p.headend.OwnedCount(p.owner, af)
			if err != nil {
				return removed, err
			}
		}
		if len(keep) == reserved && len(keep) == len(held) {
			continue
		}
		res, err := p.headend.ApplySet(p.owner, af, keep, -1)
		removed += res.Pruned
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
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
	removed, err := p.withdrawSIDReferencesExceptLocked(ctx, keep, drop)
	if err != nil {
		return removed, true, err
	}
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
	if p.strictInputs {
		if !p.pruneFlushesOwner() {
			return p.pruneStrictPreservingPersistentLocalSIDs(ctx)
		}
		if err := p.Flush(); err != nil {
			return 0, err
		}
		return 0, nil
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	// Service entries that cannot be removed do not keep the headends
	// forwarding: both are removed, and the first failure is returned.
	servicesErr := p.flushServicesLocked()
	removed, firstErr := p.pruneOutOfScopeHeadendsLocked(nil)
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

	if pruned, err := p.reconcileAdvertisedLocked(ctx, reconcileMode{}); err != nil {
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
	p.compositionValid = false
	p.mu.Lock()
	p.clearGroupsLocked()
	p.mu.Unlock()
	if err := p.localSIDs.CatchUp(); err != nil {
		return 0, err
	}
	if p.advertise != nil {
		if err := p.withdrawAllLocked(ctx); err != nil {
			return 0, err
		}
	}
	var (
		removed  int
		firstErr = p.flushServicesLocked() // the headends go even so
	)
	p.headend.ForgetApplied(p.owner)
	for _, af := range []AddressFamily{AFv4, AFv6} {
		n, err := p.headend.PruneOwner(p.owner, af)
		removed += n
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Adoption may have built groups before it failed. The headends
	// are gone now, so pruning SIDs must not apply those groups again.
	p.groups.reset()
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

// withdrawSIDReferencesLocked retires references before an allocation or dispatch
// entry changes. It applies to live commits, publication retries and authorization
// pruning. A failed withdrawal leaves every SID intact. Called with applyMu held.
func (p *PluginOps) withdrawSIDReferencesLocked(ctx context.Context, desired []LocalSID) (int, error) {
	return p.withdrawSIDReferencesExceptLocked(ctx, desired, nil)
}

// withdrawSIDReferencesExceptLocked is withdrawSIDReferencesLocked that also
// withdraws the routes naming the draining SIDs in drop, which are about to
// be removed. Called with applyMu held.
func (p *PluginOps) withdrawSIDReferencesExceptLocked(ctx context.Context, desired []LocalSID, drop map[netip.Addr]struct{}) (int, error) {
	if _, _, err := p.localSIDs.prepareDesired(p.owner, desired, p.quotas.MaxLocalSIDs); err != nil {
		return 0, err
	}
	addresses, err := p.localSIDs.unchangedAddresses(p.owner, desired)
	if err != nil {
		return 0, err
	}
	for sid := range drop {
		delete(addresses, sid)
	}
	removed, err := p.withdrawSIDRoutesLocked(ctx, addresses)
	if err != nil {
		return removed, err
	}
	return removed, p.removeSIDHeadendsLocked(func(got AllocatedSID) bool {
		_, kept := addresses[got.SID]
		return !kept
	})
}

func (p *PluginOps) withdrawSIDRoutesLocked(ctx context.Context, addresses map[netip.Addr]struct{}) (int, error) {
	if p.advertise == nil {
		return 0, nil
	}
	retained := func(route AdvertisedRoute) bool {
		sid, _ := netip.ParseAddr(route.SRv6SID)
		_, unchanged := addresses[sid]
		return route.SRv6SID == "" || unchanged
	}
	routes := p.advertise.LiveRoutes(p.owner)
	keep := make([]AdvertisedRoute, 0, len(routes))
	for _, route := range routes {
		if retained(route) {
			keep = append(keep, route)
		}
	}
	if len(keep) == len(routes) {
		p.keepDeclaredLocked(retained)
		return 0, nil
	}
	// Withdrawal can partly succeed before returning an error.
	p.compositionValid = false
	res, err := p.advertise.Apply(ctx, p.owner, keep, p.quotas.MaxAdvertisedRoutes)
	if err == nil {
		// The declaration loses the routes only once they are off the
		// wire: a failure leaves the SID, and the plugin may keep it.
		p.keepDeclaredLocked(retained)
	}
	return res.Pruned, err
}

// withdrawAddressesLocked withdraws every live advertisement of p.owner whose
// SRv6SID is in drop. Called with applyMu held.
func (p *PluginOps) withdrawAddressesLocked(ctx context.Context, drop map[netip.Addr]struct{}) error {
	if p.advertise == nil || len(drop) == 0 {
		return nil
	}
	retained := func(route AdvertisedRoute) bool {
		sid, err := netip.ParseAddr(route.SRv6SID)
		if route.SRv6SID == "" || err != nil {
			return true
		}
		_, dropping := drop[sid]
		return !dropping
	}
	routes := p.advertise.LiveRoutes(p.owner)
	keep := make([]AdvertisedRoute, 0, len(routes))
	for _, route := range routes {
		if retained(route) {
			keep = append(keep, route)
		}
	}
	if len(keep) == len(routes) {
		p.keepDeclaredLocked(retained)
		return nil
	}
	p.compositionValid = false
	_, err := p.advertise.Apply(ctx, p.owner, keep, p.quotas.MaxAdvertisedRoutes)
	if err == nil {
		p.keepDeclaredLocked(retained)
	}
	return err
}

// usesCompositionLocked reports whether the owner's routes come from a
// composition, or are what a composition rebuild still owes withdrawing.
// Without an ADVERTISE declaration the live routes of a plugin with an input
// policy are a composition's, though the host may not remember it: one
// partly applied, one a replay has not restated yet, or the predecessor's
// this generation took over. Called with applyMu and mu held.
func (p *PluginOps) usesCompositionLocked() bool {
	if !p.strictInputs {
		return false
	}
	if p.latestComposition != nil || p.compositionValid || p.withdrawalOwed() {
		return true
	}
	return !p.advertiseDeclHeld && p.advertise != nil && p.advertise.LiveCount(p.owner) > 0
}

// bindingEditWaitsLocked reports whether a binding edit, or its retry, waits
// for the replay's publication: the input of a plugin whose routes come from
// a composition is being replayed, or it failed. Called with applyMu and mu
// held.
func (p *PluginOps) bindingEditWaitsLocked() bool {
	return p.strictInputs && !p.inputReady &&
		(p.usesCompositionLocked() || p.inputFault != "" || p.inputCleanupPending)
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
// What it re-derives is the plugin's last applied ADVERTISE declaration, not
// what is still on the wire, so a route an unbind withdrew comes back when
// the binding does. A re-derivation that fails is retried (RetryPending). A
// plugin with an input policy that uses a composition and whose input is not
// ready -- a replay is running -- keeps what it has until the replay is
// published, and the edit is applied then (Manager.publish): the composition
// is re-applied from the replay's declaration, held until then, so a
// withdrawal now would leave nothing on the wire for the replay's length. So
// does one whose input failed, until the cleanup and the replay after it.
func (p *PluginOps) ReconcileAdvertised(ctx context.Context) (int, error) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.mu.Lock()
	follows := p.bindingsFollowedLocked()
	usesComposition := p.usesCompositionLocked()
	waiting := follows && p.bindingEditWaitsLocked()
	if waiting {
		p.bindingReconcileOwed = true
	}
	p.mu.Unlock()
	if !follows || waiting {
		return 0, nil
	}
	if !usesComposition {
		return p.reconcileBindingAdvertisedLocked(ctx)
	}
	// A composition carries the plugin's other outputs; an ADVERTISE
	// declaration committed after it is where the routes come from. A
	// rebuild re-derived that declaration already.
	rebuilt, cerr := p.reconcileCompositionLocked(ctx, unreadyDefers)
	if rebuilt || !p.advertiseDeclHeld {
		return 0, cerr
	}
	n, err := p.reconcileBindingAdvertisedLocked(ctx)
	return n, errors.Join(cerr, err)
}

// reconcileMode says what reconcileAdvertisedLocked re-derives.
type reconcileMode struct {
	// fromDecl re-derives the ADVERTISE declaration (advertiseDecl) when
	// one is held, rather than the live routes.
	fromDecl bool
	// withdrawOnly only takes away what no longer resolves, or moved to
	// another key, and originates nothing.
	withdrawOnly bool
	// keepBindings keeps the binding values the routes carry rather than
	// re-resolve them, for a binding edit that waits for a replay
	// (bindingEditWaitsLocked): only what the scope or the SID refuses goes.
	keepBindings bool
}

// reconcileAdvertisedLocked re-resolves the owner's live routes, or with
// mode.fromDecl its ADVERTISE declaration when it holds one, and applies what
// still resolves. Only a binding edit re-derives from the declaration, which
// can put back a route that is not live; a drain or a narrowed scope only
// takes routes away. Called with applyMu held.
//
// The re-resolved routes are what is applied, not the ones that were held:
// re-deriving and then applying the old values would answer the question
// and throw the answer away.
func (p *PluginOps) reconcileAdvertisedLocked(ctx context.Context, mode reconcileMode) (int, error) {
	if p.advertise == nil {
		return 0, nil
	}
	// Routes the owner still owes withdrawing (withdrawalOwed) are
	// withdrawn, not re-derived; while that fails, nothing is.
	if err := p.payRebuildWithdrawLocked(); err != nil {
		return 0, err
	}
	held := p.advertise.LiveRoutes(p.owner)
	declared := held
	if mode.fromDecl && p.advertiseDeclHeld {
		declared = p.advertiseDecl
	}
	if len(held) == 0 && len(declared) == 0 {
		return 0, nil
	}
	keep := make([]AdvertisedRoute, 0, len(declared))
	unowned := make(map[string]struct{})
	var invalid []error
	for _, r := range declared {
		if !p.caps.Has(wasm.CapAdvertise) {
			continue
		}
		// A route stays only if the VRF it names is still in scope and
		// still has a binding, which is the same question the apply path
		// asks. What comes back carries the binding's current RD and route
		// targets.
		resolved, err := p.resolveForReconcile(r, mode.keepBindings)
		if err != nil {
			continue
		}
		// The SID must still be one this plugin holds, and the behavior one it
		// still claims: a plugin that released its local SID, or was
		// re-registered without the claim, stops advertising the route on the
		// next reconcile, the same bound the apply path applies.
		resolved, err = p.bindOwnedAdvertisementSID(resolved, false)
		if err != nil {
			// Nor is it put back later: the SID is not the plugin's any
			// more, and the declaration naming it is out of date.
			unowned[unownedKey(r)] = struct{}{}
			continue
		}
		// The RD comes off the binding verbatim, but the live keys were
		// built from routes Apply had already canonicalized. An operator
		// who spelled the binding's RD non-canonically (065000:0001 for
		// 65000:1) would otherwise make every resolved key miss its live
		// counterpart, so every route would look moved and flap on every
		// reconcile. Canonicalize here, the same way Apply will, so the
		// keys agree and only a route that actually moved is treated as
		// moved.
		if !mode.keepBindings {
			if resolved, err = p.advertise.canonicalize(resolved); err != nil {
				continue
			}
			// A route its binding made invalid (more route targets than a
			// route carries) is left out before onePerKey, so it does not
			// take a key from a valid route of another VRF, and fails the
			// reconcile, which is retried.
			if _, err := normalizeAdvertised(resolved); err != nil {
				invalid = append(invalid, err)
				continue
			}
		}
		keep = append(keep, resolved)
	}
	// The cap is the binding's, so a binding that lowered it makes the set
	// the plugin already holds too large. Refusing here would leave every
	// route in place, which is the opposite of what the operator asked
	// for, so the set is trimmed to the cap instead and what that drops is
	// withdrawn. The plugin's own next declaration is refused with the
	// reason, which is where it learns.
	if !mode.keepBindings {
		keep = p.guard.trimToVRFCaps(keep)
	}
	keep = onePerKey(keep, held)
	if len(unowned) > 0 {
		p.keepDeclaredLocked(func(r AdvertisedRoute) bool {
			_, gone := unowned[unownedKey(r)]
			return !gone
		})
	}

	now, err := p.applyReconciledLocked(ctx, keep, held, mode.withdrawOnly)
	if len(p.keptRoutes) > 0 {
		p.trimRouteHoldsLocked()
	}
	if err != nil {
		return 0, errors.Join(append(invalid, err)...)
	}
	return withdrawnPrefixes(held, now), errors.Join(invalid...)
}

// applyReconciledLocked makes the owner's routes keep, withdrawing first: a
// route that moved to another key, or was dropped as out of scope, unbound or
// over the cap, goes before anything is advertised. With withdrawOnly that is
// all (withdrawUnchangedLocked).
//
// A changed route distinguisher moves the NLRI, so the route has a new lease
// key, which another producer may hold. Apply takes every declared key
// before it advertises anything and stops at the first advertisement BGP
// refuses, so the routes whose keys no other plugin leases are advertised
// each on its own (applyEach), and then the whole set, which fails, and is
// retried, for the keys that are held: one held or refused key does not hold
// back an edit of the rest.
//
// The input can be lost meanwhile (markInputLost takes only p.mu), and a
// composition committed (recordCommitLocked, under p.mu too), which is the
// newer statement of the routes. Both are looked at before each
// advertisement, and either stops the apply: the input's cleanup withdraws
// the rest, and the composition's apply, or the retry of the edit
// (declSupersededLocked), decides them. It returns the routes the owner
// originates after it. Called with applyMu held.
func (p *PluginOps) applyReconciledLocked(ctx context.Context, keep, held []AdvertisedRoute, withdrawOnly bool) ([]AdvertisedRoute, error) {
	if withdrawOnly {
		return p.withdrawUnchangedLocked(ctx, keep, held)
	}
	// A key that passes from one VRF's route to another's -- two VRFs come
	// to share an RD, and the one live under it was unbound -- is withdrawn
	// too: the next route may fail to go out, and the old one must not stay.
	heldAt := make(map[string]AdvertisedRoute, len(held))
	for _, r := range held {
		heldAt[r.key()] = r
	}
	settled := make([]AdvertisedRoute, 0, len(keep))
	for _, r := range keep {
		if h, ok := heldAt[r.key()]; ok && h.VRF == r.VRF {
			settled = append(settled, r)
		}
	}
	if _, err := p.advertise.WithdrawExcept(ctx, p.owner, routeKeys(settled)); err != nil {
		return nil, err
	}
	free := make([]AdvertisedRoute, 0, len(keep))
	for _, r := range keep {
		if p.advertise.keyFreeFor(p.owner, r.key()) {
			free = append(free, r)
		}
	}
	if err := p.advertise.applyEach(ctx, p.owner, free, p.quotas.MaxAdvertisedRoutes, p.reconcileStopLocked); err != nil {
		return nil, err
	}
	if len(free) < len(keep) {
		if err := p.reconcileStopLocked(); err != nil {
			return nil, err
		}
		if _, err := p.advertise.Apply(ctx, p.owner, keep, p.quotas.MaxAdvertisedRoutes); err != nil {
			return nil, err
		}
	}
	return keep, nil
}

// withdrawUnchangedLocked keeps of held only the routes keep declares as they
// are -- under the same key, from the same VRF, with the same route targets
// -- and withdraws the rest, originating nothing. It returns what it kept. Called with applyMu
// held.
func (p *PluginOps) withdrawUnchangedLocked(ctx context.Context, keep, held []AdvertisedRoute) ([]AdvertisedRoute, error) {
	want := make(map[string]AdvertisedRoute, len(keep))
	for _, r := range keep {
		want[r.key()] = r
	}
	retained := make([]AdvertisedRoute, 0, len(held))
	for _, r := range held {
		if w, ok := want[r.key()]; ok && w.VRF == r.VRF && slices.Equal(w.RouteTargets, r.RouteTargets) {
			retained = append(retained, r)
		}
	}
	if _, err := p.advertise.WithdrawExcept(ctx, p.owner, routeKeys(retained)); err != nil {
		return nil, err
	}
	return retained, nil
}

// reconcileStopLocked is what stops a re-derivation before its next
// advertisement: the plugin's input was lost, or a composition committed
// since replaced the declaration the routes come from. Called with applyMu
// held.
func (p *PluginOps) reconcileStopLocked() error {
	if p.inputLost() {
		return errInputLostDuringMove
	}
	if p.declSupersededLocked() {
		return errSupersededDuringMove
	}
	return nil
}

// resolveForReconcile re-resolves r against the scope and the bindings, or
// with keepBindings checks only the scope and keeps the binding values r
// carries. Called with applyMu held.
func (p *PluginOps) resolveForReconcile(r AdvertisedRoute, keepBindings bool) (AdvertisedRoute, error) {
	if !keepBindings {
		return p.guard.reconcileAdvertised(r)
	}
	if p.guard != nil {
		if err := p.guard.scope.CheckAdvertised(r); err != nil {
			return r, err
		}
	}
	return r, nil
}

// routeKeys is the set of the routes' keys.
func routeKeys(routes []AdvertisedRoute) map[string]struct{} {
	keys := make(map[string]struct{}, len(routes))
	for _, r := range routes {
		keys[r.key()] = struct{}{}
	}
	return keys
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

// errSupersededDuringMove: a composition committed while the routes were
// re-derived replaced the declaration they come from; the composition, or
// the retry of the edit, decides them.
var errSupersededDuringMove = errors.New("advertise: a composition replaced the declaration while its routes were re-derived")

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
func (p *PluginOps) Flush() error {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	p.compositionValid = false
	p.keptRoutes, p.keptServices = nil, nil
	// Nothing declared before the flush may come back after it.
	p.mu.Lock()
	p.clearGroupsLocked()
	p.mu.Unlock()
	var firstErr error
	if p.localSIDs != nil {
		// No route is withdrawn while the local SID inventory may be past
		// memory: the removals after the withdrawal would refuse anyway.
		if err := p.localSIDs.CatchUp(); err != nil {
			return err
		}
	}
	if p.advertise != nil {
		// Withdraw before removing the data plane behind it: a route left
		// advertised for state that is gone is a blackhole its peers keep
		// sending into.
		if err := p.withdrawAllLocked(context.Background()); err != nil {
			return err
		}
	}
	// Service entries that cannot be removed do not keep the headends
	// forwarding: the headends are removed even so.
	firstErr = p.flushServicesLocked()

	for _, af := range []AddressFamily{AFv4, AFv6} {
		if _, err := p.headend.PruneOwner(p.owner, af); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	// Local SIDs last, and only once everything before them was removed,
	// as the death's and the input's cleanups release them.
	if p.localSIDs != nil && firstErr == nil {
		if err := p.localSIDs.ReleaseOwner(p.owner); err != nil {
			firstErr = err
		}
	}
	p.groups.reset()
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
		p.inputCleanupPending = false
		p.inputCleanupStrict = false
		p.mu.Unlock()
	}
	return firstErr
}
