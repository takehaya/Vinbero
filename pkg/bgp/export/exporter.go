// Package export is the advertise-direction counterpart of pkg/bgp/apply:
// it turns Vinbero's VRF-local state into BGP VPNv4 / VPNv6 advertisements
// without an operator running an explicit BgpRouteService call. This is the
// VRF-export driven "automatic advertise" path (docs/plan/bgp-auto-advertise.md).
//
// The flow mirrors apply.applyVPN in reverse. Where the receive path takes a
// VPN route, resolves its route targets to a VRF, and installs a headend
// encap entry, the export path takes a VRF-local prefix, composes the VRF's
// export route targets and its End.DT4/DT6 service SID, and advertises a VPN
// route. A binding that names a plugin's endpoint behavior is advertised with
// the SID that plugin holds for the VRF instead (claimed.go). The exporter
// also auto-advertises main-table IPv6 prefixes as IPv6 unicast (underlay
// reachability). It owns its RouteWatcher: Start enables
// every VRF binding that lists a redistribute set and begins watching, so the
// daemon wiring is a single Start / Stop pair (mirroring vinbero.StartFDBWatcher).
package export

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// Endpoint behaviors advertised for a VRF's local prefixes: End.DT4 for the
// VPNv4 service SID, End.DT6 for VPNv6 (RFC 9252 §6). These are constant
// expressions so they fold at compile time.
const (
	endpointActionDT4 = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
	endpointActionDT6 = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)
)

// bindingVRF names the VRF object b is for: b.VRFID, which the binding
// registry sets when it ensures the object, and b.VRFSaved
// (vrfbgp.Manager.StampSaved). A binding not stamped as on disk makes its
// SIDs' identity sidhold.Unknown.
func bindingVRF(b vrfbgp.Binding) sidhold.VRFRef {
	return sidhold.VRFRef{Name: b.VRFName, ID: b.VRFID, Saved: b.VRFSaved}
}

// SidOps is the subset of bpf.MapOperations the exporter needs to install
// and remove the per-VRF Endpoint SID. Narrowing it to an interface keeps
// the exporter unit-testable without a live BPF collection.
type SidOps interface {
	CreateSidFunctionAs(triggerPrefix string, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error
	DeleteSidFunction(triggerPrefix string, requester bpf.OwnerTag) error
}

// sidAddressChecker is the part of the map operations that tells whether an
// allocated SID's function range may go to an identity (R16); a SidOps
// without it refuses nothing.
type sidAddressChecker interface {
	SidAddressUsable(fn netip.Prefix, owner bpf.OwnerTag, id sidhold.Identity) error
}

// usableFor returns the check an allocation for id by owner makes through
// ops, or nil when ops has none.
func usableFor(ops SidOps, owner bpf.OwnerTag, id sidhold.Identity) func(netip.Prefix) error {
	c, ok := ops.(sidAddressChecker)
	if !ok {
		return nil
	}
	return func(fn netip.Prefix) error { return c.SidAddressUsable(fn, owner, id) }
}

// VRFResolver maps a VRF name to the kernel ifindex of its l3mdev device and
// the routing table id that device owns. The export path needs the ifindex to
// build the End.DT4/DT6 aux entry and the table id to match incoming route
// events to a VRF. The netlink-backed implementation lives in this package
// (NetlinkVRFResolver); tests supply a fake.
type VRFResolver interface {
	Resolve(vrfName string) (ifindex uint32, table uint32, err error)
}

// UnderlayConfig configures IPv6 unicast underlay advertisement.
type UnderlayConfig struct {
	// Redistribute lists the main-table route protocols ("connected"/"static")
	// whose IPv6 prefixes are advertised as IPv6 unicast. Empty = disabled.
	Redistribute []string
	// MaxPrefixes caps how many underlay prefixes are advertised (0 = unlimited).
	MaxPrefixes uint32
}

// vrfState is the per-VRF export bookkeeping: the binding, the resolved table,
// the two Endpoint SIDs minted from the binding's locator, and the prefixes
// the table holds and the routes advertised for them (so DisableVRF can
// withdraw them all, a per-prefix withdraw can drop exactly one, and a
// prefix not advertised yet can be later).
type vrfState struct {
	binding vrfbgp.Binding
	table   uint32
	ifindex uint32 // the VRF l3mdev device, for the re-bind idempotency check
	v4SID   netip.Addr
	v6SID   netip.Addr
	dt46SID netip.Addr
	// source is the locator the SIDs were cut from, for a built-in VRF.
	source sidSource
	prefixExport
	evpnRT5Advertised map[bgp.EVPNIPPrefixKey]struct{}
	// evpnRT5Refused is prefixExport.refused for the EVPN RT5 routes.
	evpnRT5Refused map[netip.Prefix]struct{}
	// prefixRefs counts active advertisements per normalized prefix across
	// both L3VPN and EVPN RT5 so MaxPrefixes admission is O(1).
	prefixRefs map[string]int
	// claimed is set for a binding whose EndpointBehavior names a plugin's
	// codepoint. Such a VRF has no v4SID / v6SID: its routes name the
	// plugin's SID. Nil for the built-in End.DT4 / End.DT6.
	claimed *claimedState
	// irbOnly marks an L3 VRF whose End.DT4 / End.DT6 SIDs were minted solely
	// for Symmetric EVPN IRB Dual-TLV RT2 origination (empty Redistribute,
	// not registered with RouteWatcher, not indexed in byTable).
	irbOnly bool
	// irbUsed is set, for a VRF that is not irbOnly, while the symmetric IRB
	// of a bridge domain uses its SIDs (EnsureIRBL3SIDs), and cleared when
	// none does any more (ReleaseIRBL3SIDs). A binding that takes
	// redistribute off such a VRF makes it irbOnly with the same SIDs
	// (demoteToIRBOnly).
	irbUsed bool
}

// underlayState tracks the IPv6 unicast underlay prefixes the main routing
// table holds and those advertised from it.
type underlayState struct {
	prefixExport
	// dirty is set while an advertise or withdraw failed, for the retry
	// timer.
	dirty bool
}

func newUnderlayState() *underlayState {
	return &underlayState{prefixExport: newPrefixExport()}
}

// Exporter advertises VRF-local prefixes as VPNv4 / VPNv6 routes and main-table
// IPv6 prefixes as IPv6 unicast. It is safe for concurrent use: OnRoute runs on
// the RouteWatcher goroutine while EnableVRF / DisableVRF run on the daemon's
// setup / teardown path, so one mutex guards all state.
type Exporter struct {
	mu sync.Mutex
	// opMu serializes the exporter's own runtime mutators AddVRF / RemoveVRF so
	// their remove-then-enable steps cannot interleave for the same VRF, and it
	// guards stopped. It does NOT span vrfbgp.Manager: the manager/exporter
	// agreement under concurrent binds is the handler's responsibility
	// (server.VrfBgpServer serializes that). mu guards the in-memory maps for the
	// brief windows EnableVRF / OnRoute hold it; opMu spans a whole runtime mutate.
	opMu sync.Mutex
	// stopped is set under opMu when Stop begins, so AddVRF refuses to enable
	// a VRF (install its SIDs) that Close would no longer see.
	stopped     bool
	advertiser  bgp.RouteAdvertiser
	evpnRT5     EVPNPrefixAdvertiser
	sidOps      SidOps
	locators    *locator.Manager
	vrfBindings *vrfbgp.Manager
	resolver    VRFResolver
	watcher     *netlinkwatch.RouteWatcher
	// nextHop is the BGP next hop stamped on every advertised route: the
	// advertising PE's own reachable IPv6 address (typically its loopback). It
	// is deliberately NOT the locator base -- a locator prefix's subnet-router
	// anycast address (e.g. fd00:100::) is treated as a local address by a
	// receiving PE, which then fails to forward the SRv6-encapsulated traffic.
	// Validated once in Start.
	nextHop     string
	underlayCfg UnderlayConfig
	logger      *zap.Logger
	vrfs        map[string]*vrfState
	byTable     map[uint32]*vrfState
	underlay    *underlayState // non-nil once Start enables underlay advertise
	// retained holds the service SIDs an earlier run installed, under a
	// graceful restart (SetRetainedSIDs); nil otherwise. With it, EnableVRF
	// takes a VRF's earlier SIDs back, and a failed start leaves what it
	// found in place.
	retained *RetainedSIDs
	// records names the VRF of each End.DT4 / DT6 SID installed, in the
	// state file, for the next graceful restart (SetServiceSIDRecords); nil
	// records nothing.
	records *ServiceSIDRecords
	// claimedSIDs resolves the SID of a VRF bound to a claimed endpoint
	// behavior (SetClaimedSIDResolver); nil resolves none.
	claimedSIDs ClaimedSIDResolver
	// stopping is set, under mu, as soon as Stop or Detach begins: from then
	// on no claimed-behavior route is originated, and ReconcileClaimedVRFsFor
	// keeps refusing SID removal while such routes remain advertised.
	// detached is set when Detach (graceful restart) began it: the routes
	// stay advertised on purpose and are not withdrawn.
	stopping bool
	detached bool
	// dirtyVRFs holds the VRFs whose last advertise or withdraw failed, and
	// the claimed-behavior VRFs that could not check the plugin's SID; the
	// underlay keeps the same mark (underlayState.dirty). pendingWithdraw
	// holds the VPN routes whose withdrawal failed in DisableVRF or Close,
	// keyed by wire identity. The retry timer works
	// through them; retrying is set while it runs. Guarded by mu.
	dirtyVRFs              map[string]struct{}
	pendingWithdraw        map[bgp.RouteKey]pendingWithdrawal
	pendingEVPNRT5Withdraw map[bgp.EVPNIPPrefixKey]pendingEVPNRT5Withdrawal
	retryTimer             *time.Timer
	retryGen               uint64
	retryBackoff           time.Duration
	retrying               bool
}

// SetRetainedSIDs makes the exporter take back the service SIDs an earlier
// run installed (graceful restart). Call it before Start.
func (e *Exporter) SetRetainedSIDs(r *RetainedSIDs) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.retained = r
}

// SetServiceSIDRecords makes the exporter record the VRF of each End.DT4 and
// End.DT6 SID it installs, and forget it when it removes the SID. Call it
// before Start.
func (e *Exporter) SetServiceSIDRecords(r *ServiceSIDRecords) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.records = r
}

// New wires an Exporter and its RouteWatcher. nextHop is the advertising PE's
// reachable IPv6 address (its loopback), stamped as the BGP next hop on every
// advertised route. underlay configures IPv6 unicast underlay advertisement.
// vrfBindings is the shared binding registry the applier also reads, so the
// advertise and receive directions agree on which VRFs exist.
func New(advertiser bgp.RouteAdvertiser, sidOps SidOps, locators *locator.Manager, vrfBindings *vrfbgp.Manager, resolver VRFResolver, nextHop string, underlay UnderlayConfig, logger *zap.Logger) *Exporter {
	e := &Exporter{
		advertiser:  advertiser,
		sidOps:      sidOps,
		locators:    locators,
		vrfBindings: vrfBindings,
		resolver:    resolver,
		nextHop:     nextHop,
		underlayCfg: underlay,
		logger:      logger.Named("bgp.export"),
		vrfs:        make(map[string]*vrfState),
		byTable:     make(map[uint32]*vrfState),
		// Worked through by the retry timer (claimed.go runRetryTimer).
		dirtyVRFs:              make(map[string]struct{}),
		pendingWithdraw:        make(map[bgp.RouteKey]pendingWithdrawal),
		pendingEVPNRT5Withdraw: make(map[bgp.EVPNIPPrefixKey]pendingEVPNRT5Withdrawal),
	}
	// Nest the watcher's logger under bgp.export so its lines are attributable.
	e.watcher = netlinkwatch.NewRouteWatcher(watcherSink{e}, e.logger)
	return e
}

// Start validates the next hop, enables every VRF binding that lists a
// redistribute set, enables the IPv6 unicast underlay if configured, and begins
// watching the kernel routing tables. EnableVRF mints each VRF's End.DT4/DT6
// service SID and returns the table the watcher must observe; the watcher's
// replay of the existing routes then advertises prefixes already present at boot. A
// binding with no redistribute set is left receive-only. If any step fails, the
// VRFs already enabled in this call are unwound so a partial startup leaves no
// orphaned SID.
func (e *Exporter) Start(ctx context.Context) error {
	if _, err := bgp.ValidateIPv6NextHop(e.nextHop); err != nil {
		return fmt.Errorf("bgp.global.next_hop %w", err)
	}
	enabled, err := e.enableBindings()
	if err != nil {
		return err
	}
	if len(e.underlayCfg.Redistribute) > 0 {
		e.mu.Lock()
		e.underlay = newUnderlayState()
		e.mu.Unlock()
		if err := e.watcher.RegisterTable(unix.RT_TABLE_MAIN, e.underlayCfg.Redistribute); err != nil {
			e.unwind(enabled)
			return fmt.Errorf("underlay redistribute: %w", err)
		}
	}
	if err := e.watcher.Start(ctx); err != nil {
		e.unwind(enabled)
		return err
	}
	return nil
}

// WaitInitialReplay waits, at most bound, until the watcher has delivered the
// routes the watched VRF tables (and the underlay's main table) held at
// Start, and so the exporter has advertised them: OnRoute advertises each one
// before it returns. It reports whether they were. Call it after Start.
func (e *Exporter) WaitInitialReplay(ctx context.Context, bound time.Duration) bool {
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case <-e.watcher.Listed():
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// enableBindings enables every binding with a redistribute set, for Start.
// On a failure it unwinds the VRFs it enabled and returns the error.
func (e *Exporter) enableBindings() ([]string, error) {
	enabled := make([]string, 0)
	for _, b := range e.vrfBindings.List() {
		if len(b.Redistribute) == 0 {
			continue
		}
		// enableAndWatch disables the VRF itself on a RegisterTable failure, so
		// nothing for this binding leaks; unwind cleans up the earlier ones.
		if err := e.enableAndWatch(b, false); err != nil {
			// A binding restored from the state file was accepted by an
			// earlier run, against what it had then: typically a locator
			// that is gone since (one the config now wins over, or a state
			// file written before locators were saved).
			// Refusing to start would leave the node down until the state
			// file is edited, so the binding stays without auto-advertise
			// until it is bound again. A config binding still fails the
			// start, as the operator wrote it for this boot.
			if e.vrfBindings.Restored(b.VRFName) {
				e.logger.Warn("auto-advertise not enabled for a VRF binding restored from the state file; bind it again once what it names is in place",
					zap.String("vrf", b.VRFName), zap.String("default_locator", b.DefaultLocator), zap.Error(err))
				continue
			}
			e.unwind(enabled)
			return nil, fmt.Errorf("auto-advertise vrf %q: %w", b.VRFName, err)
		}
		enabled = append(enabled, b.VRFName)
	}
	return enabled, nil
}

// unwind disables the VRFs already enabled in a Start that then failed, so a
// partial startup leaves no Endpoint SID installed and no orphaned state. It is
// the transactional counterpart of EnableVRF's own DT4-rollback-on-DT6-failure.
// Under a graceful restart the start fails with the earlier run's routes still
// held by the peers and its program still forwarding, so the VRFs are only
// forgotten: nothing is withdrawn and no SID removed (the next start takes
// them back or sweeps them).
func (e *Exporter) unwind(names []string) {
	for _, name := range names {
		if e.retained != nil {
			e.forgetVRF(name)
			continue
		}
		e.disableVRF(name, keepPersistedRecords)
	}
	// Roll the underlay registration back too, so a failure after the underlay
	// was enabled leaves no RT_TABLE_MAIN watch or underlay state behind.
	e.mu.Lock()
	if e.underlay != nil {
		e.watcher.UnregisterTable(unix.RT_TABLE_MAIN)
		e.underlay = nil
	}
	e.mu.Unlock()
}

// Stop halts the route watcher and withdraws every advertised route. It is
// meant for graceful shutdown: the watcher stops first so no new advertisement
// races the withdraw, then Close drains the advertised state.
func (e *Exporter) Stop() {
	e.halt(false)
	e.Close()
}

// Detach halts the route watcher and leaves everything in place: the
// advertised routes and the service SIDs they name. It is the shutdown of a
// graceful restart. The BGP session then closes without a NOTIFICATION, so
// the peers keep the routes as stale, and the restarted daemon takes the
// SIDs back (RetainedSIDs) and advertises its routes again from the
// routing tables; the peers drop the ones it no longer advertises when they
// receive its End-of-RIB.
func (e *Exporter) Detach() {
	e.halt(true)
}

// halt stops the route watcher, which lists the tables AddVRF registers,
// so nothing advertises after it returns. detached is true for Detach.
func (e *Exporter) halt(detached bool) {
	// Flip stopped under opMu first so no AddVRF enables a VRF after this
	// point: AddVRF checks stopped under the same opMu.
	e.opMu.Lock()
	e.stopped = true
	e.opMu.Unlock()
	// Claimed-behavior VRFs stop originating now, and the retries stop.
	// Built-in VRFs and the underlay keep processing the route events still
	// in flight until the watcher has stopped.
	e.mu.Lock()
	e.stopping = true
	e.detached = detached
	e.stopRetryTimerLocked()
	e.mu.Unlock()
	// The watcher's goroutine also lists the tables registered at runtime
	// (SyncTable), so once it has stopped no listing re-advertises a prefix
	// after Close drains it.
	e.watcher.Stop()
}

// EnableVRF makes b's local prefixes eligible for auto advertise and
// returns the routing table id the watcher should observe. It resolves the
// VRF device, mints an End.DT4 and an End.DT6 service SID from the binding's
// default locator, and installs them into sid_function_map. A binding
// without an RD or a default locator is rejected. EnableVRF does not itself
// advertise anything; advertisements follow from OnRoute as prefixes appear.
//
// A binding that names a plugin's endpoint behavior mints no SID and needs
// no default locator: its routes name the SID the claiming plugin holds for
// the VRF, resolved when a prefix appears and on RefreshClaimedVRFs. Such a
// binding needs an RD no other enabled VRF uses, and a built-in binding is
// refused the RD of an enabled claimed-behavior VRF.
//
// Normalize runs first so a unit-test or any legacy caller that set only
// the flat ExportRTs sees populated Families in buildVPNRoute.
func (e *Exporter) EnableVRF(b vrfbgp.Binding) (uint32, error) {
	b = b.Normalize()
	claimed := b.EndpointBehavior != 0
	ifindex, table, err := e.resolveEnable(b)
	if err != nil {
		return 0, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, ok := e.vrfs[b.VRFName]; ok {
		return 0, fmt.Errorf("vrf %q: already enabled", b.VRFName)
	}
	if err := e.enableConflictLocked(b, table); err != nil {
		return 0, err
	}

	st := &vrfState{
		binding:      b,
		table:        table,
		ifindex:      ifindex,
		prefixExport: newPrefixExport(),
		prefixRefs:   make(map[string]int),
	}
	if claimed {
		e.enableClaimedLocked(st)
		return table, nil
	}

	// Read before the SIDs are cut, so a locator registered again meanwhile
	// makes the next bind mint them again rather than keep them.
	if loc, ok := e.locators.Get(b.DefaultLocator); ok {
		st.source = sourceOf(loc)
	}
	ref := bindingVRF(b)
	v4SID, err := e.installEndpointSID(ref, b.DefaultLocator, ifindex, endpointActionDT4)
	if err != nil {
		return 0, fmt.Errorf("vrf %q: install End.DT4 SID: %w", b.VRFName, err)
	}
	v6SID, err := e.installEndpointSID(ref, b.DefaultLocator, ifindex, endpointActionDT6)
	if err != nil {
		// Roll the End.DT4 SID back so a half-enabled VRF leaves no orphan.
		e.removeEndpointSID(v4SID, keepPersistedRecords)
		return 0, fmt.Errorf("vrf %q: install End.DT6 SID: %w", b.VRFName, err)
	}

	st.v4SID, st.v6SID = v4SID, v6SID
	if b.EVPNRT5.Enabled {
		st.evpnRT5Advertised = make(map[bgp.EVPNIPPrefixKey]struct{})
		st.evpnRT5Refused = make(map[netip.Prefix]struct{})
		if b.EVPNRT5.UseDT46 {
			dt46SID, err := e.installEndpointSID(ref, b.DefaultLocator, ifindex, endpointActionDT46)
			if err != nil {
				e.removeEndpointSID(v6SID, keepPersistedRecords)
				e.removeEndpointSID(v4SID, keepPersistedRecords)
				return 0, fmt.Errorf("vrf %q: install End.DT46 SID: %w", b.VRFName, err)
			}
			st.dt46SID = dt46SID
		}
	}
	e.vrfs[b.VRFName] = st
	e.byTable[table] = st
	e.logger.Info("VRF enabled for auto advertise",
		zap.String("vrf", b.VRFName), zap.String("rd", b.RD),
		zap.Uint32("table", table),
		zap.String("dt4_sid", v4SID.String()), zap.String("dt6_sid", v6SID.String()))
	return table, nil
}

// resolveEnable runs the checks of EnableVRF that need no lock: the
// binding's own fields and its VRF device. It returns the device's ifindex
// and routing table.
func (e *Exporter) resolveEnable(b vrfbgp.Binding) (uint32, uint32, error) {
	if b.RD == "" {
		return 0, 0, fmt.Errorf("vrf %q: rd is required for auto advertise", b.VRFName)
	}
	claimed := b.EndpointBehavior != 0
	if claimed && b.EVPNRT5.Enabled {
		return 0, 0, fmt.Errorf("vrf %q: evpn_rt5 is not supported with claimed endpoint_behavior %d", b.VRFName, b.EndpointBehavior)
	}
	if b.DefaultLocator == "" && !claimed {
		return 0, 0, fmt.Errorf("vrf %q: default_locator is required for auto advertise", b.VRFName)
	}
	ifindex, table, err := e.resolver.Resolve(b.VRFName)
	if err != nil {
		return 0, 0, fmt.Errorf("resolve vrf %q: %w", b.VRFName, err)
	}
	// A VRF must own a dedicated table. The reserved main/local/default tables
	// belong to the underlay path (RT_TABLE_MAIN) and the rest of the system; a
	// VRF resolving to one of them would mis-dispatch in OnRoute.
	if table == unix.RT_TABLE_MAIN || table == unix.RT_TABLE_LOCAL || table == unix.RT_TABLE_DEFAULT {
		return 0, 0, fmt.Errorf("vrf %q: routing table %d is reserved", b.VRFName, table)
	}
	return ifindex, table, nil
}

// enableConflictLocked refuses b when another enabled VRF exports its
// routing table, or when the RD rule of claimed-behavior VRFs forbids it.
// The VRF's own current enablement, which a re-bind replaces, does not
// count. The caller holds e.mu.
func (e *Exporter) enableConflictLocked(b vrfbgp.Binding, table uint32) error {
	// Two VRFs resolving to the same routing table would collide in byTable,
	// silently mis-attributing one VRF's prefixes to the other's RD/RT/SID.
	// Reject the second one instead.
	if existing, ok := e.byTable[table]; ok && existing.binding.VRFName != b.VRFName {
		return fmt.Errorf("vrf %q: routing table %d is already exported by vrf %q",
			b.VRFName, table, existing.binding.VRFName)
	}
	if other, conflict := e.claimedRDConflictLocked(b); conflict {
		return claimedRDConflictError(b, other)
	}
	return nil
}

// checkRebind returns the error enableAndWatch would return for b for a
// reason it can tell without changing anything: the checks of EnableVRF, a
// default locator that is not registered, and a redistribute keyword the
// watcher does not know. AddVRF calls it before it tears the VRF's current
// enablement down, so a binding refused for one of these reasons leaves the
// current one advertising with the same SIDs. A failure only an attempt
// can show (a SID that cannot be installed, a table listing that fails)
// still comes after the teardown.
func (e *Exporter) checkRebind(b vrfbgp.Binding) error {
	// In the order enableAndWatch meets them, so a binding with several
	// faults is refused with the error it was refused with before.
	_, table, err := e.resolveEnable(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	err = e.enableConflictLocked(b, table)
	e.mu.Unlock()
	if err != nil {
		return err
	}
	if b.EndpointBehavior == 0 {
		if _, ok := e.locators.Get(b.DefaultLocator); !ok {
			return fmt.Errorf("vrf %q: install End.DT4 SID: %w: %q", b.VRFName, locator.ErrLocatorNotFound, b.DefaultLocator)
		}
	}
	return netlinkwatch.ValidateRedistribute(b.Redistribute)
}

// enableClaimedLocked registers st, a VRF whose binding names a plugin's
// endpoint behavior. Nothing is minted or installed: the SID is the
// plugin's, and it is looked up now only so the log says whether the VRF can
// advertise yet. The caller holds e.mu.
func (e *Exporter) enableClaimedLocked(st *vrfState) {
	st.claimed = newClaimedState()
	e.vrfs[st.binding.VRFName] = st
	e.byTable[st.table] = st
	e.logger.Info("VRF enabled for auto advertise with a plugin's endpoint behavior",
		zap.String("vrf", st.binding.VRFName), zap.String("rd", st.binding.RD),
		zap.Uint32("table", st.table), zap.Uint16("endpoint_behavior", st.binding.EndpointBehavior))
	_ = e.syncClaimedLocked(st)
	if !st.claimed.current.sid.IsValid() {
		e.logger.Info("no plugin SID serves the VRF's claimed endpoint behavior yet; its VRF-local prefixes are advertised once one does",
			zap.String("vrf", st.binding.VRFName), zap.Uint16("endpoint_behavior", st.binding.EndpointBehavior))
	}
}

// DisableVRF withdraws every prefix advertised for vrfName and releases its
// Endpoint SIDs back to the locator pool. It returns the routing table the VRF
// used (so a caller can unregister it) and ok=false for an unknown VRF. A VRF
// bound to a plugin's endpoint behavior has no SID of the exporter's to
// release. A withdrawal that fails is kept and retried (pendingWithdraw): its
// route names a SID that goes, or may be about to.
func (e *Exporter) DisableVRF(vrfName string) (uint32, bool) {
	return e.disableVRF(vrfName, dropPersistedRecords)
}

func (e *Exporter) disableVRF(vrfName string, policy recordPolicy) (uint32, bool) {
	table, _, ok := e.disableVRFWithWatch(vrfName, policy)
	return table, ok
}

func (e *Exporter) disableVRFWithWatch(vrfName string, policy recordPolicy) (uint32, bool, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.vrfs[vrfName]
	if !ok {
		return 0, false, false
	}
	watched := !st.irbOnly
	e.withdrawVRFLocked(vrfName, st)
	if st.claimed == nil {
		e.removeEndpointSID(st.v4SID, policy)
		e.removeEndpointSID(st.v6SID, policy)
		if st.dt46SID.IsValid() {
			e.removeEndpointSID(st.dt46SID, policy)
		}
	}
	if watched {
		delete(e.byTable, st.table)
	}
	delete(e.vrfs, vrfName)
	e.logger.Info("VRF disabled for auto advertise", zap.String("vrf", vrfName))
	return st.table, watched, true
}

// withdrawVRFLocked withdraws every VPN and EVPN RT5 route advertised for
// st; a withdrawal that fails is kept and retried. The caller holds e.mu.
func (e *Exporter) withdrawVRFLocked(vrfName string, st *vrfState) {
	e.setDirtyLocked(vrfName, false)
	keys := slices.SortedFunc(maps.Keys(st.advertised), compareRouteKeys)
	for i, err := range e.withdrawRoutes(keys) {
		key := keys[i]
		if err != nil {
			e.logger.Warn("withdraw on disable",
				zap.String("vrf", vrfName), zap.String("prefix", key.Prefix), zap.Error(err))
			e.addPendingWithdrawLocked(key, pendingWithdrawal{vrf: vrfName, behavior: st.binding.EndpointBehavior})
			continue
		}
		e.deletePendingWithdrawLocked(key)
	}
	e.withdrawAllEVPNRT5Locked(st)
}

// ActiveServiceSIDs returns the End.DT4 and End.DT6 SIDs currently active for
// built-in VRFs.
func (e *Exporter) ActiveServiceSIDs() []netip.Addr {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]netip.Addr, 0, len(e.vrfs)*2)
	for _, st := range e.vrfs {
		if st.claimed != nil {
			continue
		}
		if st.v4SID.IsValid() {
			out = append(out, st.v4SID)
		}
		if st.v6SID.IsValid() {
			out = append(out, st.v6SID)
		}
		if st.dt46SID.IsValid() {
			out = append(out, st.dt46SID)
		}
	}
	return out
}

// forgetVRF drops a VRF's state without withdrawing its routes or removing
// its SIDs, for unwind under a graceful restart.
func (e *Exporter) forgetVRF(vrfName string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.vrfs[vrfName]; ok {
		e.setDirtyLocked(vrfName, false)
		if !st.irbOnly {
			delete(e.byTable, st.table)
		}
		delete(e.vrfs, vrfName)
	}
}

// Close disables every enabled VRF and withdraws the underlay prefixes. It is
// the withdraw half of Stop; the route watcher must already be stopped so no
// advertisement races it.
func (e *Exporter) Close() {
	e.mu.Lock()
	names := make([]string, 0, len(e.vrfs))
	for name := range e.vrfs {
		names = append(names, name)
	}
	e.mu.Unlock()
	for _, name := range names {
		e.disableVRF(name, keepPersistedRecords)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_ = e.retryPendingWithdrawsLocked("", nil)
	e.retryPendingEVPNRT5WithdrawsLocked()
	if e.underlay != nil {
		keys := slices.SortedFunc(maps.Keys(e.underlay.advertised), compareRouteKeys)
		for i, err := range e.withdrawRoutes(keys) {
			if err != nil {
				e.logger.Warn("withdraw underlay on close",
					zap.String("prefix", keys[i].Prefix), zap.Error(err))
			}
		}
		e.underlay = nil
	}
}

// withdrawRoutes withdraws keys and returns one error per key, in the order
// of keys. An advertiser that can withdraw several routes in one call
// (bgp.BatchWithdrawer, as the gobgp session does) gets them all at once:
// withdrawing them one by one makes gobgp look up each route on its own, and
// a VRF of many routes then holds e.mu for a time that grows with the square
// of its size.
func (e *Exporter) withdrawRoutes(keys []bgp.RouteKey) []error {
	if len(keys) == 0 {
		return nil
	}
	if bw, ok := e.advertiser.(bgp.BatchWithdrawer); ok {
		if errs := bw.WithdrawMany(context.Background(), keys); len(errs) == len(keys) {
			return errs
		}
	}
	errs := make([]error, len(keys))
	for i, key := range keys {
		errs[i] = e.advertiser.Withdraw(context.Background(), key)
	}
	return errs
}

// AddVRF enables a VRF binding at runtime (e.g. from a VrfBgpBind RPC)
// after Start has begun watching. A binding with no redistribute set is a
// no-op. next_hop is assumed already validated by Start.
//
// Normalize runs first so a caller that has not gone through commitBinding
// (a unit test, the boot path) hands ExportRTsForFamily a populated map.
func (e *Exporter) AddVRF(b vrfbgp.Binding) error {
	b = b.Normalize()
	e.opMu.Lock()
	defer e.opMu.Unlock()
	if e.stopped {
		// Stop has begun; refuse new enablement, which Close would not undo.
		return fmt.Errorf("exporter is shutting down")
	}
	// Idempotent re-bind: if the VRF is already enabled and nothing that affects its
	// advertisements changed (binding export fields + the resolved device), skip the
	// disable + Endpoint-SID re-mint + table re-register + replay below, which would
	// otherwise withdraw and re-originate every VPNv4/VPNv6 prefix for no change.
	// VrfBgpBind re-binds the same VRF on every call, so without this an unchanged
	// re-bind flaps the whole VRF (the EVPN EnableBD path guards the same way).
	if e.vrfAdvertiseUnchanged(b) {
		return nil
	}
	// An RD EnableVRF would refuse is refused before the VRF is torn down,
	// so a rejected re-bind leaves the current one advertising.
	if len(b.Redistribute) > 0 {
		e.mu.Lock()
		other, conflict := e.claimedRDConflictLocked(b)
		e.mu.Unlock()
		if conflict {
			return claimedRDConflictError(b, other)
		}
	}
	// Replace any existing enablement so a re-bind updates cleanly instead of
	// hitting EnableVRF's already-enabled check, which would leave the exporter
	// advertising while the handler rolls the manager binding back (desync).
	// Holding opMu across the remove-then-enable makes this atomic against a
	// concurrent AddVRF / RemoveVRF for the same VRF.
	if len(b.Redistribute) == 0 {
		if e.keepIRBOnlyOnEmptyRedistribute(b) || e.demoteToIRBOnly(b) {
			return nil
		}
		e.removeVRFLocked(b.VRFName, dropPersistedRecords)
		return nil
	}
	if promoted, err := e.tryPromoteIRBOnly(b); err != nil {
		return err
	} else if promoted {
		return nil
	}
	if err := e.checkRebind(b); err != nil {
		return err
	}
	irbUsed := e.irbUsedBy(b.VRFName)
	e.removeVRFLocked(b.VRFName, keepPersistedRecords)
	if err := e.enableAndWatch(b, true); err != nil {
		return err
	}
	if irbUsed {
		e.mu.Lock()
		if st, ok := e.vrfs[b.VRFName]; ok {
			st.irbUsed = true
		}
		e.mu.Unlock()
	}
	return nil
}

// vrfAdvertiseUnchanged reports whether re-enabling b would produce the
// same VPNv4/VPNv6 advertisements and SIDs as the current state, so AddVRF
// can skip a needless flap. It compares the binding fields that shape
// origination first (RD, export RTs, default locator, MaxPrefixes,
// redistribute set, endpoint behavior), and that the SIDs are still of the
// default locator as it is registered now (l3SIDsCurrentLocked), and only
// resolves the device when those match -- the
// remaining trigger is a VRF netdev recreated under the same name with a
// new ifindex/table. A transient resolve failure on an otherwise-unchanged
// binding is treated as unchanged so a momentary netlink error does not
// tear a working VRF down; a later re-bind reconciles once resolve recovers.
func (e *Exporter) vrfAdvertiseUnchanged(b vrfbgp.Binding) bool {
	// Defensive Normalize so a unit-test caller (or a future bypass of
	// AddVRF's pre-Normalize step) compares the same synthesized per-family
	// view that st.binding holds.
	b = b.Normalize()
	e.mu.Lock()
	st, ok := e.vrfs[b.VRFName]
	sidsCurrent := ok && (b.EndpointBehavior != 0 || e.l3SIDsCurrentLocked(st, b.DefaultLocator))
	e.mu.Unlock()
	if !ok || st.irbOnly || !sidsCurrent {
		return false
	}
	// The SIDs name the VRF object (VRFID). VRFSaved is not compared: a SID
	// installed as Unknown stays so until the binding changes.
	if st.binding.RD != b.RD || st.binding.VRFID != b.VRFID ||
		(b.EndpointBehavior == 0 && st.binding.DefaultLocator != b.DefaultLocator) ||
		st.binding.MaxPrefixes != b.MaxPrefixes ||
		st.binding.EndpointBehavior != b.EndpointBehavior ||
		st.binding.EVPNRT5 != b.EVPNRT5 ||
		!sameStringSet(st.binding.ExportRTsForFamily(bgp.FamilyVPNv4), b.ExportRTsForFamily(bgp.FamilyVPNv4)) ||
		!sameStringSet(st.binding.ExportRTsForFamily(bgp.FamilyVPNv6), b.ExportRTsForFamily(bgp.FamilyVPNv6)) ||
		(b.EVPNRT5.Enabled && !sameStringSet(st.binding.ExportRTsForFamily(bgp.FamilyEVPN), b.ExportRTsForFamily(bgp.FamilyEVPN))) ||
		!sameStringSet(st.binding.Redistribute, b.Redistribute) {
		return false
	}
	ifindex, table, err := e.resolver.Resolve(b.VRFName)
	if err != nil {
		return true
	}
	return st.ifindex == ifindex && st.table == table
}

// enableAndWatch enables one VRF binding and registers its table with the
// watcher, disabling the VRF on a RegisterTable failure so no SID leaks. With
// replay=true it also has the watcher list the table's existing routes --
// needed for a runtime add, where the watcher's listing at Start did not
// cover a table registered now. The boot path (Start) passes
// replay=false: that replay already covers every table registered before Start.
func (e *Exporter) enableAndWatch(b vrfbgp.Binding, replay bool) error {
	table, err := e.EnableVRF(b)
	if err != nil {
		return err
	}
	err = e.watcher.RegisterTable(table, b.Redistribute)
	if err == nil && replay {
		// Have the watcher list the table's existing routes. It does so on
		// its own goroutine, so a VrfBgpBind RPC returns without waiting for
		// a full table walk, between two route events, under this
		// registration: a listing that a re-bind overtakes delivers nothing.
		// A listing that fails is retried.
		err = e.watcher.SyncTable(table)
		if err != nil {
			e.watcher.UnregisterTable(table)
		}
	}
	if err != nil {
		e.disableVRF(b.VRFName, keepPersistedRecords)
		return err
	}
	return nil
}

// RemoveVRF disables a VRF binding at runtime (e.g. from a VrfBgpUnbind RPC):
// it withdraws the VRF's advertised prefixes, releases its Endpoint SIDs, and
// unregisters the table from the watcher. A no-op for an unknown VRF.
func (e *Exporter) RemoveVRF(vrfName string) {
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.removeVRFLocked(vrfName, dropPersistedRecords)
}

// AdvertisedIfindex returns the ifindex of the VRF device that vrfName's
// state names (its SIDs decap into it, and its table is the one watched),
// and 0 when the exporter has no state for vrfName.
func (e *Exporter) AdvertisedIfindex(vrfName string) uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.vrfs[vrfName]; ok {
		return st.ifindex
	}
	return 0
}

func (e *Exporter) removeVRFLocked(vrfName string, policy recordPolicy) {
	if table, watched, ok := e.disableVRFWithWatch(vrfName, policy); ok && watched {
		e.watcher.UnregisterTable(table)
	}
}

// watcherSink is the exporter as its watcher's RouteSink.
type watcherSink struct{ e *Exporter }

// OnRoute is Exporter.OnRoute for a change that is still current. The watcher
// calls it without its lock, so a re-bind can replace the table's
// registration, and the VRF behind it, between the watcher's check and this
// call; the new registration may not redistribute the route's protocol, and
// would then never report its removal. A re-bind drops the registration
// between disabling the old VRF and enabling the new one, both under e.mu, so
// a route the watcher does not hold any more belongs to neither. A removal
// overtaken the same way passes, and finds nothing to remove.
func (s watcherSink) OnRoute(table uint32, prefix netip.Prefix, added bool) {
	s.e.mu.Lock()
	defer s.e.mu.Unlock()
	if s.e.watcher.Holds(table, prefix) != added {
		return
	}
	s.e.onRouteLocked(table, prefix, added)
}

// OnRoute reacts to a prefix appearing (added=true) or being removed
// (added=false) in a routing table. The RouteWatcher calls it through
// watcherSink. A main-table prefix is advertised as IPv6 unicast underlay; a
// prefix in a VRF table is advertised as a VPN route; a prefix in any other
// table is ignored.
func (e *Exporter) OnRoute(table uint32, prefix netip.Prefix, added bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onRouteLocked(table, prefix, added)
}

// onRouteLocked is OnRoute. The caller holds e.mu.
func (e *Exporter) onRouteLocked(table uint32, prefix netip.Prefix, added bool) {
	if e.underlay != nil && table == unix.RT_TABLE_MAIN {
		e.applyUnderlay(prefix, added)
		return
	}
	st, ok := e.byTable[table]
	if !ok {
		return
	}
	if st.claimed != nil {
		if !e.stopping {
			e.onClaimedRoute(st, prefix, added)
		}
		return
	}
	e.onBuiltinRoute(st, prefix, added)
}

// onBuiltinRoute is OnRoute for a VRF with the built-in End.DT4 / End.DT6
// (and optional EVPN RT5 / End.DT46) SIDs. The caller holds e.mu.
func (e *Exporter) onBuiltinRoute(st *vrfState, prefix netip.Prefix, added bool) {
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits())
	if !added {
		if e.builtinRemoveLocked(st, prefix) {
			e.setDirtyLocked(st.binding.VRFName, true)
		}
		return
	}
	// max_prefixes is a nondeterministic admission cap, not a deterministic
	// selection: which prefixes land under it follows dump/event order. One
	// held back is advertised when a withdraw frees a place, and one the
	// advertiser refused by the retry timer.
	if e.builtinAddLocked(st, prefix) {
		e.setDirtyLocked(st.binding.VRFName, true)
	}
}

// applyUnderlay advertises or withdraws a main-table prefix as an IPv6 unicast
// route. Only global IPv6 prefixes are eligible: link-local, the unspecified
// address, the default route, and IPv4 are never valid SRv6 underlay
// advertisements. The MaxPrefixes cap bounds the blast radius of a main-table
// route flood. The caller holds e.mu.
func (e *Exporter) applyUnderlay(prefix netip.Prefix, added bool) {
	addr := prefix.Addr().Unmap()
	if !addr.Is6() {
		return
	}
	if addr.IsLinkLocalUnicast() || addr.IsUnspecified() || prefix.Bits() == 0 {
		return
	}
	t := e.underlayTarget()
	var failed bool
	if added {
		failed = e.exportAddLocked(t, prefix)
	} else {
		failed = e.exportRemoveLocked(t, prefix)
	}
	if failed {
		e.setUnderlayDirtyLocked(true)
	}
}

// buildVPNRoute composes the VPNv4 / VPNv6 advertisement for a VRF-local
// prefix: the family and Endpoint SID follow the prefix's address family, the
// route targets and RD come from the binding, and the next hop is the
// configured PE address. The caller holds e.mu. It performs no I/O so it is the
// natural unit-test seam.
func (e *Exporter) buildVPNRoute(st *vrfState, prefix netip.Prefix) bgp.VPNRoute {
	addr := prefix.Addr().Unmap()
	family := bgp.FamilyVPNv6
	sid := st.v6SID
	if addr.Is4() {
		family = bgp.FamilyVPNv4
		sid = st.v4SID
	}
	// Normalize so a 4-in-6 address renders as a plain IPv4 prefix string.
	norm := netip.PrefixFrom(addr, prefix.Bits())
	// Per-AF RT lookup avoids attaching cross-family RTs (e.g. an EVPN RT
	// declared on the same binding ending up on a VPNv4 NLRI); the legacy
	// st.binding.ExportRTs is the union of every family's RTs.
	rts := st.binding.ExportRTsForFamily(family)
	r := bgp.VPNRoute{
		Family:  family,
		Prefix:  norm.String(),
		RD:      st.binding.RD,
		RTs:     rts,
		SRv6SID: sid.String(),
		NextHop: e.nextHop,
	}
	if c := st.claimed; c != nil {
		// The plugin's SID, its behavior codepoint and the structure the
		// plugin's SID was installed with, for either family: what the
		// behavior decapsulates is the plugin's to define.
		r.SRv6SID = c.current.sid.String()
		r.EndpointBehavior = st.binding.EndpointBehavior
		r.SIDStructure = c.current.structure
		return r
	}
	// The SID Structure Sub-Sub-TLV (RFC 9252 §3.2.1) takes its lengths
	// from the owning locator, except ArgumentLen: RFC 9252 §3.2.1.1 defines
	// it as the argument width of the advertised behavior, and End.DT4 /
	// End.DT6 use none -- the locator's argument space is layout, not
	// behavior. A uSID locator thus advertises 32/16/16/0, which is how the
	// peer recognizes a NEXT-C-SID service SID. The locator is the one the
	// SIDs were cut from, so a locator registered again under the name with
	// another layout does not describe them until the VRF is bound again.
	if src, ok := e.l3SourceOf(st); ok {
		r.SIDStructure = src.structure
		if src.behavior == locator.BehaviorReplaceCSID {
			if addr.Is4() {
				r.EndpointBehavior = bgp.BehaviorEndDT4ReplaceCSID
			} else {
				r.EndpointBehavior = bgp.BehaviorEndDT6ReplaceCSID
			}
		}
	}
	return r
}

// installEndpointSID mints a function from locatorName, builds the SID, and
// installs it into sid_function_map as an l3vrf endpoint owned by Vinbero
// (OwnerBuiltin). On any failure the function is returned to the pool so a
// failed install leaks nothing. Under a graceful restart the SID the earlier
// run installed for the same VRF name, device and behavior is taken back
// instead (RetainedSIDs); it is in the map already. A minted SID is recorded
// with the VRF's name (ServiceSIDRecords). The caller holds e.mu.
func (e *Exporter) installEndpointSID(ref sidhold.VRFRef, locatorName string, ifindex uint32, action uint8) (netip.Addr, error) {
	if sid, ok := e.retained.adopt(ref.Name, locatorName, ifindex, action); ok {
		return sid, nil
	}
	id := sidhold.VRF(ref, action)
	key := serviceSIDKey{vrf: ref.Name, action: action}
	sid, err := allocatePreferredOrNew(e.locators, e.sidOps, e.records, key, locatorName, id)
	if err != nil {
		return netip.Addr{}, err
	}
	entry := &bpf.SidFunctionEntry{Action: action}
	// The resolver accepts only a VRF device (netlink_resolver.go).
	aux := bpf.SidAuxMarkVrfDevice(bpf.NewSidAuxL3Vrf(ifindex))
	if err := e.sidOps.CreateSidFunctionAs(sid.String()+"/128", entry, aux, bpf.OwnerBuiltin, id); err != nil {
		e.locators.ReleaseSID(sid)
		return netip.Addr{}, err
	}
	e.records.put(sid, ref.Name, action)
	return sid, nil
}

// removeEndpointSID deletes the Endpoint SID from sid_function_map and returns
// its function to the locator pool. Best-effort: a delete failure is logged,
// not propagated, so teardown of the rest of the VRF still proceeds; the
// function is then kept, since the entry may still be installed. When
// dropRecord is false (daemon shutdown), the persisted ServiceSIDRecords entry
// is kept so the next start reuses the same SID. The caller holds e.mu.
//
// Before the sweep of a graceful restart, a SID the earlier run installed
// goes back to the retained SIDs instead (RetainedSIDs.giveBack): the peers
// may still hold the earlier routes naming it, and the sweep removes it.
// This covers every way a VRF that took one is disabled: an unbind, a failed
// enable, a re-bind.
func (e *Exporter) removeEndpointSID(sid netip.Addr, policy recordPolicy) {
	if e.retained.giveBack(sid) {
		return
	}
	prefix := sid.String() + "/128"
	if err := e.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil {
		if !removedDespiteError(e.sidOps, sid) {
			// The entry may still be installed: keep its function from the
			// next allocation, as removeL2SID does. It stays in use until a
			// restart.
			e.logger.Warn("delete Endpoint SID; keeping its function allocated", zap.String("sid", sid.String()), zap.Error(err))
			return
		}
		e.logger.Warn("delete Endpoint SID failed after the entry was removed; releasing its function",
			zap.String("sid", sid.String()), zap.Error(err))
	}
	if policy == dropPersistedRecords {
		e.records.drop(sid)
	}
	e.locators.ReleaseSID(sid)
}
