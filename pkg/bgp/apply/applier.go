// Package apply turns decoded BGP route events into Vinbero data-plane
// state: VPNv4 / VPNv6 routes become headend_v4/v6_map encap entries,
// and IPv6 unicast routes are injected into the kernel FIB.
//
// Applier.Apply satisfies bgp.RouteHandler, so it can be passed
// straight to bgp.RouteSubscriber.Subscribe. It runs on a GoBGP
// goroutine and therefore reports failures to the log rather than to a
// caller.
package apply

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/prober"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// headendOps is shared with plugin reconciliation. It deliberately has no
// force-delete operation: the applier deletes only under its own owners.
type headendOps = headend.Writer

// Option configures an applier before it starts receiving routes.
type Option func(*Applier)

// WithHeadendWriter routes incremental headend updates through the same
// reconciler as control-plane plugins. Other data-plane surfaces stay on dp.
func WithHeadendWriter(writer headend.Writer) Option {
	return func(a *Applier) { a.headend = writer }
}

// WithInterfaceResolver overrides how unicast link-local next-hop interface
// zones (e.g. "fe80::1%veth0") are mapped to kernel ifindexes. Defaults to
// net.InterfaceByName.
func WithInterfaceResolver(fn func(string) (int, error)) Option {
	return func(a *Applier) {
		if fn != nil {
			a.resolveIface = fn
		}
	}
}

// WithSRPolicyIDStore wires the persistent store used to save and restore
// SR Policy {color, endpoint} -> policy_id mappings across daemon restarts.
func WithSRPolicyIDStore(store SRPolicyIDStore) Option {
	return func(a *Applier) { a.srPolicyStore = store }
}

// WithIRBNeighOps overrides how remote EVPN RT2 MAC+IP entries program kernel
// SVI NUD_PERMANENT | NTF_EXT_LEARNED neighbors. Defaults to Linux netlink.
func WithIRBNeighOps(ops IRBNeighOps) Option {
	return func(a *Applier) {
		if ops != nil {
			a.irbNeigh = ops
		}
	}
}

// mupOps is the subset of bpf.MapOperations the BGP MUP uplink path needs:
// the F-TEID maps (mup_uplink_v4/v6_map) that the H.M.GTP{4,6}.D_TEID
// behaviors read, and the ifindex -> uplink-instance map that scopes a
// packet's F-TEID lookup to its access interface's service instance. The
// downlink path reuses headendOps (H.Encaps into headend_v4_map), and the
// uplink gate is an ordinary headend_v4_map entry.
type mupOps interface {
	CreateMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, owner bpf.OwnerTag) error
	CreateMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	DeleteMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, teidPrefixBits uint8, owner bpf.OwnerTag) error
}

// dataPlane is the BPF map surface the applier writes: headend encap
// entries plus the SR Policy transport map. *bpf.MapOperations satisfies
// it; the narrow sub-interfaces keep the applier unit-testable.
type dataPlane interface {
	headendOps
	policyMapOps
	fdbBdOps
	mupOps
	ecmpOps
}

// Applier applies received BGP routes to the Vinbero data plane.
type Applier struct {
	headend     headendOps
	fdbBd       fdbBdOps
	mupUplink   mupOps
	ecmp        ecmpOps
	locators    *locator.Manager
	vrfBindings *vrfbgp.Manager
	fib         fib.Injector
	srcLocator  string
	localASN    uint32
	srPolicy    *srPolicyTable
	evpn        *evpnTable
	dfWait      time.Duration
	// prober mirrors the programmed ECMP groups into the liveness prober
	// (default: no-op). Swapped in via SetProber before the session starts.
	prober prober.Registry
	// vpnGroups aggregates the paths learned for each VPN prefix into one
	// ECMP group. vpnMu serializes route updates and reconciliation.
	vpnMu sync.Mutex
	// vpnQuiet and vpnQuietDenied, guarded by vpnMu, count import-RT denials
	// instead of logging each one while QuietVPNDenials runs.
	vpnQuiet       bool
	vpnQuietDenied int
	vpnGroups      *vpnGroupTable
	rt5GW          *rt5GWState
	// irbUnimported holds the route target sets of the RT2s with an L3 SID
	// that no L3 VRF imported, so each set is logged once
	// (noteIRBHostRouteUnimported). Guarded by vpnMu.
	irbUnimported map[string]struct{}
	// evpnL3DefaultLogged says noteEVPNL3Default has logged since EVPN L3
	// routes last were not default-allow. Guarded by vpnMu.
	evpnL3DefaultLogged bool
	// mupDefaultAllow forces every MUP session route through the historical
	// default-allow path even when some VRF binding has declared a mup_ipv*
	// family. It is the escape hatch for the asymmetric-expansion case where
	// adopting the new mup_ipv* form on ONE binding flips the global filter
	// on and drops every legacy binding's MUP traffic (legacyToFamilies
	// does not synthesize MUP entries). Set from bgp.global.mup_default_allow.
	mupDefaultAllow bool
	// builtinBehaviors are the endpoint behaviors the applier recognizes;
	// nil accepts every behavior. See WithBuiltinEndpointBehaviors.
	builtinBehaviors map[uint16]struct{}
	// claimedBehavior reports whether a plugin holds a codepoint; nil when
	// none can. See SetClaimedEndpointBehaviors.
	claimedBehavior atomic.Pointer[func(uint16) bool]
	// MUP receive state, guarded by mupMu: the GoBGP RouteHandler goroutine
	// applies routes (applyMUP), and VrfBgpService mutations re-reconcile
	// installed downlinks when a binding's GTP4 source prefix changes
	// (ReconcileMUPGTP4SrcForRD), so unlike the single-goroutine VPN state this is
	// touched from two goroutines. mupT1ST / mupT2ST hold each session's
	// full route plus the SID currently programmed for it (so an arriving /
	// withdrawn discovery route can reconcile the install). mupISD / mupDSD
	// are the segment-discovery tables a session resolves against (T1ST
	// against an ISD by endpoint, T2ST against a DSD by MUP segment id).
	// mupGateRefs counts how many uplink sessions share each endpoint's
	// H.M.GTP4.D_TEID gate in each VRF. mupGateDebt counts the references a
	// moved session could not release, and mupT1STStale the downlink
	// entries whose removal failed, with how it last failed; the tracked pass
	// retries both.
	// mupSlots records which session holds each data-plane entry that
	// sessions of several RDs share.
	// mupByRD indexes the sessions of each RD by what the GTP4 source
	// anchor of a downlink is chosen with (mupRDIndex).
	mupMu        sync.Mutex
	mupT1ST      map[mupT1STKey]*mupSessionState
	mupT2ST      map[mupT2STKey]*mupSessionState
	mupSlots     mupSlotTable
	mupByRD      map[string]*mupRDIndex
	mupISD       map[mupISDKey]*mupISDEntry
	mupDSD       map[mupDSDKey]*mupDSDEntry
	mupGateRefs  map[mupGateKey]int
	mupGateDebt  map[mupGateKey]int
	mupT1STStale map[mupT1STEntry]failureNote
	// mupGateFailures is how each failing write or release of a gate last
	// failed, so that one failing the same way at every pass is logged once.
	mupGateFailures map[mupGateFailureKey]failureNote
	mupRecovery     *mupStartupRecovery
	mupRetained     *retainedMUPState
	// evpnSerialMu orders EVPN live delivery (applyEVPN) and ReplayEVPN as a
	// whole across both L2 (evpnMu) and L3/RT5 (vpnMu) phases without nesting
	// evpnMu and vpnMu inside each other. Always acquired strictly outside
	// evpnMu and vpnMu.
	evpnSerialMu sync.Mutex
	// evpnMu serializes the EVPN receive state (evpnTable.peers/fdb/mcast)
	// between the GoBGP RouteHandler goroutine (applyEVPN) and a replay of
	// the loc-rib (ReplayEVPN, or the server's loc-rib replayer after the
	// EVPN import surface widens). Same pattern as mupMu.
	evpnMu sync.Mutex
	// trackedRetry asks for another ReconcileTracked pass (see
	// SetTrackedRetry). The receive path and the RPC-driven reconciles use
	// it when a write of tracked state failed; ReconcileTracked itself
	// reports its failures by its return value. unicastRetry is the same
	// for ReconcileUnicast (see SetUnicastRetry).
	trackedRetry, unicastRetry retryRequest
	// onCapacityFreed requests a tracked pass or a replay outside the
	// retry cool-down when a removal makes room for a failed write or
	// a refused route (see SetCapacityRetry).
	onCapacityFreed atomic.Pointer[func([]bgp.Family)]
	capacity        capacityRetry
	// onEarlierFDBRemoved is called when EVPN FDB entries of the earlier
	// run were removed without a route that rewrote them: by the restart
	// sweep or its retry, or with a segment peer that went before the
	// sweep. It is also called when MACs learned behind a removed peer
	// were removed (see SetEarlierFDBRemoved).
	onEarlierFDBRemoved atomic.Pointer[func()]
	// replaying is set while ReplayAndReconcile delivers its replay. The
	// tracked pass that follows the replay reports what failed, so those
	// deliveries do not ask for a retry of their own.
	replaying atomic.Bool
	// vpnWriteFailed and mupWriteFailed, guarded by vpnMu and mupMu (and
	// evpnTable.writeFailed by evpnMu), record that a tracked write failed
	// while the lock was held. The holder hands them to flushTrackedFailure
	// before it unlocks.
	vpnWriteFailed bool
	mupWriteFailed bool
	// retained is the earlier run's forwarding state, kept under graceful
	// restart until SweepRetained (guarded by vpnMu once routes arrive);
	// nil otherwise. unicast tracks the paths received for each unicast
	// prefix, the kernel routes this run installed, and those still to be
	// written again after a failure.
	retained      *retainedState
	srPolicyStore SRPolicyIDStore
	unicast       *unicastHeld
	irbNeigh      IRBNeighOps
	resolveIface  func(string) (int, error)
	logger        *zap.Logger
}

// NewApplier wires an Applier. srcLocator names the locator whose prefix
// supplies the SRv6 encapsulation source address (see plan §6-5).
// vrfBindings supplies the route-target import filter; an empty manager
// accepts every received route.
func NewApplier(dp dataPlane, locators *locator.Manager, vrfBindings *vrfbgp.Manager, fibInjector fib.Injector, srcLocator string, localASN uint32, logger *zap.Logger, options ...Option) *Applier {
	a := &Applier{
		headend:      dp,
		fdbBd:        dp,
		mupUplink:    dp,
		ecmp:         dp,
		locators:     locators,
		vrfBindings:  vrfBindings,
		fib:          fibInjector,
		srcLocator:   srcLocator,
		localASN:     localASN,
		srPolicy:     newSRPolicyTable(dp, logger),
		prober:       prober.Noop{},
		vpnGroups:    newVPNGroupTable(dp, localASN, logger),
		rt5GW:        newRT5GWState(),
		evpn:         newEVPNTable(),
		dfWait:       defaultDFWait,
		mupT1ST:      make(map[mupT1STKey]*mupSessionState),
		mupT2ST:      make(map[mupT2STKey]*mupSessionState),
		mupISD:       make(map[mupISDKey]*mupISDEntry),
		mupDSD:       make(map[mupDSDKey]*mupDSDEntry),
		mupGateRefs:  make(map[mupGateKey]int),
		mupGateDebt:  make(map[mupGateKey]int),
		mupT1STStale: make(map[mupT1STEntry]failureNote),
		unicast:      newUnicastHeld(),
		irbNeigh:     netlinkIRBNeighOps{},
		resolveIface: defaultResolveIface,
		logger:       logger.Named("bgp.apply"),
	}
	for _, option := range options {
		option(a)
	}
	// A policy whose map write or removal failed is retried by the tracked
	// pass; one that failed during a replay waits for the pass after it.
	a.srPolicy.onWriteFailed = func() {
		if !a.replaying.Load() {
			a.trackedRetry.ask()
		}
	}
	// A removal that freed room while a write waits asks for the tracked
	// pass at once, outside the retry's cool-down, as an ECMP group's
	// does; during a replay the pass after it makes the write.
	a.srPolicy.onRoomFreed = func() {
		if a.replaying.Load() {
			return
		}
		if f := a.onCapacityFreed.Load(); f != nil {
			(*f)(nil)
			return
		}
		a.trackedRetry.ask()
	}
	// Runs before the BGP session starts, so it cannot race a route event.
	// Under graceful restart, earlier-run forwarding state across all built-in
	// families is inventoried and retained until SweepRetained; without it,
	// startup sweeps clear earlier-run entries before routes arrive.
	if a.retained != nil {
		a.srPolicy.initGracefulRestart(a.srPolicyStore, true)
		a.seedEVPNGroupIDs()
		a.vpnGroups.reset()
		a.reserveTriggerGroups(dp)
		a.retainEarlierRun(dp)
		// The peers stay, and the MACs learned behind them. A MAC learned
		// behind a peer that is gone goes, as in any start, before its
		// index is given to another peer.
		a.evpn.learnedDangling = true
		a.removeLearnedBehind()
		a.flushTrackedFailure(&a.evpn.writeFailed)
	} else {
		a.srPolicy.initGracefulRestart(a.srPolicyStore, false)
		a.resetMUPOwned()
		a.flushTrackedFailure(&a.mupWriteFailed)
		a.resetEVPNGroups()
		if a.vpnGroups.reset() {
			a.trackedRetry.ask()
		}
		a.reserveTriggerGroups(dp)
		// After the groups, whose paths may name a policy id, are gone.
		a.srPolicy.removeEarlierRun()
		a.removeEarlierRunUnicast()
		// The SVI neighbours of the earlier run went at the start
		// (PurgeEarlierRunSVINeighbors).
	}
	return a
}

// Close stops background workers owned by the applier (such as the refused-route
// replay timer and asynchronous SR Policy ID persistence) and flushes any
// pending snapshot. Safe to call multiple times.
func (a *Applier) Close() {
	if a == nil {
		return
	}
	a.capacity.stop()
	a.vpnMu.Lock()
	if a.vpnGroups != nil {
		a.vpnGroups.stopRefusedReplay()
	}
	a.vpnMu.Unlock()
	// Finish a failed walk even if shutdown cancelled the tracked retry.
	// If it still fails, the next startup sweeps dangling learned MACs
	// before reuse, including holds in a shared allocator on reload.
	if a.evpn != nil {
		a.evpn.esMu.Lock()
		for esi := range a.evpn.linkRetries {
			a.finishLegacyRetryLocked(esi, "cancelled")
		}
		a.evpn.linkRetries = nil
		for esi := range a.evpn.dfTimers {
			a.evpn.dfTimers.cancel(esi)
		}
		a.evpn.esMu.Unlock()
	}
	a.evpnMu.Lock()
	if a.evpn != nil && (len(a.evpn.learnedBehind) != 0 || a.evpn.learnedDangling) {
		a.removeLearnedBehind()
	}
	a.evpnMu.Unlock()
	if a.srPolicy != nil {
		a.srPolicy.close()
	}
}

// SetMUPDefaultAllow toggles the MUP receive-side default-allow escape hatch.
// Set from bgp.global.mup_default_allow before BGP routes start arriving so
// the toggle is not racing applyMUP on a per-route basis.
func (a *Applier) SetMUPDefaultAllow(allow bool) { a.mupDefaultAllow = allow }

// CleanupFIB removes every kernel FIB route Vinbero installed for
// BGP-learned prefixes. Call it at shutdown after draining route delivery
// and stopping the kernel watcher. No new announcements may arrive while
// the kernel routes are removed. Nothing stays recorded, so neither a
// unicast pass still running nor a late withdraw installs a route again after
// it. It lists the routes until a listing has none it has not removed or
// tried to (listUntilNoneLeft), since a listing can miss one, and then
// removes the routes this run recorded (written, or still to be written or
// removed) that no listing showed. When the kernel's routes cannot be listed,
// it returns the listing's error, which says that routes outside that record,
// such as an earlier run's, were not checked. Headend map entries are owner-tagged and
// reconciled separately.
func (a *Applier) CleanupFIB() error {
	a.unicast.mu.Lock()
	recorded := a.unicast.recordedPrefixesLocked()
	a.unicast.forget()
	a.unicast.mu.Unlock()

	var errs []error
	tried := make(map[netip.Prefix]struct{})
	remove := func(p netip.Prefix) bool {
		if _, ok := tried[p]; ok {
			return false
		}
		tried[p] = struct{}{}
		if derr := a.fib.Delete(p); derr != nil {
			errs = append(errs, derr)
		}
		return true
	}
	err := a.listUntilNoneLeft(func(routes []fib.Route) bool {
		fresh := false
		for _, r := range routes {
			fresh = remove(r.Prefix) || fresh
		}
		return fresh
	})
	// A listing can succeed and still miss a route, so the routes this run
	// recorded are removed whatever the listings showed.
	for _, p := range recorded {
		remove(p)
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("list BGP FIB routes (removing the %d this run recorded; any other is not checked): %w",
			len(recorded), err))
	}
	if irbErr := a.cleanupIRBNeighbors(); irbErr != nil {
		errs = append(errs, irbErr)
	}
	return errors.Join(errs...)
}

// Apply is the bgp.RouteHandler entry point.
func (a *Applier) Apply(ev bgp.RouteEvent) {
	ev = a.ignoreArgumentSIDOfUnknownBehavior(ev)
	if ev.LLGRStale && ev.NoLLGR {
		// RFC 9494 §4.3 defense-in-depth: a route tagged NO_LLGR must not be
		// retained as stale.
		ev.IsWithdraw = true
	}
	switch {
	case ev.SRPolicy != nil:
		p := *ev.SRPolicy
		if ev.LLGRStale {
			p.Candidates = slices.Clone(p.Candidates)
			for i := range p.Candidates {
				p.Candidates[i].LLGRStale = true
			}
		}
		a.srPolicy.apply(p, ev.Source, ev.IsWithdraw)
	case ev.VPN != nil:
		a.applyVPN(ev.VPN, ev.Source, ev.IsWithdraw, ev.ExcludedVRFs, ev.LLGRStale)
	case ev.Unicast != nil:
		a.applyUnicast(ev.Unicast, ev.Source, ev.IsWithdraw, ev.LLGRStale)
	case ev.EVPN != nil:
		a.applyEVPN(ev)
	case ev.MUP != nil:
		a.applyMUP(ev.Family, ev.MUP, mupPathOrigin{source: ev.Source, llgrStale: ev.LLGRStale}, ev.IsWithdraw)
	}
}

// ApplyLocalSRPolicy installs or withdraws an operator-defined (origin
// local) SR Policy through the same state machine as BGP-received ones.
// It is the entry point for the SRPolicyService CRUD handlers.
func (a *Applier) ApplyLocalSRPolicy(p bgp.SRPolicy, withdraw bool) {
	a.srPolicy.apply(p, bgp.PathSource{}, withdraw)
}

// ListSRPolicies returns a snapshot of every known SR Policy (local and
// BGP), for SrPolicyService / vbctl introspection.
func (a *Applier) ListSRPolicies() []SRPolicySnapshot {
	return a.srPolicy.list()
}

// HasLocalSRPolicy reports whether an operator-defined SR Policy exists
// for {color, endpoint}. SrPolicyDelete uses it to reject removing a
// policy that is only known via BGP.
func (a *Applier) HasLocalSRPolicy(color uint32, endpoint netip.Addr) bool {
	return a.srPolicy.hasLocalCandidate(color, endpoint)
}

// ApplyLocalSRPolicyCapped installs a local SR Policy, rejecting a NEW one when
// it would exceed max (0 = unlimited). The count check and the install are
// atomic, so the SrPolicyService cap holds under concurrent RPCs. A policy
// whose sr_policy_map write fails is recorded all the same, and the tracked
// pass writes it (ListSRPolicies shows it inactive until then).
func (a *Applier) ApplyLocalSRPolicyCapped(p bgp.SRPolicy, max uint32) error {
	return a.srPolicy.applyLocalCapped(p, max)
}

// QuietVPNDenials runs replay with per-route import-RT denials summarized in
// one log line: VPN and EVPN RT5 routes no VRF imports, and EVPN RT1, RT2 and
// RT3 routes no bridge domain imports. A loc-rib replay revisits every route
// this PE does not import, so warning for each would repeat the whole rib.
// replay must hold off live VPN and EVPN delivery, as ReplayBuiltin does.
func (a *Applier) QuietVPNDenials(replay func() error) error {
	a.vpnMu.Lock()
	a.vpnQuiet, a.vpnQuietDenied = true, 0
	a.vpnMu.Unlock()
	a.evpnMu.Lock()
	a.evpn.quiet, a.evpn.quietDenied = true, 0
	a.evpnMu.Unlock()
	err := replay()
	a.vpnMu.Lock()
	denied := a.vpnQuietDenied
	a.vpnQuiet = false
	a.vpnMu.Unlock()
	a.evpnMu.Lock()
	evpnDenied := a.evpn.quietDenied
	a.evpn.quiet = false
	a.evpnMu.Unlock()
	if denied > 0 {
		a.logger.Info("VPN loc-rib replay dropped routes no VRF imports", zap.Int("routes", denied))
	}
	if evpnDenied > 0 {
		a.logger.Info("EVPN loc-rib replay dropped routes no bridge domain imports", zap.Int("routes", evpnDenied))
	}
	return err
}

// ReplayScope runs deliver, the delivery of a loc-rib replay, and must call
// it with live delivery of tracked families held off (demux.ReplayBuiltinScoped
// does). Unicast has its own retry pass (ReconcileUnicast).
type ReplayScope func(deliver func() error) error

// ReplayAndReconcile is the loc-rib replay the daemon runs off the RPC
// path: replay re-delivers the received routes through Apply inside the
// scope it is handed (with VPN denials summarized, see QuietVPNDenials),
// then ReconcileTracked writes what is still not in the data plane.
//
// The error says what a retry needs. A *TrackedWriteError (from
// ReconcileTracked) needs only another tracked pass. Any other error is the
// replay's own (reading the loc-rib failed) and needs the whole replay.
func (a *Applier) ReplayAndReconcile(replay func(scope ReplayScope) error) error {
	return a.ReplayFamiliesAndReconcile(nil, replay)
}

// ReplayFamiliesAndReconcile is ReplayAndReconcile with the families the
// snapshot covers, so even an empty snapshot can settle a capacity retry.
func (a *Applier) ReplayFamiliesAndReconcile(families []bgp.Family, replay func(scope ReplayScope) error) error {
	scope := func(deliver func() error) error {
		a.replaying.Store(true)
		defer a.replaying.Store(false)
		covered := a.capacity.beginReplay(families)
		err := deliver()
		a.finishCapacityReplay(covered, err)
		return err
	}
	var errs []error
	if err := a.QuietVPNDenials(func() error { return replay(scope) }); err != nil {
		errs = append(errs, err)
	}
	if err := a.ReconcileTracked(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// SetTrackedRetry installs what the applier calls to ask for another
// ReconcileTracked pass after a write of tracked state failed outside that
// pass: on the live receive path, or in a reconcile an RPC drove. f must
// not block or call back into the applier. It may be set while routes
// arrive (the RPC server is set up after the BGP session starts); if a write
// failed before then, f is called at once.
func (a *Applier) SetTrackedRetry(f func()) {
	a.trackedRetry.set(f)
}

// SetCapacityRetry installs what the applier calls when it freed room that
// something waits for. It removed an ECMP group or a VPN trigger while a VPN
// prefix waits for a write that failed, or an sr_policy_map entry while an SR
// Policy does: the failure may have been for want of that room (a full
// ecmp_group_map or sr_policy_map, a graceful restart whose earlier groups
// took the room), so f is called with no family and asks for the tracked
// pass. Or a removal made room for VPN routes a bound refused, which are not
// tracked: f is called with their families and asks for a replay of those,
// which runs the tracked pass after it. An RT4 refused at a membership limit
// asks for an EVPN replay the same way, once there is room for it (see
// evpnTable.esRefusedForeign). RT1 and MUP table releases are batched
// starting at ten seconds (capacityRetry). Replays run during the
// cool-down without resetting it for failed tracked writes.
// f must not block or call back into the applier. Any requests already
// due when f is set are handed to it then.
func (a *Applier) SetCapacityRetry(f func(replay []bgp.Family)) {
	a.onCapacityFreed.Store(&f)
	a.flushCapacityRetry()
	a.vpnMu.Lock()
	a.flushVPNFreedLocked()
	a.vpnMu.Unlock()
	a.evpnMu.Lock()
	a.handEVPNReplayOwedLocked()
	a.evpnMu.Unlock()
	a.evpn.esMu.Lock()
	a.handESReplayOwedLocked()
	a.evpn.esMu.Unlock()
}

// SetEarlierFDBRemoved installs what the applier calls after the restart
// sweep, the tracked pass that retries it, or the removal of a segment peer
// before the sweep removed FDB entries the earlier run wrote for EVPN
// routes, and after the MACs learned behind a removed peer were removed. A
// remote entry refuses the same MAC seen on a local bridge port: a MAC that
// moved there while the daemon was down, or since it was learned, was
// refused for as long as such an entry stood, so the caller runs the bridge
// FDB through the RT2 path again. f must not block or call back into the
// applier. Install it before routes arrive.
func (a *Applier) SetEarlierFDBRemoved(f func()) {
	a.onEarlierFDBRemoved.Store(&f)
}

// flushVPNFreedLocked hands what the holder of vpnMu freed to the capacity
// retry: the families with refused routes that have room now, and the
// tracked pass when a group or trigger was removed (vpnGroupTable.freed)
// while a destination waits for room. During a replay it
// leaves the record for the tracked pass that follows the replay. Callers
// hold vpnMu.
func (a *Applier) flushVPNFreedLocked() {
	t := a.vpnGroups
	if a.rt5GW.takeReplayOwed() {
		t.replay[bgp.FamilyEVPN] = struct{}{}
	}
	if a.replaying.Load() {
		return
	}
	f := a.onCapacityFreed.Load()
	if f == nil {
		return
	}
	tracked := t.freed && len(t.waiting) != 0
	t.freed = false
	families := slices.Sorted(maps.Keys(t.replay))
	clear(t.replay)
	if len(families) > 0 || tracked {
		(*f)(families)
	}
}

// flushTrackedFailure hands a recorded failure to the retry, and clears it.
// The caller holds the lock that guards *failed, if one does. Deliveries of a
// replay do not ask: the tracked pass after the replay reports what is still
// failing.
func (a *Applier) flushTrackedFailure(failed *bool) {
	if !*failed {
		return
	}
	*failed = false
	if a.replaying.Load() {
		return
	}
	a.trackedRetry.ask()
}

// vpnFailed and mupFailed record a failed tracked write and return false,
// for the reconciles to report it with. The caller holds vpnMu / mupMu.
func (a *Applier) vpnFailed() bool {
	a.vpnWriteFailed = true
	return false
}

func (a *Applier) mupFailed() bool {
	a.mupWriteFailed = true
	return false
}

// removeVPNPath drops one tracked path from one VRF's destination and
// reconciles what remains. It reports false when that reconcile failed and
// the data plane may still hold the path, along with what may hold it.
// Callers hold vpnMu.
func (a *Applier) removeVPNPath(dk vpnDestKey, pk vpnPathKey) (bool, stuckHold) {
	d, old := a.vpnGroups.remove(dk, pk)
	if d == nil {
		return true, holdsNothing
	}
	if old != nil {
		// The removal event carries no color or next hop, so the reference
		// recorded against the path is the only way to know which policy
		// to release.
		a.holdPolicy(d, old)
	}
	// A path never stamped is not in the data plane, and a group written
	// without the path holds nothing of it even when the trigger write then
	// failed, unless the trigger mirrors the path. The last path stays
	// recorded while the retirement fails, so that its withdraw retries it.
	gen := d.groupWrites
	ok := a.reconcileVPNGroup(dk, d) || a.vpnGroups.dests[dk] == nil ||
		(len(d.paths) > 0 && old != nil && !old.stamped) || d.writtenWithout(gen, pk)
	a.vpnGroups.roomAfterRemoval(dk)
	return ok, d.holdAfter(gen, old)
}

// removeVPNRoute takes one received path out of every VRF it is placed in
// except those in keep, and returns the VRFs it is still recorded in: those
// of keep, and those whose removal failed to reach the data plane. A VRF
// stays recorded until its removal succeeds, so another withdraw or UPDATE
// of the route retries it, as the tracked pass does. A withdraw passes no
// keep. Callers hold vpnMu.
func (a *Applier) removeVPNRoute(rk vpnRouteKey, keep []uint32) []uint32 {
	var left []uint32
	for _, v := range a.vpnGroups.placed[rk] {
		if slices.Contains(keep, v) {
			left = append(left, v)
			continue
		}
		dk := rk.dest(v)
		// A record the reconcile dropped says the data plane holds nothing
		// of the path any more (its trigger was removed, say).
		wasStuck := a.vpnGroups.isStuck(dk, rk)
		ok, hold := a.removeVPNPath(dk, rk.path)
		if ok || (wasStuck && !a.vpnGroups.isStuck(dk, rk)) {
			a.vpnGroups.unstick(dk, rk)
			continue
		}
		left = append(left, v)
		a.vpnGroups.stick(dk, rk, hold)
	}
	a.vpnGroups.setPlaced(rk, left)
	return left
}

// vpnImportVRFs returns the VRFs a received VPN route is placed in, and
// whether any VRF accepts it: every VRF whose binding imports one of its
// route targets, each with its own ECMP group and trigger. A family no
// binding declares is default-allow and places every route in the global
// VRF.
func (a *Applier) vpnImportVRFs(vr *bgp.VPNRoute) ([]uint32, bool) {
	targets, defaultAllow := a.vrfBindings.ImportTargetsForFamily(vr.RTs, vr.Family)
	if defaultAllow {
		return []uint32{vrf.GlobalVRFID}, true
	}
	if len(targets) == 0 {
		return nil, false
	}
	ids := make([]uint32, len(targets))
	for i, t := range targets {
		ids[i] = t.ID
	}
	return ids, true
}

// ImportVRFs is the VRFs a received VPN route is placed in: those whose
// binding imports one of its route targets, the global VRF when no binding
// declares the family, and none when the route matches no import RT. The
// demux uses it to tell which VRFs a plugin's claimed path takes over.
func (a *Applier) ImportVRFs(vr *bgp.VPNRoute) []uint32 {
	vrfs, _ := a.vpnImportVRFs(vr)
	return vrfs
}

// applyVPN places or removes one received path. excluded are VRFs that keep
// out of it although they import it (see bgp.RouteEvent.ExcludedVRFs).
func (a *Applier) applyVPN(vr *bgp.VPNRoute, src bgp.PathSource, withdraw bool, excluded []uint32, llgrStale bool) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	defer a.flushTrackedFailure(&a.vpnWriteFailed)
	defer a.flushVPNFreedLocked()
	// The VRF ids resolved below stay valid until the writes are done: a VRF
	// cannot start its deletion meanwhile (vrf.Manager.HoldIDs).
	release := a.vrfBindings.VRF().HoldIDs()
	defer release()
	rk := vpnRouteKey{family: vr.Family, prefix: vr.Prefix, path: vpnPathKey{rd: vr.RD, source: src}}
	if withdraw {
		// Withdraw bypasses the import-RT filter so a route accepted
		// earlier is always torn down, from every VRF it was placed in, and
		// drops only this path: the prefix survives on whatever other PEs
		// still advertise it. An entry a previous run wrote is not this
		// process's to find: the boot removes them all
		// (PurgeBuiltinHeadends) before the data plane is attached, or,
		// under graceful restart, SweepRetained removes the ones no route
		// wrote again.
		a.removeVPNRoute(rk, nil)
		return
	}
	// Import-RT filter: once any VRF binding declares this family, a
	// received route must carry an RT some VRF imports. A Manager with no
	// binding under fam keeps the historical default-allow, so vpnv4 /
	// vpnv6 gate independently as bindings arrive per family.
	vrfs, importAllowed := a.vpnImportVRFs(vr)
	if len(excluded) > 0 {
		// A plugin programs the prefix in these VRFs. The UPDATE replaces
		// the path's placement, so it also leaves the ones it was in.
		vrfs = slices.DeleteFunc(slices.Clone(vrfs), func(v uint32) bool { return slices.Contains(excluded, v) })
	}
	path, diagnostic := selectVPNPath(vr, importAllowed)
	switch diagnostic {
	case vpnImportDenied:
		if a.vpnQuiet {
			a.vpnQuietDenied++
			break
		}
		a.logger.Warn("VPN route matches no VRF import RT; dropping",
			zap.String("prefix", vr.Prefix), zap.Strings("rts", vr.RTs))
	case vpnSIDMissing:
		a.logger.Warn("VPN route has no usable SRv6 SID; removing any installed path",
			zap.String("prefix", vr.Prefix), zap.String("rd", vr.RD))
	case vpnSteeringInvalidNextHop:
		a.logger.Warn("colored VPN route has no parseable next hop; not steering",
			zap.String("prefix", vr.Prefix), zap.Uint32("color", vr.Color),
			zap.String("nexthop", vr.NextHop))
	case vpnSteeringNonIPv6NextHop:
		a.logger.Warn("colored VPN route next hop is not IPv6; not steering",
			zap.String("prefix", vr.Prefix), zap.Uint32("color", vr.Color),
			zap.String("nexthop", vr.NextHop))
	}
	if path == nil {
		a.removeVPNRoute(rk, nil)
		return
	}
	path.llgrStale = llgrStale
	a.placeVPNRoute(rk, path, vrfs)
}

// placeVPNRoute makes vrfs the VRFs that hold rk's path. A BGP UPDATE is an
// implicit replace: the VRFs that no longer import the route lose its path
// first, then every VRF that does takes the new one. Callers hold vpnMu.
func (a *Applier) placeVPNRoute(rk vpnRouteKey, path *vpnPath, vrfs []uint32) {
	perVRF := make(map[uint32]*vpnPath, len(vrfs))
	for _, v := range vrfs {
		p := *path
		perVRF[v] = &p
	}
	a.placeVPNRoutePerVRF(rk, vrfs, perVRF)
}

// placeVPNRoutePerVRF places a per-VRF resolved path for rk into each VRF in
// vrfs, removing rk from any VRF no longer present. Callers hold vpnMu.
func (a *Applier) placeVPNRoutePerVRF(rk vpnRouteKey, vrfs []uint32, paths map[uint32]*vpnPath) {
	var placed []uint32
	for _, v := range a.removeVPNRoute(rk, vrfs) {
		if !slices.Contains(vrfs, v) {
			placed = append(placed, v) // its removal is still to be retried
		}
	}
	for _, v := range vrfs {
		p := *paths[v]
		if a.upsertVPNPath(rk.dest(v), rk.path, &p) {
			placed = append(placed, v)
			a.vpnGroups.unstick(rk.dest(v), rk)
		} else if a.retryStuckRemoval(rk.dest(v), rk) {
			placed = append(placed, v) // pushed out before; its removal is still to be retried
		}
	}
	a.vpnGroups.setPlaced(rk, placed)
}

// retryStuckRemoval retries, for an UPDATE of rk that a bound refused, the
// removal of rk's earlier path from dk when it is still to be retried, as a
// withdraw would. It reports whether the removal is still to be retried.
// Callers hold vpnMu.
func (a *Applier) retryStuckRemoval(dk vpnDestKey, rk vpnRouteKey) bool {
	if !a.vpnGroups.isStuck(dk, rk) {
		return false
	}
	if d := a.vpnGroups.dests[dk]; d != nil {
		a.reconcileVPNGroup(dk, d)
	}
	return a.vpnGroups.isStuck(dk, rk)
}

// upsertVPNPath records one path in one VRF's destination and reconciles it.
// It reports false when a bound refused the path, which leaves the path out
// of that VRF. Callers hold vpnMu.
func (a *Applier) upsertVPNPath(dk vpnDestKey, pk vpnPathKey, path *vpnPath) bool {
	want := path.steer
	// The reference the path replaced had is held until the reconcile below
	// has written the group without it.
	was, old := a.vpnGroups.remove(dk, pk)
	if want != nil {
		a.srPolicy.ref(want.color, want.endpoint)
	}
	if old != nil {
		a.holdPolicy(was, old)
	}
	// The data plane may still hold the version this one replaces, or one
	// whose removal is still to be retried.
	rk := vpnRouteKey{family: dk.family, prefix: dk.prefix, path: pk}
	path.stamped = (old != nil && old.stamped) || a.vpnGroups.stuckHeld(dk, rk)
	path.grouped = (old != nil && old.grouped) || a.vpnGroups.stuck[dk][rk] == holdsGroup
	d, evicted, ok := a.vpnGroups.upsert(dk, pk, path)
	if !ok {
		// Refused by a bound. The reference just taken would otherwise pin
		// a policy no path holds.
		if want != nil {
			a.unrefVPNPolicyLocked(*want)
		}
		return false
	}
	// A record of a path the data plane cannot hold is kept only while d
	// waits for its retirement, which a path back in d ends.
	a.vpnGroups.dropUnheld(dk)
	if evicted != nil {
		a.holdPolicy(d, evicted.path)
	}
	if old != nil && compareVPNPaths(pk, path, pk, old) > 0 {
		// A path left out may come before this one now.
		a.vpnGroups.roomAfterMove(dk)
	}
	gen := d.groupWrites
	written := a.reconcileVPNGroup(dk, d)
	if evicted != nil {
		// Only a path the data plane may still hold has a removal to retry.
		a.evictVPNPath(dk, evicted.key, written || d.writtenWithout(gen, evicted.key), d.holdAfter(gen, evicted.path))
	}
	return true
}

// evictVPNPath drops the placement in dk's VRF of a path upsert pushed out of
// dk. While the group or the trigger may still hold the path (hold, unless gone),
// the record stays, as for a withdrawn path, so that its withdraw retries the
// write. Callers hold vpnMu.
func (a *Applier) evictVPNPath(dk vpnDestKey, pk vpnPathKey, gone bool, hold stuckHold) {
	rk := vpnRouteKey{family: dk.family, prefix: dk.prefix, path: pk}
	if !gone && hold != holdsNothing {
		a.vpnGroups.stick(dk, rk, hold)
		return
	}
	a.vpnGroups.setPlaced(rk, slices.DeleteFunc(slices.Clone(a.vpnGroups.placed[rk]), func(v uint32) bool { return v == dk.vrf }))
	a.vpnGroups.unstick(dk, rk)
}

// applyUnicast records or forgets the path src sent for a unicast prefix and
// brings the prefix's kernel route in line: one route, over a path some peer
// still announces (unicastHeld.nextHops has the order), removed with the last
// path. A withdraw that leaves the preferred path in use writes nothing, unless
// the prefix is pending. A withdraw of a prefix no path is recorded for still
// removes its route, which an earlier run may have left. A write that fails
// leaves the prefix pending, for the unicast pass to retry.
func (a *Applier) applyUnicast(ur *bgp.UnicastRoute, src bgp.PathSource, withdraw bool, llgrStale bool) {
	prefix, err := netip.ParsePrefix(ur.Prefix)
	if err != nil {
		a.logger.Error("parse unicast prefix",
			zap.String("prefix", ur.Prefix), zap.Error(err))
		return
	}
	prefix = prefix.Masked() // as the kernel keys it
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	var nextHop netip.Addr
	if !withdraw && ur.NextHop != "" {
		if nextHop, err = netip.ParseAddr(ur.NextHop); err != nil {
			a.logger.Error("parse unicast nexthop",
				zap.String("nexthop", ur.NextHop), zap.Error(err))
			if _, ok := u.paths[prefix][src]; !ok {
				return
			}
			// The UPDATE replaced the path src sent before.
			withdraw = true
		}
	}
	if withdraw {
		u.dropPath(prefix, src)
		if u.routed(prefix) {
			return
		}
	} else {
		u.setPath(prefix, src, nextHop, llgrStale)
	}
	if err := a.writeUnicastLocked(prefix); err != nil {
		a.logUnicastWriteError(prefix, err)
		return
	}
	if r, ok := u.installed[prefix]; ok {
		a.logger.Info("unicast route installed", r.logFields(prefix)...)
	}
}

// logUnicastWriteError logs the failed write of prefix's route with its
// prefix, unless the install awaits the copy of the main table, which the
// write after the copy is filled reports if it is refused again, or was
// logged already. Callers hold a.unicast.mu.
func (a *Applier) logUnicastWriteError(prefix netip.Prefix, err error) {
	switch {
	case errors.Is(err, errAwaitingCopy):
		a.logger.Debug("unicast route waits for the routes its next hops are resolved over", zap.String("prefix", prefix.String()), zap.Error(err))
	case errors.Is(err, errReported):
	case len(a.unicast.paths[prefix]) == 0:
		a.logger.Error("withdraw unicast route", zap.String("prefix", prefix.String()), zap.Error(err))
	default:
		a.logger.Error("install unicast route", zap.String("prefix", prefix.String()), zap.Error(err))
	}
}

// buildHeadendEntryFrom assembles the headend entry that encapsulates
// matching traffic towards the remote PE's SRv6 service SID, with src as
// the outer source. The single segment is the SID itself and the outer
// destination equals it; parsing the SID once via ParseSegments keeps
// DstAddr and Segments[0] byte-identical.
// reduced selects H.Encaps.Red -- for a single NEXT-C-SID service SID
// the data plane then emits no SRH (RFC 9800 reduced encapsulation).
// Callers resolve src (encapSource) once per reconcile and record it with
// what they wrote, so a moved source locator is seen as a change.
func buildHeadendEntryFrom(src [16]byte, sid string, reduced bool) (*bpf.HeadendEntry, error) {
	segments, numSegments, err := bpf.ParseSegments([]string{sid})
	if err != nil {
		return nil, fmt.Errorf("parse SRv6 SID %q: %w", sid, err)
	}
	mode := v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS
	if reduced {
		mode = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED
	}
	return &bpf.HeadendEntry{
		Mode:        uint8(mode),
		NumSegments: numSegments,
		SrcAddr:     src,
		DstAddr:     segments[0],
		Segments:    segments,
	}, nil
}

// encapSource returns the SRv6 encapsulation source address, taken from
// the prefix of the configured source locator.
func (a *Applier) encapSource() ([16]byte, error) {
	var zero [16]byte
	if a.srcLocator == "" {
		return zero, fmt.Errorf("bgp.global.source_locator is not configured")
	}
	loc, ok := a.locators.Get(a.srcLocator)
	if !ok {
		return zero, fmt.Errorf("source locator %q is not registered", a.srcLocator)
	}
	return loc.Prefix.Masked().Addr().As16(), nil
}

// createHeadend writes an imported route's entry. Imported routes yield to a
// local prefix of the VRF on the same prefix (bpf.HeadendFlagYieldsLocal).
func (a *Applier) createHeadend(vrfID uint32, fam bgp.Family, prefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	entry.Flags |= bpf.HeadendFlagYieldsLocal
	switch fam {
	case bgp.FamilyVPNv4:
		return a.headend.CreateHeadendV4In(vrfID, prefix, entry, owner)
	case bgp.FamilyVPNv6:
		return a.headend.CreateHeadendV6In(vrfID, prefix, entry, owner)
	default:
		return fmt.Errorf("unexpected VPN family %q", fam)
	}
}

func (a *Applier) deleteHeadend(vrfID uint32, fam bgp.Family, prefix string, owner bpf.OwnerTag) error {
	switch fam {
	case bgp.FamilyVPNv4:
		return a.headend.DeleteHeadendV4In(vrfID, prefix, owner)
	case bgp.FamilyVPNv6:
		return a.headend.DeleteHeadendV6In(vrfID, prefix, owner)
	default:
		return fmt.Errorf("unexpected VPN family %q", fam)
	}
}
