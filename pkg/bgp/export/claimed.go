package export

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// claimedRetryInterval is the delay before the first retry of a VRF or the
// underlay whose advertise or withdraw failed, of a claimed-behavior VRF
// whose SID could not be checked, and of a withdrawal DisableVRF could not
// complete. Each
// retry that leaves work behind doubles the delay, up to
// claimedRetryMaxInterval; once nothing is left, the timer stops and the
// delay starts over.
var (
	claimedRetryInterval    = 200 * time.Millisecond
	claimedRetryMaxInterval = 10 * time.Second
	// claimedRetryAfterFunc arms the retry timer; tests replace it to see
	// the delay.
	claimedRetryAfterFunc = time.AfterFunc
)

// ErrExporterDetached is returned by ReconcileClaimedVRFsFor when the exporter
// was detached for graceful restart while claimed-behavior routes remain
// advertised, signaling that the underlying SID dispatch entry must be kept.
var ErrExporterDetached = errors.New("bgp exporter detached for graceful restart; routes remain advertised")

// ErrExporterStopping is returned by ReconcileClaimedVRFsFor when Stop is
// still draining matching claimed-behavior routes, signaling that the
// underlying SID dispatch entry must not be removed yet.
var ErrExporterStopping = errors.New("bgp exporter stopping; claimed routes remain advertised")

// ClaimedSIDResolver reports the service SID a control-plane plugin serves a
// VRF with under an endpoint behavior it claims, and that SID's structure.
// ok=false means no plugin vouches for one right now. The plugin manager
// (pkg/cplane) satisfies it; tests supply a fake.
//
// It is called with the exporter's lock held, so it must not call back into
// the exporter.
type ClaimedSIDResolver interface {
	ResolveClaimedVRFSID(vrfName string, behavior uint16) (sid netip.Addr, structure bgp.SIDStructure, ok bool)
}

// claimedSIDCheckedResolver is an optional extension implemented by resolvers
// that can tell a failed read of the data plane from an absent SID. On error
// the exporter still fails closed (withdraws) and keeps the VRF marked for
// the retry timer, which checks again once the read succeeds.
type claimedSIDCheckedResolver interface {
	ResolveClaimedVRFSIDChecked(vrfName string, behavior uint16) (sid netip.Addr, structure bgp.SIDStructure, ok bool, err error)
}

// claimedPath is the service SID a route of a claimed-behavior VRF names.
type claimedPath struct {
	sid       netip.Addr
	structure bgp.SIDStructure
}

// claimedState is the export bookkeeping of a VRF whose binding names a
// plugin's endpoint behavior. The exporter mints no SID for it: the routes
// name the SID the claiming plugin holds for decapsulation into the VRF, and
// exist only while the resolver vouches for one (fail-closed).
//
// The prefixes the VRF table holds, advertised or not, are the vrfState's
// (prefixExport.local): they are remembered so the VRF can be advertised
// once the plugin's SID appears, whatever order the plugin and the routes
// come in.
type claimedState struct {
	// current is what the resolver last answered; the zero value while it
	// answers no.
	current claimedPath
	// sent is the path each advertised prefix was last advertised with, so a
	// prefix whose re-advertisement failed after the SID changed is retried
	// on the next reconcile instead of being taken for up to date.
	sent map[bgp.RouteKey]claimedPath
}

func newClaimedState() *claimedState {
	return &claimedState{
		sent: make(map[bgp.RouteKey]claimedPath),
	}
}

// SetClaimedSIDResolver sets what resolves the SID of a VRF bound to a
// claimed endpoint behavior. Without one such a VRF advertises nothing.
// Call it before Start.
func (e *Exporter) SetClaimedSIDResolver(r ClaimedSIDResolver) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.claimedSIDs = r
}

// pendingWithdrawal records a VPN route whose withdrawal failed during
// DisableVRF or Close, tied to the VRF and endpoint behavior (0 for the
// built-in SIDs) that originated it so an unrelated VRF's SID removal or
// claim change is not blocked by it. key is the RouteKey to withdraw; the pendingWithdraw map
// itself is keyed by its wire identity (canonicalPendingKey).
type pendingWithdrawal struct {
	vrf      string
	behavior uint16
	key      bgp.RouteKey
}

type rdCanonicalizer interface {
	CanonicalRD(rd string) (string, error)
}

// canonicalRD renders rd the way the wire has it, so two spellings of one
// route distinguisher compare equal. The advertiser renders it when it can;
// otherwise the numeric forms are normalized here.
func (e *Exporter) canonicalRD(rd string) string {
	if rd == "" {
		return rd
	}
	if c, ok := e.advertiser.(rdCanonicalizer); ok {
		if canon, err := c.CanonicalRD(rd); err == nil {
			return canon
		}
		return rd
	}
	if canon, ok := canonicalizeRDNumeric(rd); ok {
		return canon
	}
	return rd
}

// canonicalPendingKey is the wire identity of a route key: a later
// advertisement of the same route under another spelling of its RD or
// prefix must cancel the pending withdrawal, not be withdrawn by it.
func (e *Exporter) canonicalPendingKey(key bgp.RouteKey) bgp.RouteKey {
	key.RD = e.canonicalRD(key.RD)
	if key.Prefix != "" {
		if p, err := netip.ParsePrefix(key.Prefix); err == nil {
			key.Prefix = p.Masked().String()
		}
	}
	return key
}

func canonicalizeRDNumeric(rd string) (string, bool) {
	id, err := vpnid.Parse(rd)
	if err != nil {
		return rd, false
	}
	return id.String(), true
}

func (e *Exporter) addPendingWithdrawLocked(key bgp.RouteKey, meta pendingWithdrawal) {
	meta.key = key
	e.pendingWithdraw[e.canonicalPendingKey(key)] = meta
	e.scheduleRetryLocked()
}

func (e *Exporter) deletePendingWithdrawLocked(key bgp.RouteKey) {
	if len(e.pendingWithdraw) == 0 {
		return
	}
	wire := e.canonicalPendingKey(key)
	if _, ok := e.pendingWithdraw[wire]; !ok {
		return
	}
	delete(e.pendingWithdraw, wire)
	e.scheduleRetryLocked()
}

// setDirtyLocked marks vrfName for the retry timer, or clears it.
// The caller holds e.mu.
func (e *Exporter) setDirtyLocked(vrfName string, dirty bool) {
	if !dirty {
		if _, ok := e.dirtyVRFs[vrfName]; ok {
			delete(e.dirtyVRFs, vrfName)
			e.scheduleRetryLocked()
		}
		return
	}
	e.dirtyVRFs[vrfName] = struct{}{}
	e.scheduleRetryLocked()
}

// setUnderlayDirtyLocked marks the underlay for the retry timer, or clears
// it. The caller holds e.mu.
func (e *Exporter) setUnderlayDirtyLocked(dirty bool) {
	if e.underlay == nil || e.underlay.dirty == dirty {
		return
	}
	e.underlay.dirty = dirty
	e.scheduleRetryLocked()
}

func (e *Exporter) hasRetryWorkLocked() bool {
	return len(e.dirtyVRFs) > 0 || len(e.pendingWithdraw) > 0 || len(e.pendingEVPNRT5Withdraw) > 0 ||
		(e.underlay != nil && e.underlay.dirty)
}

// scheduleRetryLocked keeps the retry timer in step with the work left: it
// arms the timer, with the current delay, when there is work and none is
// armed, and stops it and starts the delay over when nothing is left. While
// a retry runs, the retry itself arms the next one once it knows the delay.
// The caller holds e.mu.
func (e *Exporter) scheduleRetryLocked() {
	if e.stopping || e.retrying {
		return
	}
	if !e.hasRetryWorkLocked() {
		e.stopRetryTimerLocked()
		e.retryBackoff = 0
		return
	}
	if e.retryTimer != nil {
		return
	}
	e.retryBackoff = max(e.retryBackoff, claimedRetryInterval)
	e.retryGen++
	gen := e.retryGen
	e.retryTimer = claimedRetryAfterFunc(e.retryBackoff, func() { e.runRetryTimer(gen) })
}

// stopRetryTimerLocked stops the retry timer. A callback of it that has
// already fired and waits for e.mu finds itself superseded and does nothing.
// The caller holds e.mu.
func (e *Exporter) stopRetryTimerLocked() {
	if e.retryTimer != nil {
		e.retryTimer.Stop()
		e.retryTimer = nil
	}
	e.retryGen++
}

// runRetryTimer retries every pending withdrawal and reconciles every VRF
// marked dirty and the underlay, then arms the next retry with a doubled
// delay if anything is left. gen is the arm it belongs to.
func (e *Exporter) runRetryTimer(gen uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen != e.retryGen || e.stopping {
		return
	}
	e.retryTimer = nil
	e.retrying = true
	_ = e.retryPendingWithdrawsLocked("", nil)
	e.retryPendingEVPNRT5WithdrawsLocked()
	for _, name := range slices.Sorted(maps.Keys(e.dirtyVRFs)) {
		st, ok := e.vrfs[name]
		switch {
		case !ok:
			delete(e.dirtyVRFs, name)
		case st.claimed != nil:
			_ = e.syncClaimedLocked(st)
		default:
			e.setDirtyLocked(name, e.builtinReconcileLocked(st))
		}
	}
	if e.underlay != nil && e.underlay.dirty {
		e.underlay.dirty = e.exportReconcileLocked(e.underlayTarget())
	}
	e.retrying = false
	if e.hasRetryWorkLocked() {
		e.retryBackoff = min(2*e.retryBackoff, claimedRetryMaxInterval)
	}
	e.scheduleRetryLocked()
}

// matchesClaimedScope reports whether a withdrawal error for (vrf, behavior)
// belongs to the caller's target scope. An empty vrfName and empty behaviors
// list matches every claimed VRF. A route of a VRF with the built-in SIDs
// (behavior 0) is in no scope: it names no plugin's SID.
func matchesClaimedScope(targetVRF string, targetBehaviors []uint16, vrf string, behavior uint16) bool {
	if behavior == 0 {
		return false
	}
	if targetVRF == "" && len(targetBehaviors) == 0 {
		return true
	}
	if targetVRF != "" && vrf == targetVRF {
		return true
	}
	return slices.Contains(targetBehaviors, behavior)
}

// RefreshClaimedVRFs reconciles every VRF bound to a claimed endpoint
// behavior against what the resolver answers now. Callers that need to know
// whether a required withdrawal failed call ReconcileClaimedVRFsFor.
func (e *Exporter) RefreshClaimedVRFs() {
	_ = e.ReconcileClaimedVRFsFor("", nil)
}

// ReconcileClaimedVRFsFor reconciles the claimed-behavior VRFs matching
// vrfName or behaviors (every claimed VRF when both are empty) against what
// the resolver answers now, after retrying pending withdrawals. It returns
// a non-nil error only when a withdrawal for the requested scope failed or is
// still pending, so the caller can keep the SID, its dispatch entry or its
// endpoint program until the routes naming it are gone; an unrelated VRF
// cannot block it.
//
// After Detach (graceful restart) it originates nothing and returns
// ErrExporterDetached whenever matching claimed routes remain advertised or
// pending. During or after Stop it originates nothing, retries every pending
// withdrawal (those of VRFs with the built-in SIDs too), and returns a
// withdrawal error in the requested scope, or ErrExporterStopping while
// matching claimed routes remain advertised.
func (e *Exporter) ReconcileClaimedVRFsFor(vrfName string, behaviors []uint16) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.detached {
		if e.hasRetainedClaimedRoutesLocked(vrfName, behaviors) {
			return ErrExporterDetached
		}
		return nil
	}
	if e.stopping {
		if err := e.retryPendingWithdrawsLocked(vrfName, behaviors); err != nil {
			return err
		}
		if e.hasRetainedClaimedRoutesLocked(vrfName, behaviors) {
			return ErrExporterStopping
		}
		return nil
	}
	firstErr := e.retryPendingWithdrawsLocked(vrfName, behaviors)
	for _, name := range slices.Sorted(maps.Keys(e.vrfs)) {
		st := e.vrfs[name]
		if st.claimed == nil || !matchesClaimedScope(vrfName, behaviors, name, st.binding.EndpointBehavior) {
			continue
		}
		if err := e.syncClaimedLocked(st); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (e *Exporter) hasRetainedClaimedRoutesLocked(vrfName string, behaviors []uint16) bool {
	for name, st := range e.vrfs {
		if st.claimed != nil && len(st.advertised) > 0 &&
			matchesClaimedScope(vrfName, behaviors, name, st.binding.EndpointBehavior) {
			return true
		}
	}
	for _, meta := range e.pendingWithdraw {
		if matchesClaimedScope(vrfName, behaviors, meta.vrf, meta.behavior) {
			return true
		}
	}
	return false
}

// resolveClaimedLocked asks the resolver for st's SID. No resolver is the
// same as one that answers no. readErr is true when the resolver could not
// read the data plane: the answer is no, and the VRF is retried. The caller
// holds e.mu.
func (e *Exporter) resolveClaimedLocked(st *vrfState) (path claimedPath, ok bool, readErr bool) {
	if e.claimedSIDs == nil {
		return claimedPath{}, false, false
	}
	vrf, behavior := st.binding.VRFName, st.binding.EndpointBehavior
	var (
		sid       netip.Addr
		structure bgp.SIDStructure
	)
	if checked, isChecked := e.claimedSIDs.(claimedSIDCheckedResolver); isChecked {
		var err error
		sid, structure, ok, err = checked.ResolveClaimedVRFSIDChecked(vrf, behavior)
		if err != nil {
			e.logger.Warn("could not check the plugin SID of a VRF bound to a claimed endpoint behavior; withdrawing and retrying",
				zap.String("vrf", vrf), zap.Uint16("endpoint_behavior", behavior), zap.Error(err))
			return claimedPath{}, false, true
		}
	} else {
		sid, structure, ok = e.claimedSIDs.ResolveClaimedVRFSID(vrf, behavior)
	}
	if !ok || !sid.IsValid() {
		return claimedPath{}, false, false
	}
	return claimedPath{sid: sid, structure: structure}, true, false
}

// syncClaimedLocked resolves st's SID and reconciles the VRF against it. It
// returns the first withdrawal error if any required withdrawal failed. The
// caller holds e.mu.
func (e *Exporter) syncClaimedLocked(st *vrfState) error {
	path, ok, readErr := e.resolveClaimedLocked(st)
	return e.reconcileClaimedLocked(st, path, ok, readErr)
}

// reconcileClaimedLocked makes what st advertises match the resolver's
// answer: nothing when it answered no, otherwise every local prefix with
// path. A VRF with a failed operation (or a resolver that could not read the
// data plane) stays marked for the retry timer. It returns the first
// withdrawal error if any required withdrawal failed. The caller holds e.mu.
func (e *Exporter) reconcileClaimedLocked(st *vrfState, path claimedPath, ok, readErr bool) error {
	c := st.claimed
	vrf, behavior := st.binding.VRFName, st.binding.EndpointBehavior
	if !ok {
		if c.current.sid.IsValid() {
			e.logger.Warn("no plugin SID serves the VRF's claimed endpoint behavior any more; withdrawing its VRF-local prefixes",
				zap.String("vrf", vrf), zap.Uint16("endpoint_behavior", behavior),
				zap.String("sid", c.current.sid.String()), zap.Int("prefixes", len(st.advertised)))
		}
		c.current = claimedPath{}
		// Nothing is advertised without a SID, so nothing waits for a place
		// either; the reconcile that follows a new SID fills waiting again.
		clear(st.waiting)
		err := e.withdrawClaimedKeysLocked(st, slices.Collect(maps.Keys(st.advertised)))
		e.setDirtyLocked(vrf, err != nil || readErr)
		return err
	}
	if c.current != path {
		e.logger.Info("plugin SID resolved for the VRF's claimed endpoint behavior; advertising its VRF-local prefixes",
			zap.String("vrf", vrf), zap.Uint16("endpoint_behavior", behavior),
			zap.String("sid", path.sid.String()), zap.Int("prefixes", len(st.local)))
		c.current = path
	}
	// Withdraw what the table no longer holds first, so max_prefixes frees
	// its places before the waiting prefixes are considered. Those go in
	// prefix order, so which of them a cap admits does not follow map order.
	wanted := make(map[bgp.RouteKey]struct{}, len(st.local))
	for p := range st.local {
		wanted[e.buildVPNRoute(st, p).Key()] = struct{}{}
	}
	var unwanted []bgp.RouteKey
	for key := range st.advertised {
		if _, keep := wanted[key]; !keep {
			unwanted = append(unwanted, key)
		}
	}
	firstErr := e.withdrawClaimedKeysLocked(st, unwanted)
	failed := firstErr != nil
	for _, p := range slices.SortedFunc(maps.Keys(st.local), comparePrefixes) {
		err, advFailed := e.advertiseClaimedLocked(st, p)
		failed = failed || advFailed
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	e.setDirtyLocked(vrf, failed)
	return firstErr
}

// onClaimedRoute is OnRoute for a VRF bound to a claimed endpoint behavior.
// It records the prefix and asks the resolver again before originating
// anything: a route is only ever advertised with a SID the plugin vouches
// for at that moment. The caller holds e.mu.
func (e *Exporter) onClaimedRoute(st *vrfState, prefix netip.Prefix, added bool) {
	c := st.claimed
	prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits())
	if added {
		st.local[prefix] = struct{}{}
	} else {
		delete(st.local, prefix)
		delete(st.waiting, prefix)
		delete(st.refused, prefix)
	}
	path, ok, readErr := e.resolveClaimedLocked(st)
	if !ok && !c.current.sid.IsValid() {
		// Already withdrawn, or the withdrawals failed and the retry timer
		// owns them; the prefix is remembered for when a SID appears.
		if readErr {
			e.setDirtyLocked(st.binding.VRFName, true)
		}
		return
	}
	if !ok || path != c.current {
		// The SID went away or changed: the whole VRF follows, this prefix
		// included.
		_ = e.reconcileClaimedLocked(st, path, ok, readErr)
		return
	}
	if added {
		if _, failed := e.advertiseClaimedLocked(st, prefix); failed {
			e.setDirtyLocked(st.binding.VRFName, true)
		}
		return
	}
	if err := e.withdrawClaimedLocked(st, e.buildVPNRoute(st, prefix).Key()); err != nil {
		e.setDirtyLocked(st.binding.VRFName, true)
		return
	}
	// A withdraw that freed a place under max_prefixes: a prefix the cap
	// held back takes it.
	if e.claimedRefillLocked(st) {
		e.setDirtyLocked(st.binding.VRFName, true)
	}
}

// claimedRefillLocked advertises the prefixes max_prefixes held back,
// smallest first, while the cap leaves room, as builtinRefillLocked does for
// a VRF with the built-in SIDs: a removal takes the next waiting prefix
// without building the routes of the whole table. It reports whether an advertise failed; the
// retry reconciles the VRF then. The caller holds e.mu.
func (e *Exporter) claimedRefillLocked(st *vrfState) (failed bool) {
	room := func() bool {
		return st.binding.MaxPrefixes == 0 || uint32(len(st.advertised)) < st.binding.MaxPrefixes
	}
	advertise := func(p netip.Prefix) bool {
		_, failed := e.advertiseClaimedLocked(st, p)
		return failed
	}
	if refillWaiting(st.waiting, comparePrefixes, room, advertise) {
		return true
	}
	if len(st.waiting) > 0 && !st.atLimit {
		e.logger.Warn("VRF prefix limit reached; capping auto-advertise",
			zap.String("vrf", st.binding.VRFName),
			zap.Uint32("max", st.binding.MaxPrefixes))
		st.atLimit = true
	}
	return false
}

// advertiseClaimedLocked advertises one local prefix of st with the current
// path. A prefix still advertised with an earlier path that cannot be
// advertised again is withdrawn, so a route does not keep naming a SID the
// plugin no longer serves the VRF with; the error of that withdrawal is
// returned. failed reports any failed operation. The caller holds e.mu.
func (e *Exporter) advertiseClaimedLocked(st *vrfState, prefix netip.Prefix) (withdrawErr error, failed bool) {
	c := st.claimed
	vr := e.buildVPNRoute(st, prefix)
	key := vr.Key()
	_, have := st.advertised[key]
	if have && c.sent[key] == c.current {
		return nil, false
	}
	if len(vr.RTs) == 0 {
		// As for a built-in VRF: a VPN route without a route target is
		// imported nowhere.
		e.logger.Warn("VRF prefix has no export RTs for its family; skip auto-advertise",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", vr.Prefix),
			zap.String("family", vr.Family.String()))
		if have {
			err := e.withdrawClaimedLocked(st, key)
			return err, err != nil
		}
		return nil, false
	}
	if !have && st.binding.MaxPrefixes > 0 && uint32(len(st.advertised)) >= st.binding.MaxPrefixes {
		st.waiting[prefix] = struct{}{}
		if !st.atLimit {
			e.logger.Warn("VRF prefix limit reached; capping auto-advertise",
				zap.String("vrf", st.binding.VRFName),
				zap.Uint32("max", st.binding.MaxPrefixes))
			st.atLimit = true
		}
		return nil, false
	}
	if err := e.advertiser.Advertise(context.Background(), vr); err != nil {
		logAdvertiseError(e.logger, st.refused, prefix, "advertise VRF-local prefix", err,
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", vr.Prefix))
		if have {
			return e.withdrawClaimedLocked(st, key), true
		}
		return nil, true
	}
	e.deletePendingWithdrawLocked(key)
	st.advertised[key] = struct{}{}
	delete(st.waiting, prefix)
	delete(st.refused, prefix)
	c.sent[key] = c.current
	e.logger.Info("auto-advertised VRF-local prefix",
		zap.String("vrf", st.binding.VRFName), zap.String("prefix", vr.Prefix),
		zap.String("sid", vr.SRv6SID), zap.Uint16("endpoint_behavior", vr.EndpointBehavior))
	return nil, false
}

// withdrawClaimedLocked withdraws one advertised route of st. A route that
// was never advertised is left alone, and one whose withdraw fails stays
// recorded so the next reconcile tries again. The caller holds e.mu.
func (e *Exporter) withdrawClaimedLocked(st *vrfState, key bgp.RouteKey) error {
	if _, ok := st.advertised[key]; !ok {
		return nil
	}
	if err := e.advertiser.Withdraw(context.Background(), key); err != nil {
		e.logger.Error("withdraw VRF-local prefix",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
		return err
	}
	delete(st.advertised, key)
	delete(st.claimed.sent, key)
	e.deletePendingWithdrawLocked(key)
	st.atLimit = false
	return nil
}

// withdrawClaimedKeysLocked withdraws keys of st in a stable order and
// returns the first error; a failed key stays advertised. The caller holds
// e.mu.
func (e *Exporter) withdrawClaimedKeysLocked(st *vrfState, keys []bgp.RouteKey) error {
	slices.SortFunc(keys, compareRouteKeys)
	var firstErr error
	for _, key := range keys {
		if err := e.withdrawClaimedLocked(st, key); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// retryPendingWithdrawsLocked retries every pending withdrawal,
// forgetting those that succeed, and returns the first error among entries
// matching (targetVRF, targetBehaviors). The caller holds e.mu.
func (e *Exporter) retryPendingWithdrawsLocked(targetVRF string, targetBehaviors []uint16) error {
	if len(e.pendingWithdraw) == 0 {
		return nil
	}
	var firstErr error
	wires := slices.SortedFunc(maps.Keys(e.pendingWithdraw), compareRouteKeys)
	keys := make([]bgp.RouteKey, len(wires))
	for i, wire := range wires {
		keys[i] = e.pendingWithdraw[wire].key
	}
	for i, err := range e.withdrawRoutes(keys) {
		wire := wires[i]
		meta := e.pendingWithdraw[wire]
		if err != nil {
			e.logger.Error("retry pending withdraw",
				zap.String("vrf", meta.vrf), zap.String("prefix", meta.key.Prefix),
				zap.String("rd", meta.key.RD), zap.Error(err))
			if firstErr == nil && matchesClaimedScope(targetVRF, targetBehaviors, meta.vrf, meta.behavior) {
				firstErr = err
			}
			continue
		}
		delete(e.pendingWithdraw, wire)
	}
	e.scheduleRetryLocked()
	return firstErr
}

// claimedRDConflictLocked returns the enabled VRF other than b's whose RD is
// b's when either of them is bound to a claimed endpoint behavior. The two
// would advertise the same prefix under one wire key, each with its own
// SID, and one VRF losing its SID would withdraw the other's route. VRFs that
// both use the built-in behavior are left as they are. The caller holds
// e.mu.
func (e *Exporter) claimedRDConflictLocked(b vrfbgp.Binding) (string, bool) {
	rd := e.canonicalRD(b.RD)
	for name, st := range e.vrfs {
		if name == b.VRFName || (b.EndpointBehavior == 0 && st.claimed == nil) {
			continue
		}
		if e.canonicalRD(st.binding.RD) == rd {
			return name, true
		}
	}
	return "", false
}

func claimedRDConflictError(b vrfbgp.Binding, other string) error {
	return fmt.Errorf("vrf %q: rd %s is already exported by vrf %q; a VRF bound to a plugin's endpoint behavior needs an rd of its own",
		b.VRFName, b.RD, other)
}

func compareRouteKeys(a, b bgp.RouteKey) int {
	return cmp.Or(
		cmp.Compare(a.Family, b.Family),
		strings.Compare(a.RD, b.RD),
		strings.Compare(a.Prefix, b.Prefix),
		strings.Compare(a.OpaqueKey, b.OpaqueKey),
	)
}

// comparePrefixes orders prefixes by address, then by length.
func comparePrefixes(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}
