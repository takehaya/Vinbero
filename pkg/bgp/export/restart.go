package export

import (
	"fmt"
	"maps"
	"net/netip"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// sidInventory is what RetainSIDs reads from sid_function_map.
// *bpf.MapOperations satisfies it.
type sidInventory interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	GetSidFunctionOwner(triggerPrefix string) (bpf.OwnerTag, bool, error)
	GetSidAux(index uint32) (*bpf.SidAuxEntry, error)
}

// BridgeResolver resolves a bridge domain ID to its live Linux bridge device
// ifindex so RetainSIDs can verify retained End.DT2 / End.DT2M service SIDs
// still decapsulate into the same reconciled bridge device.
type BridgeResolver interface {
	ResolveBridge(bdID uint16) (ifindex uint32, ok bool)
}

// retainedSID is a service SID an earlier run's exporter installed: an
// End.DT4/End.DT6/End.DT46 of the VRF device ifindex, or an End.DT2/End.DT2M
// of bridge domain bdID and bridge device ifindex, minted from locator.
// vrf/bdID are empty/0 when no matching record names it: such a SID is never
// taken back.
type retainedSID struct {
	key     serviceKey
	locator string
	action  uint8
	ifindex uint32
	vrf     string
	bdID    uint16
	// auxIndex is the entry's aux index: a later write at the address,
	// by this run, gets another one, so it tells the earlier run's entry
	// from one written since.
	auxIndex uint16
}

func isRetainableServiceAction(action uint8) bool {
	return action == endpointActionDT4 || action == endpointActionDT6 || action == endpointActionDT46 ||
		action == endpointActionDT2U || action == endpointActionDT2M
}

// RetainedSIDs keeps the End.DT4 and End.DT6 service SIDs an earlier run's
// auto-advertise exporter left in the pinned sid_function_map, for a
// graceful restart. The peers may still hold that run's routes, and those
// name these SIDs. Each is reserved in its locator at once, before anything
// else allocates from it, and the exporter hands it back to the VRF it was
// minted for instead of minting a new one: a new SID could be the old one of
// another VRF, and that VRF's stale routes would then be decapsulated into
// this one. Sweep removes the ones no VRF took back, also when this run has
// no exporter at all.
//
// A VRF takes back an earlier run's SID only if it is the same VRF: the
// record of the SID (ServiceSIDRecords) names it, and the VRF's device is
// still the one the pinned entry decaps into. A SID whose recorded VRF no
// longer holds that device is removed at once, since the device now belongs
// to another VRF or to none. A SID without a record is kept until the sweep
// but taken back by no VRF.
type RetainedSIDs struct {
	mu       sync.Mutex
	sidOps   SidOps
	inv      sidInventory // nil when sidOps cannot read the map
	locators *locator.Manager
	records  *ServiceSIDRecords
	resolver VRFResolver
	bridges  BridgeResolver
	logger   *zap.Logger
	// On ordinary restart a stale entry and the saved allocation have
	// different lifetimes. Only boot pruning knows which services are gone.
	ordinaryRestart bool
	// kept are reserved and wait for a VRF; adopted were handed to one in
	// this run. orphans could not be reserved (their locator is gone, or
	// another holds the function): nothing can take them back, and Sweep
	// removes them without releasing a function.
	kept    map[netip.Addr]retainedSID
	adopted map[netip.Addr]retainedSID
	orphans map[netip.Addr]retainedSID
	swept   bool
	// pending and pendingOrphans are the kept SIDs and orphans pending
	// removal: the sweep has not removed them yet, they are still
	// installed and decapsulate into their earlier device, and a kept
	// one's function stays in use. Each Sweep tries them again; one ends
	// when it is removed, or when its entry is gone or is no longer the
	// earlier run's (written again since), which is then left alone.
	pending        map[netip.Addr]retainedSID
	pendingOrphans map[netip.Addr]retainedSID
}

// RetainSIDs finds and reserves the service SIDs an earlier run's exporter
// installed. Call it once the locators are registered and the VRF devices
// reconciled, and before anything allocates from the locators. sidOps must
// also read the map (sidInventory, as *bpf.MapOperations does); otherwise
// nothing is retained. records names the VRF each SID was minted for, and
// resolver finds the device that VRF has now; RetainSIDs forgets the records
// of the SIDs it does not keep.
func RetainSIDs(sidOps SidOps, locators *locator.Manager, records *ServiceSIDRecords, resolver VRFResolver, logger *zap.Logger) *RetainedSIDs {
	br, _ := resolver.(BridgeResolver)
	return RetainSIDsWithBridges(sidOps, locators, records, resolver, br, logger)
}

// RetainSIDsWithBridges is RetainSIDs with an explicit BridgeResolver for
// verifying retained EVPN L2 service SIDs (End.DT2 / End.DT2M).
func RetainSIDsWithBridges(sidOps SidOps, locators *locator.Manager, records *ServiceSIDRecords, resolver VRFResolver, bridges BridgeResolver, logger *zap.Logger) *RetainedSIDs {
	return retainSIDs(sidOps, locators, records, resolver, bridges, logger, false)
}

// RetainRecordedReplaceSIDs lets an ordinary restart migrate pinned service
// SIDs before sweeping them. Only saved REPLACE services are candidates.
// Call Sweep after boot export, without waiting for End-of-RIB.
func RetainRecordedReplaceSIDs(ops SidOps, locators *locator.Manager, records *ServiceSIDRecords, resolver VRFResolver, logger *zap.Logger) *RetainedSIDs {
	for _, loc := range locators.List() {
		if loc.Behavior == locator.BehaviorReplaceCSID {
			br, _ := resolver.(BridgeResolver)
			return retainSIDs(ops, locators, records, resolver, br, logger, true)
		}
	}
	return nil
}

func retainSIDs(sidOps SidOps, locators *locator.Manager, records *ServiceSIDRecords, resolver VRFResolver, bridges BridgeResolver, logger *zap.Logger, recordedReplaceOnly bool) *RetainedSIDs {
	r := &RetainedSIDs{
		ordinaryRestart: recordedReplaceOnly,
		sidOps:          sidOps,
		locators:        locators,
		records:         records,
		resolver:        resolver,
		bridges:         bridges,
		logger:          logger,
		kept:            make(map[netip.Addr]retainedSID),
		adopted:         make(map[netip.Addr]retainedSID),
		orphans:         make(map[netip.Addr]retainedSID),

		pending:        make(map[netip.Addr]retainedSID),
		pendingOrphans: make(map[netip.Addr]retainedSID),
	}
	inv, ok := sidOps.(sidInventory)
	if !ok {
		return r
	}
	r.inv = inv
	entries, err := inv.ListSidFunctions()
	if err != nil {
		logger.Error("graceful restart: list the service SIDs an earlier run installed; new ones are minted", zap.Error(err))
		return r
	}
	dropped := make(map[netip.Addr]struct{})
	sharing := byAddress(entries)
	for sid, prefixes := range sharing {
		key, ok := exporterKey(inv, entries, prefixes)
		if !ok || (recordedReplaceOnly && !r.recordedReplace(sid, key)) {
			continue
		}
		r.retain(inv, key, entries[key.prefix.String()], dropped, len(prefixes) > len(key.prefixes()))
	}
	if !recordedReplaceOnly {
		records.dropAll(dropped)
	}
	logger.Info("graceful restart: keeping the service SIDs of the earlier run",
		zap.Int("sids", len(r.kept)), zap.Int("unreserved", len(r.orphans)))
	return r
}

func (r *RetainedSIDs) recordedReplace(sid netip.Addr, key serviceKey) bool {
	if _, ok := r.records.lookup(sid); !ok {
		return false
	}
	loc, ok := r.locators.FindByContaining(sid)
	if !ok || loc.Behavior != locator.BehaviorReplaceCSID {
		return false
	}
	_, canonical := canonicalFunction(&loc, sid)
	return canonical && (key.prefix.Bits() == 128 || key.prefix == loc.FunctionRange(sid))
}

// retain reserves one address, even if the daemon stopped between
// installing the function prefix and retiring its old host entry.
func (r *RetainedSIDs) retain(inv sidInventory, key serviceKey, entry *bpf.SidFunctionEntry, dropped map[netip.Addr]struct{}, shared bool) {
	sid := key.prefix.Addr()
	rs, err := r.reserve(inv, sid, entry)
	if err != nil {
		r.logger.Warn("graceful restart: service SID of an earlier run cannot be taken back; it is removed at the sweep",
			zap.String("sid", key.prefix.String()), zap.Error(err))
		r.orphans[sid] = retainedSID{key: key, action: entry.Action, auxIndex: entry.AuxIndex}
		dropped[sid] = struct{}{}
		return
	}
	rs.key = key
	if key.prefix.Bits() != 128 {
		loc, _ := r.locators.Get(rs.locator)
		if loc.Behavior != locator.BehaviorReplaceCSID || loc.FunctionRange(sid) != key.prefix {
			// A changed layout cannot describe this entry. Keep it only for the sweep.
			rs.bdID = 0
			r.kept[sid] = rs
			return
		}
		if ops, ok := r.sidOps.(interface{ TrackRetainedServiceSID(bpf.ReplaceServiceSID) }); ok {
			rec, _ := r.records.lookup(sid)
			ops.TrackRetainedServiceSID(bpf.ReplaceServiceSID{
				Prefix: key.prefix, Width: loc.NodeLen + loc.FunctionLen, VRF: rec.VRF, BdID: rs.bdID,
			})
		}
	}
	if isL2ServiceAction(rs.action) {
		r.retainL2(sid, rs, dropped, shared)
		return
	}
	rs.vrf = r.recordedVRF(sid, rs.action)
	if rs.vrf != "" && !r.vrfHoldsDevice(sid, rs) {
		if r.removeNow(rs.key, shared) {
			dropped[sid] = struct{}{}
			return
		}
		rs.vrf = "" // still installed: kept for the sweep, taken back by none
	}
	r.kept[sid] = rs
}

func (r *RetainedSIDs) retainL2(sid netip.Addr, rs retainedSID, dropped map[netip.Addr]struct{}, shared bool) {
	rec, ok := r.records.lookup(sid)
	if !ok || rec.Action != rs.action || rec.BdID == 0 || rec.BdID != rs.bdID {
		r.logger.Info("graceful restart: no matching record names the bridge domain of an L2 service SID of the earlier run; no BD takes it back, and it is removed at the sweep",
			zap.String("sid", sid.String()), zap.Uint16("bd_id", rs.bdID))
		rs.bdID = 0
		r.kept[sid] = rs
		return
	}
	if !r.bridgeHoldsDevice(sid, rs) {
		if r.removeNow(rs.key, shared) {
			dropped[sid] = struct{}{}
			return
		}
		rs.bdID = 0 // still installed: kept for the sweep, taken back by none
		r.kept[sid] = rs
		return
	}
	rs.vrf = rec.VRF
	r.kept[sid] = rs
}

func (r *RetainedSIDs) bridgeHoldsDevice(sid netip.Addr, rs retainedSID) bool {
	if r.bridges == nil {
		return false
	}
	ifindex, ok := r.bridges.ResolveBridge(rs.bdID)
	if ok && ifindex == rs.ifindex {
		return true
	}
	r.logger.Warn("graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now",
		zap.String("sid", sid.String()), zap.Uint16("bd_id", rs.bdID),
		zap.Uint32("entry_ifindex", rs.ifindex), zap.Uint32("bridge_ifindex", ifindex), zap.Bool("found", ok))
	return false
}

// recordedVRF returns the VRF the record of sid names, or "" when there is
// no record for it with action.
func (r *RetainedSIDs) recordedVRF(sid netip.Addr, action uint8) string {
	rec, ok := r.records.lookup(sid)
	if !ok || rec.Action != action || rec.VRF == "" {
		r.logger.Info("graceful restart: no record names the VRF of a service SID of the earlier run; no VRF takes it back, and it is removed at the sweep",
			zap.String("sid", sid.String()))
		return ""
	}
	return rec.VRF
}

// vrfHoldsDevice reports whether rs's recorded VRF still has the device its
// entry decaps into. A VRF that cannot be resolved does not.
func (r *RetainedSIDs) vrfHoldsDevice(sid netip.Addr, rs retainedSID) bool {
	if r.resolver == nil {
		return false
	}
	ifindex, _, err := r.resolver.Resolve(rs.vrf)
	if err == nil && ifindex == rs.ifindex {
		return true
	}
	r.logger.Warn("graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now",
		zap.String("sid", sid.String()), zap.String("vrf", rs.vrf),
		zap.Uint32("entry_ifindex", rs.ifindex), zap.Uint32("vrf_ifindex", ifindex), zap.Error(err))
	return false
}

// removeNow deletes sid's entry and releases its function unless another
// entry at the address still uses it. It reports whether the entry is gone.
func (r *RetainedSIDs) removeNow(key serviceKey, shared bool) bool {
	if !r.delete(key) {
		return false
	}
	if !shared {
		r.locators.ReleaseSID(key.prefix.Addr())
	}
	return true
}

// Only the exporters create built-in service entries. Prefer the covering
// key if a previous migration installed both, regardless of iteration order.
func exporterKey(inv sidInventory, entries map[string]*bpf.SidFunctionEntry, prefixes []string) (serviceKey, bool) {
	var key serviceKey
	var host bool
	for _, prefix := range prefixes {
		if !isRetainableServiceAction(entries[prefix].Action) {
			continue
		}
		owner, found, err := inv.GetSidFunctionOwner(prefix)
		if err != nil || !found || owner != bpf.OwnerBuiltin {
			continue
		}
		p, _ := netip.ParsePrefix(prefix)
		host = host || p.Bits() == 128
		if !key.prefix.IsValid() || p.Bits() < key.prefix.Bits() {
			key.prefix = p
		}
	}
	key.alsoHost = host && key.prefix.Bits() != 128
	return key, key.prefix.IsValid()
}

func (r *RetainedSIDs) serviceSIDs() (map[string]retainedSID, error) {
	entries, err := r.inv.ListSidFunctions()
	if err != nil {
		return nil, err
	}
	out := make(map[string]retainedSID)
	for prefix, entry := range entries {
		if !isRetainableServiceAction(entry.Action) {
			continue
		}
		owner, found, err := r.inv.GetSidFunctionOwner(prefix)
		if err != nil {
			return nil, fmt.Errorf("owner of %s: %w", prefix, err)
		}
		if !found || owner != bpf.OwnerBuiltin {
			continue
		}
		aux, err := r.inv.GetSidAux(uint32(entry.AuxIndex))
		if err != nil {
			return nil, fmt.Errorf("aux of %s: %w", prefix, err)
		}
		rs := retainedSID{action: entry.Action, auxIndex: entry.AuxIndex}
		if isL2ServiceAction(entry.Action) {
			rs.bdID, rs.ifindex = bpf.SidAuxL2Data(aux)
		} else {
			rs.ifindex = bpf.SidAuxL3VrfData(aux)
		}
		out[prefix] = rs
	}
	return out, nil
}

// reserve takes sid's function in the locator that contains it.
func (r *RetainedSIDs) reserve(inv sidInventory, sid netip.Addr, entry *bpf.SidFunctionEntry) (retainedSID, error) {
	loc, ok := r.locators.FindByContaining(sid)
	if !ok {
		return retainedSID{}, fmt.Errorf("no registered locator contains it")
	}
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return retainedSID{}, fmt.Errorf("not a SID of locator %q", loc.Name)
	}
	if built, berr := loc.BuildSID(fn); berr != nil || built != sid {
		return retainedSID{}, fmt.Errorf("not a function SID of locator %q", loc.Name)
	}
	aux, err := inv.GetSidAux(uint32(entry.AuxIndex))
	if err != nil {
		return retainedSID{}, fmt.Errorf("read aux: %w", err)
	}
	if _, _, err := r.locators.AllocateSID(loc.Name, &fn); err != nil {
		return retainedSID{}, fmt.Errorf("reserve function %d of locator %q: %w", fn, loc.Name, err)
	}
	rs := retainedSID{locator: loc.Name, action: entry.Action, auxIndex: entry.AuxIndex}
	if isL2ServiceAction(entry.Action) {
		rs.bdID, rs.ifindex = bpf.SidAuxL2Data(aux)
	} else {
		rs.ifindex = bpf.SidAuxL3VrfData(aux)
	}
	return rs, nil
}

// adopt hands a kept SID minted for vrf, that decaps into ifindex with
// action, from locatorName, to the caller, which owns it from now on like
// one it minted. The SID must still be bound to locatorName (boundTo).
func (r *RetainedSIDs) adopt(vrf, locatorName string, ifindex uint32, action uint8, inst serviceInstall, id sidhold.Identity) (netip.Addr, bool) {
	if r == nil || vrf == "" {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, k := range r.kept {
		if k.vrf == vrf && k.locator == locatorName && k.ifindex == ifindex && k.action == action && r.boundTo(sid, locatorName) {
			if !r.takeBackLocked(sid, k, inst, id) {
				continue
			}
			r.logger.Info("graceful restart: service SID of the earlier run kept",
				zap.String("sid", sid.String()), zap.String("vrf", vrf),
				zap.Uint32("vrf_ifindex", ifindex), zap.Uint8("action", action))
			return sid, true
		}
	}
	return netip.Addr{}, false
}

// A VRF can be recreated with the same name and device number.
// Check both keys of an interrupted move before adopting either one.
func (r *RetainedSIDs) takeBackLocked(sid netip.Addr, k retainedSID, inst serviceInstall, id sidhold.Identity) bool {
	loc, _ := r.locators.Get(k.locator)
	if loc.Behavior == locator.BehaviorReplaceCSID && !r.sameIdentityLocked(k, id) {
		return false
	}
	inst.migrate(sid, &k, id)
	if !r.checkIndicesLocked(sid, &k, loc) {
		r.kept[sid] = k // sweep the actual key if migration already ran
		return false
	}
	inst.keys[sid] = k.key
	delete(r.kept, sid)
	r.adopted[sid] = k
	return true
}

func (r *RetainedSIDs) sameIdentityLocked(k retainedSID, id sidhold.Identity) bool {
	check, ok := r.sidOps.(interface {
		CanAdoptServiceSID(string, sidhold.Identity) (bool, error)
	})
	if ok {
		for _, p := range k.key.prefixes() {
			if same, err := check.CanAdoptServiceSID(p, id); err != nil || !same {
				r.logger.Warn("cannot verify retained REPLACE service SID identity; allocating another SID", zap.String("prefix", p), zap.Error(err))
				return false
			}
		}
	}
	return true
}

// SweepInactive releases ordinary-restart reservations that cannot be
// adopted, once bindings are known and before boot export. Waiting until
// after export could exhaust a locator when its last functions change VRF.
// Under graceful restart these SIDs must instead wait for the GR sweep.
func (r *RetainedSIDs) SweepInactive(targets []ServiceSIDTarget, bindings *vrfbgp.Manager) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	active := make(map[serviceSIDKey]ServiceSIDTarget, len(targets))
	for _, t := range targets {
		active[keyForTarget(t)] = t
	}
	reclaim := make(map[netip.Addr]string)
	for sid, k := range r.kept {
		key := keyForRecord(ServiceSIDRecord{VRF: k.vrf, BdID: k.bdID, Action: k.action})
		t, ok := active[key]
		if ok && r.targetMatchesLocked(t, k, bindings) {
			if t.LocatorName == k.locator {
				continue
			}
			reclaim[sid] = t.LocatorName
		}
		delete(r.kept, sid)
		r.pending[sid] = k
	}
	if len(r.pending) > 0 {
		r.sweepKeptLocked(reclaim)
	}
}

func (r *RetainedSIDs) targetMatchesLocked(t ServiceSIDTarget, k retainedSID, bindings *vrfbgp.Manager) bool {
	b, ok := bindings.Get(t.VRF)
	if !ok {
		return false
	}
	id := sidhold.VRF(bindingVRF(b), t.Action)
	if isL2ServiceAction(t.Action) {
		id = sidhold.EVPN(bindingVRF(b), t.BdID, t.Action)
	}
	return r.sameIdentityLocked(k, id)
}

// An operator may have installed a longer prefix after the previous
// allocation. Check once at adoption and cache the decision for all routes.
func (r *RetainedSIDs) checkIndicesLocked(sid netip.Addr, k *retainedSID, loc locator.Locator) bool {
	reader, ok := r.sidOps.(interface {
		GetSidFunction(string) (*bpf.SidFunctionEntry, error)
	})
	if !ok || k.key.prefix.Bits() == 128 || k.key.alsoHost {
		return true
	}
	zero, all := bpf.ServiceSIDMatches(reader, sid, loc.NodeLen+loc.FunctionLen, bpf.SidFunctionEntry{Action: k.action, AuxIndex: k.auxIndex})
	k.key.shadowed = !all
	if !all {
		r.logger.Warn("REPLACE service prefix does not serve all indices; cannot advertise its argument length", zap.String("sid", sid.String()), zap.Bool("argument_zero_matches", zero))
	}
	return zero
}

// boundTo reports whether sid is still bound to the locator named
// locatorName. A locator deleted with force and created again under the same
// name, with another prefix or layout, before the sweep no longer binds the
// SIDs reserved in the earlier one: such a SID is not one of its SIDs, so it
// stays kept for the sweep and the caller mints a new one. A locator created
// again with the same layout takes the installed SID in again
// (AddLocatorAndClaim), and it is handed back.
func (r *RetainedSIDs) boundTo(sid netip.Addr, locatorName string) bool {
	b, ok := r.locators.BindingOf(sid)
	return ok && b.LocatorName == locatorName
}

// adoptL2 hands a kept L2 service SID (End.DT2 or End.DT2M) minted for bdID,
// that decaps into bridgeIfindex with action, from locatorName, to the EVPN
// exporter, which owns it from now on like one it minted. The SID must still
// be bound to locatorName (boundTo).
func (r *RetainedSIDs) adoptL2(bdID uint16, locatorName string, bridgeIfindex uint32, action uint8, inst serviceInstall, id sidhold.Identity) (netip.Addr, bool) {
	if r == nil || bdID == 0 {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, k := range r.kept {
		if k.bdID == bdID && k.locator == locatorName && k.ifindex == bridgeIfindex && k.action == action && r.boundTo(sid, locatorName) {
			if !r.takeBackLocked(sid, k, inst, id) {
				continue
			}
			r.logger.Info("graceful restart: L2 service SID of the earlier run kept",
				zap.String("sid", sid.String()), zap.Uint16("bd_id", bdID),
				zap.Uint32("bridge_ifindex", bridgeIfindex), zap.Uint8("action", action))
			return sid, true
		}
	}
	return netip.Addr{}, false
}

// giveBack returns an adopted SID to the kept ones, for a rollback: the
// enable that took it failed, and the earlier routes naming it still need
// it. It reports false for a SID that was not adopted, and after the sweep:
// then no earlier route names it any more, and the caller removes it.
func (r *RetainedSIDs) giveBack(sid netip.Addr) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	k, ok := r.adopted[sid]
	if !ok || r.swept {
		return false
	}
	delete(r.adopted, sid)
	r.kept[sid] = k
	return true
}

// Sweep removes the earlier-run SIDs no VRF took back, and returns how many
// it removed: their VRF is gone or no longer advertised, so nothing this run
// advertises names them. Call it once the routes the peers held from the
// earlier run have been replaced, with the applier's sweep. From then on no
// VRF takes an earlier SID back. A SID whose delete fails stays pending
// (Pending), and each later call tries it again, until it is removed or its
// entry is no longer the earlier run's.
func (r *RetainedSIDs) Sweep() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.swept {
		r.swept = true
		maps.Copy(r.pending, r.kept)
		maps.Copy(r.pendingOrphans, r.orphans)
		clear(r.kept)
		clear(r.orphans)
	}
	if len(r.pending) == 0 && len(r.pendingOrphans) == 0 {
		return 0
	}
	return r.sweepKeptLocked(nil) + r.sweepOrphansLocked()
}

// Pending reports how many earlier-run SIDs the sweep could not remove yet.
func (r *RetainedSIDs) Pending() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending) + len(r.pendingOrphans)
}

// ClaimOrphan promotes an earlier-run orphan SID that a newly registered
// locator just bound into the kept/pending set so Sweep deletes the stale
// entry and releases its binding rather than treating it as a new allocation.
func (r *RetainedSIDs) ClaimOrphan(sid netip.Addr) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if o, ok := r.orphans[sid]; ok {
		delete(r.orphans, sid)
		r.kept[sid] = o
		return
	}
	if o, ok := r.pendingOrphans[sid]; ok {
		delete(r.pendingOrphans, sid)
		r.pending[sid] = o
	}
}

// ActiveSIDs protects records awaiting the graceful restart sweep from
// boot pruning. On ordinary restart the exporters alone name active SIDs,
// even if a stale entry still awaits a retry.
func (r *RetainedSIDs) ActiveSIDs() []netip.Addr {
	if r == nil || r.ordinaryRestart {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]netip.Addr, 0, len(r.kept)+len(r.adopted)+len(r.pending))
	for sid := range r.kept {
		out = append(out, sid)
	}
	for sid := range r.adopted {
		out = append(out, sid)
	}
	for sid := range r.pending {
		out = append(out, sid)
	}
	return out
}

func (r *RetainedSIDs) sweepKeptLocked(reclaim map[netip.Addr]string) int {
	current := r.currentServiceSIDs()
	idx := buildSweepShareIndex(r.inv, r.locators)
	n := 0
	for sid, k := range r.pending {
		if !r.stillEarlierRun(current, sid, k) {
			delete(r.pending, sid)
			continue
		}
		if !r.delete(k.key) {
			continue
		}
		delete(r.pending, sid)
		if !r.ordinaryRestart {
			r.records.drop(sid)
		}
		n++
		if idx != nil {
			idx.releaseAfterSweep(k.key, r.locators, reclaim[sid])
		}
	}
	return n
}

// Retention binds the longest locator. MarkInstalledSIDs also occupies the
// function in the configured parent. Give that slot back to ReserveTargets
// for the same service, even if a longer entry shadows a nonzero index.
// Install checks the range again and can fall back to the saved /128.
// A sibling at the address itself still needs the binding.
func (idx *sweepShareIndex) releaseAfterSweep(key serviceKey, locators *locator.Manager, reclaim string) {
	sid := key.prefix.Addr()
	shared := idx.releaseCheckAndDrop(key, locators)
	if reclaim != "" && idx.byAddr[sid] == 0 {
		if loc, ok := locators.Get(reclaim); ok && loc.Behavior == locator.BehaviorReplaceCSID {
			if fn, ok := canonicalFunction(&loc, sid); ok {
				locators.ReleaseOccupied(reclaim, fn)
				shared = false
			}
		}
	}
	if !shared {
		locators.ReleaseSID(sid)
	}
}

// sweepShareIndex indexes installed sid_function_map prefixes once per Sweep
// by masked address and locator FunctionRange so sweepKeptLocked checks shared
// functions in O(1) without rescanning the BPF map for each removed SID.
type sweepShareIndex struct {
	prefixes map[string]struct{}
	byAddr   map[netip.Addr]int
	byRange  map[netip.Prefix]int
	locs     []locator.Locator
}

func buildSweepShareIndex(inv sidInventory, locators *locator.Manager) *sweepShareIndex {
	if inv == nil {
		return nil
	}
	entries, err := inv.ListSidFunctions()
	if err != nil {
		return nil
	}
	idx := &sweepShareIndex{
		prefixes: make(map[string]struct{}, len(entries)),
		byAddr:   make(map[netip.Addr]int, len(entries)),
		byRange:  make(map[netip.Prefix]int, len(entries)),
		locs:     locators.List(),
	}
	for prefix := range entries {
		idx.prefixes[prefix] = struct{}{}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			continue
		}
		addr := p.Masked().Addr()
		idx.byAddr[addr]++
		for i := range idx.locs {
			if idx.locs[i].Prefix.Contains(addr) {
				idx.byRange[idx.locs[i].FunctionRange(addr)]++
			}
		}
	}
	return idx
}

func (idx *sweepShareIndex) releaseCheckAndDrop(key serviceKey, locators *locator.Manager) bool {
	sid := key.prefix.Addr()
	for _, self := range key.prefixes() {
		if _, existed := idx.prefixes[self]; existed {
			delete(idx.prefixes, self)
			idx.byAddr[sid]--
			for i := range idx.locs {
				if idx.locs[i].Prefix.Contains(sid) {
					idx.byRange[idx.locs[i].FunctionRange(sid)]--
				}
			}
		}
	}
	if idx.byAddr[sid] > 0 {
		return true
	}
	if b, bound := locators.BindingOf(sid); bound {
		if loc, ok := locators.Get(b.LocatorName); ok {
			if idx.byRange[loc.FunctionRange(sid)] > 0 {
				return true
			}
		}
	}
	return false
}

func (r *RetainedSIDs) sweepOrphansLocked() int {
	current := r.currentServiceSIDs()
	n := 0
	for sid, o := range r.pendingOrphans {
		if !r.stillEarlierRun(current, sid, o) {
			delete(r.pendingOrphans, sid)
			continue
		}
		// Its locator was registered again since and the function
		// allocated: the new holder writes the address next, which ends
		// this removal; if it gives the function back instead, a later
		// pass removes the entry.
		if _, bound := r.locators.BindingOf(sid); bound {
			continue
		}
		if r.delete(o.key) {
			delete(r.pendingOrphans, sid)
			n++
		}
	}
	return n
}

// currentServiceSIDs is serviceSIDs for the sweep, nil when the map cannot be
// read: the sweep then removes the kept SIDs unchecked, as left in place
// they would decap into their old VRF devices for good.
func (r *RetainedSIDs) currentServiceSIDs() map[string]retainedSID {
	if r.inv == nil {
		return nil
	}
	sids, err := r.serviceSIDs()
	if err != nil {
		r.logger.Warn("graceful restart: read the service SIDs before the sweep; removing the kept ones unchecked", zap.Error(err))
		return nil
	}
	return sids
}

// stillEarlierRun reports whether sid's entry is still the one the earlier
// run left: the same action and aux index, and for a kept SID the same VRF
// device (an orphan's device is not known; it is 0). Another VRF can hold it
// by now (its locator was force-deleted and added again, and the function
// allocated anew), or an operator removed it; the sweep then leaves both the
// entry and the function alone, and the removal ends. With current nil it
// reports true.
func (r *RetainedSIDs) stillEarlierRun(current map[string]retainedSID, sid netip.Addr, k retainedSID) bool {
	if current == nil {
		return true
	}
	cur, ok := current[k.key.prefix.String()]
	if ok && cur.action == k.action && cur.auxIndex == k.auxIndex &&
		(k.ifindex == 0 || cur.ifindex == k.ifindex) && (k.bdID == 0 || cur.bdID == k.bdID) {
		return true
	}
	r.logger.Info("graceful restart: a kept service SID was changed since the boot; the sweep leaves it",
		zap.String("sid", sid.String()), zap.Bool("present", ok))
	return false
}

// delete removes sid's entry and reports whether it is gone. A delete that
// failed after removing the entry (on its owner row) counts as done: the
// entry no longer decaps, and its aux index may already be another's.
func (r *RetainedSIDs) delete(key serviceKey) bool {
	for _, prefix := range key.prefixes() {
		if !r.deletePrefix(prefix) {
			return false
		}
	}
	return true
}

func (r *RetainedSIDs) deletePrefix(prefix string) bool {
	if err := r.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil {
		if r.inv != nil && entryGone(r.inv, prefix) {
			r.logger.Warn("graceful restart: removing a service SID of the earlier run failed after the entry was gone; counted as removed",
				zap.String("sid", prefix), zap.Error(err))
			return true
		}
		r.logger.Warn("graceful restart: remove a service SID of the earlier run; it still decaps into its earlier VRF device and is tried again",
			zap.String("sid", prefix), zap.Error(err))
		return false
	}
	return true
}
