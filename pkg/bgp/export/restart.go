package export

import (
	"fmt"
	"maps"
	"net/netip"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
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
	r := &RetainedSIDs{
		sidOps:   sidOps,
		locators: locators,
		records:  records,
		resolver: resolver,
		bridges:  bridges,
		logger:   logger,
		kept:     make(map[netip.Addr]retainedSID),
		adopted:  make(map[netip.Addr]retainedSID),
		orphans:  make(map[netip.Addr]retainedSID),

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
	for prefix, entry := range entries {
		if !isRetainableServiceAction(entry.Action) {
			continue
		}
		r.retain(inv, prefix, entry, dropped)
	}
	records.dropAll(dropped)
	logger.Info("graceful restart: keeping the service SIDs of the earlier run",
		zap.Int("sids", len(r.kept)), zap.Int("unreserved", len(r.orphans)))
	return r
}

// retain records one earlier-run SID: kept when its function could be
// reserved, an orphan otherwise. A SID that is not the exporter's (another
// owner, not a /128) is skipped.
func (r *RetainedSIDs) retain(inv sidInventory, prefix string, entry *bpf.SidFunctionEntry, dropped map[netip.Addr]struct{}) {
	sid, ok := exporterSID(inv, prefix)
	if !ok {
		return
	}
	rs, err := r.reserve(inv, sid, entry)
	if err != nil {
		r.logger.Warn("graceful restart: service SID of an earlier run cannot be taken back; it is removed at the sweep",
			zap.String("sid", prefix), zap.Error(err))
		r.orphans[sid] = retainedSID{action: entry.Action, auxIndex: entry.AuxIndex}
		dropped[sid] = struct{}{}
		return
	}
	if isL2ServiceAction(rs.action) {
		r.retainL2(sid, rs, dropped)
		return
	}
	rs.vrf = r.recordedVRF(sid, rs.action)
	if rs.vrf != "" && !r.vrfHoldsDevice(sid, rs) {
		if r.removeNow(sid) {
			dropped[sid] = struct{}{}
			return
		}
		rs.vrf = "" // still installed: kept for the sweep, taken back by none
	}
	r.kept[sid] = rs
}

func (r *RetainedSIDs) retainL2(sid netip.Addr, rs retainedSID, dropped map[netip.Addr]struct{}) {
	rec, ok := r.records.lookup(sid)
	if !ok || rec.Action != rs.action || rec.BdID == 0 || rec.BdID != rs.bdID {
		r.logger.Info("graceful restart: no matching record names the bridge domain of an L2 service SID of the earlier run; no BD takes it back, and it is removed at the sweep",
			zap.String("sid", sid.String()), zap.Uint16("bd_id", rs.bdID))
		rs.bdID = 0
		r.kept[sid] = rs
		return
	}
	if !r.bridgeHoldsDevice(sid, rs) {
		if r.removeNow(sid) {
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
func (r *RetainedSIDs) removeNow(sid netip.Addr) bool {
	if !r.delete(sid) {
		return false
	}
	sharing, err := entriesByAddress(r.inv)
	if err != nil {
		return true
	}
	if b, bound := r.locators.BindingOf(sid); bound {
		r.locators.ReleaseOrRetarget(sid, b, otherPrefixes(sharing[sid], sid.String()+"/128"))
	}
	return true
}

// exporterSID returns the SID of prefix when its entry is the exporter's: a
// /128 owned by OwnerBuiltin.
func exporterSID(inv sidInventory, prefix string) (netip.Addr, bool) {
	owner, found, err := inv.GetSidFunctionOwner(prefix)
	p, perr := netip.ParsePrefix(prefix)
	if err != nil || !found || owner != bpf.OwnerBuiltin || perr != nil || p.Bits() != 128 {
		return netip.Addr{}, false
	}
	return p.Addr(), true
}

// serviceSIDs reads the exporter's End.DT4 and End.DT6 entries now in the
// map, by SID, with the action and VRF device each decaps into. Any read
// that fails fails it: a SID it could not read is not one that changed.
func (r *RetainedSIDs) serviceSIDs() (map[netip.Addr]retainedSID, error) {
	entries, err := r.inv.ListSidFunctions()
	if err != nil {
		return nil, err
	}
	out := make(map[netip.Addr]retainedSID)
	for prefix, entry := range entries {
		if !isRetainableServiceAction(entry.Action) {
			continue
		}
		owner, found, err := r.inv.GetSidFunctionOwner(prefix)
		if err != nil {
			return nil, fmt.Errorf("owner of %s: %w", prefix, err)
		}
		p, perr := netip.ParsePrefix(prefix)
		if !found || owner != bpf.OwnerBuiltin || perr != nil || p.Bits() != 128 {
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
		out[p.Addr()] = rs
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
func (r *RetainedSIDs) adopt(vrf, locatorName string, ifindex uint32, action uint8) (netip.Addr, bool) {
	if r == nil || vrf == "" {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, k := range r.kept {
		if k.vrf == vrf && k.locator == locatorName && k.ifindex == ifindex && k.action == action && r.boundTo(sid, locatorName) {
			delete(r.kept, sid)
			r.adopted[sid] = k
			r.logger.Info("graceful restart: service SID of the earlier run kept",
				zap.String("sid", sid.String()), zap.String("vrf", vrf),
				zap.Uint32("vrf_ifindex", ifindex), zap.Uint8("action", action))
			return sid, true
		}
	}
	return netip.Addr{}, false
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
func (r *RetainedSIDs) adoptL2(bdID uint16, locatorName string, bridgeIfindex uint32, action uint8) (netip.Addr, bool) {
	if r == nil || bdID == 0 {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, k := range r.kept {
		if k.bdID == bdID && k.locator == locatorName && k.ifindex == bridgeIfindex && k.action == action && r.boundTo(sid, locatorName) {
			delete(r.kept, sid)
			r.adopted[sid] = k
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
	return r.sweepKeptLocked() + r.sweepOrphansLocked()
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

// ActiveSIDs returns the earlier-run SIDs still tracked (kept, adopted, or
// pending removal), so boot-time record pruning leaves them for the sweep.
func (r *RetainedSIDs) ActiveSIDs() []netip.Addr {
	if r == nil {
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

func (r *RetainedSIDs) sweepKeptLocked() int {
	current := r.currentServiceSIDs()
	idx := buildSweepShareIndex(r.inv, r.locators)
	n := 0
	for sid, k := range r.pending {
		if !r.stillEarlierRun(current, sid, k) {
			delete(r.pending, sid)
			continue
		}
		if !r.delete(sid) {
			continue
		}
		delete(r.pending, sid)
		r.records.drop(sid)
		n++
		// Another entry at the address (a shorter prefix) or in the same
		// function range (e.g. a uSID uA sharing the function) still uses it.
		if idx != nil && !idx.releaseCheckAndDrop(sid, r.locators) {
			r.locators.ReleaseSID(sid)
		}
	}
	return n
}

// sweepShareIndex indexes installed sid_function_map prefixes once per Sweep
// by masked address and locator FunctionRange so sweepKeptLocked checks shared
// functions in O(1) without rescanning the BPF map for each removed SID.
type sweepShareIndex struct {
	prefixes map[string]struct{}
	byAddr   map[netip.Addr]map[string]struct{}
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
		byAddr:   make(map[netip.Addr]map[string]struct{}, len(entries)),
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
		if idx.byAddr[addr] == nil {
			idx.byAddr[addr] = make(map[string]struct{})
		}
		idx.byAddr[addr][prefix] = struct{}{}
		for i := range idx.locs {
			if idx.locs[i].Prefix.Contains(addr) {
				idx.byRange[idx.locs[i].FunctionRange(addr)]++
			}
		}
	}
	return idx
}

func (idx *sweepShareIndex) releaseCheckAndDrop(sid netip.Addr, locators *locator.Manager) bool {
	self := sid.String() + "/128"
	if atAddr := idx.byAddr[sid]; atAddr != nil {
		delete(atAddr, self)
		if len(atAddr) == 0 {
			delete(idx.byAddr, sid)
		}
	}
	if _, existed := idx.prefixes[self]; existed {
		delete(idx.prefixes, self)
		for i := range idx.locs {
			if idx.locs[i].Prefix.Contains(sid) {
				idx.byRange[idx.locs[i].FunctionRange(sid)]--
			}
		}
	}
	b, bound := locators.BindingOf(sid)
	if rest := idx.byAddr[sid]; len(rest) > 0 {
		// Another entry at the address still uses the function: move the
		// binding to it, so its own delete releases it.
		if bound {
			prefixes := make([]netip.Prefix, 0, len(rest))
			for raw := range rest {
				if p, err := netip.ParsePrefix(raw); err == nil {
					prefixes = append(prefixes, p)
				}
			}
			locators.ReleaseOrRetarget(sid, b, prefixes)
		}
		return true
	}
	if bound {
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
		if r.delete(sid) {
			delete(r.pendingOrphans, sid)
			n++
		}
	}
	return n
}

// currentServiceSIDs is serviceSIDs for the sweep, nil when the map cannot be
// read: the sweep then removes the kept SIDs unchecked, as left in place
// they would decap into their old VRF devices for good.
func (r *RetainedSIDs) currentServiceSIDs() map[netip.Addr]retainedSID {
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
func (r *RetainedSIDs) stillEarlierRun(current map[netip.Addr]retainedSID, sid netip.Addr, k retainedSID) bool {
	if current == nil {
		return true
	}
	cur, ok := current[sid]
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
func (r *RetainedSIDs) delete(sid netip.Addr) bool {
	prefix := sid.String() + "/128"
	if err := r.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil {
		if r.inv != nil && entryGone(r.inv, prefix) {
			r.logger.Warn("graceful restart: removing a service SID of the earlier run failed after the entry was gone; counted as removed",
				zap.String("sid", sid.String()), zap.Error(err))
			return true
		}
		r.logger.Warn("graceful restart: remove a service SID of the earlier run; it still decaps into its earlier VRF device and is tried again",
			zap.String("sid", sid.String()), zap.Error(err))
		return false
	}
	return true
}
