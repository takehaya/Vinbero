package export

import (
	"fmt"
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

// retainedSID is a service SID an earlier run's exporter installed: an
// End.DT4 or End.DT6 of the VRF device ifindex, minted from locator.
type retainedSID struct {
	locator string
	action  uint8
	ifindex uint32
}

// RetainedSIDs keeps the End.DT4 and End.DT6 service SIDs an earlier run's
// auto-advertise exporter left in the pinned sid_function_map, for a
// graceful restart. The peers may still hold that run's routes, and those
// name these SIDs. Each is reserved in its locator at once, before anything
// else allocates from it, and the exporter hands it back to the VRF whose
// device it decaps into instead of minting a new one: a new SID could be the
// old one of another VRF, and that VRF's stale routes would then be
// decapsulated into this one. Sweep removes the ones no VRF took back, also
// when this run has no exporter at all.
type RetainedSIDs struct {
	mu       sync.Mutex
	sidOps   SidOps
	inv      sidInventory // nil when sidOps cannot read the map
	locators *locator.Manager
	logger   *zap.Logger
	// kept are reserved and wait for a VRF; adopted were handed to one in
	// this run. orphans could not be reserved (their locator is gone, or
	// another holds the function): nothing can take them back, and Sweep
	// removes them without releasing a function.
	kept    map[netip.Addr]retainedSID
	adopted map[netip.Addr]retainedSID
	orphans map[netip.Addr]struct{}
	swept   bool
}

// RetainSIDs finds and reserves the service SIDs an earlier run's exporter
// installed. Call it once the locators are registered and before anything
// allocates from them. sidOps must also read the map (sidInventory, as
// *bpf.MapOperations does); otherwise nothing is retained.
func RetainSIDs(sidOps SidOps, locators *locator.Manager, logger *zap.Logger) *RetainedSIDs {
	r := &RetainedSIDs{
		sidOps:   sidOps,
		locators: locators,
		logger:   logger,
		kept:     make(map[netip.Addr]retainedSID),
		adopted:  make(map[netip.Addr]retainedSID),
		orphans:  make(map[netip.Addr]struct{}),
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
	for prefix, entry := range entries {
		if entry.Action != endpointActionDT4 && entry.Action != endpointActionDT6 {
			continue
		}
		r.retain(inv, prefix, entry)
	}
	logger.Info("graceful restart: keeping the service SIDs of the earlier run",
		zap.Int("sids", len(r.kept)), zap.Int("unreserved", len(r.orphans)))
	return r
}

// retain records one earlier-run SID: kept when its function could be
// reserved, an orphan otherwise. A SID that is not the exporter's (another
// owner, not a /128) is skipped.
func (r *RetainedSIDs) retain(inv sidInventory, prefix string, entry *bpf.SidFunctionEntry) {
	sid, ok := exporterSID(inv, prefix)
	if !ok {
		return
	}
	rs, err := r.reserve(inv, sid, entry)
	if err != nil {
		r.logger.Warn("graceful restart: service SID of an earlier run cannot be taken back; it is removed at the sweep",
			zap.String("sid", prefix), zap.Error(err))
		r.orphans[sid] = struct{}{}
		return
	}
	r.kept[sid] = rs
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
		if entry.Action != endpointActionDT4 && entry.Action != endpointActionDT6 {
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
		out[p.Addr()] = retainedSID{action: entry.Action, ifindex: bpf.SidAuxL3VrfData(aux)}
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
	return retainedSID{locator: loc.Name, action: entry.Action, ifindex: bpf.SidAuxL3VrfData(aux)}, nil
}

// adopt hands a kept SID that decaps into ifindex with action, from
// locatorName, to the caller, which owns it from now on like one it minted.
func (r *RetainedSIDs) adopt(locatorName string, ifindex uint32, action uint8) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, k := range r.kept {
		if k.locator == locatorName && k.ifindex == ifindex && k.action == action {
			delete(r.kept, sid)
			r.adopted[sid] = k
			r.logger.Info("graceful restart: service SID of the earlier run kept",
				zap.String("sid", sid.String()), zap.Uint32("vrf_ifindex", ifindex), zap.Uint8("action", action))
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
// earlier run have been replaced, with the applier's sweep. Later calls
// remove nothing.
func (r *RetainedSIDs) Sweep() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.swept = true
	current := r.currentServiceSIDs()
	var sharing map[netip.Addr][]string
	if r.inv != nil {
		// Read failure leaves sharing nil: every function stays in use.
		sharing, _ = entriesByAddress(r.inv)
	}
	n := 0
	for sid, k := range r.kept {
		if !r.stillEarlierRun(current, sid, k) {
			continue
		}
		if !r.delete(sid) {
			continue
		}
		n++
		// Another entry at the address (a shorter prefix) still uses the
		// function.
		if sharing != nil && !othersAt(sharing[sid], sid.String()+"/128") {
			r.locators.ReleaseSID(sid)
		}
	}
	for sid := range r.orphans {
		// Its locator was registered again since, and the function
		// allocated again: the entry is that SID's now, not the earlier
		// run's.
		if _, bound := r.locators.BindingOf(sid); bound {
			continue
		}
		if r.delete(sid) {
			n++
		}
	}
	clear(r.kept)
	clear(r.orphans)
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

// stillEarlierRun reports whether the kept sid's entry is still the one the
// earlier run left: the same action into the same VRF device. Another VRF can
// hold it by now (its locator was force-deleted and added again, and the
// function allocated anew), or an operator removed it; the sweep then leaves
// both the entry and the function alone. With current nil it reports true.
func (r *RetainedSIDs) stillEarlierRun(current map[netip.Addr]retainedSID, sid netip.Addr, k retainedSID) bool {
	if current == nil {
		return true
	}
	cur, ok := current[sid]
	if ok && cur.action == k.action && cur.ifindex == k.ifindex {
		return true
	}
	r.logger.Info("graceful restart: a kept service SID was changed since the boot; the sweep leaves it",
		zap.String("sid", sid.String()), zap.Bool("present", ok))
	return false
}

func (r *RetainedSIDs) delete(sid netip.Addr) bool {
	if err := r.sidOps.DeleteSidFunction(sid.String()+"/128", bpf.OwnerBuiltin); err != nil {
		r.logger.Warn("graceful restart: remove a service SID of the earlier run", zap.String("sid", sid.String()), zap.Error(err))
		return false
	}
	return true
}
