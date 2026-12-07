package export

import (
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// sidInventory is what RetainEarlierRun reads from sid_function_map.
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

// RetainEarlierRun keeps the End.DT4 and End.DT6 service SIDs an earlier
// run's exporter left in the pinned sid_function_map, for a graceful
// restart. Its peers may still hold its routes, and those name these SIDs,
// so each is reserved in its locator now, before anything else allocates
// from it, and EnableVRF hands it back to the VRF whose device it decaps
// into instead of minting a new one: a new SID could be the old one of
// another VRF, and the stale routes of that VRF would then be decapsulated
// into this one. SweepRetainedSIDs removes the ones no VRF took. Call it once
// the locators are registered, before Start. It returns how many it kept.
func (e *Exporter) RetainEarlierRun() int {
	inv, ok := e.sidOps.(sidInventory)
	if !ok {
		return 0
	}
	entries, err := inv.ListSidFunctions()
	if err != nil {
		e.logger.Error("graceful restart: list the service SIDs an earlier run installed; new ones are minted", zap.Error(err))
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.retained == nil {
		e.retained = make(map[netip.Addr]retainedSID)
	}
	for prefix, entry := range entries {
		if entry.Action != endpointActionDT4 && entry.Action != endpointActionDT6 {
			continue
		}
		sid, r, err := e.retainSIDLocked(inv, prefix, entry)
		if err != nil {
			e.logger.Warn("graceful restart: service SID of an earlier run not kept",
				zap.String("sid", prefix), zap.Error(err))
			continue
		}
		if sid.IsValid() {
			e.retained[sid] = r
		}
	}
	e.logger.Info("graceful restart: keeping the service SIDs of the earlier run", zap.Int("sids", len(e.retained)))
	return len(e.retained)
}

// retainSIDLocked reserves one earlier-run SID in its locator. A SID that is
// not the exporter's (another owner, not a /128) returns the zero Addr and no
// error. Callers hold e.mu.
func (e *Exporter) retainSIDLocked(inv sidInventory, prefix string, entry *bpf.SidFunctionEntry) (netip.Addr, retainedSID, error) {
	owner, found, err := inv.GetSidFunctionOwner(prefix)
	if err != nil {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("read owner: %w", err)
	}
	p, perr := netip.ParsePrefix(prefix)
	if !found || owner != bpf.OwnerBuiltin || perr != nil || p.Bits() != 128 {
		return netip.Addr{}, retainedSID{}, nil
	}
	sid := p.Addr()
	loc, ok := e.locators.FindByContaining(sid)
	if !ok {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("no registered locator contains it")
	}
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("not a SID of locator %q", loc.Name)
	}
	if built, berr := loc.BuildSID(fn); berr != nil || built != sid {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("not a function SID of locator %q", loc.Name)
	}
	aux, err := inv.GetSidAux(uint32(entry.AuxIndex))
	if err != nil {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("read aux: %w", err)
	}
	if _, _, err := e.locators.AllocateSID(loc.Name, &fn); err != nil {
		return netip.Addr{}, retainedSID{}, fmt.Errorf("reserve function %d of locator %q: %w", fn, loc.Name, err)
	}
	return sid, retainedSID{locator: loc.Name, action: entry.Action, ifindex: bpf.SidAuxL3VrfData(aux)}, nil
}

// adoptRetainedLocked hands an earlier-run SID that decaps into ifindex with
// action, from locatorName, to the caller, which then owns it like one it
// minted. Callers hold e.mu.
func (e *Exporter) adoptRetainedLocked(locatorName string, ifindex uint32, action uint8) (netip.Addr, bool) {
	for sid, r := range e.retained {
		if r.locator == locatorName && r.ifindex == ifindex && r.action == action {
			delete(e.retained, sid)
			e.logger.Info("graceful restart: service SID of the earlier run kept",
				zap.String("sid", sid.String()), zap.Uint32("vrf_ifindex", ifindex), zap.Uint8("action", action))
			return sid, true
		}
	}
	return netip.Addr{}, false
}

// SweepRetainedSIDs removes the earlier-run SIDs no VRF took back, and
// returns how many it removed: their VRF is gone or no longer advertised, so
// nothing this run advertises names them. Call it once the routes the peers
// held from the earlier run have been replaced, with the applier's sweep.
func (e *Exporter) SweepRetainedSIDs() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for sid := range e.retained {
		e.removeEndpointSID(sid)
		n++
	}
	e.retained = nil
	return n
}
