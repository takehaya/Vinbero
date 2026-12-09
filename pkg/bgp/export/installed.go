package export

import (
	"errors"
	"net/netip"
	"sort"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// InstalledSIDOps is what MarkInstalledSIDs needs: the pinned
// sid_function_map with its owners, and the delete for the sweep.
// *bpf.MapOperations satisfies it.
type InstalledSIDOps interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	GetSidFunctionOwner(triggerPrefix string) (bpf.OwnerTag, bool, error)
	DeleteSidFunction(triggerPrefix string, requester bpf.OwnerTag) error
}

// InstalledSIDs keeps the functions of the SIDs installed in the pinned
// sid_function_map at start away from every allocation until their entries
// are deleted. The locator allocator starts empty on every run, so without
// it a new allocation could hand out the address of an entry that is still
// installed, and CreateSidFunction (an upsert for the same owner) would
// replace that entry while peers may still send it traffic.
//
// Built-in entries that reach it are the earlier run's exporter SIDs that
// nothing took back: the EVPN End.DT2U/DT2M after a crash (a clean stop
// deletes them, EVPNExporter.Close), and the End.DT4/DT6 when graceful
// restart is off (RetainSIDs reserves them first when it is on). SweepStale
// deletes those and releases their functions. Every other marked function
// is released by its owner's delete path (an operator's sid delete, the
// plugin leftovers sweep), which finds the binding marking recorded.
type InstalledSIDs struct {
	mu       sync.Mutex
	sidOps   InstalledSIDOps
	locators *locator.Manager
	logger   *zap.Logger
	stale    map[netip.Addr]struct{}
}

// MarkInstalledSIDs marks the function of every installed SID of a
// registered locator as in use. Call it once the locators are registered
// and the earlier run's reservations are taken (plugin inventory,
// RetainSIDs), before anything else allocates. A function already in use
// stays with its holder. If the map cannot be listed nothing is marked.
func MarkInstalledSIDs(sidOps InstalledSIDOps, locators *locator.Manager, logger *zap.Logger) *InstalledSIDs {
	s := &InstalledSIDs{sidOps: sidOps, locators: locators, logger: logger, stale: make(map[netip.Addr]struct{})}
	if sidOps == nil || locators == nil {
		return s
	}
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		logger.Error("list the installed SIDs; their functions are not kept from new allocations", zap.Error(err))
		return s
	}
	prefixes := make([]string, 0, len(entries))
	for prefix := range entries {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	marked := 0
	for _, prefix := range prefixes {
		if s.mark(prefix) {
			marked++
		}
	}
	if marked > 0 {
		logger.Info("kept the functions of installed SIDs from new allocations",
			zap.Int("sids", marked), zap.Int("stale_exporter_sids", len(s.stale)))
	}
	return s
}

// mark reserves the function of one installed SID and reports whether it
// did. A built-in owned one is remembered for SweepStale.
func (s *InstalledSIDs) mark(prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	sid := p.Masked().Addr()
	loc, ok := s.locators.FindByContaining(sid)
	if !ok {
		return false
	}
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return false
	}
	if _, _, err := s.locators.AllocateSID(loc.Name, &fn); err != nil {
		if !errors.Is(err, locator.ErrFunctionInUse) {
			s.logger.Warn("keep an installed SID's function from new allocations",
				zap.String("sid", prefix), zap.Error(err))
		}
		return false
	}
	owner, known, err := s.sidOps.GetSidFunctionOwner(prefix)
	if err != nil {
		s.logger.Warn("read an installed SID's owner; its function stays in use",
			zap.String("sid", prefix), zap.Error(err))
		return true
	}
	if known && owner == bpf.OwnerBuiltin && p.Bits() == 128 {
		s.stale[sid] = struct{}{}
	}
	return true
}

// SweepStale deletes the earlier run's exporter SIDs nothing took back and
// releases their functions, and returns how many it removed. A function is
// released only after its entry was deleted; one whose delete failed stays
// in use and is tried again by the next call. Call it at the graceful
// restart sweep, or right after MarkInstalledSIDs without graceful restart.
func (s *InstalledSIDs) SweepStale() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sids := make([]netip.Addr, 0, len(s.stale))
	for sid := range s.stale {
		sids = append(sids, sid)
	}
	sort.Slice(sids, func(i, j int) bool { return sids[i].Less(sids[j]) })
	n := 0
	for _, sid := range sids {
		if err := s.sidOps.DeleteSidFunction(sid.String()+"/128", bpf.OwnerBuiltin); err != nil {
			s.logger.Warn("remove an earlier run's exporter SID; its function stays in use",
				zap.String("sid", sid.String()), zap.Error(err))
			continue
		}
		s.locators.ReleaseSID(sid)
		delete(s.stale, sid)
		n++
	}
	if n > 0 {
		s.logger.Info("removed the earlier run's exporter SIDs nothing took back", zap.Int("sids", n))
	}
	return n
}
