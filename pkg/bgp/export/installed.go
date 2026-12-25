package export

import (
	"errors"
	"maps"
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
// restart is off (RetainSIDs reserves them first when it is on). Such an
// entry is also recorded when no registered locator has it as a SID of its
// own any more: it still decaps into the device its aux names, which another
// VRF or bridge domain may hold now (KeepUnbound leaves it out where
// something else decides on it). SweepStale deletes those and releases their
// functions (one outside every locator has none). Every other marked function
// is released by its owner's delete path (an operator's sid delete, the
// plugin leftovers sweep), which finds the binding marking recorded.
type InstalledSIDs struct {
	mu       sync.Mutex
	sidOps   InstalledSIDOps
	locators *locator.Manager
	logger   *zap.Logger
	stale    map[netip.Addr]staleEntry
}

// occupiedFunc records a nested-locator function slot taken with Occupy for a
// stale installed SID so SweepStale/SweepStaleL2 can release it when the stale
// entry is removed.
type occupiedFunc struct {
	locatorName string
	fn          uint32
}

// staleEntry is what a stale exporter SID's entry held when it was marked;
// the sweep removes it only while it still holds that (an entry replaced in
// between is someone else's now).
type staleEntry struct {
	action   uint8
	auxIndex uint16
	occupied []occupiedFunc
	// unbound: no registered locator has the entry as a SID of its own,
	// so it holds no function (KeepUnbound).
	unbound bool
}

// MarkInstalledSIDs marks the function of every installed SID of a
// registered locator as in use. Call it once the locators are registered
// and the earlier run's reservations are taken (plugin inventory,
// RetainSIDs), before anything else allocates. A function already in use
// stays with its holder. If the map cannot be listed nothing is marked.
func MarkInstalledSIDs(sidOps InstalledSIDOps, locators *locator.Manager, logger *zap.Logger) *InstalledSIDs {
	s := &InstalledSIDs{sidOps: sidOps, locators: locators, logger: logger, stale: make(map[netip.Addr]staleEntry)}
	if sidOps == nil || locators == nil {
		return s
	}
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		logger.Error("list the installed SIDs; their functions are not kept from new allocations", zap.Error(err))
		return s
	}
	// Longest prefix first: of the entries at one address, a /128 (the shape
	// of every SID the exporters mint) takes the binding, so a stale exporter
	// SID is still found when a shorter entry shares its address.
	prefixes := make([]string, 0, len(entries))
	bits := make(map[string]int, len(entries))
	for prefix := range entries {
		prefixes = append(prefixes, prefix)
		if p, err := netip.ParsePrefix(prefix); err == nil {
			bits[prefix] = p.Bits()
		}
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if bits[prefixes[i]] != bits[prefixes[j]] {
			return bits[prefixes[i]] > bits[prefixes[j]]
		}
		return prefixes[i] < prefixes[j]
	})
	marked := 0
	for _, prefix := range prefixes {
		if s.mark(prefix, entries[prefix]) {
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
// recorded the binding (so a delete releases it). The most specific
// registered locator of which the address is a canonical SID gets the
// binding; every other locator that contains it has the function occupied,
// so an entry inside nested locators is kept from all of them. A built-in
// owned /128 it bound, or that no registered locator has as a SID of its
// own (its locator was removed or given another prefix while the daemon was
// down), is remembered for SweepStale.
func (s *InstalledSIDs) mark(prefix string, entry *bpf.SidFunctionEntry) bool {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	sid := p.Masked().Addr()
	locs := s.locators.List()
	sort.Slice(locs, func(i, j int) bool { return locs[i].Prefix.Bits() > locs[j].Prefix.Bits() })
	bound, claimed := false, false
	var occupied []occupiedFunc
	for i := range locs {
		fn, ok := canonicalFunction(&locs[i], sid)
		if !ok {
			continue
		}
		if claimed {
			if err := s.locators.Occupy(locs[i].Name, fn); err == nil {
				occupied = append(occupied, occupiedFunc{locatorName: locs[i].Name, fn: fn})
			}
			continue
		}
		claimed = true
		bound = s.bind(prefix, locs[i].Name, fn)
	}
	if !claimed {
		// No locator has it as a SID of its own: an exporter SID of an
		// earlier run whose locator is gone or now has another prefix.
		// No allocation can hand out its address, so there is no
		// function to keep, but it still decaps into the device it
		// names and is swept like a bound one.
		s.markStale(prefix, p, entry, nil, true)
		return false
	}
	if !bound {
		return false
	}
	s.markStale(prefix, p, entry, occupied, false)
	return true
}

// markStale records the entry at prefix for SweepStale when it is an
// earlier run's exporter SID: a /128 owned by OwnerBuiltin. Only the
// exporters write such entries.
func (s *InstalledSIDs) markStale(prefix string, p netip.Prefix, entry *bpf.SidFunctionEntry, occupied []occupiedFunc, unbound bool) {
	if p.Bits() != 128 || entry == nil {
		return
	}
	owner, known, err := s.sidOps.GetSidFunctionOwner(prefix)
	if err != nil {
		s.logger.Warn("read an installed SID's owner; it is not removed as an earlier run's exporter SID",
			zap.String("sid", prefix), zap.Error(err))
		return
	}
	if known && owner == bpf.OwnerBuiltin {
		s.stale[p.Addr()] = staleEntry{action: entry.Action, auxIndex: entry.AuxIndex, occupied: occupied, unbound: unbound}
	}
}

// KeepUnbound leaves out of SweepStale the earlier run's exporter SIDs that
// no registered locator has as its own, so they stay installed. The start
// calls it under graceful restart, where RetainSIDs holds those SIDs as
// orphans and its sweep removes them (one whose locator came back too; it
// leaves one a new holder has bound since), and in a start without BGP,
// which registers none of the config's locators: their SIDs are then
// outside every locator only because the locators are not loaded.
func (s *InstalledSIDs) KeepUnbound() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	maps.DeleteFunc(s.stale, func(_ netip.Addr, st staleEntry) bool { return st.unbound })
}

// bind records the binding of fn in the locator name; false when the
// function is already in use (its holder keeps it) or cannot be taken.
func (s *InstalledSIDs) bind(prefix, name string, fn uint32) bool {
	if _, _, err := s.locators.AllocateSID(name, &fn); err != nil {
		if !errors.Is(err, locator.ErrFunctionInUse) {
			s.logger.Warn("keep an installed SID's function from new allocations",
				zap.String("sid", prefix), zap.Error(err))
		}
		return false
	}
	return true
}

// canonicalFunction returns the function of sid in loc when sid is exactly
// the SID loc builds for it: a direct SID with other bits set (an argument,
// say) is not an allocation of loc and is left alone.
func canonicalFunction(loc *locator.Locator, sid netip.Addr) (uint32, bool) {
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return 0, false
	}
	built, err := loc.BuildSID(fn)
	if err != nil || built != sid {
		return 0, false
	}
	return fn, true
}

// SweepStale deletes the earlier run's exporter SIDs nothing took back and
// releases their functions, and returns how many it removed. A function is
// released only after its entry was deleted; one whose delete failed stays
// in use and is tried again by the next call. Call it at the graceful
// restart sweep, or right after MarkInstalledSIDs without graceful restart.
func (s *InstalledSIDs) SweepStale() int {
	return s.sweepStaleFiltered(false)
}

// SweepStaleL2 deletes only stale earlier-run EVPN L2 exporter SIDs (End.DT2 /
// End.DT2M) and releases their functions. Called immediately at boot even under
// graceful restart because EVPN routes are not retained across restart, freeing
// the saved EVPN functions for reuse before EVPN auto-advertise starts.
func (s *InstalledSIDs) SweepStaleL2() int {
	return s.sweepStaleFiltered(true)
}

func (s *InstalledSIDs) sweepStaleFiltered(onlyL2 bool) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stale) == 0 {
		return 0
	}
	entries, err := s.sidOps.ListSidFunctions()
	if err != nil {
		s.logger.Warn("list the installed SIDs before removing stale exporter SIDs; kept for the next start", zap.Error(err))
		return 0
	}
	sharing := byAddress(entries)
	sids := make([]netip.Addr, 0, len(s.stale))
	for sid, st := range s.stale {
		if onlyL2 && !isL2ServiceAction(st.action) {
			continue
		}
		sids = append(sids, sid)
	}
	sort.Slice(sids, func(i, j int) bool { return sids[i].Less(sids[j]) })
	n := 0
	for _, sid := range sids {
		prefix := sid.String() + "/128"
		st := s.stale[sid]
		if cur, ok := entries[prefix]; !ok || cur.Action != st.action || cur.AuxIndex != st.auxIndex {
			delete(s.stale, sid)
			continue
		}
		if err := s.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil && !entryGone(s.sidOps, prefix) {
			s.logger.Warn("remove an earlier run's exporter SID; its function stays in use",
				zap.String("sid", sid.String()), zap.Error(err))
			continue
		}
		delete(s.stale, sid)
		n++
		if othersAt(sharing[sid], prefix) {
			continue
		}
		s.locators.ReleaseSID(sid)
		for _, occ := range st.occupied {
			s.locators.ReleaseOccupied(occ.locatorName, occ.fn)
		}
	}
	if n > 0 {
		s.logger.Info("removed the earlier run's exporter SIDs nothing took back", zap.Int("sids", n))
	}
	return n
}

// Pending reports how many earlier-run exporter SIDs SweepStale has not
// removed yet.
func (s *InstalledSIDs) Pending() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.stale)
}

// entryGone reports whether prefix has no entry, for a delete that returned
// an error: one that failed after removing the entry (on its owner row) has
// done its part, and the freed aux index may be reused by the next write at
// the address, so the entry check of a later try could no longer tell that
// write from the removed entry. A map that cannot be read reports false.
func entryGone(sidOps interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
}, prefix string) bool {
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		return false
	}
	_, ok := entries[prefix]
	return !ok
}

// removedDespiteError reports whether a DeleteSidFunction of sid's /128
// that returned an error removed the entry all the same (it failed on the
// owner row after the entry and its aux index were gone), with no other
// prefix left at the address. The function can then be released: nothing
// at the address decaps any more. sidOps that cannot list the map report
// false, keeping the function as for any failed delete.
func removedDespiteError(sidOps SidOps, sid netip.Addr) bool {
	inv, ok := sidOps.(interface {
		ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	})
	if !ok {
		return false
	}
	sharing, err := entriesByAddress(inv)
	return err == nil && len(sharing[sid]) == 0
}

// entriesByAddress lists the installed entries' prefixes by masked address.
func entriesByAddress(sidOps interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
}) (map[netip.Addr][]string, error) {
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		return nil, err
	}
	return byAddress(entries), nil
}

func byAddress(entries map[string]*bpf.SidFunctionEntry) map[netip.Addr][]string {
	out := make(map[netip.Addr][]string, len(entries))
	for prefix := range entries {
		if p, err := netip.ParsePrefix(prefix); err == nil {
			out[p.Masked().Addr()] = append(out[p.Masked().Addr()], prefix)
		}
	}
	return out
}

// othersAt reports whether any prefix other than self is installed at an
// address.
func othersAt(prefixes []string, self string) bool {
	for _, p := range prefixes {
		if p != self {
			return true
		}
	}
	return false
}
