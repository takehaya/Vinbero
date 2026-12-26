package export

import (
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
	locator.SIDIndex
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	GetSidFunctionOwner(triggerPrefix string) (bpf.OwnerTag, bool, error)
	DeleteSidFunction(triggerPrefix string, requester bpf.OwnerTag) error
}

// InstalledSIDs remembers the exact keys of earlier exporter entries
// awaiting a sweep. Allocation reads the current SID index independently.
type InstalledSIDs struct {
	mu      sync.Mutex
	sidOps  InstalledSIDOps
	logger  *zap.Logger
	stale   map[netip.Prefix]staleEntry
	records *ServiceSIDRecords
}

// staleEntry is what a stale exporter SID's entry held when it was marked;
// the sweep removes it only while it still holds that (an entry replaced in
// between is someone else's now).
type staleEntry struct {
	action   uint8
	auxIndex uint16
	// unbound: no registered locator has the entry as a SID of its own,
	// so it holds no function (KeepUnbound).
	unbound bool
}

// MarkInstalledSIDs connects allocation to the index even if the inventory
// listing fails. Retained services and plugin reservations have already
// been taken and must not be swept as stale.
func MarkInstalledSIDs(sidOps InstalledSIDOps, locators *locator.Manager, logger *zap.Logger) *InstalledSIDs {
	s := &InstalledSIDs{sidOps: sidOps, logger: logger, stale: make(map[netip.Prefix]staleEntry)}
	if sidOps == nil || locators == nil {
		return s
	}
	locators.SetSIDIndex(sidOps)
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		logger.Error("list installed SIDs for the stale exporter sweep", zap.Error(err))
		return s
	}
	locs := locators.List()
	for prefix, entry := range entries {
		p, err := netip.ParsePrefix(prefix)
		if err != nil || locators.Reserved(p.Masked().Addr()) {
			continue
		}
		_, _, bound := locator.ClaimLocator(locs, p.Masked().Addr(), false)
		s.markStale(prefix, p, entry, !bound)
	}
	return s
}

// markStale records the entry at prefix for SweepStale when it is an
// earlier run's exporter SID owned by OwnerBuiltin. Only the
// exporters write such entries.
func (s *InstalledSIDs) markStale(prefix string, p netip.Prefix, entry *bpf.SidFunctionEntry, unbound bool) {
	if entry == nil || (p.Bits() != 128 && !isRetainableServiceAction(entry.Action)) {
		return
	}
	owner, known, err := s.sidOps.GetSidFunctionOwner(prefix)
	if err != nil {
		s.logger.Warn("read an installed SID's owner; it is not removed as an earlier run's exporter SID",
			zap.String("sid", prefix), zap.Error(err))
		return
	}
	if known && owner == bpf.OwnerBuiltin {
		s.stale[p] = staleEntry{action: entry.Action, auxIndex: entry.AuxIndex, unbound: unbound}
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
	maps.DeleteFunc(s.stale, func(_ netip.Prefix, st staleEntry) bool { return st.unbound })
}

// SetServiceSIDRecords connects the sweep to the same route refresh as
// the exporters. A retry of the initial sweep can already be running.
func (s *InstalledSIDs) SetServiceSIDRecords(records *ServiceSIDRecords) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = records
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
	if len(s.stale) == 0 {
		return 0
	}
	entries, err := s.sidOps.ListSidFunctions()
	if err != nil {
		s.logger.Warn("list the installed SIDs before removing stale exporter SIDs; kept for the next start", zap.Error(err))
		return 0
	}

	sids := make([]netip.Prefix, 0, len(s.stale))
	for sid := range s.stale {
		sids = append(sids, sid)
	}
	sort.Slice(sids, func(i, j int) bool {
		if sids[i].Addr() == sids[j].Addr() {
			return sids[i].Bits() > sids[j].Bits()
		}
		return sids[i].Addr().Less(sids[j].Addr())
	})
	// The host and prefix of an interrupted migration are consecutive.
	// Refresh the address once, after both removals have been attempted.
	changed := sids[:0]
	n := 0
	for _, p := range sids {
		sid := p.Addr()
		prefix := p.String()
		st := s.stale[p]
		if cur, ok := entries[prefix]; !ok || cur.Action != st.action || cur.AuxIndex != st.auxIndex {
			delete(s.stale, p)
			continue
		}
		if err := s.sidOps.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil && !entryGone(s.sidOps, prefix) {
			s.logger.Warn("remove an earlier run's exporter SID; its function stays in use",
				zap.String("sid", sid.String()), zap.Error(err))
			continue
		}
		delete(s.stale, p)
		if len(changed) == 0 || changed[len(changed)-1].Addr() != sid {
			changed = append(changed, p)
		}
		n++
	}
	for _, p := range changed {
		s.records.serviceChanged(serviceKey{prefix: p})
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
	if ops, ok := sidOps.(interface {
		GetSidFunctionExact(string) (*bpf.SidFunctionEntry, bool, error)
	}); ok {
		entry, found, err := ops.GetSidFunctionExact(prefix)
		return err == nil && (!found || bpf.IsHeldSidEntry(*entry))
	}
	entries, err := sidOps.ListSidFunctions()
	if err != nil {
		return false
	}
	_, ok := entries[prefix]
	return !ok
}
