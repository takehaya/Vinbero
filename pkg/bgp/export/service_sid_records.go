package export

import (
	"net/netip"
	"slices"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// ServiceSIDRecord names the VRF (for End.DT4/End.DT6) or bridge domain (for
// End.DT2/End.DT2M) an auto-advertise service SID was minted for.
type ServiceSIDRecord struct {
	SID    netip.Addr
	VRF    string
	BdID   uint16
	Action uint8
}

// ServiceSIDTarget names a boot-time auto-advertise service SID slot whose
// saved SID should be pre-reserved before any new allocation runs.
type ServiceSIDTarget struct {
	VRF         string
	BdID        uint16
	Action      uint8
	LocatorName string
}

type recordPolicy uint8

const (
	keepPersistedRecords recordPolicy = iota
	dropPersistedRecords
)

type serviceSIDKey struct {
	vrf    string
	bdID   uint16
	action uint8
}

type reservedServiceSID struct {
	sid         netip.Addr
	locatorName string
}

func keyForRecord(rec ServiceSIDRecord) serviceSIDKey {
	if isL2ServiceAction(rec.Action) {
		return serviceSIDKey{bdID: rec.BdID, action: rec.Action}
	}
	return serviceSIDKey{vrf: rec.VRF, action: rec.Action}
}

func keyForTarget(t ServiceSIDTarget) serviceSIDKey {
	if isL2ServiceAction(t.Action) {
		return serviceSIDKey{bdID: t.BdID, action: t.Action}
	}
	return serviceSIDKey{vrf: t.VRF, action: t.Action}
}

func isL2ServiceAction(action uint8) bool {
	return action == endpointActionDT2U || action == endpointActionDT2M
}

// ServiceSIDStore loads and saves the records (the daemon's state file).
type ServiceSIDStore interface {
	ServiceSIDRecords() []ServiceSIDRecord
	SaveServiceSIDRecords([]ServiceSIDRecord) error
}

// ServiceSIDRecords holds a record for each auto-advertise service SID
// installed, and writes the whole set to its store on each change. A write
// that fails is logged and the change stays in memory, so the next write
// carries it. Across restarts (both normal and graceful), saved records keep
// auto-allocated End.DT4 / End.DT6 / End.DT2 / End.DT2M SIDs stable for the
// same VRF or bridge domain and locator. A nil *ServiceSIDRecords records
// nothing.
type ServiceSIDRecords struct {
	mu       sync.Mutex
	store    ServiceSIDStore
	logger   *zap.Logger
	recs     map[netip.Addr]ServiceSIDRecord
	byKey    map[serviceSIDKey]map[netip.Addr]struct{}
	reserved map[serviceSIDKey]reservedServiceSID
}

// NewServiceSIDRecords loads the records of the earlier run from store.
func NewServiceSIDRecords(store ServiceSIDStore, logger *zap.Logger) *ServiceSIDRecords {
	loaded := store.ServiceSIDRecords()
	r := &ServiceSIDRecords{
		store:    store,
		logger:   logger,
		recs:     make(map[netip.Addr]ServiceSIDRecord, len(loaded)),
		byKey:    make(map[serviceSIDKey]map[netip.Addr]struct{}, len(loaded)),
		reserved: make(map[serviceSIDKey]reservedServiceSID),
	}
	for _, rec := range loaded {
		if prev, ok := r.recs[rec.SID]; ok {
			r.unindexRecordLocked(prev)
		}
		r.recs[rec.SID] = rec
		r.indexRecordLocked(rec)
	}
	return r
}

func (r *ServiceSIDRecords) indexRecordLocked(rec ServiceSIDRecord) {
	key := keyForRecord(rec)
	set := r.byKey[key]
	if set == nil {
		set = make(map[netip.Addr]struct{}, 1)
		r.byKey[key] = set
	}
	set[rec.SID] = struct{}{}
}

func (r *ServiceSIDRecords) unindexRecordLocked(rec ServiceSIDRecord) {
	key := keyForRecord(rec)
	set := r.byKey[key]
	if set == nil {
		return
	}
	delete(set, rec.SID)
	if len(set) == 0 {
		delete(r.byKey, key)
	}
}

func (r *ServiceSIDRecords) lookup(sid netip.Addr) (ServiceSIDRecord, bool) {
	if r == nil {
		return ServiceSIDRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.recs[sid]
	return rec, ok
}

func (r *ServiceSIDRecords) put(sid netip.Addr, vrf string, action uint8) {
	r.putRecord(ServiceSIDRecord{SID: sid, VRF: vrf, Action: action})
}

func (r *ServiceSIDRecords) putBD(sid netip.Addr, vrf string, bdID uint16, action uint8) {
	r.putRecord(ServiceSIDRecord{SID: sid, VRF: vrf, BdID: bdID, Action: action})
}

func (r *ServiceSIDRecords) putRecord(rec ServiceSIDRecord) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := keyForRecord(rec)
	changed := false
	for existingSID := range r.byKey[key] {
		if existingSID != rec.SID {
			if prev, ok := r.recs[existingSID]; ok {
				r.unindexRecordLocked(prev)
				delete(r.recs, existingSID)
				changed = true
			}
		}
	}
	if cur, ok := r.recs[rec.SID]; !ok || cur != rec {
		if ok {
			r.unindexRecordLocked(cur)
		}
		r.recs[rec.SID] = rec
		r.indexRecordLocked(rec)
		changed = true
	}
	if changed {
		r.saveLocked()
	}
}

// drop forgets sid, once its entry is removed.
func (r *ServiceSIDRecords) drop(sid netip.Addr) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	prev, ok := r.recs[sid]
	if !ok {
		return
	}
	r.unindexRecordLocked(prev)
	delete(r.recs, sid)
	r.saveLocked()
}

func (r *ServiceSIDRecords) dropAll(sids map[netip.Addr]struct{}) {
	if r == nil || len(sids) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.recs)
	for sid := range sids {
		if prev, ok := r.recs[sid]; ok {
			r.unindexRecordLocked(prev)
			delete(r.recs, sid)
		}
	}
	if len(r.recs) != n {
		r.saveLocked()
	}
}

func (r *ServiceSIDRecords) ForgetEarlierRun() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.recs) == 0 {
		return
	}
	clear(r.recs)
	clear(r.byKey)
	r.saveLocked()
}

// ReserveTargets pre-reserves saved service SID functions in locators for the
// given boot targets before any exporter or plugin auto-allocates, preventing
// a newly-added VRF or bridge domain from stealing a saved SID belonging to an
// existing one enabled later in the boot loop.
func (r *ServiceSIDRecords) ReserveTargets(locators *locator.Manager, targets []ServiceSIDTarget) {
	if r == nil || locators == nil || len(targets) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, t := range targets {
		if t.LocatorName == "" {
			continue
		}
		key := keyForTarget(t)
		if _, already := r.reserved[key]; already {
			continue
		}
		sid, ok := r.lookupPreferredLocked(key)
		if !ok {
			continue
		}
		loc, ok := locators.Get(t.LocatorName)
		if !ok {
			continue
		}
		fn, ok := canonicalFunction(&loc, sid)
		if !ok {
			continue
		}
		if _, _, err := locators.AllocateSID(t.LocatorName, &fn); err != nil {
			continue
		}
		r.reserved[key] = reservedServiceSID{sid: sid, locatorName: t.LocatorName}
	}
}

// ReleaseUnclaimed releases any pre-reserved SIDs that no boot exporter
// claimed, so a skipped or disabled VRF/BD does not leak its function.
func (r *ServiceSIDRecords) ReleaseUnclaimed(locators *locator.Manager) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if locators != nil {
		for _, res := range r.reserved {
			locators.ReleaseSID(res.sid)
		}
	}
	clear(r.reserved)
}

// PruneInactive forgets every record whose SID is not in active and writes
// the state file if anything was removed.
func (r *ServiceSIDRecords) PruneInactive(active map[netip.Addr]struct{}) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.recs)
	for sid, rec := range r.recs {
		if _, ok := active[sid]; !ok {
			r.unindexRecordLocked(rec)
			delete(r.recs, sid)
		}
	}
	if len(r.recs) != n {
		r.saveLocked()
	}
}

func (r *ServiceSIDRecords) takeReserved(key serviceSIDKey, locatorName string) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	res, ok := r.reserved[key]
	if !ok || res.locatorName != locatorName {
		return netip.Addr{}, false
	}
	delete(r.reserved, key)
	return res.sid, true
}

// SavedL3Locator returns the name of the registered locator that holds the
// saved End.DT4 SID of the L3 VRF vrf, or its End.DT6 SID when there is no
// End.DT4 one; "" when neither is saved or no registered locator holds it
// as a SID it would make.
// An L3 VRF without default_locator whose SIDs only IRB uses takes its
// locator from the first bridge domain that uses it, so the saved SIDs tell
// which one that was on the earlier run.
func (r *ServiceSIDRecords) SavedL3Locator(locators *locator.Manager, vrf string) string {
	if r == nil || locators == nil {
		return ""
	}
	for _, action := range []uint8{endpointActionDT4, endpointActionDT6} {
		sid, ok := r.lookupPreferred(serviceSIDKey{vrf: vrf, action: action})
		if !ok {
			continue
		}
		// A locator that only covers the address (the saved SID's own one
		// is gone) is not taken: the SID must be one it would make.
		if loc, ok := locators.LocatorOfSID(sid); ok {
			if _, canonical := canonicalFunction(&loc, sid); canonical {
				return loc.Name
			}
		}
	}
	return ""
}

func (r *ServiceSIDRecords) lookupPreferred(key serviceSIDKey) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lookupPreferredLocked(key)
}

func (r *ServiceSIDRecords) lookupPreferredLocked(key serviceSIDKey) (netip.Addr, bool) {
	var best netip.Addr
	found := false
	for sid := range r.byKey[key] {
		if !found || sid.Less(best) {
			best = sid
			found = true
		}
	}
	return best, found
}

func allocatePreferredOrNew(
	locators *locator.Manager,
	sidOps SidOps,
	records *ServiceSIDRecords,
	key serviceSIDKey,
	locatorName string,
	id sidhold.Identity,
) (netip.Addr, error) {
	return allocatePreferredOrNewUsable(locators, records, key, locatorName, usableFor(sidOps, bpf.OwnerBuiltin, id))
}

func allocatePreferredOrNewUsable(
	locators *locator.Manager,
	records *ServiceSIDRecords,
	key serviceSIDKey,
	locatorName string,
	usable func(netip.Prefix) error,
) (netip.Addr, error) {
	if sid, ok := records.takeReserved(key, locatorName); ok {
		if reservedUsable(locators, locatorName, sid, usable) {
			return sid, nil
		}
		locators.ReleaseSID(sid)
		// The saved SID was refused by usable; skip retrying the same address.
		fresh, _, err := locators.AllocateUsableSID(locatorName, nil, usable)
		return fresh, err
	}
	if savedSID, ok := records.lookupPreferred(key); ok {
		if sid, ok := tryAllocateSaved(locators, locatorName, savedSID, usable); ok {
			return sid, nil
		}
	}
	sid, _, err := locators.AllocateUsableSID(locatorName, nil, usable)
	return sid, err
}

func reservedUsable(locators *locator.Manager, locatorName string, sid netip.Addr, usable func(netip.Prefix) error) bool {
	if usable == nil {
		return true
	}
	loc, ok := locators.Get(locatorName)
	if !ok {
		return false
	}
	return usable(loc.FunctionRange(sid)) == nil
}

func tryAllocateSaved(locators *locator.Manager, locatorName string, savedSID netip.Addr, usable func(netip.Prefix) error) (netip.Addr, bool) {
	loc, ok := locators.Get(locatorName)
	if !ok {
		return netip.Addr{}, false
	}
	fn, ok := canonicalFunction(&loc, savedSID)
	if !ok {
		return netip.Addr{}, false
	}
	sid, _, err := locators.AllocateUsableSID(locatorName, &fn, usable)
	if err != nil {
		return netip.Addr{}, false
	}
	return sid, true
}

func (r *ServiceSIDRecords) saveLocked() {
	out := make([]ServiceSIDRecord, 0, len(r.recs))
	for _, rec := range r.recs {
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b ServiceSIDRecord) int { return a.SID.Compare(b.SID) })
	if err := r.store.SaveServiceSIDRecords(out); err != nil {
		r.logger.Warn("record the VRFs and bridge domains of the service SIDs in the state file",
			zap.Error(err))
	}
}
