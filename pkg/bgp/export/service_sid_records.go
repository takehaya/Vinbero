package export

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/takehaya/vinbero/pkg/sidhold"
	"go.uber.org/zap"
)

// ServiceSIDRecord names the VRF an auto-advertise End.DT4 or End.DT6 SID
// was minted for. The pinned entry holds only the VRF device's ifindex,
// which another VRF can hold after a restart; the record is what tells a
// graceful restart that a VRF taking the SID back is the same VRF. VRFID is
// that VRF object's vrf_id, so a VRF made again under the same name is
// another VRF; 0 in a record written before the id was recorded.
type ServiceSIDRecord struct {
	SID    netip.Addr
	VRF    string
	VRFID  uint32
	Action uint8
}

// ServiceSIDStore loads and saves the records (the daemon's state file).
type ServiceSIDStore interface {
	ServiceSIDRecords() []ServiceSIDRecord
	SaveServiceSIDRecords([]ServiceSIDRecord) error
}

// ServiceSIDRecords holds a record for each auto-advertise service SID
// installed, and writes the whole set to its store on each change. A write
// that fails is logged and the change stays in memory, so the next write
// carries it. Until then the file lacks a new record, and a SID without one
// is never taken back by a graceful restart; or it still has a dropped one,
// which can name the VRF the SID was earlier minted for, and is taken for
// that VRF only while that VRF's device is the one the entry decaps into.
// A nil *ServiceSIDRecords records nothing.
type ServiceSIDRecords struct {
	mu     sync.Mutex
	store  ServiceSIDStore
	logger *zap.Logger
	recs   map[netip.Addr]ServiceSIDRecord
}

// NewServiceSIDRecords loads the records of the earlier run from store.
func NewServiceSIDRecords(store ServiceSIDStore, logger *zap.Logger) *ServiceSIDRecords {
	r := &ServiceSIDRecords{store: store, logger: logger, recs: make(map[netip.Addr]ServiceSIDRecord)}
	for _, rec := range store.ServiceSIDRecords() {
		r.recs[rec.SID] = rec
	}
	return r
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

// put records that sid was minted for, or taken back by, the VRF object vrf
// with action.
func (r *ServiceSIDRecords) put(sid netip.Addr, vrf sidhold.VRFRef, action uint8) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := ServiceSIDRecord{SID: sid, VRF: vrf.Name, VRFID: vrf.ID, Action: action}
	if cur, ok := r.recs[sid]; ok && cur == rec {
		return
	}
	r.recs[sid] = rec
	r.saveLocked()
}

// drop forgets sid, once its entry is removed.
func (r *ServiceSIDRecords) drop(sid netip.Addr) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.recs[sid]; !ok {
		return
	}
	delete(r.recs, sid)
	r.saveLocked()
}

// keepOnly forgets every record but those of keep, for the boot: the SIDs
// of the earlier run that this run does not keep are removed (or no longer
// the exporter's).
func (r *ServiceSIDRecords) keepOnly(keep map[netip.Addr]retainedSID) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := len(r.recs)
	for sid := range r.recs {
		if _, ok := keep[sid]; !ok {
			delete(r.recs, sid)
		}
	}
	if len(r.recs) != n {
		r.saveLocked()
	}
}

// ForgetEarlierRun forgets every record, for a boot that removes the SIDs
// of the earlier run instead of keeping them (no graceful restart).
func (r *ServiceSIDRecords) ForgetEarlierRun() {
	r.keepOnly(nil)
}

func (r *ServiceSIDRecords) saveLocked() {
	out := make([]ServiceSIDRecord, 0, len(r.recs))
	for _, rec := range r.recs {
		out = append(out, rec)
	}
	slices.SortFunc(out, func(a, b ServiceSIDRecord) int { return a.SID.Compare(b.SID) })
	if err := r.store.SaveServiceSIDRecords(out); err != nil {
		r.logger.Warn("record the VRFs of the service SIDs in the state file; a graceful restart will not take back a SID it lacks",
			zap.Error(err))
	}
}
