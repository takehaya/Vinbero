package export

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
	"go.uber.org/zap"
)

// mapResolver resolves the VRFs it lists, to their ifindex, and no other.
type mapResolver map[string]uint32

func (m mapResolver) Resolve(name string) (uint32, uint32, error) {
	i, ok := m[name]
	if !ok {
		return 0, 0, errors.New("no such VRF")
	}
	return i, testTable, nil
}

// memSIDStore is the state file of the service SID records.
type memSIDStore struct {
	recs    []ServiceSIDRecord
	saves   int
	saveErr error
}

func (s *memSIDStore) ServiceSIDRecords() []ServiceSIDRecord { return slices.Clone(s.recs) }

func (s *memSIDStore) SaveServiceSIDRecords(recs []ServiceSIDRecord) error {
	s.saves++
	if s.saveErr != nil {
		return s.saveErr
	}
	s.recs = slices.Clone(recs)
	return nil
}

func (s *memSIDStore) vrfOf(sid string) string {
	for _, r := range s.recs {
		if r.SID == netip.MustParseAddr(sid) {
			return r.VRF
		}
	}
	return ""
}

// vrf1Records are the records the earlier run of earlierRunSIDs wrote: its
// End.DT4 and End.DT6 were minted for vrf1. The SID of the VRF that is gone
// (fd00:1:1:12::) has none.
func vrf1Records() *memSIDStore {
	return &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf1", Action: endpointActionDT4},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "vrf1", Action: endpointActionDT6},
	}}
}

// retainEarlierRun is RetainSIDs after a restart in which vrf1 kept its
// device (ifindex 10), with the records of vrf1Records.
func retainEarlierRun(e *Exporter, inv *inventorySidOps) *RetainedSIDs {
	return RetainSIDs(inv, e.locators, NewServiceSIDRecords(vrf1Records(), zap.NewNop()), mapResolver{"vrf1": 10}, zap.NewNop())
}

// A VRF that holds, after the restart, the device index of another VRF the
// earlier run advertised does not take that VRF's SIDs, and the SIDs are
// removed at once: their entries would decap the peers' stale routes of
// the other VRF into it. Whether the earlier VRF is gone or has another
// device now, the result is the same.
func TestRetainSIDsAnotherVRFAtTheIndexTakesNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		vrfs mapResolver
	}{
		{"earlier VRF gone", mapResolver{"vrf2": 10}},
		{"earlier VRF at another index", mapResolver{"vrf1": 20, "vrf2": 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, base := newTestExporter(t)
			inv := earlierRunSIDs(e, base)
			store := vrf1Records()
			recs := NewServiceSIDRecords(store, zap.NewNop())
			r := RetainSIDs(inv, e.locators, recs, tc.vrfs, zap.NewNop())
			for _, sid := range []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"} {
				if !slices.Contains(inv.deleted, sid) {
					t.Errorf("RetainSIDs did not remove %s (deleted %v)", sid, inv.deleted)
				}
			}
			if len(store.recs) != 0 {
				t.Errorf("records left for removed SIDs: %v", store.recs)
			}
			e.SetRetainedSIDs(r)
			e.SetServiceSIDRecords(recs)
			b := testBinding()
			b.VRFName = "vrf2" // the exporter resolves it to ifindex 10
			if _, err := e.EnableVRF(b); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			if len(inv.created) != 2 {
				t.Fatalf("vrf2 minted %v, want two new SIDs", inv.created)
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			for _, route := range adv.advertised {
				if route.SRv6SID == "fd00:1:1:10::" || route.SRv6SID == "fd00:1:1:11::" {
					t.Errorf("vrf2 advertised vrf1's SID %s", route.SRv6SID)
				}
			}
			for _, c := range inv.created {
				if got := store.vrfOf(netip.MustParsePrefix(c.prefix).Addr().String()); got != "vrf2" {
					t.Errorf("record of %s names %q, want vrf2", c.prefix, got)
				}
			}
		})
	}
}

// The same VRF with the same device takes its SIDs back, and their records
// stay; the sweep removes the SID no VRF took and leaves the records of the
// taken ones.
func TestRetainSIDsSameVRFTakesBack(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	store := vrf1Records()
	recs := NewServiceSIDRecords(store, zap.NewNop())
	r := RetainSIDs(inv, e.locators, recs, mapResolver{"vrf1": 10}, zap.NewNop())
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 0 || len(inv.deleted) != 0 {
		t.Fatalf("created %v, deleted %v, want vrf1's SIDs taken back", inv.created, inv.deleted)
	}
	r.Sweep()
	if !slices.Equal(inv.deleted, []string{"fd00:1:1:12::/128"}) {
		t.Errorf("the sweep deleted %v, want only the gone VRF's SID", inv.deleted)
	}
	if store.vrfOf("fd00:1:1:10::") != "vrf1" || store.vrfOf("fd00:1:1:11::") != "vrf1" || len(store.recs) != 2 {
		t.Errorf("records %v, want vrf1's two", store.recs)
	}
	// The records predate the vrf_id; taking the SIDs back writes it.
	for _, rec := range store.recs {
		if rec.VRFID != testBinding().VRFID {
			t.Errorf("record %v after the take-back, want vrf_id %d", rec, testBinding().VRFID)
		}
	}
}

// A record names the VRF object it was minted for: the same object takes
// its SIDs back, while a VRF made again under the same name (another
// vrf_id, the same device) mints new ones and leaves the earlier SIDs to
// the sweep.
func TestRetainSIDsNeedsTheSameVRFObject(t *testing.T) {
	for _, tc := range []struct {
		name     string
		vrfID    uint32
		takeBack bool
	}{
		{"same VRF object", 3, true},
		{"VRF made again under the same name", 9, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, base := newTestExporter(t)
			inv := earlierRunSIDs(e, base)
			store := vrf1Records()
			for i := range store.recs {
				store.recs[i].VRFID = 3
			}
			recs := NewServiceSIDRecords(store, zap.NewNop())
			e.SetRetainedSIDs(RetainSIDs(inv, e.locators, recs, mapResolver{"vrf1": 10}, zap.NewNop()))
			e.SetServiceSIDRecords(recs)
			b := testBinding()
			b.VRFID = tc.vrfID
			if _, err := e.EnableVRF(b); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			if took := len(inv.created) == 0; took != tc.takeBack {
				t.Errorf("took back %v (minted %v), want %v", took, inv.created, tc.takeBack)
			}
			for _, c := range inv.created {
				if c.id != sidhold.VRF(sidhold.VRFRef{Name: "vrf1", ID: tc.vrfID}, c.action) {
					t.Errorf("minted %s for %q", c.prefix, c.id)
				}
			}
		})
	}
}

// A state file written before the records were kept (the first restart
// after an upgrade) names no VRF: no VRF takes an earlier SID back, even at
// the same index; each mints new ones, the earlier SIDs keep forwarding
// until the sweep, and the sweep removes them.
func TestRetainSIDsWithoutRecordsTakesNothing(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	store := &memSIDStore{}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	r := RetainSIDs(inv, e.locators, recs, mapResolver{"vrf1": 10}, zap.NewNop())
	if len(r.kept) != 3 || len(inv.deleted) != 0 {
		t.Fatalf("kept %d, deleted %v, want the 3 earlier SIDs kept until the sweep", len(r.kept), inv.deleted)
	}
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 2 {
		t.Fatalf("vrf1 minted %v, want two new SIDs", inv.created)
	}
	if n := r.Sweep(); n != 3 {
		t.Errorf("Sweep removed %d, want the 3 earlier SIDs", n)
	}
	if len(store.recs) != 2 || store.vrfOf(netip.MustParsePrefix(inv.created[0].prefix).Addr().String()) != "vrf1" {
		t.Errorf("records %v, want the two new SIDs of vrf1", store.recs)
	}
}

// A record whose behavior is not the entry's does not name the SID's VRF.
func TestRetainSIDsRecordOfAnotherBehaviorTakesNothing(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "vrf1", Action: endpointActionDT6},
	}}
	r := RetainSIDs(inv, e.locators, NewServiceSIDRecords(store, zap.NewNop()), mapResolver{"vrf1": 10}, zap.NewNop())
	if k := r.kept[netip.MustParseAddr("fd00:1:1:10::")]; k.vrf != "" {
		t.Errorf("kept SID names VRF %q, want none", k.vrf)
	}
	r.Sweep()
	if len(store.recs) != 0 {
		t.Errorf("records %v after the sweep, want none", store.recs)
	}
}

// A SID whose recorded VRF moved that cannot be removed now stays for the
// sweep, and no VRF takes it back.
func TestRetainSIDsMovedVRFDeleteFailsKeepsForSweep(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	base.deleteErr = errors.New("delete failed")
	r := RetainSIDs(inv, e.locators, NewServiceSIDRecords(vrf1Records(), zap.NewNop()), mapResolver{"vrf2": 10}, zap.NewNop())
	e.SetRetainedSIDs(r)
	b := testBinding()
	b.VRFName = "vrf2"
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 2 {
		t.Fatalf("vrf2 minted %v, want two new SIDs", inv.created)
	}
	if len(r.kept) != 3 {
		t.Errorf("kept %d, want the 3 earlier SIDs for the sweep", len(r.kept))
	}
}

// The exporter records each SID it mints with its VRF and forgets it once
// removed.
func TestExporterRecordsServiceSIDs(t *testing.T) {
	e, _, sidOps := newTestExporter(t)
	store := &memSIDStore{}
	e.SetServiceSIDRecords(NewServiceSIDRecords(store, zap.NewNop()))
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(store.recs) != 2 {
		t.Fatalf("records %v, want the two SIDs minted", store.recs)
	}
	for _, c := range sidOps.created {
		rec := store.recs[slices.IndexFunc(store.recs, func(r ServiceSIDRecord) bool {
			return r.SID == netip.MustParsePrefix(c.prefix).Addr()
		})]
		if rec.VRF != "vrf1" || rec.Action != c.action {
			t.Errorf("record %v for %v, want vrf1 with its behavior", rec, c)
		}
	}
	e.DisableVRF("vrf1")
	if len(store.recs) != 0 {
		t.Errorf("records %v after DisableVRF, want none", store.recs)
	}
}

// A record whose write failed stays in memory, and the next write carries
// it.
func TestServiceSIDRecordsFailedWriteIsCarried(t *testing.T) {
	store := &memSIDStore{saveErr: errors.New("disk full")}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	recs.put(netip.MustParseAddr("fd00:1:1:10::"), sidhold.VRFRef{Name: "vrf1", ID: 3}, endpointActionDT4)
	store.saveErr = nil
	recs.put(netip.MustParseAddr("fd00:1:1:11::"), sidhold.VRFRef{Name: "vrf1", ID: 3}, endpointActionDT6)
	if len(store.recs) != 2 {
		t.Errorf("records %v, want both", store.recs)
	}
}

// Without graceful restart the boot removes the earlier SIDs and forgets
// their records.
func TestForgetEarlierRun(t *testing.T) {
	store := vrf1Records()
	NewServiceSIDRecords(store, zap.NewNop()).ForgetEarlierRun()
	if len(store.recs) != 0 {
		t.Errorf("records %v, want none", store.recs)
	}
	var nilRecs *ServiceSIDRecords
	nilRecs.ForgetEarlierRun()
}
