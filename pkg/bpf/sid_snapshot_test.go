package bpf

import "testing"

// An entry whose aux cannot be read (written outside the API with an index
// past sid_aux_map) is listed and got without its aux. It used to fail every
// SidFunctionList.
func TestSidSnapshotsListAnEntryWhoseAuxCannotBeRead(t *testing.T) {
	m := auxTestOps(t)
	const bad, good = "fd00:1:a12::1/128", "fd00:1:a12::2/128"
	if err := m.objs.SidFunctionMap.Put(mustKey(t, bad), &SidFunctionEntry{Action: actionEndX, AuxIndex: 4000}); err != nil {
		t.Fatalf("put entry: %v", err)
	}
	t.Cleanup(func() { _ = m.ForceDeleteSidFunction(bad) })
	if err := m.CreateSidFunction(good, &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nexthopBytes(t, "fe80::1")), OwnerRPC); err != nil {
		t.Fatalf("create %s: %v", good, err)
	}
	t.Cleanup(func() { _ = m.ForceDeleteSidFunction(good) })

	snaps, err := m.ListSidSnapshots()
	if err != nil {
		t.Fatalf("ListSidSnapshots: %v", err)
	}
	if s, ok := snaps[bad]; !ok || s.Aux != nil || s.Entry.AuxIndex != 4000 {
		t.Errorf("%s: %+v (listed %v), want the entry without its aux", bad, s, ok)
	}
	if s, ok := snaps[good]; !ok || s.Aux == nil {
		t.Errorf("%s: %+v (listed %v), want the entry with its aux", good, s, ok)
	}
	if s, ok, err := m.GetSidSnapshot(bad); err != nil || !ok || s.Aux != nil {
		t.Errorf("GetSidSnapshot(%s) = %+v, %v, %v, want the entry without its aux", bad, s, ok, err)
	}
}
