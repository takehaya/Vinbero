package vinbero

import (
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// pinnedEsiMap is esi_map pinned with pin_maps: it keeps what the earlier
// run wrote, and it can be listed.
type pinnedEsiMap struct{ fakeEsiMap }

func (p pinnedEsiMap) ListEsi() (map[[bpf.ESILen]byte]*bpf.EsiEntry, error) {
	out := map[[bpf.ESILen]byte]*bpf.EsiEntry{}
	for esi, e := range p.fakeEsiMap {
		out[esi] = &e
	}
	return out, nil
}

// restartOver restores the segments of res over the map m an earlier run
// left, keeping the earlier DF or not.
func restartOver(t *testing.T, m pinnedEsiMap, res *netresource.ResourceManager, keep bool) *EthernetSegments {
	t.Helper()
	s := NewEthernetSegments(m, res, zap.NewNop())
	s.keepEarlierDF = keep
	if err := s.restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	return s
}

// An earlier run's segments, saved without a DF; its election then wrote
// fc00:2::2 as esi1's DF into the pinned map.
func earlierRun(t *testing.T) (pinnedEsiMap, *netresource.ResourceManager) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	s, m, res := bootSegments(t, path)
	if err := s.Create(esi1, esEntry(true, 1, "fc00:1::1", ""), "65000:1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(esi2, esEntry(false, 1, "", ""), ""); err != nil {
		t.Fatal(err)
	}
	df, _ := bpf.ParseIPv6("fc00:2::2")
	if _, err := m.SetEsiDfPe(esi1, df); err != nil {
		t.Fatal(err)
	}
	return pinnedEsiMap{m}, res
}

// Under graceful restart the restore keeps the DF the earlier run elected
// for an attached segment the state file restores unchanged, instead of
// putting back the record's (none), and names it for the applier to hold.
func TestEthernetSegmentsRestoreKeepsEarlierDF(t *testing.T) {
	m, res := earlierRun(t)
	s := restartOver(t, m, res, true)
	if want := *esEntry(true, 1, "fc00:1::1", "fc00:2::2"); m.fakeEsiMap[esi1] != want {
		t.Errorf("esi1 = %+v, want the earlier DF kept: %+v", m.fakeEsiMap[esi1], want)
	}
	if got := s.KeptDF(); !slices.Equal(got, [][bpf.ESILen]byte{esi1}) {
		t.Errorf("KeptDF = %v, want [esi1] (esi2 is not attached)", got)
	}
}

// Any other start restores the record's DF, as when the map was not pinned.
func TestEthernetSegmentsRestoreWithoutKeepPutsRecordDF(t *testing.T) {
	m, res := earlierRun(t)
	s := restartOver(t, m, res, false)
	if want := *esEntry(true, 1, "fc00:1::1", ""); m.fakeEsiMap[esi1] != want {
		t.Errorf("esi1 = %+v, want the record's %+v", m.fakeEsiMap[esi1], want)
	}
	if got := s.KeptDF(); len(got) != 0 {
		t.Errorf("KeptDF = %v, want none", got)
	}
}

// A map entry that differs from its record but for the DF (a create the
// earlier run did not save) does not keep its DF: the record is restored.
func TestEthernetSegmentsRestoreKeepsNoDFOfAChangedSegment(t *testing.T) {
	m, res := earlierRun(t)
	e := m.fakeEsiMap[esi1]
	e.LocalPeSrcAddr, _ = bpf.ParseIPv6("fc00:1::9")
	m.fakeEsiMap[esi1] = e
	s := restartOver(t, m, res, true)
	if want := *esEntry(true, 1, "fc00:1::1", ""); m.fakeEsiMap[esi1] != want {
		t.Errorf("esi1 = %+v, want the record's %+v", m.fakeEsiMap[esi1], want)
	}
	if got := s.KeptDF(); len(got) != 0 {
		t.Errorf("KeptDF = %v, want none", got)
	}
}

// A pinned entry no record has (an unsaved create of the earlier run) is
// removed, kept DF or not: the map holds the state file's segments only.
func TestEthernetSegmentsRestoreRemovesUnrecordedEntries(t *testing.T) {
	for _, keep := range []bool{false, true} {
		m, res := earlierRun(t)
		esi3 := [bpf.ESILen]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 3}
		m.fakeEsiMap[esi3] = *esEntry(true, 1, "fc00:1::1", "fc00:2::2")
		restartOver(t, m, res, keep)
		if _, ok := m.fakeEsiMap[esi3]; ok {
			t.Errorf("keep=%v: the unrecorded segment is still in esi_map", keep)
		}
		if len(m.fakeEsiMap) != 2 {
			t.Errorf("keep=%v: esi_map = %+v, want esi1 and esi2", keep, m.fakeEsiMap)
		}
	}
}

// The DF restore keeps is not the operator's: the book records the state
// file's DF (none here) as the one the operator gave.
func TestEthernetSegmentsRestoreRecordsTheOperatorDFNotTheKeptOne(t *testing.T) {
	m, res := earlierRun(t)
	s := restartOver(t, m, res, true)
	if df, ok := s.OperatorDF(esi1); ok {
		t.Errorf("OperatorDF = %v, want none: the kept DF was elected, not given", df)
	}
}
