package vinbero

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// fakeEsiMap is esi_map in memory; bootSegments starts each run with an
// empty one, as a start that keeps nothing of the earlier run's map does.
type fakeEsiMap map[[bpf.ESILen]byte]bpf.EsiEntry

func (f fakeEsiMap) CreateEsi(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	f[esi] = *e
	return nil
}

func (f fakeEsiMap) DeleteEsi(esi [bpf.ESILen]byte) error {
	if _, ok := f[esi]; !ok {
		return fmt.Errorf("failed to delete esi entry: %w", ebpf.ErrKeyNotExist)
	}
	delete(f, esi)
	return nil
}

func (f fakeEsiMap) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	e, ok := f[esi]
	if !ok {
		return nil, fmt.Errorf("failed to lookup esi entry: %w", ebpf.ErrKeyNotExist)
	}
	return &e, nil
}

func (f fakeEsiMap) SetEsiDfPe(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error) {
	e, ok := f[esi]
	if !ok {
		return nil, fmt.Errorf("failed to lookup esi entry: %w", ebpf.ErrKeyNotExist)
	}
	e.DfPeSrcAddr = df
	f[esi] = e
	return &e, nil
}

var esi2 = [bpf.ESILen]byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 2}

func esEntry(local bool, mode uint8, localPE, df string) *bpf.EsiEntry {
	l, _ := bpf.ParseIPv6(localPE)
	d, _ := bpf.ParseIPv6(df)
	return bpf.NewEsiEntry(bpf.EsiConfig{LocalAttached: local, RedundancyMode: mode, LocalPeSrcAddr: l, DfPeSrcAddr: d})
}

// boot starts the segment book from the state file at path, the way
// InitResourceManager does, with an empty esi_map.
func bootSegments(t *testing.T, path string) (*EthernetSegments, fakeEsiMap, *netresource.ResourceManager) {
	t.Helper()
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	m := fakeEsiMap{}
	s := NewEthernetSegments(m, res, zap.NewNop())
	if err := s.restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	return s, m, res
}

// breakStateFile makes the next writes of the state file fail, also as root.
func breakStateFile(t *testing.T, path string) func() {
	t.Helper()
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

// A segment comes back after a restart as it was created, its operator DF
// and RD included; a deleted one does not.
func TestEthernetSegmentsRestartRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _, _ := bootSegments(t, path)
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), "65000:1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(esi2, esEntry(false, 7, "", ""), ""); err != nil {
		t.Fatal(err)
	}
	df, _ := bpf.ParseIPv6("fc00:2::2")
	if _, err := s.SetDF(esi1, df); err != nil {
		t.Fatal(err)
	}
	_, m, res := bootSegments(t, path)
	if want := *esEntry(true, 2, "fc00:1::1", "fc00:2::2"); m[esi1] != want {
		t.Errorf("esi1 after restart = %+v, want %+v", m[esi1], want)
	}
	if want := *esEntry(false, 7, "", ""); m[esi2] != want {
		t.Errorf("esi2 (a mode the enum does not name) after restart = %+v, want %+v", m[esi2], want)
	}
	recs := res.EthernetSegments()
	if len(recs) != 2 || recs[0].RD != "65000:1" || recs[0].RedundancyMode != "ESI_REDUNDANCY_MODE_ALL_ACTIVE" || recs[1].RedundancyMode != "7" {
		t.Errorf("records = %+v", recs)
	}

	s2 := NewEthernetSegments(m, res, zap.NewNop())
	if _, err := s2.SetDF(esi1, [bpf.IPv6AddrLen]byte{}); err != nil {
		t.Fatal(err)
	}
	if existed, err := s2.Delete(esi2); err != nil || !existed {
		t.Fatalf("delete: existed=%v err=%v", existed, err)
	}
	if existed, err := s2.Delete(esi2); err != nil || existed {
		t.Fatalf("second delete: existed=%v err=%v", existed, err)
	}
	_, m, _ = bootSegments(t, path)
	if _, ok := m[esi2]; ok || len(m) != 1 {
		t.Errorf("after delete and restart: %+v", m)
	}
	if m[esi1].DfPeSrcAddr != ([bpf.IPv6AddrLen]byte{}) {
		t.Errorf("a cleared DF came back: %+v", m[esi1])
	}
}

// A create, delete or DF change whose save fails changes neither the map
// nor the file, and the same call made again succeeds and is written.
func TestEthernetSegmentsSaveFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, m, res := bootSegments(t, path)
	first := esEntry(true, 2, "fc00:1::1", "")
	if err := s.Create(esi1, first, "65000:1"); err != nil {
		t.Fatal(err)
	}
	before := res.EthernetSegments()

	repair := breakStateFile(t, path)
	if err := s.Create(esi2, esEntry(true, 2, "fc00:1::1", ""), ""); err == nil {
		t.Fatal("a create whose save failed succeeded")
	}
	if err := s.Create(esi1, esEntry(false, 1, "", ""), "65000:9"); err == nil {
		t.Fatal("an overwrite whose save failed succeeded")
	}
	if existed, err := s.Delete(esi1); err == nil || existed {
		t.Fatalf("a delete whose save failed: existed=%v err=%v", existed, err)
	}
	df, _ := bpf.ParseIPv6("fc00:2::2")
	if _, err := s.SetDF(esi1, df); err == nil {
		t.Fatal("a DF change whose save failed succeeded")
	}
	if _, ok := m[esi2]; ok || len(m) != 1 || m[esi1] != *first {
		t.Errorf("map after failed changes = %+v", m)
	}
	if got := res.EthernetSegments(); !reflect.DeepEqual(got, before) {
		t.Errorf("record after failed changes = %+v, want %+v", got, before)
	}
	repair()

	// The same overwrite again: written although the record in memory did
	// not change since the last write that succeeded.
	if err := s.Create(esi1, first, "65000:1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the retried create was not written: %v", err)
	}
	if err := s.Create(esi2, esEntry(true, 2, "fc00:1::1", ""), ""); err != nil {
		t.Fatal(err)
	}
	_, m, _ = bootSegments(t, path)
	if len(m) != 2 {
		t.Errorf("after retries and restart: %+v", m)
	}
}

// A daemon killed between the map write and the file write starts with what
// the file has, as the restore writes every record (and, over a pinned map,
// removes the entries no record has): a create the RPC did not confirm is
// gone, a delete it did not confirm is undone.
func TestEthernetSegmentsKilledBetweenMapAndFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, m, _ := bootSegments(t, path)
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), ""); err != nil {
		t.Fatal(err)
	}
	// The map writes of a create of esi2 and a delete of esi1, then the kill.
	_ = m.CreateEsi(esi2, esEntry(true, 2, "fc00:1::1", ""))
	_ = m.DeleteEsi(esi1)
	_, m, _ = bootSegments(t, path)
	if _, ok := m[esi1]; !ok || len(m) != 1 {
		t.Errorf("after the kill and restart: %+v", m)
	}
}

// A segment names no interface: it comes back whether or not the circuits
// on it do. A circuit whose interface vanished is dropped by its own rule
// and the segment stays, as it does when the interface goes while running.
func TestEthernetSegmentsRestoreWithVanishedCircuit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _, res := bootSegments(t, path)
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), ""); err != nil {
		t.Fatal(err)
	}
	gone := LinkID{Name: "gone0", Ifindex: 11, MAC: macA}
	kept := LinkID{Name: "kept0", Ifindex: 12, MAC: macA}
	if err := res.SaveL2Circuits([]netresource.ManagedL2Circuit{
		circuitRecord(circuitOn(gone, 0, 100, esi1)),
		circuitRecord(circuitOn(kept, 0, 100, esi1)),
	}); err != nil {
		t.Fatal(err)
	}

	_, m, res := bootSegments(t, path)
	c := NewL2Circuits(newFakeL2Maps(), res, zap.NewNop())
	l2 := c.maps.(*fakeL2Maps)
	c.linkByIndex = func(ifindex uint32) (LinkID, bool, error) {
		if ifindex == kept.Ifindex {
			return kept, true, nil
		}
		return LinkID{}, false, nil
	}
	if err := c.restore(); err != nil {
		t.Fatal(err)
	}
	if _, ok := m[esi1]; !ok {
		t.Error("the segment was not restored")
	}
	if _, ok := l2.entries[circuitKey{11, 0}]; ok {
		t.Error("the circuit of the vanished interface was restored")
	}
	if l2.esi[circuitKey{12, 0}] != esi1 {
		t.Errorf("the circuit on the segment lost its ESI: %v", l2.esi)
	}
	if len(res.L2Circuits()) != 1 || len(res.EthernetSegments()) != 1 {
		t.Errorf("records: circuits %+v segments %+v", res.L2Circuits(), res.EthernetSegments())
	}
}

// A record that does not decode, or a second one of an ESI, stops the start.
func TestEthernetSegmentsRestoreRefuses(t *testing.T) {
	for _, recs := range [][]netresource.ManagedEthernetSegment{
		{{ESI: "01:02", RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"}},
		{{ESI: "00:00:00:00:00:00:00:00:00:00", RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"}},
		{{ESI: bpf.FormatESI(esi1), RedundancyMode: "ESI_REDUNDANCY_MODE_NOPE"}},
		{{ESI: bpf.FormatESI(esi1), RedundancyMode: "300"}},
		{{ESI: bpf.FormatESI(esi1), RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "nope"}},
		{
			{ESI: bpf.FormatESI(esi1), RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
			{ESI: bpf.FormatESI(esi1), RedundancyMode: "ESI_REDUNDANCY_MODE_SINGLE_ACTIVE"},
		},
	} {
		path := filepath.Join(t.TempDir(), "state.json")
		res, err := netresource.NewResourceManager(path, zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		if err := res.SaveEthernetSegments(recs); err != nil {
			t.Fatal(err)
		}
		m := fakeEsiMap{}
		if err := NewEthernetSegments(m, res, zap.NewNop()).restore(); err == nil {
			t.Errorf("%+v: restored", recs)
		}
		if len(m) != 0 {
			t.Errorf("%+v: wrote %+v before refusing", recs, m)
		}
	}
}

// A segment stored with an ESI that BGP peers would reject does not stop the
// start: it is restored to the data plane, and a warning names it.
func TestEthernetSegmentsRestoreWarnsOnUnadvertisableESI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	const bad = "01:aa:bb:cc:00:00:01:00:05:01"
	if err := res.SaveEthernetSegments([]netresource.ManagedEthernetSegment{
		{ESI: bad, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
	}); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	m := fakeEsiMap{}
	if err := NewEthernetSegments(m, res, zap.New(core)).restore(); err != nil {
		t.Fatalf("restore refused a stored segment: %v", err)
	}
	if len(m) != 1 {
		t.Errorf("segment not restored: %v", m)
	}
	w := logs.FilterMessageSnippet("would reject").All()
	if len(w) != 1 || w[0].ContextMap()["esi"] != bad {
		t.Errorf("warnings = %+v", logs.All())
	}
}

// A map that cannot be read leaves the segment as it was.
func TestEthernetSegmentsCreateReadFailure(t *testing.T) {
	s := NewEthernetSegments(failingGet{fakeEsiMap{}}, nil, zap.NewNop())
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), ""); err == nil {
		t.Fatal("create without reading the previous entry succeeded")
	}
}

type failingGet struct{ fakeEsiMap }

func (failingGet) GetEsi([bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	return nil, errors.New("injected read failure")
}

// OperatorDF is the DF the operator gave the segment: the one es create and
// es df-set wrote and the state file restores, not one DF election wrote,
// and nothing once es df-clear or es delete took it back or a save failed.
func TestEthernetSegmentsOperatorDF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _, _ := bootSegments(t, path)
	pe2, _ := bpf.ParseIPv6("fc00:2::2")
	pe3, _ := bpf.ParseIPv6("fc00:3::3")
	want := func(when string, s *EthernetSegments, df [bpf.IPv6AddrLen]byte, ok bool) {
		t.Helper()
		if got, gotOK := s.OperatorDF(esi1); got != df || gotOK != ok {
			t.Errorf("%s: OperatorDF = %v, %v; want %v, %v", when, got, gotOK, df, ok)
		}
	}
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", "fc00:2::2"), ""); err != nil {
		t.Fatal(err)
	}
	want("after create", s, pe2, true)
	if _, err := s.WriteDF(esi1, pe2, pe3, false); err != nil {
		t.Fatal(err)
	}
	want("after an election", s, pe2, true)
	s2, _, _ := bootSegments(t, path)
	want("after a restart", s2, pe2, true)

	if _, err := s.SetDF(esi1, pe3); err != nil {
		t.Fatal(err)
	}
	want("after df-set", s, pe3, true)
	restore := breakStateFile(t, path)
	if _, err := s.SetDF(esi1, pe2); err == nil {
		t.Fatal("df-set with a failed save succeeded")
	}
	want("after a df-set whose save failed", s, pe3, true)
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", ""), ""); err == nil {
		t.Fatal("create with a failed save succeeded")
	}
	want("after a create whose save failed", s, pe3, true)
	restore()
	if _, err := s.SetDF(esi1, [bpf.IPv6AddrLen]byte{}); err != nil {
		t.Fatal(err)
	}
	want("after df-clear", s, [bpf.IPv6AddrLen]byte{}, false)
	if _, err := s.SetDF(esi1, pe2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Delete(esi1); err != nil {
		t.Fatal(err)
	}
	want("after delete", s, [bpf.IPv6AddrLen]byte{}, false)
}

// A SINGLE_ACTIVE segment of the state file is restored with a warning that
// it forwards as ALL_ACTIVE.
func TestEthernetSegmentsRestoreWarnsSingleActive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if err := res.SaveEthernetSegments([]netresource.ManagedEthernetSegment{
		{ESI: "01:00:00:00:00:00:00:00:01:00", RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE"},
		{ESI: "01:00:00:00:00:00:00:00:02:00", RedundancyMode: "ESI_REDUNDANCY_MODE_SINGLE_ACTIVE"},
	}); err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zap.WarnLevel)
	m := fakeEsiMap{}
	if err := NewEthernetSegments(m, res, zap.New(core)).restore(); err != nil {
		t.Fatal(err)
	}
	w := logs.FilterMessage(SingleActiveWarning).All()
	if len(m) != 2 || len(w) != 1 || w[0].ContextMap()["esi"] != "01:00:00:00:00:00:00:00:02:00" {
		t.Errorf("map = %v, warnings = %+v", m, logs.All())
	}
}

// With EVPN auto-advertise on, a segment with an RD has its RT4 advertised
// and takes part in DF election, so its operator DF is not kept; without
// an RD, or with auto-advertise off, it is.
func TestEthernetSegmentsOperatorDFOfAdvertisedSegment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _, res := bootSegments(t, path)
	pe2, _ := bpf.ParseIPv6("fc00:2::2")
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", "fc00:2::2"), "65000:1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(esi2, esEntry(true, 2, "fc00:1::1", "fc00:2::2"), ""); err != nil {
		t.Fatal(err)
	}
	if df, ok := s.OperatorDF(esi1); !ok || df != pe2 {
		t.Errorf("auto-advertise off: OperatorDF(esi1) = %v, %v; want fc00:2::2", df, ok)
	}
	s.SetRT4AutoAdvertise(true)
	if _, ok := s.OperatorDF(esi1); ok {
		t.Error("auto-advertise on: the operator DF of a segment with an RD is kept")
	}
	if df, ok := s.OperatorDF(esi2); !ok || df != pe2 {
		t.Errorf("auto-advertise on: OperatorDF(esi2) without an RD = %v, %v; want fc00:2::2", df, ok)
	}
	s2 := NewEthernetSegments(fakeEsiMap{}, res, zap.NewNop())
	if err := s2.restore(); err != nil {
		t.Fatal(err)
	}
	s2.SetRT4AutoAdvertise(true)
	if _, ok := s2.OperatorDF(esi1); ok {
		t.Error("after a restart: the operator DF of a segment with an RD is kept")
	}
	if err := s.Create(esi1, esEntry(true, 2, "fc00:1::1", "fc00:2::2"), ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.OperatorDF(esi1); !ok {
		t.Error("the RD taken away by es create still counts")
	}
}

func TestRFCDFReuse(t *testing.T) {
	m := fakeEsiMap{}
	s := &EthernetSegments{maps: m}
	want := esEntry(true, 2, "fd00::1", "")
	want.DfMode = bpf.DFRFC7432
	prev := *want
	prev.DfReady, prev.DfCount, prev.DfRank = 1, 3, 2
	for _, tc := range []struct {
		mode, ready, n, rank uint8
		keep                 bool
	}{
		{0, 0, 0, 0, false}, {1, 0, 3, 2, false}, {1, 1, 3, 3, false}, {1, 1, 34, 0, false}, {1, 1, 3, 2, true},
	} {
		old := prev
		old.DfMode, old.DfReady, old.DfCount, old.DfRank = tc.mode, tc.ready, tc.n, tc.rank
		m[esi2] = old
		next := *want
		if s.keepDFLocked(esi2, &next) != tc.keep || (tc.keep && next != prev) || (!tc.keep && next != *want) {
			t.Fatalf("%+v got %+v", tc, next)
		}
	}
}

func TestRFCDFInvalidRecord(t *testing.T) {
	saved := segmentRecord(esi2, esEntry(true, 2, "fd00::1", ""), "65000:1")
	saved.DFElection = "preference"
	if _, _, err := SegmentEntry(saved); err == nil {
		t.Fatal("restored an unsupported election mode")
	}
	saved.DFElection = "rfc7432"
	if _, _, err := SegmentEntry(saved); err != nil {
		t.Fatal(err)
	}
	saved.DfPeSrcAddr = "fd00::2"
	if _, _, err := SegmentEntry(saved); err == nil {
		t.Fatal("restored a static DF in RFC mode")
	}
}

func TestDFLinkTrackingPersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, _, _ := bootSegments(t, path)
	for _, policy := range []string{"auto", "on", "off", "auto"} {
		if err := s.CreateWithTracking(esi2, esEntry(true, 2, "fd00::1", ""), "65000:1", policy); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SetDF(esi2, [16]byte{}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil || bytes.Contains(raw, []byte("df_link_tracking")) != (policy != "auto") {
			t.Fatalf("%s: %s %v", policy, raw, err)
		}
		s, _, _ = bootSegments(t, path)
		if rd, got := s.ExportSettings(esi2); got != policy || rd != "65000:1" {
			t.Fatalf("restore: %q %q", rd, got)
		}
	}
	rec := segmentRecord(esi2, esEntry(true, 2, "fd00::1", ""), "10.0.0.1:1")
	for _, p := range []string{"invalid", "off"} {
		rec.DFLinkTracking, rec.AutoESIRoutes = p, p == "off"
		if _, _, err := SegmentEntry(rec); err == nil {
			t.Fatalf("accepted invalid policy %q", p)
		}
	}
}
