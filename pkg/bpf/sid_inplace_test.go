package bpf

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// fakeInPlaceSteps records the map writes of an in-place change and fails
// the ones a test names.
type fakeInPlaceSteps struct {
	fail    map[string]bool
	nextIdx uint16
	log     []string
	later   []func()
	live    uint32 // the aux index the live entry refers to
}

func (f *fakeInPlaceSteps) step(name string) error {
	f.log = append(f.log, name)
	if f.fail[name] {
		return errors.New(name + " failed")
	}
	return nil
}

func (f *fakeInPlaceSteps) newAux(entry *SidFunctionEntry, _ *SidAuxEntry) error {
	if err := f.step("aux"); err != nil {
		return err
	}
	entry.AuxIndex = f.nextIdx
	return nil
}
func (f *fakeInPlaceSteps) putGrant(uint32, uint32) error    { return f.step("grant") }
func (f *fakeInPlaceSteps) putEntry(*SidFunctionEntry) error { return f.step("entry") }
func (f *fakeInPlaceSteps) deleteGrant(idx uint32) error {
	return f.step(map[bool]string{true: "delete-grant-new", false: "delete-grant-old"}[idx == uint32(f.nextIdx)])
}
func (f *fakeInPlaceSteps) referenced(idx uint32) bool { return idx == f.live }
func (f *fakeInPlaceSteps) freeAux(idx uint32) {
	f.log = append(f.log, map[bool]string{true: "free-new", false: "free-old"}[idx == uint32(f.nextIdx)])
}
func (f *fakeInPlaceSteps) after(d time.Duration, fn func()) {
	f.log = append(f.log, "after")
	f.later = append(f.later, fn)
}

// Every row of the in-place change's failure table at the map layer: what
// is written, in which order, what is undone, and what is kept allocated
// when an undo itself fails. The old index (5) is released only after the
// grace period, grant first; the new index is 9.
func TestChangeInPlaceFailureTable(t *testing.T) {
	aux := &SidAuxEntry{}
	for _, tc := range []struct {
		name     string
		aux      bool
		grant    bool
		fail     []string
		wantErr  bool
		wantIdx  uint32
		wantLog  []string // up to and including the deferred release, if any
		runLater []string // what the deferred release does
	}{
		{"decap SID, success", true, true, nil, false, 9,
			[]string{"aux", "grant", "entry", "after"}, []string{"delete-grant-old", "free-old"}},
		{"aux only, success", true, false, nil, false, 9,
			[]string{"aux", "entry", "after"}, []string{"delete-grant-old", "free-old"}},
		{"no aux any more", false, false, nil, false, 0,
			[]string{"entry", "after"}, []string{"delete-grant-old", "free-old"}},
		{"aux allocation or write fails", true, true, []string{"aux"}, true, 0,
			[]string{"aux"}, nil},
		{"grant write fails", true, true, []string{"grant"}, true, 0,
			[]string{"aux", "grant", "free-new"}, nil},
		{"entry switch fails", true, true, []string{"entry"}, true, 0,
			[]string{"aux", "grant", "entry", "delete-grant-new", "free-new"}, nil},
		{"entry switch fails, new grant delete fails", true, true, []string{"entry", "delete-grant-new"}, true, 0,
			[]string{"aux", "grant", "entry", "delete-grant-new"}, nil},
		{"entry switch fails, no grant", true, false, []string{"entry"}, true, 0,
			[]string{"aux", "entry", "free-new"}, nil},
		{"deferred release: old grant delete fails", true, true, []string{"delete-grant-old"}, false, 9,
			[]string{"aux", "grant", "entry", "after"}, []string{"delete-grant-old"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeInPlaceSteps{fail: map[string]bool{}, nextIdx: 9}
			for _, s := range tc.fail {
				f.fail[s] = true
			}
			var a *SidAuxEntry
			if tc.aux {
				a = aux
			}
			var ifindex uint32
			if tc.grant {
				ifindex = 7
			}
			idx, err := changeInPlace(f, 5, 33, a, ifindex)
			if (err != nil) != tc.wantErr || idx != tc.wantIdx {
				t.Fatalf("changeInPlace = %d, %v; want %d, error %v", idx, err, tc.wantIdx, tc.wantErr)
			}
			if !slices.Equal(f.log, tc.wantLog) {
				t.Fatalf("steps %v, want %v", f.log, tc.wantLog)
			}
			// The release is deferred: nothing of the old index has been touched yet.
			before := len(f.log)
			for _, fn := range f.later {
				fn()
			}
			if got := f.log[before:]; !slices.Equal(got, tc.runLater) && !(len(got) == 0 && tc.runLater == nil) {
				t.Fatalf("deferred release %v, want %v", got, tc.runLater)
			}
		})
	}
}

// H15: an undo reads the live entry first and keeps an index it still
// refers to, whichever path ran: nothing of that index is touched, its grant
// included.
func TestChangeInPlaceKeepsAReferencedIndex(t *testing.T) {
	f := &fakeInPlaceSteps{fail: map[string]bool{"entry": true}, nextIdx: 9, live: 9}
	if _, err := changeInPlace(f, 5, 33, &SidAuxEntry{}, 7); err == nil {
		t.Fatal("changeInPlace succeeded with a failed entry switch")
	}
	if want := []string{"aux", "grant", "entry"}; !slices.Equal(f.log, want) {
		t.Errorf("steps %v, want %v", f.log, want)
	}
	f = &fakeInPlaceSteps{fail: map[string]bool{}, nextIdx: 9, live: 5}
	if _, err := changeInPlace(f, 5, 33, &SidAuxEntry{}, 7); err != nil {
		t.Fatal(err)
	}
	before := len(f.log)
	for _, fn := range f.later {
		fn()
	}
	if got := f.log[before:]; len(got) != 0 {
		t.Errorf("deferred release of an index the live entry refers to: %v", got)
	}
}

// TestUpdateSidFunctionInPlaceKeepsEveryBinding switches a decap SID between
// two bindings (slot 33, aux A, grant 7) and (slot 34, aux B, grant 8) over
// and over, while a reader does what a packet does: look up the entry
// without any lock, hold the copied entry for a while (shorter than the
// grace period), then read the aux and the grant through the copied index.
// The reader must always find the entry, and the slot, aux and grant it
// reads must belong to one binding: an index freed and reused within the
// grace period, or switched to before its aux or grant was written, shows
// up as a mixed triple.
func TestUpdateSidFunctionInPlaceKeepsEveryBinding(t *testing.T) {
	m := auxTestOps(t)
	grace := AuxReleaseGrace
	AuxReleaseGrace = 20 * time.Millisecond
	t.Cleanup(func() { AuxReleaseGrace = grace })
	const prefix = "fd00:1:1:1::/128"
	owner := OwnerPluginBundle("inplace")
	type binding struct {
		slot    uint8
		aux     []byte
		ifindex uint32
	}
	bindings := []binding{{33, []byte{0xa, 1, 2, 3}, 7}, {34, []byte{0xb, 4, 5}, 8}}
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw(bindings[0].aux), owner); err != nil {
		t.Fatal(err)
	}
	if err := m.PutEndtVRFGrant(uint32(entry.AuxIndex), 7); err != nil {
		t.Fatal(err)
	}
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	done := make(chan []string)
	go func() {
		var bad []string
		for reads := 0; ; reads++ {
			select {
			case <-stop:
				done <- bad
				return
			default:
			}
			var e SidFunctionEntry
			if err := m.objs.SidFunctionMap.Lookup(key, &e); err != nil {
				bad = append(bad, "entry missing: "+err.Error())
				continue
			}
			if reads%2 == 0 {
				time.Sleep(AuxReleaseGrace / 10)
			}
			var aux SidAuxEntry
			var g BpfPluginEndtVrf
			auxErr := m.objs.SidAuxMap.Lookup(uint32(e.AuxIndex), &aux)
			grantErr := m.objs.PluginEndtVrfMap.Lookup(uint32(e.AuxIndex), &g)
			ok := false
			for _, b := range bindings {
				ok = ok || (e.Action == b.slot && auxErr == nil && SidAuxPluginRawEqual(&aux, b.aux) &&
					grantErr == nil && g.VrfIfindex == b.ifindex)
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("slot %d, aux A %v, aux B %v, grant %d (%v)", e.Action,
					SidAuxPluginRawEqual(&aux, bindings[0].aux), SidAuxPluginRawEqual(&aux, bindings[1].aux), g.VrfIfindex, grantErr))
			}
		}
	}()
	for i := 1; i <= 200; i++ {
		b := bindings[i%2]
		if _, err := m.UpdateSidFunctionInPlace(prefix, owner, b.slot, NewSidAuxPluginRaw(b.aux), b.ifindex); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
		time.Sleep(AuxReleaseGrace / 20)
	}
	close(stop)
	if bad := <-done; len(bad) > 0 {
		t.Fatalf("%d bad reads, first: %s", len(bad), bad[0])
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.CountAuxByOwner(AuxOwnerBuiltin) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("%d builtin aux indices still allocated, want only the current one", m.CountAuxByOwner(AuxOwnerBuiltin))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The superseded index keeps its aux and its grant for the grace period
// and is released after it, grant first.
func TestUpdateSidFunctionInPlaceReleasesAfterGrace(t *testing.T) {
	m := auxTestOps(t)
	grace := AuxReleaseGrace
	AuxReleaseGrace = 300 * time.Millisecond
	t.Cleanup(func() { AuxReleaseGrace = grace })
	const prefix = "fd00:1:1:6::/128"
	owner := OwnerPluginBundle("inplace")
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
		t.Fatal(err)
	}
	oldIdx := uint32(entry.AuxIndex)
	if err := m.PutEndtVRFGrant(oldIdx, 7); err != nil {
		t.Fatal(err)
	}
	switched := time.Now()
	newIdx, err := m.UpdateSidFunctionInPlace(prefix, owner, 33, NewSidAuxPluginRaw([]byte{2}), 7)
	if err != nil || newIdx == oldIdx || newIdx == 0 {
		t.Fatalf("update = %d, %v (old index %d)", newIdx, err, oldIdx)
	}
	intact := func() bool {
		var aux SidAuxEntry
		var g BpfPluginEndtVrf
		return m.AuxIndexOwner(oldIdx) == AuxOwnerBuiltin &&
			m.objs.SidAuxMap.Lookup(oldIdx, &aux) == nil && SidAuxPluginRawEqual(&aux, []byte{1}) &&
			m.objs.PluginEndtVrfMap.Lookup(oldIdx, &g) == nil && g.VrfIfindex == 7
	}
	for time.Since(switched) < AuxReleaseGrace*2/3 {
		if !intact() {
			t.Fatalf("the old index changed %v after the switch, within the grace period", time.Since(switched))
		}
		time.Sleep(10 * time.Millisecond)
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.AuxIndexOwner(oldIdx) != "" {
		if time.Now().After(deadline) {
			t.Fatal("the old index was not released after the grace period")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var g BpfPluginEndtVrf
	if m.objs.PluginEndtVrfMap.Lookup(oldIdx, &g) == nil {
		t.Fatal("the old index was released with its grant still in place")
	}
}

// An in-place change needs an exact entry owned by the caller; anything
// else changes nothing.
func TestUpdateSidFunctionInPlaceRefusesWhatItDoesNotOwn(t *testing.T) {
	m := auxTestOps(t)
	owner := OwnerPluginBundle("inplace")
	if _, err := m.UpdateSidFunctionInPlace("fd00:1:1:2::/128", owner, 33, nil, 0); !errors.Is(err, ErrNotInPlace) {
		t.Fatalf("absent entry: %v", err)
	}
	if err := m.CreateSidFunction("fd00:1:1:3::/128", &SidFunctionEntry{Action: 33}, nil, OwnerPluginBundle("other")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace("fd00:1:1:3::/128", owner, 34, nil, 0); !errors.Is(err, ErrEntryOwnerMismatch) {
		t.Fatalf("another owner's entry: %v", err)
	}
	if m.CountAuxByOwner(AuxOwnerBuiltin) != 0 {
		t.Fatal("a refused change allocated an aux index")
	}
}

// The start-time collection frees builtin aux indices no entry refers to
// (left by a stop between allocating and switching, or before a release)
// and keeps referenced ones and plugin-owned ones.
func TestCollectUnreferencedBuiltinAux(t *testing.T) {
	m := auxTestOps(t)
	owner := OwnerPluginBundle("inplace")
	if err := m.CreateSidFunction("fd00:1:1:4::/128", &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
		t.Fatal(err)
	}
	orphan := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction("fd00:1:1:5::/128", orphan, NewSidAuxPluginRaw([]byte{2}), owner); err != nil {
		t.Fatal(err)
	}
	key, err := buildLpmKeyV6("fd00:1:1:5::/128")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.SidFunctionMap.Delete(key); err != nil {
		t.Fatal(err)
	}
	if err := m.PutEndtVRFGrant(uint32(orphan.AuxIndex), 7); err != nil {
		t.Fatal(err)
	}
	pluginTag := AuxOwnerPluginTag(MapTypeEndpoint, 33)
	if _, err := m.AllocPluginAux(pluginTag); err != nil {
		t.Fatal(err)
	}
	freed, err := m.CollectUnreferencedBuiltinAux()
	if err != nil || freed != 1 {
		t.Fatalf("freed %d, %v; want 1", freed, err)
	}
	if m.CountAuxByOwner(AuxOwnerBuiltin) != 1 || m.CountAuxByOwner(pluginTag) != 1 {
		t.Fatalf("after the collection: builtin %d, plugin %d; want 1 and 1",
			m.CountAuxByOwner(AuxOwnerBuiltin), m.CountAuxByOwner(pluginTag))
	}
	if m.AuxIndexOwner(uint32(orphan.AuxIndex)) != "" {
		t.Fatal("the orphaned index is still allocated")
	}
	var g BpfPluginEndtVrf
	if err := m.objs.PluginEndtVrfMap.Lookup(uint32(orphan.AuxIndex), &g); err == nil {
		t.Fatal("the orphaned index was freed with its grant still in place")
	}
}
