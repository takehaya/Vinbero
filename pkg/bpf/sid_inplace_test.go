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
func (f *fakeInPlaceSteps) release(idx uint32)               { f.log = append(f.log, fmt.Sprint("release ", idx)) }
func (f *fakeInPlaceSteps) discard(idx uint32)               { f.log = append(f.log, fmt.Sprint("discard ", idx)) }

// Every row of the in-place change's failure table at the map layer: what
// is written, in which order, and which index is released: the old one (5)
// after the switch, the new one (9) when the switch did not happen.
func TestChangeInPlaceFailureTable(t *testing.T) {
	for _, tc := range []struct {
		name    string
		aux     bool
		grant   bool
		fail    string
		wantIdx uint32 // with no failure
		wantLog []string
	}{
		{"decap SID, success", true, true, "", 9, []string{"aux", "grant", "entry", "release 5"}},
		{"aux only, success", true, false, "", 9, []string{"aux", "entry", "release 5"}},
		{"no aux any more", false, false, "", 0, []string{"entry", "release 5"}},
		{"aux allocation or write fails", true, true, "aux", 0, []string{"aux"}},
		{"grant write fails", true, true, "grant", 0, []string{"aux", "grant", "discard 9"}},
		{"entry switch fails", true, true, "entry", 0, []string{"aux", "grant", "entry", "discard 9"}},
		{"entry switch fails, no grant", true, false, "entry", 0, []string{"aux", "entry", "discard 9"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeInPlaceSteps{fail: map[string]bool{tc.fail: true}, nextIdx: 9}
			var a *SidAuxEntry
			if tc.aux {
				a = &SidAuxEntry{}
			}
			var ifindex uint32
			if tc.grant {
				ifindex = 7
			}
			idx, err := changeInPlace(f, 5, 33, a, ifindex)
			if (err != nil) != (tc.fail != "") || idx != tc.wantIdx {
				t.Fatalf("changeInPlace = %d, %v; want %d, failing step %q", idx, err, tc.wantIdx, tc.fail)
			}
			if !slices.Equal(f.log, tc.wantLog) {
				t.Fatalf("steps %v, want %v", f.log, tc.wantLog)
			}
		})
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
		m.ReleaseDueAux() // as vinberod does on a timer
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
	for m.ReleaseDueAux(); m.CountAuxByOwner(AuxOwnerBuiltin) != 1; m.ReleaseDueAux() {
		if time.Now().After(deadline) {
			t.Fatalf("%d builtin aux indices still allocated, want only the current one", m.CountAuxByOwner(AuxOwnerBuiltin))
		}
		time.Sleep(10 * time.Millisecond)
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

// The start-time collection releases builtin aux indices no entry refers to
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
	// Programs of an earlier process may still run: nothing is freed before
	// the take-over.
	m.WithholdPluginAux(true)
	if n := m.CollectUnreferencedBuiltinAux(); n != 0 || len(m.auxReleases) != 1 {
		t.Fatalf("freed %d with %d waiting before the take-over, want 0 and 1", n, len(m.auxReleases))
	}
	m.WithholdPluginAux(false)
	// Without that the start frees it at once; a failure is tried again.
	m.grantDeleteFault = func(uint32) error { return errors.New("injected") }
	if n := m.CollectUnreferencedBuiltinAux(); n != 0 || len(m.auxReleases) != 1 {
		t.Fatalf("freed %d with %d waiting on a failing grant delete, want 0 and 1", n, len(m.auxReleases))
	}
	m.grantDeleteFault = nil
	if n := m.CollectUnreferencedBuiltinAux(); n != 1 {
		t.Fatalf("freed %d, want 1", n)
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
