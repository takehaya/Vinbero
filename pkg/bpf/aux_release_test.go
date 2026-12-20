package bpf

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// releaseOps returns MapOperations whose clock the test moves.
func releaseOps(t *testing.T) (*MapOperations, func(time.Duration)) {
	t.Helper()
	m := auxTestOps(t)
	now := time.Unix(1000, 0)
	m.sidClock = func() time.Time { return now }
	return m, func(d time.Duration) { now = now.Add(d) }
}

// Whatever makes an entry stop referring to its aux index, a packet that
// copied the entry just before still reads the aux through it: the index
// keeps its aux and its owner for AuxReleaseGrace, and only then is it
// zeroed and freed, with its grant gone.
func TestAuxRelease_KeepsTheAuxForTheGracePeriod(t *testing.T) {
	const prefix = "fd00:1:a14::1/128"
	owner := OwnerPluginBundle("release")
	for name, change := range map[string]func(*testing.T, *MapOperations) error{
		"replaced": func(_ *testing.T, m *MapOperations) error {
			return m.CreateSidFunction(prefix, &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{2}), owner)
		},
		"replaced by one with a plugin's aux": func(t *testing.T, m *MapOperations) error {
			tag := AuxOwnerPluginTag(MapTypeEndpoint, 33)
			idx := boundPluginAux(t, m, tag, "", 3)
			return m.CreateSidFunctionWithAuxIndex(prefix, &SidFunctionEntry{Action: 33, AuxIndex: uint16(idx)}, tag, owner)
		},
		"changed in place": func(_ *testing.T, m *MapOperations) error {
			_, err := m.UpdateSidFunctionInPlace(prefix, owner, 33, NewSidAuxPluginRaw([]byte{2}), 7)
			return err
		},
		"removed": func(_ *testing.T, m *MapOperations) error { return m.DeleteSidFunction(prefix, owner) },
		"held": func(_ *testing.T, m *MapOperations) error {
			if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
				return err
			}
			m.SetSidHoldTime(time.Hour)
			return m.DeleteSidFunction(prefix, owner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, advance := releaseOps(t)
			t.Cleanup(func() { _ = m.CloseSidIdentities() })
			entry := &SidFunctionEntry{Action: 33}
			if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
				t.Fatal(err)
			}
			idx := uint32(entry.AuxIndex)
			if err := m.PutEndtVRFGrant(idx, 7); err != nil {
				t.Fatal(err)
			}
			if err := change(t, m); err != nil {
				t.Fatal(err)
			}
			advance(AuxReleaseGrace - 1)
			m.ReleaseDueAux()
			if aux, err := m.GetSidAux(idx); err != nil || !SidAuxPluginRawEqual(aux, []byte{1}) || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
				t.Fatalf("within the grace period: aux %v (%v), owner %q; want both unchanged", aux, err, m.AuxIndexOwner(idx))
			}
			var kept BpfPluginEndtVrf
			if err := m.objs.PluginEndtVrfMap.Lookup(idx, &kept); name == "changed in place" && (err != nil || kept.VrfIfindex != 7) {
				t.Fatalf("within the grace period of an in-place change: grant %v (%v), want it unchanged", kept, err)
			}
			advance(1)
			if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" {
				t.Fatalf("after the grace period: released %d, owner %q; want the index free", n, m.AuxIndexOwner(idx))
			}
			var g BpfPluginEndtVrf
			if m.objs.PluginEndtVrfMap.Lookup(idx, &g) == nil {
				t.Fatal("the index was freed with its grant still in place")
			}
		})
	}
}

// A release whose grant cannot be withdrawn keeps the index, is logged once
// with the index and the SID, and is tried again until it succeeds. A lost
// one would leave a grant that makes VrfDelete refuse until the next start.
func TestAuxRelease_RetriesAFailedRelease(t *testing.T) {
	const prefix = "fd00:1:a14::2/128"
	owner := OwnerPluginBundle("release")
	m, advance := releaseOps(t)
	core, logs := observer.New(zap.WarnLevel)
	m.sidLogger = zap.New(core)
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
		t.Fatal(err)
	}
	idx := uint32(entry.AuxIndex)
	if err := m.PutEndtVRFGrant(idx, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(prefix, owner, 33, nil, 0); err != nil {
		t.Fatal(err)
	}
	m.grantDeleteFault = func(uint32) error { return errors.New("injected") }
	advance(AuxReleaseGrace)
	for range 3 {
		if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
			t.Fatalf("failing release: released %d, owner %q; want the index kept", n, m.AuxIndexOwner(idx))
		}
	}
	if logs.Len() != 1 {
		t.Fatalf("%d log lines, want 1", logs.Len())
	}
	if f := logs.All()[0].ContextMap(); f["aux_index"] != idx || f["prefix"] != prefix {
		t.Errorf("logged %v, want index %d and %s", f, idx, prefix)
	}
	m.grantDeleteFault = nil
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" {
		t.Fatalf("retry: released %d, owner %q; want the index free", n, m.AuxIndexOwner(idx))
	}
	if _, found, err := m.EndtVRFGrantReferences(7); err != nil || found {
		t.Fatalf("the grant is still there: %v, %v", found, err)
	}
}

// An index another entry refers to is not released with the first SID.
func TestAuxRelease_KeepsAnIndexAnotherSIDRefersTo(t *testing.T) {
	m, advance := releaseOps(t)
	const a, b = "fd00:1:a14::a/128", "fd00:1:a14::b/128"
	nh := nexthopBytes(t, "fe80::b")
	if err := m.CreateSidFunction(b, &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nh), OwnerRPC); err != nil {
		t.Fatal(err)
	}
	idx := auxIndexOf(t, m, b)
	if err := m.CreateSidFunction(a, &SidFunctionEntry{Action: 33, AuxIndex: idx}, nil, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteSidFunction(a, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace)
	m.ReleaseDueAux()
	if aux, err := m.GetSidAux(uint32(idx)); err != nil || aux.Nexthop.Nexthop != nh || m.AuxIndexOwner(uint32(idx)) != AuxOwnerBuiltin {
		t.Fatalf("removing %s changed the aux of %s: %v, %v", a, b, aux, err)
	}
}

// SIDs removed a moment ago do not make a create fail when the pool is full:
// the index that has waited longest is released early, and only that one.
func TestAuxRelease_MakesRoomWhenThePoolIsFull(t *testing.T) {
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 4 // indices 1 to 3
	create := func(i int) error {
		return m.CreateSidFunction(fmt.Sprintf("fd00:1:a15::%d/128", i), &SidFunctionEntry{Action: actionEndX},
			NewSidAuxNexthop(nexthopBytes(t, "fe80::1")), OwnerRPC)
	}
	for i := 1; i <= 3; i++ {
		if err := create(i); err != nil {
			t.Fatal(err)
		}
	}
	if create(4) == nil {
		t.Fatal("a full pool with nothing to release accepted a SID")
	}
	first := auxIndexOf(t, m, "fd00:1:a15::1/128")
	for i := 1; i <= 2; i++ {
		if err := m.DeleteSidFunction(fmt.Sprintf("fd00:1:a15::%d/128", i), OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	if err := create(4); err != nil {
		t.Fatalf("create after two removals: %v", err)
	}
	if got := auxIndexOf(t, m, "fd00:1:a15::4/128"); got != first || len(m.auxReleases) != 1 {
		t.Fatalf("index %d with %d still waiting, want %d and 1", got, len(m.auxReleases), first)
	}
	if _, err := m.AllocPluginAux(AuxOwnerPluginTag(MapTypeEndpoint, 33)); err != nil {
		t.Fatalf("plugin aux after a removal: %v", err)
	}
}

// Making room never takes the index of a SID changed in place within its
// grace period: the create fails, as it did before anything was queued.
func TestAuxRelease_MakingRoomLeavesAnInPlaceChangeAlone(t *testing.T) {
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 3 // indices 1 and 2
	const prefix = "fd00:1:a16::1/128"
	owner := OwnerPluginBundle("release")
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(prefix, owner, 33, NewSidAuxPluginRaw([]byte{2}), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AllocPluginAux(AuxOwnerPluginTag(MapTypeEndpoint, 33)); err == nil {
		t.Fatal("an allocation took the index a packet of the old binding may still read")
	}
	if aux, err := m.GetSidAux(uint32(entry.AuxIndex)); err != nil || !SidAuxPluginRawEqual(aux, []byte{1}) {
		t.Fatalf("aux of the old binding: %v, %v; want it unchanged", aux, err)
	}
}

// One index that cannot be released does not keep the others from making room.
func TestAuxRelease_MakesRoomPastAFailingRelease(t *testing.T) {
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 3 // indices 1 and 2
	m.grantDeleteFault = func(idx uint32) error {
		if idx == 1 {
			return errors.New("injected")
		}
		return nil
	}
	owner := AuxOwnerPluginTag(MapTypeEndpoint, 33)
	for range 2 {
		if err := m.FreePluginAux(boundPluginAux(t, m, owner, "", 1), owner); err != nil {
			t.Fatal(err)
		}
	}
	if idx, err := m.AllocPluginAux(owner); err != nil || idx != 2 {
		t.Fatalf("allocation = %d, %v; want index 2", idx, err)
	}
}

// A create that fails before its entry is written gives its index back at
// once: no packet can have seen it.
func TestAuxRelease_FailedCreateReturnsItsIndex(t *testing.T) {
	m, _ := releaseOps(t)
	m.sidPutFault = func(*SidFunctionEntry) error { return errors.New("injected") }
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction("fd00:1:a16::3/128", entry, NewSidAuxPluginRaw([]byte{1}), OwnerRPC); err == nil {
		t.Fatal("the create succeeded")
	}
	if got := m.AuxIndexOwner(uint32(entry.AuxIndex)); entry.AuxIndex == 0 || got != "" || len(m.auxReleases) != 0 {
		t.Fatalf("index %d: owner %q, %d waiting; want it free", entry.AuxIndex, got, len(m.auxReleases))
	}
}

// A new index the entry was never switched to is free again at once, so the
// next try does not run out of indices.
func TestAuxRelease_FailedInPlaceChangeReturnsItsIndex(t *testing.T) {
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 3 // indices 1 and 2
	key := mustKey(t, "fd00:1:a16::2/128")
	idx, err := m.auxAlloc.AllocOwner(AuxOwnerBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	mapInPlaceSteps{m: m, key: key}.discard(idx)
	if got := m.AuxIndexOwner(idx); got != "" || len(m.auxReleases) != 0 {
		t.Fatalf("owner %q, %d waiting; want the index free", got, len(m.auxReleases))
	}
}

// An upsert over an entry without an owner row writes its entry before the
// owner row. When the owner row fails, a packet may already have copied the
// new entry: its index gets the grace period too. When the put-back fails as
// well the new entry stays, and the index of the old one is released.
func TestAuxRelease_FailedUpsert(t *testing.T) {
	const prefix = "fd00:1:a17::100/128"
	for _, putBackFails := range []bool{false, true} {
		t.Run(fmt.Sprintf("put-back fails=%v", putBackFails), func(t *testing.T) {
			const capacity = 8
			m := holdOps(t, 0, capacity)
			now := time.Unix(1000, 0)
			m.sidClock = func() time.Time { return now }
			if err := m.CreateSidFunction(prefix, &SidFunctionEntry{Action: actionEndX},
				NewSidAuxNexthop(nexthopBytes(t, "fe80::1")), OwnerRPC); err != nil {
				t.Fatal(err)
			}
			oldIdx := uint32(auxIndexOf(t, m, prefix))
			if err := m.sidFunctionOwners.Delete(mustKey(t, prefix)); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= capacity; i++ { // no room for the owner row
				if err := m.sidFunctionOwners.Put(mustKey(t, fmt.Sprintf("fd00:1:a17::%x/128", i)), OwnerBuiltin); err != nil {
					t.Fatal(err)
				}
			}
			m.sidPutFault = func(e *SidFunctionEntry) error {
				if putBackFails && uint32(e.AuxIndex) == oldIdx {
					return errors.New("injected")
				}
				return nil
			}
			entry := &SidFunctionEntry{Action: actionEndX}
			if err := m.CreateSidFunction(prefix, entry, NewSidAuxNexthop(nexthopBytes(t, "fe80::2")), OwnerRPC); err == nil {
				t.Fatal("the upsert succeeded without an owner row")
			}
			newIdx := uint32(entry.AuxIndex)
			live, gone := oldIdx, newIdx
			if putBackFails {
				live, gone = newIdx, oldIdx
			}
			if m.ReleaseDueAux(); m.AuxIndexOwner(gone) != AuxOwnerBuiltin {
				t.Errorf("index %d was released within the grace period", gone)
			}
			now = now.Add(AuxReleaseGrace)
			m.ReleaseDueAux()
			if m.AuxIndexOwner(gone) != "" || m.AuxIndexOwner(live) != AuxOwnerBuiltin {
				t.Errorf("owners after the grace period: %q for the index no entry uses, %q for the live one",
					m.AuxIndexOwner(gone), m.AuxIndexOwner(live))
			}
		})
	}
}

// sharedIndex installs a decap SID of a control-plane plugin with a grant and,
// on the same index, the SID of an operator that an older version left there.
func sharedIndex(t *testing.T, m *MapOperations, stale, decap string, owner OwnerTag) uint32 {
	t.Helper()
	entry := &SidFunctionEntry{Action: 34}
	if err := m.CreateSidFunction(decap, entry, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
		t.Fatal(err)
	}
	if err := m.PutEndtVRFGrant(uint32(entry.AuxIndex), 7); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateSidFunction(stale, &SidFunctionEntry{Action: 33, AuxIndex: entry.AuxIndex}, nil, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	return uint32(entry.AuxIndex)
}

// On a shared index the grant belongs to the control-plane plugin's SID: it
// stays when the other SID goes and is withdrawn when its own SID goes,
// whichever is first.
func TestAuxRelease_SharedIndexGrantGoesWithItsSID(t *testing.T) {
	const stale, decap = "fd00:1:a18::a/128", "fd00:1:a18::b/128"
	owner := OwnerPluginBundle("release")
	for _, staleOwner := range []OwnerTag{OwnerRPC, OwnerBuiltin, ""} { // "": no owner row
		for _, order := range [][]string{{stale, decap}, {decap, stale}} {
			m := holdOps(t, 0, 0)
			if staleOwner == OwnerBuiltin {
				m.sidHoldTime = holdTime // the hold path as well
			}
			sharedIndex(t, m, stale, decap, owner)
			var err error
			if staleOwner == "" {
				err = m.sidFunctionOwners.Delete(mustKey(t, stale))
			} else {
				err = m.sidFunctionOwners.Put(mustKey(t, stale), staleOwner)
			}
			if err != nil {
				t.Fatal(err)
			}
			granted := true
			for _, p := range order {
				if p == decap {
					granted = false
				}
				if err := m.ForceDeleteSidFunction(p); err != nil {
					t.Fatal(err)
				}
				if _, got, err := m.EndtVRFGrantReferences(7); err != nil || got != granted {
					t.Errorf("stale owner %q, order %v: after removing %s: granted %v (%v), want %v", staleOwner, order, p, got, err, granted)
				}
			}
		}
	}
}

// The SID moved off a shared index by an in-place change takes its grant with
// it once the grace period is over, although the other SID keeps the index.
func TestAuxRelease_SharedIndexLosesTheGrantOfAMovedSID(t *testing.T) {
	const stale, decap = "fd00:1:a18::e/128", "fd00:1:a18::f/128"
	owner := OwnerPluginBundle("release")
	m, advance := releaseOps(t)
	idx := sharedIndex(t, m, stale, decap, owner)
	if _, err := m.UpdateSidFunctionInPlace(decap, owner, 34, NewSidAuxPluginRaw([]byte{2}), 8); err != nil {
		t.Fatal(err)
	}
	m.sidPutFault = func(*SidFunctionEntry) error { return errors.New("injected") }
	if err := m.CreateSidFunction(stale, &SidFunctionEntry{Action: 33}, nil, OwnerRPC); err == nil {
		t.Fatal("the upsert succeeded") // it queues the index again for the other SID
	}
	for _, granted := range []bool{true, false} {
		if _, got, err := m.EndtVRFGrantReferences(7); err != nil || got != granted {
			t.Errorf("old grant there: %v (%v), want %v", got, err, granted)
		}
		advance(AuxReleaseGrace)
		m.ReleaseDueAux()
	}
	if m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
		t.Errorf("index %d was freed under %s", idx, stale)
	}
}

// Until a graceful restart has taken over, the index of a plugin's SID goes
// to nobody, not even when the pool is full: the earlier programs may hold a
// grant for it. Every other index is released as always.
func TestAuxRelease_WithholdsPluginAux(t *testing.T) {
	const pluginSID, rpcSID = "fd00:1:a1a::1/128", "fd00:1:a1a::2/128"
	owner := OwnerPluginBundle("release")
	for _, hold := range []time.Duration{0, holdTime} {
		m := holdOps(t, hold, 0)
		now := holdNow
		m.sidClock = func() time.Time { return now }
		m.auxAlloc.maxIndex = 3 // indices 1 and 2
		m.WithholdPluginAux(true)
		for p, o := range map[string]OwnerTag{pluginSID: owner, rpcSID: OwnerRPC} {
			if err := m.CreateSidFunction(p, &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{1}), o); err != nil {
				t.Fatal(err)
			}
		}
		withheld, free := uint32(auxIndexOf(t, m, pluginSID)), uint32(auxIndexOf(t, m, rpcSID))
		for _, p := range []string{pluginSID, rpcSID} {
			if err := m.ForceDeleteSidFunction(p); err != nil {
				t.Fatal(err)
			}
		}
		tag := AuxOwnerPluginTag(MapTypeEndpoint, 33)
		if idx, err := m.AllocPluginAux(tag); err != nil || idx != free {
			t.Fatalf("hold %v: allocation = %d, %v; want %d", hold, idx, err, free)
		}
		if idx, err := m.AllocPluginAux(tag); err == nil {
			t.Fatalf("hold %v: index %d of a plugin's SID was reused before the take-over", hold, idx)
		}
		now = now.Add(AuxReleaseGrace)
		if n := m.ReleaseDueAux() + m.ReleaseAllAux(); n != 0 || m.AuxIndexOwner(withheld) != AuxOwnerBuiltin {
			t.Fatalf("hold %v: %d indices released before the take-over", hold, n)
		}
		m.WithholdPluginAux(false)
		if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(withheld) != "" {
			t.Fatalf("hold %v: released %d after the take-over, want 1", hold, n)
		}
	}
}

// An in-place change finds room too when a SID was removed just before it.
func TestAuxRelease_MakesRoomForAnInPlaceChange(t *testing.T) {
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 3 // indices 1 and 2
	owner := OwnerPluginBundle("release")
	const a, b = "fd00:1:a1b::1/128", "fd00:1:a1b::2/128"
	for _, p := range []string{a, b} {
		if err := m.CreateSidFunction(p, &SidFunctionEntry{Action: 33}, NewSidAuxPluginRaw([]byte{1}), owner); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.DeleteSidFunction(a, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := m.UpdateSidFunctionInPlace(b, owner, 33, NewSidAuxPluginRaw([]byte{2}), 0); err != nil {
		t.Fatalf("in-place change after a removal: %v", err)
	}
}

// Removing the operator's SID on a shared index does not shorten what an
// in-place change of the other SID promised.
func TestAuxRelease_SharedIndexKeepsTheInPlaceGrace(t *testing.T) {
	const stale, decap = "fd00:1:a18::c/128", "fd00:1:a18::d/128"
	owner := OwnerPluginBundle("release")
	m, _ := releaseOps(t)
	m.auxAlloc.maxIndex = 3 // indices 1 and 2
	idx := sharedIndex(t, m, stale, decap, owner)
	if _, err := m.UpdateSidFunctionInPlace(decap, owner, 34, NewSidAuxPluginRaw([]byte{2}), 7); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteSidFunction(stale, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AllocPluginAux(AuxOwnerPluginTag(MapTypeEndpoint, 33)); err == nil {
		t.Error("an allocation took the old index within its grace period")
	}
	var g BpfPluginEndtVrf
	if err := m.objs.PluginEndtVrfMap.Lookup(idx, &g); err != nil || g.VrfIfindex != 7 {
		t.Errorf("grant of the old binding: %v (%v), want it unchanged", g, err)
	}
}
