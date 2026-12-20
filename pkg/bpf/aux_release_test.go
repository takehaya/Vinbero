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
