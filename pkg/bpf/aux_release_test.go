package bpf

import (
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// releaseOps returns MapOperations whose clock the test moves, with a decap
// SID of a control-plane plugin at prefix: aux {1} at the returned index,
// granted VRF ifindex 7.
func releaseOps(t *testing.T, prefix string) (*MapOperations, uint32, func(time.Duration)) {
	t.Helper()
	m := auxTestOps(t)
	now := time.Unix(1000, 0)
	m.sidClock = func() time.Time { return now }
	entry := &SidFunctionEntry{Action: 33}
	if err := m.CreateSidFunction(prefix, entry, NewSidAuxPluginRaw([]byte{1}), releaseOwner); err != nil {
		t.Fatal(err)
	}
	idx := uint32(entry.AuxIndex)
	if err := m.PutEndtVRFGrant(idx, 7); err != nil {
		t.Fatal(err)
	}
	return m, idx, func(d time.Duration) { now = now.Add(d) }
}

var releaseOwner = OwnerPluginBundle("release")

// granted reports whether idx still has the grant releaseOps wrote.
func granted(t *testing.T, m *MapOperations, idx uint32) bool {
	t.Helper()
	var g BpfPluginEndtVrf
	return m.objs.PluginEndtVrfMap.Lookup(idx, &g) == nil && g.VrfIfindex == 7
}

// The index an in-place change switched away from keeps its aux, its owner
// and its grant for AuxReleaseGrace, for packets that copied the old entry,
// and is then freed, grant first.
func TestInPlaceChange_KeepsTheOldIndexForTheGracePeriod(t *testing.T) {
	const prefix = "fd00:1:a14::1/128"
	m, idx, advance := releaseOps(t, prefix)
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, NewSidAuxPluginRaw([]byte{2}), 7); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace - 1)
	m.ReleaseDueAux()
	if aux, err := m.GetSidAux(idx); err != nil || !SidAuxPluginRawEqual(aux, []byte{1}) ||
		m.AuxIndexOwner(idx) != AuxOwnerBuiltin || !granted(t, m, idx) {
		t.Fatalf("within the grace period: aux %v (%v), owner %q, granted %v; want all unchanged",
			aux, err, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
	advance(1)
	if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
		t.Fatalf("after the grace period: released %d, owner %q, granted %v; want the index free without its grant",
			n, m.AuxIndexOwner(idx), granted(t, m, idx))
	}
}

// A release whose grant cannot be withdrawn keeps the index, is logged once
// with the index and the SID, and is tried again until it succeeds. A lost
// one would leave a grant that makes VrfDelete refuse until the next start.
// That holds for the old index of an in-place change and for the index of
// a held SID alike.
func TestAuxRelease_RetriesAFailedRelease(t *testing.T) {
	const prefix = "fd00:1:a14::2/128"
	for name, change := range map[string]func(*MapOperations) error{
		"changed in place": func(m *MapOperations) error {
			_, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, nil, 0)
			return err
		},
		"held": func(m *MapOperations) error { return m.DeleteSidFunction(prefix, releaseOwner) },
	} {
		t.Run(name, func(t *testing.T) {
			m, idx, advance := releaseOps(t, prefix)
			if err := m.OpenSidIdentities("", zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.CloseSidIdentities() })
			m.SetSidHoldTime(time.Hour)
			core, logs := observer.New(zap.WarnLevel)
			m.sidLogger = zap.New(core)
			m.grantDeleteFault = func(uint32) error { return errors.New("injected") }
			if err := change(m); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				advance(AuxReleaseGrace)
				if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin {
					t.Fatalf("failing release: released %d, owner %q; want the index kept", n, m.AuxIndexOwner(idx))
				}
			}
			var released []observer.LoggedEntry
			for _, e := range logs.All() {
				if e.Message == "aux index of a changed or removed SID not released; trying again" {
					released = append(released, e)
				}
			}
			if len(released) != 1 {
				t.Fatalf("%d log lines of the failed release, want 1: %v", len(released), logs.All())
			}
			if f := released[0].ContextMap(); f["aux_index"] != idx || f["prefix"] != prefix {
				t.Errorf("logged %v, want index %d and %s", f, idx, prefix)
			}
			m.grantDeleteFault = nil
			if n := m.ReleaseDueAux(); n != 1 || m.AuxIndexOwner(idx) != "" || granted(t, m, idx) {
				t.Fatalf("retry: released %d, owner %q, granted %v; want the index free without its grant",
					n, m.AuxIndexOwner(idx), granted(t, m, idx))
			}
		})
	}
}

// H15: an index an entry refers to after all is not released when its
// time comes; it is left to that entry, aux, owner and grant alike.
func TestAuxRelease_LeavesAnIndexAnEntryRefersTo(t *testing.T) {
	const prefix = "fd00:1:a14::3/128"
	m, idx, advance := releaseOps(t, prefix)
	if _, err := m.UpdateSidFunctionInPlace(prefix, releaseOwner, 33, nil, 0); err != nil {
		t.Fatal(err)
	}
	key, err := buildLpmKeyV6("fd00:1:a14::4/128")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.objs.SidFunctionMap.Put(key, &SidFunctionEntry{Action: 33, AuxIndex: uint16(idx)}); err != nil {
		t.Fatal(err)
	}
	advance(AuxReleaseGrace)
	if n := m.ReleaseDueAux(); n != 0 || m.AuxIndexOwner(idx) != AuxOwnerBuiltin || !granted(t, m, idx) || len(m.auxReleases) != 0 {
		t.Fatalf("released %d, owner %q, granted %v, %d waiting; want the index left to the entry",
			n, m.AuxIndexOwner(idx), granted(t, m, idx), len(m.auxReleases))
	}
}
