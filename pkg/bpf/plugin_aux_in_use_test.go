package bpf

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// boundPluginAux allocates a plugin aux index with one payload byte and, if
// prefix is not empty, binds a SID to it.
func boundPluginAux(t *testing.T, m *MapOperations, owner, prefix string, payload byte) uint32 {
	t.Helper()
	idx, err := m.AllocPluginAux(owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.PutPluginAux(idx, []byte{payload}, owner); err != nil {
		t.Fatal(err)
	}
	if prefix != "" {
		if err := m.CreateSidFunctionWithAuxIndex(prefix,
			&SidFunctionEntry{Action: uint8(EndpointPluginBase), AuxIndex: uint16(idx)}, owner, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	return idx
}

// An aux index cannot be freed while a SID refers to it. It would go to the
// next SID, and removing the first one would then zero and free the aux of
// the second.
func TestFreePluginAux_RefusesAnIndexASIDRefersTo(t *testing.T) {
	m := auxTestOps(t)
	owner := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	const a, b = "fd00:1:a12::a/128", "fd00:1:a12::b/128"
	idx := boundPluginAux(t, m, owner, a, 42)

	err := m.FreePluginAux(idx, owner)
	if !errors.Is(err, ErrAuxInUse) || !strings.Contains(err.Error(), a) {
		t.Fatalf("free of an index %s refers to: %v, want ErrAuxInUse naming it", a, err)
	}
	if raw, err := m.GetPluginAux(idx, owner); err != nil || raw[0] != 42 {
		t.Fatalf("aux after the refused free: %v, %v; want it unchanged", raw, err)
	}

	nh := nexthopBytes(t, "fe80::b")
	if err := m.CreateSidFunction(b, &SidFunctionEntry{Action: actionEndX}, NewSidAuxNexthop(nh), OwnerRPC); err != nil {
		t.Fatal(err)
	}
	bIdx := uint32(auxIndexOf(t, m, b))
	if bIdx == idx {
		t.Fatalf("%s was given index %d of %s", b, idx, a)
	}
	if err := m.DeleteSidFunction(a, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if aux, err := m.GetSidAux(bIdx); err != nil || aux.Nexthop.Nexthop != nh || m.AuxIndexOwner(bIdx) != AuxOwnerBuiltin {
		t.Fatalf("removing %s changed the aux of %s: %v, %v, owner %q", a, b, aux, err, m.AuxIndexOwner(bIdx))
	}

	// With its SID gone the index is the plugin's to free. A packet the SID
	// dispatched may still read the aux, so it stays for the grace period.
	if err := m.FreePluginAux(idx, owner); err != nil {
		t.Fatal(err)
	}
	if err := m.PutPluginAux(idx, []byte{1}, owner); !errors.Is(err, ErrOwnerMismatch) {
		t.Errorf("write to a freed index: %v, want ErrOwnerMismatch", err)
	}
	m.ReleaseDueAux()
	if aux, err := m.GetSidAux(idx); err != nil || !SidAuxPluginRawEqual(aux, []byte{42}) || m.AuxIndexOwner(idx) == "" {
		t.Errorf("within the grace period: aux %v (%v), owner %q; want the aux kept", aux, err, m.AuxIndexOwner(idx))
	}
	releaseAllAux(t, m)
	if m.AuxIndexOwner(idx) != "" {
		t.Errorf("owner after the grace period %q, want the index free", m.AuxIndexOwner(idx))
	}
}

// Another slot learns only that it does not own the index, not who uses it.
func TestFreePluginAux_ChecksTheOwnerFirst(t *testing.T) {
	m := auxTestOps(t)
	idx := boundPluginAux(t, m, AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase), "fd00:1:a12::c/128", 1)
	if err := m.FreePluginAux(idx, AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase+1)); !errors.Is(err, ErrOwnerMismatch) {
		t.Fatalf("free by another slot: %v, want ErrOwnerMismatch", err)
	}
}

// A purge frees what no SID refers to, keeps and reports the rest, and frees
// those too once their SIDs are gone. Other slots' indices are untouched.
func TestFreeAllByOwner_KeepsAndReportsIndicesInUse(t *testing.T) {
	m := auxTestOps(t)
	owner := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	other := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase+1)
	const p1, p2 = "fd00:1:a12::1/128", "fd00:1:a12::2/128"
	used1 := boundPluginAux(t, m, owner, p1, 1)
	boundPluginAux(t, m, owner, "", 2)
	used2 := boundPluginAux(t, m, owner, p2, 3)
	boundPluginAux(t, m, other, "", 4)

	freed, inUse, err := m.FreeAllByOwner(owner)
	if err != nil || freed != 1 || !slices.Equal(inUse, []uint32{used1, used2}) {
		t.Fatalf("purge = %d, %v, %v; want 1 freed and %v kept", freed, inUse, err, []uint32{used1, used2})
	}
	for _, p := range []string{p1, p2} {
		if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	freed, inUse, err = m.FreeAllByOwner(owner)
	if err != nil || freed != 2 || len(inUse) != 0 {
		t.Fatalf("purge after the SIDs went = %d, %v, %v; want 2 freed", freed, inUse, err)
	}
	if m.CountAuxByOwner(other) != 1 {
		t.Fatal("the purge freed another slot's index")
	}
}
