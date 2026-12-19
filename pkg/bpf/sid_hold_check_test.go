package bpf

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// R16p-4: before an install, a held key its row names is the caller's to
// take back; a hold of another identity at the key or covering it refuses
// with the key it names; a live entry or a free key is left to the caller.
func TestSidHeldForInstall(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	hold := func(prefix string) {
		mustCreateAs(t, m, prefix, OwnerRPC, idA)
		if err := m.DeleteSidFunction(prefix, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	const at, covered, live, free = "fd00:3:1::1/128", "fd00:3:2::1/128", "fd00:3:3::1/128", "fd00:3:4::1/128"
	hold(at)
	hold("fd00:3:2::/48")
	mustCreateAs(t, m, live, OwnerRPC, idA)

	if own, err := m.SidHeldForInstall(at, OwnerRPC, idA); err != nil || !own {
		t.Errorf("own held key: got %v %v, want it taken back", own, err)
	}
	_, err := m.SidHeldForInstall(at, OwnerRPC, idB)
	wantHeld(t, err, idA)
	_, err = m.SidHeldForInstall(at, OwnerBuiltin, idA)
	wantHeld(t, err, idA)
	_, err = m.SidHeldForInstall(at, OwnerRPC, sidhold.Anonymous)
	wantHeld(t, err, idA)

	_, err = m.SidHeldForInstall(covered, OwnerRPC, idB)
	wantHeld(t, err, idA)
	if own, err := m.SidHeldForInstall(covered, OwnerRPC, idA); err != nil || own {
		t.Errorf("under its own covering hold: got %v %v, want no decision", own, err)
	}
	for _, p := range []string{live, free} {
		if own, err := m.SidHeldForInstall(p, OwnerRPC, idB); err != nil || own {
			t.Errorf("%s: got %v %v, want no decision", p, own, err)
		}
	}
	// What it decides is what the install decides.
	wantHeld(t, createAs(m, at, OwnerRPC, idB), idA)
	wantHeld(t, createAs(m, covered, OwnerRPC, idB), idA)
	mustCreateAs(t, m, at, OwnerRPC, idA)
}

// R15p: an entry an earlier version installed (no identity row) gets the
// row of its producer, so its removal holds it for that producer, who takes
// it back. Without the row the hold names no one and refuses the producer.
func TestStampSidIdentity(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const stamped, bare = "fd00:4:1::1/128", "fd00:4:2::1/128"
	for _, p := range []string{stamped, bare} {
		mustCreateRowless(t, m, p, OwnerRPC)
	}
	if ok, err := m.StampSidIdentity(stamped, OwnerRPC, idA); err != nil || !ok {
		t.Fatalf("stamp: %v %v", ok, err)
	}
	if ok, err := m.StampSidIdentity(stamped, OwnerRPC, idB); err != nil || ok {
		t.Errorf("a second stamp: got %v %v, want the row kept", ok, err)
	}
	if _, _, _, id, _ := rows(t, m, stamped); id != idA {
		t.Errorf("row names %q, want %q", id, idA)
	}
	for _, p := range []string{stamped, bare} {
		if err := m.DeleteSidFunction(p, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	mustCreateAs(t, m, stamped, OwnerRPC, idA)
	wantHeld(t, createAs(m, bare, OwnerRPC, idA), "")
}

// R15p: the stamp writes nothing at a held key, an entry of another owner,
// a missing entry, or for an unknown or anonymous identity.
func TestStampSidIdentityLeavesOthersAlone(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	const held, other, missing, unknown = "fd00:5:1::1/128", "fd00:5:2::1/128", "fd00:5:3::1/128", "fd00:5:4::1/128"
	mustCreateAs(t, m, held, OwnerRPC, idA)
	if err := m.DeleteSidFunction(held, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	mustCreateRowless(t, m, other, OwnerBuiltin)
	mustCreateRowless(t, m, unknown, OwnerRPC)

	cases := []struct {
		prefix string
		id     sidhold.Identity
	}{{held, idB}, {other, idA}, {missing, idA}, {unknown, sidhold.Unknown}, {unknown, sidhold.Anonymous}}
	for _, c := range cases {
		if ok, err := m.StampSidIdentity(c.prefix, OwnerRPC, c.id); err != nil || ok {
			t.Errorf("%s %q: got %v %v, want nothing written", c.prefix, c.id, ok, err)
		}
	}
	if _, _, _, id, _ := rows(t, m, held); id != idA {
		t.Errorf("held key's row names %q, want %q", id, idA)
	}
	for _, p := range []string{other, missing, unknown} {
		if _, _, _, _, hasRow := rows(t, m, p); hasRow {
			t.Errorf("%s: a row was written", p)
		}
	}
}

// mustCreateRowless installs an entry the way an earlier version left it:
// owned, with no identity row.
func mustCreateRowless(t *testing.T, m *MapOperations, prefix string, owner OwnerTag) {
	t.Helper()
	mustCreateAs(t, m, prefix, owner, idB)
	if err := m.deleteSidIdentRow(mustKey(t, prefix)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, hasRow := rows(t, m, prefix); hasRow {
		t.Fatalf("%s: row left", prefix)
	}
}
