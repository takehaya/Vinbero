package bpf

import (
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// SidHeldForInstall tells, before an install of id by owner at prefix, what
// the holds there decide, as planSidInstall will: true when prefix itself is
// held and its row names this install (the install takes it back), the
// SIDHeldError of a hold of another identity at prefix or covering it, or of
// a held entry an earlier version left under the IPv4 bytes of prefix, and
// false when no hold decides. Live entries are the caller's to check.
func (m *MapOperations) SidHeldForInstall(prefix string, owner OwnerTag, id sidhold.Identity) (bool, error) {
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return false, err
	}
	p := &sidInstall{key: key, owner: owner, named: id != sidhold.Anonymous}
	if p.row, err = sidIdentRowFor(owner, id); err != nil {
		return false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return false, err
	}
	held := m.sidHeldLocked(key, cur, exists)
	if held {
		row, hasRow, err := m.sidIdentRow(key)
		if err != nil {
			return false, err
		}
		if !hasRow || !p.named || !row.names(p.row) {
			return false, m.heldError(key, row, hasRow)
		}
	}
	if err := m.refuseHeldSidAlias(key); err != nil {
		return false, err
	}
	if err := m.coveringHold(key, p); err != nil {
		return false, err
	}
	return held, nil
}

// StampSidIdentity gives the live entry at prefix, owned by owner, the
// identity row of id when it has none: an entry an earlier version
// installed carries no row, and without one its removal would hold it from
// its own producer. It never changes a row, and does nothing for a held key,
// an entry of another owner, a missing entry or an unknown identity. It
// reports whether it wrote a row.
func (m *MapOperations) StampSidIdentity(prefix string, owner OwnerTag, id sidhold.Identity) (bool, error) {
	if id == sidhold.Anonymous || id == sidhold.Unknown {
		return false, nil
	}
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return false, err
	}
	row, err := sidIdentRowFor(owner, id)
	if err != nil {
		return false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if m.sidIdents == nil {
		return false, nil
	}
	cur, exists, err := m.exactSidFunctionEntry(key)
	if err != nil || !exists || cur == heldSidEntry {
		return false, err
	}
	actual, owned, err := m.sidFunctionOwners.Lookup(key)
	if err != nil || !owned || actual != owner {
		return false, err
	}
	if _, hasRow, err := m.sidIdentRow(key); err != nil || hasRow {
		return false, err
	}
	if err := m.sidIdents.Put(key, &row); err != nil {
		return false, m.sidCapacityError("SID identity", err)
	}
	return true, nil
}

// SidRowNames reports whether the identity row at prefix names an install
// of id by owner, as an install there would read it: false for a row of
// another owner or identity, a row holding an unknown identity, or no row.
// kept is false when these maps keep no identity rows; then nothing can be
// told from them. It reads the row only, whatever the key holds.
func (m *MapOperations) SidRowNames(prefix string, owner OwnerTag, id sidhold.Identity) (names, kept bool, err error) {
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return false, false, err
	}
	want, err := sidIdentRowFor(owner, id)
	if err != nil {
		return false, false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if m.sidIdents == nil {
		return false, false, nil
	}
	row, hasRow, err := m.sidIdentRow(key)
	if err != nil {
		return false, true, err
	}
	return hasRow && id != sidhold.Anonymous && row.names(want), true, nil
}

// IsHeldSidEntry reports whether e is the held marker a removal leaves at a
// held key: it dispatches nothing and names no owner.
func IsHeldSidEntry(e SidFunctionEntry) bool {
	return e == heldSidEntry
}
