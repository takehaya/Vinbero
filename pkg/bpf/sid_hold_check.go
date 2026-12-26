package bpf

import (
	"fmt"
	"net/netip"

	"go.uber.org/zap"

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

// CanAdoptServiceSID rejects a known identity change, even when the
// kernel has reused the VRF device's ifindex. Older service entries
// without an identity row are verified by their retained record and aux.
func (m *MapOperations) CanAdoptServiceSID(prefix string, id sidhold.Identity) (bool, error) {
	key, err := buildLpmKeyV6(prefix)
	if err != nil {
		return false, err
	}
	want, err := sidIdentRowFor(OwnerBuiltin, id)
	if err != nil {
		return false, err
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	row, found, err := m.sidIdentRow(key)
	return !found || row.names(want), err
}

// CheckServiceSIDRange excludes the old host key from a migration's
// allocation check. Its device and record were checked during adoption,
// even on versions that stored no identity row.
func (m *MapOperations) CheckServiceSIDRange(fn netip.Prefix) error {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	keys, err := m.sidKeysLocked()
	if err != nil {
		return err
	}
	host := netip.PrefixFrom(fn.Addr(), 128)
	for p := range keys.Subnets(fn) {
		if p != host {
			return fmt.Errorf("service prefix %s contains existing SID %s", fn, p)
		}
	}
	return nil
}

// RemoveCoveredServiceSID retires the former /128 after the exporter has
// installed its REPLACE prefix. A hold here would shadow the new entry for
// packets whose argument is zero. Check both keys under the lifecycle lock
// so a concurrent removal of the cover cannot turn this into a plain delete.
func (m *MapOperations) RemoveCoveredServiceSID(prefix string, id sidhold.Identity) error {
	cover, err := buildLpmKeyV6(prefix)
	if err != nil {
		return err
	}
	if cover.Prefixlen >= 128 || id == sidhold.Anonymous {
		return fmt.Errorf("invalid service SID migration at %s", prefix)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	next, err := m.builtinServiceLocked(cover)
	if err != nil {
		return err
	}
	host := *cover
	host.Prefixlen = 128
	old, exists, err := m.exactSidFunctionEntry(&host)
	if err != nil {
		return err
	}
	if !exists && !m.sidHeldLocked(&host, old, exists) {
		return nil
	}
	// Check again under the same lock as the deletion. A more specific
	// mapping at argument zero would take over the old SID's traffic.
	keys, err := m.sidKeysLocked()
	if err != nil {
		return err
	}
	for p := range keys.Supernets(sidKeyPrefix(&host)) {
		if p.Bits() < 128 && p.Bits() > int(cover.Prefixlen) {
			return fmt.Errorf("%s shadows service prefix %s", p, prefix)
		}
	}
	if m.sidHeldLocked(&host, old, exists) {
		want, err := sidIdentRowFor(OwnerBuiltin, id)
		if err != nil {
			return err
		}
		if err := m.refuseUnlessNamed(&host, want, true, true); err != nil {
			return err
		}
		return m.endSidHoldLocked(&host)
	}
	if err := m.checkServiceMoveLocked(&host, old, next); err != nil {
		return err
	}
	gone, err := m.deleteSidFunctionLocked(&host, lpmKeyV6ToString(&host), OwnerBuiltin, false, false)
	if gone && err != nil {
		m.sidLog().Warn("removed the old service SID but could not clear its owner", zap.Error(err))
		return nil
	}
	return err
}

func (m *MapOperations) builtinServiceLocked(key *LpmKeyV6) (SidFunctionEntry, error) {
	entry, exists, err := m.exactSidFunctionEntry(key)
	if err != nil {
		return entry, err
	}
	owner, known, err := m.sidFunctionOwners.Lookup(key)
	if err != nil {
		return entry, err
	}
	if !exists || !known || owner != OwnerBuiltin || entry == heldSidEntry {
		return entry, fmt.Errorf("no built-in service at %s", lpmKeyV6ToString(key))
	}
	return entry, nil
}

func (m *MapOperations) checkServiceMoveLocked(host *LpmKeyV6, old, next SidFunctionEntry) error {
	if _, err := m.builtinServiceLocked(host); err != nil {
		return err
	}
	before, err := m.GetSidAux(uint32(old.AuxIndex))
	if err != nil {
		return err
	}
	after, err := m.GetSidAux(uint32(next.AuxIndex))
	if err != nil {
		return err
	}
	old.AuxIndex = next.AuxIndex
	if old != next || *before != *after {
		return fmt.Errorf("service changed at %s", lpmKeyV6ToString(host))
	}
	return nil
}

// ServiceSIDMatches checks the four or eight possible REPLACE indices.
// A more specific entry can use the same action with a different VRF or
// bridge. When only a nonzero index is shadowed, the original address
// still works as an uncompressed SID.
func ServiceSIDMatches(sids interface {
	GetSidFunction(string) (*SidFunctionEntry, error)
}, addr netip.Addr, width uint8, entry SidFunctionEntry) (zero, all bool) {
	if width != 16 && width != 32 {
		return false, false
	}
	for i := 0; i < 128/int(width); i++ {
		hit, err := sids.GetSidFunction(addr.String())
		if err != nil || hit == nil || *hit != entry {
			return i > 0, false
		}
		addr = addr.Next()
	}
	return true, true
}
