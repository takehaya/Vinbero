package bpf

import (
	"net/netip"

	"github.com/gaissmai/bart"
)

// sidKeyPrefix is the prefix of key: its first Prefixlen bits, as the
// trie compares them.
func sidKeyPrefix(key *LpmKeyV6) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16(key.Addr), int(key.Prefixlen)).Masked()
}

// sidKeysLocked returns the index of the keys of sid_function_map by
// prefix, which answers which keys lie in a range without a walk of the
// map (SidAddressUsable). It holds the keys of the map and the keys whose
// hold is kept without its marker (sidHeldLocked). It is built by one walk
// when first needed and then kept by every write of the map, which
// MapOperations makes under sidLifecycle (plugins only read the map:
// GetSharedReadOnlyMaps); a write that fails leaves the map, and so the
// index, as it was, except where putSidKey says otherwise. Each prefix
// maps to the key as stored, address bytes included. The caller holds
// sidLifecycle.
func (m *MapOperations) sidKeysLocked() (*bart.Table[LpmKeyV6], error) {
	if m.sidKeys != nil {
		return m.sidKeys, nil
	}
	keys := new(bart.Table[LpmKeyV6])
	if err := eachKey(m.objs.SidFunctionMap, func(k *LpmKeyV6) bool {
		keys.Insert(sidKeyPrefix(k), *k)
		return true
	}); err != nil {
		return nil, err
	}
	for k := range m.sidHolds { // a held key is stored masked, as the map stores it
		keys.Insert(sidKeyPrefix(&k), k)
	}
	m.sidKeys = keys
	return keys, nil
}

// putSidKey writes value at key of sid_function_map through putLPM and
// keeps the index and the count of writes. A key written stays in the
// index. A key whose entry is lost leaves it, unless its hold is kept: a
// take-back that lost the marker keeps the key held without an entry
// (sidHeldLocked), and the index keeps it until the hold ends
// (endSidHoldLocked), so SidAddressUsable finds it. A write that fails
// otherwise leaves the keys as they were but counts as a write, since
// putLPM may have deleted the key and put it back while a listing walked
// the map. The caller holds sidLifecycle.
func (m *MapOperations) putSidKey(key *LpmKeyV6, value *SidFunctionEntry, putBack bool) (lost bool, err error) {
	lost, err = m.putLPM(m.objs.SidFunctionMap, key, value, putBack)
	_, kept := m.sidHolds[*key]
	switch {
	case err == nil:
		m.sidKeyPut(key)
	case lost && !kept:
		m.sidKeyDeleted(key)
	default:
		m.sidWrites++
	}
	return lost, err
}

// sidKeyPut records in the index a key just written to sid_function_map,
// and counts the write (sidWrites). The trie keeps one key per prefix,
// with the bytes of its last write. The caller holds sidLifecycle.
func (m *MapOperations) sidKeyPut(key *LpmKeyV6) {
	m.sidWrites++
	if m.sidKeys != nil {
		m.sidKeys.Insert(sidKeyPrefix(key), *key)
	}
}

// sidKeyDeleted removes from the index a key just deleted from
// sid_function_map, or found absent there, and counts the write
// (sidWrites). The caller holds sidLifecycle.
func (m *MapOperations) sidKeyDeleted(key *LpmKeyV6) {
	m.forgetReplaceServiceLocked(key)
	m.sidWrites++
	if m.sidKeys != nil {
		m.sidKeys.Delete(sidKeyPrefix(key))
	}
}

// heldKeysCovering returns the held keys shorter than key that cover it,
// in a lookup per prefix length. A hold is never shorter than
// minHeldSidPrefixLen, and a held key is stored with the bits after its
// prefix zero (buildLpmKeyV6 masks them), so each length has one candidate
// key. The caller holds sidLifecycle.
func (m *MapOperations) heldKeysCovering(key *LpmKeyV6) []LpmKeyV6 {
	var held []LpmKeyV6
	for l := minHeldSidPrefixLen; l < int(key.Prefixlen) && l <= 8*IPv6AddrLen; l++ {
		p := netip.PrefixFrom(netip.AddrFrom16(key.Addr), l).Masked()
		k := LpmKeyV6{Prefixlen: uint32(l), Addr: p.Addr().As16()}
		if _, ok := m.sidHolds[k]; ok {
			held = append(held, k)
		}
	}
	return held
}

// HasSIDAtAddress checks for a sibling at the same masked address after a
// partial delete. Supernets of a host key contain every possible sibling.
func (m *MapOperations) HasSIDAtAddress(sid netip.Addr) (bool, error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	keys, err := m.sidKeysLocked()
	if err != nil {
		return false, err
	}
	for p := range keys.Supernets(netip.PrefixFrom(sid, 128)) {
		if p.Addr() == sid {
			return true, nil
		}
	}
	return false, nil
}
