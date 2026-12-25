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
// map (SidAddressUsable). It is built by one walk when first needed and
// then kept by every write of the map, which MapOperations makes under
// sidLifecycle (plugins only read the map: GetSharedReadOnlyMaps); a write
// that fails leaves the map, and so the index, as it was. Each prefix maps
// to the key as stored, address bytes included. The caller holds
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
	m.sidKeys = keys
	return keys, nil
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
