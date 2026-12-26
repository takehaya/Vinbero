package bpf

import (
	"encoding/binary"
	"fmt"
	"math/bits"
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
func (m *MapOperations) sidKeysLocked() (*sidKeyIndex, error) {
	if m.sidKeys != nil {
		return m.sidKeys, nil
	}
	keys := new(sidKeyIndex)
	var readErr error
	if err := eachKey(m.objs.SidFunctionMap, func(k *LpmKeyV6) bool {
		var entry SidFunctionEntry
		if readErr = m.objs.SidFunctionMap.Lookup(k, &entry); readErr != nil {
			return false
		}
		keys.put(k, entry)
		return true
	}); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	for k := range m.sidHolds { // a held key is stored masked, as the map stores it
		keys.put(&k, heldSidEntry)
	}
	keys.setReservations(m.sidReservations)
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
		m.sidKeyPut(key, *value)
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
func (m *MapOperations) sidKeyPut(key *LpmKeyV6, entry SidFunctionEntry) {
	m.sidWrites++
	if m.sidKeys != nil {
		m.sidKeys.put(key, entry)
	}
}

// sidKeyDeleted removes from the index a key just deleted from
// sid_function_map, or found absent there, and counts the write
// (sidWrites). The caller holds sidLifecycle.
func (m *MapOperations) sidKeyDeleted(key *LpmKeyV6) {
	m.forgetReplaceServiceLocked(key)
	m.sidWrites++
	if m.sidKeys != nil {
		m.sidKeys.remove(sidKeyPrefix(key))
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

// SIDAtAddress checks all prefixes with this masked address, including
// ones shorter than a nested locator's function. A host has at most 129
// supernets. Holds without a marker stay in the index until expiry.
func (m *MapOperations) SIDAtAddress(sid netip.Addr) (live, held, csid bool, err error) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	keys, err := m.sidKeysLocked()
	if err != nil {
		return false, false, false, err
	}
	live, held, csid = keys.atAddress(sid)
	return live, held, csid, nil
}

func (idx *sidKeyIndex) atAddress(sid netip.Addr) (live, held, csid bool) {
	for p, k := range idx.Supernets(netip.PrefixFrom(sid, 128)) {
		if p.Addr() != sid {
			continue
		}
		if k.held {
			held = true
			continue
		}
		live = true
		csid = csid || k.csid
	}
	return live, held, csid
}

type indexedSID struct {
	key        LpmKeyV6
	aux        uint16
	held, csid bool
}

// sidKeyIndex augments the prefix trie with counts for dense automatic
// pools. Count a live address only once, regardless of prefix length or
// how many siblings share it. The counts have no owner or release path
// outside the index. A held key stays in the trie for identity checks.
// A /128 with arbitrary low bits can add up to 32 distinct count entries.
type sidKeyIndex struct {
	bart.Table[indexedSID]
	// A plugin slot may share one aux index among several SIDs.
	byAux        map[uint32]map[LpmKeyV6]struct{}
	counts       [129]map[netip.Prefix]sidCounts
	reservations sidReservations
}

func (idx *sidKeyIndex) put(key *LpmKeyV6, entry SidFunctionEntry) {
	p := sidKeyPrefix(key)
	before := idx.count(p.Addr())
	idx.dropAux(p)
	if n := uint32(entry.AuxIndex); n != 0 {
		if idx.byAux == nil {
			idx.byAux = make(map[uint32]map[LpmKeyV6]struct{})
		}
		if idx.byAux[n] == nil {
			idx.byAux[n] = make(map[LpmKeyV6]struct{})
		}
		idx.byAux[n][*key] = struct{}{}
	}
	idx.Insert(p, indexedSID{key: *key, aux: entry.AuxIndex, held: entry == heldSidEntry, csid: SidActionClaimsCSID(entry.Action)})
	idx.updateCounts(p.Addr(), before)
}

func (idx *sidKeyIndex) remove(p netip.Prefix) {
	before := idx.count(p.Addr())
	idx.dropAux(p)
	idx.Delete(p)
	idx.updateCounts(p.Addr(), before)
}

// Use the old stored key, including any address bits beyond the prefix.
func (idx *sidKeyIndex) dropAux(p netip.Prefix) {
	old, ok := idx.Get(p)
	if !ok || old.aux == 0 {
		return
	}
	n := uint32(old.aux)
	delete(idx.byAux[n], old.key)
	if len(idx.byAux[n]) == 0 {
		delete(idx.byAux, n)
	}
}

// Three queries use the same distinct-address counts. Locator removal
// needs live entries. Allocations also exclude reservations and, unless
// they can check the identity, holds.
type sidCounts struct{ live, busy, all int64 }

func (idx *sidKeyIndex) count(addr netip.Addr) sidCounts {
	live, held, _ := idx.atAddress(addr)
	if live {
		return sidCounts{1, 1, 1}
	}
	if idx.reservations.has != nil && idx.reservations.has(addr) {
		return sidCounts{0, 1, 1}
	}
	if held {
		return sidCounts{0, 0, 1}
	}
	return sidCounts{}
}

// Only the binding table stores reservations. Callbacks consult it under
// sidLifecycle, never the locator manager lock. On attachment or restart,
// fold any pre-existing reservations into the range counts once.
type sidReservations struct {
	has  func(netip.Addr) bool
	list func() []netip.Addr
}

func (idx *sidKeyIndex) setReservations(r sidReservations) {
	if old := idx.reservations.list; old != nil {
		idx.reservations = sidReservations{}
		for _, addr := range old() {
			if idx.count(addr).live == 0 {
				idx.updateCounts(addr, sidCounts{0, 1, 1})
			}
		}
	}
	if r.list != nil {
		idx.reservations = r
		for _, addr := range r.list() {
			live, held, _ := idx.atAddress(addr)
			if live {
				continue
			}
			before := sidCounts{}
			if held {
				before.all = 1
			}
			idx.updateCounts(addr, before)
		}
	}
}

func (m *MapOperations) SetSIDReservations(has func(netip.Addr) bool, list func() []netip.Addr) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	m.sidReservations = sidReservations{has, list}
	if m.sidKeys != nil {
		m.sidKeys.setReservations(m.sidReservations)
		return
	}
	// Build the index during startup inventory, before the first
	// allocation. A read failure leaves it nil so the next access retries.
	if m.objs != nil && m.objs.SidFunctionMap != nil {
		if _, err := m.sidKeysLocked(); err != nil {
			m.sidLog().Sugar().Warnf("cannot index installed SIDs at startup: %v", err)
		}
	}
}

// ChangeSIDReservation orders a binding table write with prefix changes
// so a live, reserved address contributes only once to its range.
func (m *MapOperations) ChangeSIDReservation(addr netip.Addr, change func()) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	if m.sidKeys == nil {
		change()
		return
	}
	before := m.sidKeys.count(addr)
	change()
	m.sidKeys.updateCounts(addr, before)
}

// A locator builds addresses ending in zeros. Classify each by the bit
// length up to the last one. A nonzero function has at most 32 bits, so
// only the preceding 32 prefix lengths can contain it. Function zero is
// the base address, checked separately.
func (idx *sidKeyIndex) updateCounts(addr netip.Addr, before sidCounts) {
	after := idx.count(addr)
	if after == before {
		return
	}
	a := addr.As16()
	width := 128 - bits.TrailingZeros64(binary.BigEndian.Uint64(a[8:]))
	if width == 64 {
		width -= bits.TrailingZeros64(binary.BigEndian.Uint64(a[:8]))
	}
	if idx.counts[width] == nil {
		idx.counts[width] = make(map[netip.Prefix]sidCounts)
	}
	counts := idx.counts[width]
	for i := max(0, width-32); i < width; i++ {
		p := netip.PrefixFrom(addr, i).Masked()
		n := counts[p]
		n.live += after.live - before.live
		n.busy += after.busy - before.busy
		n.all += after.all - before.all
		if n.all == 0 {
			delete(counts, p)
		} else {
			counts[p] = n
		}
	}
}

// LiveSIDCount counts distinct live addresses in p with all bits after
// width zero. A locator's function or any subrange spans at most 32 bits.
func (m *MapOperations) LiveSIDCount(p netip.Prefix, width int, includeBase bool) (uint64, error) {
	return m.sidCount(p, width, includeBase, func(n sidCounts) int64 { return n.live })
}

// BusySIDCount counts the canonical addresses excluded from a search.
func (m *MapOperations) BusySIDCount(p netip.Prefix, width int, checkHolds bool) (uint64, error) {
	return m.sidCount(p, width, true, func(n sidCounts) int64 {
		if checkHolds {
			return n.busy
		}
		return n.all
	})
}

func (m *MapOperations) sidCount(p netip.Prefix, width int, includeBase bool, selectCount func(sidCounts) int64) (uint64, error) {
	if !p.Addr().Is6() || !p.IsValid() || width < p.Bits() || width > 128 || width-p.Bits() > 32 {
		return 0, fmt.Errorf("invalid SID range %s to /%d", p, width)
	}
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	idx, err := m.sidKeysLocked()
	if err != nil {
		return 0, err
	}
	p = p.Masked()
	var n uint64
	if includeBase {
		n = uint64(selectCount(idx.count(p.Addr())))
	}
	for i := p.Bits() + 1; i <= width; i++ {
		n += uint64(selectCount(idx.counts[i][p]))
	}
	return n, nil
}

// SetSIDRemovalHook lets the allocator order recently freed functions by
// deletion time. It is only a hint: the index decides availability.
func (m *MapOperations) SetSIDRemovalHook(f func(netip.Addr)) {
	m.sidLifecycle.Lock()
	defer m.sidLifecycle.Unlock()
	m.sidRemoved = f
}
