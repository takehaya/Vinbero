package bpf

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/gaissmai/bart"
	"golang.org/x/sys/unix"
)

// Bits of HeadendEntry.Flags (HEADEND_FLAG_* in src/core/xdp_prog.h). Each
// has a meaning in one kind of entry only; readers test their own bit.
const (
	// HeadendFlagFloodExclude (bd_peer_map entries): the BUM flood skips
	// this peer. RT2 sets it on its unicast End.DT2U peer.
	HeadendFlagFloodExclude uint8 = 0x01
	// HeadendFlagYieldsLocal (headend_v4_map / headend_v6_map entries): on
	// the same prefix as a local prefix of the VRF, the local prefix wins
	// and the packet goes to the kernel. The BGP import sets it on the
	// routes it writes; an entry without it wins that tie.
	HeadendFlagYieldsLocal uint8 = 0x02
	// HeadendFlagCoversLocal enables the local lookup on a headend hit.
	HeadendFlagCoversLocal uint8 = 0x04
)

// ErrLocalPrefixFull is wrapped by PutLocalPrefix when the map of the
// prefix's family holds as many entries as its capacity.
var ErrLocalPrefixFull = errors.New("local prefix map full")

// PutLocalPrefix writes prefix as a local prefix of vrfID into
// local_prefix_v4_map or local_prefix_v6_map: a packet of the VRF to a
// destination inside it goes to the kernel unless a more specific headend
// entry, or one of the same prefix without HeadendFlagYieldsLocal, covers it.
// The local prefix watcher is the maps' only writer.
func (m *MapOperations) PutLocalPrefix(vrfID uint32, prefix netip.Prefix) error {
	if !prefix.IsValid() {
		return ErrInvalidHeadendPrefix
	}
	prefix = prefix.Masked()
	// Publish in Go first. Any headend write that has already read the
	// index finishes before markLocalCover reads that key. A later writer
	// sees the prefix itself. Only then expose the prefix to XDP.
	if !m.addLocal(vrfID, prefix) {
		return nil
	}
	if err := m.markLocalCovers(vrfID, prefix); err != nil {
		m.removeLocal(vrfID, prefix)
		return fmt.Errorf("mark routes covering %s of vrf %d: %w", prefix, vrfID, err)
	}
	var err error
	if prefix.Addr().Is4() {
		key := headendV4Key(vrfID, prefix)
		err = m.objs.LocalPrefixV4Map.Update(key, key.Prefixlen, ebpf.UpdateAny)
	} else {
		key := headendV6Key(vrfID, prefix)
		err = m.objs.LocalPrefixV6Map.Update(key, key.Prefixlen, ebpf.UpdateAny)
	}
	if err != nil {
		m.removeLocal(vrfID, prefix)
	}
	if errors.Is(err, unix.ENOSPC) {
		// An LPM trie at its capacity refuses a new key with ENOSPC.
		return fmt.Errorf("local prefix %s of vrf %d: %w", prefix, vrfID, ErrLocalPrefixFull)
	}
	if err != nil {
		return fmt.Errorf("local prefix %s of vrf %d: %w", prefix, vrfID, err)
	}
	return nil
}

// DeleteLocalPrefix removes a local prefix PutLocalPrefix wrote. A prefix
// the map does not hold is no error.
func (m *MapOperations) DeleteLocalPrefix(vrfID uint32, prefix netip.Prefix) error {
	var err error
	if prefix.Addr().Is4() {
		var key *HeadendV4Key
		if key, err = BuildHeadendV4Key(vrfID, prefix.String()); err == nil {
			err = m.objs.LocalPrefixV4Map.Delete(key)
		}
	} else {
		var key *HeadendV6Key
		if key, err = BuildHeadendV6Key(vrfID, prefix.String()); err == nil {
			err = m.objs.LocalPrefixV6Map.Delete(key)
		}
	}
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("remove local prefix %s of vrf %d: %w", prefix, vrfID, err)
	}
	m.removeLocal(vrfID, prefix)
	return nil
}

// Only the watcher adds and removes prefixes. Withdrawal leaves marks on
// existing routes until their next write, at worst costing an extra lookup.
func (m *MapOperations) addLocal(vrfID uint32, p netip.Prefix) bool {
	m.localMu.Lock()
	defer m.localMu.Unlock()
	if m.locals == nil {
		m.locals = make(map[uint32]*bart.Lite)
	}
	t := m.locals[vrfID]
	if t == nil {
		t = new(bart.Lite)
		m.locals[vrfID] = t
	}
	if t.Get(p) {
		return false
	}
	t.Insert(p)
	return true
}

func (m *MapOperations) removeLocal(vrfID uint32, p netip.Prefix) {
	m.localMu.Lock()
	defer m.localMu.Unlock()
	if t := m.locals[vrfID]; t != nil {
		t.Delete(p)
		if t.Size() == 0 {
			delete(m.locals, vrfID)
		}
	}
}

// The caller holds headendLifecycle. Stop at the first subnet (including
// p itself). A less specific local prefix alone cannot beat this entry.
func (m *MapOperations) withLocalCover(vrfID uint32, p netip.Prefix, entry *HeadendEntry) *HeadendEntry {
	m.localMu.Lock()
	defer m.localMu.Unlock()
	flags := entry.Flags &^ HeadendFlagCoversLocal
	if t := m.locals[vrfID]; t != nil {
		for range t.Subnets(p) {
			flags |= HeadendFlagCoversLocal
			break
		}
	}
	if flags == entry.Flags {
		return entry
	}
	copy := *entry
	copy.Flags = flags
	return &copy
}

// Visit ancestors from /0 down. Any shorter match already has the bit,
// even if rewritten since its turn. An unmarked LPM hit must therefore
// be exact. No NextKey walk is needed, even on older kernels.
func (m *MapOperations) markLocalCovers(vrfID uint32, p netip.Prefix) error {
	for bits := 0; bits <= p.Bits(); bits++ {
		ancestor := netip.PrefixFrom(p.Addr(), bits).Masked()
		var err error
		if p.Addr().Is4() {
			err = m.markLocalCover(m.objs.HeadendV4Map, headendV4Key(vrfID, ancestor))
		} else {
			err = m.markLocalCover(m.objs.HeadendV6Map, headendV6Key(vrfID, ancestor))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// One headend read-modify-write under the existing headend writer lock.
// Neither the owner map nor the local map is touched here.
func (m *MapOperations) markLocalCover(routes *ebpf.Map, key interface{ prefix() (string, bool) }) error {
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	var old HeadendEntry
	err := routes.Lookup(key, &old)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	if err != nil || old.Flags&HeadendFlagCoversLocal != 0 {
		return err
	}
	next := old
	next.Flags |= HeadendFlagCoversLocal
	err = m.lpmPut(routes, key, &next)
	if !errors.Is(err, unix.ENOSPC) {
		return err
	}
	lost, err := m.replaceFullLPM(routes, key, &next, &old, true, err)
	if !lost {
		return err
	}
	// Reinsertion and rollback both failed. Try once more while this is
	// still our slot. A later retry could undo a withdrawal or replacement.
	if retry := m.lpmPut(routes, key, &next); retry != nil {
		prefix, _ := key.prefix()
		return fmt.Errorf("lost headend %s after failed rollback: %w", prefix, errors.Join(err, retry))
	}
	return nil
}

// LocalPrefixCapacity is how many local prefixes of each family the maps
// hold at most (settings.entries.local_prefix.capacity).
func (m *MapOperations) LocalPrefixCapacity() int {
	return int(m.objs.LocalPrefixV4Map.MaxEntries())
}
