package bpf

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"strings"

	"github.com/cilium/ebpf"
)

// An older daemon could leave an L3 headend or a flood peer without
// an owner. Only the operator can take it over. A plugin also needs
// proof of ownership for the other entry types.
func checkControlOwner[K comparable, V any](main *ebpf.Map, owners *entryOwnerMap, key *K, owner OwnerTag, lpm bool) (bool, error) {
	owned, err := checkEntryOwner(owners, key, owner)
	if err != nil || owned {
		return owned, err
	}
	plugin := strings.HasPrefix(string(owner), "plugin:")
	switch k := any(key).(type) {
	case *HeadendV4Key, *HeadendV6Key:
		return false, checkUnownedHeadend(main, owners, key, owner)
	case *BdPeerKey:
		if !plugin && owner != OwnerRPC && owners != nil && FloodPeerRange.Contains(k.Index) {
			return false, checkUntaggedFloodPeer(main, k)
		}
	}
	if !plugin {
		return false, nil
	}
	if owners == nil {
		return false, fmt.Errorf("plugin entry requires persistent owner map")
	}
	exists, err := controlKeyStored[K, V](main, key, lpm)
	if err != nil {
		return false, err
	}
	if exists {
		return false, fmt.Errorf("%w: untagged entry cannot be claimed by %q", ErrEntryOwnerMismatch, owner)
	}
	return false, nil
}

// controlKeyStored reports whether key itself is stored in main.
func controlKeyStored[K comparable, V any](main *ebpf.Map, key *K, lpm bool) (bool, error) {
	if lpm {
		return headendKeyPresent(main, key)
	}
	var value V
	err := main.Lookup(key, &value)
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, err
	}
	return err == nil, nil
}

// Reserve ownership before exposing a new entry. A failed main-map write
// removes only the reservation made by this operation. An LPM trie is
// written through m.putLPM, so a full trie on an older kernel still takes a
// change of a key it holds.
func putControlEntry[K comparable, V any](main *ebpf.Map, owners *entryOwnerMap, key *K, value *V, owner OwnerTag, lpm bool, m *MapOperations) error {
	owned, err := checkControlOwner[K, V](main, owners, key, owner, lpm)
	if err != nil {
		return err
	}
	if !owned {
		if err := owners.Put(key, owner); err != nil {
			return err
		}
	}
	switch {
	case lpm:
		var lost bool
		if lost, err = m.putLPM(main, key, value, true); lost {
			// The full-trie fallback lost the old entry too.
			if owners != nil {
				delete(owners.untagged, *key)
			}
			err = fmt.Errorf("%w (the entry it replaced is gone: it could not be put back)", err)
		}
	case !owned && strings.HasPrefix(string(owner), "plugin:"):
		err = main.Update(key, value, ebpf.UpdateNoExist)
	default:
		err = main.Update(key, value, ebpf.UpdateAny)
	}
	if err != nil && !owned {
		err = errors.Join(err, owners.Delete(key))
	}
	return err
}

func deleteControlEntry[K comparable, V any](main *ebpf.Map, owners *entryOwnerMap, key *K, owner OwnerTag, lpm bool) error {
	if _, err := checkControlOwner[K, V](main, owners, key, owner, lpm); err != nil {
		return err
	}
	if err := deleteMapKey(main, key); err != nil {
		return err
	}
	return owners.Delete(key)
}

func (m *MapOperations) CreateMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, entry *HeadendEntry, owner OwnerTag) error {
	defer m.encapWrote(headendDst(entry)...)
	key, err := buildMupUplinkV4Key(instance, endpoint, teid, bits)
	if err != nil {
		return err
	}
	if entry == nil {
		return errors.New("nil MUP uplink entry")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	value := *entry
	value.GroupId = EcmpGroupNone
	return putControlEntry(m.objs.MupUplinkV4Map, m.mupUplinkV4Owners, key, &value, owner, true, m)
}

// ListMupUplinkV4 returns the exact keys and values in one walk of the trie.
// Looking up a missing key can return a covering TEID prefix.
func (m *MapOperations) ListMupUplinkV4() (map[MupUplinkV4Key]HeadendEntry, error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	entries := map[MupUplinkV4Key]HeadendEntry{}
	var k MupUplinkV4Key
	var e HeadendEntry
	it := m.objs.MupUplinkV4Map.Iterate()
	for it.Next(&k, &e) {
		entries[k] = e
	}
	return entries, it.Err()
}

func (m *MapOperations) DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner OwnerTag) error {
	key, err := buildMupUplinkV4Key(instance, endpoint, teid, bits)
	if err != nil {
		return err
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	return deleteControlEntry[MupUplinkV4Key, HeadendEntry](m.objs.MupUplinkV4Map, m.mupUplinkV4Owners, key, owner, true)
}
func (m *MapOperations) CreateMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, bits uint8, entry *HeadendEntry, owner OwnerTag) error {
	defer m.encapWrote(headendDst(entry)...)
	key, err := buildMupUplinkV6Key(instance, endpoint, teid, bits)
	if err != nil {
		return err
	}
	if entry == nil {
		return errors.New("nil MUP uplink entry")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	value := *entry
	value.GroupId = EcmpGroupNone
	return putControlEntry(m.objs.MupUplinkV6Map, m.mupUplinkV6Owners, key, &value, owner, true, m)
}
func (m *MapOperations) DeleteMupUplinkV6Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner OwnerTag) error {
	key, err := buildMupUplinkV6Key(instance, endpoint, teid, bits)
	if err != nil {
		return err
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	return deleteControlEntry[MupUplinkV6Key, HeadendEntry](m.objs.MupUplinkV6Map, m.mupUplinkV6Owners, key, owner, true)
}

// CreateFdbOwned writes the FDB entry of mac in bdID for owner. A local entry
// takes the VLAN of its oif's circuit in the BD (circuitVlan) as it is
// written; it does not follow later circuit changes.
func (m *MapOperations) CreateFdbOwned(bdID uint16, mac net.HardwareAddr, entry *FdbEntry, owner OwnerTag) error {
	if len(mac) != 6 || entry == nil {
		return errors.New("FDB requires an Ethernet MAC and entry")
	}
	value := *entry
	if value.IsRemote == 0 && value.Oif != 0 {
		value.PeerIndex = m.circuitVlan(bdID, value.Oif)
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	// RPC callers retain their explicit static/dynamic setting. Route-owned
	// entries must survive aging and BPF remote-MAC learning.
	if owner != OwnerRPC {
		value.IsStatic = 1
		value.LastSeen = 0
	}
	m.noteStaticFdbOifLocked(&value, owner)
	key := buildFdbKey(bdID, mac)
	var prior FdbEntry
	hadDynamic := m.objs.FdbMap.Lookup(key, &prior) == nil && fdbDynamic(&prior)
	if err := putControlEntry(m.objs.FdbMap, m.fdbOwners, key, &value, owner, false, m); err != nil {
		return err
	}
	if m.fdbAgeWrites != nil && value.IsStatic == 0 {
		m.fdbAgeWrites[*key] = struct{}{}
	}
	m.fdbLearnReplaced(bdID, hadDynamic, fdbDynamic(&value))
	return nil
}
func (m *MapOperations) DeleteFdbOwned(bdID uint16, mac net.HardwareAddr, owner OwnerTag) error {
	if len(mac) != 6 {
		return errors.New("FDB requires an Ethernet MAC")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	key := buildFdbKey(bdID, mac)
	var prior FdbEntry
	hadDynamic := m.objs.FdbMap.Lookup(key, &prior) == nil && fdbDynamic(&prior)
	if err := deleteControlEntry[FdbKey, FdbEntry](m.objs.FdbMap, m.fdbOwners, key, owner, false); err != nil {
		return err
	}
	m.fdbLearnReplaced(bdID, hadDynamic, false)
	if prior.IsStatic != 0 && prior.IsRemote != 0 && m.objs.FdbHeldEventMap != nil {
		m.checkReleasedSegmentLocked(key, &prior)
	}
	return nil
}

// A new RT2 can keep the same peer index but change the ESI while the
// watcher waits for the applier. Check the entry actually released under
// controlLifecycle. Invalidate only the old claim, retaining its throttle.
func (m *MapOperations) checkReleasedSegmentLocked(key *FdbKey, prior *FdbEntry) {
	var last BpfFdbHeldReport
	reports := m.objs.FdbHeldEventMap
	if reports.Lookup(key, &last) != nil || last.Kind != FdbEventTCHeld ||
		last.VlanId&(fdbSegment|fdbCoreHeld) != fdbSegment || last.Esi == prior.Esi {
		return
	}
	last.Esi = [ESILen]byte{}
	// Eviction also makes segmentReportLocked reject the event.
	_ = reports.Update(key, &last, ebpf.UpdateExist)
}

func (m *MapOperations) CreateBdPeerOwned(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool, owner OwnerTag) error {
	// Success or not, the xdp-mode devmap follows whatever bd_peer_map
	// holds afterwards, rollbacks included. The rebuild runs once per
	// public call, after the lock is released, and only for a flood slot.
	defer m.resyncBumAt(bdID, index)
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	return m.createBdPeerOwnedLocked(bdID, index, entry, esi, remoteSrc, writeReverse, owner)
}

// RemoveControlPins used to unpin the owner map before the peers.
// A surviving flood peer may be the operator's. Only a synthetic ES
// peer of the earlier layout is unambiguously EVPN's to sweep.
func checkUntaggedFloodPeer(main *ebpf.Map, key *BdPeerKey) error {
	var entry HeadendEntry
	if err := main.Lookup(key, &entry); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	if IsFloodRangeEsPeer(key.Index, &entry) {
		return nil
	}
	return fmt.Errorf("%w: untagged flood peer in BD %d at index %d", ErrEntryOwnerMismatch, key.BdId, key.Index)
}

func (m *MapOperations) checkBdPeerReverseOwnerLocked(bdID, index uint16, remoteSrc [IPv6AddrLen]byte, owner OwnerTag) error {
	var existing BdPeerReverseVal
	err := m.objs.BdPeerReverseMap.Lookup(&BdPeerReverseKey{BdId: bdID, SrcAddr: remoteSrc}, &existing)
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	if existing.Index == index {
		return nil
	}
	// The reverse key is shared across slots. It cannot be taken from
	// another producer, even when the new forward slot is free.
	key := &BdPeerKey{BdId: bdID, Index: existing.Index}
	owned, err := checkControlOwner[BdPeerKey, HeadendEntry](m.objs.BdPeerMap, m.bdPeerOwners, key, owner, false)
	if err != nil {
		return err
	}
	if !owned && strings.HasPrefix(string(owner), "plugin:") {
		return fmt.Errorf("%w: BD reverse entry belongs to another peer", ErrEntryOwnerMismatch)
	}
	return nil
}

// DeleteBdPeerReverseIfOwned drops a former source of a peer rewritten in
// place. Leave a reverse entry another peer has taken since the rewrite.
func (m *MapOperations) DeleteBdPeerReverseIfOwned(bdID, index uint16, remoteSrc [IPv6AddrLen]byte, owner OwnerTag) error {
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	key := BdPeerReverseKey{BdId: bdID, SrcAddr: remoteSrc}
	var current BdPeerReverseVal
	if err := m.objs.BdPeerReverseMap.Lookup(&key, &current); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	if current.Index != index {
		return nil
	}
	tag, owned, err := m.GetBdPeerOwner(bdID, index)
	if err != nil || !owned || tag != owner {
		return err
	}
	_, err = deleteMapKeyExisted(m.objs.BdPeerReverseMap, &key)
	return err
}

func (m *MapOperations) createBdPeerOwnedLocked(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool, owner OwnerTag) error {
	defer m.encapWrote(headendDst(entry)...)
	if entry == nil {
		return errors.New("nil BD peer entry")
	}
	if err := checkBdPeerIndex(index, entry); err != nil {
		return fmt.Errorf("bd %d: %w", bdID, err)
	}
	key := &BdPeerKey{BdId: bdID, Index: index}
	if _, held := m.bdPeerHeld[*key]; held {
		return fmt.Errorf("%w: bd %d peer %d awaits learned MAC removal", ErrBdPeerRangeFull, bdID, index)
	}
	owned, err := checkControlOwner[BdPeerKey, HeadendEntry](m.objs.BdPeerMap, m.bdPeerOwners, key, owner, false)
	if err != nil {
		return err
	}
	if !owned && strings.HasPrefix(string(owner), "plugin:") {
		present, err := m.bdPeerCompanionsPresent(bdID, index)
		if err != nil {
			return err
		}
		if present {
			return fmt.Errorf("%w: untagged BD peer companions", ErrEntryOwnerMismatch)
		}
	}
	if writeReverse {
		if err := m.checkBdPeerReverseOwnerLocked(bdID, index, remoteSrc, owner); err != nil {
			return err
		}
	}
	if !owned {
		if err := m.bdPeerOwners.Put(key, owner); err != nil {
			return err
		}
	}
	err = m.createBdPeerLocked(bdID, index, entry, esi, remoteSrc, writeReverse)
	if err != nil && !owned && !errors.Is(err, ErrBdPeerForwardLeaked) {
		present, inspectErr := m.bdPeerCompanionsPresent(bdID, index)
		if present || inspectErr != nil {
			return errors.Join(err, inspectErr, ErrBdPeerForwardLeaked)
		}
		if cleanupErr := m.bdPeerOwners.Delete(key); cleanupErr != nil {
			return errors.Join(err, cleanupErr, ErrBdPeerForwardLeaked)
		}
	}
	return err
}

// BdPeerUpdate is one in-place rewrite for UpdateBdPeersOwned.
type BdPeerUpdate struct {
	Index uint16
	Entry *HeadendEntry
	ESI   [ESILen]byte
}

// UpdateBdPeersOwned rewrites existing bd_peer entries of one bridge domain
// in place: the forward entry and its ESI side entry. The reverse map is
// not touched, so an update cannot move a reverse entry another peer of the
// BD shares. All updates run under one lifecycle lock and the BD's BUM
// state is rebuilt once, however many peers change, and not at all when
// none of them is a flood slot. It returns one error
// per update (nil where the update was written); a slot that is no longer
// present is an error, not a create.
func (m *MapOperations) UpdateBdPeersOwned(bdID uint16, updates []BdPeerUpdate, owner OwnerTag) []error {
	errs := make([]error, len(updates))
	if len(updates) == 0 {
		return errs
	}
	indexes := make([]uint16, len(updates))
	for i, u := range updates {
		indexes[i] = u.Index
	}
	defer m.resyncBumAt(bdID, indexes...)
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	var noRemoteSrc [IPv6AddrLen]byte
	for i, u := range updates {
		var cur HeadendEntry
		if err := m.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: u.Index}, &cur); err != nil {
			errs[i] = fmt.Errorf("bd %d peer %d: %w", bdID, u.Index, err)
			continue
		}
		errs[i] = m.createBdPeerOwnedLocked(bdID, u.Index, u.Entry, u.ESI, noRemoteSrc, false, owner)
	}
	return errs
}

// CreateBdPeerAtFreeIndexOwned installs entry at the lowest free index of the
// range it belongs to (PeerRangeFor: the unicast range for a HeadendFlagFloodExclude
// entry, the flood slots otherwise), probing and creating under one critical
// section. A full range returns ErrBdPeerRangeFull, and the next freed index
// of that range in this BD runs the hook SetBdPeerFreedHook installed.
func (m *MapOperations) CreateBdPeerAtFreeIndexOwned(bdID uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool, owner OwnerTag) (uint16, error) {
	defer m.notifyBdPeerFreed()
	defer m.resyncBumIn(bdID, PeerRangeFor(entry))
	m.lockBdPeerForFreeIndex(bdID, PeerRangeFor(entry))
	defer m.bdPeerLifecycle.Unlock()
	return m.createBdPeerAtFreeIndexLocked(bdID, entry, esi, remoteSrc, writeReverse, owner)
}

// CreateOperatorBdPeer installs an operator (OwnerRPC) peer with its reverse
// entry, as CreateBdPeerAtFreeIndex does, unless an operator peer with the
// same entry (source, segments, mode) and ESI already holds a slot of the
// range in bdID. That slot is then written again in place, with remoteSrc as
// its only reverse entry, and its index is returned with created false. So a
// retried create, or a configuration run again over pinned maps, keeps one
// slot per peer: each slot gets its own copy of every BUM frame. A slot with
// no owner record counts as the operator's, as one left in pinned maps by a
// version without owner records is. The search reads the range's slots, at
// most MaxBumNexthops for an operator peer, which is a flood peer.
func (m *MapOperations) CreateOperatorBdPeer(bdID uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte) (index uint16, created bool, err error) {
	defer m.notifyBdPeerFreed()
	defer m.resyncBumIn(bdID, PeerRangeFor(entry))
	m.lockBdPeerForFreeIndex(bdID, PeerRangeFor(entry))
	defer m.bdPeerLifecycle.Unlock()
	if entry == nil {
		return 0, false, errors.New("nil BD peer entry")
	}
	index, found, err := m.findSameBdPeerLocked(bdID, entry, esi, OwnerRPC)
	if err != nil {
		return 0, false, err
	}
	if found {
		return index, false, m.rewriteOperatorBdPeerLocked(bdID, index, entry, esi, remoteSrc)
	}
	index, err = m.createBdPeerAtFreeIndexLocked(bdID, entry, esi, remoteSrc, true, OwnerRPC)
	return index, err == nil, err
}

// rewriteOperatorBdPeerLocked writes the operator peer at index again with
// remoteSrc as its only reverse entry: the other reverse entries an earlier
// create of the slot named (a source given before, or src_addr from before
// remote_src_addr) are drained first, so a source corrected by a repeated
// create no longer teaches MACs for this peer. The entry of remoteSrc is
// overwritten, never drained, so frames from it keep finding the peer.
// The drained entries are put back when the write fails. The caller holds
// bdPeerLifecycle.
func (m *MapOperations) rewriteOperatorBdPeerLocked(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte) error {
	if err := m.checkBdPeerReverseOwnerLocked(bdID, index, remoteSrc, OwnerRPC); err != nil {
		return err
	}
	restoreReverse, err := m.drainBdPeerReverseExceptLocked(bdID, index, &remoteSrc)
	if err != nil {
		return err
	}
	err = m.createBdPeerOwnedLocked(bdID, index, entry, esi, remoteSrc, true, OwnerRPC)
	if err == nil {
		return nil
	}
	if rerr := restoreReverse(); rerr != nil {
		err = fmt.Errorf("%w (restoring the drained reverse entries also failed: %v)", err, rerr)
	}
	return err
}

// findSameBdPeerLocked returns the lowest index of entry's range in bdID
// whose slot holds the same forward entry and ESI, owned by owner or by no
// one. The caller holds bdPeerLifecycle.
func (m *MapOperations) findSameBdPeerLocked(bdID uint16, entry *HeadendEntry, esi [ESILen]byte, owner OwnerTag) (uint16, bool, error) {
	r := PeerRangeFor(entry)
	for i := r.Base; i < r.End(); i++ {
		key := &BdPeerKey{BdId: bdID, Index: i}
		tag, ok, err := m.bdPeerOwners.Lookup(key)
		if err != nil {
			return 0, false, fmt.Errorf("bd %d peer %d owner: %w", bdID, i, err)
		}
		if ok && tag != owner {
			continue
		}
		same, err := m.bdPeerSlotHoldsLocked(bdID, i, entry, esi)
		if err != nil || same {
			return i, same, err
		}
	}
	return 0, false, nil
}

// bdPeerSlotHoldsLocked reports whether the slot index of bdID holds entry
// with ESI esi: the forward entry equal, and the ESI ext entry equal to esi
// (absent for the all-zero ESI). The caller holds bdPeerLifecycle.
func (m *MapOperations) bdPeerSlotHoldsLocked(bdID, index uint16, entry *HeadendEntry, esi [ESILen]byte) (bool, error) {
	var cur HeadendEntry
	err := m.objs.BdPeerMap.Lookup(&BdPeerKey{BdId: bdID, Index: index}, &cur)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("bd %d peer %d: %w", bdID, index, err)
	}
	if cur != *entry {
		return false, nil
	}
	var ext BpfBdPeerL2ExtVal
	err = m.objs.BdPeerL2ExtMap.Lookup(&BpfBdPeerL2ExtKey{BdId: bdID, Index: index}, &ext)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return esi == [ESILen]byte{}, nil
	}
	if err != nil {
		return false, fmt.Errorf("bd %d peer %d ESI: %w", bdID, index, err)
	}
	return ext.Esi == esi, nil
}

// createBdPeerAtFreeIndexLocked is CreateBdPeerAtFreeIndexOwned for a
// caller that holds bdPeerLifecycle and defers notifyBdPeerFreed and
// resyncBum.
func (m *MapOperations) createBdPeerAtFreeIndexLocked(bdID uint16, entry *HeadendEntry, esi [ESILen]byte, remoteSrc [IPv6AddrLen]byte, writeReverse bool, owner OwnerTag) (uint16, error) {
	r := PeerRangeFor(entry)
	rk := bdPeerRangeKey{bd: bdID, base: r.Base}
	index, ok := m.findFreeBdPeerIndexLocked(bdID, r)
	if !ok {
		if m.bdPeerStarved == nil {
			m.bdPeerStarved = make(map[bdPeerRangeKey]struct{})
		}
		m.bdPeerStarved[rk] = struct{}{}
		return r.End(), fmt.Errorf("%w: bd %d: all %d %s peer indices are in use", ErrBdPeerRangeFull, bdID, r.Count, r.Name)
	}
	delete(m.bdPeerStarved, rk)
	if _, err := m.deleteBdPeerOwnedLocked(bdID, index, owner, false); err != nil {
		return index, err
	}
	return index, m.createBdPeerOwnedLocked(bdID, index, entry, esi, remoteSrc, writeReverse, owner)
}

func (m *MapOperations) DeleteBdPeerOwned(bdID, index uint16, owner OwnerTag) (bool, error) {
	defer m.notifyBdPeerFreed()
	defer m.resyncBumAt(bdID, index)
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	return m.deleteBdPeerOwnedLocked(bdID, index, owner, false)
}

// DeleteBdPeerAndHold removes a unicast peer but keeps its index out of
// circulation until the caller has removed the MACs learned behind it.
func (m *MapOperations) DeleteBdPeerAndHold(bdID, index uint16, owner OwnerTag) (bool, error) {
	if !UnicastPeerRange.Contains(index) {
		return m.DeleteBdPeerOwned(bdID, index, owner)
	}
	m.bdPeerLifecycle.Lock()
	defer m.bdPeerLifecycle.Unlock()
	return m.deleteBdPeerOwnedLocked(bdID, index, owner, true)
}

// BeginBdPeerCleanup snapshots the holds a learned FDB walk can release.
// A nil set means a sweep of all dangling entries, including after reload.
// Call the result only after a successful listing, with any slots whose
// entries could not be removed. A newer hold survives an older walk.
func (m *MapOperations) BeginBdPeerCleanup(slots map[BdPeerKey]struct{}) func(map[BdPeerKey]struct{}) {
	m.bdPeerLifecycle.Lock()
	var held map[BdPeerKey]uint64
	if slots == nil {
		held = maps.Clone(m.bdPeerHeld)
	} else {
		held = make(map[BdPeerKey]uint64, len(slots))
		for k := range slots {
			if gen, ok := m.bdPeerHeld[k]; ok {
				held[k] = gen
			}
		}
	}
	m.bdPeerLifecycle.Unlock()
	return func(left map[BdPeerKey]struct{}) {
		defer m.notifyBdPeerFreed()
		m.bdPeerLifecycle.Lock()
		defer m.bdPeerLifecycle.Unlock()
		for k, gen := range held {
			if _, failed := left[k]; failed || m.bdPeerHeld[k] != gen {
				continue
			}
			delete(m.bdPeerHeld, k)
			m.noteBdPeerFreedLocked(k.BdId, k.Index)
		}
	}
}

// checkBdPeerIndex refuses an index outside the flood, Ethernet Segment and
// unicast ranges (the reserved part of the flood range included: nothing
// floods to it yet), and a flood peer (HeadendFlagFloodExclude clear) in the unicast
// range, where nothing would ever flood to it either.
func checkBdPeerIndex(index uint16, entry *HeadendEntry) error {
	switch {
	case FloodPeerRange.Contains(index), EsPeerRange.Contains(index):
		return nil
	case UnicastPeerRange.Contains(index):
		if entry.Flags&HeadendFlagFloodExclude == 0 {
			return fmt.Errorf("peer index %d is in the %s range, which is never flooded to, but the entry is a flood peer", index, UnicastPeerRange)
		}
		return nil
	}
	return fmt.Errorf("peer index %d is outside the %s, %s and %s ranges", index, FloodPeerRange, EsPeerRange, UnicastPeerRange)
}

// bdPeerRangeKey is one allocation range (by its base) of one BD.
type bdPeerRangeKey struct {
	bd   uint16
	base uint16
}

// SetBdPeerFreedHook installs what runs when an index is freed in a range a
// CreateBdPeerAtFreeIndex found full in that bridge domain: the daemon
// replays the EVPN routes, so a route that did not fit is installed. It runs
// after the bd_peer lock is released, once per call that freed such an
// index, and must not block. An index freed before the hook was installed
// is owed: installing the hook runs it.
func (m *MapOperations) SetBdPeerFreedHook(f func()) {
	m.onBdPeerFreed.Store(&f)
	m.notifyBdPeerFreed()
}

// noteBdPeerFreedLocked records that the index of the BD is free again. The
// caller holds bdPeerLifecycle.
func (m *MapOperations) noteBdPeerFreedLocked(bdID, index uint16) {
	for _, r := range []BdPeerRange{FloodPeerRange, UnicastPeerRange} {
		if !r.Contains(index) {
			continue
		}
		rk := bdPeerRangeKey{bd: bdID, base: r.Base}
		if _, starved := m.bdPeerStarved[rk]; starved {
			delete(m.bdPeerStarved, rk)
			m.bdPeerFreed.Store(true)
		}
	}
}

// notifyBdPeerFreed runs the freed hook if the call it is deferred in freed
// an index a full range was waiting for. Called without bdPeerLifecycle.
func (m *MapOperations) notifyBdPeerFreed() {
	f := m.onBdPeerFreed.Load()
	if f == nil {
		// Nothing to tell yet: the freed index stays owed to the hook.
		return
	}
	if m.bdPeerFreed.Swap(false) {
		(*f)()
	}
}
func (m *MapOperations) deleteBdPeerOwnedLocked(bdID, index uint16, owner OwnerTag, hold bool) (bool, error) {
	key := &BdPeerKey{BdId: bdID, Index: index}
	owned, err := checkControlOwner[BdPeerKey, HeadendEntry](m.objs.BdPeerMap, m.bdPeerOwners, key, owner, false)
	if err != nil {
		return true, err
	}
	if !owned && strings.HasPrefix(string(owner), "plugin:") {
		present, err := m.bdPeerCompanionsPresent(bdID, index)
		if err != nil {
			return true, err
		}
		if present {
			return true, fmt.Errorf("%w: untagged BD peer companions", ErrEntryOwnerMismatch)
		}
	}
	existed, err := m.deleteBdPeerLocked(bdID, index)
	if err != nil {
		return existed || owned, err
	}
	if err := m.bdPeerOwners.Delete(key); err != nil {
		return true, err
	}
	if hold {
		if m.bdPeerHeld == nil {
			m.bdPeerHeld = make(map[BdPeerKey]uint64)
		}
		m.bdPeerHoldGen++
		m.bdPeerHeld[*key] = m.bdPeerHoldGen
	} else if existed || owned {
		m.noteBdPeerFreedLocked(bdID, index)
	}
	return existed, nil
}

// Companion remnants occupy a peer slot even when the forward entry is gone.
func (m *MapOperations) bdPeerCompanionsPresent(bdID, index uint16) (bool, error) {
	var key BdPeerReverseKey
	var value BdPeerReverseVal
	it := m.objs.BdPeerReverseMap.Iterate()
	for it.Next(&key, &value) {
		if key.BdId == bdID && value.Index == index {
			return true, nil
		}
	}
	if err := it.Err(); err != nil {
		return false, err
	}
	var ext BpfBdPeerL2ExtVal
	err := m.objs.BdPeerL2ExtMap.Lookup(&BpfBdPeerL2ExtKey{BdId: bdID, Index: index}, &ext)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false, nil
	}
	return err == nil, err
}

func listEntryOwners[K comparable](owners *entryOwnerMap) (map[K]OwnerTag, error) {
	result := make(map[K]OwnerTag)
	if owners == nil {
		return result, nil
	}
	var key K
	var value [auxOwnerTagBytes]byte
	it := owners.m.Iterate()
	for it.Next(&key, &value) {
		tag, ok := decodeOwnerTag(value[:])
		if !ok {
			return nil, errors.New("invalid persisted entry owner")
		}
		result[key] = OwnerTag(tag)
	}
	return result, it.Err()
}
func (m *MapOperations) ListMupUplinkV4Owners() (map[MupUplinkV4Key]OwnerTag, error) {
	return listEntryOwners[MupUplinkV4Key](m.mupUplinkV4Owners)
}

// ListHeadendV4Owners lists the owners of the global VRF (vrf_id 0) by
// trigger prefix, including reservations left after partial deletion.
func (m *MapOperations) ListHeadendV4Owners() (map[string]OwnerTag, error) {
	owners, err := m.ListHeadendV4OwnerIDs()
	return globalOnly(owners), err
}

// ListHeadendV6Owners is the IPv6 counterpart of ListHeadendV4Owners.
func (m *MapOperations) ListHeadendV6Owners() (map[string]OwnerTag, error) {
	owners, err := m.ListHeadendV6OwnerIDs()
	return globalOnly(owners), err
}
func (m *MapOperations) ListMupUplinkV6Owners() (map[MupUplinkV6Key]OwnerTag, error) {
	return listEntryOwners[MupUplinkV6Key](m.mupUplinkV6Owners)
}
func (m *MapOperations) ListFdbOwners() (map[FdbKey]OwnerTag, error) {
	return listEntryOwners[FdbKey](m.fdbOwners)
}
func (m *MapOperations) ListBdPeerOwners() (map[BdPeerKey]OwnerTag, error) {
	return listEntryOwners[BdPeerKey](m.bdPeerOwners)
}
func (m *MapOperations) GetFdbOwner(bdID uint16, mac net.HardwareAddr) (OwnerTag, bool, error) {
	return m.fdbOwners.Lookup(buildFdbKey(bdID, mac))
}
func (m *MapOperations) GetBdPeerOwner(bdID, index uint16) (OwnerTag, bool, error) {
	return m.bdPeerOwners.Lookup(&BdPeerKey{BdId: bdID, Index: index})
}
func (m *MapOperations) GetMupUplinkV4Owner(instance uint32, endpoint string, teid uint32, bits uint8) (OwnerTag, bool, error) {
	key, err := buildMupUplinkV4Key(instance, endpoint, teid, bits)
	if err != nil {
		return "", false, err
	}
	return m.mupUplinkV4Owners.Lookup(key)
}
func (m *MapOperations) GetMupUplinkV6Owner(instance uint32, endpoint string, teid uint32, bits uint8) (OwnerTag, bool, error) {
	key, err := buildMupUplinkV6Key(instance, endpoint, teid, bits)
	if err != nil {
		return "", false, err
	}
	return m.mupUplinkV6Owners.Lookup(key)
}
