package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"
)

// RecoverEntryOwners runs once at startup, before any control-plane
// writer or inventory reader. An interrupted create or delete can leave
// the reservation alone. Finish removing it even if the producer never
// returns. RecoverSidHolds handles SID owners (including held markers),
// and RecoverAuxIndices and CollectUnreferencedBuiltinAux handle aux.
func (m *MapOperations) RecoverEntryOwners(logger *zap.Logger) error {
	log := newRecoveryLog(logger)
	defer log.finish()
	if err := recoverLPMOwners[HeadendV4Key](m.objs.HeadendV4Map, m.headendV4Owners, log); err != nil {
		return fmt.Errorf("headend v4: %w", err)
	}
	if err := recoverLPMOwners[HeadendV6Key](m.objs.HeadendV6Map, m.headendV6Owners, log); err != nil {
		return fmt.Errorf("headend v6: %w", err)
	}
	if err := recoverLPMOwners[MupUplinkV4Key](m.objs.MupUplinkV4Map, m.mupUplinkV4Owners, log); err != nil {
		return fmt.Errorf("MUP uplink v4: %w", err)
	}
	if err := recoverLPMOwners[MupUplinkV6Key](m.objs.MupUplinkV6Map, m.mupUplinkV6Owners, log); err != nil {
		return fmt.Errorf("MUP uplink v6: %w", err)
	}
	if err := m.recoverFdbOwners(log); err != nil {
		return fmt.Errorf("FDB: %w", err)
	}
	if err := m.recoverBdPeerOwners(log); err != nil {
		return fmt.Errorf("BD peers: %w", err)
	}
	if err := m.recoverEcmpOwners(log); err != nil {
		return fmt.Errorf("ECMP groups: %w", err)
	}
	return nil
}

// Match exact keys in one pass per map. An LPM lookup also finds a
// covering prefix, and on older kernels an exact read per owner would
// walk the whole trie per entry. Never delete during iteration.
func recoverLPMOwners[K comparable](main *ebpf.Map, owners *entryOwnerMap, log *recoveryLog) error {
	if owners == nil {
		return nil
	}
	stale := make(map[K]bool)
	var key K
	var tag [auxOwnerTagBytes]byte
	it := owners.m.Iterate()
	for it.Next(&key, &tag) {
		stale[key] = tag[0] != 0 // an empty tag is no owner
	}
	if err := it.Err(); err != nil {
		return err
	}
	untagged := make(map[any]struct{})
	var migrate []K
	if err := eachKey(main, func(key *K) bool {
		k := canonicalControlKey(*key)
		// Accept a legacy hash key only if it still matches the
		// stored bytes. An alias alone can outlive replacement by
		// an operator whose write stopped before recording a tag.
		if !stale[k] && !stale[*key] {
			switch any(key).(type) {
			case *HeadendV4Key, *HeadendV6Key:
				untagged[k] = struct{}{}
				log.lpm("keeping headend without an owner for the operator", &k)
			}
			return true
		}
		delete(stale, k)
		if *key != k && stale[*key] {
			migrate = append(migrate, *key)
			delete(stale, *key)
		}
		return true
	}); err != nil {
		return err
	}
	for key := range stale {
		if err := owners.Delete(&key); err != nil {
			return fmt.Errorf("delete stale reservation for %s: %w", describeOwnerKey(&key), err)
		}
		log.lpm("removed stale headend reservation", &key)
	}
	for _, raw := range migrate {
		if err := migrateControlOwner(owners, raw, log); err != nil {
			return fmt.Errorf("normalize owner key for %s: %w", describeOwnerKey(&raw), err)
		}
	}
	owners.untagged = untagged
	return nil
}

// Unlike the trie, the owner hash compares every bit. An earlier
// trigger repair could copy host bits into that hash. Publish the
// canonical tag before removing the record matching the stored key.
// If interrupted, the next start finds equal tags.
func migrateControlOwner[K comparable](owners *entryOwnerMap, raw K, log *recoveryLog) error {
	key := canonicalControlKey(raw)
	tag, canonical, err := owners.Lookup(&key)
	if err != nil {
		return err
	}
	found, ok, err := owners.Lookup(&raw)
	if err != nil {
		return err
	}
	if !ok || (canonical && tag != found) {
		return fmt.Errorf("%w: conflicting tags %q and %q", ErrEntryOwnerMismatch, tag, found)
	}
	if !canonical {
		if err := owners.Put(&key, found); err != nil {
			return err
		}
	}
	if err := owners.Delete(&raw); err != nil {
		return err
	}
	log.lpm("removed old headend owner key after masking host bits", &raw)
	return nil
}

// NextKey may return host bits supplied by an earlier writer. Compare
// only the prefix the trie matches, without changing the walk's cursor.
func canonicalControlKey[K comparable](key K) K {
	switch k := any(&key).(type) {
	case *HeadendV4Key:
		maskControlBits(k.Addr[:], int(k.Prefixlen)-headendKeyVRFBits)
	case *HeadendV6Key:
		maskControlBits(k.Addr[:], int(k.Prefixlen)-headendKeyVRFBits)
	}
	return key
}

func maskControlBits(data []byte, bits int) {
	if bits < 0 { // malformed key, handled by the inventory prune
		return
	}
	for i := range data {
		data[i] &= byte(0xff) << min(8, max(0, 8*(i+1)-bits))
	}
}

// A hash lookup is exact. Walk only the owner records: the data plane
// can still learn MACs during graceful restart.
func staleHashOwners[K comparable](owners *entryOwnerMap, live func(*K) (bool, error)) ([]K, error) {
	if owners == nil {
		return nil, nil
	}
	var stale []K
	var lookupErr error
	err := eachKey(owners.m, func(key *K) bool {
		ok, err := live(key)
		if !ok {
			stale = append(stale, *key)
		}
		lookupErr = err
		return err == nil
	})
	return stale, errors.Join(err, lookupErr)
}

func (m *MapOperations) recoverFdbOwners(log *recoveryLog) error {
	stale, err := staleHashOwners(m.fdbOwners, func(key *FdbKey) (bool, error) {
		var entry FdbEntry
		err := m.objs.FdbMap.Lookup(key, &entry)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		// FdbCreate and all route writers install static entries.
		// A learned MAC may predate a reservation or reappear just
		// after a delete. Keep the MAC and release even an RPC tag.
		return !fdbDynamic(&entry), err
	})
	if err != nil {
		return err
	}
	for _, key := range stale {
		if err := m.fdbOwners.Delete(&key); err != nil {
			return fmt.Errorf("delete reservation for BD %d MAC %s: %w", key.BdId, net.HardwareAddr(key.Mac[:]), err)
		}
		log.warn("removed stale FDB reservation", zap.Uint16("bd_id", key.BdId), zap.Stringer("mac", net.HardwareAddr(key.Mac[:])))
	}
	return nil
}

// A failed rollback can leave companions without a forward entry.
// An older RemoveControlPins could unpin the owners before the peers,
// then the peers before their companions. Walk each map once at startup.
func (m *MapOperations) recoverBdPeerOwners(log *recoveryLog) error {
	if m.bdPeerOwners == nil {
		return nil
	}
	remotes, err := m.ListBdPeerRemotes()
	if err != nil {
		return err
	}
	type slot struct {
		reserved, tagged bool
		removePeer       bool
	}
	slots := make(map[BdPeerKey]slot)
	for key := range remotes {
		slots[key] = slot{}
	}
	if err := eachKey(m.objs.BdPeerL2ExtMap, func(key *BpfBdPeerL2ExtKey) bool {
		slots[BdPeerKey(*key)] = slot{}
		return true
	}); err != nil {
		return err
	}
	var key BdPeerKey
	var tag [auxOwnerTagBytes]byte
	owners := m.bdPeerOwners.m.Iterate()
	for owners.Next(&key, &tag) {
		slots[key] = slot{reserved: true, tagged: tag[0] != 0}
	}
	if err := owners.Err(); err != nil {
		return err
	}
	// Only flood slots can belong to the operator. Leave synthetic
	// Ethernet Segment peers to the EVPN sweep, including the old layout.
	var entry HeadendEntry
	peers := m.objs.BdPeerMap.Iterate()
	for peers.Next(&key, &entry) {
		s := slots[key]
		if !s.tagged && UnicastPeerRange.Contains(key.Index) {
			s.removePeer = true
			slots[key] = s
			continue
		}
		if !s.tagged && FloodPeerRange.Contains(key.Index) && !IsFloodRangeEsPeer(key.Index, &entry) {
			log.warn("keeping flood peer without an owner for the operator", zap.Uint16("bd_id", key.BdId), zap.Uint16("index", key.Index))
		}
		delete(slots, key)
	}
	if err := peers.Err(); err != nil {
		return err
	}
	for key, s := range slots {
		if s.removePeer {
			if err := m.objs.BdPeerMap.Delete(&key); err != nil {
				return fmt.Errorf("delete unowned unicast peer in BD %d at index %d: %w", key.BdId, key.Index, err)
			}
			log.warn("removed unicast peer without an owner", zap.Uint16("bd_id", key.BdId), zap.Uint16("index", key.Index))
		}
		if err := m.removeStalePeerCompanions(key, remotes[key], log); err != nil {
			return err
		}
		if !s.reserved {
			continue
		}
		if err := m.bdPeerOwners.Delete(&key); err != nil {
			return fmt.Errorf("delete reservation for BD %d peer %d: %w", key.BdId, key.Index, err)
		}
		log.warn("removed stale BD peer reservation", zap.Uint16("bd_id", key.BdId), zap.Uint16("index", key.Index))
	}
	return nil
}

func (m *MapOperations) removeStalePeerCompanions(key BdPeerKey, sources [][IPv6AddrLen]byte, log *recoveryLog) error {
	for _, src := range sources {
		reverse := BdPeerReverseKey{BdId: key.BdId, SrcAddr: src}
		removed, err := deleteMapKeyExisted(m.objs.BdPeerReverseMap, &reverse)
		if err != nil {
			return fmt.Errorf("delete reverse entry for BD %d peer %d source %s: %w", key.BdId, key.Index, netip.AddrFrom16(src), err)
		}
		if removed {
			log.warn("removed stale BD peer reverse entry", zap.Uint16("bd_id", key.BdId),
				zap.Uint16("index", key.Index), zap.Stringer("source", netip.AddrFrom16(src)))
		}
	}
	ext := BpfBdPeerL2ExtKey{BdId: key.BdId, Index: key.Index}
	removed, err := deleteMapKeyExisted(m.objs.BdPeerL2ExtMap, &ext)
	if err != nil {
		return fmt.Errorf("delete ESI for BD %d peer %d: %w", key.BdId, key.Index, err)
	}
	if removed {
		log.warn("removed stale BD peer ESI", zap.Uint16("bd_id", key.BdId), zap.Uint16("index", key.Index))
	}
	return nil
}

func (m *MapOperations) recoverEcmpOwners(log *recoveryLog) error {
	stale, err := staleHashOwners(m.ecmpGroupOwners, func(id *uint32) (bool, error) {
		return controlKeyStored[uint32, EcmpGroupInfo](m.objs.EcmpGroupMap, id, false)
	})
	if err != nil {
		return err
	}
	for _, id := range stale {
		// Paths precede the group and outlive it on delete. Remove any
		// of its bounded set of path slots before releasing the ID.
		if err := m.deleteEcmpGroupInternal(id, "", true, log); err != nil {
			return err
		}
		log.warn("removed stale ECMP group reservation", zap.Uint32("group_id", id))
	}
	return nil
}

type headendOwnerKey interface {
	vrf() uint32
	prefix() (string, bool)
}

func describeOwnerKey(key any) string {
	uplink := func(instance [4]byte, addr netip.Addr, teid [4]byte, bits uint32) string {
		return fmt.Sprintf("instance %d endpoint %s TEID %d/%d", binary.BigEndian.Uint32(instance[:]), addr, binary.BigEndian.Uint32(teid[:]), bits)
	}
	switch k := key.(type) {
	case headendOwnerKey:
		if prefix, ok := k.prefix(); ok {
			return HeadendID{VRF: k.vrf(), Prefix: prefix}.String()
		}
	case *MupUplinkV4Key:
		return uplink(k.Instance, netip.AddrFrom4(k.Endpoint), k.Teid, k.Prefixlen-64)
	case *MupUplinkV6Key:
		return uplink(k.Instance, netip.AddrFrom16(k.Endpoint), k.Teid, k.Prefixlen-160)
	}
	return fmt.Sprintf("%+v", key)
}

func (l *recoveryLog) lpm(message string, key any) {
	switch k := key.(type) {
	case headendOwnerKey:
		prefix, ok := k.prefix()
		if !ok {
			l.warn(message, zap.Any("malformed_key", k))
			return
		}
		l.warn(message, zap.Uint32("vrf", k.vrf()), zap.String("prefix", prefix))
	case *MupUplinkV4Key:
		l.uplink(k.Instance, netip.AddrFrom4(k.Endpoint), k.Teid, k.Prefixlen-64)
	case *MupUplinkV6Key:
		l.uplink(k.Instance, netip.AddrFrom16(k.Endpoint), k.Teid, k.Prefixlen-160)
	}
}

func (l *recoveryLog) uplink(instance [4]byte, addr netip.Addr, teid [4]byte, bits uint32) {
	l.warn("removed stale MUP uplink reservation", zap.Uint32("instance", binary.BigEndian.Uint32(instance[:])),
		zap.Stringer("endpoint", addr), zap.Uint32("teid", binary.BigEndian.Uint32(teid[:])), zap.Uint32("teid_bits", bits))
}
