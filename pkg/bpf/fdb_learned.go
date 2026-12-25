package bpf

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
)

// LearnFdb mirrors a local observation (the kernel bridge, or the XDP
// learner's event) without claiming RPC ownership. It reports whether a local
// entry was installed, so callers only advertise MACs backed by local
// forwarding. It replaces an unowned dynamic local entry. With moved, for an
// observation made now (not one replayed from a dump, which may be older than
// the entry), it also replaces a remote one the data plane learned from a
// frame that came through the core: the host is here now. Owned and static
// entries stay; a route's entry gives way only through the route applier (MAC
// Mobility). Managed entries are protected by the lock; unowned static/remote
// checks are snapshots relative to BPF learners.
func (m *MapOperations) LearnFdb(bdID uint16, mac net.HardwareAddr, oif uint32, moved bool) (bool, error) {
	if bdID == 0 || len(mac) != 6 || mac[0]&1 != 0 || oif == 0 {
		return false, errors.New("FDB learning requires a bridge domain, unicast MAC and output interface")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	key := buildFdbKey(bdID, mac)
	if _, owned, err := m.fdbOwners.Lookup(key); err != nil || owned {
		return false, err
	}
	// Retry once if a BPF learner inserts/deletes between lookup and update.
	for range 2 {
		var current FdbEntry
		err := m.objs.FdbMap.Lookup(key, &current)
		flags := ebpf.UpdateExist
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			flags = ebpf.UpdateNoExist
		} else if err != nil {
			return false, err
		} else if current.IsStatic != 0 || current.IsRemote != 0 && !moved {
			return false, nil
		}
		value := FdbEntry{Oif: oif, BdId: bdID, LastSeen: CurrentKtimeNs()}
		err = m.objs.FdbMap.Update(key, &value, flags)
		if errors.Is(err, ebpf.ErrKeyExist) || errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		return err == nil, err
	}
	return false, nil
}

// DeleteLearnedFdb removes only an unowned dynamic local entry on the observed
// interface. A stale kernel DEL must not delete a route installed meanwhile.
func (m *MapOperations) DeleteLearnedFdb(bdID uint16, mac net.HardwareAddr, oif uint32) error {
	if bdID == 0 || len(mac) != 6 || mac[0]&1 != 0 || oif == 0 {
		return errors.New("FDB learning requires a bridge domain, unicast MAC and output interface")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	key := buildFdbKey(bdID, mac)
	if _, owned, err := m.fdbOwners.Lookup(key); err != nil || owned {
		return err
	}
	var current FdbEntry
	if err := m.objs.FdbMap.Lookup(key, &current); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		return err
	}
	if current.IsStatic != 0 || current.IsRemote != 0 || current.Oif != oif {
		return nil
	}
	// Like aging, the guard is a best-effort snapshot relative to unowned
	// BPF learners; controlLifecycle serializes every managed publication.
	return deleteMapKey(m.objs.FdbMap, key)
}

// DeleteLearnedRemoteFdb removes an unowned dynamic remote entry the data
// plane learned behind bd_peer peerIndex, and reports whether it did. An
// entry that has changed since the caller listed it (a local observation
// replaced it, an owner took it, or the data plane learned it behind another
// peer) stays.
func (m *MapOperations) DeleteLearnedRemoteFdb(bdID uint16, mac net.HardwareAddr, peerIndex uint16) (bool, error) {
	if bdID == 0 || len(mac) != 6 {
		return false, errors.New("FDB deletion requires a bridge domain and MAC")
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	key := buildFdbKey(bdID, mac)
	if _, owned, err := m.fdbOwners.Lookup(key); err != nil || owned {
		return false, err
	}
	var current FdbEntry
	if err := m.objs.FdbMap.Lookup(key, &current); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	if current.IsRemote == 0 || current.IsStatic != 0 || current.PeerIndex != peerIndex {
		return false, nil
	}
	// A snapshot relative to the BPF learners, as in DeleteLearnedFdb; the
	// lock serializes it with LearnFdb and every managed publication.
	if err := deleteMapKey(m.objs.FdbMap, key); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteLearnedFdbOnPorts removes the unowned dynamic local entries whose
// port lost selects (an interface that went down or away) and that keep
// does not keep (the bridge of a tc-mode BD still holds them), and returns
// the keys it removed, also when it stops on an error. Remote, static and
// owned entries stay. lost and keep are asked about each dynamic local
// entry, so they must be cheap (a set lookup). The scan reads fdb_map once
// per call, like the ageing pass and the kernel bridge's own flush of a
// port.
func (m *MapOperations) DeleteLearnedFdbOnPorts(lost func(oif uint32) bool, keep func(FdbKey) bool) ([]FdbKey, error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	onLostPort := func(e *FdbEntry) bool {
		return e.IsRemote == 0 && e.IsStatic == 0 && e.Oif != 0 && lost(e.Oif)
	}
	var (
		key   FdbKey
		entry FdbEntry
		found []FdbKey
	)
	iter := m.objs.FdbMap.Iterate()
	for iter.Next(&key, &entry) {
		if onLostPort(&entry) && !keep(key) {
			found = append(found, key)
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan fdb map: %w", err)
	}
	var removed []FdbKey
	for i := range found {
		k := &found[i]
		if _, owned, err := m.fdbOwners.Lookup(k); err != nil {
			return removed, err
		} else if owned {
			continue
		}
		// The learners may have moved the MAC to another port since the
		// scan: such an entry stays. A snapshot relative to them, as in
		// DeleteLearnedFdb.
		var current FdbEntry
		if err := m.objs.FdbMap.Lookup(k, &current); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return removed, err
		}
		if !onLostPort(&current) {
			continue
		}
		existed, err := deleteMapKeyExisted(m.objs.FdbMap, k)
		if err != nil {
			return removed, err
		}
		if existed {
			removed = append(removed, *k)
		}
	}
	return removed, nil
}
