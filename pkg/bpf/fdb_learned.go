package bpf

import (
	"errors"
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// LearnFdb mirrors a local observation (the kernel bridge, or the XDP
// learner's event) without claiming RPC ownership. It reports whether a local
// entry was installed, so callers only advertise MACs backed by local
// forwarding. It replaces an unowned dynamic local entry. With moved, for an
// observation made now (not one replayed from a dump, which may be older than
// the entry), it also replaces a remote one the data plane learned from a
// frame that came through the core: the host is here now. Owned and static
// entries stay; a route's entry gives way only through the route applier (MAC
// Mobility). A new entry is not written in a BD at its learning cap
// (SetFdbLearnCaps), as the XDP learners write none. Managed entries are
// protected by the lock; unowned static/remote checks are snapshots relative
// to BPF learners.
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
		if flags == ebpf.UpdateNoExist && m.fdbLearnFull(bdID) {
			return false, nil
		}
		value := FdbEntry{Oif: oif, BdId: bdID, LastSeen: CurrentKtimeNs()}
		err = m.objs.FdbMap.Update(key, &value, flags)
		if errors.Is(err, ebpf.ErrKeyExist) || errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if errors.Is(err, unix.E2BIG) {
			m.observeFdbLocked(-1)
		}
		if err == nil && flags == ebpf.UpdateNoExist {
			m.fdbLearnCounted(bdID)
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
	existed, err := deleteMapKeyExisted(m.objs.FdbMap, key)
	if existed && fdbDynamic(&current) {
		m.fdbLearnForgot(bdID)
	}
	return err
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
	existed, err := deleteMapKeyExisted(m.objs.FdbMap, key)
	if err != nil {
		return false, err
	}
	if existed && fdbDynamic(&current) {
		m.fdbLearnForgot(bdID)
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
			if fdbDynamic(&current) {
				m.fdbLearnForgot(k.BdId)
			}
		}
	}
	return removed, nil
}

// SetFdbLearnCaps writes the learning cap of each BD in caps (BD to the most
// dynamic entries it may have in fdb_map) and counts what each already has.
// A BD without a cap has no limit. Called at start; fdb_learn_cap_map is not
// pinned, so the configuration of each start decides.
func (m *MapOperations) SetFdbLearnCaps(caps map[uint16]uint32) error {
	for bd, limit := range caps {
		if err := m.objs.FdbLearnCapMap.Put(uint32(bd), &BpfFdbLearnCap{Limit: limit}); err != nil {
			return fmt.Errorf("write the learning cap of bd %d: %w", bd, err)
		}
	}
	_, err := m.RecountLearnedFdb()
	return err
}

// RecountLearnedFdb counts the dynamic entries (fdbDynamic) of each BD with
// a learning cap, which mends what the counts lost or missed since the last
// count, and returns the BDs at their cap. It reads fdb_map once, and does
// nothing more when no BD has a cap. It holds the lock, so no removal of the
// control plane restarts the scan (which would count entries twice) or is
// lost between the scan and the write. A learner that inserts meanwhile is
// not counted until the next recount, so a BD may go that many entries over
// its cap.
func (m *MapOperations) RecountLearnedFdb() ([]uint16, error) {
	if m.objs.FdbLearnCapMap == nil { // a test's partial collection: no cap
		return nil, nil
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	caps := map[uint32]uint32{}
	var (
		bd uint32
		lc BpfFdbLearnCap
	)
	it := m.objs.FdbLearnCapMap.Iterate()
	for it.Next(&bd, &lc) {
		caps[bd] = 0
	}
	if err := it.Err(); err != nil {
		return nil, fmt.Errorf("scan fdb_learn_cap_map: %w", err)
	}
	if len(caps) == 0 {
		return nil, nil
	}
	var (
		key   FdbKey
		entry FdbEntry
	)
	fit := m.objs.FdbMap.Iterate()
	for fit.Next(&key, &entry) {
		if n, capped := caps[uint32(key.BdId)]; capped && fdbDynamic(&entry) {
			caps[uint32(key.BdId)] = n + 1
		}
	}
	if err := fit.Err(); err != nil {
		return nil, fmt.Errorf("scan fdb map: %w", err)
	}
	var full []uint16
	for bd, n := range caps {
		if err := m.objs.FdbLearnCapMap.Lookup(bd, &lc); err != nil {
			continue // removed meanwhile
		}
		lc.Count = n
		if err := m.objs.FdbLearnCapMap.Update(bd, &lc, ebpf.UpdateExist); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return full, fmt.Errorf("write the learned count of bd %d: %w", bd, err)
		}
		if n >= lc.Limit {
			full = append(full, uint16(bd))
		}
	}
	return full, nil
}

// FdbLearnFull reports whether bdID is at its learning cap, so that no new
// dynamic entry is written for it.
func (m *MapOperations) FdbLearnFull(bdID uint16) bool {
	return m.fdbLearnFull(bdID)
}

// fdbLearnFull reports whether bdID is at its learning cap.
func (m *MapOperations) fdbLearnFull(bdID uint16) bool {
	if m.objs.FdbLearnCapMap == nil { // a test's partial collection: no cap
		return false
	}
	var c BpfFdbLearnCap
	return m.objs.FdbLearnCapMap.Lookup(uint32(bdID), &c) == nil && c.Count >= c.Limit
}

// fdbDynamic reports whether e counts against the learning cap of its BD:
// neither static nor written with last_seen 0.
func fdbDynamic(e *FdbEntry) bool {
	return e.IsStatic == 0 && e.LastSeen != 0
}

// fdbLearnCounted counts a dynamic entry the control plane wrote against
// the cap of bdID, and fdbLearnForgot takes one it removed (or made
// static) off, so a BD that lost entries learns again at once rather than
// after the next recount. The caller holds controlLifecycle. Neither is
// atomic with the XDP learners: fdb_learn_cap_map is a hash, whose update
// puts a new element in place of the one a learner may still add to, so an
// addition can be lost (the count is low), and in a narrow window land in
// the element reused for another BD (that count is one high). A learner
// that inserts between CreateFdbOwned's lookup and its write is not taken
// off either. The cap is soft, and the recount mends all of it within 30
// seconds.
func (m *MapOperations) fdbLearnCounted(bdID uint16) {
	m.fdbLearnAdjust(bdID, true)
}

func (m *MapOperations) fdbLearnForgot(bdID uint16) {
	m.fdbLearnAdjust(bdID, false)
}

// fdbLearnReplaced adjusts the count of bdID for an entry written over (or
// removed), from whether it was dynamic before to whether it is now.
func (m *MapOperations) fdbLearnReplaced(bdID uint16, was, is bool) {
	switch {
	case was && !is:
		m.fdbLearnForgot(bdID)
	case is && !was:
		m.fdbLearnCounted(bdID)
	}
}

func (m *MapOperations) fdbLearnAdjust(bdID uint16, up bool) {
	var c BpfFdbLearnCap
	if m.objs.FdbLearnCapMap == nil || m.objs.FdbLearnCapMap.Lookup(uint32(bdID), &c) != nil {
		return
	}
	switch {
	case up:
		c.Count++
	case c.Count > 0:
		c.Count--
	default:
		return
	}
	_ = m.objs.FdbLearnCapMap.Update(uint32(bdID), &c, ebpf.UpdateExist)
}
