package bpf

import (
	"errors"
	"fmt"
	"maps"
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
// to BPF learners. The observation identifies only the port. Use its
// circuit VLAN in this BD when unambiguous, including on replay and moves.
func (m *MapOperations) LearnFdb(bdID uint16, mac net.HardwareAddr, oif uint32, moved bool) (bool, error) {
	if err := validateLearn(bdID, mac, oif); err != nil {
		return false, err
	}
	return m.learnFdb(bdID, mac, oif, m.circuitVlan(bdID, oif), moved)
}

// LearnHeldFdb records a guarded takeover. A report on an automatic
// segment identifies the circuit even when several share the port. Plain
// ports keep the same VLAN as a bridge learn. Recheck the circuit after
// any bridge query or RT2 release and keep it stable through the write.
func (m *MapOperations) LearnHeldFdb(ev FdbEvent) (bool, error) {
	if err := validateLearn(ev.BdID, ev.MAC, ev.Oif); err != nil {
		return false, err
	}
	m.headendL2Lifecycle.Lock()
	defer m.headendL2Lifecycle.Unlock()
	ac, err := m.GetHeadendL2(ev.Oif, ev.VLAN)
	if err != nil || ac.BdId != ev.BdID {
		return false, err
	}
	if ev.Segment || ev.CoreHeld {
		reported, err := m.segmentReportLocked(ev)
		if err != nil || reported == 0 {
			return false, err
		}
		if ev.CoreHeld {
			return m.reclaimCoreLocked(ev, reported)
		}
	}
	vlan := m.circuitVlanLocked(ev.BdID, ev.Oif)
	if vlan != ev.VLAN {
		esi, err := m.GetHeadendL2Esi(ev.Oif, ev.VLAN)
		if err != nil {
			return false, err
		}
		if esi != [ESILen]byte{} {
			vlan = ev.VLAN
		}
	}
	return m.learnFdb(ev.BdID, ev.MAC, ev.Oif, vlan, true)
}

// segmentReportLocked checks the AC again after any bridge query or RT2
// release. The applier restores its route if the circuit changed.
func (m *MapOperations) segmentReportLocked(ev FdbEvent) (uint64, error) {
	var last BpfFdbHeldReport
	if err := m.objs.FdbHeldEventMap.Lookup(buildFdbKey(ev.BdID, ev.MAC), &last); err != nil {
		return 0, err
	}
	if !ev.matches(last) || !ev.CoreHeld && last.Esi != ev.RT2ESI {
		return 0, nil
	}
	ext, err := m.GetHeadendL2Ext(ev.Oif, ev.VLAN)
	if err != nil || ext.BdId != ev.BdID || ext.Esi != last.Esi || ext.Esi == [ESILen]byte{} {
		return 0, err
	}
	es, err := m.GetEsi(ext.Esi)
	if err != nil || es.LocalAttached == 0 || !es.AutoESIRoutes() {
		return 0, err
	}
	return last.At, nil
}

// reclaimCoreLocked replaces only the unowned core learn that stopped the
// local learner. The held budget records the report time in the same clock
// as LastSeen. Even a new observation behind the same peer takes precedence.
// The caller holds headendL2Lifecycle. As in LearnFdb the last lookup is a
// snapshot relative to packet learners.
func (m *MapOperations) reclaimCoreLocked(ev FdbEvent, reported uint64) (bool, error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	key := buildFdbKey(ev.BdID, ev.MAC)
	if _, owned, err := m.fdbOwners.Lookup(key); err != nil || owned {
		return false, err
	}
	var row FdbEntry
	if err := m.objs.FdbMap.Lookup(key, &row); err != nil {
		return false, err
	}
	if row.IsStatic != 0 || row.IsRemote == 0 || row.PeerIndex != uint16(ev.PeerIndex) || row.LastSeen > reported {
		return false, nil
	}
	local := FdbEntry{Oif: ev.Oif, BdId: ev.BdID, PeerIndex: ev.VLAN, LastSeen: CurrentKtimeNs()}
	err := m.objs.FdbMap.Update(key, &local, ebpf.UpdateExist)
	return err == nil, err
}

func validateLearn(bdID uint16, mac net.HardwareAddr, oif uint32) error {
	if bdID == 0 || len(mac) != 6 || mac[0]&1 != 0 || oif == 0 {
		return errors.New("FDB learning requires a bridge domain, unicast MAC and output interface")
	}
	return nil
}

func (m *MapOperations) learnFdb(bdID uint16, mac net.HardwareAddr, oif uint32, vlan uint16, moved bool) (bool, error) {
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
		value := FdbEntry{Oif: oif, BdId: bdID, PeerIndex: vlan, LastSeen: CurrentKtimeNs()}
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

// onLostPort reports whether e is a dynamic local entry on a port lost
// selects.
func onLostPort(e *FdbEntry, lost func(oif uint32) bool) bool {
	return e.IsRemote == 0 && e.IsStatic == 0 && e.Oif != 0 && lost(e.Oif)
}

// FindLearnedFdbOnPorts returns the keys of the dynamic local entries whose
// port lost selects (an interface that went down or away) and that keep,
// asked with the key and the entry's port, does not keep (the bridge of a
// tc-mode BD still holds them there), for DeleteLearnedFdbOnPorts. lost and
// keep are asked about each dynamic local entry, so they must be cheap (a set
// lookup). It reads fdb_map once, like the ageing pass and the kernel
// bridge's own flush of a port, and takes no lock, so learning goes on
// during the scan: what it returns is a snapshot that DeleteLearnedFdbOnPorts
// checks again key by key. A delete of the key the scan stands on restarts
// it, and when the control plane's deletes restart it so often that it
// gives up (ebpf.ErrIterationAborted), it scans once more under
// controlLifecycle, as RecountLearnedFdb does.
func (m *MapOperations) FindLearnedFdbOnPorts(lost func(oif uint32) bool, keep func(k FdbKey, oif uint32) bool) ([]FdbKey, error) {
	found, err := m.findLearnedFdbOnPorts(lost, keep)
	if !errors.Is(err, ebpf.ErrIterationAborted) {
		return found, err
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	return m.findLearnedFdbOnPorts(lost, keep)
}

func (m *MapOperations) findLearnedFdbOnPorts(lost func(oif uint32) bool, keep func(k FdbKey, oif uint32) bool) ([]FdbKey, error) {
	var (
		key   FdbKey
		entry FdbEntry
		found []FdbKey
	)
	iter := m.objs.FdbMap.Iterate()
	for iter.Next(&key, &entry) {
		if onLostPort(&entry, lost) && !keep(key, entry.Oif) {
			found = append(found, key)
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("scan fdb map: %w", err)
	}
	return found, nil
}

// DeleteLearnedFdbOnPorts removes those of the keys FindLearnedFdbOnPorts
// found that are still unowned dynamic local entries on a port lost selects
// and that keep does not keep, and returns the keys it removed, also when it
// stops on an error. Remote, static and owned entries stay. A nonzero
// beforeNs also protects entries learned or refreshed since that point on
// CLOCK_MONOTONIC, for a port that came back during the dump or scan.
func (m *MapOperations) DeleteLearnedFdbOnPorts(found []FdbKey, lost func(oif uint32) bool, keep func(k FdbKey, oif uint32) bool, beforeNs uint64) ([]FdbKey, error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	var removed []FdbKey
	for i := range found {
		k := &found[i]
		if _, owned, err := m.fdbOwners.Lookup(k); err != nil {
			return removed, err
		} else if owned {
			continue
		}
		// The learners may have moved the MAC to another port, or written
		// it, since the scan: such an entry stays. A snapshot relative to
		// the BPF learners, as in DeleteLearnedFdb.
		var current FdbEntry
		if err := m.objs.FdbMap.Lookup(k, &current); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return removed, err
		}
		if !onLostPort(&current, lost) || keep(*k, current.Oif) || (beforeNs != 0 && current.LastSeen >= beforeNs) {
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

// DeleteLearnedRemoteFdbBehind removes the unowned dynamic remote entries the
// data plane learned behind any of the bd_peer slots, and behind the slots
// still owed (oweLearned), with one listing of fdb_map, and returns how many
// it removed. A caller that removed the peers of slots calls it after: an
// entry left there sends known unicast to whichever peer takes the slot next.
// Each entry is removed as DeleteLearnedRemoteFdb does, so one a local
// observation or an owner took since the listing stays. One learned behind a
// peer that took a slot meanwhile goes too, and is learned again. The slots
// of an entry it could not remove, all of them when it could not list, stay
// owed (ErrLearnedFdbOwed): a create at a free index takes one only when no
// other slot of its range is free, the next call removes their entries too,
// and so does such a create (lockBdPeerForFreeIndex).
func (m *MapOperations) DeleteLearnedRemoteFdbBehind(slots map[BdPeerKey]struct{}) (int, error) {
	m.learnedOwedMu.Lock()
	want := make(map[BdPeerKey]uint64, len(slots)+len(m.learnedOwed))
	for k := range slots {
		want[k] = 0
	}
	maps.Copy(want, m.learnedOwed)
	m.learnedOwedMu.Unlock()
	return m.deleteLearnedOwed(want)
}

// ErrLearnedFdbOwed reports that DeleteLearnedRemoteFdbBehind could not remove
// every learned MAC behind its slots: those slots stay owed.
var ErrLearnedFdbOwed = errors.New("learned remote MACs behind freed bd_peer slots are still to be removed")

// oweLearned records that the MACs learned behind the slot k are to be
// removed: until a walk has, a create at a free index takes k only when no
// other slot of its range is free. The deletes of the operator's peers call
// it as each slot is freed, before the slot can be given to another writer.
func (m *MapOperations) oweLearned(k BdPeerKey) {
	m.learnedOwedMu.Lock()
	defer m.learnedOwedMu.Unlock()
	m.oweLearnedLocked(k)
}

func (m *MapOperations) oweLearnedLocked(k BdPeerKey) {
	if m.learnedOwed == nil {
		m.learnedOwed = make(map[BdPeerKey]uint64)
	}
	m.learnedOwedGen++
	m.learnedOwed[k] = m.learnedOwedGen
}

// deleteLearnedOwed removes the learned MACs behind the slots of want with
// one walk. want maps each slot to the generation it was owed with (0: not
// owed). A slot is forgotten only if no call owed it again during the walk,
// which runs without learnedOwedMu so that a create that checks for owed
// slots does not wait for it; the slots it could not finish are owed again.
func (m *MapOperations) deleteLearnedOwed(want map[BdPeerKey]uint64) (int, error) {
	if len(want) == 0 {
		return 0, nil
	}
	slots := make(map[BdPeerKey]struct{}, len(want))
	for k := range want {
		slots[k] = struct{}{}
	}
	removed, left, err := m.deleteLearnedRemoteFdbAt(slots)
	if err != nil && left == nil {
		// Could not list: the slots owed before stay owed. One the caller
		// named that held nothing (gen 0) is not made owed by it.
		left = make(map[BdPeerKey]struct{})
		for k, gen := range want {
			if gen != 0 {
				left[k] = struct{}{}
			}
		}
	}
	m.settleLearnedOwed(want, left)
	if removed > 0 {
		if f := m.onLearnedRemoved.Load(); f != nil {
			// A remote entry refuses the same MAC seen on a local port.
			(*f)()
		}
	}
	if err != nil {
		err = errors.Join(ErrLearnedFdbOwed, err)
	}
	return removed, err
}

// settleLearnedOwed forgets the slots of want no call owed again during the
// walk and owes those of left again.
func (m *MapOperations) settleLearnedOwed(want map[BdPeerKey]uint64, left map[BdPeerKey]struct{}) {
	m.learnedOwedMu.Lock()
	defer m.learnedOwedMu.Unlock()
	for k, gen := range want {
		if cur, owed := m.learnedOwed[k]; owed && cur == gen {
			delete(m.learnedOwed, k)
		}
	}
	for k := range left {
		m.oweLearnedLocked(k)
	}
}

// SetLearnedRemovedHook installs what DeleteLearnedRemoteFdbBehind calls after
// it removed learned remote entries: a MAC that moved to a local port while
// one stood was refused there, and a replay of the bridge FDB takes it in.
// f must not block or call back into the map operations.
func (m *MapOperations) SetLearnedRemovedHook(f func()) {
	m.onLearnedRemoved.Store(&f)
}

// learnedOwedAt reports whether the slot k is still owed. The caller holds
// bdPeerLifecycle (findFreeBdPeerIndexLocked).
func (m *MapOperations) learnedOwedAt(k BdPeerKey) bool {
	m.learnedOwedMu.Lock()
	defer m.learnedOwedMu.Unlock()
	_, owed := m.learnedOwed[k]
	return owed
}

// owedLearnedIn returns the slots of range r in bdID still owed, with their
// generations, or nil.
func (m *MapOperations) owedLearnedIn(bdID uint16, r BdPeerRange) map[BdPeerKey]uint64 {
	m.learnedOwedMu.Lock()
	defer m.learnedOwedMu.Unlock()
	if len(m.learnedOwed) == 0 {
		return nil
	}
	// A flush can leave work in many other bridge domains. Probe only
	// the requested range, at most MaxUnicastPeersPerBd slots.
	var want map[BdPeerKey]uint64
	for i := r.Base; i < r.End(); i++ {
		k := BdPeerKey{BdId: bdID, Index: i}
		if gen, owed := m.learnedOwed[k]; owed {
			if want == nil {
				want = make(map[BdPeerKey]uint64)
			}
			want[k] = gen
		}
	}
	return want
}

// lockBdPeerForFreeIndex takes bdPeerLifecycle for a create at a free index
// of range r in bdID after a walk has removed the learned MACs owed behind
// the slots of r. The search for a free index takes a slot still owed (one a
// walk could not finish, or one a delete owes while the create waits for the
// lock) only when no other slot of the range is free
// (findFreeBdPeerIndexLocked). The walk runs without the lock
// (it takes controlLifecycle).
func (m *MapOperations) lockBdPeerForFreeIndex(bdID uint16, r BdPeerRange) {
	_, _ = m.deleteLearnedOwed(m.owedLearnedIn(bdID, r))
	m.bdPeerLifecycle.Lock()
}

// deleteLearnedRemoteFdbAt is DeleteLearnedRemoteFdbBehind for the slots
// want. It returns how many entries it removed and, when it could list the
// FDB, the slots of the entries it could not remove (nil for none).
func (m *MapOperations) deleteLearnedRemoteFdbAt(want map[BdPeerKey]struct{}) (int, map[BdPeerKey]struct{}, error) {
	type learned struct {
		key   FdbKey
		index uint16
	}
	var (
		found []learned
		key   FdbKey
		entry FdbEntry
	)
	it := m.objs.FdbMap.Iterate()
	for it.Next(&key, &entry) {
		if entry.IsRemote == 0 || entry.IsStatic != 0 {
			continue
		}
		if _, behind := want[BdPeerKey{BdId: key.BdId, Index: entry.PeerIndex}]; behind {
			found = append(found, learned{key: key, index: entry.PeerIndex})
		}
	}
	if err := it.Err(); err != nil {
		return 0, nil, fmt.Errorf("list fdb_map: %w", err)
	}
	removed := 0
	var (
		left map[BdPeerKey]struct{}
		errs []error
	)
	for _, l := range found {
		gone, err := m.DeleteLearnedRemoteFdb(l.key.BdId, net.HardwareAddr(l.key.Mac[:]), l.index)
		if err != nil {
			errs = append(errs, fmt.Errorf("bd %d mac %s: %w", l.key.BdId, net.HardwareAddr(l.key.Mac[:]), err))
			if left == nil {
				left = make(map[BdPeerKey]struct{})
			}
			left[BdPeerKey{BdId: l.key.BdId, Index: l.index}] = struct{}{}
			continue
		}
		if gone {
			removed++
		}
	}
	return removed, left, errors.Join(errs...)
}
