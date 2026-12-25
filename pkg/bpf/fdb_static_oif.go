package bpf

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"

	"github.com/cilium/ebpf"
)

// RemovedStaticFdb is one static FDB entry DeleteStaticFdbWhere removed.
type RemovedStaticFdb struct {
	BDID uint16
	MAC  net.HardwareAddr
	Oif  uint32
}

// isLocalStatic reports a static FDB entry that sends its MAC to a local
// port, as FdbCreate writes it.
func isLocalStatic(e *FdbEntry) bool {
	return e.IsStatic != 0 && e.IsRemote == 0 && e.Oif != 0
}

// noteStaticFdbOifLocked adds the oif of a local static entry the RPC is
// about to write to staticFdbOifs. The caller holds controlLifecycle.
func (m *MapOperations) noteStaticFdbOifLocked(e *FdbEntry, owner OwnerTag) {
	if m.staticFdbOifs != nil && owner == OwnerRPC && isLocalStatic(e) {
		m.staticFdbOifs[e.Oif] = struct{}{}
		m.staticFdbNotes++
	}
}

// MayHaveStaticFdbOif reports whether a local static FDB entry that
// DeleteStaticFdbWhere would remove may name the oif ifindex, so that the
// deletion of an interface walks the FDB only when one can. It answers from the oifs DeleteStaticFdbWhere saw on its last
// walk and those written since; before the first walk it answers true. An
// entry written past MapOperations (an XDP plugin writing fdb_map) is found
// by the next walk.
func (m *MapOperations) MayHaveStaticFdbOif(ifindex uint32) bool {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	if m.staticFdbOifs == nil {
		return true
	}
	_, ok := m.staticFdbOifs[ifindex]
	return ok
}

// DeleteStaticFdbWhere removes the local static FDB entries whose oif gone
// selects and that the RPC owns (or nobody does), with their owner records,
// and returns them. It is for an oif whose interface was deleted: learning
// never replaces a static entry, so it would otherwise keep the MAC on a
// port that does not exist. Entries of other owners (EVPN, control-plane
// plugins) are theirs to remove. gone is called at most once per oif,
// without the lock, so it may look the interface up. A failure does not
// stop it: every error is returned together.
//
// It walks the FDB only when the index MayHaveStaticFdbOif reads names a
// gone oif, or before its first walk, which builds the index. So a
// periodic call costs the static entries' oifs, not the size of the FDB.
// An entry written past MapOperations is found by such a walk.
func (m *MapOperations) DeleteStaticFdbWhere(gone func(oif uint32) bool) ([]RemovedStaticFdb, error) {
	asked := map[uint32]bool{}
	isGone := func(oif uint32) bool {
		g, ok := asked[oif]
		if !ok {
			g = gone(oif)
			asked[oif] = g
		}
		return g
	}
	if known, ok := m.staticFdbOifsCopy(); ok && !slices.ContainsFunc(known, isGone) {
		return nil, nil
	}
	byOif, notes, err := m.staticFdbByOif()
	if err != nil {
		return nil, err
	}
	dead := map[uint32]bool{}
	for oif := range byOif {
		if isGone(oif) {
			dead[oif] = true
		}
	}
	if len(dead) == 0 {
		return nil, nil
	}
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	var (
		removed []RemovedStaticFdb
		errs    []error
	)
	for oif := range dead {
		failed := false
		for _, k := range byOif[oif] {
			r, ok, err := m.deleteStaticFdbLocked(k, dead)
			if err != nil {
				failed = true
				errs = append(errs, fmt.Errorf("delete static fdb bd=%d mac=%s: %w", k.BdId, net.HardwareAddr(k.Mac[:]), err))
			}
			if ok {
				removed = append(removed, r)
			}
		}
		// A failed delete keeps the oif, so the next call retries it, and
		// so does an entry written since the walk, which it did not see.
		if !failed && m.staticFdbNotes == notes {
			delete(m.staticFdbOifs, oif)
		}
	}
	return removed, errors.Join(errs...)
}

// staticFdbOifsCopy returns the oifs of the index, and false before the
// first walk.
func (m *MapOperations) staticFdbOifsCopy() ([]uint32, bool) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	if m.staticFdbOifs == nil {
		return nil, false
	}
	return slices.Collect(maps.Keys(m.staticFdbOifs)), true
}

// staticFdbByOif walks the FDB for the local static entries the RPC owns
// or nobody does, by oif, and makes their oifs the index
// MayHaveStaticFdbOif reads. notes is the count of entries noted in the
// index at the walk.
func (m *MapOperations) staticFdbByOif() (byOif map[uint32][]FdbKey, notes uint64, err error) {
	m.controlLifecycle.Lock()
	defer m.controlLifecycle.Unlock()
	var (
		key   FdbKey
		entry FdbEntry
	)
	byOif = map[uint32][]FdbKey{}
	iter := m.objs.FdbMap.Iterate()
	for iter.Next(&key, &entry) {
		if !isLocalStatic(&entry) {
			continue
		}
		if tag, owned, err := m.fdbOwners.Lookup(&key); err == nil && owned && tag != OwnerRPC {
			continue
		}
		byOif[entry.Oif] = append(byOif[entry.Oif], key)
	}
	if err := iter.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate fdb map: %w", err)
	}
	oifs := make(map[uint32]struct{}, len(byOif))
	for oif := range byOif {
		oifs[oif] = struct{}{}
	}
	m.staticFdbOifs = oifs
	return byOif, m.staticFdbNotes, nil
}

// deleteStaticFdbLocked removes the entry k if it is still a local static
// entry on an oif of dead and no owner other than the RPC holds it. The
// caller holds controlLifecycle.
func (m *MapOperations) deleteStaticFdbLocked(k FdbKey, dead map[uint32]bool) (RemovedStaticFdb, bool, error) {
	tag, owned, err := m.fdbOwners.Lookup(&k)
	if err != nil || owned && tag != OwnerRPC {
		return RemovedStaticFdb{}, false, err
	}
	var current FdbEntry
	if err := m.objs.FdbMap.Lookup(&k, &current); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return RemovedStaticFdb{}, false, nil
		}
		return RemovedStaticFdb{}, false, err
	}
	if !isLocalStatic(&current) || !dead[current.Oif] {
		return RemovedStaticFdb{}, false, nil
	}
	if err := deleteControlEntry[FdbKey, FdbEntry](m.objs.FdbMap, m.fdbOwners, &k, OwnerRPC, false); err != nil {
		return RemovedStaticFdb{}, false, err
	}
	return RemovedStaticFdb{
		BDID: k.BdId,
		MAC:  net.HardwareAddr(append([]byte(nil), k.Mac[:]...)),
		Oif:  current.Oif,
	}, true, nil
}
