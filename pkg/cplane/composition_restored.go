package cplane

import (
	"errors"
	"maps"
	"net"
	"slices"
	"sort"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Restored EVPN entries are the FDB entries and bridge-domain peers an
// earlier run of the daemon left under a plugin's owner, in the bridge
// domains its input policy still delegates. Under graceful restart they
// stay in the maps when the plugin starts (holdRestoredEVPN) and keep
// forwarding while BGP delivers the routes again. A declaration takes over
// the ones it names: a MAC by its key, once it has written it, and a peer by
// its bridge domain, segment list and flooding, at the index it has. A
// declaration removes none of the others. They go once the restart is decided: at the first declaration of
// a replay begun after the decision, and at the latest once the hold after
// the decision is over (PluginOps.sweepRestoredEVPN). A flush removes them with
// the rest; the cleanup of a lost input with on_input_loss keep
// (flushNotLeft) keeps them, and those a declaration took over meanwhile.

// restoredEVPN is the restored EVPN entries of one owner no declaration
// has taken over. Guarded by compositionMaps.mu.
type restoredEVPN struct {
	fdb   map[bpf.FdbKey]struct{}
	peers map[bpf.BdPeerKey]struct{}
	// leftFdb and leftPeers are all the entries the earlier run left that no
	// declaration removed, taken over or not (giveBackLeft).
	leftFdb   map[bpf.FdbKey]struct{}
	leftPeers map[bpf.BdPeerKey]struct{}
}

func (r *restoredEVPN) holdsFdb(k bpf.FdbKey) bool {
	if r == nil {
		return false
	}
	_, ok := r.fdb[k]
	return ok
}

// handOverFdb takes the MAC a declaration has written out of the restored
// entries.
func (r *restoredEVPN) handOverFdb(bd uint16, mac net.HardwareAddr) {
	if r == nil {
		return
	}
	var b [6]byte
	copy(b[:], mac)
	delete(r.fdb, bpf.FdbKey{BdId: bd, Mac: b})
}

// removedFdb and removedPeer forget an entry that left the maps: written
// again, it is this run's.
func (r *restoredEVPN) removedFdb(k bpf.FdbKey) {
	if r != nil {
		delete(r.fdb, k)
		delete(r.leftFdb, k)
	}
}

func (r *restoredEVPN) removedPeer(k bpf.BdPeerKey) {
	if r != nil {
		delete(r.peers, k)
		delete(r.leftPeers, k)
	}
}

// forgetGoneFdb is removedFdb for the MACs the declaration (macWant) does
// not name and owner no longer holds in fdbs: a move to another peer whose
// write failed took them out of the maps.
func (r *restoredEVPN) forgetGoneFdb(owner bpf.OwnerTag, fdbs map[bpf.FdbKey]bpf.OwnerTag, macWant map[bpf.FdbKey]string) {
	if r == nil {
		return
	}
	for k := range r.leftFdb {
		if _, named := macWant[k]; !named && fdbs[k] != owner {
			r.removedFdb(k)
		}
	}
}

func (r *restoredEVPN) holdsPeer(k bpf.BdPeerKey) bool {
	if r == nil {
		return false
	}
	_, ok := r.peers[k]
	return ok
}

// fdbPointsAt reports whether a restored FDB entry no declaration took over
// points at the peer pk in entries, the FDB as it is now.
func (r *restoredEVPN) fdbPointsAt(pk bpf.BdPeerKey, entries map[bpf.FdbKey]*bpf.FdbEntry) bool {
	return r.fdbPointsAtBeside(pk, entries, nil, "")
}

// fdbPointsAtBeside is fdbPointsAt without the entries the declaration
// names at the peer of identity key (macWant): rewriting that peer in place
// carries those where the declaration wants them.
func (r *restoredEVPN) fdbPointsAtBeside(pk bpf.BdPeerKey, entries map[bpf.FdbKey]*bpf.FdbEntry, macWant map[bpf.FdbKey]string, key string) bool {
	if r == nil {
		return false
	}
	for k := range r.fdb {
		if at, named := macWant[k]; named && at == key {
			continue
		}
		if e := entries[k]; e != nil && e.IsRemote != 0 && k.BdId == pk.BdId && e.PeerIndex == pk.Index {
			return true
		}
	}
	return false
}

// holdRestoredEVPN is the flush of a plugin's first start under graceful
// restart: it removes the owner's MUP uplinks and its EVPN entries outside
// the bridge domains inScope names, and keeps the EVPN entries inside them
// as restored. Nothing of this run is declared yet, so the owner's peer
// identities start empty.
func (s *compositionMaps) holdRestoredEVPN(owner bpf.OwnerTag, inScope func(bd uint16) bool) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.restored, owner)
	delete(s.flushOwesReplay, owner)
	delete(s.peers, owner)
	// An uplink that cannot be removed does not hold back the EVPN entries,
	// as in flush.
	uplinkErr := s.applyUplinks(owner, nil, false)
	if s.maps == nil {
		return uplinkErr
	}
	fdbs, err := s.maps.ListFdbOwners()
	if err != nil {
		return errors.Join(uplinkErr, err)
	}
	peers, err := s.maps.ListBdPeerOwners()
	if err != nil {
		return errors.Join(uplinkErr, err)
	}
	rs := &restoredEVPN{fdb: map[bpf.FdbKey]struct{}{}, peers: map[bpf.BdPeerKey]struct{}{}}
	for k, o := range fdbs {
		if o == owner && inScope(k.BdId) {
			rs.fdb[k] = struct{}{}
		}
	}
	for k, o := range peers {
		if o == owner && inScope(k.BdId) {
			rs.peers[k] = struct{}{}
		}
	}
	if len(rs.fdb)+len(rs.peers) > 0 {
		rs.leftFdb, rs.leftPeers = maps.Clone(rs.fdb), maps.Clone(rs.peers)
		s.restored[owner] = rs
	}
	// What is left outside the restored entries is out of scope.
	if err := s.applyEVPN(owner, nil, true); err != nil {
		return errors.Join(uplinkErr, err)
	}
	if countOwner(fdbs, owner) > len(rs.fdb) && s.fdbRemoved != nil {
		s.fdbRemoved()
	}
	return uplinkErr
}

// giveBackLeft makes the entries an earlier run left under owner restored
// again where a declaration took them over and the owner still holds them.
// Their peers lose the identities the declaration gave them, and the next
// one that names a peer finds it as after the restart (claimRestored). The
// caller holds s.mu.
func (s *compositionMaps) giveBackLeft(owner bpf.OwnerTag) error {
	rs := s.restored[owner]
	if rs == nil || s.maps == nil {
		return nil
	}
	fdbs, err := s.maps.ListFdbOwners()
	if err != nil {
		return err
	}
	peers, err := s.maps.ListBdPeerOwners()
	if err != nil {
		return err
	}
	for k := range rs.leftFdb {
		if fdbs[k] == owner {
			rs.fdb[k] = struct{}{}
		}
	}
	for k := range rs.leftPeers {
		if peers[k] == owner {
			rs.peers[k] = struct{}{}
		}
	}
	for key, pk := range s.peers[owner] {
		if rs.holdsPeer(pk) {
			delete(s.peers[owner], key)
		}
	}
	return nil
}

// holdsRestoredEVPN reports whether owner has restored EVPN entries no
// declaration has taken over.
func (s *compositionMaps) holdsRestoredEVPN(owner bpf.OwnerTag) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restored[owner] != nil
}

// claimRestored hands the restored peers the declaration names to it: for
// each of its peers without an identity yet the restored peer that forwards
// the same way, whose index the peer is then written at. A restored MAC is
// handed over when the declaration has written it (writeDesiredEVPN): one
// it names but cannot write still points where the earlier run left it, and
// goes with the other restored entries. The caller holds s.mu.
func (s *compositionMaps) claimRestored(rs *restoredEVPN, want map[string]peerDesired, current map[string]bpf.BdPeerKey) error {
	var unheld []string
	for key := range want {
		if _, held := current[key]; !held {
			unheld = append(unheld, key)
		}
	}
	if len(unheld) == 0 || len(rs.peers) == 0 {
		return nil
	}
	entries, err := s.maps.ListBdPeers()
	if err != nil {
		return err
	}
	remotes, err := s.maps.ListBdPeerRemotes()
	if err != nil {
		return err
	}
	slots := make([]bpf.BdPeerKey, 0, len(rs.peers))
	for k := range rs.peers {
		slots = append(slots, k)
	}
	sort.Slice(slots, func(i, j int) bool {
		if slots[i].BdId != slots[j].BdId {
			return slots[i].BdId < slots[j].BdId
		}
		return slots[i].Index < slots[j].Index
	})
	sort.Strings(unheld)
	for _, key := range unheld {
		p := want[key]
		for _, slot := range slots {
			if !rs.holdsPeer(slot) || !restoredPeerMatches(p, slot, entries[slot], remotes[slot]) {
				continue
			}
			current[key] = slot
			delete(rs.peers, slot)
			break
		}
	}
	return nil
}

// restoredPeerMatches reports whether the restored peer at slot forwards as
// the declared peer p does: same bridge domain, segment list and flooding,
// at an index of the range p is allocated from. The remote source is part
// of a peer's identity but is only in the maps for a peer that had MACs
// (its reverse entries); a restored peer without one matches any.
func restoredPeerMatches(p peerDesired, slot bpf.BdPeerKey, e *bpf.HeadendEntry, remotes [][bpf.IPv6AddrLen]byte) bool {
	if e == nil || slot.BdId != p.bd || !bpf.PeerRangeFor(&p.entry).Contains(slot.Index) {
		return false
	}
	if e.NumSegments != p.entry.NumSegments || e.Segments != p.entry.Segments || (e.Flags^p.entry.Flags)&bpf.HeadendFlagFloodExclude != 0 {
		return false
	}
	return len(remotes) == 0 || slices.Contains(remotes, p.remote)
}

// sweepRestoredEVPN removes the restored entries of owner no declaration
// took over: the FDB entries, then the peers. It runs after the declaration
// it follows was written, so an FDB entry of the owner that still points at
// such a peer is a MAC whose write at its declared peer failed: it goes
// with the peer, whose index may be what that write waits for, and the
// retry of the declaration writes it. It reports whether restored entries
// are left, and the failures. A restored FDB entry a declaration names but
// has not written is among them: it points where the earlier run left it,
// which is not where the declaration says.
func (s *compositionMaps) sweepRestoredEVPN(owner bpf.OwnerTag) (bool, error) {
	if s == nil {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rs := s.restored[owner]
	if rs == nil {
		return false, nil
	}
	var errs []error
	removed := 0
	for k := range rs.fdb {
		err := s.maps.DeleteFdbOwned(k.BdId, net.HardwareAddr(k.Mac[:]), owner)
		if err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			errs = append(errs, err)
			continue
		}
		if err == nil {
			removed++
		}
		rs.removedFdb(k)
	}
	// A restored FDB entry that cannot be removed keeps only the peer it
	// points at (sweepRestoredPeers), not every restored peer.
	if len(rs.peers) > 0 {
		n, peerErrs := s.sweepRestoredPeers(owner, rs)
		removed += n
		errs = append(errs, peerErrs...)
	}
	if removed > 0 && s.fdbRemoved != nil {
		s.fdbRemoved()
	}
	if len(rs.fdb)+len(rs.peers) == 0 {
		delete(s.restored, owner)
	}
	return s.restored[owner] != nil, errors.Join(errs...)
}

// sweepRestoredPeers removes the restored peers of owner, each after the
// owner's FDB entries that still point at it, and returns how many FDB
// entries it removed. The caller holds s.mu.
func (s *compositionMaps) sweepRestoredPeers(owner bpf.OwnerTag, rs *restoredEVPN) (int, []error) {
	pointing, err := s.ownerFdbByPeer(owner)
	if err != nil {
		return 0, []error{err}
	}
	var errs []error
	removed := 0
	for k := range rs.peers {
		n, err := s.deleteFdbKeys(owner, pointing[k], rs)
		removed += n
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := s.maps.DeleteBdPeerOwned(k.BdId, k.Index, owner); err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			errs = append(errs, err)
			continue
		}
		rs.removedPeer(k)
	}
	return removed, errs
}

// deleteFdbKeys removes the owner's FDB entries at keys and returns how
// many it removed. The caller holds s.mu.
func (s *compositionMaps) deleteFdbKeys(owner bpf.OwnerTag, keys []bpf.FdbKey, rs *restoredEVPN) (int, error) {
	var errs []error
	removed := 0
	for _, k := range keys {
		err := s.maps.DeleteFdbOwned(k.BdId, net.HardwareAddr(k.Mac[:]), owner)
		switch {
		case err == nil:
			rs.removedFdb(k)
			removed++
		case !errors.Is(err, bpf.ErrEntryOwnerMismatch):
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}

// ownerFdbByPeer is the owner's remote FDB entries by the peer each points
// at. The caller holds s.mu.
func (s *compositionMaps) ownerFdbByPeer(owner bpf.OwnerTag) (map[bpf.BdPeerKey][]bpf.FdbKey, error) {
	owners, err := s.maps.ListFdbOwners()
	if err != nil {
		return nil, err
	}
	entries, err := s.maps.ListFdb()
	if err != nil {
		return nil, err
	}
	pointing := map[bpf.BdPeerKey][]bpf.FdbKey{}
	for k, o := range owners {
		if e := entries[k]; o == owner && e != nil && e.IsRemote != 0 {
			pk := bpf.BdPeerKey{BdId: k.BdId, Index: e.PeerIndex}
			pointing[pk] = append(pointing[pk], k)
		}
	}
	return pointing, nil
}

// dropUpdatesUnderRestored takes out of updates (a declared peer by the
// peer it replaces in place) the ones whose peer restored FDB entries no
// declaration took over still point at: written in place, the new segment
// list would carry their traffic too. The entries the declaration names at
// that very peer do not count. Such a peer is left as it is, and the
// declared one gets an index of its own. The caller holds s.mu.
func (s *compositionMaps) dropUpdatesUnderRestored(rs *restoredEVPN, updates map[string]string, current map[string]bpf.BdPeerKey, macWant map[bpf.FdbKey]string) error {
	if rs == nil || len(rs.fdb) == 0 || len(updates) == 0 {
		return nil
	}
	entries, err := s.maps.ListFdb()
	if err != nil {
		return err
	}
	for key, oldKey := range updates {
		if rs.fdbPointsAtBeside(current[oldKey], entries, macWant, key) {
			delete(updates, key)
		}
	}
	return nil
}
