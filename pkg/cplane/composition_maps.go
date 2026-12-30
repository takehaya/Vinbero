package cplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"go.uber.org/zap"
)

// ForwardingMapOps is the host's owned service surface, never imported by guests.
type ForwardingMapOps interface {
	CreateMupUplinkV4Owned(uint32, string, uint32, uint8, *bpf.HeadendEntry, bpf.OwnerTag) error
	DeleteMupUplinkV4Owned(uint32, string, uint32, uint8, bpf.OwnerTag) error
	DeleteMupUplinkV6Owned(uint32, string, uint32, uint8, bpf.OwnerTag) error
	ListMupUplinkV4() (map[bpf.MupUplinkV4Key]bpf.HeadendEntry, error)
	ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error)
	ListMupUplinkV6Owners() (map[bpf.MupUplinkV6Key]bpf.OwnerTag, error)
	CreateFdbOwned(uint16, net.HardwareAddr, *bpf.FdbEntry, bpf.OwnerTag) error
	DeleteFdbOwned(uint16, net.HardwareAddr, bpf.OwnerTag) error
	ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error)
	GetFdb(uint16, net.HardwareAddr) (*bpf.FdbEntry, error)
	CreateBdPeerOwned(uint16, uint16, *bpf.HeadendEntry, [bpf.ESILen]byte, [16]byte, bool, bpf.OwnerTag) error
	CreateBdPeerAtFreeIndexOwned(uint16, *bpf.HeadendEntry, [bpf.ESILen]byte, [16]byte, bool, bpf.OwnerTag) (uint16, error)
	DeleteBdPeerOwned(uint16, uint16, bpf.OwnerTag) (bool, error)
	ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error)
	ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error)
	ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error)
	ListBdPeerRemotes() (map[bpf.BdPeerKey][][bpf.IPv6AddrLen]byte, error)
	GetHeadendV4Owner(string) (bpf.OwnerTag, bool, error)
	GetHeadendV6Owner(string) (bpf.OwnerTag, bool, error)
}
type uplinkDesired struct {
	instance uint32
	endpoint string
	teid     uint32
	bits     uint8
	entry    bpf.HeadendEntry
}

func (u uplinkDesired) key() string {
	return fmt.Sprintf("%d/%s/%08x/%d", u.instance, u.endpoint, u.teid, u.bits)
}

type peerDesired struct {
	bd     uint16
	entry  bpf.HeadendEntry
	remote [16]byte
	macs   []net.HardwareAddr
}

func (p peerDesired) key() string {
	return fmt.Sprintf("%d/%d/%x/%x", p.bd, p.entry.NumSegments, p.entry.Segments, p.remote)
}

type compositionMaps struct {
	mu      sync.Mutex
	maps    ForwardingMapOps
	headend *headend.Reconciler
	// Only gate dependencies need host memory; owned map inventory survives
	// restart. Keyed by owner, then gateKey.
	gates map[bpf.OwnerTag]map[gateKey]bool
	peers map[bpf.OwnerTag]map[string]bpf.BdPeerKey
	// restored is the EVPN entries an earlier run of the daemon left that
	// no declaration has taken over yet (composition_restored.go).
	restored map[bpf.OwnerTag]*restoredEVPN
	// fdbRemoved is called after restored FDB entries were removed without
	// a declaration that wrote them: by the sweep of restored entries (with
	// mu held), by a flush, or as out of scope at a restore
	// (ManagerConfig.EVPNEntriesRemoved). May be nil.
	fdbRemoved func()
	// flushOwesReplay holds the owners whose flush took restored FDB
	// entries along and has not removed the EVPN entries yet: fdbRemoved
	// is called when it has.
	flushOwesReplay map[bpf.OwnerTag]struct{}
}

func restoreCompositionMaps(maps ForwardingMapOps, h *headend.Reconciler, logger *zap.Logger) (*compositionMaps, error) {
	s := &compositionMaps{maps: maps, headend: h, gates: map[bpf.OwnerTag]map[gateKey]bool{}, peers: map[bpf.OwnerTag]map[string]bpf.BdPeerKey{}, restored: map[bpf.OwnerTag]*restoredEVPN{}}
	if maps == nil {
		return s, nil
	}
	// One warning per gate, even if several owners or TEIDs share it.
	conflicts := make(map[bpf.HeadendID]struct{})
	defer logGateConflicts(logger, conflicts)
	v4, err := maps.ListMupUplinkV4Owners()
	if err != nil {
		return nil, err
	}
	for k, o := range v4 {
		if strings.HasPrefix(string(o), "plugin:") {
			if err := s.holdGate(o, ownedUplink(k).gate(), conflicts); err != nil {
				return nil, err
			}
		}
	}
	v6, err := maps.ListMupUplinkV6Owners()
	if err != nil {
		return nil, err
	}
	for k, o := range v6 {
		if strings.HasPrefix(string(o), "plugin:") {
			g := gateKey{vrf: mupGateVRF(binary.BigEndian.Uint32(k.Instance[:])), endpoint: netip.AddrFrom16(k.Endpoint).String()}
			if err := s.holdGate(o, g, conflicts); err != nil {
				return nil, err
			}
		}
	}
	if err := h.PruneUnreferencedMUPGates(); err != nil {
		return nil, err
	}
	return s, nil
}

func logGateConflicts(logger *zap.Logger, conflicts map[bpf.HeadendID]struct{}) {
	const limit = 32
	n := 0
	for id := range conflicts {
		if n == limit {
			logger.Warn("more plugin MUP gates could not be restored", zap.Int("omitted", len(conflicts)-n))
			break
		}
		logger.Warn("could not restore plugin MUP gate because the headend prefix is in use",
			zap.Uint32("vrf", id.VRF), zap.String("prefix", id.Prefix))
		n++
	}
}

// gateKey is one endpoint gate an owner depends on: the endpoint in the VRF
// of the uplinks it fronts.
type gateKey struct {
	vrf      uint32
	endpoint string
}

// mupGateVRF is the VRF of the gate in front of uplinks of instance: the
// uplinks' own VRF, where the GTP-U they serve is looked up.
func mupGateVRF(instance uint32) uint32 { return instance }

// gate is the gate in front of the uplink.
func (u uplinkDesired) gate() gateKey {
	return gateKey{vrf: mupGateVRF(u.instance), endpoint: u.endpoint}
}

func gateEntry(endpoint string) (headend.Family, string, uint8, error) {
	addr, err := netip.ParseAddr(endpoint)
	if err != nil {
		return 0, "", 0, err
	}
	af, mode := headend.AFv4, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)
	if addr.Is6() {
		af = headend.AFv6
		mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID)
	}
	return af, netip.PrefixFrom(addr, addr.BitLen()).String(), mode, nil
}

func (s *compositionMaps) holdGate(owner bpf.OwnerTag, g gateKey, conflicts map[bpf.HeadendID]struct{}) error {
	recovering := conflicts != nil
	if recovering && s.gates[owner][g] {
		return nil
	}
	af, prefix, mode, err := gateEntry(g.endpoint)
	if err != nil {
		return err
	}
	if recovering {
		// A pinned uplink still needs its gate. Keep its reference even
		// when the operator must clear the prefix through the RPC first.
		err = s.headend.KeepGateReferences(af, g.vrf, prefix, mode, owner, 1)
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			conflicts[bpf.HeadendID{VRF: g.vrf, Prefix: prefix}] = struct{}{}
			err = nil
		}
	} else {
		err = s.headend.SetGateReferences(af, g.vrf, prefix, mode, owner, 1)
	}
	if err != nil {
		return err
	}
	if s.gates[owner] == nil {
		s.gates[owner] = map[gateKey]bool{}
	}
	s.gates[owner][g] = true
	return nil
}
func (s *compositionMaps) releaseGates(owner bpf.OwnerTag, keep map[gateKey]bool) error {
	var errs []error
	for g := range s.gates[owner] {
		if keep[g] {
			continue
		}
		af, prefix, mode, err := gateEntry(g.endpoint)
		if err != nil {
			delete(s.gates[owner], g)
			continue
		}
		if err := s.headend.SetGateReferences(af, g.vrf, prefix, mode, owner, 0); err != nil {
			errs = append(errs, err)
		} else {
			delete(s.gates[owner], g)
		}
	}
	return errors.Join(errs...)
}
func ownedUplink(k bpf.MupUplinkV4Key) uplinkDesired {
	return uplinkDesired{instance: binary.BigEndian.Uint32(k.Instance[:]), endpoint: netip.AddrFrom4(k.Endpoint).String(), teid: binary.BigEndian.Uint32(k.Teid[:]), bits: uint8(k.Prefixlen - 64)}
}
func (s *compositionMaps) pruneUplinks(owner bpf.OwnerTag, want map[string]uplinkDesired) (map[gateKey]bool, error) {
	existing, err := s.maps.ListMupUplinkV4Owners()
	if err != nil {
		return nil, err
	}
	return s.pruneListedUplinks(owner, want, existing)
}

func (s *compositionMaps) pruneListedUplinks(owner bpf.OwnerTag, want map[string]uplinkDesired, existing map[bpf.MupUplinkV4Key]bpf.OwnerTag) (map[gateKey]bool, error) {
	keepGates := map[gateKey]bool{}
	var errs []error
	for k, o := range existing {
		if o != owner {
			continue
		}
		u := ownedUplink(k)
		if _, keep := want[u.key()]; keep {
			keepGates[u.gate()] = true
			continue
		}
		if err := s.maps.DeleteMupUplinkV4Owned(u.instance, u.endpoint, u.teid, u.bits, owner); err != nil {
			errs = append(errs, err)
			keepGates[u.gate()] = true
		}
	}
	// The initial output profile is GTP4. Old GTP6 ownership is still cleaned.
	v6, err := s.maps.ListMupUplinkV6Owners()
	if err != nil {
		return nil, errors.Join(append(errs, err)...)
	}
	for k, o := range v6 {
		if o != owner {
			continue
		}
		ep := netip.AddrFrom16(k.Endpoint).String()
		instance := binary.BigEndian.Uint32(k.Instance[:])
		if err := s.maps.DeleteMupUplinkV6Owned(instance, ep, binary.BigEndian.Uint32(k.Teid[:]), uint8(k.Prefixlen-160), owner); err != nil {
			errs = append(errs, err)
			keepGates[gateKey{vrf: mupGateVRF(instance), endpoint: ep}] = true
		}
	}
	if err := s.releaseGates(owner, keepGates); err != nil {
		errs = append(errs, err)
	}
	return keepGates, errors.Join(errs...)
}

func (s *compositionMaps) applyUplinks(owner bpf.OwnerTag, desired []uplinkDesired, write bool) error {
	if s.maps == nil {
		if len(desired) > 0 {
			return fmt.Errorf("MUP maps unavailable")
		}
		return nil
	}
	want := map[string]uplinkDesired{}
	for _, u := range desired {
		if old, dup := want[u.key()]; dup && old.entry != u.entry {
			return fmt.Errorf("ambiguous MUP forwarding key")
		}
		want[u.key()] = u
	}
	used, err := s.pruneUplinks(owner, want)
	if err != nil || !write {
		return err
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// Acquire each gate once, before the first uplink behind it.
	var errs []error
	held := map[gateKey]bool{}
	for _, key := range keys {
		u := want[key]
		g := u.gate()
		var err error
		if _, tried := held[g]; !tried {
			err = s.holdGate(owner, g, nil)
			held[g] = err == nil
		}
		if held[g] {
			err = s.maps.CreateMupUplinkV4Owned(u.instance, u.endpoint, u.teid, u.bits, &u.entry, owner)
			if err == nil {
				used[g] = true
			}
		}
		if err != nil {
			errs = append(errs, err)
			// The owner hash can fill before the trie.
			if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.E2BIG) {
				break
			}
		}
	}
	if len(errs) > 0 {
		// A failed update still needs the gate of the existing uplink.
		errs = append(errs, s.releaseGates(owner, used))
	}
	return errors.Join(errs...)
}

// Reuse a known slot only when the owner's BD has one old and one desired
// peer, and only its segment list changes. MAC-free peers prune to release
// reverse references left by withdrawn MACs; more complex changes also prune.
func (s *compositionMaps) evpnSegmentUpdates(owner bpf.OwnerTag, current map[string]bpf.BdPeerKey, want map[string]peerDesired, owners map[bpf.BdPeerKey]bpf.OwnerTag) (map[string]string, error) {
	if len(current) == 0 || len(want) == 0 {
		return nil, nil
	}
	if !hasUnheldDesired(current, want) {
		return nil, nil
	}
	counts := countBdPeers(current, want, owners, owner)
	updates := map[string]string{}
	var entries map[bpf.BdPeerKey]*bpf.HeadendEntry
	for key, p := range want {
		_, held := current[key]
		if !segmentSlotReusable(p, held, counts.known[p.bd], counts.owned[p.bd], counts.desired[p.bd]) {
			continue
		}
		oldKey := counts.known[p.bd][0]
		slot := current[oldKey]
		if owners[slot] != owner {
			continue
		}
		if entries == nil {
			var err error
			entries, err = s.maps.ListBdPeers()
			if err != nil {
				return nil, err
			}
		}
		if segmentOnlyUpdate(p, oldKey, entries[slot]) {
			updates[key] = oldKey
		}
	}
	return updates, nil
}

// hasUnheldDesired reports whether any desired key is absent from the live
// identity map.
func hasUnheldDesired(current map[string]bpf.BdPeerKey, want map[string]peerDesired) bool {
	for key := range want {
		if _, held := current[key]; !held {
			return true
		}
	}
	return false
}

type bdPeerCounts struct {
	known   map[uint16][]string
	owned   map[uint16]int
	desired map[uint16]int
}

// countBdPeers tallies, per BD, the live identity keys, the slots this owner
// holds, and the desired peers.
func countBdPeers(current map[string]bpf.BdPeerKey, want map[string]peerDesired, owners map[bpf.BdPeerKey]bpf.OwnerTag, owner bpf.OwnerTag) bdPeerCounts {
	counts := bdPeerCounts{known: map[uint16][]string{}, owned: map[uint16]int{}, desired: map[uint16]int{}}
	for key, slot := range current {
		counts.known[slot.BdId] = append(counts.known[slot.BdId], key)
	}
	for slot, tag := range owners {
		if tag == owner {
			counts.owned[slot.BdId]++
		}
	}
	for _, p := range want {
		counts.desired[p.bd]++
	}
	return counts
}

// segmentSlotReusable reports whether the desired peer carries MACs, has no
// live identity yet, and is the only peer of its BD for both the owner and the
// desired set.
func segmentSlotReusable(p peerDesired, held bool, known []string, owned, desired int) bool {
	return len(p.macs) > 0 && !held && len(known) == 1 && owned == 1 && desired == 1
}

// segmentOnlyUpdate reports whether old is the live entry behind oldKey and the
// desired peer differs from it only in its segment list.
func segmentOnlyUpdate(p peerDesired, oldKey string, old *bpf.HeadendEntry) bool {
	if old == nil {
		return false
	}
	previous := p
	previous.entry = *old
	if previous.key() != oldKey {
		return false
	}
	updated := *old
	updated.NumSegments, updated.Segments, updated.DstAddr = p.entry.NumSegments, p.entry.Segments, p.entry.DstAddr
	return updated == p.entry
}

func collectDesiredEVPN(desired []peerDesired) (map[string]peerDesired, map[bpf.FdbKey]string, error) {
	want := map[string]peerDesired{}
	macWant := map[bpf.FdbKey]string{}
	for _, p := range desired {
		key := p.key()
		if old, ok := want[key]; ok {
			if old.entry.SrcAddr != p.entry.SrcAddr {
				return nil, nil, fmt.Errorf("ambiguous EVPN peer source")
			}
			if p.entry.Flags&bpf.HeadendFlagFloodExclude == 0 {
				old.entry.Flags &^= bpf.HeadendFlagFloodExclude
			}
			old.macs = append(old.macs, p.macs...)
			want[key] = old
		} else {
			want[key] = p
		}
		for _, mac := range p.macs {
			var b [6]byte
			copy(b[:], mac)
			fk := bpf.FdbKey{BdId: p.bd, Mac: b}
			if previous, ok := macWant[fk]; ok && previous != key {
				return nil, nil, fmt.Errorf("ambiguous EVPN MAC")
			}
			macWant[fk] = key
		}
	}
	return want, macWant, nil
}

// stalePeerMacs is the owner's FDB entries that go with its stale peers:
// by the peer each points at, and per BD the ones whose entry is gone (an
// owner record left without its entry). The declaration keeps none of
// them where they are; the ones it names are written again at their own
// peer, so one an earlier run left stays so (restoredEVPN.leftFdb).
type stalePeerMacs struct {
	byPeer  map[bpf.BdPeerKey][]bpf.FdbKey
	orphans map[uint16][]bpf.FdbKey
}

// indexStalePeerMacs finds the FDB entries of stalePeerMacs in one walk of
// fdbs, the FDB's owners. entries is the FDB as it is now; removed is the
// entries the prune has just removed, which are not removed again. With
// goOn (the declaration names no EVPN entry) there are no orphans: the
// first pass of the prune has tried them already, and as they point at no
// peer, their failure keeps none (pruneStaleEVPN).
func indexStalePeerMacs(
	owner bpf.OwnerTag,
	stale []bpf.BdPeerKey,
	fdbs map[bpf.FdbKey]bpf.OwnerTag,
	entries map[bpf.FdbKey]*bpf.FdbEntry,
	removed map[bpf.FdbKey]bool,
	rs *restoredEVPN,
	goOn bool,
) stalePeerMacs {
	idx := stalePeerMacs{byPeer: map[bpf.BdPeerKey][]bpf.FdbKey{}, orphans: map[uint16][]bpf.FdbKey{}}
	stalePeer := make(map[bpf.BdPeerKey]bool, len(stale))
	staleBD := map[uint16]bool{}
	for _, pk := range stale {
		stalePeer[pk], staleBD[pk.BdId] = true, true
	}
	for fk, fo := range fdbs {
		if fo != owner || !staleBD[fk.BdId] || removed[fk] || rs.holdsFdb(fk) {
			continue
		}
		e := entries[fk]
		if e == nil {
			if !goOn {
				idx.orphans[fk.BdId] = append(idx.orphans[fk.BdId], fk)
			}
			continue
		}
		if pk := (bpf.BdPeerKey{BdId: fk.BdId, Index: e.PeerIndex}); e.IsRemote != 0 && stalePeer[pk] {
			idx.byPeer[pk] = append(idx.byPeer[pk], fk)
		}
	}
	return idx
}

// deletePeerMacs removes the FDB entries of idx that go with the stale
// peer pk: the ones that point at it and, the first time its BD comes,
// the BD's orphans.
func (s *compositionMaps) deletePeerMacs(owner bpf.OwnerTag, pk bpf.BdPeerKey, idx stalePeerMacs) error {
	keys := slices.Concat(idx.byPeer[pk], idx.orphans[pk.BdId])
	var errs []error
	for _, fk := range keys {
		if err := s.maps.DeleteFdbOwned(fk.BdId, net.HardwareAddr(fk.Mac[:]), owner); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		delete(idx.orphans, pk.BdId)
	}
	return errors.Join(errs...)
}

// pruneStaleEVPN removes the owner's FDB entries the declaration does not
// name, then its peers the declaration does not keep, each with the FDB
// entries that point at it. The restored entries no declaration took over
// (rs) stay. With goOn (a declaration that names no EVPN entry, as in a
// flush), nothing is written after the prune, so it removes all it can: an
// FDB entry that cannot be removed keeps only the peer it points at
// (pruneStalePeers). A declaration that names EVPN entries removes no peer
// once an FDB entry cannot be removed, and stops at the first stale peer
// that cannot be removed (those before it stay removed): removing a stale
// peer removes the MACs the declaration moves to another peer, and the
// declaration's peers and MACs are written only after a prune that
// succeeded.
func (s *compositionMaps) pruneStaleEVPN(
	owner bpf.OwnerTag,
	fdbs map[bpf.FdbKey]bpf.OwnerTag,
	peers map[bpf.BdPeerKey]bpf.OwnerTag,
	macWant map[bpf.FdbKey]string,
	keepPeers map[bpf.BdPeerKey]bool,
	current map[string]bpf.BdPeerKey,
	rs *restoredEVPN,
	goOn bool,
	entries map[bpf.FdbKey]*bpf.FdbEntry,
) error {
	removed, errs := s.pruneUnnamedFdb(owner, fdbs, macWant, rs)
	if len(errs) > 0 && !goOn {
		return errors.Join(errs...)
	}
	var stale []bpf.BdPeerKey
	for pk, o := range peers {
		if o == owner && !keepPeers[pk] && !rs.holdsPeer(pk) {
			stale = append(stale, pk)
		}
	}
	if len(stale) > 0 {
		errs = append(errs, s.pruneStalePeers(owner, stale, fdbs, removed, current, rs, goOn, entries))
	}
	return errors.Join(errs...)
}

// pruneUnnamedFdb removes the owner's FDB entries in fdbs the declaration
// (macWant) does not name, but the restored ones no declaration took over
// (rs). It returns the entries it removed and the failures.
func (s *compositionMaps) pruneUnnamedFdb(owner bpf.OwnerTag, fdbs map[bpf.FdbKey]bpf.OwnerTag, macWant map[bpf.FdbKey]string, rs *restoredEVPN) (map[bpf.FdbKey]bool, []error) {
	var errs []error
	removed := map[bpf.FdbKey]bool{}
	for fk, o := range fdbs {
		if o != owner || rs.holdsFdb(fk) {
			continue
		}
		if _, keep := macWant[fk]; keep {
			continue
		}
		if err := s.maps.DeleteFdbOwned(fk.BdId, net.HardwareAddr(fk.Mac[:]), owner); err != nil {
			errs = append(errs, err)
			continue
		}
		removed[fk] = true
		rs.removedFdb(fk)
	}
	rs.forgetGoneFdb(owner, fdbs, macWant)
	return removed, errs
}

// pruneStalePeers removes the owner's peers the declaration does not keep
// (stale), each with the FDB entries that point at it. removed is the FDB
// entries the prune has removed already. With goOn, a peer whose FDB
// entries or own removal fail stays and the others go on; without it, the
// first failure stops the prune (pruneStaleEVPN).
func (s *compositionMaps) pruneStalePeers(
	owner bpf.OwnerTag,
	stale []bpf.BdPeerKey,
	fdbs map[bpf.FdbKey]bpf.OwnerTag,
	removed map[bpf.FdbKey]bool,
	current map[string]bpf.BdPeerKey,
	rs *restoredEVPN,
	goOn bool,
	entries map[bpf.FdbKey]*bpf.FdbEntry,
) error {
	if entries == nil {
		var err error
		entries, err = s.maps.ListFdb()
		if err != nil {
			return err
		}
	}
	idx := indexStalePeerMacs(owner, stale, fdbs, entries, removed, rs, goOn)
	identities := map[bpf.BdPeerKey][]string{}
	for k, v := range current {
		identities[v] = append(identities[v], k)
	}
	var errs []error
	for _, pk := range stale {
		// The owner's other FDB entries that point at the peer go either
		// way: the declaration no longer names the peer for them.
		if err := s.deletePeerMacs(owner, pk, idx); err != nil {
			if errs = append(errs, err); !goOn {
				break
			}
			continue
		}
		if rs.fdbPointsAt(pk, entries) {
			// Restored FDB entries no declaration took over still forward
			// over it: it is restored again, and goes with them.
			rs.peers[pk] = struct{}{}
		} else {
			if _, err := s.maps.DeleteBdPeerOwned(pk.BdId, pk.Index, owner); err != nil {
				if errs = append(errs, err); !goOn {
					break
				}
				continue
			}
			rs.removedPeer(pk)
		}
		for _, k := range identities[pk] {
			delete(current, k)
		}
	}
	return errors.Join(errs...)
}

// writeDesiredEVPN writes the declared peers and their MACs. An entry that
// cannot be written (a MAC another owner holds, a full peer range) does not
// stop the others: each is independent, and the joined error makes the
// caller retry. fdbs is the FDB's owners from before the prune.
func (s *compositionMaps) writeDesiredEVPN(
	owner bpf.OwnerTag,
	want map[string]peerDesired,
	current map[string]bpf.BdPeerKey,
	updates map[string]string,
	fdbs map[bpf.FdbKey]bpf.OwnerTag,
	rs *restoredEVPN,
) error {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var errs []error
	for _, key := range keys {
		p := want[key]
		pk, err := s.writeDesiredPeer(owner, key, p, current, updates)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, s.writeDesiredMacs(owner, p, pk, fdbs, rs)...)
	}
	return errors.Join(errs...)
}

// writeDesiredMacs writes the MACs of the declared peer p at its slot pk.
// A MAC whose FDB entry the owner already holds with exactly that value is
// not written again: the write would change nothing. One that differs, was
// removed or is held by nobody yet is written, so an entry changed behind
// the owner's back is put right by the next apply, as before.
func (s *compositionMaps) writeDesiredMacs(owner bpf.OwnerTag, p peerDesired, pk bpf.BdPeerKey, fdbs map[bpf.FdbKey]bpf.OwnerTag, rs *restoredEVPN) []error {
	var errs []error
	for _, mac := range p.macs {
		entry := peerMACEntry(pk)
		if !s.fdbHolds(owner, p.bd, mac, &entry, fdbs) {
			if err := s.maps.CreateFdbOwned(p.bd, mac, &entry, owner); err != nil {
				errs = append(errs, fmt.Errorf("FDB entry bd %d %s: %w", p.bd, mac, err))
				continue
			}
		}
		rs.handOverFdb(p.bd, mac)
	}
	return errs
}

func peerMACEntry(pk bpf.BdPeerKey) bpf.FdbEntry {
	return bpf.FdbEntry{BdId: pk.BdId, PeerIndex: pk.Index, IsRemote: 1, IsStatic: 1}
}

// fdbHolds reports whether the FDB entry of mac in bd is owner's and is
// entry as CreateFdbOwned writes it for a plugin (static, never seen). The
// entry is read now: the prune may have removed it since fdbs was listed.
// A failed read answers false, so the entry is written and a real fault is
// reported by the write.
func (s *compositionMaps) fdbHolds(owner bpf.OwnerTag, bd uint16, mac net.HardwareAddr, entry *bpf.FdbEntry, fdbs map[bpf.FdbKey]bpf.OwnerTag) bool {
	var b [6]byte
	copy(b[:], mac)
	if fdbs[bpf.FdbKey{BdId: bd, Mac: b}] != owner {
		return false
	}
	got, err := s.maps.GetFdb(bd, mac)
	return err == nil && got != nil && *got == *entry
}

// writeDesiredPeer writes the declared peer p of identity key: at the index
// it holds, at the index of the peer it updates, or at a free one.
func (s *compositionMaps) writeDesiredPeer(
	owner bpf.OwnerTag,
	key string,
	p peerDesired,
	current map[string]bpf.BdPeerKey,
	updates map[string]string,
) (bpf.BdPeerKey, error) {
	pk, held := current[key]
	oldKey, updating := updates[key]
	if updating {
		pk, held = current[oldKey]
	}
	if !held {
		idx, err := s.maps.CreateBdPeerAtFreeIndexOwned(p.bd, &p.entry, [bpf.ESILen]byte{}, p.remote, len(p.macs) > 0, owner)
		if err != nil {
			return bpf.BdPeerKey{}, err
		}
		pk = bpf.BdPeerKey{BdId: p.bd, Index: idx}
		current[key] = pk
		return pk, nil
	}
	if err := s.maps.CreateBdPeerOwned(pk.BdId, pk.Index, &p.entry, [bpf.ESILen]byte{}, p.remote, len(p.macs) > 0, owner); err != nil {
		return bpf.BdPeerKey{}, err
	}
	if updating {
		delete(current, oldKey)
		current[key] = pk
	}
	return pk, nil
}

func (s *compositionMaps) applyEVPN(owner bpf.OwnerTag, desired []peerDesired, write bool) error {
	if s.maps == nil {
		if len(desired) > 0 {
			return fmt.Errorf("EVPN maps unavailable")
		}
		return nil
	}
	want, macWant, err := collectDesiredEVPN(desired)
	if err != nil {
		return err
	}
	fdbs, err := s.maps.ListFdbOwners()
	if err != nil {
		return err
	}
	peers, err := s.maps.ListBdPeerOwners()
	if err != nil {
		return err
	}
	current := s.peers[owner]
	if current == nil {
		current = map[string]bpf.BdPeerKey{}
		s.peers[owner] = current
	}
	rs := s.restored[owner]
	if rs != nil {
		if err := s.claimRestored(rs, want, current); err != nil {
			return err
		}
	}
	updates, err := s.evpnSegmentUpdates(owner, current, want, peers)
	if err != nil {
		return err
	}
	inRange := func(key string, pk bpf.BdPeerKey) bool {
		p := want[key]
		return bpf.PeerRangeFor(&p.entry).Contains(pk.Index)
	}
	for key, oldKey := range updates {
		if !inRange(key, current[oldKey]) {
			delete(updates, key)
		}
	}
	if err := s.dropUpdatesUnderRestored(rs, updates, current, macWant); err != nil {
		return err
	}
	keepPeers := map[bpf.BdPeerKey]bool{}
	for key, pk := range current {
		if _, ok := want[key]; ok && inRange(key, pk) {
			keepPeers[pk] = true
		}
	}
	for _, oldKey := range updates {
		keepPeers[current[oldKey]] = true
	}
	if err := s.pruneStaleEVPN(owner, fdbs, peers, macWant, keepPeers, current, rs, len(want) == 0, nil); err != nil {
		return err
	}
	if !write {
		return nil
	}
	return s.writeDesiredEVPN(owner, want, current, updates, fdbs, rs)
}
func (s *compositionMaps) apply(owner bpf.OwnerTag, u []uplinkDesired, e []peerDesired) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// An uplink that cannot be written does not hold back the EVPN
	// entries: they are written, and a restored entry the declaration
	// names is handed over rather than swept.
	return errors.Join(s.applyUplinks(owner, u, true), s.applyEVPN(owner, e, true))
}

// flush removes everything owner holds, the restored EVPN entries included.
func (s *compositionMaps) flush(owner bpf.OwnerTag) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if rs := s.restored[owner]; rs != nil && len(rs.fdb) > 0 {
		if s.flushOwesReplay == nil {
			s.flushOwesReplay = map[bpf.OwnerTag]struct{}{}
		}
		s.flushOwesReplay[owner] = struct{}{}
	}
	delete(s.restored, owner)
	// Both are removed: an uplink that cannot be removed does not keep the
	// FDB entries and BD peers forwarding until its removal succeeds.
	uplinkErr := s.applyUplinks(owner, nil, false)
	evpnErr := s.applyEVPN(owner, nil, false)
	_, owed := s.flushOwesReplay[owner]
	if evpnErr == nil {
		delete(s.flushOwesReplay, owner)
	}
	s.mu.Unlock()
	// With evpnErr the entries may still be there; the flush that removes
	// them asks.
	if owed && evpnErr == nil && s.fdbRemoved != nil {
		s.fdbRemoved()
	}
	return errors.Join(uplinkErr, evpnErr)
}

// keepUplinks removes owner's MUP uplinks keep refuses and leaves the others,
// and the EVPN entries, as they are in the maps.
func (s *compositionMaps) keepUplinks(owner bpf.OwnerTag, keep func(uplinkDesired) bool) error {
	if s == nil || s.maps == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	owners, err := s.maps.ListMupUplinkV4Owners()
	if err != nil {
		return err
	}
	// By key only: a prune does not read what the entries hold.
	kept := map[string]uplinkDesired{}
	for k, o := range owners {
		if u := ownedUplink(k); o == owner && keep(u) {
			kept[u.key()] = u
		}
	}
	_, err = s.pruneListedUplinks(owner, kept, owners)
	return err
}

// flushNotLeft removes what owner holds but the EVPN entries an earlier run
// of the daemon left: those no declaration took over, and those one did,
// which are restored again.
func (s *compositionMaps) flushNotLeft(owner bpf.OwnerTag) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	leftErr := s.giveBackLeft(owner)
	// An uplink that cannot be removed does not keep the EVPN entries
	// forwarding, as in flush.
	uplinkErr := s.applyUplinks(owner, nil, true)
	if leftErr != nil {
		// The EVPN entries the earlier run left are not known as such: they
		// would go with the others.
		return errors.Join(leftErr, uplinkErr)
	}
	return errors.Join(uplinkErr, s.applyEVPN(owner, nil, true))
}

func countOwner[K comparable](entries map[K]bpf.OwnerTag, owner bpf.OwnerTag) int {
	n := 0
	for _, o := range entries {
		if o == owner {
			n++
		}
	}
	return n
}

// forwardingCount uses persistent owner reservations, including failed deletions.
// Shared gates and peer reverse entries are dependencies, not extra quota units.
func (s *compositionMaps) forwardingCount(owner bpf.OwnerTag) (int, error) {
	return s.countForwarding(owner, compositionDesired{}, true)
}

// combinedCount detects removals by counting current and desired keys together.
// Several declarations can refer to the same peer, MAC or uplink.
func (s *compositionMaps) combinedCount(owner bpf.OwnerTag, d compositionDesired) (int, error) {
	return s.countForwarding(owner, d, false)
}

func (s *compositionMaps) countForwarding(owner bpf.OwnerTag, d compositionDesired, includeRestored bool) (int, error) {
	if s == nil || s.maps == nil {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v4, err := s.maps.ListMupUplinkV4Owners()
	if err != nil {
		return 0, err
	}
	n := countOwner(v4, owner)
	v6, err := s.maps.ListMupUplinkV6Owners()
	if err != nil {
		return n, err
	}
	n += countOwner(v6, owner)
	fdb, err := s.maps.ListFdbOwners()
	if err != nil {
		return n, err
	}

	peers, err := s.maps.ListBdPeerOwners()
	if err != nil {
		return n, err
	}
	// Stats include the whole inventory. Entries held solely for restart
	// do not spend the quota until the plugin takes them over.
	var held *restoredEVPN
	if !includeRestored {
		held = s.restored[owner]
	}
	for k, o := range fdb {
		if o == owner && !held.holdsFdb(k) {
			n++
		}
	}
	for k, o := range peers {
		if o == owner && !held.holdsPeer(k) {
			n++
		}
	}
	if d.serviceCount == 0 {
		return n, nil
	}
	want, macs, err := collectDesiredEVPN(d.peers)
	if err != nil {
		return n, err
	}
	for key := range want {
		if pk, ok := s.peers[owner][key]; !ok || peers[pk] != owner || held.holdsPeer(pk) {
			n++
		}
	}
	for key := range macs {
		if fdb[key] != owner || held.holdsFdb(key) {
			n++
		}
	}
	uplinks := map[string]bool{}
	for _, u := range d.uplinks {
		uplinks[u.key()] = true
	}
	for k, o := range v4 {
		if o == owner {
			delete(uplinks, ownedUplink(k).key())
		}
	}
	return n + len(uplinks), nil
}

// inventoryOwners includes main-map deletion failures whose owner reservation
// survived. These owners remain visible even if their registration is missing.
func (s *compositionMaps) inventoryOwners() (map[bpf.OwnerTag]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[bpf.OwnerTag]bool{}
	for o, eps := range s.gates {
		if len(eps) > 0 {
			out[o] = true
		}
	}
	for o, peers := range s.peers {
		if len(peers) > 0 {
			out[o] = true
		}
	}
	if s.maps == nil {
		return out, nil
	}
	a, e := s.maps.ListMupUplinkV4Owners()
	if e != nil {
		return nil, e
	}
	for _, o := range a {
		out[o] = true
	}
	b, e := s.maps.ListMupUplinkV6Owners()
	if e != nil {
		return nil, e
	}
	for _, o := range b {
		out[o] = true
	}
	c, e := s.maps.ListFdbOwners()
	if e != nil {
		return nil, e
	}
	for _, o := range c {
		out[o] = true
	}
	d, e := s.maps.ListBdPeerOwners()
	if e != nil {
		return nil, e
	}
	for _, o := range d {
		out[o] = true
	}
	return out, nil
}

func (s *compositionMaps) prune(owner bpf.OwnerTag, u []uplinkDesired, e []peerDesired) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Both are pruned, as in flush. Once an uplink cannot be removed, a
	// declaration that names EVPN entries keeps its stale peers, as when an
	// FDB entry cannot be removed (pruneStaleEVPN): the caller writes its
	// peers and MACs only after a prune that succeeded.
	err := s.applyUplinks(owner, u, false)
	if err != nil && len(e) > 0 {
		return errors.Join(err, s.pruneUnnamedFdbOf(owner, e))
	}
	return errors.Join(err, s.applyEVPN(owner, e, false))
}

// pruneUnnamedFdbOf removes the owner's FDB entries the declaration
// desired does not name (pruneUnnamedFdb). The caller holds s.mu.
func (s *compositionMaps) pruneUnnamedFdbOf(owner bpf.OwnerTag, desired []peerDesired) error {
	if s.maps == nil {
		return nil
	}
	_, macWant, err := collectDesiredEVPN(desired)
	if err != nil {
		return err
	}
	fdbs, err := s.maps.ListFdbOwners()
	if err != nil {
		return err
	}
	_, errs := s.pruneUnnamedFdb(owner, fdbs, macWant, s.restored[owner])
	return errors.Join(errs...)
}

// serviceOutput identifies one map entry by its installed key. A peer
// update can change its segments while retaining its slot.
type serviceOutput struct {
	uplink string
	peer   bpf.BdPeerKey
	mac    bpf.FdbKey
}

// selectServices visits the owner's entries and prunes just those rejected
// by keep. A registration uses the same inventory to start the holds that
// expiry and input cleanup consult. Restored EVPN entries have their own
// sweep. keepUplinks has already removed any legacy GTP6 ownership.
// At expiry, keep also learns whether the pending composition names this
// entry with its installed value. A nil due map selects both kinds of
// service. At expiry, list only the maps with a deadline to check.
func (s *compositionMaps) selectServices(owner bpf.OwnerTag, pending compositionDesired, due map[serviceOutput]bool, keep func(serviceOutput, bool) bool, giveBack bool) error {
	if s == nil || s.maps == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	uplinks, evpn := due == nil, due == nil
	for key := range due {
		if key.uplink != "" {
			uplinks = true
		} else {
			evpn = true
		}
	}
	var uplinkErr error
	if uplinks {
		uplinkErr = s.selectUplinksLocked(owner, pending.uplinks, keep)
	}
	if !evpn {
		return uplinkErr
	}
	if giveBack {
		if err := s.giveBackLeft(owner); err != nil {
			return errors.Join(uplinkErr, err)
		}
	}
	return errors.Join(uplinkErr, s.selectEVPNLocked(owner, pending.peers, keep))
}

func (s *compositionMaps) selectUplinksLocked(owner bpf.OwnerTag, desired []uplinkDesired, keep func(serviceOutput, bool) bool) error {
	v4, err := s.maps.ListMupUplinkV4Owners()
	if err != nil {
		return err
	}
	var entries map[bpf.MupUplinkV4Key]bpf.HeadendEntry
	want := make(map[string]bpf.HeadendEntry, len(desired))
	if len(desired) > 0 {
		entries, err = s.maps.ListMupUplinkV4()
		if err != nil {
			return err
		}
		for _, u := range desired {
			want[u.key()] = u.entry
		}
	}
	uplinks := map[string]uplinkDesired{}
	prune := false
	for k, o := range v4 {
		if o != owner {
			continue
		}
		u := ownedUplink(k)
		got, present := entries[k]
		key := u.key()
		e, named := want[key]
		if keep(serviceOutput{uplink: key}, present && named && got == e) {
			uplinks[key] = u
		} else {
			prune = true
		}
	}
	// A previous pass may have deleted the last uplink but failed
	// to drop the corresponding gate reference.
	if prune || len(s.gates[owner]) > 0 {
		_, err = s.pruneListedUplinks(owner, uplinks, v4)
		return err
	}
	return nil
}

func (s *compositionMaps) selectEVPNLocked(owner bpf.OwnerTag, desired []peerDesired, keep func(serviceOutput, bool) bool) error {
	fdb, err := s.maps.ListFdbOwners()
	if err != nil {
		return err
	}
	peers, err := s.maps.ListBdPeerOwners()
	if err != nil {
		return err
	}
	matches := map[serviceOutput]bool{}
	var entries map[bpf.FdbKey]*bpf.FdbEntry
	if len(desired) > 0 {
		entries, err = s.maps.ListFdb()
		if err != nil {
			return err
		}
		live, err := s.maps.ListBdPeers()
		if err != nil {
			return err
		}
		want, _, err := collectDesiredEVPN(desired)
		if err != nil {
			return err
		}
		for key, p := range want {
			pk, ok := s.peers[owner][key]
			if !ok || peers[pk] != owner || live[pk] == nil || *live[pk] != p.entry {
				continue
			}
			matches[serviceOutput{peer: pk}] = true
			e := peerMACEntry(pk)
			for _, mac := range p.macs {
				k := bpf.FdbKey{BdId: p.bd, Mac: [6]byte(mac)}
				matches[serviceOutput{mac: k}] = entries[k] != nil && *entries[k] == e
			}
		}
	}
	rs := s.restored[owner]
	macs := map[bpf.FdbKey]string{}
	slots := map[bpf.BdPeerKey]bool{}
	for k, o := range fdb {
		key := serviceOutput{mac: k}
		if o == owner && !rs.holdsFdb(k) && keep(key, matches[key]) {
			macs[k] = ""
		}
	}
	for k, o := range peers {
		key := serviceOutput{peer: k}
		if o == owner && !rs.holdsPeer(k) && keep(key, matches[key]) {
			slots[k] = true
		}
	}
	return s.pruneStaleEVPN(owner, fdb, peers, macs, slots, s.peers[owner], rs, true, entries)
}
