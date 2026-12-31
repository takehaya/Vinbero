package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// headendKeyVRFBits is the length of the vrf_id field at the front of the
// matched data of a headend key (HEADEND_KEY_VRF_BITS in xdp_prog.h). The
// VRF always matches in full, so a /p trigger prefix is stored with
// prefixlen headendKeyVRFBits + p.
const headendKeyVRFBits = 32

// globalVRF is the vrf_id of the global VRF (vrf.GlobalVRFID; pkg/vrf
// imports this package). The MapOperations methods that take a trigger
// prefix alone read and write this VRF; the ...In methods name the VRF.
const globalVRF uint32 = 0

// HeadendID names one headend entry: the VRF it belongs to and its trigger
// prefix in CIDR form, host bits cleared. The same prefix in two VRFs is
// two entries.
type HeadendID struct {
	VRF    uint32
	Prefix string
}

// String renders the id for errors and logs: the bare prefix in the global
// VRF, "vrf <id> <prefix>" elsewhere.
func (id HeadendID) String() string {
	if id.VRF == globalVRF {
		return id.Prefix
	}
	return fmt.Sprintf("vrf %d %s", id.VRF, id.Prefix)
}

// globalOnly narrows a per-VRF listing to the global VRF, keyed by prefix.
func globalOnly[V any](all map[HeadendID]V) map[string]V {
	out := make(map[string]V, len(all))
	for id, v := range all {
		if id.VRF == globalVRF {
			out[id.Prefix] = v
		}
	}
	return out
}

// ErrInvalidHeadendPrefix is returned for a trigger prefix that does not
// parse, or that belongs to the other address family than the map.
var ErrInvalidHeadendPrefix = errors.New("invalid headend trigger prefix")

// parseHeadendPrefix parses a trigger prefix of one address family: a CIDR
// or a bare address (a host prefix). Host bits are cleared. An IPv6
// headend refuses an IPv4 prefix and the other way round; an IPv4-mapped
// IPv6 address is IPv6.
func parseHeadendPrefix(cidr string, v6 bool) (netip.Prefix, error) {
	var (
		p   netip.Prefix
		err error
	)
	if strings.Contains(cidr, "/") {
		p, err = netip.ParsePrefix(cidr)
	} else {
		var a netip.Addr
		if a, err = netip.ParseAddr(cidr); err == nil && a.Zone() != "" {
			err = errors.New("zoned address")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not a CIDR or IP address", ErrInvalidHeadendPrefix, cidr)
	}
	if v6 && !p.Addr().Is6() {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not an IPv6 prefix", ErrInvalidHeadendPrefix, cidr)
	}
	if !v6 && !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%w: %q is not an IPv4 prefix", ErrInvalidHeadendPrefix, cidr)
	}
	return p.Masked(), nil
}

// BuildHeadendV4Key returns the headend_v4_map / headend_v4_owner_map key
// for an IPv4 trigger prefix in VRF vrfID. Host bits are cleared and a bare
// address is taken as a /32. Anything that is not IPv4 is refused.
func BuildHeadendV4Key(vrfID uint32, cidr string) (*HeadendV4Key, error) {
	p, err := parseHeadendPrefix(cidr, false)
	if err != nil {
		return nil, err
	}
	return headendV4Key(vrfID, p), nil
}

func headendV4Key(vrfID uint32, p netip.Prefix) *HeadendV4Key {
	key := &HeadendV4Key{Prefixlen: headendKeyVRFBits + uint32(p.Bits()), Addr: p.Addr().As4()}
	binary.BigEndian.PutUint32(key.Instance[:], vrfID)
	return key
}

// BuildHeadendV6Key is the IPv6 counterpart of BuildHeadendV4Key; a bare
// address is a /128 and an IPv4 prefix or address is refused.
func BuildHeadendV6Key(vrfID uint32, cidr string) (*HeadendV6Key, error) {
	p, err := parseHeadendPrefix(cidr, true)
	if err != nil {
		return nil, err
	}
	return headendV6Key(vrfID, p), nil
}

func headendV6Key(vrfID uint32, p netip.Prefix) *HeadendV6Key {
	key := &HeadendV6Key{Prefixlen: headendKeyVRFBits + uint32(p.Bits()), Addr: p.Addr().As16()}
	binary.BigEndian.PutUint32(key.Instance[:], vrfID)
	return key
}

// ErrMalformedHeadendKey reports a stored headend key whose prefix length
// cannot belong to an entry: shorter than the vrf_id field, or longer than
// the vrf_id and the whole address. No MapOperations writer produces one.
var ErrMalformedHeadendKey = errors.New("malformed headend key")

// vrf is the vrf_id of a headend v4 key.
func (k *BpfHeadendV4Key) vrf() uint32 { return binary.BigEndian.Uint32(k.Instance[:]) }

// prefix is the trigger prefix of a headend v4 key in CIDR form, the
// inverse of BuildHeadendV4Key, or false for a malformed key.
func (k *BpfHeadendV4Key) prefix() (string, bool) {
	return headendKeyPrefix(k.Prefixlen, netip.AddrFrom4(k.Addr))
}

// vrf is the vrf_id of a headend v6 key.
func (k *BpfHeadendV6Key) vrf() uint32 { return binary.BigEndian.Uint32(k.Instance[:]) }

// prefix is the IPv6 counterpart of BpfHeadendV4Key.prefix.
func (k *BpfHeadendV6Key) prefix() (string, bool) {
	return headendKeyPrefix(k.Prefixlen, netip.AddrFrom16(k.Addr))
}

func headendKeyPrefix(prefixlen uint32, addr netip.Addr) (string, bool) {
	if prefixlen < headendKeyVRFBits || prefixlen-headendKeyVRFBits > uint32(addr.BitLen()) {
		return "", false
	}
	return netip.PrefixFrom(addr, int(prefixlen-headendKeyVRFBits)).Masked().String(), true
}

// headendKey is a key of the headend maps: the methods above.
type headendKey[K any] interface {
	*K
	vrf() uint32
	prefix() (string, bool)
}

// deleteHeadendKey removes one headend entry and its owner record by key,
// after checking that requester owns it unless force is set, and reports
// whether the entry was there. The delete is exact on the LPM trie, so an
// entry of a broader prefix that covers key is neither removed nor
// counted. The caller holds headendLifecycle.
func deleteHeadendKey[K comparable](main *ebpf.Map, owners *entryOwnerMap, key *K, requester OwnerTag, force bool, family string) (bool, error) {
	if !force {
		if _, err := checkControlOwner[K, HeadendEntry](main, owners, key, requester, true); err != nil {
			return false, err
		}
	}
	existed, err := deleteMapKeyExisted(main, key)
	if err != nil {
		return false, fmt.Errorf("failed to delete headend %s entry: %w", family, err)
	}
	if owners != nil {
		delete(owners.untagged, *key)
	}
	if err := owners.Delete(key); err != nil {
		return existed, fmt.Errorf("failed to delete headend %s owner: %w", family, err)
	}
	return existed, nil
}

// deleteHeadendExact is deleteHeadendKey for a caller that tells a missing
// entry from a deleted one. An owner record of another producer without an
// entry (what an interrupted delete leaves) is a missing entry too, not an
// ownership conflict; the record stays for its owner. The caller holds
// headendLifecycle.
func deleteHeadendExact[K comparable](main *ebpf.Map, owners *entryOwnerMap, key *K, requester OwnerTag, family string) (bool, error) {
	existed, err := deleteHeadendKey(main, owners, key, requester, false, family)
	if !errors.Is(err, ErrEntryOwnerMismatch) {
		return existed, err
	}
	_, lookupErr := lookupHeadendExact(main, key, family)
	switch {
	case lookupErr == nil:
		return false, err
	case errors.Is(lookupErr, ebpf.ErrKeyNotExist):
		return false, nil
	}
	return false, lookupErr
}

// lookupHeadendExact reads the entry stored under key itself. A lookup in
// the LPM trie answers with the longest prefix that covers the key, which
// may be a broader one, so a hit is checked with headendKeyPresent. A key
// without an entry of its own is ebpf.ErrKeyNotExist. The caller holds
// headendLifecycle: the reads must see the same entries.
func lookupHeadendExact[K comparable](main *ebpf.Map, key *K, family string) (*HeadendEntry, error) {
	var entry HeadendEntry
	if err := main.Lookup(key, &entry); err != nil {
		return nil, fmt.Errorf("failed to lookup headend %s entry: %w", family, err)
	}
	present, err := headendKeyPresent(main, key)
	if err != nil {
		return nil, fmt.Errorf("failed to read headend %s keys: %w", family, err)
	}
	if !present {
		return nil, fmt.Errorf("no headend %s entry for exactly this prefix: %w", family, ebpf.ErrKeyNotExist)
	}
	return &entry, nil
}

// headendKeyPresent reports whether key itself is stored in the LPM trie
// main, in a few lookups whatever the size of the trie. Unlike a lookup,
// NextKey matches the key exactly: from a stored key it returns the key
// after it in the trie's order, or ErrKeyNotExist after the last one, and
// from any other key it returns the first key, which follows no key. A
// kernel whose NextKey is not exact (lpmNextKeyExact) may take a key that
// is not stored for a stored one, but never the reverse, so there a key
// it finds is confirmed by a walk of the keys and a key it does not find
// is absent and costs no walk. An owner record without an entry costs a
// walk only where NextKey takes its key for a stored one.
func headendKeyPresent[K comparable](main *ebpf.Map, key *K) (bool, error) {
	present, err := headendKeyNext(main, key)
	if err != nil || !present || lpmNextKeyExact() {
		return present, err
	}
	return headendKeyListed(main, key)
}

// headendKeyNext is headendKeyPresent by NextKey alone, exact on a kernel
// whose NextKey is exact.
func headendKeyNext[K comparable](main *ebpf.Map, key *K) (bool, error) {
	var next, first K
	nextErr := main.NextKey(key, &next)
	if nextErr != nil && !errors.Is(nextErr, ebpf.ErrKeyNotExist) {
		return false, nextErr
	}
	if err := main.NextKey(nil, &first); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil // an empty trie
		}
		return false, err
	}
	if nextErr != nil {
		return true, nil // the last key
	}
	return next != first, nil
}

// headendKeyListed is headendKeyPresent by a walk over every key: one
// lookup per stored key. Match headends by prefix even when
// NextKey returns host bits. SID keys retain their exact address bytes
// so sidKeyStored can distinguish a legacy IPv4 spelling.
func headendKeyListed[K comparable](main *ebpf.Map, key *K) (bool, error) {
	want := canonicalControlKey(*key)
	found := false
	err := eachKey(main, func(k *K) bool {
		found = canonicalControlKey(*k) == want
		return !found
	})
	return found, err
}

// lpmNextKeyExact reports whether NextKey on an LPM trie of this kernel
// matches its key exactly. Before the fix "bpf: Fix exact match conditions
// in trie_get_next_key()" (Linux 6.13, 6.12.5, 6.6.66) it took a stored key
// of the same length that shares only the first bits for the key itself:
// beside a stored 10.1.0.0/16 it answered the key after 10.1.0.0/16 for
// 10.2.0.0/16, not the first key. The answer is probed once on a trie of
// one key; a failed probe counts as not exact.
var lpmNextKeyExact = sync.OnceValue(probeLPMNextKeyExact)

func probeLPMNextKeyExact() bool {
	type probeKey struct {
		PrefixLen uint32
		Addr      [4]byte
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.LPMTrie,
		KeySize:    8,
		ValueSize:  1,
		MaxEntries: 1,
		Flags:      unix.BPF_F_NO_PREALLOC,
	})
	if err != nil {
		return false
	}
	defer func() { _ = m.Close() }()
	stored := probeKey{PrefixLen: 16, Addr: [4]byte{10, 1}}
	if err := m.Put(&stored, uint8(0)); err != nil {
		return false
	}
	var next probeKey
	err = m.NextKey(&probeKey{PrefixLen: 16, Addr: [4]byte{10, 2}}, &next)
	return err == nil && next == stored
}

// HeadendOwnerForWrite lets a reconciler check a replacement before
// withdrawing the current set. A recorded owner can be a shared gate,
// so report it to the caller. Refuse an untagged entry here, without
// inventing an owner for inventory readers.
func (m *MapOperations) HeadendOwnerForWrite(id HeadendID, requester OwnerTag) (OwnerTag, bool, error) {
	prefix, err := netip.ParsePrefix(id.Prefix)
	if err != nil {
		return "", false, err
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	if prefix.Addr().Is4() {
		return headendWriteOwner(m.objs.HeadendV4Map, m.headendV4Owners, headendV4Key(id.VRF, prefix.Masked()), requester)
	}
	return headendWriteOwner(m.objs.HeadendV6Map, m.headendV6Owners, headendV6Key(id.VRF, prefix.Masked()), requester)
}

func headendWriteOwner[K comparable](main *ebpf.Map, owners *entryOwnerMap, key *K, requester OwnerTag) (OwnerTag, bool, error) {
	holder, found, err := owners.Lookup(key)
	if err == nil && !found {
		err = checkUnownedHeadend(main, owners, key, requester)
	}
	return holder, found, err
}

// The startup scan records exact keys. A standalone map handle may
// have no scan yet, and a plain lookup could hit a covering prefix.
func checkUnownedHeadend[K comparable](main *ebpf.Map, owners *entryOwnerMap, key *K, requester OwnerTag) error {
	if requester == OwnerRPC {
		return nil
	}
	if owners == nil {
		if strings.HasPrefix(string(requester), "plugin:") {
			return errors.New("plugin entry requires persistent owner map")
		}
		return nil
	}
	_, exists := owners.untagged[*key]
	if owners.untagged == nil {
		var err error
		exists, err = headendKeyPresent(main, key)
		if err != nil {
			return err
		}
	}
	if exists {
		return fmt.Errorf("%w: untagged headend cannot be claimed by %q", ErrEntryOwnerMismatch, requester)
	}
	return nil
}

// RestoreHeadendOwner repairs an interrupted plugin trigger write. Only
// the owner of the referenced group can have declared that trigger.
func (m *MapOperations) RestoreHeadendOwner(id HeadendID, group uint32, owner OwnerTag) error {
	prefix, err := netip.ParsePrefix(id.Prefix)
	if err != nil {
		return err
	}
	prefix = prefix.Masked()
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	if prefix.Addr().Is4() {
		return restoreTriggerOwner(m.objs.HeadendV4Map, m.headendV4Owners, headendV4Key(id.VRF, prefix), group, owner)
	}
	return restoreTriggerOwner(m.objs.HeadendV6Map, m.headendV6Owners, headendV6Key(id.VRF, prefix), group, owner)
}

func restoreTriggerOwner[K comparable](main *ebpf.Map, owners *entryOwnerMap, key *K, group uint32, owner OwnerTag) error {
	if owned, err := checkEntryOwner(owners, key, owner); err != nil || owned {
		return err
	}
	// The inventory walk did not hold the lock across entries. Recheck
	// only a missing owner, so a concurrent removal cannot leave a tag.
	e, err := lookupHeadendExact(main, key, "plugin")
	if err != nil {
		return err
	}
	if e.GroupId != group {
		return fmt.Errorf("headend no longer points to group %d", group)
	}
	return owners.Put(key, owner)
}

// GetHeadendV4Exact returns the entry of exactly triggerPrefix in VRF
// vrfID, not one of a broader prefix that covers it (GetHeadendV4In).
func (m *MapOperations) GetHeadendV4Exact(vrfID uint32, triggerPrefix string) (*HeadendEntry, error) {
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return lookupHeadendExact(m.objs.HeadendV4Map, key, "v4")
}

// GetHeadendV6Exact is the IPv6 counterpart of GetHeadendV4Exact.
func (m *MapOperations) GetHeadendV6Exact(vrfID uint32, triggerPrefix string) (*HeadendEntry, error) {
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return lookupHeadendExact(m.objs.HeadendV6Map, key, "v6")
}

// DeleteHeadendV4Existed is DeleteHeadendV4In that also reports whether
// triggerPrefix had an entry in VRF vrfID. DeleteHeadendV4In treats a
// missing entry as deleted, as a repeated withdraw needs.
func (m *MapOperations) DeleteHeadendV4Existed(vrfID uint32, triggerPrefix string, requester OwnerTag) (bool, error) {
	key, err := BuildHeadendV4Key(vrfID, triggerPrefix)
	if err != nil {
		return false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return deleteHeadendExact(m.objs.HeadendV4Map, m.headendV4Owners, key, requester, "v4")
}

// DeleteHeadendV6Existed is the IPv6 counterpart of DeleteHeadendV4Existed.
func (m *MapOperations) DeleteHeadendV6Existed(vrfID uint32, triggerPrefix string, requester OwnerTag) (bool, error) {
	key, err := BuildHeadendV6Key(vrfID, triggerPrefix)
	if err != nil {
		return false, fmt.Errorf("failed to build LPM key: %w", err)
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return deleteHeadendExact(m.objs.HeadendV6Map, m.headendV6Owners, key, requester, "v6")
}

// flushHeadend empties one headend map of every VRF, or of *vrfID alone
// when it is set: the entries scope owns (also untagged entries for
// OwnerRPC), or every entry when force is set, and the owner records of
// scope (every one when force is set) whose entry is already gone. Each
// removed entry or record counts once. A malformed key is left in place
// and reported after the rest is done. The caller holds headendLifecycle.
func flushHeadend[K comparable, PK headendKey[K]](main *ebpf.Map, owners *entryOwnerMap, vrfID *uint32, scope OwnerTag, force bool, family string) (uint32, error) {
	var (
		keys      []K
		malformed int
	)
	inScope := func(key *K) bool { return vrfID == nil || PK(key).vrf() == *vrfID }
	// Keys first: the iterator's behaviour while the map changes is not defined.
	live := map[K]struct{}{}
	if err := eachKey(main, func(key *K) bool {
		k := canonicalControlKey(*key)
		live[k] = struct{}{}
		if !inScope(key) {
			return true
		}
		if _, ok := PK(key).prefix(); !ok {
			malformed++
			return true
		}
		keys = append(keys, k)
		return true
	}); err != nil {
		return 0, fmt.Errorf("flush headend_%s: iterate: %w", family, err)
	}
	held, err := listEntryOwners[K](owners)
	if err != nil {
		return 0, fmt.Errorf("flush headend_%s: list owners: %w", family, err)
	}
	for key, holder := range held {
		if _, ok := live[key]; ok || !inScope(&key) || (!force && holder != scope) {
			continue
		}
		if _, ok := PK(&key).prefix(); !ok {
			malformed++
			continue
		}
		keys = append(keys, key)
	}
	var count uint32
	for i := range keys {
		_, err := deleteHeadendKey(main, owners, &keys[i], scope, force, family)
		if errors.Is(err, ErrEntryOwnerMismatch) {
			continue
		}
		if err != nil {
			prefix, _ := PK(&keys[i]).prefix()
			return count, fmt.Errorf("flush headend_%s: delete vrf %d %s: %w", family, PK(&keys[i]).vrf(), prefix, err)
		}
		count++
	}
	if malformed > 0 {
		return count, fmt.Errorf("flush headend_%s: deleted %d, %w: %d left in place", family, count, ErrMalformedHeadendKey, malformed)
	}
	return count, nil
}

// eachKey calls fn with every key of m, without reading the values, until
// fn returns false. NextKey from a key deleted under the walk starts again
// from the first key, so a walk of a map that changes may never end: one
// that meets more keys than the map can hold stops with
// ebpf.ErrIterationAborted, as the library's iterator does, and its caller
// walks again holding the lock of the map's writers (scanVRFKeys,
// purgeHeadendVRFs). A walk under that lock meets each key once.
func eachKey[K any](m *ebpf.Map, fn func(*K) bool) error {
	var (
		cur, next K
		prev      any
	)
	for met := uint64(0); ; met++ {
		if met > uint64(m.MaxEntries()) {
			return fmt.Errorf("walk met more than the %d keys the map holds: %w", m.MaxEntries(), ebpf.ErrIterationAborted)
		}
		err := m.NextKey(prev, &next)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fn(&next) {
			return nil
		}
		cur = next
		prev = &cur
	}
}

// pruneUnlistedHeadend removes what owner holds under the keys no listing
// can name, a malformed prefix length: the entry and its owner record, or
// an owner record left without its entry. Every well-formed key of any VRF
// is in ListHeadendV4OwnerIDs and is the inventory's to prune. The owner
// map is scanned without lifecycle, so a full reconcile does not hold up
// the writers of other producers; each removal takes it and checks the
// owner again.
func pruneUnlistedHeadend[K comparable, PK headendKey[K]](lifecycle *sync.Mutex, main *ebpf.Map, owners *entryOwnerMap, owner OwnerTag, family string) (int, error) {
	if owner == "" {
		return 0, ErrEmptyOwner
	}
	held, err := listEntryOwners[K](owners)
	if err != nil {
		return 0, err
	}
	var pruned int
	for key, holder := range held {
		if holder != owner {
			continue
		}
		if _, ok := PK(&key).prefix(); ok {
			continue
		}
		lifecycle.Lock()
		_, err := deleteHeadendKey(main, owners, &key, owner, false, family)
		lifecycle.Unlock()
		if err != nil {
			return pruned, fmt.Errorf("prune headend_%s owner %q: vrf %d: %w", family, owner, PK(&key).vrf(), err)
		}
		pruned++
	}
	return pruned, nil
}

// PruneUnlistedHeadendV4 removes what owner holds in headend_v4 under
// malformed keys, which ListHeadendV4OwnerIDs does not show. The owner
// cleanup (headend.PruneOwner) runs it after removing the owner's listed
// entries, so an owner leaves nothing behind.
func (m *MapOperations) PruneUnlistedHeadendV4(owner OwnerTag) (int, error) {
	return pruneUnlistedHeadend[HeadendV4Key](&m.headendLifecycle, m.objs.HeadendV4Map, m.headendV4Owners, owner, "v4")
}

// PruneUnlistedHeadendV6 is the IPv6 counterpart of PruneUnlistedHeadendV4.
func (m *MapOperations) PruneUnlistedHeadendV6(owner OwnerTag) (int, error) {
	return pruneUnlistedHeadend[HeadendV6Key](&m.headendLifecycle, m.objs.HeadendV6Map, m.headendV6Owners, owner, "v6")
}

// listHeadend reads one headend map, every VRF. A malformed key is skipped;
// the flushes report it. The keys are collected without lifecycle, so a
// listing does not hold up the writers of other producers for its walk.
// Each entry is then read under lifecycle with lookupHeadendExact, so a
// key withdrawn meanwhile is left out rather than listed with the entry
// of a broader prefix that covers it. On a kernel whose NextKey is not
// exact (lpmNextKeyExact) an exact read walks the keys, so the listing
// instead holds lifecycle for one walk (listHeadendLocked) rather than
// walking once per entry.
func listHeadend[K comparable, PK headendKey[K]](lifecycle *sync.Mutex, main *ebpf.Map, family string) (map[HeadendID]*HeadendEntry, error) {
	if !lpmNextKeyExact() {
		lifecycle.Lock()
		defer lifecycle.Unlock()
		return listHeadendLocked[K, PK](main, family)
	}
	var (
		keys    []K
		key     K
		ignored HeadendEntry
	)
	// The iterator bounds its restarts when a key is deleted under it.
	iter := main.Iterate()
	for iter.Next(&key, &ignored) {
		headendListStepHook()
		if _, ok := PK(&key).prefix(); ok {
			keys = append(keys, key)
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate headend %s map: %w", family, err)
	}
	result := make(map[HeadendID]*HeadendEntry, len(keys))
	for i := range keys {
		key := &keys[i]
		headendListStepHook()
		lifecycle.Lock()
		entry, err := lookupHeadendExact(main, key, family)
		lifecycle.Unlock()
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		prefix, _ := PK(key).prefix()
		result[HeadendID{VRF: PK(key).vrf(), Prefix: prefix}] = entry
	}
	return result, nil
}

// headendListStep, set only by tests, runs after each key of a listing's
// walk and before each entry's read, where the listing does not hold
// headendLifecycle.
var headendListStep func()

func headendListStepHook() {
	if headendListStep != nil {
		headendListStep()
	}
}

// listHeadendLocked reads one headend map, every VRF, in one walk. The
// caller holds lifecycle, so no key is deleted during the walk and the
// entry read for each key the walk returns is that key's own. A malformed
// key is skipped.
func listHeadendLocked[K comparable, PK headendKey[K]](main *ebpf.Map, family string) (map[HeadendID]*HeadendEntry, error) {
	result := make(map[HeadendID]*HeadendEntry)
	var (
		key   K
		entry HeadendEntry
	)
	iter := main.Iterate()
	for iter.Next(&key, &entry) {
		if prefix, ok := PK(&key).prefix(); ok {
			e := entry
			result[HeadendID{VRF: PK(&key).vrf(), Prefix: prefix}] = &e
		}
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate headend %s map: %w", family, err)
	}
	return result, nil
}

// HasHeadendOwner checks both owner maps without decoding the keys. Even a
// malformed key that only PruneUnlistedHeadendV4/V6 can remove counts.
func (m *MapOperations) HasHeadendOwner(owner OwnerTag) (bool, error) {
	if found, err := hasHeadendOwner[HeadendV4Key](m.headendV4Owners, owner); found || err != nil {
		return found, err
	}
	return hasHeadendOwner[HeadendV6Key](m.headendV6Owners, owner)
}

func hasHeadendOwner[K comparable](owners *entryOwnerMap, owner OwnerTag) (bool, error) {
	if owners == nil {
		return false, nil
	}
	var key K
	var value [auxOwnerTagBytes]byte
	it := owners.m.Iterate()
	for it.Next(&key, &value) {
		tag, ok := decodeOwnerTag(value[:])
		if !ok {
			return false, errors.New("invalid persisted entry owner")
		}
		if OwnerTag(tag) == owner {
			return true, nil
		}
	}
	return false, it.Err()
}

// listHeadendOwners reads one headend owner map, every VRF, including
// reservations left after a partial deletion. A malformed key is skipped.
func listHeadendOwners[K comparable, PK headendKey[K]](owners *entryOwnerMap) (map[HeadendID]OwnerTag, error) {
	held, err := listEntryOwners[K](owners)
	result := make(map[HeadendID]OwnerTag, len(held))
	for key, owner := range held {
		if prefix, ok := PK(&key).prefix(); ok {
			result[HeadendID{VRF: PK(&key).vrf(), Prefix: prefix}] = owner
		}
	}
	return result, err
}

// ListHeadendV4OwnerIDs lists the owners of every VRF's headend v4 entries,
// including reservations left after partial deletion.
func (m *MapOperations) ListHeadendV4OwnerIDs() (map[HeadendID]OwnerTag, error) {
	return listHeadendOwners[HeadendV4Key](m.headendV4Owners)
}

// ListHeadendV6OwnerIDs is the IPv6 counterpart of ListHeadendV4OwnerIDs.
func (m *MapOperations) ListHeadendV6OwnerIDs() (map[HeadendID]OwnerTag, error) {
	return listHeadendOwners[HeadendV6Key](m.headendV6Owners)
}
