package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

// headendFamily is one family's headend map and owner map, with key-only
// scans of one VRF over each.
type headendFamily struct {
	family       string
	main, owners func(vrfID uint32, fn func(key any, prefixOK bool) bool) error
	ownerMap     *entryOwnerMap
}

func scanVRF[K comparable, PK headendKey[K]](m *ebpf.Map) func(uint32, func(any, bool) bool) error {
	return func(vrfID uint32, fn func(any, bool) bool) error {
		if m == nil {
			return nil
		}
		return eachKey(m, func(key *K) bool {
			headendVRFScanStepHook(m, key)
			if PK(key).vrf() != vrfID {
				return true
			}
			_, ok := PK(key).prefix()
			k := *key
			if m.Type() == ebpf.LPMTrie {
				k = canonicalControlKey(k)
			}
			return fn(&k, ok)
		})
	}
}

// headendFamilies lists the headend maps and owner maps of both families.
func (m *MapOperations) headendFamilies() []headendFamily {
	var ownerV4, ownerV6 *ebpf.Map
	if m.headendV4Owners != nil {
		ownerV4 = m.headendV4Owners.m
	}
	if m.headendV6Owners != nil {
		ownerV6 = m.headendV6Owners.m
	}
	return []headendFamily{
		{"v4", scanVRF[HeadendV4Key](m.objs.HeadendV4Map), scanVRF[HeadendV4Key](ownerV4), m.headendV4Owners},
		{"v6", scanVRF[HeadendV6Key](m.objs.HeadendV6Map), scanVRF[HeadendV6Key](ownerV6), m.headendV6Owners},
	}
}

// holdVRFScan holds headendLifecycle for the walks of a VRF's keys on a
// kernel whose NextKey is not exact (lpmNextKeyExact): there a walk that
// meets a key deleted under it may go on from another key of the same
// length and skip the keys in between, so a VRF delete could find no entry
// where one is. It returns the release.
func (m *MapOperations) holdVRFScan() func() {
	if lpmNextKeyExact() {
		return func() {}
	}
	m.headendLifecycle.Lock()
	return m.headendLifecycle.Unlock
}

// HeadendVRFInUse reports whether a headend entry or owner record of
// either family is stored under vrfID. It reads keys only and stops at the
// first one.
func (m *MapOperations) HeadendVRFInUse(vrfID uint32) (bool, error) {
	return scanVRFKeys(m, func() (bool, error) {
		for _, f := range m.headendFamilies() {
			for _, scan := range []func(uint32, func(any, bool) bool) error{f.main, f.owners} {
				found := false
				if err := scan(vrfID, func(any, bool) bool { found = true; return false }); err != nil {
					return false, fmt.Errorf("scan headend_%s: %w", f.family, err)
				}
				if found {
					return true, nil
				}
			}
		}
		return false, nil
	})
}

// scanVRFKeys runs scan, the walks of a VRF check, as holdVRFScan lets it,
// and once more holding headendLifecycle when a walk gave up because keys
// were deleted under it (eachKey).
func scanVRFKeys[T any](m *MapOperations, scan func() (T, error)) (T, error) {
	release := m.holdVRFScan()
	v, err := scan()
	release()
	if !errors.Is(err, ebpf.ErrIterationAborted) {
		return v, err
	}
	m.headendLifecycle.Lock()
	defer m.headendLifecycle.Unlock()
	return scan()
}

// HeadendVRFRefs is what one VRF holds in the headend maps, by owner.
type HeadendVRFRefs struct {
	// Entries counts the entries of both families by recorded owner; the
	// empty owner is an entry with no owner record.
	Entries map[OwnerTag]int
	// OwnerOnly counts the owner records whose entry is gone, by owner.
	OwnerOnly map[OwnerTag]int
}

// HeadendVRFRefs counts what vrfID holds in the headend maps under keys an
// API can name. A malformed key (an impossible prefix length) is not
// counted: no API lists or removes it, and PurgeHeadendVRFs takes it. The
// maps are read without headendLifecycle where NextKey is exact
// (holdVRFScan), each owner record right after its key, and each key counts
// once, even when a walk starts again from the first key because the key
// it stood on was deleted.
func (m *MapOperations) HeadendVRFRefs(vrfID uint32) (HeadendVRFRefs, error) {
	return scanVRFKeys(m, func() (HeadendVRFRefs, error) { return m.headendVRFRefs(vrfID) })
}

func (m *MapOperations) headendVRFRefs(vrfID uint32) (HeadendVRFRefs, error) {
	refs := HeadendVRFRefs{Entries: map[OwnerTag]int{}, OwnerOnly: map[OwnerTag]int{}}
	for _, f := range m.headendFamilies() {
		live, entries, err := vrfKeyOwners(f.main, f.ownerMap, vrfID)
		if err != nil {
			return refs, fmt.Errorf("scan headend_%s: %w", f.family, err)
		}
		_, records, err := vrfKeyOwners(f.owners, f.ownerMap, vrfID)
		if err != nil {
			return refs, fmt.Errorf("scan headend_%s owners: %w", f.family, err)
		}
		for _, o := range entries {
			if !o.recorded {
				o.owner = "" // an entry with no owner record
			}
			refs.Entries[o.owner]++
		}
		for k, o := range records {
			if _, ok := live[k]; ok || !o.recorded {
				continue // its entry is there: counted with it, or malformed
			}
			refs.OwnerOnly[o.owner]++
		}
	}
	return refs, nil
}

// keyOwner is the owner record of a key, read when a walk met the key.
type keyOwner struct {
	owner    OwnerTag
	recorded bool
}

// vrfKeyOwners walks the keys of vrfID that scan meets and returns each
// once, by key value: all of them, and the owner record of each one with
// a well-formed prefix, read right after its key.
func vrfKeyOwners(scan func(uint32, func(any, bool) bool) error, owners *entryOwnerMap, vrfID uint32) (map[any]struct{}, map[any]keyOwner, error) {
	all, wellFormed := map[any]struct{}{}, map[any]keyOwner{}
	var lookupErr error
	err := scan(vrfID, func(key any, prefixOK bool) bool {
		all[keyOf(key)] = struct{}{}
		if !prefixOK {
			return true
		}
		owner, ok, err := owners.Lookup(key)
		if err != nil {
			lookupErr = fmt.Errorf("owners: %w", err)
			return false
		}
		wellFormed[keyOf(key)] = keyOwner{owner: owner, recorded: ok}
		return true
	})
	if err == nil {
		err = lookupErr
	}
	return all, wellFormed, err
}

// keyOf dereferences a key pointer for use as a map key.
func keyOf(key any) any {
	switch k := key.(type) {
	case *HeadendV4Key:
		return *k
	case *HeadendV6Key:
		return *k
	}
	return key
}

// PurgeHeadendVRFs removes every headend entry and owner record, whoever
// owns them, of each vrf_id other than the global one that keep refuses,
// malformed keys included. It is the boot-time cleanup of VRFs that no
// longer exist, and the end of a VRF delete. It returns how many entries
// and records it removed per vrf_id. The keys are collected without
// headendLifecycle, so the walks do not hold up the writers of other VRFs,
// and deleted under it. On a kernel whose NextKey is not exact
// (lpmNextKeyExact) a walk that meets a deleted key may go on from another
// one and skip keys, so there the walks hold headendLifecycle too. A walk
// that gave up because keys were deleted under it (eachKey) is made again
// under headendLifecycle, with the deletes. keep must not call the headend
// methods of MapOperations.
func (m *MapOperations) PurgeHeadendVRFs(keep func(vrfID uint32) bool) (map[uint32]int, error) {
	if !lpmNextKeyExact() {
		m.headendLifecycle.Lock()
		defer m.headendLifecycle.Unlock()
		return m.purgeHeadendVRFs(keep, func(f func()) { f() })
	}
	return m.purgeHeadendVRFs(keep, func(f func()) {
		m.headendLifecycle.Lock()
		defer m.headendLifecycle.Unlock()
		f()
	})
}

// purgeHeadendVRFs is PurgeHeadendVRFs with the deletes run by locked.
func (m *MapOperations) purgeHeadendVRFs(keep func(uint32) bool, locked func(func())) (map[uint32]int, error) {
	removed := map[uint32]int{}
	for _, f := range []struct {
		family string
		purge  func() (map[uint32]int, error)
	}{
		{"v4", func() (map[uint32]int, error) {
			return purgeHeadendVRFs[HeadendV4Key](m.objs.HeadendV4Map, m.headendV4Owners, keep, locked)
		}},
		{"v6", func() (map[uint32]int, error) {
			return purgeHeadendVRFs[HeadendV6Key](m.objs.HeadendV6Map, m.headendV6Owners, keep, locked)
		}},
	} {
		counts, err := f.purge()
		for id, n := range counts {
			removed[id] += n
		}
		if err != nil {
			return removed, fmt.Errorf("purge headend_%s: %w", f.family, err)
		}
	}
	return removed, nil
}

func purgeHeadendVRFs[K comparable, PK headendKey[K]](main *ebpf.Map, owners *entryOwnerMap, keep func(uint32) bool, locked func(func())) (map[uint32]int, error) {
	drop := func(key *K) bool {
		id := PK(key).vrf()
		return id != globalVRF && !keep(id)
	}
	doomed := map[K]struct{}{}
	collect := func(walked *ebpf.Map) error {
		return eachKey(walked, func(key *K) bool {
			headendVRFScanStepHook(walked, key)
			if drop(key) {
				k := *key
				if walked == main {
					k = canonicalControlKey(k)
				}
				doomed[k] = struct{}{}
			}
			return true
		})
	}
	collectAll := func() error {
		if err := collect(main); err != nil {
			return err
		}
		if owners != nil {
			return collect(owners.m)
		}
		return nil
	}
	removed := map[uint32]int{}
	var err error
	deleteAll := func() {
		for key := range doomed {
			if _, err = deleteHeadendKey(main, owners, &key, "", true, ""); err != nil {
				return
			}
			removed[PK(&key).vrf()]++
		}
	}
	err = collectAll()
	if errors.Is(err, ebpf.ErrIterationAborted) {
		// Keys were deleted under the walks until they gave up: walk again
		// with the writers held off, and delete under the same hold.
		clear(doomed)
		locked(func() {
			if err = collectAll(); err == nil {
				deleteAll()
			}
		})
		return removed, err
	}
	if err != nil {
		return nil, err
	}
	locked(deleteAll)
	return removed, err
}

// headendVRFScanStep, set only by tests, runs at each key of the walks of
// HeadendVRFRefs, HeadendVRFInUse and PurgeHeadendVRFs, with the map
// walked and the key.
var headendVRFScanStep func(m *ebpf.Map, key any)

func headendVRFScanStepHook(m *ebpf.Map, key any) {
	if headendVRFScanStep != nil {
		headendVRFScanStep(m, key)
	}
}

// HighestVRFIDInUse returns the largest vrf_id stored in a map keyed by
// one: the headend maps and the MUP uplink maps, owner maps included. The
// VRF id allocator starts above it, so an id a lost state file forgot is
// not handed to a new VRF while state keyed by it is still in the maps.
func (m *MapOperations) HighestVRFIDInUse() (uint32, error) {
	var highest uint32
	note := func(instance [4]uint8) {
		if id := binary.BigEndian.Uint32(instance[:]); id > highest {
			highest = id
		}
	}
	ownerMap := func(o *entryOwnerMap) *ebpf.Map {
		if o == nil {
			return nil
		}
		return o.m
	}
	for _, scan := range []struct {
		name string
		run  func() error
	}{
		{"headend_v4", func() error {
			return scanInstances(m.objs.HeadendV4Map, func(k *HeadendV4Key) { note(k.Instance) })
		}},
		{"headend_v4_owner", func() error {
			return scanInstances(ownerMap(m.headendV4Owners), func(k *HeadendV4Key) { note(k.Instance) })
		}},
		{"headend_v6", func() error {
			return scanInstances(m.objs.HeadendV6Map, func(k *HeadendV6Key) { note(k.Instance) })
		}},
		{"headend_v6_owner", func() error {
			return scanInstances(ownerMap(m.headendV6Owners), func(k *HeadendV6Key) { note(k.Instance) })
		}},
		{"mup_uplink_v4", func() error {
			return scanInstances(m.objs.MupUplinkV4Map, func(k *MupUplinkV4Key) { note(k.Instance) })
		}},
		{"mup_uplink_v4_owner", func() error {
			return scanInstances(ownerMap(m.mupUplinkV4Owners), func(k *MupUplinkV4Key) { note(k.Instance) })
		}},
		{"mup_uplink_v6", func() error {
			return scanInstances(m.objs.MupUplinkV6Map, func(k *MupUplinkV6Key) { note(k.Instance) })
		}},
		{"mup_uplink_v6_owner", func() error {
			return scanInstances(ownerMap(m.mupUplinkV6Owners), func(k *MupUplinkV6Key) { note(k.Instance) })
		}},
	} {
		if err := scan.run(); err != nil {
			return highest, fmt.Errorf("scan %s: %w", scan.name, err)
		}
	}
	return highest, nil
}

func scanInstances[K any](m *ebpf.Map, fn func(*K)) error {
	if m == nil {
		return nil
	}
	return eachKey(m, func(k *K) bool { fn(k); return true })
}
