// Package headend reconciles owner-scoped forwarding entries for host controllers.
package headend

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"syscall"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// MapOps is the headend surface a desired-set apply needs. It is
// the writes an owner is allowed plus the reads needed to work out what
// that owner already holds. *bpf.MapOperations satisfies it; narrowing it
// keeps this testable without a live BPF collection, and keeps the 101
// methods of MapOperations away from anything plugin-facing. Native backends
// also enumerate headend owners; older backends without those methods can only
// discover reservations that still have a main-map entry.
type MapOps interface {
	ListHeadendV4() (map[string]*bpf.HeadendEntry, error)
	ListHeadendV6() (map[string]*bpf.HeadendEntry, error)
	GetHeadendV4Owner(triggerPrefix string) (bpf.OwnerTag, bool, error)
	GetHeadendV6Owner(triggerPrefix string) (bpf.OwnerTag, bool, error)
	CreateHeadendV4(triggerPrefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	CreateHeadendV6(triggerPrefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	DeleteHeadendV4(triggerPrefix string, requester bpf.OwnerTag) error
	DeleteHeadendV6(triggerPrefix string, requester bpf.OwnerTag) error
}

// VRFMapOps is the part of the headend surface that names a VRF other than
// the global one: entries keyed by {vrf_id, prefix}, and listings of every
// VRF. *bpf.MapOperations satisfies it. A backend without it holds the
// global VRF only, and a declared entry in another VRF is refused with
// ErrGlobalVRFOnly rather than written to the global VRF.
type VRFMapOps interface {
	ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
	ListHeadendV6IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
	ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error)
	GetHeadendV4OwnerIn(vrfID uint32, triggerPrefix string) (bpf.OwnerTag, bool, error)
	GetHeadendV6OwnerIn(vrfID uint32, triggerPrefix string) (bpf.OwnerTag, bool, error)
	CreateHeadendV4In(vrfID uint32, triggerPrefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	CreateHeadendV6In(vrfID uint32, triggerPrefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error
	DeleteHeadendV4In(vrfID uint32, triggerPrefix string, requester bpf.OwnerTag) error
	DeleteHeadendV6In(vrfID uint32, triggerPrefix string, requester bpf.OwnerTag) error
}

// ErrGlobalVRFOnly is an entry outside the global VRF for a backend that
// does not implement VRFMapOps.
var ErrGlobalVRFOnly = errors.New("headend backend holds global VRF entries only")

// ID names one headend entry: its VRF and its trigger prefix.
type ID = bpf.HeadendID

// leaseKey is the lease of one entry. A global entry is leased under its
// prefix, so the key space is the same as before entries had a VRF; an
// entry of another VRF under "vrf <id> <prefix>", which no prefix spells.
func leaseKey(id ID) string { return id.String() }

func leaseKeys(ids []ID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = leaseKey(id)
	}
	return out
}

func sortIDs(ids []ID) {
	sort.Slice(ids, func(i, j int) bool {
		if ids[i].VRF != ids[j].VRF {
			return ids[i].VRF < ids[j].VRF
		}
		return ids[i].Prefix < ids[j].Prefix
	})
}

// Family selects which headend map a desired set applies to.
type Family uint8

const (
	// AFv4 is headend_v4_map, keyed by an IPv4 trigger prefix.
	AFv4 Family = iota
	// AFv6 is headend_v6_map, keyed by an IPv6 trigger prefix.
	AFv6
)

// String renders the family for errors and logs.
func (af Family) String() string {
	if af == AFv6 {
		return "headend_v6"
	}
	return "headend_v4"
}

// leaseKind maps the family onto its lease key space.
func (af Family) leaseKind() ownership.LeaseKind {
	if af == AFv6 {
		return ownership.LeaseHeadendV6
	}
	return ownership.LeaseHeadendV4
}

// Desired is one entry of a declared set: the VRF and trigger prefix,
// and the encap entry it should map to. VRF is a vrf_id; the zero value
// is the global VRF.
type Desired struct {
	VRF           uint32
	TriggerPrefix string
	Entry         *bpf.HeadendEntry
}

// ID is the entry the declaration names.
func (d Desired) ID() ID { return ID{VRF: d.VRF, Prefix: d.TriggerPrefix} }

// Key is the key d is stored under in af: its VRF and its trigger prefix
// in the canonical form every apply writes.
func Key(af Family, d Desired) (ID, error) {
	prefix, err := canonicalPrefix(af, d.TriggerPrefix)
	if err != nil {
		return ID{}, err
	}
	return ID{VRF: d.VRF, Prefix: prefix}, nil
}

// Result reports what a reconcile did. It is returned even when the
// apply fails partway, so a caller can log how far it got.
type Result struct {
	Created int
	Updated int
	Pruned  int
	// Unchanged counts declared entries a diff apply left alone because
	// they already held the declared value. A full apply rewrites every
	// declared entry and leaves this zero.
	Unchanged int
}

// Total is the number of entries the reconcile touched.
func (r Result) Total() int { return r.Created + r.Updated + r.Pruned }

// ApplySet makes the owner's headend entries in one family match
// desired exactly: entries the owner holds but did not declare are pruned,
// declared entries are created or overwritten.
//
// The owner declares the whole set rather than issuing creates and
// deletes, because the core then holds the only copy of the diff. A plugin
// that dies partway through and restarts simply declares the same set
// again and converges, with no need to remember which half of an ordered
// edit sequence it had already sent.
//
// The apply is not a transaction: BPF maps offer no way to make several
// entry writes atomic, so a failure partway leaves earlier writes in
// place. It is safe to retry because it is idempotent -- a repeated apply
// of the same set re-derives the same diff. Ordering is chosen to fail
// safe: prunes run first so a re-pointed prefix never briefly exists twice,
// and entries are applied in sorted order so a retry repeats the same
// sequence rather than a map-iteration reshuffle.
//
// A quota, lease or ownership refusal still removes omitted entries.
// It writes no additions or replacements. Malformed sets change nothing.
//
// This function keeps no state, so every call is a full apply: it reads
// what the owner holds from the maps and rewrites every declared entry.
// Reconciler.ApplySet keeps a record of each owner's last apply and writes
// only the difference.
func ApplySet(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, af Family, desired []Desired, quota int) (Result, error) {
	return applySets(ops, leases, owner, []familySet{{af: af, desired: desired}}, quota)
}

type familySet struct {
	group   bool // full fallback for an atomic group replacement
	af      Family
	desired []Desired
	byID    map[ID]*bpf.HeadendEntry
	// keys is every declared key, in declaration order.
	keys []ID
	// base is the record of the owner's last apply in this family that
	// this one is a diff against. Nil for a full apply, which reads what
	// the owner holds from the maps instead.
	base *appliedSet
	// write is the declared keys this apply writes, in sorted order: every
	// declared key on a full apply, the added and changed ones on a diff.
	write []ID
	// stale is what the owner holds and did not declare, in sorted order.
	stale   []ID
	taken   []string
	current map[ID]struct{}
}

// holds reports whether the owner held key before this apply: per the
// record on a diff, per the maps on a full apply.
func (x *familySet) holds(key ID) bool {
	if x.base != nil {
		_, ok := x.base.entries[key]
		return ok
	}
	_, ok := x.current[key]
	return ok
}

// planWrites picks the declared keys the apply writes, in sorted order so
// a retry repeats the same sequence. A full apply writes every one, which
// is also what repairs an entry changed behind the reconciler's back. A
// diff skips an entry whose recorded value is the declared one.
func (x *familySet) planWrites() {
	if x.base == nil {
		x.write = slices.Clone(x.keys)
		sortIDs(x.write)
		return
	}
	x.write = nil
	for _, key := range x.keys {
		if old, ok := x.base.entries[key]; ok && old == *x.byID[key] {
			continue
		}
		x.write = append(x.write, key)
	}
	sortIDs(x.write)
}

// planPrunes lists what the owner holds and did not declare.
func (x *familySet) planPrunes() {
	if x.base != nil {
		x.stale = undeclared(x.base.entries, x.byID)
		return
	}
	x.stale = undeclared(x.current, x.byID)
}

func undeclared[V any](held map[ID]V, declared map[ID]*bpf.HeadendEntry) []ID {
	var out []ID
	for key := range held {
		if _, keep := declared[key]; !keep {
			out = append(out, key)
		}
	}
	sortIDs(out)
	return out
}

// heldCount reports how many entries the owner holds in a family the
// apply does not declare, for the quota.
type heldCount func(Family) (int, error)

// scanHeld counts from the maps.
func scanHeld(ops MapOps, owner bpf.OwnerTag) heldCount {
	return func(af Family) (int, error) {
		held, err := ownedIDs(ops, owner, af)
		return len(held), err
	}
}

// prepareFamilySets validates the declared sets, fills byID and keys for
// each, and refuses a total above quota. A set's keys are appended to
// whatever the set already carries, so every key of every set is counted.
// Families no set declares are counted through held.
func prepareFamilySets(ops MapOps, sets []familySet, quota int, held heldCount) error {
	var present [2]bool
	total := 0
	for i := range sets {
		if err := prepareFamilySet(ops, &sets[i], &present); err != nil {
			return err
		}
		total += len(sets[i].keys)
	}
	// A policy refusal can still apply removals. Validate every family first.
	for i := range sets {
		if err := enforceCapacity(ops, sets[i].af, len(sets[i].keys)); err != nil {
			return err
		}
	}
	if quota < 0 {
		return nil
	}
	undeclared, err := countUndeclaredHeld(held, present)
	if err != nil {
		return err
	}
	return enforceEntryQuota(total+undeclared, quota)
}

// prepareFamilySet fills one set's byID and keys from its desired entries
// and marks its family present. What it filled stays in place when an
// entry is refused.
func prepareFamilySet(ops MapOps, x *familySet, present *[2]bool) error {
	if x.af != AFv4 && x.af != AFv6 {
		return fmt.Errorf("invalid headend family %d", x.af)
	}
	present[x.af] = true
	x.byID = make(map[ID]*bpf.HeadendEntry, len(x.desired))
	for _, d := range x.desired {
		if err := addDesiredEntry(ops, x, d); err != nil {
			return err
		}
	}
	return nil
}

// addDesiredEntry validates one desired entry and records it in the set's
// byID and keys.
func addDesiredEntry(ops MapOps, x *familySet, d Desired) error {
	prefix, err := canonicalPrefix(x.af, d.TriggerPrefix)
	if err != nil {
		return err
	}
	if d.Entry == nil {
		return fmt.Errorf("apply %s set: nil entry for %q", x.af, d.TriggerPrefix)
	}
	key := ID{VRF: d.VRF, Prefix: prefix}
	if key.VRF != vrf.GlobalVRFID && !holdsVRFs(ops) {
		return fmt.Errorf("apply %s set: %s: %w", x.af, key, ErrGlobalVRFOnly)
	}
	if _, dup := x.byID[key]; dup {
		return fmt.Errorf("apply %s set: %q declared twice", x.af, key)
	}
	x.byID[key] = d.Entry
	x.keys = append(x.keys, key)
	return nil
}

// countUndeclaredHeld counts what the owner holds in the families no set
// declares, in family order.
func countUndeclaredHeld(held heldCount, present [2]bool) (int, error) {
	total := 0
	for _, af := range []Family{AFv4, AFv6} {
		if present[af] {
			continue
		}
		n, err := held(af)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// CapacityOps reports how many entries each headend map holds at most.
// *bpf.MapOperations satisfies it. A backend without it is not checked.
type CapacityOps interface {
	HeadendV4Capacity() int
	HeadendV6Capacity() int
}

// enforceCapacity refuses an owner holding more entries of a family than
// its map can hold, whatever its quota, before any additions. The
// map is shared by every writer, so such a set could only be written in
// part, filling the map for all of them on the way, and its every retry
// would write the same part again.
func enforceCapacity(ops MapOps, af Family, n int) error {
	c, ok := ops.(CapacityOps)
	if !ok {
		return nil
	}
	capacity, what := c.HeadendV4Capacity(), "headend v4 entries (the map's capacity)"
	if af == AFv6 {
		capacity, what = c.HeadendV6Capacity(), "headend v6 entries (the map's capacity)"
	}
	if capacity > 0 && n > capacity {
		return &MapFullError{Family: af, err: &ownership.QuotaError{What: what, Declared: n, Quota: capacity}}
	}
	return nil
}

// enforceEntryQuota refuses a total above quota.
func enforceEntryQuota(total, quota int) error {
	if total > quota {
		return &ownership.QuotaError{What: "headend entries", Declared: total, Quota: quota}
	}
	return nil
}

// checkSetOwnership prevents new values from being written when a key
// it is about to write belongs to someone else. A key a diff leaves alone
// is the owner's by its record; its lease is still checked when the apply
// takes the leases of the whole declared set.
func checkSetOwnership(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet) error {
	for _, x := range sets {
		for _, key := range x.write {
			if leases != nil {
				if holder, held := leases.HolderOf(x.af.leaseKind(), leaseKey(key)); held && holder != owner {
					return &ownership.LeaseError{Kind: x.af.leaseKind(), Key: leaseKey(key), Holder: holder}
				}
			}
			holder, found, err := ownerForWrite(ops, x.af, key, owner)
			if err != nil {
				return fmt.Errorf("read %s owner of %q: %w", x.af, key, err)
			}
			if found && holder != owner {
				return ownerConflict(x.af, key, holder, owner)
			}
		}
	}
	return nil
}

// releasePending frees the leases of every declared key no set's owner held
// before the apply, for a failure that stops the apply partway.
func releasePending(leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet) {
	for i := range sets {
		releaseUnwritten(leases, &sets[i], sets[i].keys, owner)
	}
}

func pruneStaleHeadends(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet, res *Result) error {
	for _, x := range sets {
		for _, key := range x.stale {
			if err := deleteHeadend(ops, x.af, key, owner); err != nil {
				releasePending(leases, owner, sets)
				return fmt.Errorf("apply %s set: prune %q: %w", x.af, key, err)
			}
			if leases != nil {
				leases.Release(x.af.leaseKind(), leaseKey(key), owner)
			}
			res.Pruned++
		}
		// What only a scan finds is left to a full apply: a diff knows
		// nothing beyond its record.
		if x.base != nil {
			continue
		}
		n, err := pruneUnlisted(ops, x.af, owner)
		res.Pruned += n
		if err != nil {
			releasePending(leases, owner, sets)
			return fmt.Errorf("apply %s set: %w", x.af, err)
		}
	}
	return nil
}

func writeDesiredHeadends(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet, res *Result) error {
	for i := range sets {
		x := &sets[i]
		for j, key := range x.write {
			if err := createHeadend(ops, x.af, key, x.byID[key], owner); err != nil {
				releaseUnwritten(leases, x, x.write[j:], owner)
				releasePending(leases, owner, sets[i+1:])
				return fmt.Errorf("apply %s set: write %q: %w", x.af, key, err)
			}
			if x.holds(key) {
				res.Updated++
			} else {
				res.Created++
			}
		}
		res.Unchanged += len(x.keys) - len(x.write)
	}
	return nil
}

// applySets is the stateless apply: every family in full, against what
// the maps say the owner holds.
func applySets(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet, quota int) (Result, error) {
	res, _, err := applyFamilySets(ops, leases, owner, sets, quota, scanHeld(ops, owner))
	return res, err
}

// applyFamilySets checks the entire declaration before applying it.
// A failed group replacement must preserve the previous group, even when
// ApplyDelta had to fall back to the complete set.
//
// touched reports whether a failure came after the apply began to change
// the maps. Before that the maps are as they were; after it, what the
// owner holds is known only by reading them again.
func applyFamilySets(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet, quota int, held heldCount) (res Result, touched bool, err error) {
	if owner == "" {
		return res, false, bpf.ErrEmptyOwner
	}
	if ops == nil {
		return res, false, errors.New("apply headend set: nil map ops")
	}
	err = prepareFamilySets(ops, sets, quota, held)
	var over *ownership.QuotaError
	if err != nil && !errors.As(err, &over) {
		return res, false, err
	}
	for i := range sets {
		sets[i].planWrites()
	}
	if err == nil {
		err = checkSetOwnership(ops, leases, owner, sets)
	}
	if err == nil {
		err = takeSetLeases(ops, leases, owner, sets)
	}
	if err != nil {
		return pruneRefused(ops, leases, owner, sets, err, over != nil)
	}
	if err := pruneStaleHeadends(ops, leases, owner, sets, &res); err != nil {
		return res, true, err
	}
	if err := writeDesiredHeadends(ops, leases, owner, sets, &res); err != nil {
		return res, true, err
	}
	return res, false, nil
}

// pruneRefused trusts only the omission of a key from a valid set. A
// read failure is not a policy decision. Report it without changing maps.
func pruneRefused(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet, refusal error, over bool) (res Result, touched bool, err error) {
	group := len(sets) > 0 && sets[0].group
	if !over && (group || (!errors.Is(refusal, bpf.ErrEntryOwnerMismatch) && !errors.Is(refusal, ownership.ErrLeaseHeld))) {
		return res, false, refusal
	}
	if err := planSetRemovals(ops, owner, sets); err != nil {
		return res, false, errors.Join(refusal, err)
	}
	if !hasRemovals(sets) {
		return res, false, refusal
	}
	var shrink bool
	if over {
		shrink, err = onlyRemoves(ops, sets)
		if err != nil {
			return res, false, errors.Join(refusal, err)
		}
	}
	if shrink {
		// The quota was lowered. Retake leases for the unchanged entries,
		// but never rewrite them or add a new key above the limit.
		for i := range sets {
			sets[i].write = nil
		}
		refusal = takeSetLeases(ops, leases, owner, sets)
		if refusal == nil {
			for _, x := range sets {
				res.Unchanged += len(x.keys)
			}
		}
	}
	if group && refusal != nil {
		return res, false, refusal
	}
	err = pruneStaleHeadends(ops, leases, owner, sets, &res)
	return res, true, errors.Join(refusal, err)
}

func hasRemovals(sets []familySet) bool {
	for _, x := range sets {
		if len(x.stale) > 0 {
			return true
		}
	}
	return false
}

// A full apply has no record to compare with. Read the retained values
// only when a shrinking set would otherwise exceed the quota.
func onlyRemoves(ops MapOps, sets []familySet) (bool, error) {
	for _, x := range sets {
		for _, k := range x.write {
			if x.base != nil || !x.holds(k) {
				return false, nil
			}
		}
	}
	for _, x := range sets {
		if len(x.write) == 0 {
			continue
		}
		entries, err := listEntries(ops, x.af)
		if err != nil {
			return false, err
		}
		for _, k := range x.write {
			if entries[k] == nil || *entries[k] != *x.byID[k] {
				return false, nil
			}
		}
	}
	return true, nil
}

// takeSetLeases leases every declared key and works out what each family
// prunes. On failure it releases what it took.
func takeSetLeases(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, sets []familySet) error {
	rollback := func() {
		for i, x := range sets {
			releaseAll(leases, x.af, x.taken, owner)
			sets[i].taken = nil
		}
	}
	for i := range sets {
		if leases != nil {
			var err error
			sets[i].taken, err = leases.AcquireAll(sets[i].af.leaseKind(), leaseKeys(sets[i].keys), owner)
			if err != nil {
				rollback()
				return err
			}
		}
	}
	if err := planSetRemovals(ops, owner, sets); err != nil {
		rollback()
		return err
	}
	return nil
}

func planSetRemovals(ops MapOps, owner bpf.OwnerTag, sets []familySet) error {
	for i := range sets {
		if sets[i].base == nil && sets[i].current == nil {
			var err error
			sets[i].current, err = ownedIDs(ops, owner, sets[i].af)
			if err != nil {
				return err
			}
		}
		sets[i].planPrunes()
	}
	return nil
}

// PruneOwner removes every headend entry an owner holds in one
// family, in every VRF. It is the flush an unregistering plugin runs, and
// equivalent to applying an empty set except that it does not take leases
// first.
func PruneOwner(ops MapOps, leases *ownership.Leases, owner bpf.OwnerTag, af Family) (int, error) {
	if owner == "" {
		return 0, bpf.ErrEmptyOwner
	}
	if ops == nil {
		return 0, errors.New("prune headend owner: nil map ops")
	}
	if af != AFv4 && af != AFv6 {
		return 0, fmt.Errorf("invalid headend family %d", af)
	}
	current, err := ownedIDs(ops, owner, af)
	if err != nil {
		return 0, err
	}
	keys := make([]ID, 0, len(current))
	for key := range current {
		keys = append(keys, key)
	}
	sortIDs(keys)
	var pruned int
	for _, key := range keys {
		if err := deleteHeadend(ops, af, key, owner); err != nil {
			return pruned, fmt.Errorf("prune %s owner %q: %q: %w", af, owner, key, err)
		}
		if leases != nil {
			leases.Release(af.leaseKind(), leaseKey(key), owner)
		}
		pruned++
	}
	n, err := pruneUnlisted(ops, af, owner)
	return pruned + n, err
}

// pruneUnlisted removes what owner holds under keys no inventory can name:
// a malformed key in a native map. An owner pruned or re-applied this way
// leaves nothing behind.
func pruneUnlisted(ops MapOps, af Family, owner bpf.OwnerTag) (int, error) {
	unlisted, ok := ops.(interface {
		PruneUnlistedHeadendV4(bpf.OwnerTag) (int, error)
		PruneUnlistedHeadendV6(bpf.OwnerTag) (int, error)
	})
	if !ok {
		return 0, nil
	}
	if af == AFv6 {
		return unlisted.PruneUnlistedHeadendV6(owner)
	}
	return unlisted.PruneUnlistedHeadendV4(owner)
}

// releaseAll frees the leases on keys that were never written, so a lease
// never outlives the entry it was taken for. keys are lease keys.
func releaseAll(leases *ownership.Leases, af Family, keys []string, owner bpf.OwnerTag) {
	if leases == nil {
		return
	}
	for _, key := range keys {
		leases.Release(af.leaseKind(), key, owner)
	}
}

// releaseUnwritten frees the leases on declared keys the owner has no
// entry for, leaving alone the ones it already holds from an earlier
// apply. A lease dropped for a key whose entry is still installed would
// let another owner take a key it cannot actually write.
func releaseUnwritten(leases *ownership.Leases, x *familySet, keys []ID, owner bpf.OwnerTag) {
	if leases == nil {
		return
	}
	for _, key := range keys {
		if x.holds(key) {
			continue
		}
		leases.Release(x.af.leaseKind(), leaseKey(key), owner)
	}
}

// OwnedEntries returns what one owner holds in a family, every VRF, in
// the form a declaration has.
//
// It is what lets the host re-state an owner's own entries as a desired
// set: narrowing a plugin's scope means applying the subset that is still
// inside it, and the reconcile prunes the rest.
func OwnedEntries(ops MapOps, owner bpf.OwnerTag, af Family) ([]Desired, error) {
	if owner == "" {
		return nil, bpf.ErrEmptyOwner
	}
	if ops == nil {
		return nil, errors.New("owned headend entries: nil map ops")
	}
	if af != AFv4 && af != AFv6 {
		return nil, fmt.Errorf("invalid headend family %d", af)
	}
	entries, err := listEntries(ops, af)
	if err != nil {
		return nil, err
	}
	owned, err := ownedIDs(ops, owner, af)
	if err != nil {
		return nil, err
	}
	keys := make([]ID, 0, len(owned))
	for key := range owned {
		keys = append(keys, key)
	}
	return desiredOf(entries, keys), nil
}

// EntriesByOwner is OwnedEntries for every owner of a family at once, from
// one listing of the map and its owners. An entry with no recorded owner is
// left out.
func EntriesByOwner(ops MapOps, af Family) (map[bpf.OwnerTag][]Desired, error) {
	if ops == nil {
		return nil, errors.New("headend entries by owner: nil map ops")
	}
	if af != AFv4 && af != AFv6 {
		return nil, fmt.Errorf("invalid headend family %d", af)
	}
	entries, err := listEntries(ops, af)
	if err != nil {
		return nil, err
	}
	v := perVRF(ops)
	list := v.ListHeadendV4OwnerIDs
	if af == AFv6 {
		list = v.ListHeadendV6OwnerIDs
	}
	owners, err := list()
	if err != nil {
		return nil, fmt.Errorf("list %s owners: %w", af, err)
	}
	keys := make(map[bpf.OwnerTag][]ID)
	for key, owner := range owners {
		if owner != "" {
			keys[owner] = append(keys[owner], key)
		}
	}
	out := make(map[bpf.OwnerTag][]Desired, len(keys))
	for owner, held := range keys {
		if desired := desiredOf(entries, held); len(desired) > 0 {
			out[owner] = desired
		}
	}
	return out, nil
}

// desiredOf returns the entries of keys that are present, in key order, as
// copies in the form a declaration has. It sorts keys.
func desiredOf(entries map[ID]*bpf.HeadendEntry, keys []ID) []Desired {
	sortIDs(keys)
	out := make([]Desired, 0, len(keys))
	for _, key := range keys {
		entry, ok := entries[key]
		if !ok || entry == nil {
			continue
		}
		copied := *entry
		// The map writer derives coverage independently of the owner's
		// declaration. A change to it alone must not trigger a rewrite.
		copied.Flags &^= bpf.HeadendFlagCoversLocal
		out = append(out, Desired{VRF: key.VRF, TriggerPrefix: key.Prefix, Entry: &copied})
	}
	return out
}

// perVRF returns ops as a VRFMapOps: ops itself when it implements one,
// otherwise an adapter that holds the global VRF only. Every helper below
// reads and writes through it, so none of them branches on the backend.
func perVRF(ops MapOps) VRFMapOps {
	if v, ok := ops.(VRFMapOps); ok {
		return v
	}
	return globalOnly{ops}
}

// holdsVRFs reports whether ops can hold an entry outside the global VRF.
func holdsVRFs(ops MapOps) bool {
	_, legacy := perVRF(ops).(globalOnly)
	return !legacy
}

// globalOnly adapts a backend keyed by prefix alone. It is the global VRF:
// an operation naming another VRF fails with ErrGlobalVRFOnly.
type globalOnly struct{ MapOps }

func (g globalOnly) only(vrfID uint32, prefix string) error {
	if vrfID != vrf.GlobalVRFID {
		return fmt.Errorf("%s: %w", ID{VRF: vrfID, Prefix: prefix}, ErrGlobalVRFOnly)
	}
	return nil
}

func globalIDs[V any](in map[string]V, err error) (map[ID]V, error) {
	if err != nil {
		return nil, err
	}
	out := make(map[ID]V, len(in))
	for prefix, v := range in {
		out[ID{Prefix: prefix}] = v
	}
	return out, nil
}

func (g globalOnly) ListHeadendV4IDs() (map[ID]*bpf.HeadendEntry, error) {
	return globalIDs(g.ListHeadendV4())
}
func (g globalOnly) ListHeadendV6IDs() (map[ID]*bpf.HeadendEntry, error) {
	return globalIDs(g.ListHeadendV6())
}

// ownerIDs lists the owners from the backend's own inventory when it has
// one, which also finds owner records whose entry is gone; otherwise from
// the entries it lists.
func (g globalOnly) ownerIDs(v6 bool) (map[ID]bpf.OwnerTag, error) {
	if inventory, ok := g.MapOps.(interface {
		ListHeadendV4Owners() (map[string]bpf.OwnerTag, error)
		ListHeadendV6Owners() (map[string]bpf.OwnerTag, error)
	}); ok {
		if v6 {
			return globalIDs(inventory.ListHeadendV6Owners())
		}
		return globalIDs(inventory.ListHeadendV4Owners())
	}
	list, get := g.ListHeadendV4, g.GetHeadendV4Owner
	if v6 {
		list, get = g.ListHeadendV6, g.GetHeadendV6Owner
	}
	entries, err := list()
	if err != nil {
		return nil, err
	}
	out := make(map[ID]bpf.OwnerTag)
	for prefix := range entries {
		holder, ok, err := get(prefix)
		if err != nil {
			return nil, fmt.Errorf("read owner of %q: %w", prefix, err)
		}
		if ok {
			out[ID{Prefix: prefix}] = holder
		}
	}
	return out, nil
}

func (g globalOnly) ListHeadendV4OwnerIDs() (map[ID]bpf.OwnerTag, error) { return g.ownerIDs(false) }
func (g globalOnly) ListHeadendV6OwnerIDs() (map[ID]bpf.OwnerTag, error) { return g.ownerIDs(true) }
func (g globalOnly) GetHeadendV4OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	if err := g.only(v, p); err != nil {
		return "", false, err
	}
	return g.GetHeadendV4Owner(p)
}
func (g globalOnly) GetHeadendV6OwnerIn(v uint32, p string) (bpf.OwnerTag, bool, error) {
	if err := g.only(v, p); err != nil {
		return "", false, err
	}
	return g.GetHeadendV6Owner(p)
}
func (g globalOnly) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if err := g.only(v, p); err != nil {
		return err
	}
	return g.CreateHeadendV4(p, e, o)
}
func (g globalOnly) CreateHeadendV6In(v uint32, p string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if err := g.only(v, p); err != nil {
		return err
	}
	return g.CreateHeadendV6(p, e, o)
}
func (g globalOnly) DeleteHeadendV4In(v uint32, p string, o bpf.OwnerTag) error {
	if err := g.only(v, p); err != nil {
		return err
	}
	return g.DeleteHeadendV4(p, o)
}
func (g globalOnly) DeleteHeadendV6In(v uint32, p string, o bpf.OwnerTag) error {
	if err := g.only(v, p); err != nil {
		return err
	}
	return g.DeleteHeadendV6(p, o)
}

// listEntries reads one family's entries of every VRF the backend holds.
func listEntries(ops MapOps, af Family) (map[ID]*bpf.HeadendEntry, error) {
	v := perVRF(ops)
	list := v.ListHeadendV4IDs
	if af == AFv6 {
		list = v.ListHeadendV6IDs
	}
	entries, err := list()
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", af, err)
	}
	return entries, nil
}

// ownedIDs returns the entries reserved by owner in one family. Entries
// with no recorded owner are left alone: claiming them here would let a
// plugin prune state it never wrote. Native maps enumerate ownership
// independently of live entries, so failed owner deletions remain
// discoverable after restart.
func ownedIDs(ops MapOps, owner bpf.OwnerTag, af Family) (map[ID]struct{}, error) {
	v := perVRF(ops)
	list := v.ListHeadendV4OwnerIDs
	if af == AFv6 {
		list = v.ListHeadendV6OwnerIDs
	}
	owners, err := list()
	if err != nil {
		return nil, fmt.Errorf("list %s owners: %w", af, err)
	}
	out := make(map[ID]struct{})
	for key, holder := range owners {
		if holder == owner {
			out[key] = struct{}{}
		}
	}
	return out, nil
}

// A pinned map can contain an entry without a recorded owner. Use the
// same protection as the writer before pruning a previous declaration.
func ownerForWrite(ops MapOps, af Family, key ID, requester bpf.OwnerTag) (bpf.OwnerTag, bool, error) {
	if m, ok := ops.(interface {
		HeadendOwnerForWrite(ID, bpf.OwnerTag) (bpf.OwnerTag, bool, error)
	}); ok {
		return m.HeadendOwnerForWrite(key, requester)
	}
	return getOwner(ops, af, key)
}

// getOwner reads the owner recorded for one entry.
func getOwner(ops MapOps, af Family, key ID) (bpf.OwnerTag, bool, error) {
	v := perVRF(ops)
	if af == AFv6 {
		return v.GetHeadendV6OwnerIn(key.VRF, key.Prefix)
	}
	return v.GetHeadendV4OwnerIn(key.VRF, key.Prefix)
}

// MapFullError identifies the family whose map refused a headend write.
// A controller may be able to free space in that family and retry.
type MapFullError struct {
	Family Family
	err    error
}

func (e *MapFullError) Error() string { return e.err.Error() }
func (e *MapFullError) Unwrap() error { return e.err }

func createHeadend(ops MapOps, af Family, key ID, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	v := perVRF(ops)
	create := v.CreateHeadendV4In
	if af == AFv6 {
		create = v.CreateHeadendV6In
	}
	err := create(key.VRF, key.Prefix, entry, owner)
	// A new key can fill the owner hash (E2BIG) before the trie (ENOSPC).
	if errors.Is(err, syscall.E2BIG) || errors.Is(err, syscall.ENOSPC) {
		return &MapFullError{Family: af, err: err}
	}
	return err
}

// deleteHeadend removes one entry from the family's map.
func deleteHeadend(ops MapOps, af Family, key ID, owner bpf.OwnerTag) error {
	v := perVRF(ops)
	if af == AFv6 {
		return v.DeleteHeadendV6In(key.VRF, key.Prefix, owner)
	}
	return v.DeleteHeadendV4In(key.VRF, key.Prefix, owner)
}

var _ CapacityOps = (*bpf.MapOperations)(nil)
