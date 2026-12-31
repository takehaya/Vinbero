package headend

import (
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/ownership"
)

// Writer is the incremental headend surface used by built-in appliers. The
// methods without a VRF write the global VRF; the ...In methods name one.
// Owner reads support migration from a previous owner format; removal still
// checks the observed owner, so migration cannot delete a concurrent
// replacement. *bpf.MapOperations and *Reconciler satisfy it.
type Writer interface {
	CreateHeadendV4(string, *bpf.HeadendEntry, bpf.OwnerTag) error
	CreateHeadendV6(string, *bpf.HeadendEntry, bpf.OwnerTag) error
	DeleteHeadendV4(string, bpf.OwnerTag) error
	DeleteHeadendV6(string, bpf.OwnerTag) error
	GetHeadendV4Owner(string) (bpf.OwnerTag, bool, error)
	GetHeadendV6Owner(string) (bpf.OwnerTag, bool, error)
	CreateHeadendV4In(uint32, string, *bpf.HeadendEntry, bpf.OwnerTag) error
	CreateHeadendV6In(uint32, string, *bpf.HeadendEntry, bpf.OwnerTag) error
	DeleteHeadendV4In(uint32, string, bpf.OwnerTag) error
	DeleteHeadendV6In(uint32, string, bpf.OwnerTag) error
	GetHeadendV4OwnerIn(uint32, string) (bpf.OwnerTag, bool, error)
	GetHeadendV6OwnerIn(uint32, string) (bpf.OwnerTag, bool, error)
}

// Reconciler serializes each owner's declarations and incremental writes against
// the same maps and leases. Share one instance across all participating writers.
// It does not select between competing intents: another owner's key is refused.
// Operator RPCs may still write directly to MapOps, whose owner checks remain
// authoritative; this lock is not a transaction with those external writers.
//
// It also records what each owner's last successful set apply left in each
// family, and applies the owner's next declaration as a diff against that
// record: added and changed entries are written, removed ones deleted, and
// the rest left alone. A declaration is applied in full instead, reading
// what the owner holds from the maps, when there is no record (the first
// apply after the reconciler is created, or after ForgetApplied), when the
// last full apply of that family is older than the full-apply interval,
// and after an apply that failed once it had changed the maps.
type Reconciler struct {
	gateMu   sync.Mutex
	gateRefs map[string]map[bpf.OwnerTag]int
	// mu guards owners, applied, stamps, fullEvery and now. A record in
	// applied is read and changed only under its owner's lock.
	mu      sync.Mutex
	owners  map[bpf.OwnerTag]*ownerLock
	applied map[bpf.OwnerTag]*ownerApplied
	// stamps is the last Stamp handed out, to any owner.
	stamps    Stamp
	fullEvery time.Duration
	now       func() time.Time
	maps      MapOps
	leases    *ownership.Leases
}

type ownerLock struct {
	mu   sync.Mutex
	refs int
}

func NewReconciler(maps MapOps, leases *ownership.Leases) (*Reconciler, error) {
	if maps == nil {
		return nil, fmt.Errorf("headend reconciler: nil map ops")
	}
	if leases == nil {
		leases = ownership.NewLeases()
	}
	return &Reconciler{
		maps: maps, leases: leases,
		owners:    make(map[bpf.OwnerTag]*ownerLock),
		applied:   make(map[bpf.OwnerTag]*ownerApplied),
		fullEvery: DefaultFullApplyInterval,
		now:       time.Now,
	}, nil
}

// lockOwner excludes a same-owner incremental update from a full-set diff.
// Different owners reserve contested keys through leases. In particular a BGP
// watch callback must not wait for a plugin's full-map scan on unrelated keys.
// Reference counting removes idle locks, including owners of withdrawn MUP routes.
func (r *Reconciler) lockOwner(owner bpf.OwnerTag) func() {
	r.mu.Lock()
	l := r.owners[owner]
	if l == nil {
		l = &ownerLock{}
		r.owners[owner] = l
	}
	l.refs++
	r.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		r.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(r.owners, owner)
		}
		r.mu.Unlock()
	}
}

// Leases returns the shared table, also used for advertisement ownership and
// per-owner accounting. Headend mutations must go through the reconciler.
func (r *Reconciler) Leases() *ownership.Leases { return r.leases }

// ApplySet makes the owner's entries in one family match desired, as
// ApplySet does, applying it as a diff against the owner's record when it
// has a fresh one.
func (r *Reconciler) ApplySet(owner bpf.OwnerTag, af Family, desired []Desired, quota int) (Result, error) {
	unlock := r.lockOwner(owner)
	defer unlock()
	res, _, err := r.applyRecorded(owner, []familySet{{af: af, desired: desired}}, quota)
	return res, err
}

// ApplySets replaces both families under one owner lock, reserving all desired
// keys before writing additions. A policy refusal still prunes omitted keys.
func (r *Reconciler) ApplySets(owner bpf.OwnerTag, v4, v6 []Desired, quota int) (Result, error) {
	unlock := r.lockOwner(owner)
	defer unlock()
	res, _, err := r.applyRecorded(owner, []familySet{{af: AFv4, desired: v4}, {af: AFv6, desired: v6}}, quota)
	return res, err
}

// HasOwner reports whether pruning this owner can still remove headends.
// Native owner maps include keys that cannot be listed as trigger prefixes.
func (r *Reconciler) HasOwner(owner bpf.OwnerTag) (bool, error) {
	if owner == "" {
		return false, bpf.ErrEmptyOwner
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	if raw, ok := r.maps.(interface {
		HasHeadendOwner(bpf.OwnerTag) (bool, error)
	}); ok {
		return raw.HasHeadendOwner(owner)
	}
	for _, af := range []Family{AFv4, AFv6} {
		keys, err := ownedIDs(r.maps, owner, af)
		if err != nil || len(keys) > 0 {
			return len(keys) > 0, err
		}
	}
	return false, nil
}

// OwnedCount counts the owner's entries of every VRF, including persistent
// reservations whose main entry was removed before a failed owner deletion.
func (r *Reconciler) OwnedCount(owner bpf.OwnerTag, af Family) (int, error) {
	if owner == "" {
		return 0, bpf.ErrEmptyOwner
	}
	if af != AFv4 && af != AFv6 {
		return 0, fmt.Errorf("invalid headend family %d", af)
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	keys, err := ownedIDs(r.maps, owner, af)
	return len(keys), err
}

func (r *Reconciler) PruneOwner(owner bpf.OwnerTag, af Family) (int, error) {
	unlock := r.lockOwner(owner)
	defer unlock()
	r.forget(owner, af)
	return PruneOwner(r.maps, r.leases, owner, af)
}

// AppliedEntries reads just this owner's record. A partial write invalidates
// it, so recover the surviving entries from the maps in that case.
func (r *Reconciler) AppliedEntries(owner bpf.OwnerTag, af Family) ([]Desired, error) {
	if owner == "" || (af != AFv4 && af != AFv6) {
		return nil, fmt.Errorf("invalid headend owner or family")
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	rec := r.record(owner, af)
	if rec == nil || rec.entries == nil {
		now, every := r.clock()
		if n, err := r.heldFor(owner, now, every)(af); err != nil || n == 0 {
			return nil, err
		}
		return OwnedEntries(r.maps, owner, af)
	}
	out := make([]Desired, 0, len(rec.entries))
	for id, e := range rec.entries {
		out = append(out, Desired{VRF: id.VRF, TriggerPrefix: id.Prefix, Entry: &e})
	}
	return out, nil
}

func (r *Reconciler) OwnedEntries(owner bpf.OwnerTag, af Family) ([]Desired, error) {
	unlock := r.lockOwner(owner)
	defer unlock()
	return OwnedEntries(r.maps, owner, af)
}

// EntriesByOwner lists what every owner holds in a family (see the function
// of that name). It takes no owner's lock: a write running meanwhile may or
// may not show. It is for reading what an earlier run left, before those
// owners write again.
func (r *Reconciler) EntriesByOwner(af Family) (map[bpf.OwnerTag][]Desired, error) {
	return EntriesByOwner(r.maps, af)
}

func (r *Reconciler) CreateHeadendV4(prefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return r.put(AFv4, ID{Prefix: prefix}, entry, owner)
}

func (r *Reconciler) CreateHeadendV6(prefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return r.put(AFv6, ID{Prefix: prefix}, entry, owner)
}

// CreateHeadendV4In writes one entry of vrfID. A backend without VRFMapOps
// refuses a VRF other than the global one.
func (r *Reconciler) CreateHeadendV4In(vrfID uint32, prefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return r.put(AFv4, ID{VRF: vrfID, Prefix: prefix}, entry, owner)
}

func (r *Reconciler) CreateHeadendV6In(vrfID uint32, prefix string, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return r.put(AFv6, ID{VRF: vrfID, Prefix: prefix}, entry, owner)
}

// put touches only the named key. A built-in route update must not scan the
// whole map or replace the other prefixes held by that built-in's owner.
func (r *Reconciler) put(af Family, id ID, entry *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	if owner == "" {
		return bpf.ErrEmptyOwner
	}
	prefix, err := canonicalPrefix(af, id.Prefix)
	if err != nil {
		return err
	}
	key := ID{VRF: id.VRF, Prefix: prefix}
	if entry == nil {
		return fmt.Errorf("write %s: nil entry for %q", af, key)
	}
	unlock := r.lockOwner(owner)
	defer unlock()
	// A write outside the owner's set: its record no longer says what it holds.
	r.forget(owner, af)
	currentOwner, found, err := getOwner(r.maps, af, key)
	if err != nil {
		return err
	}
	if found && currentOwner != owner {
		return ownerConflict(af, key, currentOwner, owner)
	}
	taken, err := r.leases.AcquireAll(af.leaseKind(), []string{leaseKey(key)}, owner)
	if err != nil {
		return err
	}
	if err := createHeadend(r.maps, af, key, entry, owner); err != nil {
		// A pinned entry adopted by this call still needs its lease if an
		// update fails. A failed creation of a new key needs no reservation.
		if !found {
			releaseAll(r.leases, af, taken, owner)
		}
		return err
	}
	return nil
}

func (r *Reconciler) DeleteHeadendV4(prefix string, owner bpf.OwnerTag) error {
	return r.remove(AFv4, ID{Prefix: prefix}, owner)
}

func (r *Reconciler) DeleteHeadendV6(prefix string, owner bpf.OwnerTag) error {
	return r.remove(AFv6, ID{Prefix: prefix}, owner)
}

func (r *Reconciler) DeleteHeadendV4In(vrfID uint32, prefix string, owner bpf.OwnerTag) error {
	return r.remove(AFv4, ID{VRF: vrfID, Prefix: prefix}, owner)
}

func (r *Reconciler) DeleteHeadendV6In(vrfID uint32, prefix string, owner bpf.OwnerTag) error {
	return r.remove(AFv6, ID{VRF: vrfID, Prefix: prefix}, owner)
}

func (r *Reconciler) remove(af Family, id ID, owner bpf.OwnerTag) error {
	if owner == "" {
		return bpf.ErrEmptyOwner
	}
	prefix, err := canonicalPrefix(af, id.Prefix)
	if err != nil {
		return err
	}
	key := ID{VRF: id.VRF, Prefix: prefix}
	unlock := r.lockOwner(owner)
	defer unlock()
	r.forget(owner, af)
	currentOwner, found, err := getOwner(r.maps, af, key)
	if err != nil {
		return err
	}
	if found && currentOwner != owner {
		return ownerConflict(af, key, currentOwner, owner)
	}
	// Even an absent key may be reserved by another owner's in-flight
	// creation. Do not delete its main entry before its owner record lands.
	taken, err := r.leases.AcquireAll(af.leaseKind(), []string{leaseKey(key)}, owner)
	if err != nil {
		return err
	}
	if err := deleteHeadend(r.maps, af, key, owner); err != nil {
		if !found {
			releaseAll(r.leases, af, taken, owner)
		}
		return err
	}
	r.leases.Release(af.leaseKind(), leaseKey(key), owner)
	return nil
}

func (r *Reconciler) GetHeadendV4Owner(prefix string) (bpf.OwnerTag, bool, error) {
	return getOwner(r.maps, AFv4, ID{Prefix: prefix})
}

func (r *Reconciler) GetHeadendV6Owner(prefix string) (bpf.OwnerTag, bool, error) {
	return getOwner(r.maps, AFv6, ID{Prefix: prefix})
}

func (r *Reconciler) GetHeadendV4OwnerIn(vrfID uint32, prefix string) (bpf.OwnerTag, bool, error) {
	return getOwner(r.maps, AFv4, ID{VRF: vrfID, Prefix: prefix})
}

func (r *Reconciler) GetHeadendV6OwnerIn(vrfID uint32, prefix string) (bpf.OwnerTag, bool, error) {
	return getOwner(r.maps, AFv6, ID{VRF: vrfID, Prefix: prefix})
}

func ownerConflict(af Family, key ID, holder, caller bpf.OwnerTag) error {
	return fmt.Errorf("%s key %q: %w: existing %q, caller %q", af, key, bpf.ErrEntryOwnerMismatch, holder, caller)
}

func canonicalPrefix(af Family, raw string) (string, error) {
	if af != AFv4 && af != AFv6 {
		return "", fmt.Errorf("invalid headend family %d", af)
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", fmt.Errorf("%s prefix %q: %w", af, raw, err)
	}
	if prefix.Addr().Is4In6() || prefix.Addr().Is4() != (af == AFv4) {
		return "", fmt.Errorf("%s prefix %q: address family mismatch", af, raw)
	}
	return prefix.Masked().String(), nil
}
