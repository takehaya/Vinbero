package cplane

import (
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// sidHoldOps is the part of the map operations that knows the SID holds.
// *bpf.MapOperations satisfies it; without it a plugin SID is allocated and
// checked as before, and the install alone decides.
type sidHoldOps interface {
	SidAddressUsable(fn netip.Prefix, owner bpf.OwnerTag, id sidhold.Identity) error
	SidHeldForInstall(prefix string, owner bpf.OwnerTag, id sidhold.Identity) (bool, error)
	StampSidIdentity(prefix string, owner bpf.OwnerTag, id sidhold.Identity) (bool, error)
	SidRowNames(prefix string, owner bpf.OwnerTag, id sidhold.Identity) (names, kept bool, err error)
}

// usableSIDAllocator and usableReservedSIDAllocator are the allocations that
// pass over the addresses a check refuses. *locator.Manager satisfies both.
type usableSIDAllocator interface {
	AllocateUsableSID(name string, requested *uint32, usable func(netip.Prefix) error) (netip.Addr, locator.Binding, error)
}

type usableReservedSIDAllocator interface {
	AllocateUsableReservedSID(key, locatorName string, usable func(netip.Prefix) error) (netip.Addr, locator.SIDReservation, error)
}

// sidIdentity is the identity a plugin SID is installed for: its owner, its
// name and the VRF object it decaps into. Install, the allocation check and
// the start-up stamping all take it from here.
func sidIdentity(owner bpf.OwnerTag, name, decapName string, decap DecapVRF, generation uint32) sidhold.Identity {
	return sidhold.Plugin(string(owner), name, decap.ref(decapName), generation)
}

// identityOf resolves the identity of the SID name declares outside the
// grant lease, for a check made before install. Install resolves the VRF
// again under the lease and its own check decides; a VRF that does not
// resolve gives sidhold.Unknown, which nothing takes back, and the error.
func (l *LocalSIDSet) identityOf(owner bpf.OwnerTag, name, decapName string, generation uint32) (sidhold.Identity, error) {
	if decapName == "" {
		return sidIdentity(owner, name, "", DecapVRF{}, generation), nil
	}
	if l.resolveVRF == nil {
		return sidhold.Unknown, fmt.Errorf("local sid %q: cannot resolve decap VRF %q", name, decapName)
	}
	d, err := l.resolveVRF(decapName)
	if err != nil {
		return sidhold.Unknown, err
	}
	return sidIdentity(owner, name, decapName, d, generation), nil
}

// usableFor returns the check an allocation for want makes, or nil when the
// maps cannot tell.
func (l *LocalSIDSet) usableFor(owner bpf.OwnerTag, want LocalSID, generation uint32) func(netip.Prefix) error {
	h, ok := l.sids.(sidHoldOps)
	if !ok {
		return nil
	}
	id, _ := l.identityOf(owner, want.Name, want.DecapVRF, generation)
	return func(fn netip.Prefix) error { return h.SidAddressUsable(fn, owner, id) }
}

// allocateSID hands out a SID for want that is not held or in use for
// another identity (R16p-1).
func (l *LocalSIDSet) allocateSID(owner bpf.OwnerTag, want LocalSID) (netip.Addr, error) {
	if a, ok := l.alloc.(usableSIDAllocator); ok {
		if usable := l.usableFor(owner, want, 0); usable != nil {
			sid, _, err := a.AllocateUsableSID(want.Locator, nil, usable)
			return sid, err
		}
	}
	sid, _, err := l.alloc.AllocateSID(want.Locator, nil)
	return sid, err
}

// reserveSID is allocateSID for a persistent SID under key (R16p-2). A key
// already reserved keeps its SID unchecked: it is the key's own (R16p-3).
func (l *LocalSIDSet) reserveSID(owner bpf.OwnerTag, key string, want LocalSID, generation uint32) (netip.Addr, locator.SIDReservation, error) {
	if a, ok := l.persistentAlloc.(usableReservedSIDAllocator); ok {
		if usable := l.usableFor(owner, want, generation); usable != nil {
			return a.AllocateUsableReservedSID(key, want.Locator, usable)
		}
	}
	return l.persistentAlloc.AllocateReservedSID(key, want.Locator)
}

// stampTarget is one inventory record's entry and the identity its row
// should name.
type stampTarget struct {
	prefix     string
	owner      bpf.OwnerTag
	name       string
	decap      string
	generation uint32
}

// stampTargets lists every inventory record. It runs at start, when the
// live set is exactly what the inventory holds.
func (l *LocalSIDSet) stampTargets() []stampTarget {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []stampTarget
	for owner, held := range l.live {
		for name, got := range held {
			out = append(out, stampTarget{prefix: got.dispatchPrefix(), owner: owner, name: name, decap: got.decapVRF, generation: got.generation})
		}
	}
	for owner, drains := range l.draining {
		for _, got := range drains {
			out = append(out, stampTarget{prefix: got.dispatchPrefix(), owner: owner, name: got.Name, decap: got.decapVRF, generation: got.generation})
		}
	}
	return out
}

// stampInventory gives each entry an inventory record names its identity
// row when it has none (R15p), before anything can remove it: an entry an
// earlier version installed has no row, and its removal would then hold it
// from its own plugin. Rows already there are kept. A record whose decap VRF
// does not resolve is left unknown and logged; a failed write is logged and
// leaves the entry unknown.
func (l *LocalSIDSet) stampInventory() {
	h, ok := l.sids.(sidHoldOps)
	if !ok {
		return
	}
	stamped := 0
	for _, t := range l.stampTargets() {
		id, err := l.identityOf(t.owner, t.name, t.decap, t.generation)
		if err != nil {
			l.logger.Warn("local SID left without an identity: its decap VRF does not resolve",
				zap.String("owner", string(t.owner)), zap.String("name", t.name), zap.String("prefix", t.prefix), zap.Error(err))
			continue
		}
		wrote, err := h.StampSidIdentity(t.prefix, t.owner, id)
		if err != nil {
			l.logger.Warn("local SID left without an identity: its row was not written",
				zap.String("owner", string(t.owner)), zap.String("name", t.name), zap.String("prefix", t.prefix), zap.Error(err))
			continue
		}
		if wrote {
			stamped++
		}
	}
	if stamped > 0 {
		l.logger.Info("gave local SIDs an earlier version installed their identity", zap.Int("stamped", stamped))
	}
}

// checkReinstall checks, before got's entry is removed to install want at
// target, what the install will meet (R16p-4): the decap VRF must
// resolve, a moved prefix must be available, and at the same prefix no
// hold of another identity may cover it. Any refusal leaves the current SID
// in place.
func (l *LocalSIDSet) checkReinstall(owner bpf.OwnerTag, want LocalSID, got AllocatedSID, target string, generation uint32) error {
	id, err := l.identityOf(owner, want.Name, want.DecapVRF, generation)
	if err != nil {
		return err
	}
	if target != got.dispatchPrefix() {
		return l.checkSIDAvailable(owner, want, target, generation)
	}
	h, ok := l.sids.(sidHoldOps)
	if !ok {
		return nil
	}
	if _, err := h.SidHeldForInstall(target, owner, id); err != nil {
		return fmt.Errorf("local sid %s: %w", target, err)
	}
	return nil
}

// identityMoved reports whether got's prefix holds something other than got
// under the identity got's record resolves to now: another owner's SID (an
// operator's trigger_prefix, made while got's entry was gone), or got's own
// entry or the held marker its removal left, under another identity -- the
// decap VRF was deleted and made again under its name (another vrf_id), or
// the identity was unknown (its VRF had no saved vrf_id, or an earlier
// version installed it with no row and stamping could not name it). It is
// false when that cannot be told: without identity rows, with a decap VRF
// that does not resolve (the install refuses that), or with nothing at the
// prefix.
func (l *LocalSIDSet) identityMoved(owner bpf.OwnerTag, got AllocatedSID) (bool, error) {
	if l.sids == nil {
		return false, nil
	}
	prefix := got.dispatchPrefix()
	ours, err := l.ownEntryOrHold(owner, prefix)
	if err != nil || ours != entryOwn {
		return ours == entryOther, err
	}
	h, ok := l.sids.(sidHoldOps)
	if !ok {
		return false, nil
	}
	id, err := l.identityOf(owner, got.Name, got.decapVRF, got.generation)
	if err != nil {
		return false, nil
	}
	names, kept, err := h.SidRowNames(prefix, owner, id)
	if err != nil {
		return false, fmt.Errorf("local sid %q: read the identity of %s: %w", got.Name, prefix, err)
	}
	return kept && !names, nil
}

// entryAt is what ownEntryOrHold found at a prefix.
type entryAt int

const (
	entryNone  entryAt = iota // nothing, or an entry with no owner
	entryOwn                  // the owner's live entry, or the held marker
	entryOther                // another owner's live entry
)

// ownEntryOrHold tells what prefix holds for owner.
func (l *LocalSIDSet) ownEntryOrHold(owner bpf.OwnerTag, prefix string) (entryAt, error) {
	actual, owned, err := l.sids.GetSidFunctionOwner(prefix)
	if err != nil {
		return entryNone, err
	}
	if owned {
		if actual == owner {
			return entryOwn, nil
		}
		return entryOther, nil
	}
	entry, exists, err := l.exactSIDEntry(prefix)
	if err != nil {
		return entryNone, err
	}
	if exists && entry != nil && bpf.IsHeldSidEntry(*entry) {
		return entryOwn, nil
	}
	return entryNone, nil
}

// identityKept reports whether the identity row at prefix names the install
// of want by owner at generation, with want's decap VRF as it resolves now:
// what is pinned there may be taken as want's. A decap VRF that does not
// resolve keeps nothing, since nothing can be granted for it. Without
// identity rows the pinned entry alone decides, as before them.
func (l *LocalSIDSet) identityKept(owner bpf.OwnerTag, prefix string, want LocalSID, generation uint32) (bool, error) {
	id, err := l.identityOf(owner, want.Name, want.DecapVRF, generation)
	if err != nil {
		return false, nil
	}
	h, ok := l.sids.(sidHoldOps)
	if !ok {
		return true, nil
	}
	names, kept, err := h.SidRowNames(prefix, owner, id)
	if err != nil {
		return false, fmt.Errorf("read the identity of %s: %w", prefix, err)
	}
	return names || !kept, nil
}
