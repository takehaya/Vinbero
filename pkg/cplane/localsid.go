package cplane

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"go.uber.org/zap"
)

// errInstallEntryStranded reports that install wrote a dispatch entry it then
// could not roll back, so the entry is still live in the map. The caller must
// not release the SID address: the live entry still dispatches on it, and
// returning it to the pool would let a later allocation hand the same address
// out and collide with the entry nothing is tracking.
var errInstallEntryStranded = errors.New("local sid: dispatch entry stranded after a failed rollback")

// SIDAllocator hands out SRv6 SIDs from the configured locators.
// *locator.Manager satisfies it.
type SIDAllocator interface {
	AllocateSID(locatorName string, requested *uint32) (netip.Addr, locator.Binding, error)
	ReleaseSID(sid netip.Addr)
}

// locatorLayoutLookup is optionally implemented by a SIDAllocator (such as
// *locator.Manager) that can report the bit layout of a registered locator.
type locatorLayoutLookup interface {
	Get(name string) (locator.Locator, bool)
}

// SIDFunctionOps is the sid_function surface a local-SID reconcile needs.
// *bpf.MapOperations satisfies it.
type SIDFunctionOps interface {
	CreateSidFunctionAs(triggerPrefix string, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error
	// Delete must check ownership and withdraw the exact entry's VRF grant
	// before freeing its aux index, including on retries after partial deletion.
	DeleteSidFunction(triggerPrefix string, requester bpf.OwnerTag) error
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	GetSidFunctionOwner(triggerPrefix string) (bpf.OwnerTag, bool, error)
}

// EndtVRFGrantOps is the grant-map surface a DecapVRF local SID needs: the
// host records the VRF a plugin-dispatched End.DT4/DT6/DT46 may decap into,
// keyed by the dispatch entry's aux index. *bpf.MapOperations satisfies it.
type EndtVRFGrantOps interface {
	PutEndtVRFGrant(auxIndex, vrfIfindex uint32) error
	DeleteEndtVRFGrant(auxIndex uint32) error
}

// CSIDFlavorNext selects prefix dispatch for a plugin on a uSID locator.
const CSIDFlavorNext = v1.PluginCSIDFlavor_PLUGIN_CSID_FLAVOR_NEXT

func isStandardCSIDBehavior(code uint16) bool {
	return bgp.IsNextCSIDBehavior(code) || bgp.IsReplaceCSIDBehavior(code)
}

// LocalSID is one SID a plugin wants to exist, pointing at its own
// data-plane half.
type LocalSID struct {
	// Name is the plugin's own name for this SID. The host chooses the
	// address, so the name is how the plugin recognizes what it got, and
	// how a redeclaration after a restart is known to mean the same SID.
	Name string
	// Locator is the pool to allocate from.
	Locator string
	// Slot is the endpoint PROG_ARRAY slot the SID dispatches to.
	Slot uint32
	// AuxRaw is the per-SID configuration the data-plane half reads.
	AuxRaw []byte
	// DecapVRF, when set, is the VRF a plugin-dispatched End.DT4/DT6/DT46
	// decapsulates into. A plugin's data-plane half hands SRv6 traffic to a
	// built-in decap behavior, and the handoff nulls the SID's own aux so the
	// plugin cannot spell an arbitrary VRF ifindex there. The host resolves
	// this name to a kernel ifindex and records it in a host-owned grant map
	// keyed by the dispatch entry's aux index; without a grant the built-in
	// decap fails closed. Empty leaves a plugin whose half completes without
	// a built-in handoff unaffected.
	DecapVRF string
	// ArgumentLen, when non-zero, is the bit width of the argument this SID's
	// behavior accepts immediately after LOC:FUNC (0 < ArgumentLen <=
	// locator.ArgumentLen). Without NEXT, zero installs a /128 entry with
	// AL=0 in SID Structure; non-zero installs at /(LBL+LNL+FL) in
	// sid_function_map and advertises AL=ArgumentLen.
	ArgumentLen uint32
	// CSIDFlavorNext matches the function prefix with AL=0. The trailing
	// C-SIDs belong to the container, not to the plugin's own argument.
	CSIDFlavor v1.PluginCSIDFlavor
	// ExpectedCSIDFormat is checked before reconciliation. The inventory
	// already records the actual locator layout.
	ExpectedCSIDFormat string
}

// AllocatedSID is what a declared local SID turned into.
type AllocatedSID struct {
	binding   locator.Binding
	Name      string
	SID       netip.Addr
	Locator   string
	Structure bgp.SIDStructure
	// slot and auxRaw record what was installed for it, so a redeclaration
	// that changes nothing can be recognised and skipped.
	slot   uint32
	auxRaw []byte
	// decapVRF records the VRF grant installed for it, and auxIndex the
	// last confirmed dispatch index. decapVRF is part of the declaration diff;
	// deletion resolves the current index in the map layer, never from this cache.
	decapVRF    string
	argumentLen uint32
	csidFlavor  v1.PluginCSIDFlavor
	prefixLen   uint8
	auxIndex    uint32
	// stranded marks a record whose install or removal did not complete.
	// The dispatch entry or its grant may already be absent. It must never satisfy a redeclaration -- otherwise the same
	// declaration coming back would be seen as already-installed and the
	// grant-less entry would drop forever -- so matches always fails for it
	// and the next reconcile removes the entry by prefix and reinstalls.
	stranded         bool
	reservation      locator.SIDReservation
	recoverOwnerless bool
	// fromInventory marks a record loaded from the inventory at start and
	// not installed or removed since. Its dispatch entry, if any, was written
	// by an earlier run; a redeclaration may keep that entry in place once
	// the pinned maps are shown to hold exactly what installing it would
	// write (adoptPinned).
	fromInventory bool
	// restored marks a record loaded from a previous daemon run's inventory
	// and stays true even after adoptRestoredDrains confirms its pinned entry,
	// so PeerRoutesHeldUntil still protects it from retiring while graceful-
	// restart peers may still route to it. What a declaration changes at the
	// same address keeps the mark.
	restored bool
	// awaitingRedeclare marks a SID the running instance has not declared,
	// kept across the replacement of an instance or a lost input. keptSince
	// is when a registration first kept it (outputs_kept.go), which bounds
	// it; it is zero for one that an earlier run left and no instance
	// declared since, which the restart's decision bounds (expireRestored).
	awaitingRedeclare bool
	keptSince         time.Time
	// generation tells apart the SIDs one name has held across handovers
	// (localsid_drain.go); it picks the reservation key.
	generation uint32
	// drain is the lifecycle of a SID replaced by a newer generation of its
	// name (held in LocalSIDSet.draining; localsid_drain_phase.go); zero for
	// a current SID.
	drain drainState
}

// dispatchPrefix returns the LPM trigger prefix installed in sid_function_map.
func (a AllocatedSID) dispatchPrefix() string {
	return formatSIDPrefix(a.SID, a.prefixLen)
}

// matches reports whether an installed SID already carries what a
// declaration asks for.
func (a AllocatedSID) matches(want LocalSID) bool {
	if a.stranded {
		return false
	}
	return !a.movesAddress(want) && a.slot == want.Slot &&
		bytes.Equal(a.auxRaw, want.AuxRaw)
}

// LocalSIDSet reconciles the local SIDs one owner has declared.
//
// It is where the two halves of a plugin meet: the control-plane half says
// which behaviors it wants reachable and in which slot its data-plane half
// lives, and the host allocates an address, installs the dispatch entry,
// and tells the plugin the address so it can advertise it.
//
// Allocation is the one part of the capability surface that is not purely
// declarative -- an address has to come from somewhere and be remembered.
// Naming each SID makes redeclaration idempotent. With a cplane store, the
// inventory persists these identities and restores their reservations before
// ordinary allocation. Recorded addresses are not proof that forwarding has
// been installed: a redeclaration keeps a pinned dispatch entry only when it
// holds exactly what the declaration asks for (adoptPinned), and rebuilds it
// otherwise; the VRF grant is written again either way.
// Without a store, names live only for this daemon run. Unknown entries whose
// owner can be verified are swept once; ownerless legacy entries are left alone.
type LocalSIDSet struct {
	// opMu serializes complete reconciles, including inventory snapshots shared
	// by different owners. mu below only protects short in-memory reads.
	opMu            sync.Mutex
	inventory       *sidInventoryStore
	persistentAlloc PersistentSIDAllocator
	alloc           SIDAllocator
	sids            SIDFunctionOps
	// grants records the VRF a plugin-dispatched decap is allowed into. Nil
	// leaves a DecapVRF declaration refused rather than silently ungranted --
	// which would install a SID the data plane then drops on.
	grants EndtVRFGrantOps
	// resolveVRF turns a VRF name into the VRF it decapsulates into (DecapVRF).
	// Nil is the same as a daemon that cannot serve a DecapVRF SID.
	resolveVRF func(vrfName string) (DecapVRF, error)
	// grantLease serializes a decap-grant install (resolve the VRF ifindex,
	// then write the grant) against VrfDelete's grant-reference check and
	// device teardown. Held only for a DecapVRF SID, and only across those two
	// steps, it makes the two orderings clean: either the grant is written
	// before VrfDelete's check (which then refuses) or the VRF is already gone
	// when install resolves (which then fails), so a grant can never be written
	// for an ifindex being freed. VrfServer takes the same lease. Nil leaves
	// the install unserialized -- the daemon shares one across both, tests pass
	// nil and run single-threaded. It is a leaf: nothing else is acquired while
	// it is held except the VRF manager's own lock and the BPF map, so it
	// cannot deadlock with applyMu or the VRF mutation mutex.
	grantLease *sync.Mutex

	mu sync.Mutex
	// live maps owner -> name -> what was allocated for it: the current SID
	// of each declared name.
	live map[bpf.OwnerTag]map[string]AllocatedSID
	// draining holds, per owner, the SIDs replaced by a newer generation of
	// their name that still serve the routes naming them. Only a tracker with
	// an inventory hands over, so it is empty without one.
	draining map[bpf.OwnerTag][]AllocatedSID
	// awaitReplay holds the owners loaded from the inventory whose routes
	// have not been applied in this run (MarkRoutesReplayed): until then an
	// empty route set does not show that peers stopped using a drain.
	awaitReplay map[bpf.OwnerTag]bool
	// onDisk holds, by reservation key, every record the inventory may hold:
	// those of the last successful write and of every write attempted since
	// (localsid_write.go).
	onDisk map[string]bool
	// highGen is, per owner and name, the highest generation the name has
	// had while any record of it is left (nextGeneration).
	highGen map[bpf.OwnerTag]map[string]uint32
	// behind is set while a write has failed since the last successful one:
	// the inventory may hold what memory does not (catchUp).
	behind bool
	// rehook holds, per owner, the decap VRFs whose change hook must run
	// again: the hook that was to advertise a held drain again, after a
	// failed one withdrew it, failed too (runDrainHook), or the hook for a
	// drain that stopped or started answering DecapSID failed
	// (notifyEndedDrains). Under mu.
	rehook map[bpf.OwnerTag]map[string]bool
	// now is the clock drain deadlines are set by. Never nil.
	now func() time.Time
	// peerRoutesHeldUntil is when no BGP peer can still hold a route from an
	// earlier daemon run. Restored drains do not retire or release their
	// reservation automatically before this time.
	peerRoutesHeldUntil time.Time
	// swept records the owners whose leftovers from a previous daemon run
	// have already been cleared.
	swept map[bpf.OwnerTag]bool
	// onChange is told when what DecapSID answers may have changed
	// (SetChangeHook). Nil tells nobody.
	onChange func(vrfName string, behaviors []uint16) error
	// slotReady reports whether an endpoint PROG_ARRAY slot holds a loaded
	// XDP program (SetEndpointSlotChecker, SetCheckedEndpointSlotChecker). A
	// non-nil error means the slot could not be read, which says nothing
	// about whether a program is there. Nil disables slot gating.
	slotReady func(uint32) (bool, error)
	// logger reports what a reconcile did that an operator may need to see,
	// such as a SID kept from an earlier run. Never nil.
	logger *zap.Logger
}

// NewLocalSIDSet builds the tracker. alloc and sids may be nil, in which
// case declaring a local SID reports that this daemon cannot serve one.
// grants and resolveVRF may be nil, in which case a DecapVRF declaration is
// refused rather than installed as a SID the data plane would drop on.
func NewLocalSIDSet(alloc SIDAllocator, sids SIDFunctionOps, grants EndtVRFGrantOps, resolveVRF func(string) (DecapVRF, error)) *LocalSIDSet {
	return &LocalSIDSet{
		alloc:       alloc,
		sids:        sids,
		grants:      grants,
		resolveVRF:  resolveVRF,
		live:        make(map[bpf.OwnerTag]map[string]AllocatedSID),
		draining:    make(map[bpf.OwnerTag][]AllocatedSID),
		awaitReplay: make(map[bpf.OwnerTag]bool),
		onDisk:      make(map[string]bool),
		highGen:     make(map[bpf.OwnerTag]map[string]uint32),
		now:         time.Now,
		swept:       make(map[bpf.OwnerTag]bool),
		logger:      zap.NewNop(),
	}
}

// ErrDecapVRFChanged refuses a redeclaration that moves an existing local SID
// to another decap VRF (checkDecapVRFKept).
var ErrDecapVRFChanged = errors.New("local sid: the decap VRF of an existing SID cannot change")

// prepareDesired validates the complete set before any dependent state changes.
func (l *LocalSIDSet) prepareDesired(owner bpf.OwnerTag, desired []LocalSID, quota int) (map[string]LocalSID, []string, error) {
	if len(desired) > 0 && (l.alloc == nil || l.sids == nil) {
		return nil, nil, errors.New("local sid: this daemon cannot allocate SIDs")
	}

	byName := make(map[string]LocalSID, len(desired))
	names := make([]string, 0, len(desired))
	for _, s := range desired {
		if err := validateLocalSID(s); err != nil {
			return nil, nil, err
		}
		if s.CSIDFlavor == CSIDFlavorNext {
			if _, _, err := resolveLocalSIDLayout(l.alloc, s); err != nil {
				return nil, nil, err
			}
		}
		if _, dup := byName[s.Name]; dup {
			return nil, nil, fmt.Errorf("local sid: %q declared twice", s.Name)
		}
		byName[s.Name] = s
		names = append(names, s.Name)
	}

	if err := l.checkLocalSIDQuota(owner, len(names), quota); err != nil {
		return nil, nil, err
	}
	if err := l.checkDrainQuota(owner, desired, quota); err != nil {
		return nil, nil, err
	}
	if err := l.checkDecapVRFKept(owner, desired); err != nil {
		return nil, nil, err
	}
	return byName, names, nil
}

// checkLocalSIDQuota refuses a declaration that would leave owner holding more
// local SIDs than both the quota and what it holds now. Only growth is
// refused: after the quota is lowered, a plugin above it may go on declaring
// the same number of SIDs or fewer, which is what lets it, and authorization
// pruning, shrink toward the quota. A reconcile releases dropped names before
// it allocates new ones, so the count never goes above the larger of the two.
func (l *LocalSIDSet) checkLocalSIDQuota(owner bpf.OwnerTag, declared, quota int) error {
	limit, bounded := limitOf(quota)
	if !bounded || declared <= limit || declared <= l.LiveCount(owner) {
		return nil
	}
	return &QuotaError{What: "local SIDs", Declared: declared, Quota: limit}
}

// checkDecapVRFKept refuses a declaration that keeps a SID's name but changes
// the VRF it decapsulates into, adds one or drops it. The SID keeps its
// address across such a redeclaration, and peers that have not yet processed
// the withdrawal of the old VRF's routes still send that VRF's traffic to it,
// which would then be decapsulated into the new VRF. The whole declaration is
// refused and the existing SID stays as it is; the plugin declares the new
// binding under a new name (a new address) and drops the old name once its
// routes have moved. A SID kept from a replaced instance is not refused:
// nothing the plugin declares holds it any more, and applyVolatileDesiredLocked
// removes it and allocates another address, the one a flush at the
// registration would have led to.
func (l *LocalSIDSet) checkDecapVRFKept(owner bpf.OwnerTag, desired []LocalSID) error {
	if l.inventory != nil {
		// Persistent trackers hand a DecapVRF change over to a fresh SID
		// (H-2) so the old address keeps decapsulating into the old VRF
		// while it drains and never changes binding in place.
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, want := range desired {
		if got, held := l.live[owner][want.Name]; held && !got.keptFromReplaced() && got.decapVRF != want.DecapVRF {
			return fmt.Errorf("%w: %q decapsulates into %q, not %q; declare it under a new name",
				ErrDecapVRFChanged, want.Name, got.decapVRF, want.DecapVRF)
		}
	}
	return nil
}

func formatSIDPrefix(sid netip.Addr, prefixLen uint8) string {
	if prefixLen == 0 || prefixLen == 128 {
		return sid.String() + "/128"
	}
	return fmt.Sprintf("%s/%d", sid, prefixLen)
}

func (s LocalSID) checkLocator(loc locator.Locator) error {
	if s.CSIDFlavor == CSIDFlavorNext {
		format, ok := loc.CSIDFormat()
		if !ok {
			return fmt.Errorf("local sid %q: NEXT requires a uSID locator, got %q", s.Name, loc.Name)
		}
		if s.ExpectedCSIDFormat != "" && s.ExpectedCSIDFormat != format.Name {
			return fmt.Errorf("local sid %q: expected %s, locator %q uses %s", s.Name, s.ExpectedCSIDFormat, loc.Name, format.Name)
		}
	}
	if s.ArgumentLen > uint32(loc.ArgumentLen) {
		return fmt.Errorf("local sid %q: argument_len %d exceeds locator %q argument_len %d",
			s.Name, s.ArgumentLen, loc.Name, loc.ArgumentLen)
	}
	return nil
}

func (s LocalSID) layoutFromLocator(loc locator.Locator) (uint8, bgp.SIDStructure) {
	st := bgp.SIDStructure{
		LocatorBlockLen: loc.BlockLen,
		LocatorNodeLen:  loc.NodeLen,
		FunctionLen:     loc.FunctionLen,
		ArgumentLen:     uint8(s.ArgumentLen),
	}
	if s.ArgumentLen == 0 && s.CSIDFlavor == 0 {
		return 128, st
	}
	return loc.BlockLen + loc.NodeLen + loc.FunctionLen, st
}

func resolveLocalSIDLayout(alloc SIDAllocator, want LocalSID) (uint8, bgp.SIDStructure, error) {
	getter, hasLayout := alloc.(locatorLayoutLookup)
	if want.ArgumentLen == 0 && want.CSIDFlavor == 0 {
		if hasLayout {
			if loc, ok := getter.Get(want.Locator); ok {
				p, st := want.layoutFromLocator(loc)
				return p, st, nil
			}
		}
		return 128, bgp.SIDStructure{}, nil
	}
	if !hasLayout {
		return 0, bgp.SIDStructure{}, fmt.Errorf("local sid %q: locator %q layout unavailable for prefix dispatch",
			want.Name, want.Locator)
	}
	loc, ok := getter.Get(want.Locator)
	if !ok {
		return 0, bgp.SIDStructure{}, fmt.Errorf("local sid %q: %w: %q", want.Name, locator.ErrLocatorNotFound, want.Locator)
	}
	if err := want.checkLocator(loc); err != nil {
		return 0, bgp.SIDStructure{}, err
	}
	p, st := want.layoutFromLocator(loc)
	return p, st, nil
}

// Without a store, the locator can be replaced between checking the
// declaration and allocating the SID. Use the allocation's own layout
// before installing a NEXT prefix or reusing one on redeclaration.
func (l *LocalSIDSet) boundLayout(got AllocatedSID, want LocalSID) (uint8, bgp.SIDStructure, error) {
	a, ok := l.alloc.(interface {
		LocatorForBinding(netip.Addr, locator.Binding) (locator.Locator, bool)
	})
	if !ok || (want.CSIDFlavor == 0 && got.csidFlavor == 0) {
		return resolveLocalSIDLayout(l.alloc, want)
	}
	loc, ok := a.LocatorForBinding(got.SID, got.binding)
	if !ok {
		return 0, bgp.SIDStructure{}, fmt.Errorf("local sid %q: locator %q no longer holds the allocation for %s", want.Name, want.Locator, got.SID)
	}
	if err := want.checkLocator(loc); err != nil {
		return 0, bgp.SIDStructure{}, err
	}
	p, st := want.layoutFromLocator(loc)
	return p, st, nil
}

func (l *LocalSIDSet) updateHeldSameLocator(
	owner bpf.OwnerTag,
	current map[string]AllocatedSID,
	name string,
	got AllocatedSID,
	want LocalSID,
) (AllocatedSID, error) {
	prefixLen, st, err := l.boundLayout(got, want)
	if err != nil {
		return AllocatedSID{}, err
	}
	if got.matches(want) {
		return got, nil
	}
	if prefixLen == got.prefixLen {
		// Only the slot or the aux bytes changed: keep the entry (updateInPlace).
		if updated, ok, err := l.updateInPlace(owner, got, want); err != nil || ok {
			return updated, err
		}
	}
	if err := l.checkReinstall(owner, want, got, formatSIDPrefix(got.SID, prefixLen), got.generation); err != nil {
		return AllocatedSID{}, err
	}
	if err := l.removeEntry(owner, got); err != nil {
		return AllocatedSID{}, err
	}
	auxIndex, err := l.install(owner, got.SID, prefixLen, want, got.generation)
	if err != nil {
		// The address stays the name's, stranded, for the next declaration
		// to install again: routes that kept naming it across an update in
		// place (unchangedAddresses) must not follow it to another owner.
		strandedGot := got
		strandedGot.Structure = st
		strandedGot.argumentLen = want.ArgumentLen
		strandedGot.csidFlavor = want.CSIDFlavor
		strandedGot.prefixLen = prefixLen
		strandedGot.stranded = true
		strandedGot.auxIndex = 0
		l.mu.Lock()
		current[name] = strandedGot
		l.mu.Unlock()
		return AllocatedSID{}, err
	}
	updated := AllocatedSID{
		binding: got.binding, Name: name, SID: got.SID, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...),
		decapVRF: want.DecapVRF, argumentLen: want.ArgumentLen, csidFlavor: want.CSIDFlavor, prefixLen: prefixLen, auxIndex: auxIndex,
	}
	l.mu.Lock()
	current[name] = updated
	l.mu.Unlock()
	_ = l.changed(updated.decapVRF, nil)
	return updated, nil
}

// Only the allocation returned to this writer can be released after a
// forced locator replacement. Older allocators use address-only releases.
func (l *LocalSIDSet) releaseAllocation(sid netip.Addr, b locator.Binding) {
	if a, ok := l.alloc.(interface {
		ReleaseBinding(netip.Addr, locator.Binding)
	}); ok {
		a.ReleaseBinding(sid, b)
		return
	}
	l.alloc.ReleaseSID(sid)
}

func (l *LocalSIDSet) allocateAndInstall(
	owner bpf.OwnerTag,
	current map[string]AllocatedSID,
	name string,
	want LocalSID,
) (AllocatedSID, error) {
	prefixLen, st, err := resolveLocalSIDLayout(l.alloc, want)
	if err != nil {
		return AllocatedSID{}, err
	}
	sid, binding, err := l.allocateSID(owner, want)
	if err != nil {
		return AllocatedSID{}, fmt.Errorf("local sid %q: allocate from %q: %w", name, want.Locator, err)
	}
	if want.CSIDFlavor == CSIDFlavorNext {
		prefixLen, st, err = l.boundLayout(AllocatedSID{SID: sid, binding: binding}, want)
		if err != nil {
			l.releaseAllocation(sid, binding)
			return AllocatedSID{}, err
		}
	}
	auxIndex, err := l.install(owner, sid, prefixLen, want, 0)
	if err != nil {
		if errors.Is(err, errInstallEntryStranded) {
			l.mu.Lock()
			current[name] = AllocatedSID{
				binding: binding, Name: name, SID: sid, Locator: want.Locator, Structure: st,
				slot: want.Slot, decapVRF: want.DecapVRF,
				argumentLen: want.ArgumentLen, csidFlavor: want.CSIDFlavor, prefixLen: prefixLen, stranded: true,
			}
			l.mu.Unlock()
			return AllocatedSID{}, err
		}
		l.releaseAllocation(sid, binding)
		return AllocatedSID{}, err
	}
	allocated := AllocatedSID{
		binding: binding, Name: name, SID: sid, Locator: want.Locator, Structure: st,
		slot: want.Slot, auxRaw: append([]byte(nil), want.AuxRaw...),
		decapVRF: want.DecapVRF, argumentLen: want.ArgumentLen, csidFlavor: want.CSIDFlavor, prefixLen: prefixLen, auxIndex: auxIndex,
	}
	l.mu.Lock()
	current[name] = allocated
	l.mu.Unlock()
	_ = l.changed(allocated.decapVRF, nil)
	return allocated, nil
}

// Apply makes owner's local SIDs match desired exactly, returning what
// every declared SID resolved to.
//
// Releases run first: a name dropped from the set gives its address back
// before any new one is taken, so a plugin cycling through names does not
// hold two allocations for one purpose.
func (l *LocalSIDSet) Apply(owner bpf.OwnerTag, desired []LocalSID, quota int) ([]AllocatedSID, ApplyResult, error) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	var res ApplyResult
	if owner == "" {
		return nil, res, bpf.ErrEmptyOwner
	}
	if err := l.catchUp(); err != nil {
		return nil, res, err
	}
	// Before anything here can refuse the set (localsid_drain.go).
	if err := l.settleReleasedLocked(owner, desired); err != nil {
		return nil, res, err
	}
	byName, names, err := l.prepareDesired(owner, desired, quota)
	if err != nil {
		return nil, res, err
	}

	l.confirmDeclared(owner, byName)
	if err := l.sweepLeftovers(owner); err != nil {
		return nil, res, err
	}
	if l.inventory != nil {
		return l.applyPersistent(owner, byName, names)
	}
	return l.applyVolatileLocked(owner, byName, names)
}

// ConfirmDeclared is what Apply does first with a set it accepts, for a
// caller with steps of its own before Apply that can fail: a withdrawal, or a
// write of the inventory.
func (l *LocalSIDSet) ConfirmDeclared(owner bpf.OwnerTag, desired []LocalSID, quota int) {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if byName, _, err := l.prepareDesired(owner, desired, quota); err == nil {
		l.confirmDeclared(owner, byName)
	}
}

// confirmDeclared ends the wait of each of owner's SIDs kept from a replaced
// instance (MarkAwaitingRedeclare) whose name desired declares, as it serves
// or with a change. It does so before anything in the set is applied: what
// fails must not leave a declared SID to expire, and a change that is not
// applied yet is tried again with the set. Without an inventory another decap
// VRF is another SID, and the kept one waits on (checkDecapVRFKept). One an
// earlier run of the daemon left has its entry checked first (adoptPinned).
// Caller holds opMu.
func (l *LocalSIDSet) confirmDeclared(owner bpf.OwnerTag, byName map[string]LocalSID) {
	l.mu.Lock()
	defer l.mu.Unlock()
	confirmed := make(map[string]bool)
	for name, got := range l.live[owner] {
		want, declared := byName[name]
		if declared && !got.fromInventory && (l.inventory != nil || got.decapVRF == want.DecapVRF) {
			confirmed[name] = true
			got.declaredAgain()
			l.live[owner][name] = got
		}
	}
	// The name's older addresses wait with it.
	for i := range l.draining[owner] {
		if got := &l.draining[owner][i]; confirmed[got.Name] && !got.fromInventory {
			got.declaredAgain()
		}
	}
}

func (l *LocalSIDSet) applyVolatileLocked(owner bpf.OwnerTag, byName map[string]LocalSID, names []string) ([]AllocatedSID, ApplyResult, error) {
	var res ApplyResult
	current, stale := l.collectVolatileStale(owner, byName)
	for _, name := range stale {
		l.mu.Lock()
		got := current[name]
		l.mu.Unlock()
		if err := l.remove(owner, got); err != nil {
			return nil, res, err
		}
		l.mu.Lock()
		delete(current, name)
		l.mu.Unlock()
		res.Pruned++
	}
	out, err := l.applyVolatileDesiredLocked(owner, current, byName, names, &res)
	if err != nil {
		return nil, res, err
	}
	return out, res, nil
}

func (l *LocalSIDSet) collectVolatileStale(owner bpf.OwnerTag, byName map[string]LocalSID) (map[string]AllocatedSID, []string) {
	l.mu.Lock()
	current := l.live[owner]
	if current == nil {
		current = make(map[string]AllocatedSID)
		l.live[owner] = current
	}
	stale := make([]string, 0, len(current))
	for name := range current {
		if _, keep := byName[name]; !keep {
			stale = append(stale, name)
		}
	}
	l.mu.Unlock()
	sort.Strings(stale)
	return current, stale
}

func (l *LocalSIDSet) applyVolatileDesiredLocked(owner bpf.OwnerTag, current map[string]AllocatedSID, byName map[string]LocalSID, names []string, res *ApplyResult) ([]AllocatedSID, error) {
	sort.Strings(names)
	out := make([]AllocatedSID, 0, len(names))
	for _, name := range names {
		want := byName[name]
		l.mu.Lock()
		got, held := current[name]
		l.mu.Unlock()

		if held && got.csidFlavor == 0 && got.matches(want) {
			out = append(out, got)
			res.Updated++
			continue
		}
		// Another decap VRF is another address (checkDecapVRFKept).
		if held && got.Locator == want.Locator && got.decapVRF == want.DecapVRF {
			updated, err := l.updateHeldSameLocator(owner, current, name, got, want)
			if err != nil {
				return nil, err
			}
			out = append(out, updated)
			res.Updated++
			continue
		}
		if held {
			if err := l.remove(owner, got); err != nil {
				return nil, err
			}
			l.mu.Lock()
			delete(current, name)
			l.mu.Unlock()
		}

		allocated, err := l.allocateAndInstall(owner, current, name, want)
		if err != nil {
			return nil, err
		}
		out = append(out, allocated)
		res.Created++
	}
	return out, nil
}

// sweepLeftovers removes dispatch entries under an owner that this daemon
// run did not install, once per owner.
//
// With pinned maps a previous run's entries survive, and their names do
// not: nothing here can tell which declaration installed a given address.
// A plugin redeclaring the same names is therefore handed new addresses,
// and the old entries would sit in the map with nothing dispatching to
// them and nothing able to remove them.
func (l *LocalSIDSet) sweepLeftovers(owner bpf.OwnerTag) error {
	if l.sids == nil {
		// A daemon that cannot install entries has none to sweep.
		return nil
	}
	l.mu.Lock()
	if l.swept[owner] {
		l.mu.Unlock()
		return nil
	}
	held := make(map[string]struct{}, len(l.live[owner]))
	for _, got := range l.live[owner] {
		held[got.dispatchPrefix()] = struct{}{}
	}
	for _, got := range l.draining[owner] {
		held[got.dispatchPrefix()] = struct{}{}
	}
	l.mu.Unlock()

	entries, err := l.sids.ListSidFunctions()
	if err != nil {
		return fmt.Errorf("local sid: list existing entries: %w", err)
	}
	prefixes := make([]string, 0, len(entries))
	for prefix := range entries {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)

	for _, prefix := range prefixes {
		if _, ours := held[prefix]; ours {
			continue
		}
		got, ok, err := l.sids.GetSidFunctionOwner(prefix)
		if err != nil {
			return fmt.Errorf("local sid: read owner of %s: %w", prefix, err)
		}
		if !ok || got != owner {
			continue
		}
		if err := l.sids.DeleteSidFunction(prefix, owner); err != nil {
			return fmt.Errorf("local sid: sweep %s: %w", prefix, err)
		}
		// Leftovers have no allocation in this run. Removing the key
		// updates the index. A reservation now at its address is another
		// caller's, possibly taken just after the delete.
	}

	// Marked done only now. Setting it up front would turn one transient
	// map error into a permanent one: the sweep would be skipped from then
	// on, and the previous run's pinned entries would sit there for the
	// life of the daemon with nothing able to remove them.
	l.mu.Lock()
	l.swept[owner] = true
	l.mu.Unlock()
	return nil
}

// ReleaseOwner removes every local SID an owner holds. It is what
// unregistering runs.
func (l *LocalSIDSet) ReleaseOwner(owner bpf.OwnerTag) error {
	return l.ReleaseOwnerIf(owner, nil)
}

// ReleaseOwnerIf removes every local SID an owner holds while allow (when
// non-nil) continues to return true, checked after acquiring opMu and before
// each SID removal so concurrent strict input-loss escalation can stop a
// sparing release before any local SID is removed ahead of sourced headends.
func (l *LocalSIDSet) ReleaseOwnerIf(owner bpf.OwnerTag, allow func() bool) error {
	return l.releaseOwnerIf(owner, allow, nil)
}

// ReleaseNotLeftIf is ReleaseOwnerIf but for the SIDs an earlier run of the
// daemon left (leftByEarlierRun). A current one waits to be declared again,
// as after the restart, so expireRestored bounds it, and so does a held
// drain; the other drains go on draining.
func (l *LocalSIDSet) ReleaseNotLeftIf(owner bpf.OwnerTag, allow func() bool) error {
	return l.releaseOwnerIf(owner, allow, AllocatedSID.leftByEarlierRun)
}

// ReleaseNotAwaitedIf is ReleaseOwnerIf but for the SIDs kept from the
// instance a registration replaced, which go on waiting to be declared again.
func (l *LocalSIDSet) ReleaseNotAwaitedIf(owner bpf.OwnerTag, allow func() bool) error {
	return l.releaseOwnerIf(owner, allow, AllocatedSID.keptFromReplaced)
}

// leftByEarlierRun reports whether got was loaded from the inventory at
// start, or still waits to be declared again.
func (a AllocatedSID) leftByEarlierRun() bool {
	return a.restored || a.fromInventory || a.awaitingRedeclare
}

// unadopted reports whether the running instance has not declared got.
func (a AllocatedSID) unadopted() bool { return a.fromInventory || a.awaitingRedeclare }

// keptFromReplaced reports whether got waits to be declared again since a
// registration replaced the instance that declared it.
func (a AllocatedSID) keptFromReplaced() bool { return a.unadopted() && !a.keptSince.IsZero() }

// declaredAgain ends got's wait.
func (a *AllocatedSID) declaredAgain() { a.awaitingRedeclare, a.keptSince = false, time.Time{} }

// leftAt reports whether an earlier run's SID is at the address sid.
func (a AllocatedSID) leftAt(sid netip.Addr) bool {
	return a.restored && a.SID == sid
}

// toRelease is owner's current SIDs and the sorted names of those a release
// removes. The ones keep names, if any, are not among them and wait to be
// declared again (ReleaseNotLeftIf, ReleaseNotAwaitedIf).
func (l *LocalSIDSet) toRelease(owner bpf.OwnerTag, keep func(AllocatedSID) bool) (map[string]AllocatedSID, []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	current := l.live[owner]
	names := make([]string, 0, len(current))
	for name, got := range current {
		if keep != nil && keep(got) {
			got.awaitingRedeclare = true
			current[name] = got
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return current, names
}

func (l *LocalSIDSet) releaseOwnerIf(owner bpf.OwnerTag, allow func() bool, keep func(AllocatedSID) bool) error {
	l.opMu.Lock()
	defer l.opMu.Unlock()
	if allow != nil && !allow() {
		return nil
	}
	if err := l.catchUp(); err != nil {
		return err
	}
	if l.inventory != nil {
		if err := l.sweepLeftovers(owner); err != nil {
			return err
		}
	}
	current, names := l.toRelease(owner, keep)

	var firstErr error
	for _, name := range names {
		if allow != nil && !allow() {
			break
		}
		// A write that failed for an earlier name stops the rest.
		if err := l.catchUp(); err != nil {
			return errors.Join(firstErr, err)
		}
		l.mu.Lock()
		got, ok := current[name]
		l.mu.Unlock()
		if !ok {
			continue
		}
		remove := l.remove
		if l.inventory != nil {
			remove = l.removePersistent
		}
		if err := remove(owner, got); err != nil {
			// Kept, not forgotten. The address and the name are what a
			// retry needs, and dropping them here would leave a dispatch
			// entry in the map that nothing knows about and nothing can
			// remove.
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		l.mu.Lock()
		delete(current, name)
		l.mu.Unlock()
	}
	if allow == nil || allow() {
		if err := l.releaseDrainingIf(owner, allow, keep); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.mu.Lock()
	if len(current) == 0 {
		delete(l.live, owner)
	}
	if len(l.live[owner]) == 0 && len(l.draining[owner]) == 0 {
		delete(l.highGen, owner)
	}
	l.mu.Unlock()
	return firstErr
}

// LiveCount is how many local SIDs an owner holds.
// LiveSIDs is what an owner holds, in the form a declaration has. It is
// what lets the host re-state an owner's own set when its scope narrows.
//
// The address is not part of it: a declaration names a locator and the
// host picks the address, so re-stating the set the plugin already holds
// hands back the same addresses rather than reallocating.
func (l *LocalSIDSet) LiveSIDs(owner bpf.OwnerTag) []LocalSID {
	l.mu.Lock()
	defer l.mu.Unlock()
	current := l.live[owner]
	out := make([]LocalSID, 0, len(current))
	for _, got := range current {
		out = append(out, got.declaration())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// unchangedAddresses resolves the addresses whose entries stay in place
// across applying desired: declarations that keep their entries, SIDs that
// will be handed over (they keep serving their routes while draining) and
// SIDs already draining. Callers serialize this snapshot with Apply before
// using it to remove SIDs.
func (l *LocalSIDSet) unchangedAddresses(owner bpf.OwnerTag, desired []LocalSID) (map[netip.Addr]struct{}, error) {
	l.mu.Lock()
	addresses := make(map[netip.Addr]struct{}, len(desired))
	_, inPlace := l.sids.(inPlaceSIDFunctionOps)
	var moving []AllocatedSID
	for _, want := range desired {
		got, ok := l.live[owner][want.Name]
		if !ok {
			continue
		}
		if got.matches(want) || inPlace && got.changesInPlace(want) {
			addresses[got.SID] = struct{}{}
		} else if l.inventory != nil && got.movesAddress(want) {
			moving = append(moving, got)
		}
	}
	for _, got := range l.draining[owner] {
		addresses[got.SID] = struct{}{}
	}
	l.mu.Unlock()
	for _, got := range moving {
		ok, err := l.handoverCandidate(owner, got)
		if err != nil {
			// Refuse before touching routes or SIDs: keeping a route on a
			// failed read would leave it pointing at an address Apply might
			// replace if a transient read error recovered before Apply's read.
			return nil, fmt.Errorf("local sid %q: check the entry being handed over: %w", got.Name, err)
		}
		if ok {
			addresses[got.SID] = struct{}{}
		}
	}
	return addresses, nil
}

// releasedBy is the addresses the owner holds that applying desired gives
// up: those unchangedAddresses does not keep.
func (l *LocalSIDSet) releasedBy(owner bpf.OwnerTag, desired []LocalSID) (map[netip.Addr]struct{}, error) {
	kept, err := l.unchangedAddresses(owner, desired)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	released := map[netip.Addr]struct{}{}
	for _, got := range l.live[owner] {
		if _, ok := kept[got.SID]; !ok {
			released[got.SID] = struct{}{}
		}
	}
	return released, nil
}

func (l *LocalSIDSet) LiveCount(owner bpf.OwnerTag) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.live[owner])
}

// OwnsSID reports whether the owner was allocated this exact address. It is
// how the advertise path bounds a VPN route's SID to the plugin's own SID
// space rather than to its locators: a granted locator can also hold the
// built-in exporter's or an operator's service SIDs, so locator containment
// alone would let a plugin advertise another party's SID inside it.
func (l *LocalSIDSet) OwnsSID(owner bpf.OwnerTag, sid netip.Addr) bool {
	_, ok := l.SIDStructure(owner, sid)
	return ok
}

// SIDStructure returns the effective SID Structure installed for an owned,
// non-stranded local SID. ok is false when owner does not hold sid. A
// draining SID is still owned until its deadline: the routes naming it stay
// valid while the plugin moves them to the SID that replaced it.
func (l *LocalSIDSet) SIDStructure(owner bpf.OwnerTag, sid netip.Addr) (bgp.SIDStructure, bool) {
	st, _, ok := l.sidLayout(owner, sid)
	return st, ok
}

// sidLayout also reports the flavor. An exact SID and a NEXT SID on the
// same locator both advertise AL=0, but only NEXT requires a structure.
func (l *LocalSIDSet) sidLayout(owner bpf.OwnerTag, sid netip.Addr) (bgp.SIDStructure, v1.PluginCSIDFlavor, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, got := range l.live[owner] {
		if got.SID == sid && !got.stranded {
			return got.Structure, got.csidFlavor, true
		}
	}
	for _, got := range l.draining[owner] {
		if got.SID == sid && !got.stranded && got.drain.phase.owned() {
			return got.Structure, got.csidFlavor, true
		}
	}
	return bgp.SIDStructure{}, 0, false
}

// install writes the dispatch entry that points a SID at the plugin's
// data-plane slot, and records the decap-VRF grant when the declaration
// names one. It returns the dispatch entry's aux index, which keys the
// grant. Grant removal resolves the live index in the map layer.
//
// A DecapVRF SID must carry an aux entry so CreateSidFunction stamps a
// non-zero aux index for the grant to key on -- even when the plugin
// declared no aux bytes of its own, since the built-in handoff nulls those
// bytes and takes the VRF from the grant instead.
func (l *LocalSIDSet) install(owner bpf.OwnerTag, sid netip.Addr, prefixLen uint8, want LocalSID, generation uint32) (uint32, error) {
	var decap DecapVRF
	if want.DecapVRF != "" {
		// Hold the grant lease across the resolve and the PutEndtVRFGrant below
		// (and the CreateSidFunction between them). VrfDelete takes the same
		// lease across its grant-reference check and device teardown, so the
		// resolve here cannot observe a live VRF that a delete then tears down
		// before this install writes the grant: either the grant lands first
		// and the delete refuses, or the delete wins and this resolve fails.
		if l.grantLease != nil {
			l.grantLease.Lock()
			defer l.grantLease.Unlock()
		}
		d, err := l.decapVRF(want)
		if err != nil {
			return 0, err
		}
		decap = d
	}

	entry := &bpf.SidFunctionEntry{Action: uint8(want.Slot)}
	var aux *bpf.SidAuxEntry
	if len(want.AuxRaw) > 0 || want.DecapVRF != "" {
		aux = bpf.NewSidAuxPluginRaw(want.AuxRaw)
	}
	prefix := formatSIDPrefix(sid, prefixLen)
	if err := l.sids.CreateSidFunctionAs(prefix, entry, aux, owner, sidIdentity(owner, want.Name, want.DecapVRF, decap, generation)); err != nil {
		return 0, fmt.Errorf("local sid %q: install %s: %w", want.Name, prefix, err)
	}
	if want.DecapVRF != "" {
		// The resolve above and this write are inside the grant lease taken at
		// the top of this branch, and VrfDelete takes the same lease across its
		// grant-reference check and device teardown, so the grant can never
		// record an ifindex that a concurrent delete is in the middle of
		// freeing. Outside a lease (grantLease nil, e.g. a test) this is the
		// same ifindex-keyed reference every VRF facet uses.
		if err := l.grants.PutEndtVRFGrant(uint32(entry.AuxIndex), decap.Ifindex); err != nil {
			// Undo the dispatch entry so nothing is left pointing at a decap
			// with no grant, which the data plane would drop on. If the undo
			// itself fails the entry is still live: signal that so the caller
			// keeps the address rather than releasing one the map still uses.
			if derr := l.sids.DeleteSidFunction(prefix, owner); derr != nil {
				return 0, fmt.Errorf("%w: local sid %q: grant decap VRF %q failed (%v) and rollback failed (%v)",
					errInstallEntryStranded, want.Name, want.DecapVRF, err, derr)
			}
			return 0, fmt.Errorf("local sid %q: grant decap VRF %q: %w", want.Name, want.DecapVRF, err)
		}
	}
	return uint32(entry.AuxIndex), nil
}

// DecapVRF is the VRF a DecapVRF declaration resolves to, read from one VRF
// object: the kernel ifindex of its L3 device, which the grant records, and
// its vrf_id, which the SID's identity carries (sidhold.VRFRef) so that a VRF
// made again under the same name is another VRF. Saved says the id is on
// disk; a SID for an unsaved id is sidhold.Unknown.
type DecapVRF struct {
	Ifindex uint32
	ID      uint32
	Saved   bool
}

func (d DecapVRF) ref(name string) sidhold.VRFRef {
	if name == "" {
		return sidhold.VRFRef{}
	}
	return sidhold.VRFRef{Name: name, ID: d.ID, Saved: d.Saved}
}

// decapVRF resolves the VRF a DecapVRF declaration names. The caller holds
// the grant lease across this and the grant write.
func (l *LocalSIDSet) decapVRF(want LocalSID) (DecapVRF, error) {
	if l.grants == nil || l.resolveVRF == nil {
		return DecapVRF{}, fmt.Errorf("local sid %q: declares decap VRF %q, but this daemon cannot grant one",
			want.Name, want.DecapVRF)
	}
	d, err := l.resolveVRF(want.DecapVRF)
	if err != nil {
		return DecapVRF{}, fmt.Errorf("local sid %q: resolve decap VRF %q: %w", want.Name, want.DecapVRF, err)
	}
	if d.Ifindex == 0 {
		return DecapVRF{}, fmt.Errorf("local sid %q: decap VRF %q resolved to ifindex 0", want.Name, want.DecapVRF)
	}
	return d, nil
}

// decapIfindex is the kernel ifindex decapVRF resolves to.
func (l *LocalSIDSet) decapIfindex(want LocalSID) (uint32, error) {
	d, err := l.decapVRF(want)
	return d.Ifindex, err
}

// removeEntry deletes the dispatch entry and keeps the address.
//
// Deleting the entry is what frees the aux index bound to it: the map
// layer allocates one per install and releases it only on delete.
//
// Mark the allocation unconfirmed before touching the maps: a failed delete
// may already have removed the grant or freed the aux index. Redeclaration
// must reinstall it, and advertisement must wait for that install to succeed.
// Only the map layer may delete the grant, using the exact owned entry's index.
func (l *LocalSIDSet) removeEntry(owner bpf.OwnerTag, got AllocatedSID) error {
	if err := l.prepareSIDRemoval(owner, got); err != nil {
		return err
	}
	prefix := got.dispatchPrefix()
	if err := l.sids.DeleteSidFunction(prefix, owner); err != nil {
		return fmt.Errorf("local sid %q: remove %s: %w", got.Name, prefix, err)
	}
	return nil
}

// remove deletes the dispatch entry and returns the address to its pool.
//
// The entry goes first: releasing the address while the data plane still
// dispatches on it would let the next allocation hand the same address to
// someone else while packets are still arriving for this one.
func (l *LocalSIDSet) remove(owner bpf.OwnerTag, got AllocatedSID) error {
	if err := l.removeEntry(owner, got); err != nil {
		return err
	}
	l.releaseAllocation(got.SID, got.binding)
	return nil
}

// validateLocalSID rejects a declaration the host cannot serve.
func validateLocalSID(s LocalSID) error {
	if s.Name == "" {
		return errors.New("local sid: declaration has no name")
	}
	if len(s.Name) > maxLocalSIDNameLen {
		return fmt.Errorf("local sid: name is %d bytes, limit %d", len(s.Name), maxLocalSIDNameLen)
	}
	if len(s.Locator) > maxLocalSIDNameLen {
		return fmt.Errorf("local sid %q: locator name is %d bytes, limit %d",
			s.Name, len(s.Locator), maxLocalSIDNameLen)
	}
	if s.Locator == "" {
		return fmt.Errorf("local sid %q: no locator", s.Name)
	}
	// The slot has to be one a plugin may occupy: pointing a SID at a
	// built-in behavior would let a plugin borrow vinbero's forwarding
	// under its own address.
	if err := bpf.ValidatePluginSlot("endpoint", s.Slot); err != nil {
		return fmt.Errorf("local sid %q: %w", s.Name, err)
	}
	if len(s.AuxRaw) > bpf.SidAuxPluginRawMax {
		return fmt.Errorf("local sid %q: aux payload is %d bytes, limit %d",
			s.Name, len(s.AuxRaw), bpf.SidAuxPluginRawMax)
	}
	if len(s.DecapVRF) > maxLocalSIDNameLen {
		return fmt.Errorf("local sid %q: decap VRF name is %d bytes, limit %d",
			s.Name, len(s.DecapVRF), maxLocalSIDNameLen)
	}
	if s.CSIDFlavor != 0 && s.CSIDFlavor != CSIDFlavorNext {
		return fmt.Errorf("local sid %q: unsupported csid_flavor %d", s.Name, s.CSIDFlavor)
	}
	switch s.ExpectedCSIDFormat {
	case "":
	case locator.CSIDFormatF3216.Name, locator.CSIDFormatF4816.Name, locator.CSIDFormatF3232.Name:
		if s.CSIDFlavor != CSIDFlavorNext {
			return fmt.Errorf("local sid %q: expected_csid_format requires NEXT", s.Name)
		}
	default:
		return fmt.Errorf("local sid %q: expected_csid_format must be F3216, F4816 or F3232", s.Name)
	}
	if s.CSIDFlavor == CSIDFlavorNext && s.ArgumentLen != 0 {
		return fmt.Errorf("local sid %q: NEXT requires argument_len zero", s.Name)
	}
	if s.ArgumentLen > 128 {
		return fmt.Errorf("local sid %q: argument_len %d exceeds 128 bits", s.Name, s.ArgumentLen)
	}
	return nil
}

// maxLocalSIDNameLen bounds the name a plugin gives a SID.
//
// The name is the plugin's own key for the allocation, kept for as long as
// it holds the SID. Nothing downstream reads it, so its only cost is the
// memory it occupies -- which is exactly why it needs a limit: without one
// a plugin can spend the host's memory on names for SIDs it never uses.
const maxLocalSIDNameLen = 256

// DecodeLocalSID converts a plugin's declaration into the internal form.
func DecodeLocalSID(in *v1.PluginLocalSid) (LocalSID, error) {
	if in == nil {
		return LocalSID{}, errors.New("local sid: nil declaration")
	}
	out := LocalSID{
		Name:               in.GetName(),
		Locator:            in.GetLocator(),
		Slot:               in.GetSlot(),
		AuxRaw:             append([]byte(nil), in.GetAuxRaw()...),
		DecapVRF:           in.GetDecapVrf(),
		ArgumentLen:        in.GetArgumentLen(),
		CSIDFlavor:         in.GetCsidFlavor(),
		ExpectedCSIDFormat: in.GetExpectedCsidFormat(),
	}
	return out, validateLocalSID(out)
}
