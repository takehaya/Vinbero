package locator

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"

	"go.uber.org/zap"
)

// ErrLocatorExists is returned by Manager.Add when a locator name is
// already registered.
var ErrLocatorExists = errors.New("locator: already registered")

// ErrLocatorPrefixInUse is returned by Manager.Add when the requested
// prefix is already covered by another registered locator. Sharing a
// prefix across two names would produce SID collisions at the byte
// level, so the manager rejects it up front.
var ErrLocatorPrefixInUse = errors.New("locator: prefix already registered under another name")

// ErrLocatorNotFound is returned when an operation references an unknown
// locator name.
var ErrLocatorNotFound = errors.New("locator: not found")

// ErrLocatorInUse is returned by Manager.Delete when bindings still
// reference the locator and force=false.
var ErrLocatorInUse = errors.New("locator: still referenced by SID bindings")

// managerEntry groups a locator with its dedicated allocator so the two
// can never drift out of sync (e.g. allocator handed back for a name
// whose locator definition was just deleted). The manager only stores
// pointers to entries; the locator value is copied on registration so
// external mutation cannot reach the allocator state.
type managerEntry struct {
	loc   *Locator
	alloc FunctionAllocator
	// warnedGIB is set once a function below the LIB band of a NEXT-C-SID
	// locator was logged (noteFunctionLocked), so the warning comes once
	// per locator and not once per SID.
	warnedGIB bool
}

// Manager owns the runtime state of the locator subsystem: registered
// locators with their per-locator allocators, plus the SID binding
// table. It is the single object the RPC handler and the SidFunction
// handler talk to.
type Manager struct {
	mu           sync.RWMutex
	entries      map[string]*managerEntry
	bindings     BindingTable
	reservations map[string]SIDReservation
	reservedSIDs map[netip.Addr]string
	// checking holds the SIDs that AllocateUsableSID and
	// AllocateUsableReservedSID have bound but not yet kept or freed, each
	// with the token of the allocation that bound it. LocatorOfSID does not
	// take a locator from them. An entry goes with its binding, whoever
	// removes that.
	checking  map[netip.Addr]uint64
	nextCheck uint64
	// occupied holds, per SID address, the functions of other locators kept
	// in use for it. Only one locator can hold the binding of an address, so
	// a nested locator covering the same address takes an occupation
	// instead; it goes back with the binding, whoever releases that.
	occupied map[netip.Addr][]occupation
	logger   *zap.Logger
}

// occupation is one locator's function kept in use for a SID address whose
// binding another locator holds.
type occupation struct {
	LocatorName string
	Function    uint32
}

// NewManager returns a manager backed by an in-memory binding table.
func NewManager() *Manager {
	return &Manager{
		entries:      make(map[string]*managerEntry),
		bindings:     NewBindingTable(),
		reservations: make(map[string]SIDReservation),
		reservedSIDs: make(map[netip.Addr]string),
		checking:     make(map[netip.Addr]uint64),
		occupied:     make(map[netip.Addr][]occupation),
		logger:       zap.NewNop(),
	}
}

// SetLogger sets where the manager warns about a NEXT-C-SID function that can
// shadow a node C-SID (warnBlockOverlapsLocked, noteFunctionLocked). Call it
// before the first Add.
func (m *Manager) SetLogger(lg *zap.Logger) {
	if lg == nil {
		lg = zap.NewNop()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.logger = lg
}

// Add registers a new locator. Returns ErrLocatorExists when the name is
// taken, ErrLocatorPrefixInUse when another locator already owns the
// prefix, and the underlying Validate error when the definition itself
// is malformed.
func (m *Manager) Add(loc *Locator) error {
	_, err := m.AddAndCommit(loc, nil, nil)
	return err
}

// SIDClaim is one function of a locator that a SID installed outside it
// already uses. Bind records that SID's own binding, so its delete releases
// the function; without it the function is only kept from allocation, and
// goes back with the binding of the address (another locator owns it).
type SIDClaim struct {
	Function uint32
	// PrefixBits is the trigger prefix length of the installed entry the
	// claim belongs to, recorded so only a delete of that prefix releases
	// the function.
	PrefixBits int
	Bind       bool
}

// AddAndCommit registers loc together with the functions of the SIDs
// already installed inside it, in one critical section: commit writes the
// locator while no allocation can come from it, the claims are taken, and
// the locator becomes visible only when both succeeded. A failure leaves
// nothing registered and nothing allocated, so a locator this returns an
// error for never holds a SID. It returns the SIDs whose binding it
// recorded, for the caller's post-add hooks. A nil commit is Add.
func (m *Manager) AddAndCommit(loc *Locator, claims []SIDClaim, commit func() error) ([]netip.Addr, error) {
	if err := loc.Validate(); err != nil {
		return nil, err
	}
	// Normalize away host bits: fd00:a::1/48 and fd00:a::/48 must be one
	// locator, not two SID-colliding ones, and every consumer that
	// compares or derives from the prefix (BuildSID, the SID-side
	// delete guard, FindByContaining) assumes the masked form.
	loc.Prefix = loc.Prefix.Masked()
	m.mu.Lock()
	defer m.mu.Unlock()
	e, err := m.newEntryLocked(loc)
	if err != nil {
		return nil, err
	}
	bound, occupied, err := m.claimLocked(e, claims)
	if err != nil {
		return nil, err
	}
	if commit != nil {
		if err := commit(); err != nil {
			// The entry is never published, so the claims go with it.
			m.forgetClaimsLocked(bound)
			m.forgetOccupationsLocked(occupied)
			return nil, err
		}
	}
	m.entries[e.loc.Name] = e
	m.warnBlockOverlapsLocked(e)
	for _, r := range m.reservations {
		if r.Locator.Name == e.loc.Name {
			m.noteFunctionLocked(e, r.Function)
		}
	}
	for _, c := range claims {
		m.noteFunctionLocked(e, c.Function)
	}
	return bound, nil
}

// newEntryLocked builds the entry for loc once it is known to be
// registrable, and takes the functions of the durable reservations that
// name it. It publishes nothing: the caller inserts the entry.
func (m *Manager) newEntryLocked(loc *Locator) (*managerEntry, error) {
	if _, ok := m.entries[loc.Name]; ok {
		return nil, fmt.Errorf("%w: %q", ErrLocatorExists, loc.Name)
	}
	for _, e := range m.entries {
		if e.loc.Prefix.Masked() == loc.Prefix.Masked() {
			return nil, fmt.Errorf("%w: %s already used by %q", ErrLocatorPrefixInUse, loc.Prefix, e.loc.Name)
		}
	}
	// Copy so external callers cannot mutate the registered definition
	// out from under the allocator.
	copyLoc := *loc
	copyLoc.Prefix = copyLoc.Prefix.Masked()
	if err := m.checkReservationLocatorLocked(copyLoc); err != nil {
		return nil, err
	}
	e := &managerEntry{loc: &copyLoc, alloc: NewFunctionAllocator(&copyLoc)}
	for _, r := range m.reservations {
		if r.Locator.Name != loc.Name {
			continue
		}
		if _, err := e.alloc.Allocate(&r.Function); err != nil {
			return nil, fmt.Errorf("restore SID reservation %q: %w", r.Key, err)
		}
	}
	return e, nil
}

// claimLocked takes the functions of the installed SIDs the locator is
// added with. A binding recorded before a later claim fails is forgotten
// again: the entry itself is never published on that path, and no
// allocation could have come from it.
func (m *Manager) claimLocked(e *managerEntry, claims []SIDClaim) (bound []netip.Addr, occupied []occupationAt, err error) {
	fail := func(format string, args ...any) ([]netip.Addr, []occupationAt, error) {
		m.forgetClaimsLocked(bound)
		m.forgetOccupationsLocked(occupied)
		return nil, nil, fmt.Errorf(format, args...)
	}
	for _, c := range claims {
		sid, berr := e.loc.BuildSID(c.Function)
		if berr != nil {
			return fail("claim function 0x%x in locator %q: %w", c.Function, e.loc.Name, berr)
		}
		if _, aerr := e.alloc.Allocate(&c.Function); aerr != nil {
			// A durable reservation already holds an occupied function;
			// there is nothing left to keep from allocation.
			if !c.Bind && errors.Is(aerr, ErrFunctionInUse) {
				continue
			}
			return fail("claim function 0x%x in locator %q: %w", c.Function, e.loc.Name, aerr)
		}
		if !c.Bind {
			// A nested locator covers the address but does not own its
			// binding: the occupation goes back with that binding. Without
			// one (it went since the take-in was decided) nothing would
			// release it, so it stays as Occupy's.
			if _, bound := m.bindings.Lookup(sid); !bound {
				continue
			}
			m.occupied[sid] = append(m.occupied[sid], occupation{LocatorName: e.loc.Name, Function: c.Function})
			occupied = append(occupied, occupationAt{sid: sid, name: e.loc.Name, fn: c.Function})
			continue
		}
		b := Binding{LocatorName: e.loc.Name, Function: c.Function, Prefix: bindingPrefix(sid, c.PrefixBits)}
		if rerr := m.bindings.Record(sid, b); rerr != nil {
			return fail("claim function 0x%x in locator %q: %w", c.Function, e.loc.Name, rerr)
		}
		bound = append(bound, sid)
	}
	return bound, occupied, nil
}

// occupationAt is one occupation a claim pass added, so a failed pass can
// take exactly that one back.
type occupationAt struct {
	sid  netip.Addr
	name string
	fn   uint32
}

// forgetOccupationsLocked takes back the occupations a claim pass added for a
// locator that is not registered, and gives their functions back.
func (m *Manager) forgetOccupationsLocked(added []occupationAt) {
	for _, a := range added {
		list := m.occupied[a.sid]
		for i := len(list) - 1; i >= 0; i-- {
			if list[i].LocatorName == a.name && list[i].Function == a.fn {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(m.occupied, a.sid)
		} else {
			m.occupied[a.sid] = list
		}
		m.releaseOccupiedLocked(a.name, a.fn)
	}
}

// forgetClaimsLocked drops the bindings a claim pass recorded for a locator
// that is not registered, so the same locator can be added again.
func (m *Manager) forgetClaimsLocked(sids []netip.Addr) {
	for _, sid := range sids {
		m.bindings.Forget(sid)
	}
}

// warnBlockOverlapsLocked warns when the automatic range of a NEXT-C-SID
// locator holds the node C-SID of a locator of the same block, e's own
// included, or e's node C-SID lies in the range of another one. The node
// C-SIDs of one domain are numbered alike, so a function handed out there
// can equal the node C-SID of another node and take the traffic sent
// through this node to it (see DefaultFunctionAutoRange). It warns and does
// not refuse: a range written for an earlier version keeps working. The walk
// is over the registered locators, which the config and the API declare one
// by one.
func (m *Manager) warnBlockOverlapsLocked(e *managerEntry) {
	if _, ok := e.loc.NodeCSID(); !ok {
		return
	}
	for _, o := range m.entries {
		if !e.loc.sameBlock(o.loc) {
			continue
		}
		m.warnNodeInRangeLocked(o.loc, e.loc)
		if o != e {
			m.warnNodeInRangeLocked(e.loc, o.loc)
		}
	}
}

// warnNodeInRangeLocked warns when node's node C-SID lies in the automatic
// range of rng.
func (m *Manager) warnNodeInRangeLocked(node, rng *Locator) {
	csid, ok := node.NodeCSID()
	if !ok || csid < rng.FunctionAutoStart || csid > rng.FunctionAutoEnd {
		return
	}
	lo, hi := DefaultFunctionAutoRange(rng.Behavior, rng.FunctionLen)
	m.logger.Warn("a node C-SID of this block lies in the automatic function range of a uSID locator; a function handed out there can equal the node C-SID of another node and take the traffic sent through this node to it. Keep the range in the LIB, above the node C-SIDs of the domain",
		zap.String("locator", rng.Name),
		zap.String("function_auto_range", fmt.Sprintf("%#x-%#x", rng.FunctionAutoStart, rng.FunctionAutoEnd)),
		zap.String("node_locator", node.Name), zap.String("node_csid", fmt.Sprintf("%#x", csid)),
		zap.String("default_range", fmt.Sprintf("%#x-%#x", lo, hi)))
}

// noteFunctionLocked warns, once per locator, when function of a NEXT-C-SID
// locator lies below the LIB band, where it can equal the node C-SID of
// another node of the block. Such a function is kept: it is one an earlier
// version handed out, one a record names, or one pinned by hand. It is called
// where a function is kept, not where a candidate is tried (allocate and
// keep in usable.go), so a function given back at once spends no warning.
func (m *Manager) noteFunctionLocked(e *managerEntry, function uint32) {
	if e.warnedGIB || !e.loc.GIBFunction(function) {
		return
	}
	e.warnedGIB = true
	m.logger.Warn("a uSID locator has a function in use below the LIB band; it can equal the node C-SID of another node of the block and take the traffic sent through this node to it. It is kept; this warning comes once per locator",
		zap.String("locator", e.loc.Name), zap.String("function", fmt.Sprintf("%#x", function)),
		zap.String("function_auto_range", fmt.Sprintf("%#x-%#x", e.loc.FunctionAutoStart, e.loc.FunctionAutoEnd)))
}

// Delete removes a locator. With force=false the call fails if any
// bindings still reference it (returning ErrLocatorInUse). With
// force=true the manager only drops its own state; the caller is
// responsible for tearing down the upstream SIDs (sid_function_map
// entries) first. Durable reservations remain pending and are restored on Add.
func (m *Manager) Delete(name string, force bool) error {
	return m.DeleteAndCommit(name, force, nil)
}

// DeleteAndCommit removes a locator like Delete, calling commit once the
// locator is known to be removable and before it is removed, under the
// manager's lock: no allocation from the locator can come in between. When
// commit fails nothing is removed and its error is returned. commit must not
// call the manager. A nil commit is Delete.
func (m *Manager) DeleteAndCommit(name string, force bool, commit func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[name]; !ok {
		return fmt.Errorf("%w: %q", ErrLocatorNotFound, name)
	}
	used := m.bindings.ListByLocator(name)
	if !force && len(used) > 0 {
		return fmt.Errorf("%w: %q has %s", ErrLocatorInUse, name, describeBindings(used))
	}
	if commit != nil {
		if err := commit(); err != nil {
			return err
		}
	}
	// A forced delete drops the bindings with the locator. They record
	// which (locator, function) minted a SID, so keeping them would leave
	// rows pointing at a locator that no longer exists -- and re-creating
	// that locator would then fail on ErrBindingExists for every SID it
	// still covers.
	for _, sid := range used {
		if _, reserved := m.reservedSIDs[sid]; !reserved {
			m.bindings.Forget(sid)
			delete(m.checking, sid)
			m.releaseOccupationsLocked(sid)
		}
	}
	delete(m.entries, name)
	m.dropOccupationsOfLocked(name)
	return nil
}

// Get returns a copy of the registered locator.
func (m *Manager) Get(name string) (Locator, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[name]
	if !ok {
		return Locator{}, false
	}
	return *e.loc, true
}

// FindByContaining returns the registered locator whose Prefix covers addr,
// or ok=false when no locator owns it. When nested locator prefixes cover
// addr the longest prefix wins, so the result does not flap with map
// iteration order; longest-match alone is deterministic because two
// same-length prefixes containing the same addr would be the same prefix,
// which Add rejects.
func (m *Manager) FindByContaining(addr netip.Addr) (Locator, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.findByContainingLocked(addr)
}

func (m *Manager) findByContainingLocked(addr netip.Addr) (Locator, bool) {
	var best *Locator
	for _, e := range m.entries {
		if !e.loc.Prefix.Contains(addr) {
			continue
		}
		if best == nil || e.loc.Prefix.Bits() > best.Prefix.Bits() {
			best = e.loc
		}
	}
	if best == nil {
		return Locator{}, false
	}
	return *best, true
}

// LocatorOfSID returns the locator sid was allocated from, or the longest one
// that contains it when no allocation is recorded. Nested locators may both
// contain a SID, and only the record tells which one it belongs to: ok is
// false when it names a locator that is not registered (a restored SID
// reservation may precede its locator), not another locator's layout. A
// function that an allocation is still checking is not yet allocated, and
// one it refuses never is: its binding is passed over.
func (m *Manager) LocatorOfSID(sid netip.Addr) (Locator, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, pending := m.checking[sid]; pending {
		return m.findByContainingLocked(sid)
	}
	if b, ok := m.bindings.Lookup(sid); ok {
		e, ok := m.entries[b.LocatorName]
		if !ok {
			return Locator{}, false
		}
		return *e.loc, true
	}
	return m.findByContainingLocked(sid)
}

// Occupy marks function in use in the locator named name without recording a
// binding, so nothing but a restart or ReleaseOccupied releases it. It is for
// a function no SID address can be named for; OccupyAt is the form that goes
// back with the binding of the address the function serves.
func (m *Manager) Occupy(name string, function uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.occupyLocked(name, function)
}

// OccupyAt marks function in use in the locator named name for the SID
// address sid, whose binding another locator holds: the function goes back
// when that binding does. It is what a nested locator takes for an address it
// covers but does not own.
func (m *Manager) OccupyAt(sid netip.Addr, name string, function uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.occupyLocked(name, function); err != nil {
		return err
	}
	// Without a binding at the address nothing would tell when to release
	// it: it then stays as Occupy's, until a restart or ReleaseOccupied.
	if _, bound := m.bindings.Lookup(sid); bound {
		m.occupied[sid] = append(m.occupied[sid], occupation{LocatorName: name, Function: function})
	}
	return nil
}

func (m *Manager) occupyLocked(name string, function uint32) error {
	e, ok := m.entries[name]
	if !ok {
		return fmt.Errorf("%w: %q", ErrLocatorNotFound, name)
	}
	if _, err := e.alloc.Allocate(&function); err != nil {
		return err
	}
	m.noteFunctionLocked(e, function)
	return nil
}

// ReleaseOccupied frees a function previously taken with Occupy in name, as
// long as no active binding in name or durable reservation holds that SID.
func (m *Manager) ReleaseOccupied(name string, function uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseOccupiedLocked(name, function)
}

func (m *Manager) releaseOccupiedLocked(name string, function uint32) {
	e, ok := m.entries[name]
	if !ok {
		return
	}
	sid, err := e.loc.BuildSID(function)
	if err != nil {
		return
	}
	if _, reserved := m.reservedSIDs[sid]; reserved {
		return
	}
	if b, bound := m.bindings.Lookup(sid); bound && b.LocatorName == name && b.Function == function {
		return
	}
	e.alloc.Release(function)
}

// dropOccupationsOfLocked forgets every function the locator name kept in
// use for another locator's address: its allocator goes with the locator.
func (m *Manager) dropOccupationsOfLocked(name string) {
	for sid, list := range m.occupied {
		kept := list[:0]
		for _, o := range list {
			if o.LocatorName != name {
				kept = append(kept, o)
			}
		}
		if len(kept) == 0 {
			delete(m.occupied, sid)
			continue
		}
		m.occupied[sid] = kept
	}
}

// releaseOccupationsLocked gives back the functions other locators kept in
// use for sid, which is released with its binding.
func (m *Manager) releaseOccupationsLocked(sid netip.Addr) {
	for _, o := range m.occupied[sid] {
		m.releaseOccupiedLocked(o.LocatorName, o.Function)
	}
	delete(m.occupied, sid)
}

// List returns a snapshot of every registered locator.
func (m *Manager) List() []Locator {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Locator, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, *e.loc)
	}
	return out
}

// AllocateSID reserves a function in locatorName and returns the
// materialized SID together with the binding that the caller must keep
// alive until ReleaseSID is called. requested=nil triggers
// auto-allocation, otherwise the value is pinned manually. The binding
// names the SID itself as the trigger prefix; AllocateSIDFor names another.
func (m *Manager) AllocateSID(locatorName string, requested *uint32) (netip.Addr, Binding, error) {
	return m.AllocateSIDFor(locatorName, requested, 128)
}

// AllocateSIDFor is AllocateSID for a SID installed at a trigger prefix of
// prefixBits: 128 for a service SID, block + node + function for a uA or a
// /64-shaped REPLACE-CSID entry, and an installed entry's own length when a
// restart or a locator add marks it. Only a delete of that prefix releases
// the function.
func (m *Manager) AllocateSIDFor(locatorName string, requested *uint32, prefixBits int) (netip.Addr, Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sid, b, err := m.allocateSIDLocked(locatorName, requested, prefixBits)
	if err == nil {
		m.noteFunctionLocked(m.entries[locatorName], b.Function)
	}
	return sid, b, err
}

func (m *Manager) allocateSIDLocked(locatorName string, requested *uint32, prefixBits int) (netip.Addr, Binding, error) {
	e, ok := m.entries[locatorName]
	if !ok {
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: %q", ErrLocatorNotFound, locatorName)
	}
	if requested != nil {
		return m.allocateExplicitLocked(e, locatorName, *requested, prefixBits)
	}
	return m.allocateAutoLocked(e, locatorName, prefixBits)
}

// bindingPrefix is the trigger prefix a binding records: the SID at
// prefixBits, or the SID's own /128 for an unknown length.
func bindingPrefix(sid netip.Addr, prefixBits int) netip.Prefix {
	if prefixBits <= 0 || prefixBits > 128 {
		prefixBits = 128
	}
	return netip.PrefixFrom(sid, prefixBits).Masked()
}

func (m *Manager) allocateExplicitLocked(e *managerEntry, locatorName string, requested uint32, prefixBits int) (netip.Addr, Binding, error) {
	fn, err := e.alloc.Allocate(&requested)
	if err != nil {
		return netip.Addr{}, Binding{}, err
	}
	sid, err := e.loc.BuildSID(fn)
	if err != nil {
		e.alloc.Release(fn)
		return netip.Addr{}, Binding{}, err
	}
	b := Binding{LocatorName: locatorName, Function: fn, Prefix: bindingPrefix(sid, prefixBits)}
	if err := m.bindings.Record(sid, b); err != nil {
		e.alloc.Release(fn)
		return netip.Addr{}, Binding{}, fmt.Errorf("record binding: %w", err)
	}
	return sid, b, nil
}

// allocateAutoLocked allocates the next free function whose built SID is not
// already bound (for example by a nested locator covering the same address).
// Colliding functions are held temporarily so the allocator advances past
// them, and released when the call returns so they remain available once the
// other locator frees that address.
func (m *Manager) allocateAutoLocked(e *managerEntry, locatorName string, prefixBits int) (netip.Addr, Binding, error) {
	if e.loc.FunctionAutoStart == 0 && e.loc.FunctionAutoEnd == 0 {
		// 0 and 0 mean no automatic allocation. The allocator would still
		// hand out function 0 of a locator that does not reserve it.
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: locator %q has no automatic range (function_auto_start and function_auto_end are 0); name the function, or set both function_auto_start and function_auto_end (a bound left out reads as 16 or 65534)",
			ErrPoolExhausted, locatorName)
	}
	var skipped []uint32
	defer func() {
		for _, fn := range skipped {
			e.alloc.Release(fn)
		}
	}()
	for {
		fn, err := e.alloc.Allocate(nil)
		if errors.Is(err, ErrPoolExhausted) {
			return netip.Addr{}, Binding{}, fmt.Errorf("%w: locator %q has no free function in its automatic range %#x-%#x; widen it by setting both function_auto_start and function_auto_end (a bound left out reads as 16 or 65534) in bgp.locators[], or both --function-auto-start and --function-auto-end of vinbero locator create",
				err, locatorName, e.loc.FunctionAutoStart, e.loc.FunctionAutoEnd)
		}
		if err != nil {
			return netip.Addr{}, Binding{}, err
		}
		sid, err := e.loc.BuildSID(fn)
		if err != nil {
			e.alloc.Release(fn)
			return netip.Addr{}, Binding{}, err
		}
		b := Binding{LocatorName: locatorName, Function: fn, Prefix: bindingPrefix(sid, prefixBits)}
		if err := m.bindings.Record(sid, b); err != nil {
			if errors.Is(err, ErrBindingExists) {
				skipped = append(skipped, fn)
				continue
			}
			e.alloc.Release(fn)
			return netip.Addr{}, Binding{}, fmt.Errorf("record binding: %w", err)
		}
		return sid, b, nil
	}
}

// ReleaseSID returns the function value behind sid (if known) to the
// locator's allocator. Unknown sids (manual / direct-prefix SIDs that
// were never recorded) are silent no-ops so SidFunctionDelete can call
// this unconditionally.
func (m *Manager) ReleaseSID(sid netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, reserved := m.reservedSIDs[sid]; reserved {
		return
	}
	m.releaseSIDLocked(sid)
}

// ReleaseOrRetarget gives the function behind b back to its locator when no
// SID of the address is left (remaining is empty), and otherwise records the
// most specific of remaining as the binding's trigger prefix, so that the
// delete of that entry releases the function. It acts only while b is still
// the binding recorded for sid, so an allocation that took the address in
// between keeps its own. It reports whether the function is free again.
func (m *Manager) ReleaseOrRetarget(sid netip.Addr, b Binding, remaining []netip.Prefix) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.bindings.Lookup(sid)
	if !ok || cur != b {
		return false
	}
	if len(remaining) == 0 {
		if _, reserved := m.reservedSIDs[sid]; reserved {
			return false
		}
		m.releaseSIDLocked(sid)
		return true
	}
	best := remaining[0]
	for _, p := range remaining[1:] {
		if p.Bits() > best.Bits() {
			best = p
		}
	}
	next := cur
	next.Prefix = best.Masked()
	if _, ok := m.bindings.Forget(sid); !ok {
		return false
	}
	if err := m.bindings.Record(sid, next); err != nil {
		_ = m.bindings.Record(sid, cur)
	}
	return false
}

func (m *Manager) releaseSIDLocked(sid netip.Addr) {
	b, ok := m.bindings.Forget(sid)
	if !ok {
		return
	}
	delete(m.checking, sid)
	e := m.entries[b.LocatorName]
	if e != nil {
		e.alloc.Release(b.Function)
	}
	m.releaseOccupationsLocked(sid)
}

// BindingOf returns the recorded (locator, function) for a sid, if any.
// Used by /vbctl sid list to render the locator origin of each entry.
func (m *Manager) BindingOf(sid netip.Addr) (Binding, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bindings.Lookup(sid)
}

// DescribeBindings says how many SIDs are bound to the named locator and
// lists the first few; "" when there is none.
func (m *Manager) DescribeBindings(name string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	used := m.bindings.ListByLocator(name)
	if len(used) == 0 {
		return ""
	}
	return describeBindings(used)
}

func describeBindings(sids []netip.Addr) string {
	return fmt.Sprintf("%d active bindings: %s", len(sids), listSIDs(sids))
}

// listSIDs names the first few of sids in address order, and how many more
// there are, so a refusal says what to remove first.
func listSIDs(sids []netip.Addr) string {
	const shown = 5
	sorted := slices.Clone(sids)
	slices.SortFunc(sorted, netip.Addr.Compare)
	out := ""
	for i, sid := range sorted[:min(len(sorted), shown)] {
		if i > 0 {
			out += ", "
		}
		out += sid.String()
	}
	if len(sorted) > shown {
		out += fmt.Sprintf(" and %d more", len(sorted)-shown)
	}
	return out
}
