package locator

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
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
}

// NewManager returns a manager backed by an in-memory binding table.
func NewManager() *Manager {
	return &Manager{
		entries:      make(map[string]*managerEntry),
		bindings:     NewBindingTable(),
		reservations: make(map[string]SIDReservation),
		reservedSIDs: make(map[netip.Addr]string),
		checking:     make(map[netip.Addr]uint64),
	}
}

// Add registers a new locator. Returns ErrLocatorExists when the name is
// taken, ErrLocatorPrefixInUse when another locator already owns the
// prefix, and the underlying Validate error when the definition itself
// is malformed.
func (m *Manager) Add(loc *Locator) error {
	if err := loc.Validate(); err != nil {
		return err
	}
	// Normalize away host bits: fd00:a::1/48 and fd00:a::/48 must be one
	// locator, not two SID-colliding ones, and every consumer that
	// compares or derives from the prefix (BuildSID, the SID-side
	// delete guard, FindByContaining) assumes the masked form.
	loc.Prefix = loc.Prefix.Masked()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.entries[loc.Name]; ok {
		return fmt.Errorf("%w: %q", ErrLocatorExists, loc.Name)
	}
	for _, e := range m.entries {
		if e.loc.Prefix.Masked() == loc.Prefix.Masked() {
			return fmt.Errorf("%w: %s already used by %q", ErrLocatorPrefixInUse, loc.Prefix, e.loc.Name)
		}
	}
	// Copy so external callers cannot mutate the registered definition
	// out from under the allocator.
	copyLoc := *loc
	copyLoc.Prefix = copyLoc.Prefix.Masked()
	if err := m.checkReservationLocatorLocked(copyLoc); err != nil {
		return err
	}
	e := &managerEntry{loc: &copyLoc, alloc: NewBitmapAllocator(&copyLoc)}
	for _, r := range m.reservations {
		if r.Locator.Name == loc.Name {
			if _, err := e.alloc.Allocate(&r.Function); err != nil {
				return fmt.Errorf("restore SID reservation %q: %w", r.Key, err)
			}
		}
	}
	m.entries[loc.Name] = e
	return nil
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
		return fmt.Errorf("%w: %q has %d active bindings", ErrLocatorInUse, name, len(used))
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
		}
	}
	delete(m.entries, name)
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
// binding, so nothing but a restart releases it. It is for a function that
// an installed SID uses through a nested locator (export.MarkInstalledSIDs):
// the binding goes to one locator, the others only keep it from allocation.
func (m *Manager) Occupy(name string, function uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[name]
	if !ok {
		return fmt.Errorf("%w: %q", ErrLocatorNotFound, name)
	}
	_, err := e.alloc.Allocate(&function)
	return err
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
// auto-allocation, otherwise the value is pinned manually.
func (m *Manager) AllocateSID(locatorName string, requested *uint32) (netip.Addr, Binding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allocateSIDLocked(locatorName, requested)
}

func (m *Manager) allocateSIDLocked(locatorName string, requested *uint32) (netip.Addr, Binding, error) {
	e, ok := m.entries[locatorName]
	if !ok {
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: %q", ErrLocatorNotFound, locatorName)
	}
	fn, err := e.alloc.Allocate(requested)
	if err != nil {
		return netip.Addr{}, Binding{}, err
	}
	sid, err := e.loc.BuildSID(fn)
	if err != nil {
		e.alloc.Release(fn)
		return netip.Addr{}, Binding{}, err
	}
	b := Binding{LocatorName: locatorName, Function: fn}
	// Record cannot fail today (in-memory BindingTable). Phase 2 swaps in
	// a BPF-backed implementation whose write can fail, so the rollback
	// path is wired up now.
	if err := m.bindings.Record(sid, b); err != nil {
		e.alloc.Release(fn)
		return netip.Addr{}, Binding{}, fmt.Errorf("record binding: %w", err)
	}
	return sid, b, nil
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
}

// BindingOf returns the recorded (locator, function) for a sid, if any.
// Used by /vbctl sid list to render the locator origin of each entry.
func (m *Manager) BindingOf(sid netip.Addr) (Binding, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bindings.Lookup(sid)
}
