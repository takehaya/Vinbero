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
	loc        *Locator
	alloc      FunctionAllocator
	deleting   bool
	checkHolds bool // allocation in progress, under Manager.mu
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
	pending      map[string]Locator
	index        SIDIndex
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
	logger    *zap.Logger
}

// NewManager returns a manager backed by an in-memory binding table.
func NewManager() *Manager {
	return &Manager{
		entries:      make(map[string]*managerEntry),
		pending:      make(map[string]Locator),
		bindings:     NewBindingTable(),
		reservations: make(map[string]SIDReservation),
		reservedSIDs: make(map[netip.Addr]string),
		checking:     make(map[netip.Addr]uint64),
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
	return m.AddAndCommit(loc, nil)
}

// AddAndCommit reserves the name and prefix before saving. Only the
// published locator can issue SIDs. A save can block without holding mu.
func (m *Manager) AddAndCommit(loc *Locator, commit func() error) error {
	if err := loc.Validate(); err != nil {
		return err
	}
	loc.Prefix = loc.Prefix.Masked()
	def := *loc
	m.mu.Lock()
	if err := m.reserveLocatorLocked(def); err != nil {
		m.mu.Unlock()
		return err
	}
	m.mu.Unlock()

	var err error
	if commit != nil {
		err = commit()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pending, def.Name)
	if err != nil {
		return err
	}
	e := &managerEntry{loc: &def, alloc: NewFunctionAllocator(&def)}
	skip := func(fn uint32) uint64 { return m.skipBusyLocked(e, fn) }
	switch a := e.alloc.(type) {
	case *bitmapAllocator:
		a.skipBusy = skip
	case *sparseAllocator:
		a.skipBusy = skip
	}
	m.entries[def.Name] = e
	m.warnBlockOverlapsLocked(e)
	// Restore only reservations still held when the save finishes.
	for _, r := range m.reservations {
		if r.Locator.Name == def.Name {
			// RestoreSIDReservations validated the layout and uniqueness.
			_, _ = e.alloc.Allocate(&r.Function)
			m.noteFunctionLocked(e, r.Function)
		}
	}
	return nil
}

func (m *Manager) reserveLocatorLocked(loc Locator) error {
	if _, ok := m.pending[loc.Name]; ok || m.entries[loc.Name] != nil {
		return fmt.Errorf("%w: %q", ErrLocatorExists, loc.Name)
	}
	for _, e := range m.entries {
		if e.loc.Prefix == loc.Prefix {
			return fmt.Errorf("%w: %s already used by %q", ErrLocatorPrefixInUse, loc.Prefix, e.loc.Name)
		}
	}
	for _, other := range m.pending {
		if other.Prefix == loc.Prefix {
			return fmt.Errorf("%w: %s pending for %q", ErrLocatorPrefixInUse, loc.Prefix, other.Name)
		}
	}
	if err := m.checkReservationLocatorLocked(loc); err != nil {
		return err
	}
	m.pending[loc.Name] = loc
	return nil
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

// DeleteAndCommit blocks new allocations from this locator until commit
// returns. Existing users may release reservations while the save runs.
func (m *Manager) DeleteAndCommit(name string, force bool, commit func() error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[name]
	if e == nil || e.deleting {
		return fmt.Errorf("%w: %q", ErrLocatorNotFound, name)
	}
	if !force {
		if idx, ok := m.index.(sidCounts); ok {
			n, err := idx.LiveSIDCount(e.loc.Prefix, e.loc.Prefix.Bits()+int(e.loc.FunctionLen), !e.loc.reservesZeroFunction())
			if err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("%w: %q has %d installed SID addresses", ErrLocatorInUse, name, n)
			}
		}
		if used := m.bindings.ListByLocator(name); len(used) > 0 {
			return fmt.Errorf("%w: %q has %s", ErrLocatorInUse, name, describeBindings(used))
		}
	}
	if commit != nil {
		e.deleting = true
		m.mu.Unlock()
		err := commit()
		m.mu.Lock()
		e.deleting = false
		if err != nil {
			return err
		}
	}
	used := m.bindings.ListByLocator(name)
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
	if b, ok := m.bindingLocked(sid); ok {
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
// a function that an installed SID uses through a nested locator
// (export.MarkInstalledSIDs): the binding goes to one locator, the others only
// keep it from allocation.
func (m *Manager) Occupy(name string, function uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[name]
	if !ok || e.deleting {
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

// List returns a snapshot of every registered locator.
func (m *Manager) List() []Locator {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.listLocked()
}

func (m *Manager) listLocked() []Locator {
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
	sid, b, err := m.allocateSIDLocked(locatorName, requested, false)
	if err == nil {
		m.noteFunctionLocked(m.entries[locatorName], b.Function)
	}
	return sid, b, err
}

func (m *Manager) allocateSIDLocked(locatorName string, requested *uint32, checkHolds bool) (netip.Addr, Binding, error) {
	e, ok := m.entries[locatorName]
	if !ok || e.deleting {
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: %q", ErrLocatorNotFound, locatorName)
	}
	if requested != nil {
		return m.allocateExplicitLocked(e, locatorName, *requested, checkHolds)
	}
	return m.allocateAutoLocked(e, locatorName, checkHolds)
}

func (m *Manager) allocateExplicitLocked(e *managerEntry, locatorName string, requested uint32, checkHolds bool) (netip.Addr, Binding, error) {
	// A failed probe must not move a held function to the back of
	// the recently freed queue or evict a real release from it.
	if requested > e.loc.MaxFunction() {
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: %d > %d", ErrFunctionOutsideAutoRange, requested, e.loc.MaxFunction())
	}
	sid, err := e.loc.BuildSID(requested)
	if err != nil {
		return netip.Addr{}, Binding{}, err
	}
	if err := m.checkFreeLocked(sid, checkHolds); err != nil {
		return netip.Addr{}, Binding{}, err
	}
	fn, err := e.alloc.Allocate(&requested)
	if err != nil {
		return netip.Addr{}, Binding{}, err
	}
	m.nextCheck++
	b := Binding{LocatorName: locatorName, Function: fn, generation: m.nextCheck}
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
func (m *Manager) allocateAutoLocked(e *managerEntry, locatorName string, checkHolds bool) (netip.Addr, Binding, error) {
	if e.loc.FunctionAutoStart == 0 && e.loc.FunctionAutoEnd == 0 {
		// 0 and 0 mean no automatic allocation. The allocator would still
		// hand out function 0 of a locator that does not reserve it.
		return netip.Addr{}, Binding{}, fmt.Errorf("%w: locator %q has no automatic range (function_auto_start and function_auto_end are 0); name the function, or set both function_auto_start and function_auto_end (a bound left out reads as 16 or 65534)",
			ErrPoolExhausted, locatorName)
	}
	e.checkHolds = checkHolds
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
		m.nextCheck++
		b := Binding{LocatorName: locatorName, Function: fn, generation: m.nextCheck}
		if err := m.recordFreeLocked(sid, b, checkHolds); err != nil {
			if errors.Is(err, ErrBindingExists) || errors.Is(err, ErrFunctionInUse) {
				skipped = append(skipped, fn)
				continue
			}
			e.alloc.Release(fn)
			return netip.Addr{}, Binding{}, fmt.Errorf("record binding: %w", err)
		}
		return sid, b, nil
	}
}

// ReleaseBinding releases only the allocation the caller obtained. A
// force-delete and re-add may have issued the address again meanwhile.
func (m *Manager) ReleaseBinding(sid netip.Addr, b Binding) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if current, ok := m.bindings.Lookup(sid); ok && current == b && b.generation != 0 {
		if _, reserved := m.reservedSIDs[sid]; !reserved {
			m.releaseSIDLocked(sid)
		}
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

func (m *Manager) releaseSIDLocked(sid netip.Addr) {
	b, ok := m.bindings.Forget(sid)
	if !ok {
		return
	}
	delete(m.checking, sid)
	e := m.entries[b.LocatorName]
	if e != nil {
		// Dropping an installation's temporary reservation does not
		// make its live function a recently freed one.
		e.alloc.(interface{ release(uint32, bool) }).release(b.Function, !m.liveLocked(sid))
	}
}

// BindingOf returns the recorded (locator, function) for a sid, if any.
// Used by /vbctl sid list to render the locator origin of each entry.
func (m *Manager) BindingOf(sid netip.Addr) (Binding, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.bindingLocked(sid)
}

// SIDIndex reads the installed prefixes at one address. Implementations
// run under the manager lock and must not call back into the manager.
type SIDIndex interface {
	SIDAtAddress(netip.Addr) (live, held, csid bool, err error)
}

func (m *Manager) SetSIDIndex(idx SIDIndex) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.index = idx
	if table, ok := m.bindings.(*inMemoryBindings); ok {
		table.attach(idx)
	}
	if source, ok := idx.(interface{ SetSIDRemovalHook(func(netip.Addr)) }); ok {
		source.SetSIDRemovalHook(m.noteRemoval)
	}
}

// noteRemoval updates only the reuse order. A sibling or a reservation
// still using the address postpones the hint until its own removal.
func (m *Manager) noteRemoval(sid netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, reserved := m.bindings.Lookup(sid); reserved || m.liveLocked(sid) {
		return
	}
	for _, e := range m.entries {
		if fn, ok := e.loc.CanonicalFunction(sid); ok {
			if _, err := e.alloc.Allocate(&fn); err == nil {
				e.alloc.Release(fn)
			}
		}
	}
}

func (m *Manager) liveLocked(sid netip.Addr) bool {
	if m.index == nil {
		return false
	}
	live, _, _, err := m.index.SIDAtAddress(sid)
	return err != nil || live
}

// Reserved reports an outstanding allocation, including a restored
// reservation without an entry. A live prefix alone is not a reservation.
func (m *Manager) Reserved(sid netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.bindings.Lookup(sid)
	return ok
}

func (m *Manager) bindingLocked(sid netip.Addr) (Binding, bool) {
	if b, ok := m.bindings.Lookup(sid); ok || m.index == nil {
		return b, ok
	}
	live, _, csid, err := m.index.SIDAtAddress(sid)
	if err != nil || !live {
		return Binding{}, false
	}
	loc, fn, ok := ClaimLocator(m.listLocked(), sid, csid)
	return Binding{LocatorName: loc.Name, Function: fn}, ok
}

// Only an allocation with its own identity check may take back a hold.
// A live entry at the address blocks even a request of the same identity.
// The RPC layer handles an exact pinned upsert separately.
func (m *Manager) checkFreeLocked(sid netip.Addr, checkHolds bool) error {
	if m.index != nil {
		live, held, _, err := m.index.SIDAtAddress(sid)
		if err != nil {
			return err
		}
		if live || (held && !checkHolds) {
			return fmt.Errorf("%w: %s", ErrFunctionInUse, sid)
		}
	}
	return nil
}

func (m *Manager) recordFreeLocked(sid netip.Addr, b Binding, checkHolds bool) error {
	if err := m.checkFreeLocked(sid, checkHolds); err != nil {
		return err
	}
	return m.bindings.Record(sid, b)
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

// sidCounts is the range summary of the daemon's SIDIndex. A candidate
// still goes through recordFreeLocked, including when the summary fails.
type sidCounts interface {
	BusySIDCount(p netip.Prefix, width int, checkHolds bool) (uint64, error)
	LiveSIDCount(p netip.Prefix, width int, includeBase bool) (uint64, error)
}

// skipBusyLocked skips a full, aligned block containing fn. The largest
// such block is found in at most FunctionLen probes. A uint64 result can
// point just past a full 32-bit pool.
func (m *Manager) skipBusyLocked(e *managerEntry, fn uint32) uint64 {
	loc := e.loc
	idx, ok := m.index.(sidCounts)
	if !ok {
		return uint64(fn)
	}
	sid, err := loc.BuildSID(fn)
	if err != nil {
		return uint64(fn)
	}
	width := loc.Prefix.Bits() + int(loc.FunctionLen)
	next := uint64(fn)
	for shift := 0; shift <= int(loc.FunctionLen); shift++ {
		p := netip.PrefixFrom(sid, width-shift).Masked()
		n, err := idx.BusySIDCount(p, width, e.checkHolds)
		size := uint64(1) << shift
		if err != nil || n < size {
			break
		}
		next = uint64(fn)&^(size-1) + size
	}
	return next
}
