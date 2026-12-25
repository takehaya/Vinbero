package netresource

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

type ResourceManager struct {
	logger    *zap.Logger
	statePath string
	state     *ManagedState
	mu        sync.RWMutex
	// writeMu serializes the writes of the state file: the group commit's
	// (commit.go) and the reverting savers', each from its snapshot to its
	// rename, so an older snapshot is never renamed in after a newer one.
	writeMu sync.Mutex
	// staged numbers the changes made to state; commit groups their
	// writes (commit.go).
	staged atomic.Uint64
	commit committer
	// fileBehind is set when a write of the state file failed, so the file
	// may lack what memory holds; the next save then writes even a record
	// equal to the one in memory. Changed under writeMu.
	fileBehind atomic.Bool
	// configNoUnreachable is the config's no_unreachable_default by VRF
	// name (SetConfigUnreachableDefault); Reconcile applies it.
	configNoUnreachable map[string]bool
	noIPv6Logged        atomic.Bool // the "no IPv6" line is logged once
	// tablesOpen leaves every VRF table without the unreachable default
	// (SetTablesClosed(false)).
	tablesOpen bool
	// closeGuard finds an L2 headend circuit a table's unreachable default
	// would cut off (SetTableCloseGuard); nil finds none.
	closeGuard TableCloseGuard
	// configDevices are the config's VRF devices (SetConfigVrfDevices).
	configDevices []ConfigVrfDevice
	// memberByName looks up the port RemoveBridgeMember releases; nil is
	// netlink.LinkByName. Tests use it to remove the port right after the
	// lookup.
	memberByName func(name string) (netlink.Link, error)
	// heldMu guards running, wantOpen, heldOpen and openFailed.
	heldMu sync.Mutex
	// keepFailures are the unreachable defaults whose last add back failed
	// (KeepUnreachableDefaults), so each failure is logged once.
	keepMu       sync.Mutex
	keepFailures map[string]bool

	// l3mdevWarned are the warnings KeepL3mdevRule gave (an opted-out VRF,
	// a rule before the l3mdev rule), so each is given once.
	l3mdevMu     sync.Mutex
	l3mdevWarned map[string]bool
	// ruleCacheMu guards ruleCache independently of l3mdevMu so warning
	// deduplication never nests inside rule-cache operations.
	ruleCacheMu sync.Mutex
	ruleCache   *l3mdevRuleCache
	// running is set by FinishBoot: from then on a close the guard objects
	// to is refused instead of the table being held open.
	running bool
	// wantOpen are the tables the boot found an L2 headend circuit on, with
	// that circuit; heldOpen those of them without an unreachable default
	// left, which stay open until the next start; openFailed those whose
	// failure to open was logged.
	wantOpen   map[uint32]L2CircuitOnTable
	heldOpen   map[uint32]L2CircuitOnTable
	openFailed map[uint32]bool
}

// StatePath is the state file this manager reads and writes.
func (m *ResourceManager) StatePath() string {
	return m.statePath
}

func NewResourceManager(statePath string, logger *zap.Logger) (*ResourceManager, error) {
	state, err := loadState(statePath)
	if err != nil {
		return nil, fmt.Errorf("load state from %s: %w", statePath, err)
	}

	return &ResourceManager{
		logger:    logger,
		statePath: statePath,
		state:     state,
	}, nil
}

// Reconcile makes every state entry real: a missing device is recreated, an
// existing one is adopted with the same validation and convergence the Create
// paths apply (type check, up, missing members enslaved). Fail-closed: an
// entry that cannot be materialized aborts the boot with a repair hint --
// continuing would persist a stale ifindex that the FDB watcher, the EVPN
// enable/replay machinery, and the SID-reference delete guards all key on,
// so they would silently operate on a dead (or kernel-reused) index.
// A VRF recorded on a table the kernel reserves fails the boot before any
// device or route is added. A port two records list is settled on one of
// them next (settleSharedMembersLocked).
//
// The unreachable defaults a VRF is to get are saved as pending right
// before its device is reconciled (PendingUnreachable). A start that fails
// part way saves only the route ownership (persistRouteOwnership): the
// records then list the routes the pass added and gave up, so that neither a
// failed nor an interrupted start leaves a route Vinbero added to the
// operator, and the rest of the file stays as the start found it.
// Called once at startup before any API requests.
func (m *ResourceManager) Reconcile() error {
	if err := m.refuseReservedTables(); err != nil {
		return err
	}
	before, err := m.snapshotState()
	if err != nil {
		return err
	}

	empty, err := m.reconcilePrepare()
	if err == nil {
		err = m.reconcileVrfsAndIRBs(before)
	}
	m.mu.Lock()
	m.dropRecordedPendingLocked()
	m.mu.Unlock()
	switch {
	case empty:
		// Nothing to protect and nothing to refresh: skipping the persist
		// keeps a deployment that uses no VRF/bridge features booting even
		// when the state directory is unwritable (read-only /var/lib, a
		// container without the volume). With entries present a persist
		// failure IS boot-fatal -- their refreshed ifindexes must land.
		return err
	case err == nil:
		return m.persist()
	}
	if perr := m.persistRouteOwnership(before); perr != nil {
		return errors.Join(err, fmt.Errorf("persist the unreachable defaults after the failed reconcile: %w", perr))
	}
	return err
}

// reconcileFix wraps the error of the entry name with the repair hint.
func (m *ResourceManager) reconcileFix(name string, err error) error {
	return fmt.Errorf("reconcile %s from state %s: %w (restore the device / its members, or remove the entry from the state file, then restart)", name, m.statePath, err)
}

// reconcilePrepare is the part of Reconcile before the VRF devices: what an
// earlier run left pending, the shared members, the bridges, every
// record's unreachable-default setting and the tables' L2 circuit check. It
// reports whether the state has nothing to reconcile (empty). It takes m.mu;
// the unlock is deferred (panic-safe) while the persists run outside the
// lock (RWMutex is not reentrant).
func (m *ResourceManager) reconcilePrepare() (empty bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	empty = len(m.state.Bridges) == 0 && len(m.state.VRFs) == 0 && len(m.state.IRBs) == 0 &&
		len(m.state.UnreachablePending) == 0
	// First, so that what is pending is never dropped unsettled below.
	m.resolvePendingLocked()
	if err := m.settleSharedMembersLocked(); err != nil {
		return empty, fmt.Errorf("reconcile the members recorded in state %s: %w", m.statePath, err)
	}

	for i := range m.state.Bridges {
		b := &m.state.Bridges[i]
		if err := m.reconcileBridgeLocked(b); err != nil {
			return empty, m.reconcileFix("bridge "+b.Name, err)
		}
	}

	// Every record's unreachable-default setting is settled first (the
	// config's wins), so no table gets a route the config has opted out of,
	// and a record that now opts out gives back the routes it added.
	for i := range m.state.VRFs {
		if err := m.decideUnreachableLocked(i); err != nil {
			return empty, m.reconcileFix("vrf "+m.state.VRFs[i].Name, err)
		}
	}
	// Each table is checked for L2 headend circuits once, over every
	// port that will be on it, before any VRF on it is processed, and
	// the routes a table that stays open has are removed first.
	checked := map[uint32]bool{}
	for i := range m.state.VRFs {
		v := m.state.VRFs[i]
		if checked[v.TableID] {
			continue
		}
		checked[v.TableID] = true
		if _, err := m.checkTable(m.state.VRFs, v.Name, v.TableID, nil, v.OptedOut()); err != nil {
			return empty, m.reconcileFix("vrf "+v.Name, err)
		}
	}
	m.openHeldTablesLocked()
	return empty, nil
}

// reconcileVrfsAndIRBs is the rest of Reconcile: the VRF devices, with
// their unreachable defaults, and the IRBs. A VRF that is to get a route
// it does not own has it saved as pending first, and its record saved
// right after, so that the pending record covers only that VRF's add; each
// save holds only the route ownership (persistRouteOwnership of before). It
// takes m.mu, and lets it go for each save: nothing else runs during the
// boot.
func (m *ResourceManager) reconcileVrfsAndIRBs(before []byte) error {
	for i := 0; ; i++ {
		done, err := m.reconcileVrfAt(i, before)
		if err != nil {
			return err
		}
		if done {
			break
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.openHeldTablesLocked()
	for i := range m.state.IRBs {
		irb := &m.state.IRBs[i]
		if err := m.reconcileIRBLocked(irb); err != nil {
			return m.reconcileFix("irb "+irb.BridgeName, err)
		}
	}
	return nil
}

// reconcileVrfAt reconciles the VRF record at i (reconcileVrfLocked); done
// is set past the last one. What the VRF may add is pending, and saved,
// while it runs.
func (m *ResourceManager) reconcileVrfAt(i int, before []byte) (done bool, err error) {
	m.mu.Lock()
	if i >= len(m.state.VRFs) {
		m.mu.Unlock()
		return true, nil
	}
	v := m.state.VRFs[i]
	marked := m.markPendingLocked(v.Name, v.TableID, m.pendingFamiliesLocked(v.Name, v.TableID, v.OptedOut()))
	m.mu.Unlock()
	if marked {
		if err := m.persistRouteOwnership(before); err != nil {
			return false, fmt.Errorf("persist state before adding the unreachable defaults of VRF %s: %w", v.Name, err)
		}
	}
	m.mu.Lock()
	// The l3mdev rule is not added here (false below): the config, read
	// after this, may have changed the VRF's enable_l3mdev_rule. The VRF
	// reconcile adds it once the setting is known (KeepL3mdevRule).
	err = m.reconcileVrfLocked(&m.state.VRFs[i])
	m.dropPendingLocked(v.Name, v.TableID) // the record lists what the pass added
	m.mu.Unlock()
	if err != nil {
		return false, m.reconcileFix("vrf "+v.Name, err)
	}
	if marked {
		if err := m.persistRouteOwnership(before); err != nil {
			return false, fmt.Errorf("persist state after adding the unreachable defaults of VRF %s: %w", v.Name, err)
		}
	}
	return false, nil
}

// dropRecordedPendingLocked drops what is pending for the VRFs that have a
// record on the table: the VRF pass has recorded what it added, and added
// nothing for a VRF it did not reach. What a create without a record left
// pending stays (resolvePendingLocked). Callers hold m.mu.
func (m *ResourceManager) dropRecordedPendingLocked() {
	for _, v := range m.state.VRFs {
		m.dropPendingLocked(v.Name, v.TableID)
	}
}

// reconcileBridgeLocked recreates or adopts the device of one bridge record,
// with its members. Callers hold m.mu.
func (m *ResourceManager) reconcileBridgeLocked(b *ManagedBridge) error {
	plan, err := planMembers(b.Members)
	if err != nil {
		return err
	}
	var ifindex uint32
	if link, lerr := netlink.LinkByName(b.Name); lerr == nil {
		ifindex, err = m.adoptBridgeDevice(link, b.Name, &plan)
	} else {
		m.logger.Info("Reconcile: recreating bridge",
			zap.String("name", b.Name), zap.Uint16("bd_id", b.BdID))
		ifindex, err = m.createBridgeNetlink(b.Name, &plan)
	}
	if err != nil {
		return err
	}
	b.Ifindex = ifindex
	b.RuntimeMembers = m.enslaveRuntimeMembers(b.Name, ifindex, b.RuntimeMembers)
	return nil
}

// reconcileVrfLocked is reconcileBridgeLocked for a VRF record. It leaves the
// l3mdev rule alone (see reconcileVrfAt). Callers hold m.mu.
func (m *ResourceManager) reconcileVrfLocked(v *ManagedVrf) error {
	plan, err := planMembers(v.Members)
	if err != nil {
		return err
	}
	var ifindex uint32
	var added []string
	if link, lerr := netlink.LinkByName(v.Name); lerr == nil {
		ifindex, added, err = m.adoptVrfDevice(m.state.VRFs, link, v.Name, v.TableID, &plan, false, v.OptedOut())
	} else {
		m.logger.Info("Reconcile: recreating VRF",
			zap.String("name", v.Name), zap.Uint32("table_id", v.TableID))
		ifindex, added, err = m.createVrfNetlink(m.state.VRFs, v.Name, v.TableID, &plan, false, v.OptedOut())
	}
	// On a failure added holds the routes that could not be removed again.
	v.addUnreachableFamilies(added)
	if err != nil {
		return err
	}
	v.Ifindex = ifindex
	return nil
}

// GetBridgeByName returns the managed bridge info by name. Members is a copy
// so the caller cannot alias the state-owned backing array.
func (m *ResourceManager) GetBridgeByName(name string) (ManagedBridge, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, b := range m.state.Bridges {
		if b.Name == name {
			b.Members = slices.Clone(b.Members)
			b.RuntimeMembers = slices.Clone(b.RuntimeMembers)
			return b, true
		}
	}
	return ManagedBridge{}, false
}

// GetVrfByName returns the managed VRF info by name. Members is a copy so
// the caller cannot alias the state-owned backing array.
func (m *ResourceManager) GetVrfByName(name string) (ManagedVrf, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.state.VRFs {
		if v.Name == name {
			v.Members = slices.Clone(v.Members)
			v.UnreachableDefaultAdded = slices.Clone(v.UnreachableDefaultAdded)
			return v, true
		}
	}
	return ManagedVrf{}, false
}

// VrfObjects returns a copy of the VRF objects' record. It is nil on a file
// written before they were recorded.
func (m *ResourceManager) VrfObjects() *ManagedVrfObjects {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state.VrfObjects == nil {
		return nil
	}
	return m.state.VrfObjects.clone()
}

// SaveVrfObjects records the VRF objects and writes the state file. On a
// persist failure the record stays in memory and the next persist writes it.
func (m *ResourceManager) SaveVrfObjects(objs ManagedVrfObjects) error {
	return m.SaveVrfObjectsLater(objs)()
}

// SaveVrfObjectsLater is SaveVrfObjects for a caller that lets go of its own
// locks before it waits: it records the VRF objects and returns the wait for
// the write.
func (m *ResourceManager) SaveVrfObjectsLater(objs ManagedVrfObjects) func() error {
	c := objs.clone()
	m.mu.Lock()
	m.state.VrfObjects = c
	g := m.stageLocked()
	m.mu.Unlock()
	return m.waitFor(g, "updating VRF objects")
}

// DropRuntimeVrfBindings records the VRF bindings with some dropped and
// writes the state file. Unlike SaveRuntimeVrfBindings, a failed write keeps
// the new record: the boot uses it to drop bindings nothing uses any more,
// and keeping the dropped ones would let a later write by another record put
// them back on disk. The next successful write of any record carries it.
func (m *ResourceManager) DropRuntimeVrfBindings(bindings []ManagedVrfBinding) error {
	c := cloneVrfBindings(bindings)
	if len(c) == 0 {
		c = nil
	}
	m.mu.Lock()
	m.state.RuntimeVrfBindings = c
	g := m.stageLocked()
	m.mu.Unlock()
	return m.waitFor(g, "dropping VRF bindings")()
}

// RuntimeVrfBindings returns a copy of the saved VRF bindings.
func (m *ResourceManager) RuntimeVrfBindings() []ManagedVrfBinding {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneVrfBindings(m.state.RuntimeVrfBindings)
}

// SaveRuntimeVrfBindings records the VRF bindings and writes the state file.
// Unlike the other records, a failed write puts the previous record back: the
// caller undoes its change on the error, so the bindings in memory and in the
// file stay the same. writeMu is held from the swap to the revert, so no
// other write can put the failed record on disk in between. A record equal
// to the saved one is not written again.
func (m *ResourceManager) SaveRuntimeVrfBindings(bindings []ManagedVrfBinding) error {
	c := cloneVrfBindings(bindings)
	if len(c) == 0 {
		c = nil
	}
	return m.saveSwapped(func(s *ManagedState) (func(), bool) {
		prev := s.RuntimeVrfBindings
		s.RuntimeVrfBindings = c
		changed := (len(prev) != 0 || c != nil) && !reflect.DeepEqual(prev, c)
		return func() { s.RuntimeVrfBindings = prev }, changed
	}, "VRF bindings")
}
