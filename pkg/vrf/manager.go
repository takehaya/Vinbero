// Package vrf is the first-class VRF object: one identity that owns a numeric
// vrf_id (the ingress classification / MUP F-TEID scope; 0 = the global/default
// VRF, i.e. the underlay), the ingress access-circuit membership
// ({interface, VLAN} that belong to the VRF), the optional kernel-device facet
// (the Linux VRF device End.DT4/DT6/DT46 deliver into), and the global
// default-deny policy. BGP (pkg/vrfbgp), MUP and EVPN are facets attached to a
// VRF by name; ingress classification is just the VRF's membership, not a
// separate concept. The manager owns the ingress_vrf_map (single writer,
// programmed from every VRF's ACs on Reconcile) and drives the kernel device
// lifecycle through DeviceOps (netlink + persistence stay in pkg/netresource,
// the mechanics layer).
package vrf

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"sync"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// DenyAction values mirror INGRESS_DENY_* in src/core/xdp_prog.h.
const (
	DenyActionDrop uint8 = 0
	DenyActionPass uint8 = 1
)

// GlobalVRFID is the reserved id of the global/default VRF (the underlay).
// Named VRFs are allocated 1..N. A packet whose AC is unmapped resolves to it
// (or is dropped under default-deny).
const GlobalVRFID uint32 = 0

// GlobalVRFName is the reserved VRF name that maps to GlobalVRFID. The global/
// underlay VRF is a real (reserved) VRF: adding an ingress AC to it programs an
// explicit {ifindex, vlan} -> 0 entry, which under default-deny lets the
// underlay / control-plane interfaces through (an unmapped AC is dropped). It
// is reserved — a tenant VRF cannot take this name, and it is never assigned a
// non-zero id.
const GlobalVRFName = "global"

// IsGlobalName reports a VRF name that a request uses for the global VRF:
// the empty name (no VRF named) and GlobalVRFName.
func IsGlobalName(name string) bool { return name == "" || name == GlobalVRFName }

// Directory resolves the VRF a request names to the vrf_id state is keyed
// by. *Manager satisfies it; the headend RPCs and the control-plane plugin
// host take it.
type Directory interface {
	// LookupID resolves a name without creating the VRF (see
	// Manager.LookupID).
	LookupID(name string) (uint32, error)
	// NameOf names the VRF holding id; GlobalVRFName for id 0.
	NameOf(id uint32) (string, bool)
	// HoldIDs keeps every VRF from starting its deletion until release is
	// called.
	HoldIDs() (release func())
}

// Policy is the global ingress policy.
type Policy struct {
	DefaultDeny bool
	DenyAction  uint8
}

// AC is one ingress access circuit: {interface, VLAN} (VLAN 0 = untagged).
type AC struct {
	Interface string
	VLAN      uint16
}

// Device is the kernel-device facet of a VRF: the Linux VRF device (and its
// routing table) that End.DT4/DT6/DT46 deliver decapsulated traffic into.
// Ifindex is filled by the mechanics layer at create/adopt time.
// NoUnreachableDefault leaves the routing table without the unreachable
// default the mechanics layer otherwise adds, so a miss in the table goes on
// to the main table.
//
// EnableL3mdevRule and L3mdevRuleOptOut are enable_l3mdev_rule set to true
// and to false. Neither set is the default: Reconcile keeps the l3mdev rule
// while the VRF has an AC (L3mdevRuleKeeper). True also adds it when the
// device is made; false opts out, with a warning while the VRF has an AC.
type Device struct {
	TableID              uint32
	Members              []string
	EnableL3mdevRule     bool
	L3mdevRuleOptOut     bool
	NoUnreachableDefault bool
	Ifindex              uint32
}

// L3mdevRule is the device's enable_l3mdev_rule: nil when it is not set.
func (d Device) L3mdevRule() *bool {
	if !d.EnableL3mdevRule && !d.L3mdevRuleOptOut {
		return nil
	}
	on := d.EnableL3mdevRule
	return &on
}

// Bridge is the L2 bridge-domain facet of a VRF: the Linux bridge End.DT2 /
// End.DT2M deliver decapsulated frames into, plus the bd_id that scopes its
// FDB and EVPN advertisements. The device name may differ from the VRF name
// (an EVI named "evi-100" typically carries a bridge named "br100"). Ifindex
// is filled by the mechanics layer at create/adopt time. ConfigMembers are
// the members the config file declares for this bridge (set through
// SetConfigBridgeMembers); the config enslaves them again on every start,
// so RemoveBridgeMember refuses them.
type Bridge struct {
	Name          string
	BdID          uint16
	Members       []string
	Ifindex       uint32
	ConfigMembers []string
}

// ErrConfigMember: the bridge member is declared in the config file.
var ErrConfigMember = errors.New("bridge member is declared in the config file")

// VRF is a routing/forwarding instance identity. ID is its data-plane id
// (ingress classification + MUP F-TEID scope). ACs is its ingress membership.
// Device is the kernel-device facet and Bridge the L2 bridge-domain facet;
// either may be nil (e.g. a MUP gateway VRF that only classifies ingress, or
// an L2-only EVI without an L3 table).
type VRF struct {
	Name string
	ID   uint32
	ACs  []AC
	// RemoveWithInterface are the ACs (a subset of ACs, all added over the
	// API) that Reconcile removes once their interface is gone, instead of
	// skipping them until VrfAcRemove (MarkRuntimeAC).
	RemoveWithInterface []AC
	Device              *Device
	Bridge              *Bridge
	IRB                 *IRB
}

// Manager owns the VRF objects, the id allocator (monotonic; 0 reserved for the
// global VRF), the global policy, and the ingress_vrf_map programming.
type Manager struct {
	mutations         sync.Mutex
	releasedInWrite   map[uint32]portRelease // detached or deleted during reconcile
	changing          map[uint32]bool        // ifindexes under review for removal or affected by the write
	ingressRevision   uint64                 // last full resolution of AC names
	bindings          *deviceBindings        // invalidated under mu on AC or ingress changes
	ingressIncomplete bool                   // map or policy not written, or the map has an entry no AC claims
	mu                sync.RWMutex
	l3mdevKeeper      L3mdevRuleKeeper
	// mapping is the content of ingress_vrf_map, nil before the first
	// reconcile. It is replaced, never changed; guarded by mu.
	mapping map[bpf.IngressACKey]uint32
	former  formerPorts // still-attached ports whose name was reused
	byName  map[string]*VRF
	byID    map[uint32]string
	// byBd is the VRF whose bridge facet has each bd_id (a bd belongs to one
	// VRF), so IRBInfoForBD does not walk every VRF for each MAC+IP RT2. It
	// is kept in step with the bridge facets under mu.
	byBd   map[uint16]string
	nextID uint32
	policy Policy
	// runtimeACs are the ACs added over the API that have resolved at least
	// once (MarkRuntimeAC). Unlike a config-declared AC, one whose interface
	// is already gone at start is skipped by Reconcile, and they are what
	// Save persists.
	runtimeACs map[runtimeACKey]struct{}
	// programmed is the ifindex the data plane last got for each AC, of the
	// config or the API, and 0 once the interface was confirmed gone. An
	// AC without an entry has never resolved, so a missing interface is an
	// error for it. Reconcile replaces the map; guarded by mu.
	programmed map[runtimeACKey]uint32
	// ifindexExists tells a deleted interface from a renamed one
	// (IfindexExists; tests replace it).
	ifindexExists func(ifindex uint32) (bool, error)
	// portCheck tells whether the data plane is still on the interface of
	// an ifindex (SetPortCheck); nil when nothing tells. Guarded by mu.
	portCheck func(ifindex uint32) (bool, error)
	logger    *zap.Logger
	// store receives the persistent state on Save; nil until SetStore. dirty
	// says the state changed since the last successful Save, guarded by mu.
	// saveMu spans the snapshot and the write so an older snapshot cannot
	// overwrite a newer one.
	store  StateStore
	dirty  bool
	saveMu sync.Mutex
	// savedNext is the next_vrf_id of the last state known to be on disk
	// (Restore, a successful save), recordedNext that of the last state
	// recorded with the store. An id below savedNext is never handed out
	// again, whatever happens to the daemon (Saved). Guarded by mu.
	savedNext    uint32
	recordedNext uint32
	// unsavedDeletes are the VRFs deleted since the last successful Save, so
	// a retried delete can tell "already deleted, not yet saved" from an
	// unknown name. Each is stamped from deleteSeq, so a save clears only
	// the deletes its state held. Guarded by mu.
	unsavedDeletes map[string]uint64
	deleteSeq      uint64
	// configOrigin are the VRFs the boot-time load created (the config, or a
	// device or bridge record) rather than the API. FinishRestore drops one
	// the config no longer declares once nothing holds it. Guarded by mu.
	configOrigin map[string]struct{}
	// restored are the names Restore loaded; FinishRestore clears it and
	// sets restoreDone. Guarded by mu.
	restored    map[string]struct{}
	restoreDone bool
	// goneMu guards goneACs and renamedACs, the ACs Reconcile has already
	// warned about as gone or as renamed, so a stale AC is reported once
	// rather than on every reconcile.
	goneMu     sync.Mutex
	goneACs    map[runtimeACKey]struct{}
	renamedACs map[runtimeACKey]struct{}
	// resolved is the interface name -> ifindex mapping of the last
	// reconcile, and confirm the check that lets the next reuse an entry
	// (CacheResolved; nil asks the resolver every time). Guarded by
	// resolvedMu.
	resolvedMu sync.Mutex
	resolved   map[string]uint32
	confirm    func(ifindex uint32, name string) bool
	// tablesOpen: the managed VRF tables have no unreachable default
	// (SetTablesClosed(false)).
	tablesOpen bool
	// heldOpen lists the tables the boot left open for an L2 headend
	// circuit, with the circuit (SetTablesHeldOpen); nil lists none.
	heldOpen func() map[uint32]string
	// idMu orders the writers that store state under a VRF's id against
	// the start of the VRF's deletion (HoldIDs, StartDelete). It is
	// separate from mu, which the lookups inside a hold take.
	idMu sync.RWMutex
	// deleting are the VRFs whose deletion has started (StartDelete):
	// LookupID refuses them. Guarded by mu.
	deleting map[string]struct{}
	// symIRBL3 counts, per L3 VRF name, the Symmetric IRB facets that
	// route into it (IsSymmetricIRBL3). Guarded by mu.
	symIRBL3 map[string]int
	// tableObserver hears of the kernel table of each VRF with a device
	// facet (SetTableObserver). Guarded by mu.
	tableObserver func(name string, table, vrfID uint32, present bool)
}

type runtimeACKey struct {
	vrf string
	ac  AC
}

// NewManager returns an empty manager. The global VRF (id 0) is implicit.
func NewManager() *Manager {
	return NewManagerWithIfindexCheck(IfindexExists)
}

// NewManagerWithIfindexCheck uses exists for the same interfaces the
// caller resolves by name during reconciliation.
func NewManagerWithIfindexCheck(exists func(uint32) (bool, error)) *Manager {
	return &Manager{
		byName: make(map[string]*VRF),
		byID:   make(map[uint32]string),
		nextID: 1,

		runtimeACs:    make(map[runtimeACKey]struct{}),
		ifindexExists: exists,
		logger:        zap.NewNop(),

		unsavedDeletes: make(map[string]uint64),
		configOrigin:   make(map[string]struct{}),
		goneACs:        make(map[runtimeACKey]struct{}),
		renamedACs:     make(map[runtimeACKey]struct{}),
		deleting:       make(map[string]struct{}),
		symIRBL3:       make(map[string]int),
	}
}

// SetLogger sets the logger Reconcile warns through. Call it before the
// manager is shared.
func (m *Manager) SetLogger(logger *zap.Logger) {
	m.logger = logger
}

// MaxNextID is the highest allocator watermark (next_vrf_id). Ids are handed
// out below it, so the counter never wraps onto the global VRF's id 0, and
// Restore refuses a saved watermark above it.
const MaxNextID uint32 = math.MaxUint32 - 1

// ErrIDsExhausted: every vrf_id below MaxNextID has been handed out.
var ErrIDsExhausted = errors.New("vrf: no vrf_id left to allocate")

// allocIDLocked returns a fresh vrf_id (>= 1). An id is never handed out twice,
// not even after its VRF is deleted: state keyed by a vrf_id can outlive the
// VRF, and a reused id would point that state at another tenant. Once the
// watermark reaches MaxNextID it refuses rather than wrapping.
func (m *Manager) allocIDLocked() (uint32, error) {
	if m.nextID >= MaxNextID {
		return 0, ErrIDsExhausted
	}
	id := m.nextID
	m.nextID++
	return id, nil
}

// allocatableLocked reports why name could not get a VRF, nil when it already
// has one or an id is left. Callers check it before a netlink call that would
// otherwise create a device no VRF can carry.
func (m *Manager) allocatableLocked(name string) error {
	if _, ok := m.byName[name]; ok || name == GlobalVRFName || m.nextID < MaxNextID {
		return nil
	}
	return fmt.Errorf("vrf %q: %w", name, ErrIDsExhausted)
}

// clone returns a copy of v that shares no mutable backing storage with the
// stored VRF (the ACs slice, the Device / Bridge structs and their Members
// slices), so a caller mutating the returned value cannot corrupt internal
// state (or race a concurrent mutation that re-slices it).
func (v *VRF) clone() VRF {
	out := VRF{Name: v.Name, ID: v.ID, ACs: append([]AC(nil), v.ACs...)}
	if len(v.RemoveWithInterface) > 0 {
		out.RemoveWithInterface = slices.Clone(v.RemoveWithInterface)
	}
	if v.Device != nil {
		d := *v.Device
		d.Members = append([]string(nil), v.Device.Members...)
		out.Device = &d
	}
	if v.Bridge != nil {
		b := *v.Bridge
		b.Members = append([]string(nil), v.Bridge.Members...)
		b.ConfigMembers = append([]string(nil), v.Bridge.ConfigMembers...)
		out.Bridge = &b
	}
	if v.IRB != nil {
		irb := *v.IRB
		out.IRB = &irb
	}
	return out
}

// Ensure returns the VRF for name, creating it (allocating an id) if absent.
// Facets (a BGP binding, MUP uplink) call this so a referenced VRF always has
// a stable id even before any AC is configured. The returned VRF's ACs are a
// copy (see clone). It fails only when a new VRF finds no id left.
func (m *Manager) Ensure(name string) (VRF, error) {
	v, _, err := m.EnsureNew(name)
	return v, err
}

// EnsureNew is Ensure that also reports whether this call created the VRF,
// so a caller whose change is then refused can drop it (DeleteIfBare).
func (m *Manager) EnsureNew(name string) (VRF, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, had := m.byName[name]
	v, err := m.ensureLocked(name)
	if err != nil {
		return VRF{}, false, err
	}
	return v.clone(), !had, nil
}

func (m *Manager) ensureLocked(name string) (*VRF, error) {
	if v, ok := m.byName[name]; ok {
		return v, nil
	}
	// The reserved global VRF keeps id 0; everything else allocates 1..N.
	id := GlobalVRFID
	if name != GlobalVRFName {
		var err error
		if id, err = m.allocIDLocked(); err != nil {
			return nil, fmt.Errorf("vrf %q: %w", name, err)
		}
	}
	v := &VRF{Name: name, ID: id}
	m.byName[name] = v
	m.byID[v.ID] = name
	delete(m.unsavedDeletes, name)
	m.dirty = true
	return v, nil
}

// IDForName returns the vrf_id assigned to name. ok=false when no VRF by that
// name exists (the caller should treat that as the global VRF / id 0).
func (m *Manager) IDForName(name string) (uint32, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.byName[name]; ok {
		return v.ID, true
	}
	return GlobalVRFID, false
}

// ErrUnknownVRF is a request naming a VRF that does not exist. LookupID
// does not create one: a misspelt name must not become a new VRF.
var ErrUnknownVRF = errors.New("unknown VRF")

// LookupID resolves the VRF a request names to its vrf_id without creating
// it. The empty name and GlobalVRFName are the global VRF; any other name
// must exist and must not be in the middle of its deletion, or the error
// wraps ErrUnknownVRF.
func (m *Manager) LookupID(name string) (uint32, error) {
	if IsGlobalName(name) {
		return GlobalVRFID, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.deleting[name]; ok {
		return 0, fmt.Errorf("%w %q: it is being deleted", ErrUnknownVRF, name)
	}
	if v, ok := m.byName[name]; ok {
		return v.ID, nil
	}
	return 0, fmt.Errorf("%w %q", ErrUnknownVRF, name)
}

// NameOf returns the name of the VRF holding id: GlobalVRFName for id 0,
// false for an id no VRF holds.
func (m *Manager) NameOf(id uint32) (string, bool) {
	if id == GlobalVRFID {
		return GlobalVRFName, true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	name, ok := m.byID[id]
	return name, ok
}

// HoldIDs keeps every VRF from starting its deletion until release is
// called. A writer that stores state under a vrf_id it resolved (a headend
// entry) holds it from the LookupID to the write and no longer: the
// delete's reference check then sees the write, or the lookup fails
// because the deletion has started. Holds are shared; take one at a time
// per goroutine.
func (m *Manager) HoldIDs() (release func()) {
	m.idMu.RLock()
	return m.idMu.RUnlock
}

// StartDelete begins the deletion of name. It waits for every HoldIDs to
// end, runs check with the VRF's id while no new hold can start, and if
// check passes marks the VRF so LookupID refuses it from then on. No
// writer can therefore store new state under the id between the check and
// the end of the deletion, and the slow part of a delete (device teardown,
// the state save) runs with no hold blocked. Finish with Delete, or call
// abort to keep the VRF. A VRF that does not exist is not an error: check
// is not run and abort does nothing.
func (m *Manager) StartDelete(name string, check func(id uint32) error) (abort func(), err error) {
	m.idMu.Lock()
	defer m.idMu.Unlock()
	m.mu.RLock()
	v, ok := m.byName[name]
	m.mu.RUnlock()
	if !ok {
		return func() {}, nil
	}
	if err := check(v.ID); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.deleting[name] = struct{}{}
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		delete(m.deleting, name)
		m.mu.Unlock()
	}, nil
}

// ReserveIDsThrough raises the allocator watermark above id, so no VRF is
// given id or a lower one again. The boot passes the highest vrf_id found
// in the pinned maps keyed by one, before anything allocates: a state file
// that was lost or never saved would otherwise hand an id that still keys
// state to a new VRF.
func (m *Manager) ReserveIDsThrough(id uint32) error {
	if id == GlobalVRFID {
		return nil
	}
	if id >= MaxNextID {
		return fmt.Errorf("vrf: vrf_id %d in use is at or above the highest watermark %d", id, MaxNextID)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nextID <= id {
		m.nextID = id + 1
		m.dirty = true
	}
	return nil
}

// ByID returns the VRF holding id. The returned VRF's ACs are a copy (see clone).
func (m *Manager) ByID(id uint32) (VRF, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	name, ok := m.byID[id]
	if !ok {
		return VRF{}, false
	}
	return m.byName[name].clone(), true
}

// DeviceTable reads the two routing lookup arguments without copying
// the VRF's membership. A missing device has table zero.
func (m *Manager) DeviceTable(name string) (table uint32, ifindex int) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v := m.byName[name]; v != nil && v.Device != nil {
		return v.Device.TableID, int(v.Device.Ifindex)
	}
	return 0, 0
}

// Get returns the VRF for name without creating it. The delete flow uses it
// to read the device facet and the AC membership in one atomic snapshot.
func (m *Manager) Get(name string) (VRF, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.byName[name]
	if !ok {
		return VRF{}, false
	}
	return v.clone(), true
}

// AddAC adds an ingress access circuit to a VRF (creating the VRF if absent).
// An AC belongs to exactly one VRF: adding one already owned by a different VRF
// is rejected here, the only mutation entry point, so the {ifindex, vlan} ->
// vrf_id map Reconcile programs can never have a colliding key (which would
// otherwise resolve by map-iteration order and flap classification).
//
// added reports whether this call actually appended the AC: false (with a nil
// error) means it was already present (idempotent no-op). Callers that roll
// back on a later failure must undo only when added is true, or an idempotent
// re-add whose reconcile fails would remove a pre-existing AC.
func (m *Manager) AddAC(name string, ac AC) (added bool, err error) {
	if name == "" {
		return false, fmt.Errorf("vrf: name is required")
	}
	if ac.Interface == "" {
		return false, fmt.Errorf("vrf: ac interface is required")
	}
	if ac.VLAN > 4095 {
		return false, fmt.Errorf("vrf: ac vlan %d out of range (0..4095)", ac.VLAN)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, other := range m.byName {
		if other.Name == name {
			continue
		}
		if slices.Contains(other.ACs, ac) {
			return false, fmt.Errorf("vrf %q: ac {interface %q, vlan %d} already belongs to vrf %q",
				name, ac.Interface, ac.VLAN, other.Name)
		}
	}
	v, err := m.ensureLocked(name)
	if err != nil {
		return false, err
	}
	for _, e := range v.ACs {
		if e == ac {
			return false, nil // idempotent: already present, nothing added
		}
	}
	v.ACs = append(v.ACs, ac)
	m.bindings = nil
	return true, nil
}

// RemoveAC removes an ingress access circuit from a VRF and reports whether it
// actually removed one (idempotent: false when the VRF or AC was already
// absent). Callers that roll back on a later failure must re-add only when
// removed is true, or an idempotent no-op whose reconcile fails would create an
// AC that never existed.
func (m *Manager) RemoveAC(name string, ac AC) (removed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[name]
	if !ok {
		return false
	}
	out := v.ACs[:0]
	for _, e := range v.ACs {
		if e != ac {
			out = append(out, e)
		} else {
			removed = true
		}
	}
	v.ACs = out
	m.bindings = nil
	v.RemoveWithInterface = slices.DeleteFunc(v.RemoveWithInterface, func(a AC) bool { return a == ac })
	if _, ok := m.runtimeACs[runtimeACKey{name, ac}]; ok {
		delete(m.runtimeACs, runtimeACKey{name, ac})
		m.dirty = true
	}
	m.goneMu.Lock()
	delete(m.goneACs, runtimeACKey{name, ac})
	delete(m.renamedACs, runtimeACKey{name, ac})
	m.goneMu.Unlock()
	return removed
}

// MarkRuntimeAC records that an AC added over the API has resolved: a pod veth
// behind such an AC can vanish before its owner removes the AC, and that must
// not fail every other VRF's reconcile, the first one after a restart
// included. Config-declared ACs are never marked.
// removeWithInterface says whether Reconcile removes the AC once its
// interface is gone (for an owner that adds the AC again whenever it creates
// the interface) or skips it until it is removed; the last call decides.
func (m *Manager) MarkRuntimeAC(name string, ac AC, removeWithInterface bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.runtimeACs[runtimeACKey{name, ac}] = struct{}{}
	m.dirty = true
	v, ok := m.byName[name]
	if !ok {
		return
	}
	v.RemoveWithInterface = slices.DeleteFunc(v.RemoveWithInterface, func(a AC) bool { return a == ac })
	if removeWithInterface && slices.Contains(v.ACs, ac) {
		v.RemoveWithInterface = append(v.RemoveWithInterface, ac)
	}
}

// RemovesWithInterface reports whether MarkRuntimeAC recorded the AC as one
// that goes with its interface.
func (m *Manager) RemovesWithInterface(name string, ac AC) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.byName[name]
	return ok && slices.Contains(v.RemoveWithInterface, ac)
}

// IsRuntimeAC reports whether MarkRuntimeAC recorded the AC.
func (m *Manager) IsRuntimeAC(name string, ac AC) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.runtimeACs[runtimeACKey{name, ac}]
	return ok
}

// SkippedAC reports whether the last reconcile left the AC out of the data
// plane because its interface was gone.
func (m *Manager) SkippedAC(name string, ac AC) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	idx, ok := m.programmed[runtimeACKey{name, ac}]
	return ok && idx == 0
}

// Delete removes a VRF. A no-op when absent. Its id is not used again.
func (m *Manager) Delete(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[name]
	if !ok {
		return
	}
	m.deleteLocked(name, v)
}

// DeleteIfBare deletes name only while it is still the object with id and
// has no AC, device or bridge: what EnsureNew alone made. Another call that
// gave it one in the meantime keeps it. It reports whether it deleted.
func (m *Manager) DeleteIfBare(name string, id uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[name]
	if !ok || name == GlobalVRFName || v.ID != id || len(v.ACs) != 0 || v.Device != nil || v.Bridge != nil || v.IRB != nil {
		return false
	}
	m.deleteLocked(name, v)
	return true
}

func (m *Manager) deleteLocked(name string, v *VRF) {
	m.bindings = nil
	m.noteIRBLocked(v.IRB, -1)
	if v.Device != nil {
		m.noteTableLocked(v.Device.TableID, v.ID, false)
	}
	if v.Bridge != nil {
		delete(m.byBd, v.Bridge.BdID)
	}
	delete(m.byName, name)
	delete(m.byID, v.ID)
	delete(m.deleting, name)
	for _, ac := range v.ACs {
		delete(m.runtimeACs, runtimeACKey{name, ac})
	}
	maps.DeleteFunc(m.programmed, func(key runtimeACKey, _ uint32) bool { return key.vrf == name })
	delete(m.configOrigin, name)
	m.deleteSeq++
	m.unsavedDeletes[name] = m.deleteSeq
	m.dirty = true
}

// UnsavedDelete reports whether name was deleted and the deletion has not been
// saved yet. A retried delete uses it to save instead of reporting an unknown
// VRF.
func (m *Manager) UnsavedDelete(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.unsavedDeletes[name]
	return ok
}

// PersistedVRF is what survives a restart of one VRF object: its identity and
// the ACs added over the API. The other facets have their own records.
type PersistedVRF struct {
	Name       string
	ID         uint32
	RuntimeACs []AC
	// RemoveWithInterface are the RuntimeACs that go with their interface
	// (MarkRuntimeAC).
	RemoveWithInterface []AC
	// Config: the boot-time load created the VRF, not the API (see
	// FinishRestore).
	Config bool
}

// State is the persistent part of the Manager.
type State struct {
	NextID uint32
	VRFs   []PersistedVRF
}

// StateStore keeps the Manager's State across restarts. The state file
// behind it groups the writes of changes made at once (netresource's group
// commit); tests use a fake.
type StateStore interface {
	// StageVRFState records the state and returns the wait for a durable
	// write that holds it.
	StageVRFState(State) func() error
	// Synced returns the wait for every state recorded so far.
	Synced() func() error
}

// SetStore sets where Save writes. Set it after the boot-time load, so a
// deployment with an unwritable state directory still starts.
func (m *Manager) SetStore(store StateStore) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.store = store
}

// Save writes the state if it changed since the last successful Save, and
// waits until it is on disk. Without a store it does nothing. A failed Save
// leaves the state in memory and dirty, so the next Save writes all of it.
func (m *Manager) Save() error { return m.SaveLater()() }

// SaveLater is Save for a caller that lets go of its own locks before it
// waits: it records the state with the store and returns the wait for the
// write. With nothing changed it returns the wait for what earlier calls
// recorded, so the caller never reports a state that is not on disk yet.
// saveMu orders the records, so the store always holds the latest.
func (m *Manager) SaveLater() func() error {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()
	m.mu.Lock()
	store := m.store
	if store == nil {
		// No file, so no deletion is missing from one.
		clear(m.unsavedDeletes)
		m.mu.Unlock()
		return func() error { return nil }
	}
	// Every delete so far is in the state recorded below, or, when nothing
	// changed, in one recorded before.
	deleted := maps.Clone(m.unsavedDeletes)
	if !m.dirty {
		next := m.recordedNext
		m.mu.Unlock()
		return m.afterSave(store.Synced(), deleted, next)
	}
	state := m.stateLocked()
	m.dirty = false
	m.recordedNext = state.NextID
	m.mu.Unlock()
	return m.afterSave(store.StageVRFState(state), deleted, state.NextID)
}

// afterSave wraps the wait for a recorded state: a failed write leaves the
// state dirty, so the next save records it again, and a successful one
// clears the deletes it held (a VRF deleted again since keeps its mark) and
// makes the ids below next Saved.
func (m *Manager) afterSave(wait func() error, deleted map[string]uint64, next uint32) func() error {
	return func() error {
		if err := wait(); err != nil {
			m.mu.Lock()
			m.dirty = true
			m.mu.Unlock()
			return fmt.Errorf("save vrf state: %w", err)
		}
		m.mu.Lock()
		m.savedNext = max(m.savedNext, next)
		for name, seq := range deleted {
			if m.unsavedDeletes[name] == seq {
				delete(m.unsavedDeletes, name)
			}
		}
		m.mu.Unlock()
		return nil
	}
}

// TrySave is Save for a caller whose own result does not depend on the state
// file. A failure is logged; the state stays dirty and the next successful
// Save writes it.
func (m *Manager) TrySave() {
	if err := m.Save(); err != nil {
		m.logger.Warn("VRF state not saved; the next successful save writes it, a restart before that loses the change", zap.Error(err))
	}
}

// stateLocked snapshots the persistent state, sorted so equal states encode
// the same way.
func (m *Manager) stateLocked() State {
	s := State{NextID: m.nextID, VRFs: make([]PersistedVRF, 0, len(m.byName))}
	for _, v := range m.byName {
		_, config := m.configOrigin[v.Name]
		p := PersistedVRF{Name: v.Name, ID: v.ID, Config: config}
		for _, ac := range v.ACs {
			if _, ok := m.runtimeACs[runtimeACKey{v.Name, ac}]; ok {
				p.RuntimeACs = append(p.RuntimeACs, ac)
				if slices.Contains(v.RemoveWithInterface, ac) {
					p.RemoveWithInterface = append(p.RemoveWithInterface, ac)
				}
			}
		}
		sortACs(p.RuntimeACs)
		sortACs(p.RemoveWithInterface)
		s.VRFs = append(s.VRFs, p)
	}
	sort.Slice(s.VRFs, func(i, j int) bool { return s.VRFs[i].Name < s.VRFs[j].Name })
	return s
}

// Restore loads a saved state into an empty Manager. It runs before anything
// can allocate an id. A state that breaks the Manager's invariants is refused
// rather than repaired: guessing would put an AC or an id in the wrong tenant.
// That includes a saved id at or above NextID, which the allocator would hand
// out again. The zero State (nothing saved yet) is valid.
func (m *Manager) Restore(s State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.byName) != 0 || m.restoreDone {
		return errors.New("vrf: Restore needs an empty manager")
	}
	names := make(map[string]struct{}, len(s.VRFs))
	ids := make(map[uint32]string, len(s.VRFs))
	owners := make(map[AC]string)
	for _, p := range s.VRFs {
		if p.Name == "" {
			return errors.New("vrf: saved state has a VRF without a name")
		}
		if (p.Name == GlobalVRFName) != (p.ID == GlobalVRFID) {
			return fmt.Errorf("vrf %q: saved id %d: id %d belongs to the %q VRF only", p.Name, p.ID, GlobalVRFID, GlobalVRFName)
		}
		if _, dup := names[p.Name]; dup {
			return fmt.Errorf("vrf %q: saved twice", p.Name)
		}
		names[p.Name] = struct{}{}
		if other, dup := ids[p.ID]; dup {
			return fmt.Errorf("vrf %q: saved id %d is also held by vrf %q", p.Name, p.ID, other)
		}
		ids[p.ID] = p.Name
		if err := checkSavedACs(p, owners); err != nil {
			return err
		}
	}
	if s.NextID > MaxNextID {
		return fmt.Errorf("vrf: saved next_vrf_id %d is above the highest watermark %d", s.NextID, MaxNextID)
	}
	for _, p := range s.VRFs {
		if p.ID >= s.NextID {
			return fmt.Errorf("vrf %q: saved id %d is not below next_vrf_id %d, so it could be handed out again", p.Name, p.ID, s.NextID)
		}
	}
	m.restored = make(map[string]struct{}, len(s.VRFs))
	for _, p := range s.VRFs {
		m.byName[p.Name] = &VRF{Name: p.Name, ID: p.ID, ACs: slices.Clone(p.RuntimeACs), RemoveWithInterface: slices.Clone(p.RemoveWithInterface)}
		m.byID[p.ID] = p.Name
		for _, ac := range p.RuntimeACs {
			m.runtimeACs[runtimeACKey{p.Name, ac}] = struct{}{}
		}
		if p.Config {
			m.configOrigin[p.Name] = struct{}{}
		}
		m.restored[p.Name] = struct{}{}
	}
	m.nextID = max(s.NextID, 1)
	m.savedNext = s.NextID
	return nil
}

// Saved reports whether id is on disk: the global VRF's id, or an id below
// the next_vrf_id of the last state written. Such an id is never handed to
// another VRF, also after a crash; an id allocated since may be, so nothing
// that outlives the daemon may name it yet. Without a store nothing is on
// disk.
func (m *Manager) Saved(id uint32) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return id == GlobalVRFID || (m.store != nil && id < m.savedNext)
}

// checkSavedACs validates the saved runtime ACs of one VRF and records their
// VRF in owners, so an AC two VRFs hold is refused. An AC saved as going with
// its interface must be one of the VRF's runtime ACs.
func checkSavedACs(p PersistedVRF, owners map[AC]string) error {
	for _, ac := range p.RuntimeACs {
		if ac.Interface == "" || ac.VLAN > 4095 {
			return fmt.Errorf("vrf %q: saved ac {interface %q, vlan %d} is invalid", p.Name, ac.Interface, ac.VLAN)
		}
		if other, dup := owners[ac]; dup {
			return fmt.Errorf("vrf %q: saved ac {interface %q, vlan %d} is also held by vrf %q", p.Name, ac.Interface, ac.VLAN, other)
		}
		owners[ac] = p.Name
	}
	for _, ac := range p.RemoveWithInterface {
		if !slices.Contains(p.RuntimeACs, ac) {
			return fmt.Errorf("vrf %q: saved ac {interface %q, vlan %d} is marked remove_with_interface but is not one of its runtime ACs", p.Name, ac.Interface, ac.VLAN)
		}
	}
	return nil
}

// FinishRestore ends the boot-time load. declared are the VRF names the
// config declares (vrfs.entries and bgp.vrf_bindings). Every VRF the load
// created, and every declared one, is marked as config-origin. A restored
// config-origin VRF that is no longer declared and holds no AC, device or
// bridge is dropped and its id stays retired: nothing refers to it any more,
// and keeping it would bring it back on every boot. held are the names that
// something else saved refers to (a binding made over the API): they are
// kept, and their origin is left as it was. A VRF created over the API stays
// until it is deleted. It returns the dropped names. Only the first call does
// anything.
func (m *Manager) FinishRestore(declared, held []string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.restoreDone {
		return nil
	}
	decl := make(map[string]struct{}, len(declared))
	for _, name := range declared {
		decl[name] = struct{}{}
	}
	var dropped []string
	for name, v := range m.byName {
		_, wasRestored := m.restored[name]
		_, isConfig := m.configOrigin[name]
		_, isDeclared := decl[name]
		isHeld := slices.Contains(held, name)
		if wasRestored && isConfig && !isDeclared && !isHeld && len(v.ACs) == 0 && v.Device == nil && v.Bridge == nil && v.IRB == nil && len(m.irbReferencingL3VRFLocked(name)) == 0 {
			delete(m.byName, name)
			delete(m.byID, v.ID)
			delete(m.configOrigin, name)
			m.dirty = true
			dropped = append(dropped, name)
			continue
		}
		if !isConfig && (!wasRestored || isDeclared) {
			m.configOrigin[name] = struct{}{}
			m.dirty = true
		}
	}
	m.restored = nil
	m.restoreDone = true
	sort.Strings(dropped)
	return dropped
}

// RestoreDone reports whether FinishRestore ran: the VRF objects, with every
// facet the boot-time load gives them, are in place.
func (m *Manager) RestoreDone() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.restoreDone
}

// ReleaseRuntimeAC drops the runtime record of ac under whichever VRF holds
// it, and reports that VRF. A record that names a VRF the manager no longer
// has is dropped too, and reports nothing released: no VRF holds the AC.
// The config uses it to take an AC over: from then on the AC is
// config-declared, so an interface missing at start is an error again, and it
// can move to the VRF the config names.
func (m *Manager) ReleaseRuntimeAC(ac AC) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.runtimeACs {
		if key.ac != ac {
			continue
		}
		delete(m.runtimeACs, key)
		v, ok := m.byName[key.vrf]
		if !ok {
			// The record outlived its VRF: drop it so the next release does
			// not meet it again. It is not part of the saved state, which only
			// holds the records of the ACs a VRF has.
			return "", false
		}
		m.bindings = nil
		v.ACs = slices.DeleteFunc(v.ACs, func(a AC) bool { return a == ac })
		v.RemoveWithInterface = slices.DeleteFunc(v.RemoveWithInterface, func(a AC) bool { return a == ac })
		m.dirty = true
		return key.vrf, true
	}
	return "", false
}

func sortACs(acs []AC) {
	sort.Slice(acs, func(i, j int) bool {
		if acs[i].Interface != acs[j].Interface {
			return acs[i].Interface < acs[j].Interface
		}
		return acs[i].VLAN < acs[j].VLAN
	})
}

// MemberRecorder tells which ports the mechanics layer has recorded for each
// kernel VRF device and each bridge, by device name. The record is what a
// restart enslaves again, and only the mechanics layer knows what a create
// made of it: the members a tracked device already had join the requested
// ones, and one that now has another master leaves.
type MemberRecorder interface {
	RecordedMembers() (vrfs, bridges map[string][]string)
}

// DeviceOps is the kernel mechanics + persistence surface the device facet is
// driven through (netlink device create/delete plus the JSON state file that
// recreates devices across restarts). *netresource.ResourceManager satisfies
// it; tests use a fake. Like Reconcile's resolve/prog, ops is passed per call
// rather than stored so NewManager stays dependency-free.
type DeviceOps interface {
	// CreateVrf returns the device's ifindex. A non-zero ifindex with an
	// error means the device exists (with its routes and members) but its
	// record could not be saved.
	CreateVrf(name string, tableID uint32, members []string, l3mdevRule *bool, noUnreachableDefault bool) (uint32, error)
	DeleteVrf(name string) error
	MemberRecorder
}

// validateDeviceName rejects the names a kernel-device facet may never carry:
// the reserved global VRF is the main table (no device), and an empty name
// cannot address a netlink device.
func validateDeviceName(name string) error {
	if name == "" {
		return fmt.Errorf("vrf: name is required")
	}
	if name == GlobalVRFName {
		return fmt.Errorf("vrf: the reserved global VRF is the main table and cannot carry a kernel device")
	}
	return nil
}

// SyncMembers sets the members of every device and bridge facet to what
// rec records, after a change in rec that no facet call made (a bridge
// delete drops the bridge from the members of the VRF devices).
func (m *Manager) SyncMembers(rec MemberRecorder) {
	m.syncMembers(rec)
}

// syncMembers makes every device and bridge facet list the members rec has
// for it. All of them, because a port that moves into one device leaves the
// record of another; and after a failed call too, because one whose record
// could not be saved has moved its ports all the same. A device without a
// record keeps its facet's list.
func (m *Manager) syncMembers(rec MemberRecorder) {
	vrfs, bridges := rec.RecordedMembers()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyRecordedMembersLocked(vrfs, bridges)
}

func (m *Manager) applyRecordedMembersLocked(vrfs, bridges map[string][]string) {
	for _, v := range m.byName {
		if v.Device != nil {
			if members, ok := vrfs[v.Name]; ok {
				v.Device.Members = members
			}
		}
		if v.Bridge != nil {
			if members, ok := bridges[v.Bridge.Name]; ok {
				v.Bridge.Members = members
			}
		}
	}
}

// SetDevice attaches (or replaces) the kernel-device facet on a VRF, creating
// the VRF if absent. Pure state: no netlink happens here — boot seeding uses
// it to mirror devices the mechanics layer already reconciled from its state
// file. The stored Device shares no backing storage with d.
func (m *Manager) SetDevice(name string, d Device) (VRF, error) {
	if err := validateDeviceName(name); err != nil {
		return VRF{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.ensureLocked(name)
	if err != nil {
		return VRF{}, err
	}
	dd := d
	dd.Members = append([]string(nil), d.Members...)
	if old := v.Device; old != nil && old.TableID != dd.TableID {
		m.noteTableLocked(old.TableID, v.ID, false)
	}
	v.Device = &dd
	m.noteTableLocked(dd.TableID, v.ID, true)
	return v.clone(), nil
}

// SetTableObserver has f told, from now on, of the kernel table of each VRF
// with a device facet: present when a facet is attached (again), not present
// when the VRF goes or its facet moves to another table. It returns the
// tables of the VRFs that have a device facet now, so that a caller misses
// none. f runs under the manager's lock: it must not block or call the
// manager.
func (m *Manager) SetTableObserver(f func(table, vrfID uint32, present bool)) map[uint32][]uint32 {
	if f == nil {
		return m.SetNamedTableObserver(nil)
	}
	return m.SetNamedTableObserver(func(_ string, table, id uint32, present bool) {
		f(table, id, present)
	})
}

// SetNamedTableObserver is SetTableObserver with the VRF name supplied
// under the same lock, including on deletion.
func (m *Manager) SetNamedTableObserver(f func(string, uint32, uint32, bool)) map[uint32][]uint32 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tableObserver = f
	tables := make(map[uint32][]uint32)
	for _, v := range m.byName {
		if v.Device != nil && v.Device.TableID != 0 {
			tables[v.Device.TableID] = append(tables[v.Device.TableID], v.ID)
		}
	}
	return tables
}

func (m *Manager) noteTableLocked(table, vrfID uint32, present bool) {
	if m.tableObserver != nil && table != 0 {
		m.tableObserver(m.byID[vrfID], table, vrfID, present)
	}
}

// CreateDevice creates (or adopts) the kernel VRF device through ops and
// attaches the facet with the resulting ifindex. The netlink call runs before
// any identity is allocated and outside m.mu (the same rule as Reconcile's
// resolve: netlink can block and must not stall other mutations), so a failed
// create allocates no identity; one that only could not save its record
// attaches the facet all the same and returns the VRF together with the
// error, so a caller can report it as created. The facet lists the members
// the device's record has (MemberRecorder), not only the requested ones.
// Callers serialize concurrent device mutations (VrfServer.mu); the manager
// lock alone does not order two CreateDevice calls' netlink phases.
func (m *Manager) CreateDevice(name string, d Device, ops DeviceOps) (VRF, error) {
	if err := validateDeviceName(name); err != nil {
		return VRF{}, err
	}
	if d.TableID == 0 {
		return VRF{}, fmt.Errorf("vrf %q: device table_id is required", name)
	}
	m.mu.RLock()
	err := m.allocatableLocked(name)
	if v := m.byName[name]; err == nil && v != nil && v.Device != nil && d.L3mdevRule() == nil {
		// A request that leaves enable_l3mdev_rule unset keeps what the
		// device has, as the device's state record does.
		d.EnableL3mdevRule, d.L3mdevRuleOptOut = v.Device.EnableL3mdevRule, v.Device.L3mdevRuleOptOut
	}
	m.mu.RUnlock()
	if err != nil {
		return VRF{}, err
	}
	ifindex, err := ops.CreateVrf(name, d.TableID, d.Members, d.L3mdevRule(), d.NoUnreachableDefault)
	if err != nil {
		if ifindex != 0 {
			// The device is there though its record is not saved: the facet
			// is attached all the same, so the table it closes counts as
			// closed and its members are checked.
			d.Ifindex = ifindex
			if _, serr := m.SetDevice(name, d); serr == nil {
				return m.synced(name, ops), fmt.Errorf("vrf %q: create device: %w", name, err)
			}
		}
		m.syncMembers(ops)
		return VRF{}, fmt.Errorf("vrf %q: create device: %w", name, err)
	}
	d.Ifindex = ifindex
	if _, err := m.SetDevice(name, d); err != nil {
		return VRF{}, err
	}
	return m.synced(name, ops), nil
}

// synced is syncMembers followed by a copy of the VRF.
func (m *Manager) synced(name string, rec MemberRecorder) VRF {
	vrfs, bridges := rec.RecordedMembers()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyRecordedMembersLocked(vrfs, bridges)
	v, ok := m.byName[name]
	if !ok {
		return VRF{}
	}
	return v.clone()
}

// BridgeOps is the kernel mechanics + persistence surface the bridge facet is
// driven through (netlink bridge create/delete plus the JSON state file that
// recreates bridges across restarts and records the owning VRF).
// *netresource.ResourceManager satisfies it; tests use a fake. Passed per call
// like DeviceOps.
type BridgeOps interface {
	CreateBridge(name string, bdID uint16, members []string, ownerVRF string) (uint32, error)
	DeleteBridge(name string) error
	// AddBridgeMember / RemoveBridgeMember enslave and release one port of
	// an existing bridge; both are idempotent.
	AddBridgeMember(bridge, member string) error
	RemoveBridgeMember(bridge, member string) error
	MemberRecorder
}

// validateBridgeFacet rejects what an L2 facet may never carry: the reserved
// global VRF (the underlay has no bridge domain), an empty VRF name, an empty
// device name, and bd_id 0 (the data-plane sentinel for "no BD").
func validateBridgeFacet(name string, b Bridge) error {
	if name == "" {
		return fmt.Errorf("vrf: name is required")
	}
	if name == GlobalVRFName {
		return fmt.Errorf("vrf: the reserved global VRF is the underlay and cannot carry a bridge domain")
	}
	if b.Name == "" {
		return fmt.Errorf("vrf %q: bridge device name is required", name)
	}
	if b.BdID == 0 {
		return fmt.Errorf("vrf %q: bridge bd_id must be 1..65535 (0 = no BD)", name)
	}
	return nil
}

// bridgeConflictLocked reports the uniqueness violations an L2 facet must
// never create: a bridge device or a bd_id belongs to exactly one VRF (a
// duplicate bd_id would make the EVPN binding-axis resolution ambiguous — the
// pre-facet code failed closed on it; the facet model prevents it up front),
// and one VRF carries at most one bridge (1 binding = 1 BD).
func (m *Manager) bridgeConflictLocked(name string, b Bridge) error {
	for _, other := range m.byName {
		if other.Bridge == nil {
			continue
		}
		if other.Name == name {
			if other.Bridge.Name != b.Name {
				return fmt.Errorf("vrf %q already carries bridge %q; detach it first", name, other.Bridge.Name)
			}
			if other.Bridge.BdID != b.BdID {
				// A re-attach must not change the bd under an attached facet:
				// the EVPN exporter keys its per-BD state (advertised RT2s,
				// the DT2U/DT2M SIDs) by the bd, so a silent change would
				// strand the old bd's advertisements. The mechanics layer
				// rejects this via its state record too; this keeps the
				// invariant self-contained in the facet model.
				return fmt.Errorf("vrf %q: bridge %q is attached with bd_id %d; detach it before changing the bd (got %d)", name, b.Name, other.Bridge.BdID, b.BdID)
			}
			continue
		}
		if other.Bridge.Name == b.Name {
			return fmt.Errorf("vrf %q: bridge %q already belongs to vrf %q", name, b.Name, other.Name)
		}
		if other.Bridge.BdID == b.BdID {
			return fmt.Errorf("vrf %q: bd_id %d already belongs to vrf %q (bridge %q)", name, b.BdID, other.Name, other.Bridge.Name)
		}
	}
	return nil
}

// SetBridge attaches (or replaces) the L2 bridge-domain facet on a VRF,
// creating the VRF if absent. Pure state: no netlink happens here — boot
// seeding uses it to mirror bridges the mechanics layer already reconciled
// from its state file. The stored Bridge shares no backing storage with b.
func (m *Manager) SetBridge(name string, b Bridge) (VRF, error) {
	if err := validateBridgeFacet(name, b); err != nil {
		return VRF{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.bridgeConflictLocked(name, b); err != nil {
		return VRF{}, err
	}
	v, err := m.ensureLocked(name)
	if err != nil {
		return VRF{}, err
	}
	bb := b
	bb.Members = append([]string(nil), b.Members...)
	bb.ConfigMembers = append([]string(nil), b.ConfigMembers...)
	if old := v.Bridge; old != nil && old.BdID != bb.BdID {
		delete(m.byBd, old.BdID)
	}
	if m.byBd == nil {
		m.byBd = make(map[uint16]string)
	}
	m.byBd[bb.BdID] = name
	v.Bridge = &bb
	return v.clone(), nil
}

// AttachBridge creates (or adopts) the kernel bridge through ops and attaches
// the facet with the resulting ifindex. Validation and the uniqueness
// pre-check run BEFORE the netlink call so a rejected attach creates no
// device; ops runs outside m.mu (CreateDevice's rule). The uniqueness
// re-check inside SetBridge cannot fail in practice because VrfServer.mu
// serializes all facet mutations; if it ever did, CreateBridge's
// adopt-idempotency makes the attach retryable. The facet lists the members
// the bridge's record has (MemberRecorder), not only the requested ones.
// An attach whose bridge is in place but whose record could not be saved
// attaches the facet all the same and returns the VRF with the error, as
// CreateDevice does.
func (m *Manager) AttachBridge(name string, b Bridge, ops BridgeOps) (VRF, error) {
	if err := validateBridgeFacet(name, b); err != nil {
		return VRF{}, err
	}
	m.mu.RLock()
	err := m.bridgeConflictLocked(name, b)
	if err == nil {
		err = m.allocatableLocked(name)
	}
	m.mu.RUnlock()
	if err != nil {
		return VRF{}, err
	}
	ifindex, err := ops.CreateBridge(b.Name, b.BdID, b.Members, name)
	if err != nil {
		if ifindex != 0 {
			// The bridge is there and recorded with this VRF as its owner,
			// though the record is not saved: the facet is attached all the
			// same, so a detach and the VRF delete's bridge check see it.
			if v, serr := m.setAttachedBridge(name, b, ifindex, ops); serr == nil {
				return v, fmt.Errorf("vrf %q: create bridge: %w", name, err)
			}
		}
		m.syncMembers(ops)
		return VRF{}, fmt.Errorf("vrf %q: create bridge: %w", name, err)
	}
	return m.setAttachedBridge(name, b, ifindex, ops)
}

// setAttachedBridge attaches the facet of the bridge ops made at ifindex.
func (m *Manager) setAttachedBridge(name string, b Bridge, ifindex uint32, ops BridgeOps) (VRF, error) {
	b.Ifindex = ifindex
	// A re-attach keeps the config's claim on the bridge's members.
	if cur, ok := m.Get(name); ok && cur.Bridge != nil && cur.Bridge.Name == b.Name {
		b.ConfigMembers = cur.Bridge.ConfigMembers
	}
	if _, err := m.SetBridge(name, b); err != nil {
		return VRF{}, err
	}
	return m.synced(name, ops), nil
}

// SetConfigBridgeMembers records the members the config file declares for
// the VRF's bridge, replacing what an earlier apply recorded. The claim is
// tied to that bridge: it is dropped with the facet on detach, and a
// different bridge attached later carries none.
func (m *Manager) SetConfigBridgeMembers(name, bridge string, members []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[name]
	if !ok || v.Bridge == nil || v.Bridge.Name != bridge {
		return fmt.Errorf("vrf %q carries no bridge %q", name, bridge)
	}
	v.Bridge.ConfigMembers = append([]string(nil), members...)
	return nil
}

// AddBridgeMember enslaves one port to the VRF's attached bridge through ops
// and adds it to the facet's members. Adding a current member is a no-op
// apart from the (idempotent) ops call.
func (m *Manager) AddBridgeMember(name, member string, ops BridgeOps) (VRF, error) {
	return m.changeBridgeMember(name, member, true, ops)
}

// RemoveBridgeMember releases one port from the VRF's attached bridge
// through ops and removes it from the facet's members.
func (m *Manager) RemoveBridgeMember(name, member string, ops BridgeOps) (VRF, error) {
	return m.changeBridgeMember(name, member, false, ops)
}

// memberIsInConfig reports whether the config declares the port, under the
// name the request uses or under another name of the same interface (an
// altname): the kernel resolves either, so the port would be enslaved again
// at the next start even when the removal named it by the other name. The
// port is looked up with the same call the release uses (netlink.LinkByName),
// so both see the same interface; a lookup that fails with anything but "no
// such device" is returned, since the names cannot be compared without it.
// A port that is gone is compared by the requested name alone.
func memberIsInConfig(b *Bridge, member string) (bool, error) {
	names := []string{member}
	link, err := linkByName(member)
	switch {
	case errors.As(err, &netlink.LinkNotFoundError{}):
	case err != nil:
		return false, fmt.Errorf("member %s lookup: %w", member, err)
	case link != nil:
		names = append(names, link.Attrs().Name)
		names = append(names, link.Attrs().AltNames...)
	}
	return slices.ContainsFunc(b.ConfigMembers, func(n string) bool { return slices.Contains(names, n) }), nil
}

// changeBridgeMember runs ops outside m.mu, like AttachBridge; VrfServer.mu
// serializes facet mutations, so the facet read before the call is still
// the one synced with the record after it.
func (m *Manager) changeBridgeMember(name, member string, add bool, ops BridgeOps) (VRF, error) {
	if member == "" {
		return VRF{}, fmt.Errorf("vrf %q: member interface name is required", name)
	}
	v, ok := m.Get(name)
	if !ok {
		return VRF{}, fmt.Errorf("unknown VRF %q", name)
	}
	if v.Bridge == nil {
		return VRF{}, fmt.Errorf("vrf %q carries no bridge facet", name)
	}
	if v.Bridge.Name == member {
		return VRF{}, fmt.Errorf("vrf %q: bridge %q cannot be its own member", name, member)
	}
	if !add {
		inConfig, err := memberIsInConfig(v.Bridge, member)
		if err != nil {
			return VRF{}, err
		}
		if inConfig {
			return VRF{}, fmt.Errorf("%w: %s is in vrfs.entries[].bridge.members of vrf %q and is enslaved to %s again on every start; remove it there, restart, and then remove it with `vinbero vrf bridge-member-remove`",
				ErrConfigMember, member, name, v.Bridge.Name)
		}
	}
	if add {
		if err := ops.AddBridgeMember(v.Bridge.Name, member); err != nil {
			m.syncMembers(ops)
			return VRF{}, fmt.Errorf("vrf %q: add bridge member: %w", name, err)
		}
	} else if err := ops.RemoveBridgeMember(v.Bridge.Name, member); err != nil {
		m.syncMembers(ops)
		return VRF{}, fmt.Errorf("vrf %q: remove bridge member: %w", name, err)
	}
	vrfs, bridges := ops.RecordedMembers()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applyRecordedMembersLocked(vrfs, bridges)
	cur, ok := m.byName[name]
	if !ok || cur.Bridge == nil {
		return VRF{}, fmt.Errorf("vrf %q lost its bridge facet during the member change", name)
	}
	if _, recorded := bridges[cur.Bridge.Name]; !recorded && cur.Bridge.Name == v.Bridge.Name {
		// DeleteBridge removes the bridge record in memory before persisting;
		// if that save fails, the facet remains and a later member remove
		// succeeds without a record for syncMembers to read. Apply the
		// change directly so the response and VrfShow reflect it.
		switch has := slices.Contains(cur.Bridge.Members, member); {
		case add && !has:
			cur.Bridge.Members = append(slices.Clone(cur.Bridge.Members), member)
		case !add && has:
			cur.Bridge.Members = slices.DeleteFunc(slices.Clone(cur.Bridge.Members), func(n string) bool { return n == member })
		}
	}
	return cur.clone(), nil
}

// RemoveBridge clears the L2 facet and reports whether one was attached
// (idempotent). Pure state: the caller tears the kernel bridge down through
// BridgeOps first (device teardown before identity removal).
func (m *Manager) RemoveBridge(name string) (removed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[name]
	if !ok || v.Bridge == nil {
		return false
	}
	delete(m.byBd, v.Bridge.BdID)
	v.Bridge = nil
	return true
}

// List returns a snapshot of the VRFs (both facets) sorted by name, each with
// ACs sorted by {interface, vlan} so output and tests are deterministic.
func (m *Manager) List() []VRF {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]VRF, 0, len(m.byName))
	for _, v := range m.byName {
		c := v.clone()
		sortACs(c.ACs)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetPolicy replaces the global ingress policy.
func (m *Manager) SetPolicy(p Policy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.policy != p {
		m.ingressIncomplete = true
	}
	m.policy = p
}

// Policy returns the current global policy.
func (m *Manager) Policy() Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

// Programmer is the data-plane surface the reconciler writes. *bpf.MapOperations
// satisfies it; tests use a fake.
type Programmer interface {
	SetIngressVrf(mapping map[bpf.IngressACKey]uint32) error
	SetIngressPolicy(enabled, defaultDeny bool, denyAction uint8) error
	SetIrbGateways(gateways map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error
	SetIrbPolicy(enabled bool) error
}

// L3mdevRuleKeeper keeps the kernel's l3mdev ip rule for the VRFs whose ACs
// or IRB SVIs the kernel may route packets from (a packet the data plane
// passes up).
//
//   - need are the VRFs with a kernel device that set enable_l3mdev_rule to
//     true, or leave it unset and have an AC in the ingress map or a
//     referencing IRB bridge SVI.
//   - optedOut are the VRFs with a kernel device and an AC (or referencing
//     IRB bridge SVI) that set it to false.
//   - tables maps the AC interfaces, referencing IRB bridge SVIs, and the
//     device names of the live VRFs (in need or optedOut) to their VRFs'
//     tables. An interface with VLAN ACs in several VRFs has each of their
//     tables.
//
// *netresource.ResourceManager satisfies it.
type L3mdevRuleKeeper interface {
	KeepL3mdevRule(need, optedOut []string, tables map[string][]uint32)
}

// IsBridgeOnly reports whether name is a managed VRF carrying a bridge facet
// with neither a kernel L3 VRF device nor any L3 ingress ACs.
func (m *Manager) IsBridgeOnly(name string) bool {
	if name == "" || name == GlobalVRFName {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.byName[name]
	return ok && v.Bridge != nil && v.Device == nil && len(v.ACs) == 0
}

// BridgeBdID returns the bridge domain ID of name's bridge facet without
// cloning the VRF struct.
func (m *Manager) BridgeBdID(name string) (uint16, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.byName[name]
	if !ok || v.Bridge == nil {
		return 0, false
	}
	return v.Bridge.BdID, true
}

// SetL3mdevRuleKeeper sets what Reconcile hands the VRFs with ACs to. Without
// one, Reconcile leaves the ip rules alone.
func (m *Manager) SetL3mdevRuleKeeper(k L3mdevRuleKeeper) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.l3mdevKeeper = k
}

// KeepL3mdevRule hands the keeper the VRFs as they are now, with the ACs the
// last reconcile programmed. Call it after a change that gives a VRF with
// ACs a kernel device: such a change needs no ingress reconcile, but the
// VRF now needs the l3mdev rule (or, opted out, its warning).
func (m *Manager) KeepL3mdevRule() {
	snaps, _, _ := m.reconcileSnapshot()
	m.keepL3mdevRule(snaps, m.ingressMapping())
}

// keepL3mdevRule hands the keeper the VRFs with a kernel device, split as
// L3mdevRuleKeeper says. An AC counts while it is in mapping (one whose
// interface is gone does not), and a tenant L3 VRF referenced by one or more
// IRB bridge SVIs also counts as live so the kernel routes SVI traffic in its
// VRF table even when the L3 VRF has zero direct L3 ACs.
func (m *Manager) keepL3mdevRule(snaps []acSnapshot, mapping map[bpf.IngressACKey]uint32) {
	m.mu.RLock()
	k := m.l3mdevKeeper
	m.mu.RUnlock()
	if k == nil {
		return
	}
	live := make(map[uint32]bool, len(mapping))
	for _, id := range mapping {
		live[id] = true
	}
	irbBridges := make(map[string][]string)
	for _, s := range snaps {
		if s.bridgeName != "" && s.irbL3VRF != "" {
			irbBridges[s.irbL3VRF] = append(irbBridges[s.irbL3VRF], s.bridgeName)
		}
	}
	var need, optedOut []string
	tables := map[string][]uint32{}
	for _, s := range snaps {
		if !s.device {
			continue
		}
		svis := irbBridges[s.name]
		isLive := live[s.id] || len(svis) > 0
		switch {
		case s.l3mdevOn:
			need = append(need, s.name)
		case !isLive:
			continue
		case s.l3mdevOptOut:
			optedOut = append(optedOut, s.name)
		default:
			need = append(need, s.name)
		}
		if !isLive {
			continue
		}
		tables[s.name] = addTable(tables[s.name], s.table)
		for _, ac := range s.acs {
			tables[ac.Interface] = addTable(tables[ac.Interface], s.table)
		}
		for _, brName := range svis {
			tables[brName] = addTable(tables[brName], s.table)
		}
	}
	k.KeepL3mdevRule(need, optedOut, tables)
}

func addTable(tables []uint32, t uint32) []uint32 {
	if slices.Contains(tables, t) {
		return tables
	}
	return append(tables, t)
}

// Reconcile resolves every VRF's AC interface names to ifindexes and programs
// ingress_vrf_map ({ifindex, vlan} -> vrf_id) plus the global policy. As the
// single owner of ingress_vrf_map it does a full make-before-break replace
// without colliding with other writers. An unresolvable interface is fatal so
// a misconfigured AC surfaces rather than silently disappearing. The
// exception is an AC whose interface is gone after an earlier reconcile
// programmed it, or at any time for a runtime AC: one such AC must not fail
// the changes of all the others. It is skipped with a warning and kept, so it
// takes effect again at the first reconcile after the interface is back, or,
// if it goes with its interface (MarkRuntimeAC), removed and the state saved
// once the data plane no longer has it, so a failed map write removes nothing.
func (m *Manager) Reconcile(resolve func(string) (uint32, error), prog Programmer) error {
	saved, err := m.ReconcileLater(resolve, prog)
	if err != nil {
		return err
	}
	if err := saved(); err != nil {
		m.logger.Warn("VRF state not saved; the next successful save writes it, a restart before that loses the change", zap.Error(err))
	}
	return nil
}

// ReconcileLater is Reconcile for a caller that holds a lock: the removal of
// ACs gone with their interface is recorded with the store (SaveLater), and
// the wait for its write is returned instead of done. A caller that saves
// after it need not call the wait: its own save comes later, so its write
// holds the removal too.
func (m *Manager) ReconcileLater(resolve func(string) (uint32, error), prog Programmer) (saved func() error, err error) {
	done := func() error { return nil }
	// An AC can follow its renamed port while the map is being written, after
	// its old name resolved to another attached port. That port then has an
	// entry without an AC, which only another run removes.
	for range resolveTries {
		gone, err := m.reconcileIngress(resolve, prog, nil)
		switch {
		case err != nil:
			return done, err
		case m.needsReconcile():
			continue
		case len(gone) > 0 && m.dropGoneACs(gone):
			return m.SaveLater(), nil
		}
		return done, nil
	}
	return done, errKeepChanging
}

func (m *Manager) needsReconcile() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.ingressIncomplete
}

// ReconcileDevice resolves only this port. Resolving an unrelated port
// renamed while detached could drop its entry before its own attach.
// Leave IRB and removal of vanished ACs to a full reconcile.
func (m *Manager) ReconcileDevice(index uint32, port LinkInfo, resolve func(string) (uint32, error), prog Programmer) error {
	_, err := m.reconcileIngress(resolve, prog, &deviceTarget{index: index, port: port})
	return err
}

type deviceTarget struct {
	index uint32
	port  LinkInfo
	names map[string]uint32 // names resolved for this port's ACs
}

// Checking the former ports can take time. Verify each name used for
// this repair once more before writing the new port's VLANs.
func (t *deviceTarget) confirm(resolve func(string) (uint32, error)) error {
	for name := range t.names {
		if idx, err := resolve(name); err != nil || idx != t.index {
			return fmt.Errorf("%w: cannot confirm %s at ifindex %d", ErrIngressChanged, name, t.index)
		}
	}
	return nil
}

func (m *Manager) reconcileIngress(resolve func(string) (uint32, error), prog Programmer, target *deviceTarget) ([]runtimeACKey, error) {
	// The watcher can report a deletion even before the first write of
	// an AC. The old binding index cannot tell us about that AC yet.
	m.mu.Lock()
	m.releasedInWrite = make(map[uint32]portRelease)
	m.changing = make(map[uint32]bool)
	if target != nil {
		// A replacement on this index must wait even while the AC
		// names are being resolved, before we know the map diff.
		m.changing[target.index] = true
	}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.releasedInWrite = nil
		m.changing = nil
		m.mu.Unlock()
	}()
	snaps, pol, previous := m.reconcileSnapshot()
	var gws map[bpf.BdIrbGwKey]bpf.BdIrbGwVal
	if target == nil {
		var err error
		gws, err = m.irbGatewaysSnapshot(resolve)
		if err != nil {
			return nil, err
		}
	}
	res, err := m.resolveACs(snaps, resolve, target)
	if err != nil {
		return nil, err
	}
	// HoldsPort checks the live link after all names have resolved.
	// Count that observation against this resolution, not the last one.
	if target == nil {
		m.mu.Lock()
		m.ingressRevision++
		m.mu.Unlock()
	}
	m.keepAttachedPorts(&res, previous, target)
	enabled := pol.DefaultDeny || keepsAnAC(snaps, res.gone)
	if target != nil {
		if err := target.confirm(resolve); err != nil {
			return nil, err
		}
	}
	m.markChangingPorts(res.mapping)
	if err := prog.SetIngressVrf(res.mapping); err != nil {
		return nil, err
	}
	err = prog.SetIngressPolicy(enabled, pol.DefaultDeny, pol.DenyAction)
	if err == nil {
		m.keepL3mdevRule(snaps, res.mapping)
	}
	if err == nil && target == nil {
		if err = prog.SetIrbGateways(gws); err == nil {
			err = prog.SetIrbPolicy(len(gws) > 0)
		}
	}
	m.setIngressMapping(res, snaps, target, err == nil)
	return res.gone, err
}

// A name can return after HoldsPort finds no attachment. Make the attach
// wait for repair before deciding whether to remove the port's entry.
func (m *Manager) markRemovalCandidate(index uint32) {
	m.mu.Lock()
	m.changing[index] = true
	m.mu.Unlock()
}

// SetIngressVrf leaves unchanged entries in place. A concurrent attach
// only needs to wait if this write changes one of the port's VLANs.
func (m *Manager) markChangingPorts(next map[bpf.IngressACKey]uint32) {
	old := m.ingressMapping()
	changed := make(map[uint32]bool)
	for port, id := range next {
		if prev, ok := old[port]; !ok || prev != id {
			changed[port.Ifindex] = true
		}
	}
	for port := range old {
		if _, ok := next[port]; !ok {
			changed[port.Ifindex] = true
		}
	}
	m.mu.Lock()
	m.changing = changed
	m.mu.Unlock()
}

// keepsAnAC reports whether a VRF of the snapshot has an AC that is not in
// gone. The data-plane front door is active while any VRF has an AC, or
// default-deny is on.
func keepsAnAC(snaps []acSnapshot, gone []runtimeACKey) bool {
	for _, s := range snaps {
		for _, ac := range s.acs {
			if !slices.Contains(gone, runtimeACKey{s.name, ac}) {
				return true
			}
		}
	}
	return false
}

// acSnapshot is one VRF's ACs as Reconcile resolves them.
type acSnapshot struct {
	name string
	id   uint32
	acs  []AC
	// runtime marks the runtime ACs, and withIf those of them that go with
	// their interface.
	runtime map[AC]bool
	withIf  map[AC]bool
	// programmed holds the Manager's programmed entries of the ACs.
	programmed map[AC]uint32
	// device is whether the VRF has a kernel device, table its table, and
	// l3mdevOn and l3mdevOptOut whether it sets enable_l3mdev_rule to true
	// or to false.
	device       bool
	table        uint32
	l3mdevOn     bool
	l3mdevOptOut bool
	// bridgeName and irbL3VRF are set when this VRF carries both a bridge
	// facet and an IRB facet referencing irbL3VRF.
	bridgeName string
	irbL3VRF   string
}

// reconcileSnapshot copies the VRFs (in name order), their ACs, and the
// policy under the read lock, so Reconcile resolves interface names without
// it. resolve is ResolveByName in production — a netlink request that can
// block — and holding the lock across it would stall AddAC /
// RemoveAC / SetPolicy writers. Name order makes a duplicate-key error name
// the same pair every time (map iteration order is otherwise random).
func (m *Manager) reconcileSnapshot() ([]acSnapshot, Policy, formerPorts) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make([]string, 0, len(m.byName))
	for name := range m.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	snaps := make([]acSnapshot, 0, len(names))
	for _, name := range names {
		v := m.byName[name]
		s := acSnapshot{name: v.Name, id: v.ID, acs: append([]AC(nil), v.ACs...), runtime: map[AC]bool{}, withIf: map[AC]bool{}, programmed: map[AC]uint32{}}
		if v.Device != nil {
			s.device, s.table = true, v.Device.TableID
			s.l3mdevOn, s.l3mdevOptOut = v.Device.EnableL3mdevRule, v.Device.L3mdevRuleOptOut
		}
		if v.Bridge != nil && v.IRB != nil {
			s.bridgeName, s.irbL3VRF = v.Bridge.Name, v.IRB.L3VRF
		}
		for _, ac := range v.ACs {
			if _, ok := m.runtimeACs[runtimeACKey{v.Name, ac}]; ok {
				s.runtime[ac] = true
				s.withIf[ac] = slices.Contains(v.RemoveWithInterface, ac)
			}
			if idx, ok := m.programmed[runtimeACKey{v.Name, ac}]; ok {
				s.programmed[ac] = idx
			}
		}
		snaps = append(snaps, s)
	}
	// Former ports must refer to AC names from the same snapshot.
	former := maps.Clone(m.former)
	for port, keys := range former {
		former[port] = slices.Clone(keys)
	}
	return snaps, m.policy, former
}

// resolvedACs is what resolveACs found.
type resolvedACs struct {
	// former holds candidates for keepAttachedPorts when a name moves.
	former formerPorts
	// A new claim replaces former ACs. An unchanged alias on the same
	// VLAN can move later and must not erase the others.
	newClaims map[bpf.IngressACKey]bool
	// mapping is the content of ingress_vrf_map.
	mapping map[bpf.IngressACKey]uint32
	// gone are the runtime ACs to remove with their interface.
	gone []runtimeACKey
	// programmed is the Manager's programmed once mapping is written. The
	// ACs in gone are not in it: added again, each is a new one.
	programmed map[runtimeACKey]uint32
	// configSkipped: an AC of the config is left out.
	configSkipped bool
	// renamed are the ACs whose name no interface has while the
	// interface they had is still there: they keep its ifindex.
	renamed map[runtimeACKey]bool
	// claimed are the ACs left out because an AC of another VRF
	// (the vrf_id) resolved by name to the port they would keep.
	claimed map[runtimeACKey]uint32
}

func (r resolvedACs) equal(o resolvedACs) bool {
	return maps.Equal(r.programmed, o.programmed) && slices.Equal(r.gone, o.gone)
}

// resolveTries bounds how often resolveACs resolves the ACs. A run takes
// milliseconds, so it is far more than the pods that come and go meanwhile
// need.
const resolveTries = 10

var errKeepChanging = errors.New("vrf: the interfaces of the ACs keep changing")

// resolveACs maps every AC of the snapshot to its {ifindex, vlan} key. An AC
// whose interface is gone is left out of the mapping (mayBeGone) or fails the
// whole reconcile. The names are looked up one after another, so while
// interfaces come, go or swap names an AC can look gone next to others that
// resolved to what is there later. So once a run leaves out an AC of the
// config, a result counts only when the run before gave the same. One that
// leaves out runtime ACs only counts at once, and the next reconcile has the
// rest.
func (m *Manager) resolveACs(snaps []acSnapshot, resolve func(string) (uint32, error), target *deviceTarget) (resolvedACs, error) {
	prev, confirm := m.lastResolved()
	var last *resolvedACs
	for range resolveTries {
		r := &acResolver{target: target, resolve: resolve, prev: prev, confirm: confirm, next: map[string]uint32{}}
		res, err := m.resolveACsOnce(snaps, r)
		if err != nil {
			return resolvedACs{}, err
		}
		if last == nil && !res.configSkipped || last != nil && res.equal(*last) {
			if target == nil {
				// Only a full reconcile refreshes every name in the cache.
				m.setResolved(r.next)
				m.noteSkipped(snaps, res)
			} else {
				target.names = r.next
			}
			return res, nil
		}
		last = &res
	}
	return resolvedACs{}, errKeepChanging
}

func (m *Manager) resolveACsOnce(snaps []acSnapshot, r *acResolver) (resolvedACs, error) {
	res := resolvedACs{
		mapping: map[bpf.IngressACKey]uint32{}, former: formerPorts{}, newClaims: map[bpf.IngressACKey]bool{},
		programmed: map[runtimeACKey]uint32{}, renamed: map[runtimeACKey]bool{}, claimed: map[runtimeACKey]uint32{},
	}
	var kept []keptAC
	for _, s := range snaps {
		for _, ac := range s.acs {
			idx, ok, err := m.resolveAC(r, &res, s, ac)
			if err != nil {
				return resolvedACs{}, fmt.Errorf("vrf %q: resolve %q: %w", s.name, ac.Interface, err)
			}
			switch {
			case !ok:
			case res.renamed[runtimeACKey{s.name, ac}]:
				kept = append(kept, keptAC{s, ac, idx})
			default:
				if err := res.claim(s, ac, idx); err != nil {
					return resolvedACs{}, err
				}
			}
		}
	}
	// An AC whose interface has its name wins the port over one kept on a
	// renamed interface, whatever the order of the VRFs: the interface was
	// renamed to the name another VRF's AC waited for (or names it now).
	for _, k := range kept {
		key := runtimeACKey{k.s.name, k.ac}
		owner, dup := res.mapping[bpf.IngressACKey{Ifindex: k.idx, VlanId: k.ac.VLAN}]
		if !dup || owner == k.s.id {
			res.mapping[bpf.IngressACKey{Ifindex: k.idx, VlanId: k.ac.VLAN}] = k.s.id
			res.programmed[key] = k.idx
			continue
		}
		delete(res.renamed, key)
		res.claimed[key] = owner
		res.leaveOut(k.s, k.ac)
	}
	return res, nil
}

// keptAC is an AC kept on the ifindex its interface had (mayBeGone).
type keptAC struct {
	s   acSnapshot
	ac  AC
	idx uint32
}

// claim puts ac, resolved to idx, into the mapping. AddAC blocks the same
// {interface, vlan} across VRFs, but two distinct interface names can still
// resolve to one ifindex; that is a fatal config error rather than a
// classification that depends on iteration order.
func (res *resolvedACs) claim(s acSnapshot, ac AC, idx uint32) error {
	mk := bpf.IngressACKey{Ifindex: idx, VlanId: ac.VLAN}
	if owner, dup := res.mapping[mk]; dup && owner != s.id {
		return fmt.Errorf("vrf %q: ingress {ifindex %d, vlan %d} already claimed by vrf_id %d (two interfaces resolve to the same ifindex)",
			s.name, idx, ac.VLAN, owner)
	}
	key := runtimeACKey{s.name, ac}
	last := s.programmed[ac]
	if last != idx {
		res.newClaims[mk] = true
	}
	if last != 0 && last != idx {
		port := bpf.IngressACKey{Ifindex: last, VlanId: ac.VLAN}
		res.former[port] = append(res.former[port], key)
	}
	res.mapping[mk] = s.id
	res.programmed[key] = idx
	return nil
}

// resolveAC returns the ifindex of ac's interface, and false when the
// reconcile leaves ac out, which it records in res. Caller resolves with r.
func (m *Manager) resolveAC(r *acResolver, res *resolvedACs, s acSnapshot, ac AC) (uint32, bool, error) {
	if t := r.target; t != nil {
		if ac.Interface == t.port.Name || slices.Contains(t.port.AltNames, ac.Interface) {
			// Never remove the target's remove_with_interface AC and then
			// attach a replacement without it.
			if idx, err := r.ifindex(ac.Interface); err != nil || idx != t.index {
				return 0, false, fmt.Errorf("%w: cannot confirm %s at ifindex %d", ErrIngressChanged, ac.Interface, t.index)
			}
			return t.index, true, nil
		}
		// Retire an old claim on this port without chasing the name
		// onto another port whose own ACs have not been resolved.
		last := s.programmed[ac]
		if last == t.index && s.id == GlobalVRFID {
			// The kept pass restores the index only if no other AC claims
			// this VLAN. A displaced marked AC waits for full reconciliation.
			key := runtimeACKey{s.name, ac}
			res.programmed[key] = 0
			res.renamed[key] = true
			return last, true, nil
		}
		if last == t.index {
			last = 0
		}
		res.programmed[runtimeACKey{s.name, ac}] = last
		return last, last != 0, nil
	}
	idx, err := r.ifindex(ac.Interface)
	if !errors.Is(err, ErrInterfaceGone) {
		return idx, err == nil, err
	}
	keep, err := m.mayBeGone(s, ac, err)
	if err != nil {
		return 0, false, err
	}
	if keep != 0 {
		res.renamed[runtimeACKey{s.name, ac}] = true
		return keep, true, nil
	}
	res.leaveOut(s, ac)
	return 0, false, nil
}

// leaveOut records that the reconcile leaves ac out as one whose interface
// is gone: a runtime AC that goes with its interface is removed, any other
// is skipped.
func (res *resolvedACs) leaveOut(s acSnapshot, ac AC) {
	key := runtimeACKey{s.name, ac}
	res.configSkipped = res.configSkipped || !s.runtime[ac]
	if s.withIf[ac] {
		res.gone = append(res.gone, key)
	} else {
		res.programmed[key] = 0
	}
}

// noteSkipped warns about the ACs the reconcile skips, and the runtime ACs
// it keeps on a renamed interface, each once per disappearance.
func (m *Manager) noteSkipped(snaps []acSnapshot, res resolvedACs) {
	for _, s := range snaps {
		for _, ac := range s.acs {
			key := runtimeACKey{s.name, ac}
			if res.renamed[key] {
				m.warnRenamed(key, res.programmed[key])
			} else {
				m.noteRenamed(key, false)
			}
			if owner, ok := res.claimed[key]; ok {
				m.warnClaimed(key, owner, s.withIf[ac])
			}
			switch idx, ok := res.programmed[key]; {
			case ok && idx == 0:
				m.warnGone(key, s.runtime[ac])
			case ok:
				m.noteGone(key, false)
			}
		}
	}
}

// mayBeGone decides about ac, whose name no interface has (goneErr). It
// returns 0 when a reconcile may leave ac out, and otherwise the ifindex
// whose entry ac keeps or the error that fails the reconcile. A
// config-declared AC that never resolved, at start, or one the API is
// adding is a mistake to report. An AC whose interface is still there under
// another name, with the data plane on it (SetPortCheck), or may be, must
// keep its port: without its entry the port's packets would be classified
// into the global VRF. Keep a confirmed attachment for either kind of AC.
// Without confirmation a runtime AC keeps its ifindex, while a config AC
// fails the reconcile and leaves ingress_vrf_map as it is.
func (m *Manager) mayBeGone(s acSnapshot, ac AC, goneErr error) (uint32, error) {
	last, ok := s.programmed[ac]
	if !ok || last == 0 {
		if s.runtime[ac] || ok {
			return 0, nil
		}
		return 0, goneErr
	}
	m.markRemovalCandidate(last)
	exists, err := m.ifindexExists(last)
	if check := m.portChecker(); exists && err == nil && check != nil {
		exists, err = check(last)
		if exists && err == nil {
			return last, nil
		}
	}
	switch {
	case s.runtime[ac] && (exists || err != nil):
		return last, nil
	case s.runtime[ac], err == nil && !exists:
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("%w; check whether ifindex %d, which it had, still exists: %w", goneErr, last, err)
	default:
		return 0, fmt.Errorf("%w; ifindex %d, which it had, still exists under another name", goneErr, last)
	}
}

// SetPortCheck sets what tells whether the data plane is still on the
// interface of an ifindex (vinbero.Vinbero.HoldsPort). An AC whose name no
// interface has keeps the port of the ifindex it last had only while check
// says so too, besides the ifindex existing: an interface that took the
// ifindex of a deleted one is not the AC's. Without it, the ifindex
// existing is enough.
func (m *Manager) SetPortCheck(check func(ifindex uint32) (bool, error)) {
	m.mu.Lock()
	m.portCheck = check
	m.mu.Unlock()
}

func (m *Manager) portChecker() func(ifindex uint32) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.portCheck
}

// warnRenamed warns once per rename that an AC keeps the port of
// ifindex, which no longer has the AC's name.
func (m *Manager) warnRenamed(key runtimeACKey, ifindex uint32) {
	if !m.noteRenamed(key, true) {
		return
	}
	m.logger.Warn("AC's interface has another name now (renamed, or this cannot be checked); the port stays in the VRF until "+
		"the interface is deleted or the AC is removed (vinbero vrf ac-remove), after which it can be added under the new name. "+
		"After a restart before that, this AC no longer holds the port: it names the old name",
		zap.String("vrf", key.vrf), zap.String("interface", key.ac.Interface), zap.Uint16("vlan", key.ac.VLAN),
		zap.Uint32("ifindex", ifindex))
}

// warnClaimed warns once that an AC, whose interface has another
// name now, lost its port to an AC of another VRF (owner, the vrf_id) that
// names the interface by its new name. It counts as a disappearance, so the
// skip that follows is not reported again.
func (m *Manager) warnClaimed(key runtimeACKey, owner uint32, withIf bool) {
	if !m.noteGone(key, true) {
		return
	}
	what := "it is skipped until it is removed (vinbero vrf ac-remove)"
	if withIf {
		what = "it goes as one whose interface is gone (remove_with_interface)"
	}
	m.logger.Warn("AC's interface has another name now, which an AC of another VRF names: that AC takes the port, and "+what,
		zap.String("vrf", key.vrf), zap.String("interface", key.ac.Interface), zap.Uint16("vlan", key.ac.VLAN),
		zap.Uint32("claimed_by_vrf_id", owner))
}

// noteRenamed records whether a runtime AC is kept on a renamed interface
// and reports whether that is news.
func (m *Manager) noteRenamed(key runtimeACKey, renamed bool) bool {
	m.goneMu.Lock()
	defer m.goneMu.Unlock()
	_, known := m.renamedACs[key]
	if renamed {
		m.renamedACs[key] = struct{}{}
	} else {
		delete(m.renamedACs, key)
	}
	return renamed && !known
}

// warnGone warns once per disappearance that the AC is skipped, and says what
// ends that.
func (m *Manager) warnGone(key runtimeACKey, runtime bool) {
	if !m.noteGone(key, true) {
		return
	}
	msg := "Skipping AC whose interface is gone until it is removed (vinbero vrf ac-remove)"
	if !runtime {
		msg = "Skipping AC of the config whose interface is gone; vinberod does not start again until the interface is back or the config no longer declares the AC"
	}
	m.logger.Warn(msg, zap.String("vrf", key.vrf), zap.String("interface", key.ac.Interface), zap.Uint16("vlan", key.ac.VLAN))
}

// ingressMapping returns the content of ingress_vrf_map, nil before the first
// reconcile. The caller must not change it.
func (m *Manager) ingressMapping() map[bpf.IngressACKey]uint32 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.mapping
}

// The watcher may have renamed an AC or retired a port during the write.
// Keep the current names of the ACs that still cover each former port.
func (m *Manager) mergeFormerLocked(res resolvedACs) {
	for port, moved := range res.former {
		// The watcher can retire the original assignment before the
		// first write that would keep this port.
		moved = slices.DeleteFunc(moved, func(key runtimeACKey) bool {
			return m.programmed[key] == 0
		})
		_, left := m.releasedInWrite[port.Ifindex]
		keys := append(moved, m.former[port]...)
		keep := slices.DeleteFunc(keys, func(key runtimeACKey) bool {
			_, exists := res.programmed[key]
			return !exists || left && key.vrf == GlobalVRFName
		})
		if len(keep) == 0 {
			delete(res.former, port)
		} else {
			res.former[port] = keep
		}
	}
}

// The ingress map changed before the policy or IRB write failed. Keep
// earlier bindings for rollback, including a port the failed RPC claimed,
// and record the moves that reached the map. The next full reconcile
// checks which former ports still have their links.
func (m *Manager) recordMovesLocked(programmed map[runtimeACKey]uint32) {
	var claimed []bpf.IngressACKey
	for key, old := range m.programmed {
		next := programmed[key]
		if next == 0 || next == old {
			continue
		}
		m.programmed[key] = next
		claimed = append(claimed, bpf.IngressACKey{Ifindex: next, VlanId: key.ac.VLAN})
		_, left := m.releasedInWrite[old]
		if old == 0 || m.portCheck == nil || left && key.vrf == GlobalVRFName {
			continue
		}
		if m.former == nil {
			m.former = make(formerPorts)
		}
		port := bpf.IngressACKey{Ifindex: old, VlanId: key.ac.VLAN}
		if !slices.Contains(m.former[port], key) {
			m.former[port] = append(m.former[port], key)
		}
	}
	// A move by an existing AC survives rollback. A new AC added by
	// the failed RPC was absent from m.programmed and leaves no claim.
	// Apply the claims last so the order of simultaneous moves is immaterial.
	for _, port := range claimed {
		delete(m.former, port)
	}
}

func (m *Manager) setIngressMapping(res resolvedACs, snaps []acSnapshot, target *deviceTarget, success bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mapping = res.mapping
	m.bindings = nil
	programmed := res.programmed
	unclaimed := m.mergeLinkChangesLocked(res, snaps, target)
	m.ingressIncomplete = !success || unclaimed
	if !success && target == nil {
		m.recordMovesLocked(programmed)
		return
	}
	m.mergeFormerLocked(res)
	m.former = res.former
	if target == nil || m.programmed == nil {
		m.programmed = programmed
	} else {
		// A watcher can rename an unrelated AC during the repair. Never
		// put its old name back from the snapshot.
		for key, idx := range programmed {
			if idx == target.index || m.programmed[key] == target.index {
				m.programmed[key] = idx
			}
		}
	}
}

// An index resolved by name during deletion may already belong to a
// replacement. Keep that tenant binding for CheckDevice. A copied index
// or an explicit global permit cannot establish the replacement's identity.
func (m *Manager) retiredACLocked(key runtimeACKey, old uint32, res resolvedACs, target *deviceTarget) bool {
	idx := res.programmed[key]
	left := m.releasedInWrite[idx]
	if !left.deleted {
		return false
	}
	// Confirmation after resolution covers even the first write of an AC.
	if key.vrf == GlobalVRFName || left.revision == m.ingressRevision {
		return true
	}
	if idx != old || m.programmed[key] != 0 {
		return false
	}
	return res.renamed[key] || target != nil && target.index != idx
}

// A watcher may have deleted or renamed ports while the map was being
// written. Discard obsolete names so a new AC cannot inherit their
// ifindexes, and keep the new names on ports still in the map. It reports
// whether the map is wrong for the names as they are now: an AC went with its
// former port after its name had resolved to another one, whose entry no AC
// may claim now, or to a port the map does not have in its VRF. The AC's name
// can be another AC's new one (two ports swapped names).
func (m *Manager) mergeLinkChangesLocked(res resolvedACs, snaps []acSnapshot, target *deviceTarget) (unclaimed bool) {
	programmed := res.programmed
	for _, s := range snaps {
		for ac := range s.runtime {
			key := runtimeACKey{s.name, ac}
			if _, current := m.runtimeACs[key]; !current {
				idx := programmed[key]
				unclaimed = unclaimed || idx != 0 && idx != s.programmed[ac]
				delete(programmed, key)
			}
		}
		v := m.byName[s.name]
		if v == nil {
			continue
		}
		// A chain of renames can reuse a name from the snapshot.
		// Follow only changed assignments, leaving vanished ACs out.
		for _, ac := range v.ACs {
			key := runtimeACKey{s.name, ac}
			if m.retiredACLocked(key, s.programmed[ac], res, target) {
				programmed[key] = 0
				continue
			}
			idx := m.programmed[key]
			if _, runtime := m.runtimeACs[key]; !runtime || idx == 0 || idx == s.programmed[ac] {
				continue
			}
			was := programmed[key]
			programmed[key] = idx
			port := bpf.IngressACKey{Ifindex: idx, VlanId: ac.VLAN}
			if id, mapped := m.mapping[port]; !mapped || id != s.id {
				// The map has the AC's port in another VRF, or not at all.
				unclaimed = true
				m.unclaimLocked(programmed, s.name, port)
				continue
			}
			unclaimed = unclaimed || was != 0 && was != idx && was != s.programmed[ac]
		}
	}
	return unclaimed
}

// unclaimLocked gives the ACs of other VRFs that resolved to the port the
// ifindex they had before. The port is owner's: they matched a name it had in
// between. The next run would keep them on it, and the owner's AC out of its
// own port, if the port has yet another name by then. It walks every AC, once
// for each AC that follows a rename into another VRF's entry. Caller holds
// m.mu.
func (m *Manager) unclaimLocked(programmed map[runtimeACKey]uint32, owner string, port bpf.IngressACKey) {
	for key, idx := range programmed {
		if idx != port.Ifindex || key.ac.VLAN != port.VlanId || key.vrf == owner {
			continue
		}
		if before, known := m.programmed[key]; known {
			programmed[key] = before
		} else {
			// Being added: the next run fails if its interface is not there.
			delete(programmed, key)
		}
	}
}

// dropGoneACs removes the ACs that went with their interface and reports
// whether it removed any; the caller saves. An AC that changed since the
// snapshot (removed, or marked to stay) is left alone.
func (m *Manager) dropGoneACs(gone []runtimeACKey) (dropped bool) {
	m.mu.Lock()
	for _, key := range gone {
		v, ok := m.byName[key.vrf]
		if !ok || !slices.Contains(v.RemoveWithInterface, key.ac) {
			continue
		}
		m.bindings = nil
		v.ACs = slices.DeleteFunc(v.ACs, func(a AC) bool { return a == key.ac })
		v.RemoveWithInterface = slices.DeleteFunc(v.RemoveWithInterface, func(a AC) bool { return a == key.ac })
		delete(m.runtimeACs, key)
		m.goneMu.Lock()
		delete(m.goneACs, key)
		delete(m.renamedACs, key)
		m.goneMu.Unlock()
		m.dirty = true
		dropped = true
		m.logger.Info("Removed AC whose interface is gone",
			zap.String("vrf", key.vrf), zap.String("interface", key.ac.Interface), zap.Uint16("vlan", key.ac.VLAN))
	}
	m.mu.Unlock()
	return dropped
}

// noteGone records whether an AC's interface is gone and reports
// whether that is news, so Reconcile warns once per disappearance.
func (m *Manager) noteGone(key runtimeACKey, gone bool) bool {
	m.goneMu.Lock()
	defer m.goneMu.Unlock()
	_, known := m.goneACs[key]
	if gone {
		m.goneACs[key] = struct{}{}
	} else {
		delete(m.goneACs, key)
	}
	return gone && !known
}

// CacheResolved lets a reconcile reuse the ifindex the previous one found
// for an AC's interface, once confirm says that ifindex is named so now
// (IfindexNamed in production). Without it every reconcile asks the
// resolver for every AC.
func (m *Manager) CacheResolved(confirm func(ifindex uint32, name string) bool) {
	m.resolvedMu.Lock()
	defer m.resolvedMu.Unlock()
	m.confirm = confirm
}

// lastResolved is the previous reconcile's mapping and the check, nil
// without CacheResolved.
func (m *Manager) lastResolved() (map[string]uint32, func(uint32, string) bool) {
	m.resolvedMu.Lock()
	defer m.resolvedMu.Unlock()
	return m.resolved, m.confirm
}

func (m *Manager) setResolved(next map[string]uint32) {
	m.resolvedMu.Lock()
	defer m.resolvedMu.Unlock()
	if m.confirm != nil {
		m.resolved = next
	}
}

// acResolver resolves the ACs of one reconcile: a name the previous one
// mapped keeps its ifindex when confirm says the interface is still named
// so, which costs no rtnl_lock; any other name goes to resolve. Names are
// unique in a namespace, so a confirmed ifindex is what resolve would
// return now.
type acResolver struct {
	target  *deviceTarget
	resolve func(string) (uint32, error)
	prev    map[string]uint32
	confirm func(uint32, string) bool
	next    map[string]uint32
}

func (r *acResolver) ifindex(name string) (uint32, error) {
	if idx, ok := r.prev[name]; ok && r.confirm != nil && r.confirm(idx, name) {
		r.next[name] = idx
		return idx, nil
	}
	idx, err := r.resolve(name)
	if err == nil {
		r.next[name] = idx
	}
	return idx, err
}

// ResolveByName is the production interface-name resolver: it resolves primary
// names without rtnl_lock via sysfs + SIOCGIFNAME (ResolveIfindexByName) and
// falls back to an RTM_GETLINK request for altnames or unmounted sysfs.
func ResolveByName(name string) (uint32, error) {
	if idx, ok := ResolveIfindexByName(name); ok {
		return idx, nil
	}
	l, err := netlink.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return 0, fmt.Errorf("%w: %s", ErrInterfaceGone, name)
	}
	if err != nil {
		return 0, err
	}
	return uint32(l.Attrs().Index), nil
}

// ErrInterfaceGone: no interface has the name (ResolveByName). Other resolve
// failures say nothing about whether the interface exists.
var ErrInterfaceGone = errors.New("no such interface")
