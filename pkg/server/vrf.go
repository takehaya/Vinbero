package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// SidLister is the map surface the VRF delete reference checks read: the
// SID table, the plugin decap grants and the headend maps.
// *bpf.MapOperations satisfies it; tests use a fake.
type SidLister interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
	GetSidAux(index uint32) (*bpf.SidAuxEntry, error)
	// EndtVRFGrantReferences reports whether a plugin-dispatched End.DT* grant
	// points at this VRF's device ifindex. A plugin handoff keeps its decap
	// VRF in a host-owned grant map rather than in l3vrf aux, so the aux scan
	// above cannot see it.
	EndtVRFGrantReferences(vrfIfindex uint32) (uint32, bool, error)
	// HeadendVRFInUse reports whether a headend entry or owner record of
	// either family is stored under a vrf_id, stopping at the first.
	HeadendVRFInUse(vrfID uint32) (bool, error)
	// HeadendVRFRefs counts them by owner.
	HeadendVRFRefs(vrfID uint32) (bpf.HeadendVRFRefs, error)
	// PurgeHeadendVRFs removes every entry and owner record of the vrf_ids
	// keep refuses.
	PurgeHeadendVRFs(keep func(vrfID uint32) bool) (map[uint32]int, error)
}

// BindingGetter reports whether a vrf-bgp binding references a VRF name, so
// VrfDelete can refuse while the BGP facet is still attached and the bridge
// attach can gate its EVPN enable on the binding's export RTs.
// *vrfbgp.Manager satisfies it; tests use a fake.
type BindingGetter interface {
	Get(vrfName string) (vrfbgp.Binding, bool)
}

// FdbRegistrar is the FDB-watcher surface the bridge facet lifecycle drives:
// an attached bridge's MAC learning feeds fdb_map (and EVPN RT2 when auto-
// advertise is on), and a detached bridge domain's learned MACs leave it
// (ForgetBridgeDomain). *netlinkwatch.FDBWatcher satisfies it; tests use a
// fake.
type FdbRegistrar interface {
	RegisterBridge(ifindex int, bdID uint16)
	UnregisterBridge(ifindex int)
	ForgetBridgeDomain(bdID uint16, onPort func(oif uint32) bool) error
}

// VrfServer is the Connect RPC handler for VrfService: the single VRF
// surface. It drives every facet of the VRF object — the kernel device
// (VrfCreate/VrfDelete via vrf.DeviceOps), the L2 bridge domain
// (VrfBridgeAttach/VrfBridgeDetach via vrf.BridgeOps + FdbRegistrar + the
// EVPN coordinator; *netresource.ResourceManager satisfies both ops
// interfaces) and the ingress membership + default-deny policy (VrfAc*/
// VrfSetPolicy via vrf.Programmer, which *bpf.MapOperations satisfies). Every
// dependency is an interface (plus the resolve func) so the handlers can be
// tested without netlink or a live BPF map.
// IRBNeighborSyncer synchronizes or clears kernel SVI permanent neighbors
// managed by the BGP EVPN applier when IRB facets attach, change mode, or detach.
// *apply.Applier satisfies it.
type IRBNeighborSyncer interface {
	SyncIRBNeighborsForBD(bdID uint16)
	ClearIRBNeighborsForBD(bdID uint16, sviIfindex int)
}

type VrfServer struct {
	mgr      *vrf.Manager
	prog     vrf.Programmer
	resolve  func(string) (uint32, error)
	dev      vrf.DeviceOps
	sids     SidLister
	bindings BindingGetter
	bridges  vrf.BridgeOps
	irbs     vrf.IRBOps
	fdb      FdbRegistrar
	neigh    NeighRegistrar
	irbNeigh IRBNeighborSyncer
	evpn     *EvpnCoordinator // nil unless EVPN auto-advertise is on
	// exporter is the L3VPN auto-advertise hook (nil when off): a create
	// that adopts a bound VRF's device under a new ifindex hands it the
	// binding again, so the SIDs it advertises decap into that device.
	exporter VrfExporter
	// evpnReplay asks for a replay of the EVPN loc-rib through the applier
	// and returns without waiting for it (the server wires the loc-rib
	// replayer, which runs it off the RPC and outside mu and retries it);
	// nil when BGP is off. VrfBridgeAttach asks for it when the VRF's
	// binding imports EVPN RTs, and so does an IRB attach with ARP/ND
	// suppression: the just-attached facet completes the import surface, so
	// routes dropped fail-closed before the attach are rescued shortly after
	// the RPC returns.
	evpnReplay func()
	// requestReplay asks the server's loc-rib replayer for a replay of
	// families, which runs off the RPC and retries a replay that could not
	// read the rib (vpnReplayer); nil when BGP is off. VrfBridgeDetach asks
	// for EVPN, so the routes installed into the detached bd are removed.
	requestReplay func([]bgp.Family)
	// links reads the host's interfaces for the member check
	// (vrf.Manager.MembersWithoutAC); l2Ports lists the ports that carry
	// an L2 headend circuit, which a create refuses to enslave into a
	// closed VRF (nil checks nothing); logger receives the warnings.
	// Defaults: the kernel, nil and a no-op logger (SetLogger,
	// SetL2CircuitPorts).
	links func() (vrf.Links, error)
	// members reads the ports of one VRF device and their VLAN parents
	// (vrf.SnapshotMembers), for the member check after a VLAN AC removal.
	members func(vrfIfindex uint32) (vrf.Links, error)
	// linkByName reads one interface by name (vrf.SnapshotLink): a closed
	// VRF's device before the member check after an AC removal, and the
	// port of an untagged AC without an attachment tracker.
	linkByName func(name string) (vrf.Links, error)
	// linkByIndex reads one interface by ifindex (vrf.SnapshotLinkByIndex),
	// for checking an untagged AC port (including a renamed one) without
	// dumping every port of the VRF.
	linkByIndex func(ifindex uint32) (vrf.Links, error)
	// attached reports whether name may have Vinbero's XDP data plane attached,
	// along with its tracked ifindex (0 if unknown, e.g. after a reconcile
	// failure). Nil skips the pre-check.
	attached func(name string) (uint32, bool)
	l2Ports  func() ([]uint32, error)
	// bridgeMembers is told the ports just made members of a bridge, to
	// warn about the setups the data plane cannot serve
	// (vinbero.L2Circuits.CheckBridgeMembers); nil checks nothing.
	bridgeMembers func(bridge string, members []string)
	// dropped lists the members dropped from the records
	// (netresource.ResourceManager.DroppedMembers), for the answers of
	// VrfCreate, VrfBridgeAttach and VrfShow; nil lists none.
	dropped func() []netresource.DroppedMember
	logger  *zap.Logger
	// mu serializes the mutation handlers' mutate+reconcile(+rollback)
	// sequence and the device / bridge create+delete flows. SetIngressVrf /
	// SetIngressPolicy replace the maps with a snapshot-then-rollback strategy
	// (not a kernel-atomic swap), so two concurrent reconciles could interleave
	// and one rollback could clobber the other's write; the delete flows'
	// check-then-act likewise must not interleave with an AC add or a bridge
	// attach.
	//
	// The mutex is SHARED with VrfBgpServer (server.go wires the same one into
	// both): the cross-facet flows (VrfDelete refuses while a binding exists;
	// commitBinding / VrfBgpUnbind read the bridge facet to drive the EVPN
	// coordinator while attach/detach mutate it) are check-then-act across the
	// two managers, so serializing only within each server would leave a
	// window where the check and the act see different states.
	mu *sync.Mutex
	// grantLease closes the last window between a plugin's decap-grant install
	// and this VRF delete. VrfDelete holds it across the grant-reference check
	// and the device teardown; the plugin's local-SID install holds the same
	// lock across its VRF resolve and grant write. With it, a grant can never
	// be written for an ifindex a delete is freeing: the delete either sees the
	// grant and refuses, or the install's resolve fails because the device is
	// gone. It is the cplane manager's lock, shared here; nil when control-
	// plane plugins are disabled -- no install can race the delete then, and
	// the reference check below still refuses while a grant in this run's map
	// is live (the grant map is not pinned). It is a leaf lock, always
	// taken under s.mu and releasing nothing else, so it cannot deadlock with
	// applyMu (which the delete never takes).
	grantLease *sync.Mutex
	// savePolicy keeps the policy VrfSetPolicy sets in the state file; nil
	// saves nothing (SetPolicyStore).
	savePolicy func(vrf.Policy) error
}

// SetReplayRequest installs what asks the loc-rib replayer for a replay; it
// must not block.
func (s *VrfServer) SetReplayRequest(request func([]bgp.Family)) {
	s.requestReplay = request
}

// SetExporter installs the L3VPN auto-advertise hook; nil leaves it off.
func (s *VrfServer) SetExporter(exp VrfExporter) {
	s.exporter = exp
}

// SetPolicyStore installs what saves the policy VrfSetPolicy sets. It writes
// the state file, fails changing nothing when it cannot, and saves nothing
// when the config owns the policy.
func (s *VrfServer) SetPolicyStore(save func(vrf.Policy) error) {
	s.savePolicy = save
}

// NewVrfServer wires the handler. mu is the mutation mutex, shared with
// VrfBgpServer so cross-facet invariants hold (see the field comment); nil
// allocates a private one (tests without a VrfBgpServer).
func NewVrfServer(mgr *vrf.Manager, prog vrf.Programmer, dev vrf.DeviceOps, sids SidLister, bindings BindingGetter, bridges vrf.BridgeOps, fdb FdbRegistrar, evpn *EvpnCoordinator, evpnReplay func(), mu *sync.Mutex, grantLease *sync.Mutex) *VrfServer {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	var irbs vrf.IRBOps
	if ops, ok := bridges.(vrf.IRBOps); ok {
		irbs = ops
	}
	return &VrfServer{mgr: mgr, prog: prog, resolve: vrf.ResolveByName, dev: dev, sids: sids, bindings: bindings, bridges: bridges, irbs: irbs, fdb: fdb, evpn: evpn, evpnReplay: evpnReplay, mu: mu, grantLease: grantLease,
		links: vrf.SnapshotLinks, members: vrf.SnapshotMembers, linkByName: vrf.SnapshotLink, linkByIndex: vrf.SnapshotLinkByIndex, logger: zap.NewNop()}
}

// SetIRBOps installs the kernel mechanics surface for Symmetric EVPN IRB.
func (s *VrfServer) SetIRBOps(ops vrf.IRBOps) {
	s.irbs = ops
}

// SetNeighWatcher installs the SVI neighbor watcher driven by IRB attach/detach.
func (s *VrfServer) SetNeighWatcher(n NeighRegistrar) {
	s.neigh = n
}

// SetIRBNeighborSyncer installs the applier hook that populates or clears SVI
// NUD_PERMANENT | NTF_EXT_LEARNED neighbors when IRB facets change.
func (s *VrfServer) SetIRBNeighborSyncer(n IRBNeighborSyncer) {
	s.irbNeigh = n
}

// SetDeviceAttached installs the in-memory data-plane attachment check
// (Vinbero.AttachedIfindex) so VrfAcRemove can skip netlink queries for
// confirmed-detached interfaces and look up attached (including renamed)
// interfaces by ifindex.
func (s *VrfServer) SetDeviceAttached(fn func(name string) (uint32, bool)) {
	s.attached = fn
}

// SetBridgeMemberCheck installs the check that VrfBridgeAttach and
// VrfBridgeMemberAdd run on the members they enslave.
func (s *VrfServer) SetBridgeMemberCheck(fn func(bridge string, members []string)) {
	s.bridgeMembers = fn
}

// SetDroppedMembers installs the lister of the members dropped from the
// records.
func (s *VrfServer) SetDroppedMembers(fn func() []netresource.DroppedMember) {
	s.dropped = fn
}

// SetL2CircuitPorts installs the lister of the ports that carry an L2
// headend circuit.
func (s *VrfServer) SetL2CircuitPorts(fn func() ([]uint32, error)) {
	s.l2Ports = fn
}

// SetLogger sets where the server's warnings go.
func (s *VrfServer) SetLogger(lg *zap.Logger) {
	if lg != nil {
		s.logger = lg
	}
}

// reconcile runs under mu, so it only records the removal of ACs gone with
// their interface (ReconcileLater) and leaves its write to a save after it:
// the AC RPCs' own save on success, whose write holds the removal, and
// TrySave on the paths without one (a rollback, the policy RPC).
func (s *VrfServer) reconcile() error {
	_, err := s.mgr.ReconcileLater(s.resolve, s.prog)
	return err
}

// notSaved is the error of a change that is in effect, in memory and in the
// data plane, but not in the state file. The change is not rolled back, the
// same as a device attach or a VRF device whose record could not be written:
// repeating the call is idempotent and saves again, and any later successful
// save writes the whole state.
func notSaved(done string, err error) error {
	return fmt.Errorf("%s, but the state file was not written (repeat the call to save it): %w", done, err)
}

// reconcileOrRollback programs the data plane after an in-memory mutation. On
// failure it invokes undo to revert the mutation and re-reconciles so the data
// plane converges to the reverted state, then returns the original error. This
// keeps the RPC atomic: a failed reconcile (an unresolvable AC interface, a
// transient map-write error) must not leave the in-memory state ahead of the
// data plane — in particular a bad AC left behind would fail every later
// reconcile too.
//
// undo returns an error so a rollback that itself fails (e.g. re-adding an AC
// that a concurrent bind now claims for another VRF) is surfaced rather than
// swallowed: when it does, the in-memory state could not be restored, so both
// errors are reported and the compensating re-reconcile is skipped. When undo
// succeeds the re-reconcile is best-effort; the original error is surfaced.
func (s *VrfServer) reconcileOrRollback(undo func() error) error {
	if err := s.reconcile(); err != nil {
		if uerr := undo(); uerr != nil {
			return fmt.Errorf("%w; rollback failed (in-memory state may diverge from the data plane): %v", err, uerr)
		}
		// undo restored the prior in-memory state; re-reconcile to converge the
		// data plane onto it. If that also fails the in-memory and data-plane
		// state can still diverge, so surface it alongside the original error
		// rather than swallowing it.
		rerr := s.reconcile()
		// No save of the RPC follows a rollback: write a removal of ACs
		// gone with their interface the re-reconcile made.
		s.mgr.TrySave()
		if rerr != nil {
			return fmt.Errorf("%w; data plane could not be reverted after rollback (state may diverge): %v", err, rerr)
		}
		return err
	}
	return nil
}

// VrfCreate creates (or adopts) the kernel VRF device for each requested VRF
// and allocates its vrf_id, so a device-created VRF is a full first-class
// object from the start. The request is the kernel facet only: acs and vrf_id
// are server-owned and must be unset. No ingress reconcile is needed (no AC
// changed), but a VRF that had ACs before its device may now need the
// l3mdev rule, so the keeper is told. A bound VRF's binding goes to
// auto-advertise again, which moves it onto a device found under a new
// ifindex (followDeviceLocked).
func (s *VrfServer) VrfCreate(
	_ context.Context,
	req *connect.Request[v1.VrfCreateRequest],
) (*connect.Response[v1.VrfCreateResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := &v1.VrfCreateResponse{
		Created: make([]*v1.Vrf, 0),
		Errors:  make([]*v1.OperationError, 0),
	}
	var done []string
	for _, in := range req.Msg.Vrfs {
		created, opErr := s.createOne(in)
		if created != nil {
			done = append(done, created.Name)
		}
		if opErr != nil {
			resp.Errors = append(resp.Errors, opErr)
		}
	}
	// Read once all are done: a later item can take a port from the VRF of
	// an earlier one.
	dropped := s.droppedMembers()
	for _, name := range done {
		if v, ok := s.mgr.Get(name); ok {
			resp.Created = append(resp.Created, withDropped(v, dropped))
		}
	}
	// Also after an error: a device can be in place with its record unsaved.
	if len(req.Msg.Vrfs) > 0 {
		s.mgr.KeepL3mdevRule()
	}
	return connect.NewResponse(resp), nil
}

// createOne validates and creates one kernel VRF device, returning the
// resulting VRF (both server-assigned ids filled). A VRF that was created but
// not saved is returned together with the error. Caller holds s.mu.
func (s *VrfServer) createOne(in *v1.Vrf) (*vrf.VRF, *v1.OperationError) {
	fail := func(reason string) (*vrf.VRF, *v1.OperationError) {
		return nil, &v1.OperationError{TriggerPrefix: in.GetName(), Reason: reason}
	}
	// acs / bridge / vrf_id / ifindex are managed elsewhere or server-owned; a
	// request carrying them is a caller mixing up the facets (or replaying a
	// VrfShow result), so reject rather than silently ignore.
	if len(in.GetAcs()) > 0 {
		return fail("acs are managed via VrfAcAdd, not VrfCreate")
	}
	if in.GetBridge() != nil {
		return fail("the bridge facet is managed via VrfBridgeAttach, not VrfCreate")
	}
	if in.GetIrb() != nil {
		return fail("the irb facet is managed via VrfIrbAttach, not VrfCreate")
	}
	if in.GetVrfId() != 0 || in.GetIfindex() != 0 {
		return fail("vrf_id and ifindex are server-assigned and must be unset")
	}
	if err := s.refuseL2CircuitMembers(in); err != nil {
		return fail(err.Error())
	}
	var prevIfindex uint32
	if prev, ok := s.mgr.Get(in.GetName()); ok && prev.Device != nil {
		prevIfindex = prev.Device.Ifindex
	}
	created, err := s.mgr.CreateDevice(in.GetName(), vrf.Device{
		TableID:              in.GetTableId(),
		Members:              in.GetMembers(),
		EnableL3mdevRule:     in.EnableL3MdevRule != nil && *in.EnableL3MdevRule,
		L3mdevRuleOptOut:     in.EnableL3MdevRule != nil && !*in.EnableL3MdevRule,
		NoUnreachableDefault: in.GetNoUnreachableDefault(),
	}, s.dev)
	if err != nil && created.Device == nil {
		return fail(err.Error())
	}
	// Also when only the device's record was not written (the device is in
	// place and holds its ports): the VRF's id is then recorded with the
	// store, so the next write that succeeds has it.
	if serr := s.mgr.Save(); err == nil {
		err = serr
	}
	var reasons []string
	if err != nil {
		reasons = append(reasons, notSaved("created", err).Error())
	}
	if created.Device != nil {
		if ferr := s.followDeviceLocked(in.GetName(), prevIfindex, created.Device.Ifindex); ferr != nil {
			reasons = append(reasons, ferr.Error())
		}
	}
	if len(reasons) > 0 {
		return &created, &v1.OperationError{TriggerPrefix: in.GetName(), Reason: strings.Join(reasons, "; ")}
	}
	return &created, nil
}

// followDeviceLocked keeps what Vinbero advertises and programs for a VRF
// on its device. A bound VRF's binding goes to the exporter again on every
// create: the exporter compares the binding and the device's ifindex with
// what it advertises and does nothing when they match, so a create repeated
// after a failed hand-over retries it; a refusal the create did not cause
// is logged, not returned (handOverBindingLocked). When the create
// adopted the device under another ifindex than the record had (the device
// was re-created outside Vinbero, or the VRF had no device facet), the
// exporter's
// End.DT4/DT6/DT46 SIDs were made with the old ifindex, and their decap
// would go to a missing device or to whichever device has that ifindex now:
// the exporter re-makes them and re-sends the VRF's routes once, as a
// re-bind does. The IRB facets that use the VRF as their L3 VRF are set up
// again on the new device (reapplyIRBsLocked), which also re-makes their
// IRB-only SIDs. SIDs and plugin decap grants made outside the exporter are
// not rewritten: a warning names the first of each left on the old
// ifindex. Caller holds s.mu.
func (s *VrfServer) followDeviceLocked(name string, prevIfindex, ifindex uint32) error {
	if ifindex == 0 {
		return nil
	}
	var errs []error
	if err := s.handOverBindingLocked(name, prevIfindex, ifindex); err != nil {
		errs = append(errs, err)
	}
	if ifindex == prevIfindex {
		return wrapCreated(errs)
	}
	if err := s.reapplyIRBsLocked(s.mgr.IRBReferencingL3VRF(name)); err != nil {
		errs = append(errs, err)
	}
	if prevIfindex != 0 {
		s.warnLeftOnIfindex(name, prevIfindex, ifindex)
	}
	return wrapCreated(errs)
}

// handOverBindingLocked hands the binding of VRF name, if it has one, to
// the exporter, if auto-advertise is on, for a create that found the device
// at ifindex and the record at prevIfindex. A refusal is returned when the
// create moved the device, or when it leaves the exporter advertising the
// VRF on another ifindex or no longer advertising it. Otherwise the create
// did not cause it (a binding restored at startup that could not be
// enabled, or one the exporter keeps advertising on this device), and it is
// logged. Caller holds s.mu.
func (s *VrfServer) handOverBindingLocked(name string, prevIfindex, ifindex uint32) error {
	if s.exporter == nil {
		return nil
	}
	b, bound := s.bindings.Get(name)
	if !bound {
		return nil
	}
	before := s.exporter.AdvertisedIfindex(name)
	err := s.exporter.AddVRF(b)
	if err == nil {
		return nil
	}
	if ifindex != prevIfindex || (before != 0 && s.exporter.AdvertisedIfindex(name) != ifindex) {
		return fmt.Errorf("auto advertise is not on the device's ifindex %d (repeat the create or vrf-bgp bind): %w", ifindex, err)
	}
	s.logger.Warn("auto-advertise refuses the binding of the VRF; bind it again once what it names is in place",
		zap.String("vrf", name), zap.Uint32("ifindex", ifindex), zap.Error(err))
	return nil
}

// wrapCreated is the error of a create whose device is in place but whose
// follow-up steps failed; nil for none.
func wrapCreated(errs []error) error {
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("created, but %w", errors.Join(errs...))
}

// reapplyIRBsLocked sets up again the IRB facets of the VRFs evis after a
// device they use was re-created outside Vinbero, as a repeated
// VrfIrbAttach does: ConfigureIRB gives the bridge its anycast MAC and
// addresses and enslaves it to the L3 VRF, a reconcile writes the IRB
// gateways, which carry the SVI's and the L3 VRF's ifindex, and the SVI
// neighbour watch and the EVPN IRB state follow (syncIRBAfterAttachLocked).
// Caller holds s.mu.
func (s *VrfServer) reapplyIRBsLocked(evis []string) error {
	var errs []error
	var synced []vrf.VRF
	for _, name := range evis {
		v, ok := s.mgr.Get(name)
		if !ok || v.Bridge == nil || v.IRB == nil {
			continue
		}
		if s.irbs != nil {
			irb := *v.IRB
			if err := s.irbs.ConfigureIRB(v.Bridge.Name, irb.L3VRF, irb.AnycastMAC, irb.AnycastIPv4, irb.AnycastIPv6, name, irb.Mode, irb.ArpNdSuppression); err != nil {
				errs = append(errs, fmt.Errorf("vrf %q: configure the IRB: %w", name, err))
			}
		}
		synced = append(synced, v)
	}
	if len(synced) == 0 {
		return nil
	}
	if err := s.reconcile(); err != nil {
		errs = append(errs, fmt.Errorf("program the IRB gateways: %w", err))
	}
	// The reconcile may have recorded the removal of ACs gone with their
	// interface; no save of the caller follows it.
	s.mgr.TrySave()
	for _, v := range synced {
		s.syncIRBAfterAttachLocked(v.Name, v, v.IRB)
	}
	if len(errs) > 0 {
		return fmt.Errorf("the IRB on the re-created device is not set up again (repeat vrf irb-attach): %w", errors.Join(errs...))
	}
	return nil
}

// warnLeftOnIfindex warns about a SID and a plugin decap grant that still
// reference prevIfindex, the ifindex VRF name's device had before it was
// re-created as ifindex. They are left as they are: the operator or the
// plugin made them and re-makes them.
func (s *VrfServer) warnLeftOnIfindex(name string, prevIfindex, ifindex uint32) {
	lg := s.logger.With(zap.String("vrf", name), zap.Uint32("old_ifindex", prevIfindex), zap.Uint32("ifindex", ifindex))
	if ref, err := findVrfReference(s.sids, prevIfindex); err != nil {
		lg.Warn("VRF device re-created: could not check the SIDs on its old ifindex", zap.Error(err))
	} else if ref != "" {
		lg.Warn("VRF device re-created: a SID still decaps into its old ifindex", zap.String("sid", ref))
	}
	if auxIdx, granted, err := s.sids.EndtVRFGrantReferences(prevIfindex); err != nil {
		lg.Warn("VRF device re-created: could not check the plugin decap grants on its old ifindex", zap.Error(err))
	} else if granted {
		lg.Warn("VRF device re-created: a plugin decap grant still points at its old ifindex", zap.Uint32("aux_index", auxIdx))
	}
}

// refuseL2CircuitMembers refuses a create that would put a port carrying an
// L2 headend circuit into a VRF whose table ends in the unreachable default:
// the circuit's encapsulations and BUM copies are looked up on the port, so
// they would go to that table and stop there. The ports checked are the
// requested members and, for an adopt, every port the kernel already has in
// the device; when the create closes a table that was open, also every port
// of every VRF device on that table, managed or not. The table counts as
// closed when the request asks for the routes or another managed VRF on the
// table has them.
func (s *VrfServer) refuseL2CircuitMembers(in *v1.Vrf) error {
	if s.l2Ports == nil || !s.mgr.TableClosedAfterCreate(in.GetTableId(), in.GetNoUnreachableDefault()) {
		return nil
	}
	ports, err := s.l2Ports()
	if err != nil {
		return fmt.Errorf("list the L2 headend circuits: %w", err)
	}
	if len(ports) == 0 {
		return nil
	}
	candidates := map[uint32]string{}
	for _, member := range in.GetMembers() {
		if ifindex, err := s.resolve(member); err == nil {
			candidates[ifindex] = member
		} // a missing member is reported by the create itself
	}
	links, err := s.links()
	if err != nil {
		return fmt.Errorf("list the ports of VRF %q: %w", in.GetName(), err)
	}
	closesTable := !s.mgr.TableClosed(in.GetTableId())
	for ifindex, l := range links {
		if !l.IsVrf {
			continue
		}
		sharesTable := closesTable && l.VrfTable == in.GetTableId()
		if l.Name != in.GetName() && !sharesTable {
			continue
		}
		for port, pl := range links {
			if pl.Master == ifindex {
				candidates[port] = pl.Name
			}
		}
	}
	for ifindex, name := range candidates {
		if slices.Contains(ports, ifindex) {
			return fmt.Errorf("port %q carries an L2 headend circuit: in VRF %q, whose table ends in the unreachable default, "+
				"its encapsulations and BUM copies would be dropped (delete the circuit first, or create the VRF with no_unreachable_default)",
				name, in.GetName())
		}
	}
	return nil
}

// VrfDelete removes whole VRF objects. It refuses while anything still
// references the VRF — an installed End.T/DT* SID on its device, remaining
// ingress ACs, or a vrf-bgp binding — so a delete can never silently strand a
// facet (refuse-to-guess; the operator tears the references down first).
func (s *VrfServer) VrfDelete(
	_ context.Context,
	req *connect.Request[v1.VrfDeleteRequest],
) (*connect.Response[v1.VrfDeleteResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	resp := &v1.VrfDeleteResponse{
		DeletedNames: make([]string, 0),
		Errors:       make([]*v1.OperationError, 0),
	}
	for _, name := range req.Msg.Names {
		deleted, opErr := s.deleteOne(name)
		if deleted {
			resp.DeletedNames = append(resp.DeletedNames, name)
		}
		if opErr != nil {
			resp.Errors = append(resp.Errors, opErr)
		}
	}
	return connect.NewResponse(resp), nil
}

// deleteOne deletes one VRF after the reference checks. Caller holds s.mu,
// shared with VrfBgpService and SidFunctionCreate so no binding or
// operator SID can appear between the checks and device teardown.
//
// deleted reports that the VRF is gone, also when the error says the state
// file was not written. Repeating the delete of such a VRF saves again.
func (s *VrfServer) deleteOne(name string) (deleted bool, opErr *v1.OperationError) {
	fail := func(reason string) (bool, *v1.OperationError) {
		return false, &v1.OperationError{TriggerPrefix: name, Reason: reason}
	}
	saved := func() (bool, *v1.OperationError) {
		if err := s.mgr.Save(); err != nil {
			return true, &v1.OperationError{TriggerPrefix: name, Reason: notSaved("deleted", err).Error()}
		}
		return true, nil
	}
	if name == "" {
		return fail("vrf name is required")
	}
	if name == vrf.GlobalVRFName {
		return fail("the reserved global VRF cannot be deleted")
	}
	v, ok := s.mgr.Get(name)
	if !ok {
		if s.mgr.UnsavedDelete(name) {
			return saved()
		}
		return fail("unknown VRF (a raw kernel device is not managed here; adopt it via VrfCreate first)")
	}
	if reason := s.deleteRefusalLocked(name, v); reason != "" {
		return fail(reason)
	}
	// A headend entry is keyed by the VRF's id, which is never given out
	// again: left behind it would have no name to be removed by. StartDelete
	// runs the check while no headend write (RPC or plugin) is between its
	// name lookup and its write, and from then on the lookup refuses this
	// VRF, so the check cannot miss an entry. Nothing below waits for a
	// headend writer.
	abort, err := s.mgr.StartDelete(name, func(id uint32) error { return s.checkHeadendRefs(name, id) })
	if err != nil {
		return fail(err.Error())
	}
	finished := false
	defer func() {
		if !finished {
			abort()
		}
	}()
	ifindexes, err := s.deleteIfindexesLocked(name, v)
	if err != nil {
		return fail(fmt.Sprintf("failed to check SID references: %v", err))
	}
	// Hold the grant lease across the grant-reference check and the device
	// teardown below. A plugin's decap-grant install takes the same lock across
	// its VRF resolve and grant write, so a grant cannot appear for this
	// ifindex between the check and the moment teardown makes the ifindex
	// unresolvable: the install either wrote the grant before this check (which
	// then refuses) or resolves after the device is gone (and fails). It is a
	// leaf held only here; nil when control-plane plugins are off, where no
	// install exists to race (the reference check below still guards any
	// grant in the map).
	if s.grantLease != nil {
		s.grantLease.Lock()
		defer s.grantLease.Unlock()
	}
	for _, ifindex := range ifindexes {
		if reason := s.sidReferenceRefusalLocked(ifindex); reason != "" {
			return fail(reason)
		}
	}
	if reason := s.tearDownVrfLocked(name, v); reason != "" {
		return fail(reason)
	}
	finished = true
	s.mgr.Delete(name)
	return saved()
}

// deleteRefusalLocked returns why the VRF v cannot be deleted while its
// ingress ACs, a vrf-bgp binding or a bridge still reference it, or "".
// Caller holds s.mu.
func (s *VrfServer) deleteRefusalLocked(name string, v vrf.VRF) string {
	if len(v.ACs) > 0 {
		return fmt.Sprintf("%d ingress AC(s) remain; remove them first (vrf ac-remove)", len(v.ACs))
	}
	if _, bound := s.bindings.Get(name); bound {
		return "a vrf-bgp binding references this VRF; unbind it first (vrf-bgp unbind)"
	}
	if v.Bridge != nil {
		return fmt.Sprintf("bridge %q is attached; detach it first (vrf bridge-detach)", v.Bridge.Name)
	}
	if v.IRB != nil {
		return "an IRB facet is attached; detach it first (vrf irb-detach)"
	}
	if refs := s.mgr.IRBReferencingL3VRF(name); len(refs) > 0 {
		return fmt.Sprintf("IRB facet(s) on VRF(s) %s reference this L3 VRF; detach them first (vrf irb-detach)", strings.Join(refs, ", "))
	}
	return ""
}

// deleteIfindexesLocked returns the ifindexes the SID reference check of a
// delete runs on. For a VRF with a device facet they are the recorded
// ifindex and the one the name resolves to now (deviceIfindexes): the two
// differ after the device was re-created outside Vinbero, and the delete
// goes by name. A deviceless VRF can still shadow a same-named raw kernel
// device that SIDs reference, so its name is resolved best-effort; nothing
// is deleted for it. Caller holds s.mu.
func (s *VrfServer) deleteIfindexesLocked(name string, v vrf.VRF) ([]uint32, error) {
	if v.Device != nil {
		return s.deviceIfindexes(name, v.Device.Ifindex)
	}
	if resolved, err := s.resolve(name); err == nil && resolved != 0 {
		return []uint32{resolved}, nil
	}
	return nil, nil
}

// deviceIfindexes returns the ifindex recorded for a device Vinbero manages
// and, when it differs, the ifindex its name resolves to now. A delete of
// the device goes by name, so it removes the second one; a reference check
// on the recorded one alone would pass for a SID made after the device was
// re-created outside Vinbero and leave that SID on a missing device. A
// lookup that fails other than with "no such interface" is returned: it
// cannot rule out the device the delete would remove.
func (s *VrfServer) deviceIfindexes(name string, recorded uint32) ([]uint32, error) {
	var out []uint32
	if recorded != 0 {
		out = append(out, recorded)
	}
	current, err := s.resolve(name)
	switch {
	case errors.Is(err, vrf.ErrInterfaceGone):
	case err != nil:
		return nil, fmt.Errorf("look up device %q: %w", name, err)
	case current != 0 && current != recorded:
		out = append(out, current)
	}
	return out, nil
}

// sidReferenceRefusalLocked returns why a VRF device at ifindex cannot be
// deleted while a SID or a plugin decap-VRF grant references it, or "". It
// checks nothing for ifindex 0. Caller holds s.mu and, when there is one,
// the grant lease.
func (s *VrfServer) sidReferenceRefusalLocked(ifindex uint32) string {
	if ifindex == 0 {
		return ""
	}
	ref, err := findVrfReference(s.sids, ifindex)
	if err != nil {
		return fmt.Sprintf("failed to check SID references: %v", err)
	}
	if ref != "" {
		return fmt.Sprintf("VRF is referenced by SID %s", ref)
	}
	// A plugin-dispatched End.DT* keeps its decap VRF in a host-owned grant
	// map, not in l3vrf aux, so the scan above cannot see it. Refuse the
	// delete while a grant still points at this device: dropping it would
	// dangle the grant, and a reused ifindex would send that plugin's decap
	// into another routing domain.
	auxIdx, granted, err := s.sids.EndtVRFGrantReferences(ifindex)
	if err != nil {
		return fmt.Sprintf("failed to check plugin decap-VRF grants: %v", err)
	}
	if granted {
		return fmt.Sprintf("VRF is referenced by a plugin decap-VRF grant (aux index %d); "+
			"the grant of a SID that was just changed in place is withdrawn about a second later, and retried if that fails, so retry if no SID uses this VRF", auxIdx)
	}
	return ""
}

// tearDownVrfLocked deletes the VRF's kernel device, if it has one, and
// then the headend owner records left in its id. It returns why it stopped,
// or "". Caller holds s.mu and, when there is one, the grant lease.
func (s *VrfServer) tearDownVrfLocked(name string, v vrf.VRF) string {
	// Device teardown before identity removal: a failed netlink delete leaves
	// the manager untouched, so the two states stay consistent and the delete
	// can simply be retried.
	if v.Device != nil {
		if err := s.dev.DeleteVrf(name); err != nil {
			return fmt.Sprintf("delete kernel device: %v", err)
		}
	}
	// What the check let through: owner records, left without an entry, of
	// owners no API removes them for. They go with the VRF.
	if _, err := s.sids.PurgeHeadendVRFs(func(id uint32) bool { return id != v.ID }); err != nil {
		return fmt.Sprintf("remove the headend records left in this VRF: %v", err)
	}
	return ""
}

// findVrfReference returns the prefix of an End.T/DT4/DT6/DT46/uT SID whose
// l3vrf aux references the given vrf_ifindex ("" = unreferenced). Deleting a
// VRF device under such a SID would blackhole its decap traffic (uT reads
// the same leading bytes through the l3vrf view).
func findVrfReference(sids SidLister, ifindex uint32) (string, error) {
	entries, err := sids.ListSidFunctions()
	if err != nil {
		return "", fmt.Errorf("list SID functions: %w", err)
	}
	for prefix, entry := range entries {
		switch v1.Srv6LocalAction(entry.Action) {
		case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
			// End.T(REP) is stored as END_REPLACE with the VRF in the aux
			// leading word; a plain End(REP) is zero there and matches no
			// real ifindex. END_X_REPLACE is excluded: its leading bytes
			// are a nexthop.
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE:
		default:
			continue
		}
		if entry.AuxIndex == 0 {
			continue
		}
		aux, err := sids.GetSidAux(uint32(entry.AuxIndex))
		if err != nil {
			// Fail closed: an unreadable aux might be the reference. Treating
			// it as "no reference" could delete a device an End.DT* SID still
			// delivers into (blackholing its decap traffic); surfacing the
			// error refuses the delete and leaves it retryable.
			return "", fmt.Errorf("read aux %d of SID %s: %w", entry.AuxIndex, prefix, err)
		}
		if bpf.SidAuxL3VrfData(aux) == ifindex {
			return prefix, nil
		}
	}
	return "", nil
}

// VrfBridgeAttach attaches the L2 bridge-domain facet: it creates (or adopts)
// the kernel bridge, records it on the VRF, and registers the bridge with the
// FDB watcher for MAC learning. When EVPN auto-advertise is on and the VRF's
// binding declares EVPN export RTs, the bridge domain is enabled (RT3 + FDB
// replay as RT2) — the facet attached here is the bd the coordinator
// resolves. The binding lookup is direct by VRF name.
func (s *VrfServer) VrfBridgeAttach(
	_ context.Context,
	req *connect.Request[v1.VrfBridgeAttachRequest],
) (*connect.Response[v1.VrfBridgeAttachResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vrfName := req.Msg.GetVrfName()
	br := req.Msg.GetBridge()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	if br.GetName() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("bridge.name is required"))
	}
	if br.GetIfindex() != 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("bridge.ifindex is server-assigned and must be unset"))
	}
	// Range-check before the uint16 cast: bd_id past 65535 would wrap and
	// scope the FDB to a different bridge domain than the caller asked for.
	if br.GetBdId() == 0 || br.GetBdId() > math.MaxUint16 {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("bridge.bd_id %d out of range (1..%d)", br.GetBdId(), math.MaxUint16))
	}
	bdID := uint16(br.GetBdId())
	var prevIfindex uint32
	if prev, ok := s.mgr.Get(vrfName); ok && prev.Bridge != nil {
		prevIfindex = prev.Bridge.Ifindex
	}
	attached, err := s.mgr.AttachBridge(vrfName, vrf.Bridge{
		Name:    br.GetName(),
		BdID:    bdID,
		Members: br.GetMembers(),
	}, s.bridges)
	if err != nil && attached.Bridge == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// From here on the facet is attached, also when only the bridge's
	// record was not written: the attach finishes and reports that.
	unsaved := err
	s.fdb.RegisterBridge(int(attached.Bridge.Ifindex), bdID)
	s.checkBridgeMembers(attached.Bridge.Name, attached.Bridge.Members)
	followErr := s.followBridgeLocked(vrfName, prevIfindex, attached)
	// EVPN facet side: enable only when the binding actually advertises EVPN
	// (export RTs present) -- an ungated enable could push RT3 with an empty
	// RT list; this aligns with commitBinding. The coordinator resolves the
	// just-attached facet by VRF name, so the facet IS this bridge.
	if s.evpn != nil {
		if b, bound := s.bindings.Get(vrfName); bound && len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
			s.evpn.EnableOrWarn(b)
		}
	}
	// Receive side: the attach completed the import surface (binding with
	// EVPN import RTs + facet), so ask for a replay of the loc-rib to rescue routes that
	// were dropped fail-closed while the facet was missing. The import-RT
	// gate is deliberately separate from the export-RT gate above: a
	// receive-only PE imports without advertising.
	if s.evpnReplay != nil {
		if b, bound := s.bindings.Get(vrfName); bound && len(importRTsForFamily(b, bgp.FamilyEVPN)) > 0 {
			s.evpnReplay()
		}
	}
	if err := s.mgr.Save(); unsaved == nil {
		unsaved = err
	}
	if unsaved != nil {
		err := notSaved("bridge attached", unsaved)
		if followErr != nil {
			err = fmt.Errorf("%w; and %w", err, followErr)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if followErr != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("bridge attached, but %w", followErr))
	}
	return connect.NewResponse(&v1.VrfBridgeAttachResponse{Vrf: withDropped(attached, s.droppedMembers())}), nil
}

// checkBridgeMembers runs the bridge member check, if one is installed.
func (s *VrfServer) checkBridgeMembers(bridge string, members []string) {
	if s.bridgeMembers != nil {
		s.bridgeMembers(bridge, members)
	}
}

// followBridgeLocked moves what follows the bridge by ifindex when a
// re-attach adopted the bridge under another ifindex than the facet had
// (it was re-created outside Vinbero): the FDB watcher and the IRB's SVI
// neighbour watch let go of the old ifindex, which the kernel may give to
// another device, and an IRB facet is set up again on the new bridge
// (reapplyIRBsLocked). Caller holds s.mu.
func (s *VrfServer) followBridgeLocked(vrfName string, prevIfindex uint32, attached vrf.VRF) error {
	if prevIfindex == 0 || attached.Bridge == nil || attached.Bridge.Ifindex == prevIfindex {
		return nil
	}
	// The kernel may have given the old ifindex to another managed bridge
	// already: its FDB watch, and its SVI watch if it has an IRB, are its
	// own.
	inUse, irbInUse := s.bridgeIfindexInUseLocked(vrfName, prevIfindex)
	if !inUse {
		s.fdb.UnregisterBridge(int(prevIfindex))
	}
	if attached.IRB != nil && s.neigh != nil && !irbInUse {
		s.neigh.UnregisterSVI(int(prevIfindex))
	}
	if attached.IRB == nil {
		return nil
	}
	return s.reapplyIRBsLocked([]string{vrfName})
}

// bridgeIfindexInUseLocked reports whether the bridge facet of a VRF other
// than vrfName has ifindex, and whether that VRF has an IRB facet. It walks
// the VRFs once, on a bridge re-attach. Caller holds s.mu.
func (s *VrfServer) bridgeIfindexInUseLocked(vrfName string, ifindex uint32) (inUse, withIRB bool) {
	for _, v := range s.mgr.List() {
		if v.Name != vrfName && v.Bridge != nil && v.Bridge.Ifindex == ifindex {
			return true, v.IRB != nil
		}
	}
	return false, false
}

// VrfBridgeDetach removes the L2 facet: it deletes the kernel bridge (refusing
// while a SID other than the exporter's own lifecycle SIDs references it, or
// while a port added at runtime is still enslaved to it),
// unregisters the FDB watcher, disables EVPN auto-advertise for the bd,
// removes the MACs learned on the bridge's ports from fdb_map, clears the
// facet, and asks for a replay of the EVPN loc-rib so the received routes
// installed into the bd are removed. Nothing else would remove those MACs
// once the bridge is unwatched, so a bridge attached later with the same
// bd_id would forward them to the old ports. When their removal fails, the
// detach completes and its error says so. Ordering keeps a failed device delete fully retryable —
// the watcher stays registered and EVPN stays enabled until the delete
// actually succeeded (the old bridge path unregistered the watcher first and
// left the bridge unwatched on failure).
func (s *VrfServer) VrfBridgeDetach(
	_ context.Context,
	req *connect.Request[v1.VrfBridgeDetachRequest],
) (*connect.Response[v1.VrfBridgeDetachResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vrfName := req.Msg.GetVrfName()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	v, ok := s.mgr.Get(vrfName)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("unknown VRF %q", vrfName))
	}
	if v.Bridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("vrf %q carries no bridge facet", vrfName))
	}
	if v.IRB != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("vrf %q has an IRB facet attached; detach it first (vrf irb-detach)", vrfName))
	}
	// The exporter's own End.DT2U/DT2M lifecycle SIDs are released by the
	// Disable below, so they must not block the detach.
	var selfSIDs []string
	if s.evpn != nil {
		selfSIDs = s.evpn.SIDsForBD(v.Bridge.BdID)
	}
	// The delete below goes by name: check the bridge the name holds now
	// too, which is another one when it was re-created outside Vinbero.
	ifindexes, err := s.deviceIfindexes(v.Bridge.Name, v.Bridge.Ifindex)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("failed to check SID references: %w", err))
	}
	for _, ifindex := range ifindexes {
		ref, err := findBridgeReference(s.sids, ifindex, selfSIDs)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("failed to check SID references: %w", err))
		}
		if ref != "" {
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("bridge is referenced by SID %s", ref))
		}
	}
	if err := s.refuseRuntimeMembers(v.Bridge.Name); err != nil {
		return nil, err
	}
	ports := s.bridgePorts(ifindexes)
	err = s.bridges.DeleteBridge(v.Bridge.Name)
	// The delete drops the bridge from the members of the VRF devices that
	// listed it, also when its record could not be saved.
	s.mgr.SyncMembers(s.bridges)
	if err != nil {
		// A bridge an IRB still names cannot be deleted; the error says which
		// detach frees it, so it is a precondition, not an internal failure.
		code := connect.CodeInternal
		if errors.Is(err, netresource.ErrIRBInUse) {
			code = connect.CodeFailedPrecondition
		}
		return nil, connect.NewError(code, fmt.Errorf("delete bridge: %w", err))
	}
	for _, ifindex := range ifindexes {
		s.fdb.UnregisterBridge(int(ifindex))
	}
	if s.evpn != nil {
		s.evpn.Disable(v.Bridge.BdID)
	}
	forgetErr := s.fdb.ForgetBridgeDomain(v.Bridge.BdID, ports)
	s.mgr.RemoveBridge(vrfName)
	// Receive side: the routes installed into the bridge domain resolved
	// through this facet. The import filter is unchanged, so nothing else
	// re-evaluates them; the replay finds them without this bridge domain
	// and removes their FDB entries, unicast and flood peers and aliasing
	// groups, which the operator's flushes leave alone.
	if s.requestReplay != nil {
		if b, bound := s.bindings.Get(vrfName); bound && len(importRTsForFamily(b, bgp.FamilyEVPN)) > 0 {
			s.requestReplay([]bgp.Family{bgp.FamilyEVPN})
		}
	}
	if forgetErr != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf(
			"bridge detached, but the MACs learned on its ports may stay in fdb_map; "+
				"vinbero fdb flush --yes --keep-static --bd-id %d removes them, and with them the bridge domain's other dynamic entries: %w",
			v.Bridge.BdID, forgetErr))
	}
	return connect.NewResponse(&v1.VrfBridgeDetachResponse{}), nil
}

// bridgePorts reports which interfaces were the ports of the bridge, under
// any of its ifindexes brs, just before its deletion: the bridge itself,
// whose own address the watcher syncs to fdb_map on it, its slaves, and the parent
// of a VLAN subinterface among them, the port XDP learns a frame of that
// subinterface on (with the MACs of any other circuit of the bridge domain
// on that parent: fdb_map does not tell the VLANs apart). A failed read of
// the interfaces, or an ifindex of the bridge that is not among them any
// more (the bridge was deleted, or re-created under another ifindex,
// outside Vinbero, or deleted by an earlier detach that could not save its
// record), gives nil, which the flush of the detach takes as every port of
// the bridge domain: the ports the gone bridge had cannot be told then,
// and leaving a MAC on a port that now serves another bridge domain is
// worse than learning a circuit's MAC again.
func (s *VrfServer) bridgePorts(brs []uint32) func(oif uint32) bool {
	links, err := s.links()
	if err != nil {
		s.logger.Warn("read the interfaces before a bridge detach; its flush covers every port of the bridge domain",
			zap.Uint32s("bridge_ifindexes", brs), zap.Error(err))
		return nil
	}
	ports := make(map[uint32]bool, len(brs))
	for _, br := range brs {
		if _, ok := links[br]; !ok {
			return nil
		}
		ports[br] = true
	}
	if len(ports) == 0 {
		return nil
	}
	for ifindex, l := range links {
		if l.Master == 0 || !slices.Contains(brs, l.Master) {
			continue
		}
		ports[ifindex] = true
		if l.VLANOf != 0 {
			ports[l.VLANOf] = true
		}
	}
	return func(oif uint32) bool { return ports[oif] }
}

// runtimeMemberLister reports the ports added to a bridge at runtime
// (VrfBridgeMemberAdd) that are still its ports. The resource manager
// implements it.
type runtimeMemberLister interface {
	EnslavedRuntimeMembers(bridge string) ([]string, error)
}

var _ runtimeMemberLister = (*netresource.ResourceManager)(nil)

// refuseRuntimeMembers refuses the detach of a bridge that still has ports
// added at runtime, a pod's veth among them: deleting the bridge would cut
// the pod off its bridge domain while its CNI attachment stays.
func (s *VrfServer) refuseRuntimeMembers(bridge string) error {
	lister, ok := s.bridges.(runtimeMemberLister)
	if !ok {
		return nil
	}
	members, err := lister.EnslavedRuntimeMembers(bridge)
	if err != nil {
		return connect.NewError(connect.CodeInternal, fmt.Errorf("failed to check the bridge's members: %w", err))
	}
	if len(members) > 0 {
		return connect.NewError(connect.CodeFailedPrecondition,
			fmt.Errorf("bridge %s still has ports added at runtime (%s); remove them first (the CNI DEL of their pods, or vrf bridge-member-remove)",
				bridge, strings.Join(members, ", ")))
	}
	return nil
}

// VrfBridgeMemberAdd enslaves one port to the VRF's attached bridge and
// records it, so a port added at runtime (a workload's veth) survives a
// restart like the members given at attach time. Nothing else changes: the
// FDB watcher follows the bridge, not its ports.
func (s *VrfServer) VrfBridgeMemberAdd(
	_ context.Context,
	req *connect.Request[v1.VrfBridgeMemberAddRequest],
) (*connect.Response[v1.VrfBridgeMemberAddResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.changeBridgeMember(req.Msg.GetVrfName(), req.Msg.GetInterfaceName(), true)
	if err != nil {
		return nil, err
	}
	if v.Bridge != nil {
		s.checkBridgeMembers(v.Bridge.Name, []string{req.Msg.GetInterfaceName()})
	}
	return connect.NewResponse(&v1.VrfBridgeMemberAddResponse{Vrf: vrfToProto(v)}), nil
}

// VrfBridgeMemberRemove releases one port from the VRF's attached bridge
// and forgets it. A port that is already gone succeeds, and so does one of
// a VRF without a bridge facet: no port is a member of a bridge that is not
// there, and a CNI DEL after a bridge detach or a failed ADD must finish. A
// port the config file declares is refused: the config would enslave it
// again on restart.
func (s *VrfServer) VrfBridgeMemberRemove(
	_ context.Context,
	req *connect.Request[v1.VrfBridgeMemberRemoveRequest],
) (*connect.Response[v1.VrfBridgeMemberRemoveResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.changeBridgeMember(req.Msg.GetVrfName(), req.Msg.GetInterfaceName(), false)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.VrfBridgeMemberRemoveResponse{Vrf: vrfToProto(v)}), nil
}

// changeBridgeMember validates a member request and applies it. Caller
// holds s.mu.
func (s *VrfServer) changeBridgeMember(vrfName, member string, add bool) (vrf.VRF, error) {
	if vrfName == "" {
		return vrf.VRF{}, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	if err := validateIfname(member); err != nil {
		return vrf.VRF{}, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("interface_name: %w", err))
	}
	v, ok := s.mgr.Get(vrfName)
	if !ok {
		return vrf.VRF{}, connect.NewError(connect.CodeNotFound, fmt.Errorf("unknown VRF %q", vrfName))
	}
	if v.Bridge == nil {
		if !add {
			return v, nil
		}
		return vrf.VRF{}, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("vrf %q carries no bridge facet", vrfName))
	}
	var err error
	if add {
		v, err = s.mgr.AddBridgeMember(vrfName, member, s.bridges)
	} else {
		v, err = s.mgr.RemoveBridgeMember(vrfName, member, s.bridges)
	}
	switch {
	case err == nil:
		return v, nil
	case errors.Is(err, netresource.ErrNoMember):
		return vrf.VRF{}, connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, vrf.ErrConfigMember):
		return vrf.VRF{}, connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, netresource.ErrPersist):
		return vrf.VRF{}, connect.NewError(connect.CodeInternal, err)
	default:
		return vrf.VRF{}, connect.NewError(connect.CodeFailedPrecondition, err)
	}
}

// findBridgeReference returns the prefix of an End.DT2/DT2M SID whose L2 aux
// references the given bridge ifindex ("" = unreferenced), skipping the
// exclude prefixes (the EVPN exporter's own lifecycle SIDs, which the detach
// itself releases). Fail closed on an unreadable aux, same as
// findVrfReference: deleting a bridge a SID still decaps into would blackhole
// its traffic.
func findBridgeReference(sids SidLister, ifindex uint32, exclude []string) (string, error) {
	entries, err := sids.ListSidFunctions()
	if err != nil {
		return "", fmt.Errorf("list SID functions: %w", err)
	}
	for prefix, entry := range entries {
		if slices.Contains(exclude, prefix) {
			continue
		}
		switch v1.Srv6LocalAction(entry.Action) {
		case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M:
		default:
			continue
		}
		if entry.AuxIndex == 0 {
			continue
		}
		aux, err := sids.GetSidAux(uint32(entry.AuxIndex))
		if err != nil {
			return "", fmt.Errorf("read aux %d of SID %s: %w", entry.AuxIndex, prefix, err)
		}
		if _, bridgeIfindex := bpf.SidAuxL2Data(aux); bridgeIfindex == ifindex {
			return prefix, nil
		}
	}
	return "", nil
}

// VrfAcAdd and VrfAcRemove make their change under mu, then wait for the
// state file to hold it after letting go of mu (vrf.Manager.SaveLater): the
// AC changes made meanwhile, one per pod under churn, share the next write
// and its fsyncs instead of queueing on mu for one each. The answer still
// comes only once the change is on disk. A failed write is reported with the
// change kept in memory and in the data plane, as before.
func (s *VrfServer) VrfAcAdd(
	_ context.Context,
	req *connect.Request[v1.VrfAcAddRequest],
) (*connect.Response[v1.VrfAcAddResponse], error) {
	s.mu.Lock()
	resp, saved, err := s.acAddLocked(req)
	s.mu.Unlock()
	if err != nil {
		if saved != nil {
			if serr := saved(); serr != nil {
				s.logger.Warn("VRF state not saved; the next successful save writes it, a restart before that loses the change", zap.Error(serr))
			}
		}
		return nil, err
	}
	if err := saved(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, notSaved("ac added", err))
	}
	return resp, nil
}

// acAddLocked is VrfAcAdd's change. The caller holds mu, and waits for
// saved after letting go of it, also with an error unless saved is nil.
func (s *VrfServer) acAddLocked(req *connect.Request[v1.VrfAcAddRequest]) (*connect.Response[v1.VrfAcAddResponse], func() error, error) {
	ac := req.Msg.GetAc()
	if ac.GetVlan() > 4095 {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("vlan %d out of range (0..4095)", ac.GetVlan()))
	}
	name := req.Msg.GetName()
	acVal := vrf.AC{Interface: ac.GetInterfaceName(), VLAN: uint16(ac.GetVlan())}
	_, existed := s.mgr.Get(name)
	added, err := s.mgr.AddAC(name, acVal)
	if errors.Is(err, vrf.ErrIDsExhausted) {
		return nil, nil, connect.NewError(connect.CodeResourceExhausted, err)
	}
	if err != nil {
		return nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	// Roll back only what this call changed: if the AC was already present
	// (added == false), a reconcile failure must not remove the pre-existing
	// AC, only put its mark back. A VRF this call created goes again; its id
	// stays retired.
	undo := s.remarkRuntimeAC(name, acVal, added, ac.GetRemoveWithInterface())
	if added {
		undo = func() error {
			s.mgr.RemoveAC(name, acVal)
			if !existed {
				s.dropCreatedVRF(name)
			}
			return nil
		}
	}
	if err := s.reconcileOrRollback(undo); err != nil {
		// Save the retired id, so a restart does not hand it out again.
		if serr := s.mgr.Save(); serr != nil {
			err = fmt.Errorf("%w; the state file was not written either: %v", err, serr)
		}
		return nil, nil, connect.NewError(connect.CodeInternal, err)
	}
	// The reconcile skips an AC of the config whose interface is gone, but a
	// request that names it must not be answered as if it were in effect.
	if !added && !s.mgr.IsRuntimeAC(name, acVal) && s.mgr.SkippedAC(name, acVal) {
		// The save holds a removal of ACs gone with their interface the
		// reconcile made.
		return nil, s.mgr.SaveLater(), connect.NewError(connect.CodeInternal,
			fmt.Errorf("vrf %q: the config declares the ac, but it is not in effect: %w: %s", name, vrf.ErrInterfaceGone, acVal.Interface))
	}
	if added {
		s.mgr.MarkRuntimeAC(name, acVal, ac.GetRemoveWithInterface())
	}
	saved := s.mgr.SaveLater()
	id, _ := s.mgr.IDForName(name)
	v, _ := s.mgr.ByID(id)
	return connect.NewResponse(&v1.VrfAcAddResponse{Vrf: vrfToProto(v)}), saved, nil
}

// remarkRuntimeAC gives a runtime AC that a repeated VrfAcAdd names the
// request's remove_with_interface before the reconcile, so the request
// decides whether that reconcile removes it when its interface is gone, and
// returns the undo that puts the old mark back. A new AC is marked after
// its first reconcile (it must resolve first); one of the config stays the
// config's.
func (s *VrfServer) remarkRuntimeAC(name string, ac vrf.AC, added, removeWithInterface bool) func() error {
	was := s.mgr.RemovesWithInterface(name, ac)
	if added || !s.mgr.IsRuntimeAC(name, ac) || was == removeWithInterface {
		return func() error { return nil }
	}
	s.mgr.MarkRuntimeAC(name, ac, removeWithInterface)
	return func() error {
		s.mgr.MarkRuntimeAC(name, ac, was)
		return nil
	}
}

// dropCreatedVRF removes a VRF the failed call created, unless a headend
// entry was written under its id in the meantime: the VRF then stays, so
// the entry keeps a name to be listed and removed by.
func (s *VrfServer) dropCreatedVRF(name string) {
	_, err := s.mgr.StartDelete(name, func(id uint32) error {
		used, err := s.sids.HeadendVRFInUse(id)
		if err == nil && used {
			err = errors.New("headend entries remain")
		}
		return err
	})
	if err != nil {
		return
	}
	s.mgr.Delete(name)
}

// checkHeadendRefs refuses the delete of a VRF that still holds headend
// state an API can show or remove, and says, per owner, what removes it.
// An entry counts whoever owns it: the list of the VRF shows it. An owner
// record whose entry is gone counts when its owner can remove it (the
// operator's flush, a plugin's declaration); any other such record goes
// with the VRF.
func (s *VrfServer) checkHeadendRefs(name string, id uint32) error {
	used, err := s.sids.HeadendVRFInUse(id)
	if err != nil {
		return fmt.Errorf("failed to check headend entries: %w", err)
	}
	if !used {
		return nil
	}
	refs, err := s.sids.HeadendVRFRefs(id)
	if err != nil {
		return fmt.Errorf("failed to check headend entries: %w", err)
	}
	counts := map[bpf.OwnerTag]int{}
	for owner, n := range refs.Entries {
		counts[owner] += n
	}
	for owner, n := range refs.OwnerOnly {
		if owner == bpf.OwnerRPC || pluginBundle(owner) != "" {
			counts[owner] += n
		}
	}
	if len(counts) == 0 {
		return nil
	}
	owners := make([]bpf.OwnerTag, 0, len(counts))
	for owner := range counts {
		owners = append(owners, owner)
	}
	slices.Sort(owners)
	parts := make([]string, 0, len(owners))
	for _, owner := range owners {
		parts = append(parts, fmt.Sprintf("%d %s", counts[owner], headendRemedy(owner, name)))
	}
	return fmt.Errorf("headend entries remain in this VRF: %s", strings.Join(parts, "; "))
}

// headendRemedy names who holds headend state in a VRF and what removes it.
func headendRemedy(owner bpf.OwnerTag, vrfName string) string {
	switch {
	case owner == "":
		return fmt.Sprintf("with no owner (headend-v4 / headend-v6 flush --vrf %s)", vrfName)
	case owner == bpf.OwnerRPC:
		return fmt.Sprintf("of the operator (headend-v4 / headend-v6 delete or flush --vrf %s)", vrfName)
	case pluginBundle(owner) != "":
		p := pluginBundle(owner)
		return fmt.Sprintf("of control-plane plugin %q (change its declaration, or cplane unregister --name %s)", p, p)
	case strings.HasPrefix(string(owner), "bgp:"):
		return fmt.Sprintf("of BGP owner %q (remove the vrf-bgp binding that imports them)", owner)
	default:
		return fmt.Sprintf("of owner %q (headend-v4 / headend-v6 list --vrf %s shows them)", owner, vrfName)
	}
}

// pluginBundle is the plugin name of a control-plane plugin's owner tag,
// "" for any other owner.
func pluginBundle(owner bpf.OwnerTag) string {
	p, ok, err := bpf.ParsePluginOwnerTag(string(owner))
	if err != nil || !ok || !p.IsBundle() {
		return ""
	}
	return p.Bundle
}

func (s *VrfServer) VrfAcRemove(
	_ context.Context,
	req *connect.Request[v1.VrfAcRemoveRequest],
) (*connect.Response[v1.VrfAcRemoveResponse], error) {
	s.mu.Lock()
	saved, removed, acVal, err := s.acRemoveLocked(req)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	// The removal is already live in memory and the data plane, even if the
	// state write below fails: check outside mu before waiting/returning.
	if removed {
		s.warnMembersWithoutAC(req.Msg.GetName(), acVal)
	}
	if err := saved(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, notSaved("ac removed", err))
	}
	return connect.NewResponse(&v1.VrfAcRemoveResponse{}), nil
}

// acRemoveLocked is VrfAcRemove's change. The caller holds mu, and waits
// for saved after letting go of it.
func (s *VrfServer) acRemoveLocked(req *connect.Request[v1.VrfAcRemoveRequest]) (func() error, bool, vrf.AC, error) {
	ac := req.Msg.GetAc()
	// Required fields: RemoveAC is idempotent on a genuinely-absent AC, but an
	// empty name or interface is an operator typo, not a legitimate remove, so
	// reject it instead of silently no-op'ing.
	if req.Msg.GetName() == "" {
		return nil, false, vrf.AC{}, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf name is required"))
	}
	if ac.GetInterfaceName() == "" {
		return nil, false, vrf.AC{}, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("ac interface_name is required"))
	}
	// Range-check before the uint16 cast: a vlan past 4095 would wrap (e.g.
	// 4096 -> 0) and delete a different AC than the operator named.
	if ac.GetVlan() > 4095 {
		return nil, false, vrf.AC{}, connect.NewError(connect.CodeInvalidArgument,
			fmt.Errorf("vlan %d out of range (0..4095)", ac.GetVlan()))
	}
	name := req.Msg.GetName()
	acVal := vrf.AC{Interface: ac.GetInterfaceName(), VLAN: uint16(ac.GetVlan())}
	wasRuntime := s.mgr.IsRuntimeAC(name, acVal)
	withIf := s.mgr.RemovesWithInterface(name, acVal)
	removed := s.mgr.RemoveAC(name, acVal)
	// Roll back only what this call changed: if the AC was already absent
	// (removed == false), a reconcile failure must not create it via the undo.
	undo := func() error { return nil }
	if removed {
		undo = func() error {
			if _, err := s.mgr.AddAC(name, acVal); err != nil {
				return err
			}
			if wasRuntime {
				s.mgr.MarkRuntimeAC(name, acVal, withIf)
			}
			return nil
		}
	}
	if err := s.reconcileOrRollback(undo); err != nil {
		return nil, false, vrf.AC{}, connect.NewError(connect.CodeInternal, err)
	}
	saved := s.mgr.SaveLater()
	return saved, removed, acVal, nil
}

// warnMembersWithoutAC warns if removing ac from the VRF name left the port(s)
// covered by ac without an AC. It skips netlink when the VRF table is open or
// when Vinbero has confirmed that ac.Interface is not attached to its XDP data
// plane (including every clean Pod deletion, where DetachDevice runs before
// VrfAcRemove). For an untagged AC on an attached (or uncertain-detach)
// interface with a known ifindex it reads only that interface by ifindex
// (handling renames too); for a VLAN AC it reads the VRF's ports and filters
// warnings to ac (matching by name or tracked ifindex). When attachment state
// is uncertain and its ifindex is unknown, it falls back to checking all ports
// of the VRF.
func (s *VrfServer) warnMembersWithoutAC(name string, ac vrf.AC) {
	if !s.mgr.ClosedTableOf(name) {
		return
	}
	var (
		attachedIfindex uint32
		unknownIfindex  bool
	)
	if s.attached != nil {
		idx, ok := s.attached(ac.Interface)
		if !ok {
			return
		}
		attachedIfindex = idx
		unknownIfindex = idx == 0
	}
	// The VRF's device is the link named as the VRF (an altname too), not
	// the ifindex its record stored, which the kernel may have given to
	// another link; every read below is checked with the device in it.
	device, err := s.linkByName(name)
	if err != nil {
		s.logger.Warn("cannot check the VRF's member ports after the AC removal", zap.Error(err))
		return
	}
	ifindex, closed := s.mgr.ClosedDevice(name, device)
	if !closed {
		s.warnDeviceNotFound(name, device)
		return
	}
	var links vrf.Links
	switch {
	case unknownIfindex:
		links, err = s.members(ifindex)
		if err != nil {
			s.logger.Warn("cannot check the VRF's member ports after the AC removal", zap.Error(err))
			return
		}
		s.mgr.WarnMembersWithoutAC(withLinks(links, device), name, s.logger)
		return
	case ac.VLAN == 0 && attachedIfindex != 0:
		links, err = s.linkByIndex(attachedIfindex)
	case ac.VLAN == 0:
		links, err = s.linkByName(ac.Interface)
	default:
		links, err = s.members(ifindex)
	}
	if err != nil {
		s.logger.Warn("cannot check the VRF's member ports after the AC removal", zap.Error(err))
		return
	}
	s.mgr.WarnMembersWithoutACFor(withLinks(links, device), name, ac, attachedIfindex, s.logger)
}

// warnDeviceNotFound warns when the closed VRF name's device is not found
// by name (device holds what the read by name found) but the link at its
// recorded ifindex is a VRF device on its table under another name: the
// device, likely renamed outside Vinbero. It reads that one link.
func (s *VrfServer) warnDeviceNotFound(name string, device vrf.Links) {
	v, ok := s.mgr.Get(name)
	if !ok || v.Device == nil || v.Device.Ifindex == 0 {
		return
	}
	stored, err := s.linkByIndex(v.Device.Ifindex)
	if err != nil {
		s.logger.Warn("cannot check the VRF's member ports after the AC removal", zap.Error(err))
		return
	}
	s.mgr.WarnDevicesNotFoundByName(withLinks(device, stored), name, s.logger)
}

// withLinks returns a copy of links with extra's entries added.
func withLinks(links, extra vrf.Links) vrf.Links {
	out := make(vrf.Links, len(links)+len(extra))
	for i, l := range links {
		out[i] = l
	}
	for i, l := range extra {
		out[i] = l
	}
	return out
}

func (s *VrfServer) VrfSetPolicy(
	_ context.Context,
	req *connect.Request[v1.VrfSetPolicyRequest],
) (*connect.Response[v1.VrfSetPolicyResponse], error) {
	p := req.Msg.GetPolicy()
	if p == nil || p.DefaultDeny == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument,
			errors.New("policy.default_deny is required: the request replaces the whole policy, so say true or false"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The policy saver writes nothing for a policy the config owns: write a
	// removal of ACs gone with their interface the reconcile made.
	defer s.mgr.TrySave()
	action, err := parseDenyAction(p.GetDenyAction())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	prev := s.mgr.Policy()
	next := vrf.Policy{DefaultDeny: p.GetDefaultDeny(), DenyAction: action}
	s.mgr.SetPolicy(next)
	undo := func() error { s.mgr.SetPolicy(prev); return nil }
	if err := s.reconcileOrRollback(undo); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	// Saved once the data plane has it; a failed write puts the previous
	// policy back in memory and in the data plane.
	if s.savePolicy != nil {
		if err := s.savePolicy(next); err != nil {
			cause := fmt.Errorf("the policy is not changed: %w", err)
			_ = undo()
			if rerr := s.reconcile(); rerr != nil {
				cause = fmt.Errorf("%w; the data plane could not be reverted (state may diverge): %v", cause, rerr)
			}
			return nil, connect.NewError(connect.CodeInternal, cause)
		}
	}
	return connect.NewResponse(&v1.VrfSetPolicyResponse{
		Policy: policyToProto(next),
	}), nil
}

func policyToProto(p vrf.Policy) *v1.VrfPolicy {
	return &v1.VrfPolicy{DefaultDeny: &p.DefaultDeny, DenyAction: denyActionString(p.DenyAction)}
}

func (s *VrfServer) VrfShow(
	_ context.Context,
	req *connect.Request[v1.VrfShowRequest],
) (*connect.Response[v1.VrfShowResponse], error) {
	vrfs := s.mgr.List()
	uncovered := map[string][]string{}
	if !req.Msg.GetSkipMemberCheck() {
		uncovered = s.membersWithoutAC()
	}
	dropped := s.droppedMembers()
	out := make([]*v1.Vrf, 0, len(vrfs))
	for _, v := range vrfs {
		pv := withDropped(v, dropped)
		pv.MembersWithoutAc = uncovered[v.Name]
		if v.Device != nil && !v.Device.NoUnreachableDefault {
			pv.TableHeldOpen = s.mgr.TableHeldOpen(v.Device.TableID)
		}
		out = append(out, pv)
	}
	// Under s.mu, VrfSetPolicy is not halfway: a policy it has set but not
	// saved yet may be rolled back, and a caller that writes back what it read
	// here (vrf policy without --default-deny) would make it permanent.
	s.mu.Lock()
	policy := policyToProto(s.mgr.Policy())
	s.mu.Unlock()
	return connect.NewResponse(&v1.VrfShowResponse{Vrfs: out, Policy: policy}), nil
}

// withDropped is vrfToProto with the members dropped from the records of the
// VRF's device and bridge.
func withDropped(v vrf.VRF, dropped map[string][]*v1.DroppedMember) *v1.Vrf {
	pv := vrfToProto(v)
	if v.Device != nil {
		pv.DroppedMembers = slices.Clone(dropped[v.Name])
	}
	if v.Bridge != nil {
		pv.DroppedMembers = append(pv.DroppedMembers, dropped[v.Bridge.Name]...)
	}
	return pv
}

// droppedMembers returns the members dropped from the records, by the VRF
// device or bridge that recorded them.
func (s *VrfServer) droppedMembers() map[string][]*v1.DroppedMember {
	if s.dropped == nil {
		return nil
	}
	out := map[string][]*v1.DroppedMember{}
	for _, d := range s.dropped() {
		out[d.Device] = append(out[d.Device], &v1.DroppedMember{InterfaceName: d.Name, Device: d.Device, Reason: d.Reason})
	}
	return out
}

// membersWithoutAC lists, by VRF, the member ports no AC covers: those of a
// closed VRF (MembersWithoutAC), and the other ports whose packets local
// SIDs take (SIDPortsNotNamed). One read of the host's interfaces
// covers every VRF.
func (s *VrfServer) membersWithoutAC() map[string][]string {
	uncovered := map[string][]string{}
	links, err := s.links()
	if err != nil {
		s.logger.Warn("cannot check the VRF member ports for VrfShow", zap.Error(err))
		return uncovered
	}
	for _, m := range s.mgr.MembersWithoutAC(links, "") {
		uncovered[m.VRF] = append(uncovered[m.VRF], m.Interface)
	}
	for _, p := range s.mgr.SIDPortsNotNamed(links) {
		if !slices.Contains(uncovered[p.VRF], p.Interface) {
			uncovered[p.VRF] = append(uncovered[p.VRF], p.Interface)
		}
	}
	return uncovered
}

// vrfToProto renders a VRF's full state: identity (name, vrf_id), the ingress
// facet (access circuits), and the kernel-device facet when present.
func vrfToProto(v vrf.VRF) *v1.Vrf {
	acs := make([]*v1.VrfAc, 0, len(v.ACs))
	for _, ac := range v.ACs {
		acs = append(acs, &v1.VrfAc{
			InterfaceName: ac.Interface, Vlan: uint32(ac.VLAN),
			RemoveWithInterface: slices.Contains(v.RemoveWithInterface, ac),
		})
	}
	out := &v1.Vrf{Name: v.Name, VrfId: v.ID, Acs: acs}
	if v.Device != nil {
		out.TableId = v.Device.TableID
		out.Members = v.Device.Members
		out.EnableL3MdevRule = v.Device.L3mdevRule()
		out.NoUnreachableDefault = v.Device.NoUnreachableDefault
		out.Ifindex = v.Device.Ifindex
	}
	if v.Bridge != nil {
		out.Bridge = &v1.Bridge{
			Name:    v.Bridge.Name,
			BdId:    uint32(v.Bridge.BdID),
			Members: v.Bridge.Members,
			Ifindex: v.Bridge.Ifindex,
		}
	}
	if v.IRB != nil {
		out.Irb = &v1.VrfIrb{
			L3Vrf:            v.IRB.L3VRF,
			AnycastMac:       v.IRB.AnycastMAC,
			AnycastIpv4:      v.IRB.AnycastIPv4,
			AnycastIpv6:      v.IRB.AnycastIPv6,
			Mode:             v.IRB.Mode,
			ArpNdSuppression: v.IRB.ArpNdSuppression,
		}
	}
	return out
}

// parseDenyAction maps the wire string to the data-plane code; empty = drop.
func parseDenyAction(s string) (uint8, error) {
	switch s {
	case "", "drop":
		return vrf.DenyActionDrop, nil
	case "pass":
		return vrf.DenyActionPass, nil
	default:
		return 0, fmt.Errorf("deny_action %q: want \"drop\" or \"pass\"", s)
	}
}

func denyActionString(a uint8) string {
	if a == vrf.DenyActionPass {
		return "pass"
	}
	return "drop"
}
