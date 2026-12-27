package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// VrfExporter is the runtime auto-advertise hook a VrfBgpServer drives: a
// successful Bind enables the VRF for auto advertise, an Unbind disables it.
// *pkg/bgp/export.Exporter satisfies it; it is nil when auto-advertise is off.
type VrfExporter interface {
	AddVRF(b vrfbgp.Binding) error
	RemoveVRF(vrfName string)
	// AdvertisedIfindex is the ifindex of the VRF device the exporter's
	// state for vrfName names, 0 when it has none.
	AdvertisedIfindex(vrfName string) uint32
}

// MupBindingReconciler is the runtime hook a binding mutation drives for the
// MUP state that hangs off bindings. ReconcileMUPGTP4SrcForRD fires when a
// binding's GTP4 source prefix (or the RD carrying it) changes: installed
// T1ST downlinks under that RD re-derive their outer IPv6 source
// (RFC 9433 §6.6). ReconcileMUPUplinkInstances reprograms the uplink
// instance state (the ifindex -> instance map and the instance each T2ST is
// keyed under) after any binding mutation that can move it.
// *pkg/bgp/apply.Applier satisfies both; it is nil when BGP is off.
type MupBindingReconciler interface {
	ReconcileMUPGTP4SrcForRD(rd string)
	ReconcileMUPUplinkInstances()
}

// MupRouteTargetFollower re-advertises the local MUP routes of an RD whose
// route targets follow the RD's binding, after that binding changed.
// *MupServer and *BgpRouteServer satisfy it.
type MupRouteTargetFollower interface {
	FollowBindingRouteTargets(ctx context.Context, rd string)
}

// VrfBgpServer is the Connect RPC handler for VrfBgpService, a thin
// adapter over vrfbgp.Manager. When auto-advertise is on it also drives the
// L3VPN VrfExporter and the EVPN coordinator so a runtime bind/unbind
// enables/disables auto advertise on both families: L3VPN (DT4/DT6) and EVPN
// (RT2/RT3) for a binding with a bridge domain.
type VrfBgpServer struct {
	mgr      *vrfbgp.Manager
	exporter VrfExporter          // L3VPN auto-advertise hook; nil when off
	evpn     *EvpnCoordinator     // EVPN BD lifecycle (binding axis); nil when off
	mupSrc   MupBindingReconciler // MUP binding-state reconcile hook; nil when BGP off
	// mu serializes a bind/unbind's manager + exporter mutations per call so two
	// concurrent same-VRF RPCs cannot interleave (the manager Bind/Unbind and the
	// exporter AddVRF/RemoveVRF are separate registries; the exporter's own opMu
	// cannot see the manager, so the agreement must be enforced here).
	//
	// SHARED with VrfServer (see its field comment): commitBinding and
	// VrfBgpUnbind read the VRF's bridge facet to drive the EVPN coordinator
	// while VrfBridgeAttach/Detach mutate it, so the read and the mutation
	// must run under one mutex or a racing pair could enable/disable a bd
	// against a facet that is mid-change.
	mu *sync.Mutex
	// cplane re-derives what control-plane plugins advertise. A plugin
	// names a VRF and the host fills in the route distinguisher, the route
	// targets and the cap from this binding, so an edit here has to reach
	// the paths that took their values from it. It is called after mu is
	// released (followBindingEdit). Nil where no plugin manager was
	// built, which is every daemon without BGP.
	cplane CplaneManager
	// vrfRefCheck refuses the deletion of a VRF id that headend state still
	// names (VrfServer.checkHeadendRefs). nil keeps every VRF object a
	// refused bind created.
	vrfRefCheck func(name string, id uint32) error
	// mupRTs re-advertise the local MUP routes whose route targets come
	// from a binding when its RD or its MUP export route targets change,
	// after mu is released (followBindingEdit).
	mupRTs []MupRouteTargetFollower
}

// SetMupRouteTargetFollowers installs the servers whose local MUP routes
// follow the export route targets of their binding. Call before serving.
func (s *VrfBgpServer) SetMupRouteTargetFollowers(f ...MupRouteTargetFollower) {
	s.mupRTs = f
}

// SetVrfRefCheck installs the check a refused bind runs, under the VRF id
// lease, before it deletes the VRF object it created.
func (s *VrfBgpServer) SetVrfRefCheck(check func(name string, id uint32) error) {
	s.vrfRefCheck = check
}

// NewVrfBgpServer wires the handler. mu is the mutation mutex, shared with
// VrfServer; nil allocates a private one (tests without a VrfServer).
func NewVrfBgpServer(mgr *vrfbgp.Manager, exporter VrfExporter, evpn *EvpnCoordinator, mupSrc MupBindingReconciler, mu *sync.Mutex) *VrfBgpServer {
	if mu == nil {
		mu = &sync.Mutex{}
	}
	return &VrfBgpServer{mgr: mgr, exporter: exporter, evpn: evpn, mupSrc: mupSrc, mu: mu}
}

// SetCplaneManager installs the plugin manager whose advertisements follow
// this server's bindings. Call before serving, like the other optional
// dependencies.
func (s *VrfBgpServer) SetCplaneManager(m CplaneManager) { s.cplane = m }

// protoToBinding converts a wire VrfBgpBinding into the runtime Binding.
// Families on the wire are translated to the typed runtime form; an unknown
// family name or direction string, or an RD or route target that cannot be
// encoded, yields an error so an InvalidArgument is
// returned at the RPC boundary rather than a silent drop.
func protoToBinding(b *v1.VrfBgpBinding) (vrfbgp.Binding, error) {
	if err := vrfbgp.ValidateRD(b.GetRd()); err != nil {
		return vrfbgp.Binding{}, err
	}
	for _, rt := range slices.Concat(b.GetImportRts(), b.GetExportRts()) {
		if err := vrfbgp.ValidateRouteTarget(rt); err != nil {
			return vrfbgp.Binding{}, err
		}
	}
	families, err := protoFamiliesToBinding(b.GetFamilies())
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	mupSrc, err := vrfbgp.ParseMUPGTP4SourcePrefix(b.GetMupGtp4SourcePrefix(), b.GetRd())
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	behavior, err := vrfbgp.ParseEndpointBehavior(b.GetEndpointBehavior())
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	var evpnRT5 vrfbgp.EVPNRT5Config
	if rt5 := b.GetEvpnRt5(); rt5 != nil {
		evpnRT5, err = vrfbgp.ParseEVPNRT5Config(vrfbgp.EVPNRT5Config{
			Enabled:   rt5.GetEnabled(),
			UseDT46:   rt5.GetUseDt46(),
			RouterMAC: rt5.GetRouterMac(),
		})
		if err != nil {
			return vrfbgp.Binding{}, err
		}
	}
	return vrfbgp.Binding{
		VRFName:             b.GetVrfName(),
		RD:                  b.GetRd(),
		ImportRTs:           b.GetImportRts(),
		ExportRTs:           b.GetExportRts(),
		Redistribute:        b.GetRedistribute(),
		MaxPrefixes:         b.GetMaxPrefixes(),
		DefaultLocator:      b.GetDefaultLocator(),
		Families:            families,
		MupGTP4SourcePrefix: mupSrc,
		EndpointBehavior:    behavior,
		EVPNRT5:             evpnRT5,
	}, nil
}

// bindingToProto is the inverse of protoToBinding for VrfBgpList and the
// mutation RPCs' "updated binding" response.
func bindingToProto(b vrfbgp.Binding) *v1.VrfBgpBinding {
	out := &v1.VrfBgpBinding{
		VrfName:          b.VRFName,
		Rd:               b.RD,
		ImportRts:        b.ImportRTs,
		ExportRts:        b.ExportRTs,
		Redistribute:     b.Redistribute,
		MaxPrefixes:      b.MaxPrefixes,
		DefaultLocator:   b.DefaultLocator,
		Families:         bindingFamiliesToProto(b.Families),
		EndpointBehavior: uint32(b.EndpointBehavior),
	}
	// The zero Prefix renders as "invalid Prefix", so only a set prefix is
	// put on the wire.
	if b.MupGTP4SourcePrefix.IsValid() {
		out.MupGtp4SourcePrefix = b.MupGTP4SourcePrefix.String()
	}
	if b.EVPNRT5 != (vrfbgp.EVPNRT5Config{}) {
		out.EvpnRt5 = &v1.EvpnRt5Config{
			Enabled:   b.EVPNRT5.Enabled,
			UseDt46:   b.EVPNRT5.UseDT46,
			RouterMac: b.EVPNRT5.RouterMAC,
		}
	}
	return out
}

// protoFamiliesToBinding validates the family map and translates it to the
// runtime form. Returns nil (and no error) when the caller did not send any
// family entry so vrfbgp.Binding.Normalize takes the legacy-expansion path.
func protoFamiliesToBinding(in map[string]*v1.VrfBgpFamily) (map[bgp.Family]vrfbgp.FamilyPolicy, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[bgp.Family]vrfbgp.FamilyPolicy, len(in))
	for famStr, fam := range in {
		if err := vrfbgp.ValidateFamily(famStr); err != nil {
			return nil, err
		}
		rts, err := protoRouteTargets(fam.GetRouteTargets())
		if err != nil {
			return nil, fmt.Errorf("family %q: %w", famStr, err)
		}
		out[bgp.Family(famStr)] = vrfbgp.FamilyPolicy{RouteTargets: rts}
	}
	return out, nil
}

// bindingFamiliesToProto renders the runtime families map back onto the wire.
func bindingFamiliesToProto(in map[bgp.Family]vrfbgp.FamilyPolicy) map[string]*v1.VrfBgpFamily {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]*v1.VrfBgpFamily, len(in))
	for fam, fp := range in {
		rts := make([]*v1.VrfBgpRouteTarget, 0, len(fp.RouteTargets))
		for _, rt := range fp.RouteTargets {
			rts = append(rts, &v1.VrfBgpRouteTarget{Rt: rt.RT, Direction: rt.Direction.String()})
		}
		fp := &v1.VrfBgpFamily{RouteTargets: rts}
		if reason := vrfbgp.PendingFamilyReason(fam); reason != "" {
			fp.PendingReason = &reason
		}
		out[string(fam)] = fp
	}
	return out
}

func (s *VrfBgpServer) applyExporterBinding(updated, prev vrfbgp.Binding, existed bool) (func(error) error, error) {
	if s.exporter != nil {
		if err := s.exporter.AddVRF(updated); err != nil {
			reason := fmt.Errorf("auto advertise: %w", err)
			if existed {
				if rerr := s.exporter.AddVRF(prev); rerr != nil {
					return nil, fmt.Errorf("%w; restoring prior binding failed: %v", reason, rerr)
				}
			}
			return nil, reason
		}
	}
	undo := func(err error) error {
		if s.exporter == nil {
			return err
		}
		if !existed {
			s.exporter.RemoveVRF(updated.VRFName)
			return err
		}
		if rerr := s.exporter.AddVRF(prev); rerr != nil {
			return fmt.Errorf("%w; restoring prior binding in exporter failed: %v", err, rerr)
		}
		return err
	}
	return undo, nil
}

func (s *VrfBgpServer) notifyBindingCommit(prev, updated vrfbgp.Binding, existed bool) {
	s.notifyEVPNBindingCommit(prev, updated, existed)
	s.notifyMUPBindingCommit(prev, updated, existed)
}

// followBindingEdit re-advertises the local MUP routes of the RDs mupRDs
// whose route targets follow their binding, and re-derives what the
// control-plane plugins advertise, after a binding changed. Callers run it
// after releasing s.mu: both wait for GoBGP, the plugins also for each
// plugin's apply lock, and s.mu is the lock every VRF, bridge, CNI and SID
// port check takes. Each MUP follower and each plugin reads the bindings
// under its own lock when its turn comes, so a call after the last edit of
// a batch covers them all, and of two racing edits the later call sees
// both.
func (s *VrfBgpServer) followBindingEdit(mupRDs []string, vrfs ...string) {
	s.followMUPExportRTs(mupRDs...)
	if s.cplane != nil {
		s.cplane.ReconcileAdvertised(context.Background(), vrfs...)
	}
}

// commitUnderLock runs commit under s.mu and, when it returns no error,
// which means a binding was committed, runs followBindingEdit with the RDs
// it returned after the lock is released.
func (s *VrfBgpServer) commitUnderLock(vrf string, commit func() ([]string, error)) error {
	mupRDs, err := func() ([]string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return commit()
	}()
	if err == nil {
		s.followBindingEdit(mupRDs, vrf)
	}
	return err
}

func (s *VrfBgpServer) notifyEVPNBindingCommit(prev, updated vrfbgp.Binding, existed bool) {
	if s.evpn != nil {
		hadEvpn := len(prev.ExportRTsForFamily(bgp.FamilyEVPN)) > 0
		hasEvpn := len(updated.ExportRTsForFamily(bgp.FamilyEVPN)) > 0
		evpnRemoved := hadEvpn && !hasEvpn
		if existed && evpnRemoved {
			if v, ok := s.mgr.VRF().Get(updated.VRFName); ok && v.Bridge != nil {
				s.evpn.Disable(v.Bridge.BdID)
			}
		}
		// If updated is an L3 VRF referenced by one or more IRB bridge domains,
		// refresh their Dual-TLV RT2 state so newly added/changed L3 export RTs
		// or locators take effect immediately.
		s.evpn.SyncIRBForL3VRF(updated.VRFName)
	}
	// A new EVPN import RT changes the import filter, also for an RT another
	// VRF imports already, so the binding manager's import-filter hook asks
	// the replayer for the EVPN replay that rescues the routes received
	// before (vpnImportFilterHook).
}

func (s *VrfBgpServer) notifyMUPBindingCommit(prev, updated vrfbgp.Binding, existed bool) {
	if s.mupSrc == nil {
		return
	}
	if mupGTP4SrcFieldsChanged(existed, prev, updated) {
		if updated.RD != "" {
			s.mupSrc.ReconcileMUPGTP4SrcForRD(updated.RD)
		}
		if existed && prev.RD != updated.RD && prev.RD != "" {
			s.mupSrc.ReconcileMUPGTP4SrcForRD(prev.RD)
		}
	}
	if mupUplinkFieldsChanged(prev, updated) {
		s.mupSrc.ReconcileMUPUplinkInstances()
	}
}

// commitBinding swaps the binding in the manager and re-drives the exporter
// and EVPN coordinator. Every mutation RPC funnels through here so the
// manager + exporter + EVPN state stays in lock-step. Caller must hold s.mu,
// and after a success owes a followBindingEdit with the RDs it returns once
// it has released it (commitUnderLock).
//
// A binding the config file does not declare is saved to the state file
// before the manager holds it. A success means the binding is applied and
// saved; an error means the bindings in the manager and in the state file
// are unchanged, and so is the exporter, unless the error says restoring one
// of them failed. The EVPN auto-advertise of the VRF's bridge domain stays as
// the previous binding had it; when only the last step (Bind) fails and the
// previous binding cannot be enabled again, it is disabled and that is logged.
//
// The VRF object is ensured and saved first, so the exporter installs the
// binding's SIDs for that object (Binding.VRFID) with its vrf_id on disk. A
// failed save is only logged, as Bind does: the SIDs are then installed as
// sidhold.Unknown (Binding.VRFSaved), and the next successful save writes the
// id. A refused attempt deletes the object it created, while that object is
// still bare (DeleteIfBare), so refused binds under new names leave no VRF
// objects behind. Its id stays retired: a SID the exporter installed for it
// and then removed may still be held under that id.
//
// Normalize runs before the exporter reads ExportRTs and EVPN reads
// Families: a caller that set only Families (or only the legacy lists)
// would otherwise hand the exporter a half-populated binding.
func (s *VrfBgpServer) commitBinding(updated vrfbgp.Binding) ([]string, error) {
	if updated.VRFName == "" {
		return nil, vrfbgp.ErrEmptyVRFName
	}
	prev, existed := s.mgr.Get(updated.VRFName)
	if err := updated.CheckLegacyRTs(prev); err != nil {
		return nil, err
	}
	updated = updated.Normalize()
	v, created, err := s.mgr.VRF().EnsureNew(updated.VRFName)
	if err != nil {
		return nil, err
	}
	s.mgr.VRF().TrySave()
	updated.VRFID = v.ID
	updated = s.mgr.StampSaved(updated)
	if err := s.applyBinding(updated, prev, existed); err != nil {
		if created {
			s.dropRefusedVRF(v)
		}
		if s.evpn != nil {
			s.evpn.SyncIRBForL3VRF(updated.VRFName)
		}
		return nil, err
	}
	s.notifyBindingCommit(prev, updated, existed)
	return mupExportRDsChanged(existed, prev, updated), nil
}

// dropRefusedVRF deletes the VRF object a refused bind created (R24), the
// way VrfDelete does: StartDelete waits for every writer holding the id
// lease and runs the headend check, and the object goes only if it is still
// bare. Anything else keeps it. A failed save is logged by TrySave; the
// state file then keeps the object until the next successful save.
func (s *VrfBgpServer) dropRefusedVRF(v vrf.VRF) {
	if s.vrfRefCheck == nil {
		return
	}
	mgr := s.mgr.VRF()
	abort, err := mgr.StartDelete(v.Name, func(id uint32) error {
		if id != v.ID {
			return errors.New("the VRF was made again")
		}
		return s.vrfRefCheck(v.Name, id)
	})
	if err != nil {
		return
	}
	if !mgr.DeleteIfBare(v.Name, v.ID) {
		abort()
		return
	}
	mgr.TrySave()
}

// applyBinding hands updated to the exporter, saves it, hands it to the EVPN
// coordinator and binds it, undoing the earlier steps when a later one fails.
// What Bind and EVPN auto-advertise would refuse is checked first, so it does
// not cost the VRF the routes it advertises now. EVPN comes after the save: its
// failures leave the bridge domain as it was, so neither a state file that
// cannot be written nor a refused enable touches the RT2s and RT3.
//
// A binding with EVPN export RTs reaches the coordinator on every bind,
// changed or not: the exporter compares it with what it advertises, so
// binding the same binding again enables one whose enable failed (a locator
// registered afterwards) and pushes again an RT3 or RT2 whose push failed. A
// binding without them is left to notifyBindingCommit, which disables the
// bridge domain once the binding is committed.
func (s *VrfBgpServer) applyBinding(updated, prev vrfbgp.Binding, existed bool) error {
	// What Bind refuses in the binding itself is refused before the
	// exporter, which withdraws the VRF's routes and deletes its SIDs for a
	// binding without redistribute.
	if err := s.mgr.Check(updated); err != nil {
		return err
	}
	evpn := s.evpn != nil && len(updated.ExportRTsForFamily(bgp.FamilyEVPN)) > 0
	if evpn {
		if err := s.evpn.Check(updated); err != nil {
			return fmt.Errorf("EVPN auto advertise: %w", err)
		}
	}
	undoExporter, err := s.applyExporterBinding(updated, prev, existed)
	if err != nil {
		return err
	}
	if err := s.mgr.SaveWith(updated); err != nil {
		return undoExporter(fmt.Errorf("binding of vrf %q not changed: %w: %v", updated.VRFName, errBindingNotSaved, err))
	}
	undoSave := func(err error) error {
		if s.mgr.ConfigDeclared(updated.VRFName) {
			// SaveWith wrote nothing.
			return undoExporter(err)
		}
		if serr := s.mgr.Save(); serr != nil {
			err = fmt.Errorf("%w; the state file still holds the rejected binding: %v", err, serr)
		}
		return undoExporter(err)
	}
	if evpn {
		if err := s.evpn.Enable(updated); err != nil {
			return undoSave(fmt.Errorf("EVPN auto advertise: %w", err))
		}
	}
	if err := s.mgr.Bind(updated); err != nil {
		if evpn {
			s.restoreEvpnBinding(updated, prev, existed)
		}
		return undoSave(err)
	}
	return nil
}

// restoreEvpnBinding puts the bridge domain back as prev had it, after
// updated was enabled and then refused: prev's EVPN auto-advertise again, or
// none.
func (s *VrfBgpServer) restoreEvpnBinding(updated, prev vrfbgp.Binding, existed bool) {
	if existed && len(prev.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
		s.evpn.Restore(prev)
		return
	}
	s.evpn.DisableVRF(updated.VRFName)
}

// errBindingNotSaved marks a binding change refused because the state file
// could not be written. Nothing changed: the RPC can be repeated.
var errBindingNotSaved = errors.New("the state file was not written")

// commitCode is the connect code of a failed commitBinding. Most failures
// are the input's (a missing rd or default_locator, an unknown locator,
// surfaced by the exporter); a state file that cannot be written is not.
func commitCode(err error) connect.Code {
	if errors.Is(err, errBindingNotSaved) {
		return connect.CodeInternal
	}
	return connect.CodeInvalidArgument
}

// importRTsForFamily returns the import-direction route targets a binding
// declares under fam, sorted so two declarations compare structurally.
func importRTsForFamily(b vrfbgp.Binding, fam bgp.Family) []string {
	fp, has := b.Families[fam]
	if !has {
		return nil
	}
	var out []string
	for _, rt := range fp.RouteTargets {
		if rt.Direction.Has(vrfbgp.DirectionImport) {
			out = append(out, rt.RT)
		}
	}
	slices.Sort(out)
	return out
}

// followMUPExportRTs has the local MUP routes of each RD re-advertised with
// the route targets its binding gives them now.
func (s *VrfBgpServer) followMUPExportRTs(rds ...string) {
	for _, rd := range rds {
		if rd == "" {
			continue
		}
		for _, f := range s.mupRTs {
			f.FollowBindingRouteTargets(context.Background(), rd)
		}
	}
}

// mupExportRDsChanged returns the RDs whose binding a mutation may have given
// other MUP export route targets. A new binding can also make its RD
// ambiguous (two bindings with one RD give none), and a moved RD leaves its
// routes and takes over others.
func mupExportRDsChanged(existed bool, prev, updated vrfbgp.Binding) []string {
	if !existed {
		return []string{updated.RD}
	}
	if prev.RD != updated.RD {
		return []string{prev.RD, updated.RD}
	}
	for _, fam := range []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6} {
		if !slices.Equal(prev.ExportRTsForFamily(fam), updated.ExportRTsForFamily(fam)) {
			return []string{updated.RD}
		}
	}
	return nil
}

// mupUplinkFieldsChanged reports whether a binding mutation can move a T2ST's
// resolved VRF, so an unrelated edit (max_prefixes, a vpnv4 RT) does not re-run
// the O(sessions) re-key walk. Only the binding's MUP import RT policy matters:
// it changes the MatchImportForFamily outcome, hence which VRF (and so which
// vrf_id) a T2ST installs under. A first bind compares against the zero
// Binding, so declaring MUP import RTs fires as a change from empty. (Ingress
// AC membership lives on the VRF object, not the binding, so it is not
// considered here — VrfService drives that reconcile separately.)
func mupUplinkFieldsChanged(prev, updated vrfbgp.Binding) bool {
	for _, fam := range []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6} {
		if !slices.Equal(importRTsForFamily(prev, fam), importRTsForFamily(updated, fam)) {
			return true
		}
	}
	return false
}

// mupGTP4SrcFieldsChanged reports whether a binding mutation can change the
// MUP GTP4 downlink source embed, so an unrelated edit (a vpnv4 RT add, a
// max_prefixes change) does not walk the RD's downlinks. The embed takes
// the prefix of the one binding of the session's RD (BindingByRD), so a
// binding of an RD that comes, goes or changes its RD can change it even
// without a prefix of its own: a second binding of the RD makes the lookup
// ambiguous and turns the embed off, and its removal turns it on again.
// Nothing else evaluates those downlinks again: a T2ST evaluates only the
// downlinks whose anchor it changes.
func mupGTP4SrcFieldsChanged(existed bool, prev, updated vrfbgp.Binding) bool {
	if !existed {
		return updated.RD != ""
	}
	return prev.MupGTP4SourcePrefix != updated.MupGTP4SourcePrefix || prev.RD != updated.RD
}

func (s *VrfBgpServer) VrfBgpBind(
	_ context.Context,
	req *connect.Request[v1.VrfBgpBindRequest],
) (*connect.Response[v1.VrfBgpBindResponse], error) {
	resp := &v1.VrfBgpBindResponse{
		Bound:  make([]*v1.VrfBgpBinding, 0),
		Errors: make([]*v1.OperationError, 0),
	}
	var mupRDs []string
	for _, b := range req.Msg.Bindings {
		bound, rds, opErr := s.bindOne(b)
		if opErr != nil {
			resp.Errors = append(resp.Errors, opErr)
			continue
		}
		resp.Bound = append(resp.Bound, bound)
		mupRDs = append(mupRDs, rds...)
	}
	if len(resp.Bound) > 0 {
		var names []string
		for _, b := range resp.Bound {
			names = append(names, b.GetVrfName())
		}
		s.followBindingEdit(mupRDs, names...)
	}
	return connect.NewResponse(resp), nil
}

// bindOne binds one VRF and drives the exporter, holding s.mu so manager
// and exporter mutations are atomic against a concurrent same-VRF
// bind/unbind. The response reflects the normalized stored state (legacy
// and Families both populated by vrfbgp.Binding.Normalize). The caller
// runs followBindingEdit with the RDs it returns after the batch.
func (s *VrfBgpServer) bindOne(b *v1.VrfBgpBinding) (*v1.VrfBgpBinding, []string, *v1.OperationError) {
	s.mu.Lock()
	defer s.mu.Unlock()
	binding, err := protoToBinding(b)
	if err != nil {
		return nil, nil, &v1.OperationError{TriggerPrefix: b.GetVrfName(), Reason: err.Error()}
	}
	mupRDs, err := s.commitBinding(binding)
	if err != nil {
		return nil, nil, &v1.OperationError{TriggerPrefix: b.GetVrfName(), Reason: err.Error()}
	}
	stored, _ := s.mgr.Get(binding.VRFName)
	return bindingToProto(stored), mupRDs, nil
}

// unbindSingleVRF unbinds one VRF under s.mu and returns the RD whose MUP
// routes the caller re-advertises after releasing it (followBindingEdit).
func (s *VrfBgpServer) unbindSingleVRF(name string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, existed := s.mgr.Get(name)
	var facetBD uint16
	if v, ok := s.mgr.VRF().Get(name); ok && v.Bridge != nil {
		facetBD = v.Bridge.BdID
	}
	var err error
	if !existed {
		err = s.mgr.Unbind(name)
	} else if serr := s.mgr.SaveWithout(name); serr != nil {
		err = fmt.Errorf("binding of vrf %q not removed: %w: %v", name, errBindingNotSaved, serr)
	} else {
		err = s.mgr.Unbind(name)
	}
	if err != nil {
		return nil, err
	}
	// Withdraw Dual-TLV RT2 host routes on any IRB bridge referencing this L3
	// VRF BEFORE RemoveVRF deletes its End.DT4/End.DT6 SIDs from sid_function_map.
	if s.evpn != nil {
		s.evpn.SyncIRBForL3VRF(name)
	}
	if s.exporter != nil {
		s.exporter.RemoveVRF(name)
	}
	if s.evpn != nil && existed && facetBD != 0 {
		s.evpn.Disable(facetBD)
	}
	// The RD's downlinks lose the embed with a prefix that goes, and may get
	// it back when this was a second binding of the RD (mupGTP4SrcFieldsChanged).
	if s.mupSrc != nil && existed && prev.RD != "" {
		s.mupSrc.ReconcileMUPGTP4SrcForRD(prev.RD)
	}
	if s.mupSrc != nil && existed &&
		(len(importRTsForFamily(prev, bgp.FamilyMUPIPv4)) > 0 || len(importRTsForFamily(prev, bgp.FamilyMUPIPv6)) > 0) {
		s.mupSrc.ReconcileMUPUplinkInstances()
	}
	if !existed {
		return nil, nil
	}
	return []string{prev.RD}, nil
}

func (s *VrfBgpServer) VrfBgpUnbind(
	_ context.Context,
	req *connect.Request[v1.VrfBgpUnbindRequest],
) (*connect.Response[v1.VrfBgpUnbindResponse], error) {
	resp := &v1.VrfBgpUnbindResponse{
		UnboundVrfNames: make([]string, 0),
		Errors:          make([]*v1.OperationError, 0),
	}
	unbound := false
	var mupRDs []string
	for _, name := range req.Msg.VrfNames {
		rds, err := s.unbindSingleVRF(name)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: name,
				Reason:        err.Error(),
			})
			continue
		}
		unbound = true
		mupRDs = append(mupRDs, rds...)
		resp.UnboundVrfNames = append(resp.UnboundVrfNames, name)
	}
	if unbound {
		s.followBindingEdit(mupRDs, resp.UnboundVrfNames...)
	}
	return connect.NewResponse(resp), nil
}

func (s *VrfBgpServer) VrfBgpList(
	_ context.Context,
	_ *connect.Request[v1.VrfBgpListRequest],
) (*connect.Response[v1.VrfBgpListResponse], error) {
	bindings := s.mgr.List()
	out := make([]*v1.VrfBgpBinding, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, bindingToProto(b))
	}
	return connect.NewResponse(&v1.VrfBgpListResponse{Bindings: out}), nil
}

// UpdateBinding atomically replaces the named binding with the supplied one.
// It is the recommended primitive for multi-field edits because the
// exporters take the new binding once, instead of once per field as with the
// route-target-level RPCs.
func (s *VrfBgpServer) UpdateBinding(
	_ context.Context,
	req *connect.Request[v1.UpdateBindingRequest],
) (*connect.Response[v1.UpdateBindingResponse], error) {
	if req.Msg.GetExpectedVersion() != "" {
		// expected_version is reserved for the optimistic-concurrency P2
		// extension; non-empty values would silently no-op otherwise, which
		// is the kind of partial implementation that confuses operators.
		return nil, connect.NewError(connect.CodeUnimplemented, fmt.Errorf("expected_version is reserved for the P2 optimistic-concurrency feature"))
	}
	b := req.Msg.GetBinding()
	if b == nil || b.GetVrfName() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("binding.vrf_name is required"))
	}
	binding, err := protoToBinding(b)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var stored vrfbgp.Binding
	err = s.commitUnderLock(binding.VRFName, func() ([]string, error) {
		if _, existed := s.mgr.Get(binding.VRFName); !existed {
			// UpdateBinding is by name "update" and the design table reserves
			// row-creation semantics for VrfBgpBind. Reject typoed --vrf names
			// here so a typo registers as NotFound instead of a stray new binding.
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("binding %q not found (use VrfBgpBind to create)", binding.VRFName))
		}
		mupRDs, err := s.commitBinding(binding)
		if err != nil {
			// commitBinding failures are dominantly input-driven (missing rd /
			// default_locator, unknown locator) surfaced by the exporter, so
			// surface as InvalidArgument; rare infrastructure failures still
			// carry the underlying error message for the operator.
			return nil, connect.NewError(commitCode(err), err)
		}
		stored, _ = s.mgr.Get(binding.VRFName)
		return mupRDs, nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.UpdateBindingResponse{Binding: bindingToProto(stored)}), nil
}

// BatchModifyRouteTargets applies a list of add / remove operations on one
// binding atomically. The whole batch rolls back on any single op's failure
// so the binding state is unchanged unless every op succeeded. Ops are
// applied in the order received.
func (s *VrfBgpServer) BatchModifyRouteTargets(
	_ context.Context,
	req *connect.Request[v1.BatchModifyRouteTargetsRequest],
) (*connect.Response[v1.BatchModifyRouteTargetsResponse], error) {
	vrfName := req.Msg.GetVrfName()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	var stored vrfbgp.Binding
	err := s.commitUnderLock(vrfName, func() ([]string, error) {
		b, ok := s.mgr.Get(vrfName)
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("binding %q not found", vrfName))
		}
		scratch := cloneBinding(b)
		for i, op := range req.Msg.GetOps() {
			if err := applyRouteTargetOp(&scratch, op); err != nil {
				return nil, routeTargetOpError(i, err)
			}
		}
		mupRDs, err := s.commitBinding(scratch)
		if err != nil {
			// Same input-driven failure dominance as UpdateBinding.
			return nil, connect.NewError(commitCode(err), err)
		}
		stored, _ = s.mgr.Get(vrfName)
		return mupRDs, nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.BatchModifyRouteTargetsResponse{Binding: bindingToProto(stored)}), nil
}

// routeTargetOpError is the error of a batch whose op i failed. It keeps a
// mutator's typed connect code, so a batch call returns the same gRPC code
// the single-call RPC would for the same failure, and wraps a bare error as
// InvalidArgument. It wraps the inner *connect.Error's underlying error --
// not the connect.Error itself -- so the outer NewError prepends its code
// once instead of rendering "code: op[i]: code: msg".
func routeTargetOpError(i int, err error) error {
	var cerr *connect.Error
	if errors.As(err, &cerr) {
		return connect.NewError(cerr.Code(), fmt.Errorf("op[%d]: %w", i, cerr.Unwrap()))
	}
	return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("op[%d]: %w", i, err))
}

// AddRouteTarget adds (or extends the direction bitmask of) one RT under one
// family of an existing binding. The operation is idempotent: re-adding the
// same {family, rt, direction} returns success without changing state.
func (s *VrfBgpServer) AddRouteTarget(
	_ context.Context,
	req *connect.Request[v1.AddRouteTargetRequest],
) (*connect.Response[v1.AddRouteTargetResponse], error) {
	updated, err := s.mutateOne(req.Msg.GetVrfName(), func(b *vrfbgp.Binding) error {
		return addRouteTarget(b, req.Msg.GetFamily(), req.Msg.GetRouteTarget())
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.AddRouteTargetResponse{Binding: updated}), nil
}

// RemoveRouteTarget strips one direction bit (or, when direction is empty,
// the whole RT) from a family's RT list. A missing entry is treated as a
// no-op success so the operation is idempotent.
func (s *VrfBgpServer) RemoveRouteTarget(
	_ context.Context,
	req *connect.Request[v1.RemoveRouteTargetRequest],
) (*connect.Response[v1.RemoveRouteTargetResponse], error) {
	updated, err := s.mutateOne(req.Msg.GetVrfName(), func(b *vrfbgp.Binding) error {
		return removeRouteTarget(b, req.Msg.GetFamily(), req.Msg.GetRt(), req.Msg.GetDirection())
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.RemoveRouteTargetResponse{Binding: updated}), nil
}

// ListRouteTargets returns the route-target set of one binding, optionally
// filtered by family and / or direction. Order inside each family matches
// the order entries were registered in.
func (s *VrfBgpServer) ListRouteTargets(
	_ context.Context,
	req *connect.Request[v1.ListRouteTargetsRequest],
) (*connect.Response[v1.ListRouteTargetsResponse], error) {
	vrfName := req.Msg.GetVrfName()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	famFilter := req.Msg.GetFamily()
	if famFilter != "" {
		if err := vrfbgp.ValidateFamily(famFilter); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	dirFilter, err := directionFilter(req.Msg.GetDirection())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.mgr.Get(vrfName)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("binding %q not found", vrfName))
	}
	out := &v1.ListRouteTargetsResponse{}
	for _, fam := range vrfbgp.CanonicalFamilyOrder(b.Families) {
		famStr := string(fam)
		if famFilter != "" && famStr != famFilter {
			continue
		}
		rts := make([]*v1.VrfBgpRouteTarget, 0, len(b.Families[fam].RouteTargets))
		for _, rt := range b.Families[fam].RouteTargets {
			if dirFilter != 0 && !rt.Direction.Has(dirFilter) {
				continue
			}
			rts = append(rts, &v1.VrfBgpRouteTarget{Rt: rt.RT, Direction: rt.Direction.String()})
		}
		out.Families = append(out.Families, &v1.FamilyRouteTargets{Family: famStr, RouteTargets: rts})
	}
	return connect.NewResponse(out), nil
}

// AddFamily registers a new family entry on an existing binding. It is
// strict by design: re-adding an existing family returns AlreadyExists so
// the operator picks UpdateBinding for a deliberate replace.
func (s *VrfBgpServer) AddFamily(
	_ context.Context,
	req *connect.Request[v1.AddFamilyRequest],
) (*connect.Response[v1.AddFamilyResponse], error) {
	updated, err := s.mutateOne(req.Msg.GetVrfName(), func(b *vrfbgp.Binding) error {
		return addFamily(b, req.Msg.GetFamily(), req.Msg.GetConfig())
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.AddFamilyResponse{Binding: updated}), nil
}

// RemoveFamily removes one family entry from a binding. A missing family is
// NotFound (consistent with the design's "Remove* preserves the postcondition
// that the named entry is absent" rule).
func (s *VrfBgpServer) RemoveFamily(
	_ context.Context,
	req *connect.Request[v1.RemoveFamilyRequest],
) (*connect.Response[v1.RemoveFamilyResponse], error) {
	updated, err := s.mutateOne(req.Msg.GetVrfName(), func(b *vrfbgp.Binding) error {
		return removeFamily(b, req.Msg.GetFamily())
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&v1.RemoveFamilyResponse{Binding: updated}), nil
}

// mutateOne is the shared body of the per-RT and per-family mutation RPCs:
// it loads the binding under s.mu, applies the mutation on a clone, commits
// via commitBinding, re-advertises what follows the binding after releasing
// s.mu (followBindingEdit), and
// returns the stored view on the wire. A mutator
// that returns a typed *connect.Error has its code preserved; any other
// error is wrapped as InvalidArgument.
func (s *VrfBgpServer) mutateOne(vrfName string, mutate func(*vrfbgp.Binding) error) (*v1.VrfBgpBinding, error) {
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("vrf_name is required"))
	}
	var stored vrfbgp.Binding
	err := s.commitUnderLock(vrfName, func() ([]string, error) {
		b, ok := s.mgr.Get(vrfName)
		if !ok {
			return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("binding %q not found", vrfName))
		}
		scratch := cloneBinding(b)
		if err := mutate(&scratch); err != nil {
			var cerr *connect.Error
			if errors.As(err, &cerr) {
				return nil, err
			}
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		mupRDs, err := s.commitBinding(scratch)
		if err != nil {
			// Same input-driven failure dominance as UpdateBinding.
			return nil, connect.NewError(commitCode(err), err)
		}
		stored, _ = s.mgr.Get(vrfName)
		return mupRDs, nil
	})
	if err != nil {
		return nil, err
	}
	return bindingToProto(stored), nil
}

// cloneBinding returns a deep copy of b suitable for mutation under s.mu so
// a failed in-flight RPC cannot leave a partially modified binding visible.
// The Families map is always non-nil after the clone -- even when the input
// had no families -- so a subsequent RemoveFamily / RemoveRouteTarget that
// empties Families does not collapse back to nil, which Normalize would
// re-expand from the legacy ImportRTs / ExportRTs and silently undo the
// operator's intent.
func cloneBinding(b vrfbgp.Binding) vrfbgp.Binding {
	out := b
	out.ImportRTs = slices.Clone(b.ImportRTs)
	out.ExportRTs = slices.Clone(b.ExportRTs)
	out.Redistribute = slices.Clone(b.Redistribute)
	out.Families = make(map[bgp.Family]vrfbgp.FamilyPolicy, len(b.Families))
	for fam, fp := range b.Families {
		out.Families[fam] = vrfbgp.FamilyPolicy{RouteTargets: slices.Clone(fp.RouteTargets)}
	}
	return out
}

// addRouteTarget implements AddRouteTarget on a binding scratch. The family
// must already exist (AddFamily is the only way to introduce one), so this
// stays idempotent on the RT but strict on family existence.
func addRouteTarget(b *vrfbgp.Binding, fam string, rt *v1.VrfBgpRouteTarget) error {
	if rt == nil {
		return fmt.Errorf("route_target is required")
	}
	if err := vrfbgp.ValidateRouteTarget(rt.GetRt()); err != nil {
		return err
	}
	if err := vrfbgp.ValidateFamily(fam); err != nil {
		return err
	}
	dir, err := vrfbgp.ParseDirection(rt.GetDirection())
	if err != nil {
		return err
	}
	famKey := bgp.Family(fam)
	fp, exists := b.Families[famKey]
	if !exists {
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("family %q not declared on binding (call AddFamily first)", fam))
	}
	// Existing RT: OR the direction (idempotent on identical (rt, direction)).
	value := vpnid.CanonicalRouteTarget(rt.GetRt())
	for i, existing := range fp.RouteTargets {
		if existing.RT == value {
			fp.RouteTargets[i].Direction |= dir
			b.Families[famKey] = fp
			return nil
		}
	}
	fp.RouteTargets = append(fp.RouteTargets, vrfbgp.RouteTarget{RT: value, Direction: dir})
	b.Families[famKey] = fp
	return nil
}

// removeRouteTarget implements RemoveRouteTarget on a binding scratch.
// Empty direction strips the entire RT; a specific direction clears only
// that bit and removes the RT when the bitmask becomes 0. A missing entry
// is idempotent success, unless rt could not be one.
func removeRouteTarget(b *vrfbgp.Binding, fam, rt, direction string) error {
	if rt == "" {
		return fmt.Errorf("rt is required")
	}
	if err := vrfbgp.ValidateFamily(fam); err != nil {
		return err
	}
	dir, err := vrfbgp.ParseDirection(direction)
	if err != nil {
		return err
	}
	famKey := bgp.Family(fam)
	fp, exists := b.Families[famKey]
	if !exists {
		return vrfbgp.ValidateRouteTarget(rt)
	}
	rt = vpnid.CanonicalRouteTarget(rt)
	for i, existing := range fp.RouteTargets {
		if existing.RT != rt {
			continue
		}
		// Specific direction clears only those bits; keep the RT if any
		// bit remains. Empty direction (or no bits remaining) drops it.
		if direction != "" {
			fp.RouteTargets[i].Direction &^= dir
			if fp.RouteTargets[i].Direction != 0 {
				b.Families[famKey] = fp
				return nil
			}
		}
		fp.RouteTargets = slices.Delete(fp.RouteTargets, i, i+1)
		b.Families[famKey] = fp
		return nil
	}
	// A malformed entry an earlier version saved is removed above by its exact
	// spelling. Any other malformed value is a typo, not a missing entry.
	return vrfbgp.ValidateRouteTarget(rt)
}

// addFamily implements AddFamily on a binding scratch. AlreadyExists is
// returned as a typed connect error so the wrapping path preserves the
// gRPC code on the response.
func addFamily(b *vrfbgp.Binding, fam string, cfg *v1.VrfBgpFamily) error {
	if err := vrfbgp.ValidateFamily(fam); err != nil {
		return err
	}
	famKey := bgp.Family(fam)
	if _, exists := b.Families[famKey]; exists {
		return connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("family %q already declared on binding", fam))
	}
	rts, err := protoRouteTargets(cfg.GetRouteTargets())
	if err != nil {
		return err
	}
	if b.Families == nil {
		b.Families = make(map[bgp.Family]vrfbgp.FamilyPolicy)
	}
	b.Families[famKey] = vrfbgp.FamilyPolicy{RouteTargets: rts}
	return nil
}

// protoRouteTargets converts a wire RT list into the runtime form, validating
// each entry's rt and direction string. Returns an empty (non-nil) slice when
// the input is empty so the caller can always assign the result. Duplicate
// RTs are collapsed via OR-direction so a wire payload carrying the same RT
// twice (intentionally or via re-bind reconcile drift) does not survive as
// two entries -- AddRouteTarget already has this idempotent contract at the
// runtime boundary.
func protoRouteTargets(in []*v1.VrfBgpRouteTarget) ([]vrfbgp.RouteTarget, error) {
	out := make([]vrfbgp.RouteTarget, 0, len(in))
	for _, rt := range in {
		if err := vrfbgp.ValidateRouteTarget(rt.GetRt()); err != nil {
			return nil, err
		}
		dir, err := vrfbgp.ParseDirection(rt.GetDirection())
		if err != nil {
			return nil, fmt.Errorf("rt %q: %w", rt.GetRt(), err)
		}
		out = append(out, vrfbgp.RouteTarget{RT: rt.GetRt(), Direction: dir})
	}
	return vrfbgp.DedupeRouteTargets(out), nil
}

// removeFamily implements RemoveFamily on a binding scratch. NotFound is
// returned for a missing family so the caller can distinguish a true miss
// from a silent no-op (consistent with the error code table in the design).
// A family the binding holds is removed even when this run cannot bind it,
// so a pending family restored from the state file can be removed.
func removeFamily(b *vrfbgp.Binding, fam string) error {
	famKey := bgp.Family(fam)
	if _, exists := b.Families[famKey]; !exists {
		if err := vrfbgp.ValidateFamily(fam); err != nil {
			return err
		}
		return connect.NewError(connect.CodeNotFound, fmt.Errorf("family %q not declared on binding", fam))
	}
	delete(b.Families, famKey)
	return nil
}

// applyRouteTargetOp dispatches a batch op to the per-op mutator. An
// unspecified kind is rejected so the client never silently no-ops a typo.
func applyRouteTargetOp(b *vrfbgp.Binding, op *v1.RouteTargetOp) error {
	switch op.GetKind() {
	case v1.RouteTargetOp_KIND_ADD:
		return addRouteTarget(b, op.GetFamily(), op.GetRouteTarget())
	case v1.RouteTargetOp_KIND_REMOVE:
		rt := op.GetRouteTarget()
		if rt == nil {
			return fmt.Errorf("REMOVE op requires route_target")
		}
		return removeRouteTarget(b, op.GetFamily(), rt.GetRt(), rt.GetDirection())
	default:
		return fmt.Errorf("op.kind is required (got %s)", op.GetKind())
	}
}

// directionFilter parses a direction string for ListRouteTargets. An empty
// string returns 0 ("no narrowing", show every RT). Any explicit direction
// (import / export / both) returns its bitmask so the caller's filter is
// applied verbatim. With Direction.Has's bitmask containment, an "import"
// filter naturally includes RTs declared as "both" (import bit set), and a
// "both" filter selects only RTs with both bits set -- the strict
// bidirectional view. Operators wanting "everything" pass no filter.
func directionFilter(s string) (vrfbgp.Direction, error) {
	if s == "" {
		return 0, nil
	}
	return vrfbgp.ParseDirection(s)
}
