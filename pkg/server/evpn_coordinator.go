package server

import (
	"net"
	"net/netip"

	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// EvpnIRBHook configures or clears Symmetric EVPN IRB Dual-TLV RT2 origination
// for a bridge domain. *export.EVPNExporter satisfies it.
type EvpnIRBHook interface {
	SetBDIRB(bdID uint16, cfg *export.BDIRBExportConfig)
	ClearBDIRB(bdID uint16)
}

// NeighRegistrar is the NeighWatcher surface driven by IRB lifecycle.
// *netlinkwatch.NeighWatcher satisfies it; tests use a fake.
type NeighRegistrar interface {
	RegisterSVI(sviIfindex int, bdID uint16, ignoreIPs []netip.Addr, ignoreMAC net.HardwareAddr)
	UnregisterSVI(sviIfindex int)
	DumpSVI(sviIfindex int) error
}

// IRBL3SIDProvider ensures or releases L3 VRF service SIDs and export RTs for
// Symmetric EVPN IRB Dual-TLV RT2 origination. *export.Exporter satisfies it.
type IRBL3SIDProvider interface {
	EnsureIRBL3SIDs(l3VRFName, fallbackLocator string) (export.L3IRBExportInfo, error)
	ReleaseIRBL3SIDs(l3VRFName string)
}

func irbIgnoreParams(irb vrf.IRB) ([]netip.Addr, net.HardwareAddr) {
	var ips []netip.Addr
	if irb.AnycastIPv4 != "" {
		if p, err := netip.ParsePrefix(irb.AnycastIPv4); err == nil {
			ips = append(ips, p.Addr().Unmap())
		}
	}
	if irb.AnycastIPv6 != "" {
		if p, err := netip.ParsePrefix(irb.AnycastIPv6); err == nil {
			ips = append(ips, p.Addr().Unmap())
		}
	}
	hw, _ := net.ParseMAC(irb.AnycastMAC)
	return ips, hw
}

// EvpnBridgeHook enables or disables EVPN auto-advertise (RT2 + RT3) for a
// bridge domain as its bridge facet is attached or detached. bdID and
// bridgeIfindex come from the VRF's bridge facet.
// *pkg/bgp/export.EVPNExporter satisfies it; it is nil unless EVPN
// auto-advertise is on.
type EvpnBridgeHook interface {
	// CheckBD reports why ApplyBD would refuse b before it installs
	// anything, or nil. It changes nothing.
	CheckBD(b vrfbgp.Binding, bdID uint16) error
	// ApplyBD enables the bridge domain, or brings an enabled one up to
	// date with b; enabled reports a (re-)enable, after which the bridge's
	// FDB must be replayed. An error leaves the bridge domain as it was.
	ApplyBD(b vrfbgp.Binding, bdID uint16, bridgeIfindex uint32) (enabled bool, err error)
	DisableBD(bdID uint16)
	// SIDsForBD returns the sid_function_map keys the exporter installed for the
	// bd (End.DT2U + End.DT2M), so VrfBridgeDetach can exclude these
	// lifecycle-owned SIDs from its reference check. nil for a bd that is not
	// enabled.
	SIDsForBD(bdID uint16) []string
}

// EvpnCoordinator drives EVPN auto-advertise (RT2 + RT3) for a VRF's bridge
// domain. A bridge domain may auto-advertise only when the VRF carries BOTH a
// bridge facet and a binding with EVPN export RTs, so every mutation that can
// change either side (VrfBridgeAttach / VrfBridgeDetach, VrfBgpBind /
// VrfBgpUnbind, RT mutations through commitBinding, and the boot pass) calls
// Enable or Disable here. Every bind of a binding with EVPN export RTs calls
// Enable, changed or not: the exporter decides what changed, and a bind of
// the same binding pushes again what failed to go out before. Centralizing the enable (EnableBD + FDB replay)
// sequence in one place keeps the replay ordering and the teardown symmetric
// regardless of which side of the VRF changed.
//
// It is nil unless EVPN auto-advertise is on; callers nil-check before use.
type EvpnCoordinator struct {
	exporter EvpnBridgeHook
	// facet resolves a VRF name to its bridge facet (bd_id + bridge ifindex +
	// device name); ok=false when the VRF has no bridge attached yet.
	facet func(vrfName string) (vrf.Bridge, bool)
	// replayFDB re-runs the existing kernel FDB of bridges through the RT2
	// path (FDBWatcher.DumpBridge), so a bridge already holding MACs
	// advertises them. One call lists the FDB once for all the bridges.
	replayFDB func(ifindexes ...int) error
	// Optional Symmetric EVPN IRB wiring (set via SetIRB).
	vrfMgr     *vrf.Manager
	bindings   BindingGetter
	l3Provider IRBL3SIDProvider
	neigh      NeighRegistrar
	logger     *zap.Logger
}

// SetIRB wires the VRF manager, binding registry, L3 SID provider, and SVI
// neighbor watcher needed to synchronize Symmetric EVPN IRB Dual-TLV RT2 export.
func (c *EvpnCoordinator) SetIRB(vrfMgr *vrf.Manager, bindings BindingGetter, l3Provider IRBL3SIDProvider, neigh NeighRegistrar) {
	c.vrfMgr = vrfMgr
	c.bindings = bindings
	c.l3Provider = l3Provider
	c.neigh = neigh
}

// NewEvpnCoordinator wires the coordinator. exporter is the EVPNExporter,
// facet resolves a VRF name to its bridge facet (a closure over
// vrf.Manager.Get), replayFDB is FDBWatcher.DumpBridge.
func NewEvpnCoordinator(exporter EvpnBridgeHook, facet func(vrfName string) (vrf.Bridge, bool), replayFDB func(ifindexes ...int) error, logger *zap.Logger) *EvpnCoordinator {
	return &EvpnCoordinator{
		exporter:  exporter,
		facet:     facet,
		replayFDB: replayFDB,
		logger:    logger.Named("evpn.coordinator"),
	}
}

// Check reports why Enable would refuse the binding before it installs
// anything (no RD, an unknown locator), or nil. A VRF without a bridge facet
// has nothing to check.
func (c *EvpnCoordinator) Check(b vrfbgp.Binding) error {
	br, ok := c.facet(b.VRFName)
	if !ok {
		return nil
	}
	return c.exporter.CheckBD(b, br.BdID)
}

// Enable turns on EVPN auto-advertise for the binding's bridge domain, or
// brings it up to date with the binding, and replays the bridge's existing
// FDB as RT2 when the exporter (re-)enabled it. The bridge domain (bd_id +
// ifindex) comes from the VRF's bridge facet; when the VRF has no facet yet it
// is a no-op -- VrfBridgeAttach calls Enable again when the bridge arrives.
// The exporter's error is returned, and leaves the bridge domain as it was. A
// replay failure is only logged: live FDB events still cover what is learned
// afterwards.
func (c *EvpnCoordinator) Enable(b vrfbgp.Binding) error {
	br, enabled, err := c.applyBD(b)
	if err != nil || !enabled {
		return err
	}
	if err := c.replayFDB(int(br.Ifindex)); err != nil {
		// Replay MACs already in the bridge's FDB (e.g. a pre-existing bridge) so
		// they advertise as RT2. Non-fatal: live events still cover anything
		// learned after this.
		c.logger.Warn("replay bridge FDB for EVPN RT2 auto-advertise",
			zap.String("vrf", b.VRFName), zap.Uint16("bd_id", br.BdID),
			zap.String("bridge", br.Name), zap.Error(err))
	}
	c.syncIRBForVRFWithFallback(b.VRFName, b.DefaultLocator)
	return nil
}

// applyBD reports whether the caller needs to replay the bridge FDB and
// then sync IRB. An unchanged binding only needs the IRB sync, done here.
func (c *EvpnCoordinator) applyBD(b vrfbgp.Binding) (vrf.Bridge, bool, error) {
	br, ok := c.facet(b.VRFName)
	if !ok {
		c.logger.Debug("EVPN binding has no bridge facet yet",
			zap.String("vrf", b.VRFName))
		return br, false, nil
	}
	enabled, err := c.exporter.ApplyBD(b, br.BdID, br.Ifindex)
	if err != nil {
		return br, false, err
	}
	if !enabled {
		// Already enabled with the same advertisements: its RT2s are the
		// MACs the exporter follows, so no FDB replay. ApplyBD has still
		// looked each remembered MAC up in fdb_map. Still sync IRB in case
		// L3 VRF export state changed since the last bind.
		c.syncIRBForVRFWithFallback(b.VRFName, b.DefaultLocator)
	}
	return br, enabled, nil
}

// SyncIRBForVRF synchronizes NeighWatcher registration, L3 VRF service SIDs,
// and EVPNExporter IRB Dual-TLV RT2 state for vrfName's bridge facet.
// L3 SID resolution runs OUTSIDE EVPNExporter.mu (Lock Ordering DAG).
func (c *EvpnCoordinator) SyncIRBForVRF(vrfName string) {
	if c == nil {
		return
	}
	var fallbackLoc string
	if c.bindings != nil {
		if b, bound := c.bindings.Get(vrfName); bound {
			fallbackLoc = b.DefaultLocator
		}
	}
	c.syncIRBForVRFWithFallback(vrfName, fallbackLoc)
}

func (c *EvpnCoordinator) syncIRBForVRFWithFallback(vrfName, fallbackLocator string) {
	if c == nil || c.vrfMgr == nil {
		return
	}
	v, ok := c.vrfMgr.Get(vrfName)
	if !ok || v.Bridge == nil {
		return
	}
	irbHook, _ := c.exporter.(EvpnIRBHook)
	if v.IRB == nil {
		if c.neigh != nil {
			c.neigh.UnregisterSVI(int(v.Bridge.Ifindex))
		}
		if irbHook != nil {
			irbHook.ClearBDIRB(v.Bridge.BdID)
		}
		return
	}
	if c.neigh != nil {
		ignoreIPs, ignoreMAC := irbIgnoreParams(*v.IRB)
		c.neigh.RegisterSVI(int(v.Bridge.Ifindex), v.Bridge.BdID, ignoreIPs, ignoreMAC)
	}
	asymmetric := v.IRB.IsAsymmetric()
	var l3Info export.L3IRBExportInfo
	if !asymmetric && c.l3Provider != nil {
		info, err := c.l3Provider.EnsureIRBL3SIDs(v.IRB.L3VRF, fallbackLocator)
		if err != nil {
			c.logger.Warn("resolve L3 VRF SIDs for EVPN IRB; continuing with L2-only RT2",
				zap.String("vrf", vrfName), zap.String("l3_vrf", v.IRB.L3VRF), zap.Error(err))
		} else {
			l3Info = info
		}
	}
	if irbHook != nil {
		irbHook.SetBDIRB(v.Bridge.BdID, &export.BDIRBExportConfig{
			L3VRFName:  v.IRB.L3VRF,
			RouterMAC:  v.IRB.AnycastMAC,
			L3Info:     l3Info,
			Asymmetric: asymmetric,
		})
	}
	if c.neigh != nil && (asymmetric || l3Info.Ready) {
		if err := c.neigh.DumpSVI(int(v.Bridge.Ifindex)); err != nil {
			c.logger.Warn("replay SVI neighbors for EVPN IRB RT2",
				zap.String("vrf", vrfName), zap.Uint16("bd_id", v.Bridge.BdID),
				zap.String("bridge", v.Bridge.Name), zap.Error(err))
		}
	}
}

// SyncIRBForL3VRF refreshes IRB export state on every bridge VRF whose IRB
// facet targets l3VRFName (called when l3VRFName's BGP binding changes).
func (c *EvpnCoordinator) SyncIRBForL3VRF(l3VRFName string) {
	if c == nil || c.vrfMgr == nil || l3VRFName == "" {
		return
	}
	for _, eviName := range c.vrfMgr.IRBReferencingL3VRF(l3VRFName) {
		c.SyncIRBForVRF(eviName)
	}
}

// ClearIRBForVRF tears down SVI neighbor watching and Dual-TLV RT2 origination
// for a detached IRB facet, releasing IRB-only L3 SIDs when no EVI remains on
// prevL3VRF.
func (c *EvpnCoordinator) ClearIRBForVRF(bdID uint16, sviIfindex int, prevL3VRF string) {
	if c == nil {
		return
	}
	if c.neigh != nil && sviIfindex > 0 {
		c.neigh.UnregisterSVI(sviIfindex)
	}
	if irbHook, ok := c.exporter.(EvpnIRBHook); ok && bdID != 0 {
		irbHook.ClearBDIRB(bdID)
	}
	c.ReleaseUnusedIRBL3(prevL3VRF)
}

// ReleaseUnusedIRBL3 releases IRB-only L3 SIDs for l3VRFName if no bridge VRF
// still references it via Symmetric IRB.
func (c *EvpnCoordinator) ReleaseUnusedIRBL3(l3VRFName string) {
	if c == nil || c.vrfMgr == nil || c.l3Provider == nil || l3VRFName == "" {
		return
	}
	if len(c.vrfMgr.SymmetricIRBReferencingL3VRF(l3VRFName)) == 0 {
		c.l3Provider.ReleaseIRBL3SIDs(l3VRFName)
	}
}

// ReplayFDB runs the FDB of the bridges of vrfNames through the RT2 path
// again, in one replay that lists the FDB once, so a MAC a bridge holds that
// was refused while fdb_map had another entry for it is installed and
// advertised once that entry is gone. A VRF without a bridge facet is passed
// by; a failure is logged and returned, for the caller to try again.
func (c *EvpnCoordinator) ReplayFDB(vrfNames ...string) error {
	if c == nil {
		return nil
	}
	ifindexes := make([]int, 0, len(vrfNames))
	for _, name := range vrfNames {
		if br, ok := c.facet(name); ok {
			ifindexes = append(ifindexes, int(br.Ifindex))
		}
	}
	return c.replayBridges(ifindexes)
}

func (c *EvpnCoordinator) replayBridges(ifindexes []int) error {
	if len(ifindexes) == 0 {
		return nil
	}
	if err := c.replayFDB(ifindexes...); err != nil {
		c.logger.Warn("replay bridge FDB for EVPN RT2 auto-advertise",
			zap.Ints("bridge_ifindexes", ifindexes), zap.Error(err))
		return err
	}
	return nil
}

// EnableOrWarn logs each failed enable and replays all newly enabled
// bridges together. At boot this costs one FDB dump for the whole pass.
func (c *EvpnCoordinator) EnableOrWarn(bindings ...vrfbgp.Binding) {
	var ifindexes []int
	var enabled []vrfbgp.Binding
	for _, b := range bindings {
		br, replay, err := c.applyBD(b)
		if err != nil {
			c.logger.Warn("enable EVPN auto-advertise for bridge domain",
				zap.String("vrf", b.VRFName), zap.Error(err))
			continue
		}
		if replay {
			ifindexes = append(ifindexes, int(br.Ifindex))
			enabled = append(enabled, b)
		}
	}
	_ = c.replayBridges(ifindexes)
	for _, b := range enabled {
		c.syncIRBForVRFWithFallback(b.VRFName, b.DefaultLocator)
	}
}

// Restore enables prev again after the binding that replaced it was refused.
// When prev cannot be enabled (its locator is gone), the bridge domain is
// disabled instead of left advertising the refused binding.
func (c *EvpnCoordinator) Restore(prev vrfbgp.Binding) {
	if err := c.Enable(prev); err != nil {
		c.logger.Warn("restore EVPN auto-advertise of the earlier binding; the bridge domain stays without it",
			zap.String("vrf", prev.VRFName), zap.Error(err))
		c.DisableVRF(prev.VRFName)
	}
}

// DisableVRF is Disable for the bridge domain of vrfName's bridge facet; a
// no-op for a VRF without one.
func (c *EvpnCoordinator) DisableVRF(vrfName string) {
	if br, ok := c.facet(vrfName); ok {
		c.Disable(br.BdID)
	}
}

// Disable tears down a bridge domain's EVPN auto-advertise (withdraw RT2/RT3,
// release SIDs). It takes the bd_id rather than a VRF name because both
// callers act on pre-mutation state: VrfBridgeDetach captures the facet's bd
// before removing it, and VrfBgpUnbind captures it before the binding goes. A
// no-op for a BD the exporter has not enabled, so calling it from either side
// is safe.
func (c *EvpnCoordinator) Disable(bdID uint16) {
	if bdID == 0 {
		return
	}
	c.exporter.DisableBD(bdID)
}

// SIDsForBD returns the sid_function_map keys the exporter installed for the
// bridge domain, so VrfBridgeDetach can exclude them from its reference check.
func (c *EvpnCoordinator) SIDsForBD(bdID uint16) []string {
	return c.exporter.SIDsForBD(bdID)
}
