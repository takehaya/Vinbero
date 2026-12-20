package server

import (
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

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
	// replayFDB re-runs a bridge's existing kernel FDB through the RT2 path
	// (FDBWatcher.DumpBridge), so a bridge already holding MACs advertises them.
	replayFDB func(ifindex int) error
	logger    *zap.Logger
}

// NewEvpnCoordinator wires the coordinator. exporter is the EVPNExporter,
// facet resolves a VRF name to its bridge facet (a closure over
// vrf.Manager.Get), replayFDB is FDBWatcher.DumpBridge.
func NewEvpnCoordinator(exporter EvpnBridgeHook, facet func(vrfName string) (vrf.Bridge, bool), replayFDB func(ifindex int) error, logger *zap.Logger) *EvpnCoordinator {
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
	br, ok := c.facet(b.VRFName)
	if !ok {
		c.logger.Debug("EVPN binding has no bridge facet yet",
			zap.String("vrf", b.VRFName))
		return nil
	}
	enabled, err := c.exporter.ApplyBD(b, br.BdID, br.Ifindex)
	if err != nil {
		return err
	}
	if !enabled {
		// Already enabled with the same advertisements: its RT2s are the
		// MACs the exporter follows, so no FDB replay. ApplyBD has still
		// looked each remembered MAC up in fdb_map.
		return nil
	}
	if err := c.replayFDB(int(br.Ifindex)); err != nil {
		// Replay MACs already in the bridge's FDB (e.g. a pre-existing bridge) so
		// they advertise as RT2. Non-fatal: live events still cover anything
		// learned after this.
		c.logger.Warn("replay bridge FDB for EVPN RT2 auto-advertise",
			zap.String("vrf", b.VRFName), zap.Uint16("bd_id", br.BdID),
			zap.String("bridge", br.Name), zap.Error(err))
	}
	return nil
}

// EnableOrWarn is Enable for a caller that has no request to fail: the boot
// pass and VrfBridgeAttach (the bridge is usable without auto-advertise). A
// failure is logged.
func (c *EvpnCoordinator) EnableOrWarn(b vrfbgp.Binding) {
	if err := c.Enable(b); err != nil {
		c.logger.Warn("enable EVPN auto-advertise for bridge domain",
			zap.String("vrf", b.VRFName), zap.Error(err))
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
