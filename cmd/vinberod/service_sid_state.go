package main

import (
	"net/netip"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const (
	behaviorEndDT4  = "End.DT4"
	behaviorEndDT6  = "End.DT6"
	behaviorEndDT46 = "End.DT46"
	behaviorEndDT2  = "End.DT2"
	behaviorEndDT2M = "End.DT2M"
)

// serviceSIDStateStore keeps the VRF or bridge domain of each auto-advertise
// service SID in the resource manager's state file.
type serviceSIDStateStore struct {
	res    *netresource.ResourceManager
	logger *zap.Logger
}

// ServiceSIDRecords returns the saved records. One that does not parse is
// skipped with a warning.
func (s serviceSIDStateStore) ServiceSIDRecords() []export.ServiceSIDRecord {
	recs := s.res.ServiceSIDs()
	out := make([]export.ServiceSIDRecord, 0, len(recs))
	for _, r := range recs {
		rec, ok := parseServiceSIDRecord(r)
		if !ok {
			s.logger.Warn("state file: service SID record cannot be read; skipping",
				zap.String("sid", r.SID), zap.String("vrf", r.VRF),
				zap.Uint16("bd_id", r.BdID), zap.String("behavior", r.Behavior))
			continue
		}
		out = append(out, rec)
	}
	return out
}

func parseServiceSIDRecord(r netresource.ManagedServiceSID) (export.ServiceSIDRecord, bool) {
	sid, err := netip.ParseAddr(r.SID)
	if err != nil {
		return export.ServiceSIDRecord{}, false
	}
	action, isL2, ok := behaviorAction(r.Behavior)
	if !ok {
		return export.ServiceSIDRecord{}, false
	}
	if isL2 && r.BdID == 0 {
		return export.ServiceSIDRecord{}, false
	}
	if !isL2 && r.VRF == "" {
		return export.ServiceSIDRecord{}, false
	}
	return export.ServiceSIDRecord{SID: sid, VRF: r.VRF, BdID: r.BdID, Action: action}, true
}

func (s serviceSIDStateStore) SaveServiceSIDRecords(recs []export.ServiceSIDRecord) error {
	out := make([]netresource.ManagedServiceSID, 0, len(recs))
	for _, r := range recs {
		behavior, ok := actionBehavior(r.Action)
		if !ok {
			s.logger.Warn("state file: unsupported service SID action; skipping",
				zap.String("sid", r.SID.String()), zap.String("vrf", r.VRF),
				zap.Uint16("bd_id", r.BdID), zap.Uint8("action", r.Action))
			continue
		}
		out = append(out, netresource.ManagedServiceSID{
			SID:      r.SID.String(),
			VRF:      r.VRF,
			BdID:     r.BdID,
			Behavior: behavior,
		})
	}
	return s.res.SaveServiceSIDs(out)
}

func behaviorAction(b string) (uint8, bool, bool) {
	switch b {
	case behaviorEndDT4:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), false, true
	case behaviorEndDT6:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), false, true
	case behaviorEndDT46:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46), false, true
	case behaviorEndDT2:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2), true, true
	case behaviorEndDT2M:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M), true, true
	}
	return 0, false, false
}

func actionBehavior(a uint8) (string, bool) {
	switch v1.Srv6LocalAction(a) {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4:
		return behaviorEndDT4, true
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6:
		return behaviorEndDT6, true
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46:
		return behaviorEndDT46, true
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2:
		return behaviorEndDT2, true
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M:
		return behaviorEndDT2M, true
	default:
		return "", false
	}
}

func reserveSavedServiceSIDs(cfg *config.Config, vrfBgpMgr *vrfbgp.Manager, locatorMgr *locator.Manager, records *export.ServiceSIDRecords, retained *export.RetainedSIDs) {
	if records == nil {
		return
	}
	savedLoc := func(vrf string) string { return records.SavedL3Locator(locatorMgr, vrf) }
	targets := collectServiceSIDTargets(cfg, vrfBgpMgr, savedLoc)
	if !cfg.Setting.GracefulRestart.Enabled {
		retained.SweepInactive(targets, vrfBgpMgr)
	}
	records.ReserveTargets(locatorMgr, targets)
}

// collectServiceSIDTargets lists the service SIDs the boot enables, with the
// locator each is cut from. savedLoc names the locator of the saved SIDs of
// an L3 VRF, the one an IRB-only L3 VRF without default_locator takes
// (Exporter.EnsureIRBL3SIDs); nil names none.
func collectServiceSIDTargets(cfg *config.Config, vrfBgpMgr *vrfbgp.Manager, savedLoc func(string) string) []export.ServiceSIDTarget {
	var targets []export.ServiceSIDTarget
	for _, b := range vrfBgpMgr.List() {
		if b.DefaultLocator == "" || b.FamiliesPending() {
			continue
		}
		if cfg.BGP.Global.AutoAdvertise && len(b.Redistribute) > 0 && b.EndpointBehavior == 0 {
			targets = append(targets,
				export.ServiceSIDTarget{VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), LocatorName: b.DefaultLocator},
				export.ServiceSIDTarget{VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), LocatorName: b.DefaultLocator},
			)
			if b.EVPNRT5.Enabled && b.EVPNRT5.UseDT46 {
				targets = append(targets, export.ServiceSIDTarget{
					VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46), LocatorName: b.DefaultLocator,
				})
			}
		}
		if cfg.BGP.Global.EVPNAutoAdvertise && len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
			if v, ok := vrfBgpMgr.VRF().Get(b.VRFName); ok && v.Bridge != nil && v.Bridge.BdID != 0 {
				targets = append(targets,
					export.ServiceSIDTarget{VRF: b.VRFName, BdID: v.Bridge.BdID, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2), LocatorName: b.DefaultLocator},
					export.ServiceSIDTarget{VRF: b.VRFName, BdID: v.Bridge.BdID, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M), LocatorName: b.DefaultLocator},
				)
				if cfg.BGP.Global.AutoAdvertise && v.IRB != nil && v.IRB.L3VRF != "" {
					targets = appendIRBL3SIDTargets(targets, vrfBgpMgr, v.IRB.L3VRF, b.DefaultLocator, savedLoc)
				}
			}
		}
	}
	return targets
}

func appendIRBL3SIDTargets(targets []export.ServiceSIDTarget, vrfBgpMgr *vrfbgp.Manager, l3VRFName, fallbackLoc string, savedLoc func(string) string) []export.ServiceSIDTarget {
	l3b, ok := vrfBgpMgr.Get(l3VRFName)
	if !ok || l3b.EndpointBehavior != 0 || l3b.FamiliesPending() {
		return targets
	}
	locName := l3b.DefaultLocator
	if locName == "" && savedLoc != nil {
		locName = savedLoc(l3VRFName)
	}
	if locName == "" {
		locName = fallbackLoc
	}
	if locName == "" {
		return targets
	}
	targets = append(targets,
		export.ServiceSIDTarget{VRF: l3VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), LocatorName: locName},
		export.ServiceSIDTarget{VRF: l3VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), LocatorName: locName},
	)
	if l3b.EVPNRT5.UseDT46 {
		targets = append(targets, export.ServiceSIDTarget{
			VRF: l3VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46), LocatorName: locName,
		})
	}
	return targets
}

func finishBootServiceSIDs(bc *bgpComponents, locatorMgr *locator.Manager) {
	if bc.serviceSIDRecords == nil {
		return
	}
	bc.serviceSIDRecords.ReleaseUnclaimed(locatorMgr)
	active := make(map[netip.Addr]struct{})
	for _, sid := range bc.exporter.ActiveServiceSIDs() {
		active[sid] = struct{}{}
	}
	for _, sid := range bc.evpnExporter.ActiveServiceSIDs() {
		active[sid] = struct{}{}
	}
	for _, sid := range bc.retainedSIDs.ActiveSIDs() {
		active[sid] = struct{}{}
	}
	bc.serviceSIDRecords.PruneInactive(active)
}
