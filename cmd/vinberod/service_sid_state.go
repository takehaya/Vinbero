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
		out = append(out, netresource.ManagedServiceSID{
			SID:      r.SID.String(),
			VRF:      r.VRF,
			BdID:     r.BdID,
			Behavior: actionBehavior(r.Action),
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
	case behaviorEndDT2:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2), true, true
	case behaviorEndDT2M:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M), true, true
	}
	return 0, false, false
}

func actionBehavior(a uint8) string {
	switch v1.Srv6LocalAction(a) {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4:
		return behaviorEndDT4
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6:
		return behaviorEndDT6
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2:
		return behaviorEndDT2
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M:
		return behaviorEndDT2M
	default:
		return behaviorEndDT6
	}
}

// reserveSavedServiceSIDs pre-reserves saved service SID functions for active
// boot-time L3 and EVPN bindings before plugins or exporters auto-allocate, so
// a newly-added VRF or bridge domain cannot steal a saved SID belonging to an
// existing one enabled later in the boot loop.
func reserveSavedServiceSIDs(cfg *config.Config, vrfBgpMgr *vrfbgp.Manager, locatorMgr *locator.Manager, records *export.ServiceSIDRecords) {
	if records == nil || locatorMgr == nil || vrfBgpMgr == nil {
		return
	}
	targets := collectServiceSIDTargets(cfg, vrfBgpMgr)
	records.ReserveTargets(locatorMgr, targets)
}

func collectServiceSIDTargets(cfg *config.Config, vrfBgpMgr *vrfbgp.Manager) []export.ServiceSIDTarget {
	var targets []export.ServiceSIDTarget
	for _, b := range vrfBgpMgr.List() {
		if b.DefaultLocator == "" {
			continue
		}
		if cfg.BGP.Global.AutoAdvertise && len(b.Redistribute) > 0 && b.EndpointBehavior == 0 {
			targets = append(targets,
				export.ServiceSIDTarget{VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), LocatorName: b.DefaultLocator},
				export.ServiceSIDTarget{VRF: b.VRFName, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), LocatorName: b.DefaultLocator},
			)
		}
		if cfg.BGP.Global.EVPNAutoAdvertise && len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
			if v, ok := vrfBgpMgr.VRF().Get(b.VRFName); ok && v.Bridge != nil && v.Bridge.BdID != 0 {
				targets = append(targets,
					export.ServiceSIDTarget{VRF: b.VRFName, BdID: v.Bridge.BdID, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2), LocatorName: b.DefaultLocator},
					export.ServiceSIDTarget{VRF: b.VRFName, BdID: v.Bridge.BdID, Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M), LocatorName: b.DefaultLocator},
				)
			}
		}
	}
	return targets
}

// finishBootServiceSIDs releases any pre-reserved SIDs not claimed during boot
// and prunes records for VRFs or bridge domains no longer active.
func finishBootServiceSIDs(bc *bgpComponents, locatorMgr *locator.Manager) {
	if bc == nil || bc.serviceSIDRecords == nil {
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
