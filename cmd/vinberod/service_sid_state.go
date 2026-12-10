package main

import (
	"net/netip"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/netresource"
)

const (
	behaviorEndDT4 = "End.DT4"
	behaviorEndDT6 = "End.DT6"
)

// serviceSIDStateStore keeps the VRF of each auto-advertise service SID in
// the resource manager's state file.
type serviceSIDStateStore struct {
	res    *netresource.ResourceManager
	logger *zap.Logger
}

// ServiceSIDRecords returns the saved records. One that does not parse is
// skipped with a warning: without its record no VRF takes the SID back,
// and the graceful restart sweep removes it.
func (s serviceSIDStateStore) ServiceSIDRecords() []export.ServiceSIDRecord {
	recs := s.res.ServiceSIDs()
	out := make([]export.ServiceSIDRecord, 0, len(recs))
	for _, r := range recs {
		sid, err := netip.ParseAddr(r.SID)
		action, ok := behaviorAction(r.Behavior)
		if err != nil || !ok || r.VRF == "" {
			s.logger.Warn("state file: service SID record cannot be read; no VRF takes that SID back",
				zap.String("sid", r.SID), zap.String("vrf", r.VRF), zap.String("behavior", r.Behavior))
			continue
		}
		out = append(out, export.ServiceSIDRecord{SID: sid, VRF: r.VRF, VRFID: r.VRFID, Action: action})
	}
	return out
}

func (s serviceSIDStateStore) SaveServiceSIDRecords(recs []export.ServiceSIDRecord) error {
	out := make([]netresource.ManagedServiceSID, 0, len(recs))
	for _, r := range recs {
		out = append(out, netresource.ManagedServiceSID{SID: r.SID.String(), VRF: r.VRF, VRFID: r.VRFID, Behavior: actionBehavior(r.Action)})
	}
	return s.res.SaveServiceSIDs(out)
}

func behaviorAction(b string) (uint8, bool) {
	switch b {
	case behaviorEndDT4:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4), true
	case behaviorEndDT6:
		return uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6), true
	}
	return 0, false
}

func actionBehavior(a uint8) string {
	if a == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4) {
		return behaviorEndDT4
	}
	return behaviorEndDT6
}
