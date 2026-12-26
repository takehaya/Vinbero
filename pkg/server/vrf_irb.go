package server

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// VrfIrbAttach attaches Symmetric EVPN IRB to a VRF's bridge facet (SVI),
// configures the bridge via IRBOps, and reconciles bd_irb_gw_map + irb_policy_map.
func (s *VrfServer) VrfIrbAttach(
	_ context.Context,
	req *connect.Request[v1.VrfIrbAttachRequest],
) (*connect.Response[v1.VrfIrbAttachResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	vrfName := req.Msg.GetVrfName()
	in := req.Msg.GetIrb()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("vrf_name is required"))
	}
	if in == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("irb is required"))
	}
	if s.irbs == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("IRB operations are not configured"))
	}

	var prevIRB *vrf.IRB
	var bridgeName string
	var prevBdID uint16
	if cur, ok := s.mgr.Get(vrfName); ok {
		if cur.IRB != nil {
			cp := *cur.IRB
			prevIRB = &cp
		}
		if cur.Bridge != nil {
			bridgeName = cur.Bridge.Name
			prevBdID = cur.Bridge.BdID
		}
	}

	attached, err := s.mgr.AttachIRB(vrfName, vrf.IRB{
		L3VRF:            in.GetL3Vrf(),
		AnycastMAC:       in.GetAnycastMac(),
		AnycastIPv4:      in.GetAnycastIpv4(),
		AnycastIPv6:      in.GetAnycastIpv6(),
		Mode:             in.GetMode(),
		ArpNdSuppression: in.GetArpNdSuppression(),
	}, s.irbs)
	if err != nil {
		// ConfigureIRB may have partially mutated and rolled back bridge
		// master/MAC/addresses, flushing kernel SVI neighbors; restore them.
		if prevIRB != nil && prevIRB.EffectiveArpNdSuppression() && s.irbNeigh != nil && prevBdID != 0 {
			s.irbNeigh.SyncIRBNeighborsForBD(prevBdID)
		}
		return nil, mapIRBAttachError(err)
	}
	if bridgeName == "" && attached.Bridge != nil {
		bridgeName = attached.Bridge.Name
	}
	if prevBdID == 0 && attached.Bridge != nil {
		prevBdID = attached.Bridge.BdID
	}

	undo := func() error {
		if prevIRB == nil {
			// The facet goes only with the IRB: a teardown that fails
			// (its state write too) leaves the IRB on the bridge and its
			// record, which the facet must then still show.
			if err := s.irbs.TeardownIRB(bridgeName); err != nil {
				return err
			}
			s.mgr.RemoveIRB(vrfName)
			return nil
		}
		if err := s.irbs.ConfigureIRB(bridgeName, prevIRB.L3VRF, prevIRB.AnycastMAC, prevIRB.AnycastIPv4, prevIRB.AnycastIPv6, vrfName, prevIRB.Mode, prevIRB.ArpNdSuppression); err != nil {
			return err
		}
		if _, err := s.mgr.SetIRB(vrfName, *prevIRB); err != nil {
			return err
		}
		if prevIRB.EffectiveArpNdSuppression() && s.irbNeigh != nil && prevBdID != 0 {
			s.irbNeigh.SyncIRBNeighborsForBD(prevBdID)
		}
		return nil
	}
	if err := s.reconcileOrRollback(undo); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if cur, ok := s.mgr.Get(vrfName); ok {
		attached = cur
	}
	s.syncIRBAfterAttachLocked(vrfName, attached, prevIRB)
	var l3VRFs []string
	if prevIRB != nil {
		l3VRFs = append(l3VRFs, prevIRB.L3VRF)
	}
	if attached.IRB != nil {
		l3VRFs = append(l3VRFs, attached.IRB.L3VRF)
	}
	s.replayIRBHostRoutes(l3VRFs...)
	return connect.NewResponse(&v1.VrfIrbAttachResponse{Vrf: vrfToProto(attached)}), nil
}

// replayIRBHostRoutes asks for a replay of the EVPN loc-rib when one of
// l3VRFs takes the host routes of Dual-TLV RT2s by its vpnv4 / vpnv6 import
// RTs, which it does only while a Symmetric IRB facet routes into it
// (vrfbgp.Binding.IRBHostRouteRTFamily): attaching or detaching such a facet
// changes where those routes go, and the import filter itself is unchanged,
// so nothing else re-evaluates them. An L3 VRF with EVPN import RTs takes
// them either way and needs no replay.
func (s *VrfServer) replayIRBHostRoutes(l3VRFs ...string) {
	if s.requestReplay == nil || s.bindings == nil {
		return
	}
	for _, name := range l3VRFs {
		b, bound := s.bindings.Get(name)
		if !bound {
			continue
		}
		for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
			if b.IRBHostRouteRTFamily(vrfbgp.DirectionImport, fam) == fam && len(b.IRBHostRouteRTs(vrfbgp.DirectionImport, fam)) > 0 {
				s.requestReplay([]bgp.Family{bgp.FamilyEVPN})
				return
			}
		}
	}
}

func (s *VrfServer) syncIRBAfterAttachLocked(vrfName string, attached vrf.VRF, prevIRB *vrf.IRB) {
	if s.neigh != nil && attached.Bridge != nil && attached.IRB != nil {
		ignoreIPs, ignoreMAC := irbIgnoreParams(*attached.IRB)
		s.neigh.RegisterSVI(int(attached.Bridge.Ifindex), attached.Bridge.BdID, ignoreIPs, ignoreMAC)
	}
	if s.evpn != nil {
		s.evpn.SyncIRBForVRF(vrfName)
		if prevIRB != nil && attached.IRB != nil {
			if prevIRB.L3VRF != attached.IRB.L3VRF || (!prevIRB.IsAsymmetric() && attached.IRB.IsAsymmetric()) {
				s.evpn.ReleaseUnusedIRBL3(prevIRB.L3VRF)
			}
		}
	}
	s.syncIRBNeighborsAfterAttachLocked(vrfName, attached, prevIRB)
}

func (s *VrfServer) syncIRBNeighborsAfterAttachLocked(vrfName string, attached vrf.VRF, prevIRB *vrf.IRB) {
	if attached.Bridge == nil || attached.IRB == nil {
		return
	}
	if attached.IRB.EffectiveArpNdSuppression() {
		if s.irbNeigh != nil {
			s.irbNeigh.SyncIRBNeighborsForBD(attached.Bridge.BdID)
		}
		if s.evpnReplay != nil && s.bindings != nil {
			if b, bound := s.bindings.Get(vrfName); bound && len(importRTsForFamily(b, bgp.FamilyEVPN)) > 0 {
				s.evpnReplay()
			}
		}
		return
	}
	if prevIRB != nil && prevIRB.EffectiveArpNdSuppression() && s.irbNeigh != nil {
		s.irbNeigh.ClearIRBNeighborsForBD(attached.Bridge.BdID, int(attached.Bridge.Ifindex))
	}
}

// VrfIrbDetach removes Symmetric EVPN IRB from a VRF's bridge facet:
// removes the XDP gateway entry first, then tears down the bridge SVI.
func (s *VrfServer) VrfIrbDetach(
	_ context.Context,
	req *connect.Request[v1.VrfIrbDetachRequest],
) (*connect.Response[v1.VrfIrbDetachResponse], error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	vrfName := req.Msg.GetVrfName()
	if vrfName == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("vrf_name is required"))
	}
	if s.irbs == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("IRB operations are not configured"))
	}
	v, ok := s.mgr.Get(vrfName)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("unknown VRF %q", vrfName))
	}
	if v.IRB == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("vrf %q carries no IRB facet", vrfName))
	}
	if v.Bridge == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("vrf %q carries no bridge facet", vrfName))
	}

	prevIRB := *v.IRB
	bridgeName := v.Bridge.Name
	s.mgr.RemoveIRB(vrfName)
	undo := func() error {
		_, err := s.mgr.SetIRB(vrfName, prevIRB)
		return err
	}
	if err := s.reconcileOrRollback(undo); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if err := s.irbs.TeardownIRB(bridgeName); err != nil {
		if _, rerr := s.mgr.SetIRB(vrfName, prevIRB); rerr == nil {
			_ = s.reconcile()
			if prevIRB.EffectiveArpNdSuppression() && s.irbNeigh != nil {
				s.irbNeigh.SyncIRBNeighborsForBD(v.Bridge.BdID)
			}
		}
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("teardown IRB on bridge %s: %w", bridgeName, err))
	}
	if s.evpn != nil {
		s.evpn.ClearIRBForVRF(v.Bridge.BdID, int(v.Bridge.Ifindex), prevIRB.L3VRF)
	} else if s.neigh != nil {
		s.neigh.UnregisterSVI(int(v.Bridge.Ifindex))
	}
	if s.irbNeigh != nil {
		s.irbNeigh.ClearIRBNeighborsForBD(v.Bridge.BdID, int(v.Bridge.Ifindex))
	}
	s.replayIRBHostRoutes(prevIRB.L3VRF)
	return connect.NewResponse(&v1.VrfIrbDetachResponse{}), nil
}

// VrfIrbList returns all attached Symmetric EVPN IRB facets sorted by VRF name.
func (s *VrfServer) VrfIrbList(
	_ context.Context,
	_ *connect.Request[v1.VrfIrbListRequest],
) (*connect.Response[v1.VrfIrbListResponse], error) {
	vrfs := s.mgr.List()
	entries := make([]*v1.VrfIrbEntry, 0)
	for _, v := range vrfs {
		if v.IRB == nil || v.Bridge == nil {
			continue
		}
		l3ID, _ := s.mgr.IDForName(v.IRB.L3VRF)
		entries = append(entries, &v1.VrfIrbEntry{
			VrfName:    v.Name,
			BridgeName: v.Bridge.Name,
			BdId:       uint32(v.Bridge.BdID),
			SviIfindex: v.Bridge.Ifindex,
			L3VrfId:    l3ID,
			Irb: &v1.VrfIrb{
				L3Vrf:            v.IRB.L3VRF,
				AnycastMac:       v.IRB.AnycastMAC,
				AnycastIpv4:      v.IRB.AnycastIPv4,
				AnycastIpv6:      v.IRB.AnycastIPv6,
				Mode:             v.IRB.Mode,
				ArpNdSuppression: v.IRB.ArpNdSuppression,
			},
		})
	}
	return connect.NewResponse(&v1.VrfIrbListResponse{Irbs: entries}), nil
}

func mapIRBAttachError(err error) error {
	switch {
	case errors.Is(err, vrf.ErrUnknownVRF), errors.Is(err, vrf.ErrIRBL3VRFNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, vrf.ErrIRBNoBridge), errors.Is(err, vrf.ErrIRBL3VRFNoDevice),
		errors.Is(err, netresource.ErrIRBBridgeClosed):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, vrf.ErrIRBConflict):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, vrf.ErrIRBConfigure):
		return connect.NewError(connect.CodeInternal, err)
	default:
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
}
