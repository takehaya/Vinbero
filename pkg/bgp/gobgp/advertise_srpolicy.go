package gobgp

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

var _ bgp.SRPolicyController = (*Session)(nil)

// PushPolicy advertises a local SR Policy (SAFI 73) into the BGP RIB. The
// policy carries exactly one candidate path; its BGP path is
// recorded under the {color, endpoint, distinguisher} key so a later
// WithdrawPolicy removes that exact path.
func (s *Session) PushPolicy(_ context.Context, p bgp.SRPolicy) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeSRPolicyPath(p)
	if err != nil {
		return err
	}
	if err := s.addAndTrack(srv, path,
		srPolicyAdvKey(p.Color, p.Endpoint, p.Candidates[0].Distinguisher)); err != nil {
		return err
	}
	// Only the first segment must name a node: it is the outer destination
	// at the headend, and a later one may be a packed C-SID container.
	s.warnUnroutable("SR Policy", advAddr{"segment 0", p.Candidates[0].SegmentList[0].String()})
	return nil
}

// WithdrawPolicy removes a previously advertised SR Policy. Withdrawing one
// that was never advertised is a no-op so callers can withdraw
// idempotently.
func (s *Session) WithdrawPolicy(_ context.Context, key bgp.SRPolicyKey) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk := srPolicyAdvKey(key.Color, key.Endpoint, key.Distinguisher)
	s.advMu.Lock()
	defer s.advMu.Unlock()
	if _, ok := s.advertised[rk]; !ok {
		return nil
	}
	// Drop the tracking entry only after gobgp confirms the delete, so a
	// failed DeletePath leaves the policy still withdrawable on retry.
	if err := s.deleteLocalPathLocked(srv, rk); err != nil {
		return fmt.Errorf("withdraw SR Policy {color=%d, endpoint=%s, dist=%d}: %w",
			key.Color, key.Endpoint, key.Distinguisher, err)
	}
	s.forgetLocked(rk)
	return nil
}

// srPolicyAdvKey synthesizes the advertised-path tracking key for an SR
// Policy. The shared advertised map is keyed by bgp.RouteKey, so the
// {distinguisher, color, endpoint} tuple is encoded into the Prefix field.
func srPolicyAdvKey(color uint32, endpoint netip.Addr, distinguisher uint32) bgp.RouteKey {
	return bgp.RouteKey{
		Family: bgp.FamilySRPolicyIPv6,
		Prefix: fmt.Sprintf("srp:%d:%d:%s", distinguisher, color, endpoint),
	}
}

// encodeSRPolicyPath builds the gobgp Path for an SR Policy advertisement.
// It is the inverse of decodeSRPolicy: the {distinguisher, color, endpoint}
// NLRI plus an SR Policy Tunnel Encapsulation attribute (Tunnel Type 15)
// carrying the Preference (type 12) and a single Segment List (type 128) of
// Type B (SRv6) segments, with the route targets of the candidate or else
// NO_ADVERTISE (srPolicyReachAttr). The next hop rides in MP_REACH_NLRI.
func encodeSRPolicyPath(p bgp.SRPolicy) (*apiutil.Path, error) {
	if len(p.Candidates) != 1 {
		return nil, fmt.Errorf("SR Policy advertisement needs exactly one candidate path, got %d", len(p.Candidates))
	}
	cp := p.Candidates[0]
	if !p.Endpoint.Is6() {
		return nil, fmt.Errorf("SR Policy endpoint must be IPv6: %s", p.Endpoint)
	}
	if len(cp.SegmentList) == 0 {
		return nil, fmt.Errorf("SR Policy advertisement needs at least one transport segment")
	}
	if !p.AdvertiseNextHop.Is6() {
		return nil, fmt.Errorf("SR Policy next hop must be IPv6: %s", p.AdvertiseNextHop)
	}
	nlri, err := gobgppkt.NewSRPolicy(gobgppkt.RF_SR_POLICY_IPv6, gobgppkt.SRPolicyIPv6NLRILen,
		cp.Distinguisher, p.Color, p.Endpoint.AsSlice())
	if err != nil {
		return nil, fmt.Errorf("build SR Policy NLRI: %w", err)
	}

	if len(cp.SegmentMeta) > 0 && len(cp.SegmentMeta) != len(cp.SegmentList) {
		return nil, fmt.Errorf("SR Policy segment_meta length %d does not match segment_list length %d",
			len(cp.SegmentMeta), len(cp.SegmentList))
	}
	segments := make([]gobgppkt.TunnelEncapSubTLVInterface, 0, len(cp.SegmentList))
	for i, sid := range cp.SegmentList {
		if !sid.Is6() {
			return nil, fmt.Errorf("SR Policy transport SID must be IPv6: %s", sid)
		}
		seg, err := encodeSegmentTypeB(i, sid, cp.SegmentMeta)
		if err != nil {
			return nil, err
		}
		segments = append(segments, seg)
	}
	subTLVs := []gobgppkt.TunnelEncapSubTLVInterface{
		gobgppkt.NewTunnelEncapSubTLVSRPreference(0, cp.Preference),
		&gobgppkt.TunnelEncapSubTLVSRSegmentList{
			TunnelEncapSubTLV: gobgppkt.TunnelEncapSubTLV{Type: gobgppkt.ENCAP_SUBTLV_TYPE_SRSEGMENT_LIST},
			Segments:          segments,
		},
	}
	tunnel := gobgppkt.NewPathAttributeTunnelEncap([]*gobgppkt.TunnelEncapTLV{{
		Type:  gobgppkt.TUNNEL_TYPE_SR_POLICY,
		Value: subTLVs,
	}})

	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_SR_POLICY_IPv6,
		[]gobgppkt.PathNLRI{{NLRI: nlri}}, p.AdvertiseNextHop)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	reach, err := srPolicyReachAttr(cp.RouteTargets)
	if err != nil {
		return nil, err
	}
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeOrigin(0),
		reach,
		tunnel,
		mpReach,
	}
	return &apiutil.Path{Family: gobgppkt.RF_SR_POLICY_IPv6, Nlri: nlri, Attrs: attrs}, nil
}

// srPolicyReachAttr is the attribute that says which headends an SR Policy
// is for. RFC 9830 Section 4.2.1 has a receiver treat an SR Policy update
// with neither the NO_ADVERTISE community nor an IPv4-address-format Route
// Target as malformed, so every advertisement carries one of them:
//   - route targets naming the intended headends by BGP Identifier (Section
//     4.1), which lets route reflectors carry the policy to them;
//   - otherwise NO_ADVERTISE: the policy is sent directly to the headend
//     (Section 4.1), and a receiver does not pass it on (Section 4.2.3).
//
// The Local Administrator field of a route target is 0; RFC 9830 matches
// only the address.
func srPolicyReachAttr(rts []netip.Addr) (gobgppkt.PathAttributeInterface, error) {
	if len(rts) == 0 {
		return gobgppkt.NewPathAttributeCommunities([]uint32{uint32(gobgppkt.COMMUNITY_NO_ADVERTISE)}), nil
	}
	ecs := make([]gobgppkt.ExtendedCommunityInterface, 0, len(rts))
	for _, rt := range rts {
		if !rt.Is4() || rt.IsUnspecified() {
			return nil, fmt.Errorf("SR Policy route target must be a headend's BGP Identifier (a non-zero IPv4 address): %s", rt)
		}
		ec, err := gobgppkt.NewIPv4AddressSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, rt, 0, true)
		if err != nil {
			return nil, fmt.Errorf("SR Policy route target %s: %w", rt, err)
		}
		ecs = append(ecs, ec)
	}
	return gobgppkt.NewPathAttributeExtendedCommunities(ecs), nil
}

// segmentTypeBBFlag is the RFC 9830 Section 2.4.4.2.13 B-Flag indicating that
// an SRv6 Endpoint Behavior and SID Structure (8 bytes) follows the Type B SID.
const segmentTypeBBFlag uint8 = 0x10

func encodeSegmentTypeB(idx int, sid netip.Addr, metas []bgp.SRPolicySegmentMeta) (*gobgppkt.SegmentTypeB, error) {
	seg := &gobgppkt.SegmentTypeB{
		TunnelEncapSubTLV: gobgppkt.TunnelEncapSubTLV{Type: gobgppkt.EncapSubTLVType(gobgppkt.TypeB)},
		SID:               sid.AsSlice(),
	}
	if idx >= len(metas) || metas[idx].IsZero() {
		return seg, nil
	}
	m := metas[idx]
	st := m.Structure
	if int(st.LocatorBlockLen)+int(st.LocatorNodeLen)+int(st.FunctionLen)+int(st.ArgumentLen) > 128 {
		return nil, fmt.Errorf("SR Policy segment[%d] SID Structure %d/%d/%d/%d exceeds 128 bits",
			idx, st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen)
	}
	seg.Flags = segmentTypeBBFlag
	seg.SRv6EBS = &gobgppkt.SRv6EndpointBehaviorStructure{
		Behavior: gobgppkt.SRBehavior(m.EndpointBehavior),
		BlockLen: st.LocatorBlockLen,
		NodeLen:  st.LocatorNodeLen,
		FuncLen:  st.FunctionLen,
		ArgLen:   st.ArgumentLen,
	}
	return seg, nil
}
