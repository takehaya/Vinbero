package gobgp

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/google/uuid"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/evpn"
)

var _ bgp.EVPNController = (*Session)(nil)

// PushEVPNMac advertises a local EVPN RT2 (MAC/IP) into the BGP RIB. The
// gobgp path UUID is recorded under the {RD, EthernetTag, MAC, IPAddr} key so a
// later WithdrawEVPNMac removes that exact path without clobbering sibling
// MAC-only or dual-stack MAC+IP paths for the same MAC.
func (s *Session) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNMacPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, evpnAdvKey(r.RD, r.EthernetTag, r.MAC, r.IPAddr))
}

// WithdrawEVPNMac removes a previously advertised RT2. Withdrawing one that
// was never advertised is a no-op so callers can withdraw idempotently.
func (s *Session) WithdrawEVPNMac(_ context.Context, key bgp.EVPNMACKey) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk, err := s.canonicalRouteKey(evpnAdvKey(key.RD, key.EthernetTag, key.MAC, key.IPAddr))
	if err != nil {
		return err
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	id, ok := s.advertised[rk]
	if !ok {
		return nil
	}
	// Drop the tracking entry only after gobgp confirms the delete, so a
	// failed DeletePath leaves the route still withdrawable on retry.
	if err := srv.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}); err != nil {
		return fmt.Errorf("withdraw EVPN RT2 {rd=%s, etag=%d, mac=%s, ip=%s}: %w",
			key.RD, key.EthernetTag, key.MAC, key.IPAddr, err)
	}
	delete(s.advertised, rk)
	delete(s.producers, rk)
	return nil
}

// evpnAdvKey synthesizes the advertised-path tracking key for an RT2. The
// shared advertised map is keyed by bgp.RouteKey. The RD goes in the dedicated
// RD field (like the VPNv4 path) rather than the Prefix, so the ':'-bearing RD
// cannot blur the boundary with the rest of the tuple; Prefix holds the
// EthernetTag, the normalized lowercase MAC, and (when ipAddr != "") the
// normalized unmapped host IP separated by '/', preventing MAC-only, MAC+IPv4,
// and MAC+IPv6 routes on the same MAC from overwriting each other's path UUIDs.
func evpnAdvKey(rd string, etag uint32, mac, ipAddr string) bgp.RouteKey {
	normMAC := mac
	if hw, err := net.ParseMAC(mac); err == nil && len(hw) == 6 {
		normMAC = hw.String()
	}
	if ipAddr == "" {
		return bgp.RouteKey{
			Family: bgp.FamilyEVPN,
			RD:     rd,
			Prefix: fmt.Sprintf("evpn-rt2:%d:%s", etag, normMAC),
		}
	}
	normIP := ipAddr
	if ip, err := netip.ParseAddr(ipAddr); err == nil {
		normIP = ip.Unmap().String()
	}
	return bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rd,
		Prefix: fmt.Sprintf("evpn-rt2:%d:%s/%s", etag, normMAC, normIP),
	}
}

// PushEVPNInclusiveMulticast advertises a local EVPN RT3 (Inclusive Multicast)
// into the BGP RIB. The path UUID is tracked under {RD, EthernetTag} so a
// later WithdrawEVPNInclusiveMulticast removes that exact path.
func (s *Session) PushEVPNInclusiveMulticast(_ context.Context, r bgp.EVPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNMulticastPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, evpnImetKey(r.RD, r.EthernetTag))
}

// WithdrawEVPNInclusiveMulticast removes a previously advertised RT3.
// Withdrawing one never advertised is a no-op.
func (s *Session) WithdrawEVPNInclusiveMulticast(_ context.Context, key bgp.EVPNMcastKey) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk, err := s.canonicalRouteKey(evpnImetKey(key.RD, key.EthernetTag))
	if err != nil {
		return err
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	id, ok := s.advertised[rk]
	if !ok {
		return nil
	}
	if err := srv.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}); err != nil {
		return fmt.Errorf("withdraw EVPN RT3 {rd=%s, etag=%d}: %w",
			key.RD, key.EthernetTag, err)
	}
	delete(s.advertised, rk)
	delete(s.producers, rk)
	return nil
}

// evpnImetKey synthesizes the advertised-path tracking key for an RT3
// (Inclusive Multicast Ethernet Tag). RD goes in the dedicated RD field;
// Prefix holds only the EthernetTag.
func evpnImetKey(rd string, etag uint32) bgp.RouteKey {
	return bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rd,
		Prefix: fmt.Sprintf("evpn-rt3:%d", etag),
	}
}

// encodeEVPNMulticastPath builds the gobgp Path for an RT3 advertisement: the
// {RD, ETag, Originating Router IP} NLRI, an End.DT2M SID in the SRv6 L2
// Service TLV (RFC 9252 §6.3), a PMSI Tunnel (Ingress Replication) attribute
// whose endpoint is the originating router (RFC 7432 §11.2), the route targets
// as extended communities, and the next hop in MP_REACH_NLRI.
func encodeEVPNMulticastPath(r bgp.EVPNRoute) (*apiutil.Path, error) {
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil || !sid.Is6() || sid.Is4In6() || sid.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT3 SID must be a usable IPv6 SID: %q", r.SRv6SID)
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil || !nh.Is6() || nh.Is4In6() || nh.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT3 next hop must be IPv6: %q", r.NextHop)
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, err
	}

	nlri := gobgppkt.NewEVPNNLRI(
		gobgppkt.EVPN_INCLUSIVE_MULTICAST_ETHERNET_TAG,
		&gobgppkt.EVPNMulticastEthernetTagRoute{
			RD:              rd,
			ETag:            r.EthernetTag,
			IPAddressLength: uint8(nh.BitLen()),
			IPAddress:       nh,
		},
	)

	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}

	tid, err := gobgppkt.NewIngressReplTunnelID(nh)
	if err != nil {
		return nil, fmt.Errorf("build PMSI tunnel id: %w", err)
	}
	attrs = append(attrs, gobgppkt.NewPathAttributePmsiTunnel(
		gobgppkt.PMSI_TUNNEL_TYPE_INGRESS_REPL, false, 0, tid))

	psid, err := evpnPrefixSIDAttr(sid, evpnL2Behavior(r.EndpointBehavior, gobgppkt.END_DT2M), r.SIDStructure)
	if err != nil {
		return nil, fmt.Errorf("EVPN RT3: %w", err)
	}
	attrs = append(attrs, psid)

	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs = append(attrs, mpReach)
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: attrs}, nil
}

// encodeEVPNMacPath builds the gobgp Path for an RT2 advertisement. It is the
// inverse of decodeEVPNMacIP: the {RD, ESI, EthernetTag, MAC[, IP]} NLRI plus
// an End.DT2U SID in the SRv6 L2 Service TLV (and, when L3SRv6SID is set, an
// End.DT4/DT6/DT46 SID in the SRv6 L3 Service TLV per RFC 9252 §6.2), route
// targets (merged and deduplicated across RTs + L3RTs), optional Router's MAC
// and Color extended communities, and the next hop in MP_REACH_NLRI.
func encodeEVPNMacPath(r bgp.EVPNRoute) (*apiutil.Path, error) {
	if err := evpn.ValidateESI(r.ESI); err != nil {
		return nil, fmt.Errorf("EVPN RT2: %w", err)
	}
	hw, err := net.ParseMAC(r.MAC)
	if err != nil || len(hw) != 6 {
		return nil, fmt.Errorf("EVPN RT2 MAC must be 48-bit: %q", r.MAC)
	}
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil || !sid.Is6() || sid.Is4In6() || sid.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT2 SID must be a usable IPv6 SID: %q", r.SRv6SID)
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil || !nh.Is6() || nh.Is4In6() || nh.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT2 next hop must be IPv6: %q", r.NextHop)
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, err
	}
	ip, hasIP, err := parseEVPNMacIPAddr(r.IPAddr)
	if err != nil {
		return nil, err
	}
	if r.L3SRv6SID != "" && !hasIP {
		return nil, fmt.Errorf("EVPN RT2 l3_sid requires a non-empty ip_addr (RFC 9252 §6.2)")
	}

	labels := []uint32{0}
	if r.L3SRv6SID != "" {
		labels = []uint32{0, 0}
	}
	macRoute := &gobgppkt.EVPNMacIPAdvertisementRoute{
		RD:               rd,
		ESI:              arrayToESI(r.ESI),
		ETag:             r.EthernetTag,
		MacAddressLength: 48,
		MacAddress:       hw,
		Labels:           labels,
	}
	if hasIP {
		macRoute.IPAddressLength = uint8(ip.BitLen())
		macRoute.IPAddress = ip
	}
	nlri := gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_ROUTE_TYPE_MAC_IP_ADVERTISEMENT, macRoute)

	attrs, err := buildEVPNMacAttrs(r, sid, hasIP && ip.Is4(), nlri, nh)
	if err != nil {
		return nil, err
	}
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: attrs}, nil
}

func parseEVPNMacIPAddr(raw string) (netip.Addr, bool, error) {
	if raw == "" {
		return netip.Addr{}, false, nil
	}
	ip, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false, fmt.Errorf("parse EVPN RT2 ip_addr %q: %w", raw, err)
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return netip.Addr{}, false, fmt.Errorf("EVPN RT2 ip_addr must not be unspecified: %q", raw)
	}
	return ip, true, nil
}

func buildEVPNMacAttrs(
	r bgp.EVPNRoute,
	sid netip.Addr,
	isV4 bool,
	nlri *gobgppkt.EVPNNLRI,
	nh netip.Addr,
) ([]gobgppkt.PathAttributeInterface, error) {
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := mergeUniqueRouteTargets(r.RTs, r.L3RTs)
	if err != nil {
		return nil, err
	}
	if r.RouterMAC != "" {
		rmEC, err := parseUnicastRouterMAC(r.RouterMAC)
		if err != nil {
			return nil, fmt.Errorf("EVPN RT2: %w", err)
		}
		ecs = append(ecs, rmEC)
	}
	if r.Color != 0 {
		ecs = append(ecs, gobgppkt.NewColorExtended(r.Color))
	}
	// A MAC advertised for the first time carries no MAC Mobility extended
	// community (RFC 7432 Sec. 15.1); one this PE took over from another PE
	// carries the sequence number it raised.
	if r.MobilitySeq != 0 || r.Sticky {
		ecs = append(ecs, gobgppkt.NewMacMobilityExtended(r.MobilitySeq, r.Sticky))
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	psid, err := buildEVPNMacPrefixSID(r, sid, isV4)
	if err != nil {
		return nil, err
	}
	attrs = append(attrs, psid)
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	return append(attrs, mpReach), nil
}

func buildEVPNMacPrefixSID(r bgp.EVPNRoute, sid netip.Addr, isV4 bool) (*gobgppkt.PathAttributePrefixSID, error) {
	l2TLV, err := buildSRv6ServiceTLV(
		gobgppkt.TLVTypeSRv6L2Service, sid.String(), evpnL2Behavior(r.EndpointBehavior, gobgppkt.END_DT2U), r.SIDStructure, nil,
	)
	if err != nil {
		return nil, fmt.Errorf("EVPN RT2: %w", err)
	}
	if r.L3SRv6SID == "" {
		return gobgppkt.NewPathAttributePrefixSID(l2TLV), nil
	}
	l3SID, err := netip.ParseAddr(r.L3SRv6SID)
	if err != nil || !l3SID.Is6() || l3SID.Is4In6() || l3SID.IsUnspecified() ||
		l3SID.IsLoopback() || l3SID.IsLinkLocalUnicast() || l3SID.IsMulticast() {
		return nil, fmt.Errorf("EVPN RT2 l3_sid must be a usable IPv6 SID: %q", r.L3SRv6SID)
	}
	l3TLV, err := buildSRv6ServiceTLV(
		gobgppkt.TLVTypeSRv6L3Service, l3SID.String(), evpnIPPrefixBehavior(r.L3EndpointBehavior, isV4), r.L3SIDStructure, nil,
	)
	if err != nil {
		return nil, fmt.Errorf("EVPN RT2 L3 TLV: %w", err)
	}
	return gobgppkt.NewPathAttributePrefixSID(l2TLV, l3TLV), nil
}

func mergeUniqueRouteTargets(lists ...[]string) ([]gobgppkt.ExtendedCommunityInterface, error) {
	seen := make(map[string]struct{})
	var ecs []gobgppkt.ExtendedCommunityInterface
	for _, list := range lists {
		for _, rt := range list {
			id, err := vpnid.Parse(rt)
			if err != nil {
				return nil, fmt.Errorf("parse RT: %w", err)
			}
			canon := id.String()
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}
			b := id.RouteTarget()
			ec, err := gobgppkt.ParseExtended(b[:])
			if err != nil {
				return nil, fmt.Errorf("parse RT %q: %w", rt, err)
			}
			ecs = append(ecs, ec)
		}
	}
	return ecs, nil
}

func parseUnicastRouterMAC(raw string) (gobgppkt.ExtendedCommunityInterface, error) {
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 ||
		(hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 {
		return nil, fmt.Errorf("router_mac must be a 48-bit non-zero unicast MAC: %q", raw)
	}
	rm := gobgppkt.NewRoutersMacExtended(hw.String())
	if rm == nil {
		return nil, fmt.Errorf("router_mac invalid: %q", raw)
	}
	return rm, nil
}

// PushEVPNEthernetSegment advertises a local EVPN RT4 (Ethernet Segment) into
// the BGP RIB so peers learn this PE attaches to the segment. The path UUID is
// tracked under {RD, ESI} for a later withdraw.
func (s *Session) PushEVPNEthernetSegment(_ context.Context, r bgp.EVPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNEthernetSegmentPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, evpnEsKey(r.RD, r.ESI))
}

// WithdrawEVPNEthernetSegment removes a previously advertised RT4. Withdrawing
// one never advertised is a no-op.
func (s *Session) WithdrawEVPNEthernetSegment(_ context.Context, key bgp.EVPNESKey) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk, err := s.canonicalRouteKey(evpnEsKey(key.RD, key.ESI))
	if err != nil {
		return err
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	id, ok := s.advertised[rk]
	if !ok {
		return nil
	}
	if err := srv.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}); err != nil {
		return fmt.Errorf("withdraw EVPN RT4 {rd=%s, esi=%x}: %w", key.RD, key.ESI, err)
	}
	delete(s.advertised, rk)
	delete(s.producers, rk)
	return nil
}

// evpnEsKey synthesizes the advertised-path tracking key for an RT4. RD goes in
// the dedicated RD field; Prefix holds only the fixed-width hex ESI.
func evpnEsKey(rd string, esi [10]byte) bgp.RouteKey {
	return bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rd,
		Prefix: fmt.Sprintf("evpn-rt4:%x", esi),
	}
}

// encodeEVPNEthernetSegmentPath builds the gobgp Path for an RT4 advertisement:
// the {RD, ESI, originating router IP} NLRI and the ES-Import route target as
// an extended community. RT4 carries no Prefix-SID; the next hop rides in
// MP_REACH_NLRI.
func encodeEVPNEthernetSegmentPath(r bgp.EVPNRoute) (*apiutil.Path, error) {
	if err := evpn.ValidateESI(r.ESI); err != nil {
		return nil, fmt.Errorf("EVPN RT4: %w", err)
	}
	var zeroESI [10]byte
	if r.ESI == zeroESI {
		return nil, fmt.Errorf("EVPN RT4 ESI must be non-zero")
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil || !nh.Is6() || nh.Is4In6() || nh.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT4 next hop must be IPv6: %q", r.NextHop)
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, err
	}
	if r.ESImportRT == "" {
		return nil, fmt.Errorf("EVPN RT4 requires an ES-Import route target")
	}
	esImport := gobgppkt.NewESImportRouteTarget(r.ESImportRT)
	if esImport == nil {
		return nil, fmt.Errorf("invalid ES-Import RT (must be a MAC): %q", r.ESImportRT)
	}

	nlri := gobgppkt.NewEVPNNLRI(
		gobgppkt.EVPN_ETHERNET_SEGMENT_ROUTE,
		&gobgppkt.EVPNEthernetSegmentRoute{
			RD:              rd,
			ESI:             arrayToESI(r.ESI),
			IPAddressLength: uint8(nh.BitLen()),
			IPAddress:       nh,
		},
	)
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeOrigin(0),
		gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{esImport}),
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs = append(attrs, mpReach)
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: attrs}, nil
}

// PushEVPNEthernetAD advertises a local EVPN RT1 (Ethernet A-D) into the BGP
// RIB. The EthernetTag selects the form: MAX-ET emits the per-ES route, any
// other tag the per-EVI route. The path UUID is tracked under
// {RD, ESI, EthernetTag} for a later withdraw.
func (s *Session) PushEVPNEthernetAD(_ context.Context, r bgp.EVPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNEthernetADPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, evpnAdKey(r.RD, r.ESI, r.EthernetTag))
}

// WithdrawEVPNEthernetAD removes a previously advertised RT1. Withdrawing one
// never advertised is a no-op.
func (s *Session) WithdrawEVPNEthernetAD(_ context.Context, key bgp.EVPNADKey) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	rk, err := s.canonicalRouteKey(evpnAdKey(key.RD, key.ESI, key.EthernetTag))
	if err != nil {
		return err
	}
	s.advMu.Lock()
	defer s.advMu.Unlock()
	id, ok := s.advertised[rk]
	if !ok {
		return nil
	}
	if err := srv.DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}); err != nil {
		return fmt.Errorf("withdraw EVPN RT1 {rd=%s, esi=%x, etag=%d}: %w",
			key.RD, key.ESI, key.EthernetTag, err)
	}
	delete(s.advertised, rk)
	delete(s.producers, rk)
	return nil
}

// evpnAdKey synthesizes the advertised-path tracking key for an RT1. RD goes
// in the dedicated RD field; Prefix holds the EthernetTag (digits) and the
// fixed-width hex ESI, which cannot collide across distinct tuples.
func evpnAdKey(rd string, esi [10]byte, etag uint32) bgp.RouteKey {
	return bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rd,
		Prefix: fmt.Sprintf("evpn-rt1:%d:%x", etag, esi),
	}
}

// encodeEVPNEthernetADPath builds the gobgp Path for an RT1 advertisement,
// the inverse of decodeEVPNEthernetAD. Both forms share the
// {RD, ESI, EthernetTag} NLRI (label 0) and the route targets; what differs
// is the payload. The per-ES form (ETag = MAX-ET) carries the ESI Label
// extended community, mandatory per RFC 7432 §8.2.1, whose Single-Active bit
// tells peers whether the segment may be aliased; it needs no SRv6 SID
// because the receive side only reads the bit. The per-EVI form carries the
// PE's own End.DT2U SID in the SRv6 L2 Service TLV (RFC 9252 §6.1), the
// address a peer sends aliased traffic to, so the SID is required there.
func encodeEVPNEthernetADPath(r bgp.EVPNRoute) (*apiutil.Path, error) {
	if err := evpn.ValidateESI(r.ESI); err != nil {
		return nil, fmt.Errorf("EVPN RT1: %w", err)
	}
	var zeroESI [10]byte
	if r.ESI == zeroESI {
		return nil, fmt.Errorf("EVPN RT1 ESI must be non-zero")
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil || !nh.Is6() || nh.Is4In6() || nh.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT1 next hop must be IPv6: %q", r.NextHop)
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, err
	}

	nlri := gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, arrayToESI(r.ESI), r.EthernetTag, 0)

	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if r.IsPerES() {
		ecs = append(ecs, gobgppkt.NewESILabelExtended(0, r.SingleActive))
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	if !r.IsPerES() {
		sid, err := netip.ParseAddr(r.SRv6SID)
		if err != nil || !sid.Is6() || sid.Is4In6() || sid.IsUnspecified() {
			return nil, fmt.Errorf("EVPN per-EVI RT1 SID must be a usable IPv6 SID: %q", r.SRv6SID)
		}
		psid, err := evpnPrefixSIDAttr(sid, evpnL2Behavior(r.EndpointBehavior, gobgppkt.END_DT2U), r.SIDStructure)
		if err != nil {
			return nil, fmt.Errorf("EVPN per-EVI RT1: %w", err)
		}
		attrs = append(attrs, psid)
	}

	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	attrs = append(attrs, mpReach)
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: attrs}, nil
}

func evpnL2Behavior(override uint16, def gobgppkt.SRBehavior) gobgppkt.SRBehavior {
	if override != 0 {
		return gobgppkt.SRBehavior(override)
	}
	return def
}

// evpnPrefixSIDAttr builds the Prefix-SID attribute of an EVPN L2 route: the
// SID in an SRv6 L2 Service TLV, with the SID Structure Sub-Sub-TLV when st
// is not zero. The receiver derives this PE's outer source from the SID's
// locator length, which only the structure tells it. Vinbero sends the whole
// SID, so a structure that signals a transposition, or one longer than 128
// bits, would describe a SID the route does not carry and is refused.
func evpnPrefixSIDAttr(sid netip.Addr, behavior gobgppkt.SRBehavior, st bgp.SIDStructure) (*gobgppkt.PathAttributePrefixSID, error) {
	return buildSRv6ServicePrefixSID(gobgppkt.TLVTypeSRv6L2Service, sid.String(), behavior, st, nil)
}

// PushEVPNIPPrefix advertises a local EVPN RT5 (IP Prefix, RFC 9136 / RFC 9252
// §6.5) into the BGP RIB. The path UUID is tracked under canonical
// {RD, EthernetTag, Prefix} so a later WithdrawEVPNIPPrefix removes it.
func (s *Session) PushEVPNIPPrefix(_ context.Context, r bgp.EVPNRoute) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, key, err := encodeEVPNIPPrefixPath(r)
	if err != nil {
		return err
	}
	return s.addAndTrack(srv, path, key)
}

// WithdrawEVPNIPPrefix removes a previously advertised RT5. Withdrawing one
// never advertised is a no-op.
func (s *Session) WithdrawEVPNIPPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey) error {
	rk, err := evpnIPPrefixKey(key.RD, key.EthernetTag, key.Prefix)
	if err != nil {
		return err
	}
	return s.withdrawAs(ctx, rk, "")
}

// PushEVPNIPPrefix advertises an EVPN RT5 route on behalf of this producer.
func (p *ProducerSession) PushEVPNIPPrefix(_ context.Context, r bgp.EVPNRoute) error {
	srv := p.session.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, key, err := encodeEVPNIPPrefixPath(r)
	if err != nil {
		return err
	}
	return p.session.addAndTrackAs(srv, path, key, p.producer)
}

// WithdrawEVPNIPPrefix withdraws an EVPN RT5 route owned by this producer,
// leaving a route originated by another producer untouched.
func (p *ProducerSession) WithdrawEVPNIPPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey) error {
	rk, err := evpnIPPrefixKey(key.RD, key.EthernetTag, key.Prefix)
	if err != nil {
		return err
	}
	return p.session.withdrawAs(ctx, rk, p.producer)
}

// evpnProducerSession implements bgp.EVPNController while tagging EVPN RT5
// advertisements and withdrawals with a producer identity so automated VRF
// export and operator RPCs cannot overwrite or withdraw each other's routes.
type evpnProducerSession struct {
	session *Session
	rt5     *ProducerSession
}

var _ bgp.EVPNController = (*evpnProducerSession)(nil)

// AsEVPNProducer returns an EVPNController view of this session that names
// producer on EVPN RT5 advertisements and withdrawals.
func (s *Session) AsEVPNProducer(producer string) bgp.EVPNController {
	return &evpnProducerSession{session: s, rt5: s.AsProducer(producer)}
}

func (e *evpnProducerSession) PushEVPNMac(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.PushEVPNMac(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNMac(ctx context.Context, key bgp.EVPNMACKey) error {
	return e.session.WithdrawEVPNMac(ctx, key)
}

func (e *evpnProducerSession) PushEVPNInclusiveMulticast(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.PushEVPNInclusiveMulticast(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNInclusiveMulticast(ctx context.Context, key bgp.EVPNMcastKey) error {
	return e.session.WithdrawEVPNInclusiveMulticast(ctx, key)
}

func (e *evpnProducerSession) PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.PushEVPNEthernetSegment(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNEthernetSegment(ctx context.Context, key bgp.EVPNESKey) error {
	return e.session.WithdrawEVPNEthernetSegment(ctx, key)
}

func (e *evpnProducerSession) PushEVPNEthernetAD(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.PushEVPNEthernetAD(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNEthernetAD(ctx context.Context, key bgp.EVPNADKey) error {
	return e.session.WithdrawEVPNEthernetAD(ctx, key)
}

func (e *evpnProducerSession) PushEVPNIPPrefix(ctx context.Context, r bgp.EVPNRoute) error {
	return e.rt5.PushEVPNIPPrefix(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNIPPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey) error {
	return e.rt5.WithdrawEVPNIPPrefix(ctx, key)
}

func (e *evpnProducerSession) CanonicalRD(rd string) (string, error) {
	return e.session.CanonicalRD(rd)
}

func evpnIPPrefixKey(rdStr string, etag uint32, prefixStr string) (bgp.RouteKey, error) {
	rd, err := parseRD(rdStr)
	if err != nil {
		return bgp.RouteKey{}, err
	}
	pfx, err := netip.ParsePrefix(prefixStr)
	if err != nil {
		return bgp.RouteKey{}, fmt.Errorf("parse prefix %q: %w", prefixStr, err)
	}
	if pfx.Addr().Is4In6() {
		// No RT5 is advertised under a mapped prefix, and masking one may
		// name a real route (::ffff:10.0.0.1/0 is ::/0).
		return bgp.RouteKey{}, fmt.Errorf("EVPN RT5 prefix %q is IPv4-mapped; use its IPv4 form (for /96 and longer) or the plain IPv6 prefix", prefixStr)
	}
	pfx = pfx.Masked()
	return bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rdString(rd),
		Prefix: fmt.Sprintf("evpn-rt5:%d:%s", etag, pfx.String()),
	}, nil
}

func parseEVPNIPPrefixGW(gwStr string, is4 bool) (netip.Addr, error) {
	if gwStr == "" {
		if is4 {
			return netip.IPv4Unspecified(), nil
		}
		return netip.IPv6Unspecified(), nil
	}
	gw, err := netip.ParseAddr(gwStr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse EVPN RT5 gw_ip_addr %q: %w", gwStr, err)
	}
	gw = gw.Unmap()
	if gw.Is4() != is4 {
		return netip.Addr{}, fmt.Errorf("EVPN RT5 gw_ip_addr %q address family does not match prefix", gwStr)
	}
	return gw, nil
}

func evpnIPPrefixBehavior(override uint16, is4 bool) gobgppkt.SRBehavior {
	if override != 0 {
		return gobgppkt.SRBehavior(override)
	}
	if is4 {
		return gobgppkt.END_DT4
	}
	return gobgppkt.END_DT6
}

func encodeEVPNIPPrefixPath(r bgp.EVPNRoute) (*apiutil.Path, bgp.RouteKey, error) {
	if err := evpn.ValidateESI(r.ESI); err != nil {
		return nil, bgp.RouteKey{}, fmt.Errorf("EVPN RT5: %w", err)
	}
	rd, err := parseRD(r.RD)
	if err != nil {
		return nil, bgp.RouteKey{}, err
	}
	pfx, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return nil, bgp.RouteKey{}, fmt.Errorf("parse prefix %q: %w", r.Prefix, err)
	}
	if pfx.Addr().Is4In6() {
		// It would go out as an IPv6 RT5 that a receiver unmaps and then
		// cannot fit the length to (Vinbero reads no prefix at all); the
		// VPNv6 encoder refuses it too.
		return nil, bgp.RouteKey{}, fmt.Errorf("EVPN RT5 prefix %q is IPv4-mapped; use its IPv4 form (for /96 and longer) or the plain IPv6 prefix", r.Prefix)
	}
	pfx = pfx.Masked()
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil || !nh.Is6() || nh.Is4In6() || nh.IsUnspecified() {
		return nil, bgp.RouteKey{}, fmt.Errorf("EVPN RT5 next hop must be IPv6: %q", r.NextHop)
	}
	gw, err := parseEVPNIPPrefixGW(r.GWIPAddr, pfx.Addr().Is4())
	if err != nil {
		return nil, bgp.RouteKey{}, err
	}
	if r.ESI != ([10]byte{}) && !gw.IsUnspecified() {
		// RFC 9136 Sec. 3.2: the ESI and the GW IP Address name the
		// overlay index and must not both be non-zero; a receiver treats
		// such a route as a withdraw.
		return nil, bgp.RouteKey{}, fmt.Errorf("EVPN RT5 cannot carry both a non-zero ESI and gw_ip_addr %q", r.GWIPAddr)
	}
	if r.L3SRv6SID == "" && (!gw.IsValid() || gw.IsUnspecified()) {
		return nil, bgp.RouteKey{}, fmt.Errorf("EVPN RT5 requires either L3 SRv6 SID or non-unspecified GW IP address")
	}

	nlri, err := gobgppkt.NewEVPNIPPrefixRoute(
		rd, arrayToESI(r.ESI), r.EthernetTag, uint8(pfx.Bits()), pfx.Addr(), gw, 0,
	)
	if err != nil {
		return nil, bgp.RouteKey{}, fmt.Errorf("build EVPN RT5 NLRI: %w", err)
	}

	attrs, err := buildEVPNIPPrefixAttrs(r, nlri, nh, pfx.Addr().Is4())
	if err != nil {
		return nil, bgp.RouteKey{}, err
	}
	rk := bgp.RouteKey{
		Family: bgp.FamilyEVPN,
		RD:     rdString(rd),
		Prefix: fmt.Sprintf("evpn-rt5:%d:%s", r.EthernetTag, pfx.String()),
	}
	return &apiutil.Path{Family: gobgppkt.RF_EVPN, Nlri: nlri, Attrs: attrs}, rk, nil
}

func buildEVPNIPPrefixAttrs(r bgp.EVPNRoute, nlri *gobgppkt.EVPNNLRI, nh netip.Addr, is4 bool) ([]gobgppkt.PathAttributeInterface, error) {
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if r.Color != 0 {
		ecs = append(ecs, gobgppkt.NewColorExtended(r.Color))
	}
	if r.RouterMAC != "" {
		hw, err := net.ParseMAC(r.RouterMAC)
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("EVPN RT5 router_mac must be 48-bit MAC: %q", r.RouterMAC)
		}
		rm := gobgppkt.NewRoutersMacExtended(hw.String())
		if rm == nil {
			return nil, fmt.Errorf("EVPN RT5 router_mac invalid: %q", r.RouterMAC)
		}
		ecs = append(ecs, rm)
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	if r.L3SRv6SID != "" {
		sid, err := netip.ParseAddr(r.L3SRv6SID)
		if err != nil || !sid.Is6() || sid.Is4In6() || sid.IsUnspecified() ||
			sid.IsLoopback() || sid.IsLinkLocalUnicast() || sid.IsMulticast() {
			return nil, fmt.Errorf("EVPN RT5 SID must be a usable IPv6 SID: %q", r.L3SRv6SID)
		}
		psid, err := buildSRv6ServicePrefixSID(
			gobgppkt.TLVTypeSRv6L3Service, sid.String(), evpnIPPrefixBehavior(r.L3EndpointBehavior, is4), r.L3SIDStructure, nil,
		)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, psid)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(
		gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
	if err != nil {
		return nil, fmt.Errorf("build MP_REACH_NLRI: %w", err)
	}
	return append(attrs, mpReach), nil
}

// arrayToESI is the inverse of esiToArray: it splits the RFC 7432 10-byte
// identifier back into gobgp's {Type, 9-byte Value} form.
func arrayToESI(esi [10]byte) gobgppkt.EthernetSegmentIdentifier {
	return gobgppkt.EthernetSegmentIdentifier{
		Type:  gobgppkt.ESIType(esi[0]),
		Value: append([]byte(nil), esi[1:]...),
	}
}
