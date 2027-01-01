package gobgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"

	"github.com/google/uuid"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/evpn"
)

var _ bgp.EVPNController = (*Session)(nil)

// advAddr is an address field of a route being advertised, for
// warnUnroutable.
type advAddr struct {
	field, raw string
}

// maxUnroutableWarned bounds unroutableWarned: past it, a further address is
// not warned about.
const maxUnroutableWarned = 1024

// unroutableWarned holds the addresses already warned about, by route kind
// and field, so an address that many routes share (one SID, one next hop)
// is logged once. It holds only addresses that drew a warning.
var unroutableWarned = struct {
	sync.Mutex
	seen map[string]struct{}
}{seen: make(map[string]struct{})}

// unroutableReason says why a peer cannot send to a, or "" when it can.
// The EVPN encoders refuse a next hop that is not IPv6, IPv4-mapped or ::
// and every SID that bgp.ValidateSRv6SID refuses; a loopback, link-local
// or multicast next hop is accepted and only warned about, so a route
// advertised today still is.
func unroutableReason(a netip.Addr) string {
	switch {
	case a.IsUnspecified():
		return "unspecified"
	case a.Is4In6():
		return "IPv4-mapped"
	case a.IsLoopback():
		return "loopback"
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsMulticast():
		return "multicast"
	}
	return ""
}

// warnUnroutable warns, once per route kind, field and address, about an
// address of a route just advertised that a peer cannot send to. The
// address is taken as it goes on the wire, without a zone, so two
// spellings of one address are warned about once. An address that is empty
// or does not parse is the encoder's to refuse.
func (s *Session) warnUnroutable(route string, addrs ...advAddr) {
	for _, f := range addrs {
		a, err := netip.ParseAddr(f.raw)
		if err != nil {
			continue
		}
		a = a.WithZone("")
		why := unroutableReason(a)
		if why == "" || !firstUnroutable(route+" "+f.field+" "+a.String()) {
			continue
		}
		s.logger.Warn("an advertised route carries an address that peers cannot send to; it is advertised as given",
			zap.String("route", route), zap.String("field", f.field), zap.String("address", f.raw),
			zap.String("reason", why))
	}
}

// firstUnroutable records key and reports whether it is new.
func firstUnroutable(key string) bool {
	unroutableWarned.Lock()
	defer unroutableWarned.Unlock()
	if _, ok := unroutableWarned.seen[key]; ok || len(unroutableWarned.seen) >= maxUnroutableWarned {
		return false
	}
	unroutableWarned.seen[key] = struct{}{}
	return true
}

// PushEVPNMac advertises a local EVPN RT2 (MAC/IP) into the BGP RIB. The
// path is recorded under the {RD, EthernetTag, MAC, IPAddr} key so a
// later WithdrawEVPNMac removes that exact path without clobbering sibling
// MAC-only or dual-stack MAC+IP paths for the same MAC.
func (s *Session) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	return s.pushMAC(r, "", addLocalPath)
}

// PushSegmentMAC reports the sequence actually installed on a new learn
// or rewrite, including a rewrite to zero while retiring a segment.
func (e *evpnProducerSession) PushSegmentMAC(r bgp.EVPNRoute) (uint32, error) {
	if e.producer != ProducerExport {
		return 0, fmt.Errorf("segment MAC requires the EVPN exporter")
	}
	var seq uint32
	err := e.session.pushMAC(r, e.producer, addSegmentMAC(&seq))
	return seq, err
}

// addSegmentMAC sets seq to the sequence number the path was installed with.
func addSegmentMAC(seq *uint32) pathAdder {
	return func(srv *gobgpsrv.BgpServer, path *apiutil.Path) (uuid.UUID, error) {
		added, err := srv.AddEVPNMacPathOnSegment(path)
		if err != nil {
			return uuid.Nil, err
		}
		if added == nil {
			return uuid.Nil, errors.New("segment MAC not installed (policy or exhausted sequence)")
		}
		*seq = added.Sequence
		return added.UUID, nil
	}
}

// PushUnclaimedMAC advertises an RT2 with ESI zero unless that takes the MAC
// over from another PE. The error is bgp.ErrMACElsewhere then. GoBGP checks and
// adds in one step, but refuses for a route under any target of this one. With
// symmetric IRB that can be the same MAC in another bridge domain of the L3 VRF.
// Only in that case the check and the add are separate steps, and a route that
// another PE's session delivers between them is taken over.
func (e *evpnProducerSession) PushUnclaimedMAC(r bgp.EVPNRoute) error {
	return e.session.pushMAC(r, e.producer, func(srv *gobgpsrv.BgpServer, path *apiutil.Path) (uuid.UUID, error) {
		added, err := srv.RestoreEVPNMacPath(path)
		if err != nil {
			return uuid.Nil, err
		}
		if added != nil {
			return added.UUID, nil
		}
		if taken, err := takesOverMAC(srv, r); err != nil {
			return uuid.Nil, err
		} else if taken {
			return uuid.Nil, bgp.ErrMACElsewhere
		}
		return addLocalPath(srv, path)
	})
}

// takesOverMAC reports whether r, advertised with addLocalPath, takes its MAC
// over from another PE: from one in its own bridge domain, or from one that
// has the MAC on a segment in another domain of the L3 VRF. Among routes with
// ESI zero GoBGP withdraws none, so those of another domain stay.
func takesOverMAC(srv *gobgpsrv.BgpServer, r bgp.EVPNRoute) (bool, error) {
	mac, err := net.ParseMAC(r.MAC)
	if err != nil {
		return false, err
	}
	taken := false
	for _, of := range []struct {
		targets []string
		esiZero bool // counts too
	}{{r.RTs, true}, {r.L3RTs, false}} {
		rts, err := parseRouteTargets(of.targets)
		if err != nil {
			return false, err
		}
		if err := srv.ListEVPNMacPaths(rts, mac, func(p *apiutil.Path) bool {
			_, esi, ok := macRoute(p)
			taken = taken || ok && p.PeerAddress.IsValid() && (of.esiZero || esi != [10]byte{})
			return !taken
		}); err != nil {
			return false, err
		}
	}
	return taken, nil
}

func (s *Session) pushMAC(r bgp.EVPNRoute, producer string, add pathAdder) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNMacPath(r)
	if err != nil {
		return err
	}
	if err := s.addTrackedPath(srv, path, evpnAdvKey(r.RD, r.EthernetTag, r.MAC, r.IPAddr), producer, add); err != nil {
		return err
	}
	s.warnUnroutable("EVPN RT2", advAddr{"next_hop", r.NextHop})
	return nil
}

// WithdrawEVPNMac removes a previously advertised RT2. Withdrawing one that
// was never advertised, or that gobgp withdrew itself because a received RT2
// took its MAC over, is a no-op so callers can withdraw idempotently.
func (s *Session) WithdrawEVPNMac(ctx context.Context, key bgp.EVPNMACKey) error {
	return s.withdrawAs(ctx, evpnAdvKey(key.RD, key.EthernetTag, key.MAC, key.IPAddr), "")
}

// evpnAdvKey synthesizes the advertised-path tracking key for an RT2. The
// shared advertised map is keyed by bgp.RouteKey. The RD goes in the dedicated
// RD field (like the VPNv4 path) rather than the Prefix, so the ':'-bearing RD
// cannot blur the boundary with the rest of the tuple; Prefix holds the
// EthernetTag, the normalized lowercase MAC, and (when ipAddr != "") the
// normalized unmapped host IP separated by '/', preventing MAC-only, MAC+IPv4,
// and MAC+IPv6 routes on the same MAC from overwriting each other's paths.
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
// into the BGP RIB. The path is tracked under {RD, EthernetTag} so a later
// WithdrawEVPNInclusiveMulticast removes that exact path. Pushed again with
// another next hop, which is the originating router of the NLRI, the new
// route replaces the old one: the old one is withdrawn first.
func (s *Session) PushEVPNInclusiveMulticast(ctx context.Context, r bgp.EVPNRoute) error {
	return s.pushEVPNInclusiveMulticastAs(ctx, r, "")
}

func (s *Session) pushEVPNInclusiveMulticastAs(_ context.Context, r bgp.EVPNRoute, producer string) error {
	s.srvMu.RLock()
	srv, routerID := s.server, s.routerID
	s.srvMu.RUnlock()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNMulticastPath(r, routerID)
	if err != nil {
		return err
	}
	if err := s.addAndTrackAs(srv, path, evpnImetKey(r.RD, r.EthernetTag), producer); err != nil {
		return err
	}
	s.warnUnroutable("EVPN RT3", advAddr{"next_hop", r.NextHop})
	return nil
}

// WithdrawEVPNInclusiveMulticast removes a previously advertised RT3.
// Withdrawing one never advertised is a no-op.
func (s *Session) WithdrawEVPNInclusiveMulticast(ctx context.Context, key bgp.EVPNMcastKey) error {
	return s.withdrawAs(ctx, evpnImetKey(key.RD, key.EthernetTag), "")
}

// evpnImetKey synthesizes the advertised-path tracking key for an RT3
// (Inclusive Multicast Ethernet Tag). RD goes in the dedicated RD field;
// Prefix holds only the EthernetTag. The originating router, which the
// NLRI also holds, is left out: one key is one route, whatever address it
// is sent from (see withdrawReplacedLocked).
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
// FRR before 10.7 requires a four-byte tunnel ID for Ingress Replication.
// Use the PE's IPv4 router ID here and keep the IPv6 next hop in the NLRI.
func encodeEVPNMulticastPath(r bgp.EVPNRoute, routerID netip.Addr) (*apiutil.Path, error) {
	if !routerID.Is4() || routerID.IsUnspecified() {
		return nil, fmt.Errorf("EVPN RT3 needs an IPv4 router ID for PMSI: %q", routerID)
	}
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

	tid, err := gobgppkt.NewIngressReplTunnelID(routerID)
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

	label := serviceLabelValue(r)
	labels := []uint32{label}
	if r.L3SRv6SID != "" {
		labels = []uint32{label, label}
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
// the BGP RIB so peers learn this PE attaches to the segment. The path is
// tracked under {RD, ESI} for a later withdraw. Pushed again with another
// next hop, which is the originating router of the NLRI, the new route
// replaces the old one, as for an RT3.
func (s *Session) PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error {
	return s.pushEVPNEthernetSegmentAs(ctx, r, "")
}

func (s *Session) pushEVPNEthernetSegmentAs(_ context.Context, r bgp.EVPNRoute, producer string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNEthernetSegmentPath(r)
	if err != nil {
		return err
	}
	if err := s.addAndTrackAs(srv, path, evpnEsKey(r.RD, r.ESI), producer); err != nil {
		return err
	}
	s.warnUnroutable("EVPN RT4", advAddr{"next_hop", r.NextHop})
	return nil
}

// WithdrawEVPNEthernetSegment removes a previously advertised RT4. Withdrawing
// one never advertised is a no-op.
func (s *Session) WithdrawEVPNEthernetSegment(ctx context.Context, key bgp.EVPNESKey) error {
	return s.withdrawAs(ctx, evpnEsKey(key.RD, key.ESI), "")
}

// evpnEsKey synthesizes the advertised-path tracking key for an RT4. RD goes in
// the dedicated RD field; Prefix holds only the fixed-width hex ESI, not the
// originating router of the NLRI (see evpnImetKey).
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
	ecs := []gobgppkt.ExtendedCommunityInterface{esImport}
	if r.DFEC {
		// RFC 8584 section 2.2, subtype 6, algorithm 0, no capabilities.
		ecs = append(ecs, gobgppkt.NewUnknownExtended(gobgppkt.EC_TYPE_EVPN, []byte{6, 0, 0, 0, 0, 0, 0}))
	}
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeOrigin(0),
		gobgppkt.NewPathAttributeExtendedCommunities(ecs),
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
// other tag the per-EVI route. The path is tracked under
// {RD, ESI, EthernetTag} for a later withdraw.
func (s *Session) PushEVPNEthernetAD(ctx context.Context, r bgp.EVPNRoute) error {
	return s.pushEVPNEthernetADAs(ctx, r, "")
}

func (s *Session) pushEVPNEthernetADAs(_ context.Context, r bgp.EVPNRoute, producer string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	path, err := encodeEVPNEthernetADPath(r)
	if err != nil {
		return err
	}
	if err := s.addAndTrackAs(srv, path, evpnAdKey(r.RD, r.ESI, r.EthernetTag), producer); err != nil {
		return err
	}
	s.warnUnroutable("EVPN RT1", advAddr{"next_hop", r.NextHop})
	return nil
}

// WithdrawEVPNEthernetAD removes a previously advertised RT1. Withdrawing one
// never advertised is a no-op.
func (s *Session) WithdrawEVPNEthernetAD(ctx context.Context, key bgp.EVPNADKey) error {
	return s.withdrawAs(ctx, evpnAdKey(key.RD, key.ESI, key.EthernetTag), "")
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

// RFC 9252 sections 6.1 and 6.2 use Implicit NULL in the high 20 bits
// without transposition. Preserve the existing operator encoding.
func serviceLabelValue(r bgp.EVPNRoute) uint32 {
	if r.AutoESIRoutes {
		return 3 << 4
	}
	return 0
}

// encodeEVPNEthernetADPath builds the gobgp Path for an RT1 advertisement,
// the inverse of decodeEVPNEthernetAD. Both forms share the
// {RD, ESI, EthernetTag} NLRI and the route targets; what differs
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

	label := serviceLabelValue(r)
	if r.IsPerES() {
		label = 0
	}
	nlri := gobgppkt.NewEVPNEthernetAutoDiscoveryRoute(rd, arrayToESI(r.ESI), r.EthernetTag, label)

	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	ecs, err := parseRouteTargets(r.RTs)
	if err != nil {
		return nil, err
	}
	if r.IsPerES() {
		ecs = append(ecs, gobgppkt.NewESILabelExtended(serviceLabelValue(r), r.SingleActive))
	}
	if len(ecs) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeExtendedCommunities(ecs))
	}
	if r.IsPerES() && r.AutoESIRoutes {
		// Local bias permits the all-zero SID only here (RFC 9252 §6.1.1).
		info := gobgppkt.NewSRv6InformationSubTLV(netip.IPv6Unspecified(), gobgppkt.END_DT2M)
		tlv := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L2Service, info)
		attrs = append(attrs, gobgppkt.NewPathAttributePrefixSID(tlv))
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
// §6.5) into the BGP RIB. The path is tracked under canonical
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
	if err := s.addAndTrack(srv, path, key); err != nil {
		return err
	}
	s.warnUnroutable("EVPN RT5", advAddr{"next_hop", r.NextHop})
	return nil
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
	if err := p.session.addAndTrackAs(srv, path, key, p.producer); err != nil {
		return err
	}
	p.session.warnUnroutable("EVPN RT5", advAddr{"next_hop", r.NextHop})
	return nil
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

// evpnProducerSession implements bgp.EVPNController while tagging every EVPN
// advertisement and withdrawal with a producer identity, so the EVPN exporter
// and operator RPCs cannot overwrite or withdraw each other's routes.
type evpnProducerSession struct {
	session  *Session
	producer string
	rt5      *ProducerSession
}

var (
	_ bgp.EVPNController              = (*evpnProducerSession)(nil)
	_ bgp.EVPNMACBatchWithdrawer      = (*evpnProducerSession)(nil)
	_ bgp.EVPNIPPrefixBatchWithdrawer = (*evpnProducerSession)(nil)
	_ bgp.EVPNIPPrefixBatchWithdrawer = (*ProducerSession)(nil)
)

// AsEVPNProducer returns an EVPNController view of this session that names
// producer on every EVPN route it advertises, RT1 to RT5, and withdraws
// only what it advertised.
func (s *Session) AsEVPNProducer(producer string) bgp.EVPNController {
	return &evpnProducerSession{session: s, producer: producer, rt5: s.AsProducer(producer)}
}

// CheckSegmentKeys checks the same producer claims as addAndTrackAs.
// Push still checks ownership under the lock if it changes after validation.
func (e *evpnProducerSession) CheckSegmentKeys(id [10]byte, rd string, evis []string, macs []bgp.EVPNMACKey) error {
	keys := []bgp.RouteKey{evpnEsKey(rd, id), evpnAdKey(rd, id, bgp.EVPNMaxEthernetTag)}
	for _, evi := range evis {
		keys = append(keys, evpnAdKey(evi, id, 0))
	}
	for _, m := range macs {
		keys = append(keys, evpnAdvKey(vpnid.Canonical(m.RD), m.EthernetTag, m.MAC, m.IPAddr))
	}
	e.session.advMu.Lock()
	defer e.session.advMu.Unlock()
	for _, k := range keys {
		if holder, taken := e.session.producers[k]; taken && holder != e.producer {
			return fmt.Errorf("RD %s %s held by %s: %w", k.RD, k.Prefix, producerName(holder), bgp.ErrAdvertisedByAnotherProducer)
		}
	}
	return nil
}

func (e *evpnProducerSession) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	return e.session.pushMAC(r, e.producer, addLocalPath)
}

func (e *evpnProducerSession) WithdrawEVPNMac(ctx context.Context, key bgp.EVPNMACKey) error {
	return e.session.withdrawAs(ctx, evpnAdvKey(key.RD, key.EthernetTag, key.MAC, key.IPAddr), e.producer)
}

func (e *evpnProducerSession) PushEVPNInclusiveMulticast(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.pushEVPNInclusiveMulticastAs(ctx, r, e.producer)
}

func (e *evpnProducerSession) WithdrawEVPNInclusiveMulticast(ctx context.Context, key bgp.EVPNMcastKey) error {
	return e.session.withdrawAs(ctx, evpnImetKey(key.RD, key.EthernetTag), e.producer)
}

func (e *evpnProducerSession) PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.pushEVPNEthernetSegmentAs(ctx, r, e.producer)
}

func (e *evpnProducerSession) WithdrawEVPNEthernetSegment(ctx context.Context, key bgp.EVPNESKey) error {
	return e.session.withdrawAs(ctx, evpnEsKey(key.RD, key.ESI), e.producer)
}

func (e *evpnProducerSession) PushEVPNEthernetAD(ctx context.Context, r bgp.EVPNRoute) error {
	return e.session.pushEVPNEthernetADAs(ctx, r, e.producer)
}

func (e *evpnProducerSession) WithdrawEVPNEthernetAD(ctx context.Context, key bgp.EVPNADKey) error {
	return e.session.withdrawAs(ctx, evpnAdKey(key.RD, key.ESI, key.EthernetTag), e.producer)
}

func (e *evpnProducerSession) PushEVPNIPPrefix(ctx context.Context, r bgp.EVPNRoute) error {
	return e.rt5.PushEVPNIPPrefix(ctx, r)
}

func (e *evpnProducerSession) WithdrawEVPNIPPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey) error {
	return e.rt5.WithdrawEVPNIPPrefix(ctx, key)
}

// WithdrawEVPNMacs is WithdrawEVPNMac for several keys, in one DeletePath.
func (e *evpnProducerSession) WithdrawEVPNMacs(ctx context.Context, keys []bgp.EVPNMACKey) []error {
	rks := make([]bgp.RouteKey, len(keys))
	for i, key := range keys {
		rks[i] = evpnAdvKey(key.RD, key.EthernetTag, key.MAC, key.IPAddr)
	}
	return e.session.withdrawManyAs(ctx, rks, e.producer)
}

// WithdrawEVPNIPPrefixes is WithdrawEVPNIPPrefix for several keys, in one
// DeletePath.
func (e *evpnProducerSession) WithdrawEVPNIPPrefixes(ctx context.Context, keys []bgp.EVPNIPPrefixKey) []error {
	return e.rt5.WithdrawEVPNIPPrefixes(ctx, keys)
}

// WithdrawEVPNIPPrefixes withdraws several EVPN RT5 routes owned by this
// producer in one DeletePath, leaving routes of another producer untouched.
// It returns one error per key, in the order of keys.
func (p *ProducerSession) WithdrawEVPNIPPrefixes(ctx context.Context, keys []bgp.EVPNIPPrefixKey) []error {
	errs := make([]error, len(keys))
	rks := make([]bgp.RouteKey, 0, len(keys))
	at := make([]int, 0, len(keys)) // index into keys of each of rks
	for i, key := range keys {
		rk, err := evpnIPPrefixKey(key.RD, key.EthernetTag, key.Prefix)
		if err != nil {
			errs[i] = err
			continue
		}
		rks = append(rks, rk)
		at = append(at, i)
	}
	for j, err := range p.session.withdrawManyAs(ctx, rks, p.producer) {
		errs[at[j]] = err
	}
	return errs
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
