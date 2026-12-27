package gobgp

import (
	"context"
	"fmt"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// compile-time assertion that *Session also satisfies RouteSubscriber.
var _ bgp.RouteSubscriber = (*Session)(nil)

// Subscribe registers handler for post-policy route updates. The cancel
// func tears down the underlying gobgp watcher; callers must invoke it
// to avoid leaking the watch goroutine.
//
// handler is called from a gobgp-internal goroutine and must not block
// (see bgp.RouteHandler). filter restricts delivery to one family; an
// empty filter delivers every supported family.
func (s *Session) Subscribe(filter bgp.Family, handler bgp.RouteHandler) (func(), error) {
	srv := s.bgpServer()
	if srv == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	routerID := s.localRouterID()
	ctx, cancel := context.WithCancel(context.Background())
	cbs := gobgpsrv.WatchEventMessageCallbacks{
		OnPathUpdate: func(paths []*apiutil.Path, _ time.Time) {
			for _, p := range paths {
				s.warnRT5WithESIAndGW(p)
				ev, ok := pathToRouteEvent(p)
				if !ok {
					continue // family Vinbero does not consume
				}
				markSRPolicyHeadend(ev.SRPolicy, routerID)
				if filter != "" && ev.Family != filter {
					continue
				}
				handler(ev)
			}
		},
		OnPathEor: func(p *apiutil.Path, _ time.Time) {
			ev, ok := endOfRIBEvent(p)
			if !ok || (filter != "" && ev.Family != filter) {
				return
			}
			handler(ev)
		},
	}
	// WatchPostUpdate: post-import-policy routes, which is what the data
	// plane should mirror. current=true replays the existing RIB so a
	// subscriber that attaches after peers are up still sees them.
	//
	// INVARIANT: Subscribe is called exactly once per daemon, by the demux
	// (pkg/bgp/demux), which every consumer registers with instead of
	// calling this directly. A second Subscribe would open a second
	// current=true watch and replay the loc-rib into whoever attached late.
	//
	// The replay and the live stream both carry this node's own
	// advertisements once anything in the process advertises, so a consumer
	// acting on them would install self-pointing state (an own EVPN RT3
	// becomes a BUM peer aimed back here). Local-origin paths are therefore
	// dropped by the demux on both paths; do not rely on subscribe-before-
	// advertise ordering for that. (ListRoutes, the on-demand rib snapshot,
	// filters local-origin paths itself for the same reason.)
	//
	// End-of-RIB markers come through the same watch, so each one reaches the
	// handler after the routes its peer sent before it: gobgp queues both in
	// the order it processed them. Only the markers received from now on are
	// delivered (WatchEor(false)). gobgp would queue the ones already
	// received ahead of the replay of the routes they end, so a subscriber
	// that needs every marker subscribes before the peers are added.
	if err := srv.WatchEvent(ctx, cbs, gobgpsrv.WatchPostUpdate(true, "", ""), gobgpsrv.WatchEor(false)); err != nil {
		cancel()
		return nil, fmt.Errorf("watch event: %w", err)
	}
	return cancel, nil
}

// warnRT5WithESIAndGW logs an RT5 that pathToRouteEvent hands on as a
// withdraw because it carries both an ESI and a GW IP Address: one line each
// time the watch delivers it, which is once per received route and again only
// when gobgp changes the path (an LLGR_STALE mark); an identical re-send is
// not delivered. The rib snapshot (ListRoutes) skips such a route without a
// line of its own, as the watch has already reported it.
func (s *Session) warnRT5WithESIAndGW(p *apiutil.Path) {
	if p.Withdrawal || !evpnRT5HasESIAndGW(p) {
		return
	}
	s.logger.Warn("EVPN RT5 carries both a non-zero ESI and a GW IP address; treating it as a withdraw (RFC 9136 Sec. 3.2)",
		zap.String("peer", p.PeerAddress.String()), zap.String("nlri", p.Nlri.String()))
}

// endOfRIBEvent converts the End-of-RIB marker a peer sent into a Vinbero
// RouteEvent. A family Vinbero does not consume, or a marker without a
// peer, returns ok=false.
func endOfRIBEvent(p *apiutil.Path) (bgp.RouteEvent, bool) {
	fam, ok := apiFamilyToVinbero(p.Family)
	if !ok || !p.PeerAddress.IsValid() {
		return bgp.RouteEvent{}, false
	}
	return bgp.RouteEvent{Family: fam, Source: bgp.PathSource{Peer: p.PeerAddress}, EndOfRIB: true}, true
}

// pathToRouteEvent converts a gobgp received Path into a Vinbero
// RouteEvent. VPN families are fully decoded (RD / prefix / SRv6 SID /
// route targets / next hop); IPv6 unicast carries prefix and next hop.
//
// This is the single conversion point for both the live subscription and
// the loc-rib snapshot, so the path identity it attaches below reaches
// every consumer of either.
func pathToRouteEvent(p *apiutil.Path) (bgp.RouteEvent, bool) {
	return pathToRouteEventWithMetadata(p, false)
}

func pathToRouteEventWithMetadata(p *apiutil.Path, bestKnown bool) (bgp.RouteEvent, bool) {
	fam, ok := apiFamilyToVinbero(p.Family)
	if !ok {
		return bgp.RouteEvent{}, false
	}
	if !p.Withdrawal && evpnRT5HasESIAndGW(p) {
		// RFC 9136 Sec. 3.2: treat it as a withdraw, which also takes back
		// an earlier valid route of the same NLRI that this one replaced.
		w := *p
		w.Withdrawal = true
		p = &w
	}
	llgrStale, noLLGR := decodeLLGRCommunities(p.Attrs)
	ev := bgp.RouteEvent{
		Family:     fam,
		Source:     pathSource(p),
		IsWithdraw: p.Withdrawal,
		BGPPath:    encodeBGPPath(p, bestKnown),
		LLGRStale:  llgrStale,
		NoLLGR:     noLLGR,
	}
	switch fam {
	case bgp.FamilyLS:
		return ev, true // Only the full path, never a flattened service route.
	case bgp.FamilyVPNv4, bgp.FamilyVPNv6:
		ev.VPN = decodeVPNRoute(p, fam)
	case bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast:
		ev.Unicast = &bgp.UnicastRoute{
			Prefix:           nlriString(p.Nlri),
			NextHop:          decodeUnicastNextHop(p),
			LargeCommunities: decodeLargeCommunities(p.Attrs),
		}
	case bgp.FamilySRPolicyIPv6:
		ev.SRPolicy = decodeSRPolicy(p)
	case bgp.FamilyEVPN:
		ev.EVPN = decodeEVPNRoute(p)
	case bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6:
		ev.MUP = decodeMUPRoute(p)
	default:
		if _, ok := bgp.LookupOpaqueFamily(fam); ok {
			ev.Opaque = decodeOpaqueRoute(p, fam)
		}
	}
	label, tlvType := prefixSIDDecodeParams(p, fam)
	ev.EndpointBehavior = decodeEndpointBehavior(p.Attrs, label, tlvType)
	ev.UnknownAttrs = decodeUnknownAttrs(p.Attrs)
	ev.PrefixSIDSubSubTLVs = decodePrefixSIDSubSubTLVs(p.Attrs, label, tlvType)
	ev.LargeCommunities = decodeLargeCommunities(p.Attrs)
	return ev, true
}

// prefixSIDDecodeParams chooses the SRv6 Service TLV type and transposition
// label for p. EVPN RT5 (IP Prefix) carries an SRv6 L3 Service TLV with
// transposition in rt5.Label (RFC 9252 §6.5); all other EVPN route types use
// SRv6 L2 Service TLVs with their route-type-specific 24-bit label field.
func prefixSIDDecodeParams(p *apiutil.Path, fam bgp.Family) (serviceLabel, gobgppkt.TLVType) {
	label := pathServiceLabel(p)
	if fam != bgp.FamilyEVPN {
		return label, gobgppkt.TLVTypeSRv6L3Service
	}
	if nlri, ok := p.Nlri.(*gobgppkt.EVPNNLRI); ok {
		if _, ok := nlri.RouteTypeData.(*gobgppkt.EVPNIPPrefixRoute); ok {
			return label, gobgppkt.TLVTypeSRv6L3Service
		}
	}
	return label, gobgppkt.TLVTypeSRv6L2Service
}

// decodeEndpointBehavior returns the SRv6 Endpoint Behavior codepoint of
// the path's service SID, or 0 when it carries none.
//
// It reads the codepoint straight off the wire without checking it against
// the behaviors Vinbero implements: an unrecognized value is the whole
// point, since that is what an operator's own behavior looks like here and
// what a plugin claims. Transposition does not apply to the codepoint --
// only SID bytes are transposed, never the behavior field.
//
// SID reconstruction and behavior selection share one decoder, including
// service type filtering and malformed-transposition rejection.
func decodeEndpointBehavior(attrs []gobgppkt.PathAttributeInterface, label serviceLabel, tlvType gobgppkt.TLVType) uint16 {
	_, _, behavior, _ := srv6ServiceSID(attrs, label, tlvType)
	return behavior
}

// decodeUnknownAttrs carries through the path attributes gobgp could not
// type, so a consumer that understands one can read it. Returns nil for the
// common case of a path with no unknown attribute.
//
// The bytes are copied: gobgp owns the decoded path and a consumer may keep
// the event past this call.
func decodeUnknownAttrs(attrs []gobgppkt.PathAttributeInterface) []bgp.UnknownAttribute {
	var out []bgp.UnknownAttribute
	for _, a := range attrs {
		u, ok := a.(*gobgppkt.PathAttributeUnknown)
		if !ok {
			continue
		}
		out = append(out, bgp.UnknownAttribute{
			Type:  uint8(u.GetType()),
			Flags: uint8(u.GetFlags()),
			Value: append([]byte(nil), u.Value...),
		})
	}
	return out
}

// pathSource extracts the path's identity: which neighbor sent it and,
// when ADD-PATH receive is negotiated, which of that neighbor's paths it
// is. gobgp names the received ADD-PATH identifier RemoteID (LocalID is
// the id gobgp would use when re-advertising, which is not this path's
// identity on the wire we learned it from).
//
// A locally originated path has no source address, which leaves Peer as
// the zero Addr and makes PathSource.IsLocal report true.
func pathSource(p *apiutil.Path) bgp.PathSource {
	return bgp.PathSource{Peer: p.PeerAddress, PathID: p.RemoteID}
}

// apiFamilyToVinbero maps a gobgp route family to a Vinbero Family.
// Unsupported families return ok=false so the caller skips them.
func apiFamilyToVinbero(f gobgppkt.Family) (bgp.Family, bool) {
	switch f {
	case gobgppkt.RF_IPv4_VPN:
		return bgp.FamilyVPNv4, true
	case gobgppkt.RF_IPv6_VPN:
		return bgp.FamilyVPNv6, true
	case gobgppkt.RF_IPv4_UC:
		return bgp.FamilyIPv4Unicast, true
	case gobgppkt.RF_IPv6_UC:
		return bgp.FamilyIPv6Unicast, true
	case gobgppkt.RF_SR_POLICY_IPv6:
		return bgp.FamilySRPolicyIPv6, true
	case gobgppkt.RF_EVPN:
		return bgp.FamilyEVPN, true
	case gobgppkt.RF_MUP_IPv4:
		return bgp.FamilyMUPIPv4, true
	case gobgppkt.RF_MUP_IPv6:
		return bgp.FamilyMUPIPv6, true
	case gobgppkt.RF_LS:
		return bgp.FamilyLS, true
	default:
		if spec, ok := bgp.LookupOpaqueFamilyCode(f.Afi(), f.Safi()); ok {
			return spec.Name, true
		}
		return "", false
	}
}
