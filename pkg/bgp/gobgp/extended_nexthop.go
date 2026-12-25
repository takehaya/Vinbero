package gobgp

import (
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"
)

// warnMissingExtendedNexthop logs one warning when a session reaches
// Established with an IPv4 family whose routes may carry an IPv6 next hop and
// the peer's OPEN has no Extended Next Hop Encoding tuple (RFC 8950,
// capability 5) for it. RFC 8950 section 4 forbids sending such a route to
// that peer, and GoBGP withholds it without a word above debug level: the
// session is up, the other families flow and the family's routes never arrive.
func (s *Session) warnMissingExtendedNexthop(ev *apiutil.WatchEventMessage_PeerEvent) {
	if ev == nil || ev.Type != apiutil.PEER_EVENT_STATE || ev.Peer.State.SessionState != gobgppkt.BGP_FSM_ESTABLISHED {
		return
	}
	missing := missingExtendedNexthopFamilies(ev.Peer)
	if len(missing) == 0 {
		return
	}
	peer := ev.Peer.State.NeighborAddress.String()
	if ev.Peer.Conf.NeighborInterface != "" {
		peer = ev.Peer.Conf.NeighborInterface + " (" + peer + ")"
	}
	s.logger.Warn("BGP peer did not advertise the Extended Next Hop Encoding capability (RFC 8950) for these families; "+
		"their routes with an IPv6 next hop are not sent to it (FRR sends it only over IPv6, with neighbor <peer> capability extended-nexthop)",
		zap.String("peer", peer),
		zap.Strings("families", missing),
	)
}

// missingExtendedNexthopFamilies returns the families negotiated with the peer
// that need its Extended Next Hop Encoding capability and lack it. GoBGP puts
// an IPv4 unicast Multiprotocol capability in RemoteCap for a peer whose OPEN
// has none, so such a peer counts as one with IPv4 unicast.
//
// A VPN-IPv4 family counts on every session: an SRv6 PE's next hop is an IPv6
// address whatever the transport. IPv4 unicast, multicast and labeled unicast
// count only on a session over IPv6, where the next hop GoBGP sets for an
// eBGP peer or an unspecified next hop is the local IPv6 address. Over IPv4
// that next hop is IPv4, and warning on every IPv4 unicast peer would bury the
// cases left, which are withheld without a warning: a route learned with a
// global IPv6 next hop and passed on unchanged to an iBGP peer over IPv4, and
// a route an export policy gives an IPv6 next hop.
func missingExtendedNexthopFamilies(p apiutil.Peer) []string {
	remote := make(map[gobgppkt.Family]bool)
	enhe := make(map[gobgppkt.Family]bool)
	for _, c := range p.State.RemoteCap {
		switch c := c.(type) {
		case *gobgppkt.CapMultiProtocol:
			remote[c.CapValue] = true
		case *gobgppkt.CapExtendedNexthop:
			for _, t := range c.Tuples {
				if t.NexthopAFI == gobgppkt.AFI_IP6 && t.NLRISAFI <= 0xff {
					enhe[gobgppkt.NewFamily(t.NLRIAFI, uint8(t.NLRISAFI))] = true
				}
			}
		}
	}
	overIPv6 := p.State.NeighborAddress.Unmap().Is6()
	var missing []string
	for _, c := range p.State.LocalCap {
		mp, ok := c.(*gobgppkt.CapMultiProtocol)
		if !ok || !remote[mp.CapValue] || enhe[mp.CapValue] || !needsExtendedNexthopCap(mp.CapValue, overIPv6) {
			continue
		}
		missing = append(missing, extendedNexthopFamilyName(mp.CapValue))
	}
	return missing
}

func needsExtendedNexthopCap(f gobgppkt.Family, overIPv6 bool) bool {
	switch f {
	case gobgppkt.RF_IPv4_VPN, gobgppkt.RF_IPv4_VPN_MC:
		return true
	case gobgppkt.RF_IPv4_UC, gobgppkt.RF_IPv4_MC, gobgppkt.RF_IPv4_MPLS:
		return overIPv6
	}
	return false
}

func extendedNexthopFamilyName(f gobgppkt.Family) string {
	if name, ok := apiFamilyToVinbero(f); ok {
		return string(name)
	}
	return f.String()
}
