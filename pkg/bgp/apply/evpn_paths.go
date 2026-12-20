package apply

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// evpnRouteKey identifies an RT1, RT2 or RT3 NLRI by the fields BGP compares
// (RFC 7432 §7.1 to §7.3). The fields a route type does not use stay zero, and
// so does an ESI that is an attribute of the route and not part of its key.
type evpnRouteKey struct {
	typ  bgp.EVPNRouteType
	rd   string
	etag uint32
	esi  [bpf.ESILen]byte // RT1
	mac  string           // RT2
	ip   string           // RT2: host address; RT3: originating router
}

func evpnRouteKeyOf(r *bgp.EVPNRoute) evpnRouteKey {
	k := evpnRouteKey{typ: r.Type, rd: r.RD, etag: r.EthernetTag}
	switch r.Type {
	case bgp.EVPNRouteTypeEthernetAD:
		k.esi = r.ESI
	case bgp.EVPNRouteTypeMACIP:
		k.mac, k.ip = r.MAC, r.IPAddr
	case bgp.EVPNRouteTypeInclusiveMulticast:
		k.ip = r.IPAddr
	}
	return k
}

func (k evpnRouteKey) perES() bool {
	return k.typ == bgp.EVPNRouteTypeEthernetAD && k.etag == bgp.EVPNMaxEthernetTag
}

// The ledger key of each route type.
func (k evpnRouteKey) fdb() evpnFdbKey {
	return evpnFdbKey{rd: k.rd, etag: k.etag, mac: k.mac, ip: k.ip}
}
func (k evpnRouteKey) mcast() evpnMcastKey {
	return evpnMcastKey{rd: k.rd, etag: k.etag, origin: k.ip}
}
func (k evpnRouteKey) esNLRI() esNLRIKey { return esNLRIKey{rd: k.rd, esi: k.esi} }
func (k evpnRouteKey) eviAD() evpnEviADKey {
	return evpnEviADKey{rd: k.rd, esi: k.esi, etag: k.etag}
}

func (k evpnFdbKey) route() evpnRouteKey {
	return evpnRouteKey{typ: bgp.EVPNRouteTypeMACIP, rd: k.rd, etag: k.etag, mac: k.mac, ip: k.ip}
}

// evpnPath is the route one source (a neighbor, and with ADD-PATH one of its
// paths) announces for an NLRI.
type evpnPath struct {
	source bgp.PathSource
	route  *bgp.EVPNRoute
}

// comparePathSources orders the paths of an NLRI by preference: by peer
// address, then by ADD-PATH identifier. The order does not depend on which
// path arrived last. BGP's own preference (LOCAL_PREF, AS path, MED) is not
// looked at: a received EVPN route does not carry it.
func comparePathSources(a, b bgp.PathSource) int {
	return cmp.Or(a.Peer.Compare(b.Peer), cmp.Compare(a.PathID, b.PathID))
}

func (t *evpnTable) findPath(k evpnRouteKey, src bgp.PathSource) (int, bool) {
	return slices.BinarySearchFunc(t.paths[k], src, func(p evpnPath, s bgp.PathSource) int {
		return comparePathSources(p.source, s)
	})
}

// setPath records the route src announces for k, in place of its earlier one.
func (t *evpnTable) setPath(k evpnRouteKey, src bgp.PathSource, r *bgp.EVPNRoute) {
	i, known := t.findPath(k, src)
	if known {
		t.paths[k][i].route = r
		return
	}
	t.paths[k] = slices.Insert(t.paths[k], i, evpnPath{source: src, route: r})
}

// dropPath forgets the route src announced for k.
func (t *evpnTable) dropPath(k evpnRouteKey, src bgp.PathSource) {
	t.dropPaths(k, func(p evpnPath) bool { return p.source == src })
}

func (t *evpnTable) dropPaths(k evpnRouteKey, gone func(evpnPath) bool) {
	if left := slices.DeleteFunc(t.paths[k], gone); len(left) > 0 {
		t.paths[k] = left
		return
	}
	delete(t.paths, k)
}

// applyEVPNPath records or forgets the path ev's source sent for an RT1, RT2
// or RT3 and brings the NLRI's state in line with the paths that are left.
//
// Every neighbor's path is delivered, and gobgp does not send the others again
// when one is withdrawn, so a withdrawal removes the state only with the last
// path. An UPDATE replaces its source's earlier path, so an unusable one ends
// that path whatever next hop it names, and leaves the other sources' alone.
// Caller holds evpnMu.
func (a *Applier) applyEVPNPath(ev bgp.RouteEvent) {
	r, k := ev.EVPN, evpnRouteKeyOf(ev.EVPN)
	if ev.IsWithdraw {
		a.evpn.dropPath(k, ev.Source)
		a.syncEVPNRoute(k, r.NextHop)
		return
	}
	if _, err := a.resolveEVPNRoute(k, r); err != nil {
		a.evpn.dropPath(k, ev.Source)
		a.logger.Warn("EVPN route is not usable; dropping it and the one its source sent before",
			zap.Uint8("route_type", uint8(r.Type)), zap.String("rd", r.RD), zap.String("mac", r.MAC),
			zap.String("next_hop", r.NextHop), zap.Stringer("source", ev.Source), zap.Error(err))
	} else {
		a.evpn.setPath(k, ev.Source, r)
	}
	a.syncEVPNRoute(k, "")
}

// resolveEVPNRoute checks that r, a route of NLRI k, can be acted on, and
// returns the bridge domain it is for (0 for a per-ES Ethernet A-D, which is
// not imported into one).
func (a *Applier) resolveEVPNRoute(k evpnRouteKey, r *bgp.EVPNRoute) (uint16, error) {
	switch r.Type {
	case bgp.EVPNRouteTypeMACIP:
		if r.MAC == "" {
			return 0, errors.New("it has no MAC")
		}
	case bgp.EVPNRouteTypeEthernetAD:
		// Without a next hop it names no PE, so there is no saying whose
		// contribution it is.
		if r.ESI == ([bpf.ESILen]byte{}) || r.NextHop == "" {
			return 0, errors.New("it has no ESI or no next hop")
		}
		if a.evpn.adTableFull(k) {
			return 0, errors.New("the Ethernet A-D table is full")
		}
	}
	if k.perES() {
		return 0, nil
	}
	bdID, ok := a.matchEVPNBD(r.RTs)
	if !ok {
		return 0, fmt.Errorf("route targets %v match no bridge-domain binding", r.RTs)
	}
	if !isUsableSRv6SID(r.SRv6SID) {
		return 0, fmt.Errorf("SID %q is not a usable IPv6 SID", r.SRv6SID)
	}
	return bdID, nil
}

// adTableFull reports whether k is an Ethernet A-D NLRI the ledgers do not
// hold and have no room for.
func (t *evpnTable) adTableFull(k evpnRouteKey) bool {
	if k.perES() {
		_, known := t.esADByNLRI[k.esNLRI()]
		return !known && len(t.esADByNLRI) >= maxTrackedESADs
	}
	_, known := t.eviAD[k.eviAD()]
	return !known && len(t.eviAD) >= maxTrackedEviADs
}

// syncEVPNRoute installs the preferred path of k, or removes k's state when
// no path is left. A recorded path that no binding imports any more is passed
// over. withdrawnPE is the next hop of the withdrawal that led here, if one
// did. Caller holds evpnMu.
func (a *Applier) syncEVPNRoute(k evpnRouteKey, withdrawnPE string) {
	for _, p := range a.evpn.paths[k] {
		if bdID, err := a.resolveEVPNRoute(k, p.route); err == nil {
			a.installEVPNRoute(k, p.route, bdID)
			return
		}
	}
	a.removeEVPNRoute(k, withdrawnPE)
}

func (a *Applier) installEVPNRoute(k evpnRouteKey, r *bgp.EVPNRoute, bdID uint16) {
	switch {
	case k.typ == bgp.EVPNRouteTypeMACIP:
		a.installEVPNMacIP(k.fdb(), r, bdID)
	case k.typ == bgp.EVPNRouteTypeInclusiveMulticast:
		a.installEVPNMcast(k.mcast(), r, bdID)
	case k.perES():
		a.installEVPNPerESAD(k.esNLRI(), r)
	default:
		a.installEVPNPerEVIAD(k.eviAD(), r, bdID)
	}
}

// removeEVPNRoute removes what the ledgers hold for k. A withdrawal may carry
// no attributes (MP_UNREACH has the NLRI only), so everything comes from the
// ledgers; an NLRI they do not hold is a no-op, but for withdrawnPE of a
// per-ES Ethernet A-D.
func (a *Applier) removeEVPNRoute(k evpnRouteKey, withdrawnPE string) {
	switch {
	case k.typ == bgp.EVPNRouteTypeMACIP:
		if st, ok := a.evpn.fdb[k.fdb()]; ok {
			a.withdrawEVPNMac(k.fdb(), st)
		}
	case k.typ == bgp.EVPNRouteTypeInclusiveMulticast:
		if pk, ok := a.evpn.mcast[k.mcast()]; ok {
			a.withdrawEVPNMcast(k.mcast(), pk)
		}
	case k.perES():
		a.withdrawEVPNPerESAD(k.esNLRI(), withdrawnPE)
	default:
		a.withdrawEVPNPerEVIAD(k.eviAD())
	}
}

// massWithdrawEVPNMac removes a MAC that a per-ES withdrawal covers (RFC 7432
// §8.2). The RT2 paths over the departed PE's attachment are forgotten with
// it: otherwise the withdrawal of one source's copy, which follows, would
// install the MAC again over another source's copy. A path over another PE
// takes the MAC over. Caller holds evpnMu.
func (a *Applier) massWithdrawEVPNMac(fk evpnFdbKey, st evpnFdbState) {
	k := fk.route()
	a.evpn.dropPaths(k, func(p evpnPath) bool { return p.route.NextHop == st.pe && p.route.ESI == st.esi })
	a.syncEVPNRoute(k, "")
}
