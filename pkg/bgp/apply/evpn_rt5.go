package apply

import (
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

const maxRT5PendingGW = 4096

type rt5GWTarget struct {
	ip      string
	sid     string
	reduced bool
	nextHop string
	rts     []string
}

type rt5PendingEntry struct {
	gwIP    string
	vrfs    []uint32
	color   uint32
	nextHop string
}

type rt5RT2Key struct {
	rd     string
	etag   uint32
	mac    string
	ip     string
	source bgp.PathSource
}

type rt5GWState struct {
	pending        map[vpnRouteKey]*rt5PendingEntry
	pendingByGW    map[string]map[vpnRouteKey]struct{}
	rt2ByKey       map[rt5RT2Key]rt5GWTarget
	rt2ByIP        map[string]map[rt5RT2Key]rt5GWTarget
	pendingRefused bool
	rt2Refused     bool
}

func newRT5GWState() *rt5GWState {
	return &rt5GWState{
		pending:     make(map[vpnRouteKey]*rt5PendingEntry),
		pendingByGW: make(map[string]map[vpnRouteKey]struct{}),
		rt2ByKey:    make(map[rt5RT2Key]rt5GWTarget),
		rt2ByIP:     make(map[string]map[rt5RT2Key]rt5GWTarget),
	}
}

func (s *rt5GWState) upsertPending(rk vpnRouteKey, entry rt5PendingEntry) bool {
	if old, exists := s.pending[rk]; exists {
		if old.gwIP != entry.gwIP {
			s.unlinkPendingGW(old.gwIP, rk)
		}
	} else if len(s.pending) >= maxRT5PendingGW {
		s.pendingRefused = true
		return false
	}
	cp := entry
	s.pending[rk] = &cp
	if s.pendingByGW[entry.gwIP] == nil {
		s.pendingByGW[entry.gwIP] = make(map[vpnRouteKey]struct{})
	}
	s.pendingByGW[entry.gwIP][rk] = struct{}{}
	return true
}

func (s *rt5GWState) deletePending(rk vpnRouteKey) bool {
	old, ok := s.pending[rk]
	if !ok {
		return false
	}
	s.unlinkPendingGW(old.gwIP, rk)
	delete(s.pending, rk)
	if s.pendingRefused && len(s.pending) < maxRT5PendingGW {
		s.pendingRefused = false
		return true
	}
	return false
}

func (s *rt5GWState) unlinkPendingGW(gwIP string, rk vpnRouteKey) {
	set := s.pendingByGW[gwIP]
	if set == nil {
		return
	}
	delete(set, rk)
	if len(set) == 0 {
		delete(s.pendingByGW, gwIP)
	}
}

func (s *rt5GWState) upsertRT2(k rt5RT2Key, target rt5GWTarget) (oldIP string, ok bool) {
	if prev, exists := s.rt2ByKey[k]; exists {
		oldIP = prev.ip
		if prev.ip != target.ip {
			s.unlinkRT2IP(prev.ip, k)
		}
	} else if len(s.rt2ByKey) >= maxRT5PendingGW {
		s.rt2Refused = true
		return "", false
	}
	s.rt2ByKey[k] = target
	if s.rt2ByIP[target.ip] == nil {
		s.rt2ByIP[target.ip] = make(map[rt5RT2Key]rt5GWTarget)
	}
	s.rt2ByIP[target.ip][k] = target
	return oldIP, true
}

func (s *rt5GWState) deleteRT2(k rt5RT2Key) (oldIP string, existed, freed bool) {
	prev, ok := s.rt2ByKey[k]
	if !ok {
		return "", false, false
	}
	s.unlinkRT2IP(prev.ip, k)
	delete(s.rt2ByKey, k)
	if s.rt2Refused && len(s.rt2ByKey) < maxRT5PendingGW {
		s.rt2Refused = false
		return prev.ip, true, true
	}
	return prev.ip, true, false
}

func (s *rt5GWState) unlinkRT2IP(ip string, k rt5RT2Key) {
	set := s.rt2ByIP[ip]
	if set == nil {
		return
	}
	delete(set, k)
	if len(set) == 0 {
		delete(s.rt2ByIP, ip)
	}
}

func rt5GWTargetBetter(a, b rt5GWTarget) bool {
	if a.sid != b.sid {
		return a.sid < b.sid
	}
	if a.nextHop != b.nextHop {
		return a.nextHop < b.nextHop
	}
	return a.reduced && !b.reduced
}

func (a *Applier) resolveGWByVRFLocked(gwIP string) map[uint32]rt5GWTarget {
	cands := a.rt5GW.rt2ByIP[gwIP]
	if len(cands) == 0 {
		return nil
	}
	bestByVRF := make(map[uint32]rt5GWTarget)
	for _, cand := range cands {
		for _, t := range a.vrfBindings.ImportTargetsForEVPNL3(cand.rts) {
			if prev, exists := bestByVRF[t.ID]; !exists || rt5GWTargetBetter(cand, prev) {
				bestByVRF[t.ID] = cand
			}
		}
	}
	return bestByVRF
}

func parseEVPNRT5Prefix(raw string) (bgp.Family, string, bool) {
	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", "", false
	}
	addr := pfx.Addr().Unmap()
	fam := bgp.FamilyVPNv6
	if addr.Is4() {
		fam = bgp.FamilyVPNv4
	}
	norm := netip.PrefixFrom(addr, pfx.Bits()).Masked().String()
	return fam, norm, true
}

func (a *Applier) evpnL3ImportVRFs(rts []string, excluded []uint32) ([]uint32, bool) {
	targets := a.vrfBindings.ImportTargetsForEVPNL3(rts)
	if len(targets) == 0 {
		return nil, false
	}
	vrfs := make([]uint32, 0, len(targets))
	for _, t := range targets {
		if !slices.Contains(excluded, t.ID) {
			vrfs = append(vrfs, t.ID)
		}
	}
	return vrfs, true
}

// ImportVRFsForEVPNL3 returns the VRFs the built-in applier places an EVPN RT5
// route in. The demux uses it to scope plugin-claimed prefix takeovers to the
// overlapping VRFs only.
func (a *Applier) ImportVRFsForEVPNL3(r *bgp.EVPNRoute) []uint32 {
	if r == nil || r.Type != bgp.EVPNRouteTypeIPPrefix {
		return nil
	}
	vrfs, _ := a.evpnL3ImportVRFs(r.RTs, nil)
	return vrfs
}

func (a *Applier) logRT5Diagnostic(r *bgp.EVPNRoute, prefix string, diag vpnDiagnostic) {
	switch diag {
	case vpnImportDenied:
		if a.vpnQuiet {
			a.vpnQuietDenied++
			return
		}
		a.logger.Warn("EVPN RT5 route matches no VRF import RT; dropping",
			zap.String("prefix", prefix), zap.Strings("rts", r.RTs))
	case vpnSIDMissing:
		a.logger.Warn("EVPN RT5 route has no usable SRv6 SID; removing any installed path",
			zap.String("prefix", prefix), zap.String("rd", r.RD))
	case vpnSteeringInvalidNextHop:
		a.logger.Warn("colored EVPN RT5 route has no parseable next hop; not steering",
			zap.String("prefix", prefix), zap.Uint32("color", r.Color), zap.String("nexthop", r.NextHop))
	case vpnSteeringNonIPv6NextHop:
		a.logger.Warn("colored EVPN RT5 route next hop is not IPv6; not steering",
			zap.String("prefix", prefix), zap.Uint32("color", r.Color), zap.String("nexthop", r.NextHop))
	}
}

func (a *Applier) deleteRT5PendingLocked(rk vpnRouteKey) {
	if a.rt5GW.deletePending(rk) {
		a.vpnGroups.replay[bgp.FamilyEVPN] = struct{}{}
	}
}

func (a *Applier) applyEVPNIPPrefix(r *bgp.EVPNRoute, src bgp.PathSource, withdraw bool, excluded []uint32) {
	fam, prefix, ok := parseEVPNRT5Prefix(r.Prefix)
	if !ok {
		a.logger.Warn("EVPN RT5 has invalid prefix; skipping", zap.String("prefix", r.Prefix), zap.String("rd", r.RD))
		return
	}

	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	defer a.flushTrackedFailure(&a.vpnWriteFailed)
	defer a.flushVPNFreedLocked()
	release := a.vrfBindings.VRF().HoldIDs()
	defer release()

	rk := vpnRouteKey{
		family: fam,
		prefix: prefix,
		path:   vpnPathKey{origin: vpnOriginEVPNRT5, rd: r.RD, etag: r.EthernetTag, source: src},
	}
	if withdraw {
		a.deleteRT5PendingLocked(rk)
		a.removeVPNRoute(rk, nil)
		return
	}

	vrfs, importAllowed := a.evpnL3ImportVRFs(r.RTs, excluded)
	if r.GWIPAddr != "" {
		a.applyEVPNIPPrefixGWLocked(rk, r, fam, prefix, vrfs, importAllowed)
		return
	}
	a.deleteRT5PendingLocked(rk)
	sid := r.L3SRv6SID
	if sid != "" && !isUsableSRv6SID(sid) {
		sid = ""
	}
	vr := &bgp.VPNRoute{
		Family:           fam,
		Prefix:           prefix,
		RD:               r.RD,
		RTs:              r.RTs,
		SRv6SID:          sid,
		SIDStructure:     r.L3SIDStructure,
		EndpointBehavior: r.L3EndpointBehavior,
		NextHop:          r.NextHop,
		Color:            r.Color,
	}
	path, diag := selectVPNPath(vr, importAllowed)
	a.logRT5Diagnostic(r, prefix, diag)
	if path == nil {
		a.removeVPNRoute(rk, nil)
		return
	}
	a.placeVPNRoute(rk, path, vrfs)
}

func (a *Applier) applyEVPNIPPrefixGWLocked(rk vpnRouteKey, r *bgp.EVPNRoute, fam bgp.Family, prefix string, vrfs []uint32, importAllowed bool) {
	if !importAllowed {
		a.deleteRT5PendingLocked(rk)
		a.removeVPNRoute(rk, nil)
		a.logRT5Diagnostic(r, prefix, vpnImportDenied)
		return
	}
	gw, err := netip.ParseAddr(r.GWIPAddr)
	if err != nil || !gw.IsValid() || gw.IsUnspecified() || gw.Unmap().Is4() != (fam == bgp.FamilyVPNv4) {
		a.deleteRT5PendingLocked(rk)
		a.removeVPNRoute(rk, nil)
		a.logger.Warn("EVPN RT5 has invalid GW IP address; removing any installed path",
			zap.String("prefix", prefix), zap.String("gw_ip", r.GWIPAddr))
		return
	}
	gwStr := gw.Unmap().String()
	pending := rt5PendingEntry{
		gwIP:    gwStr,
		vrfs:    slices.Clone(vrfs),
		color:   r.Color,
		nextHop: r.NextHop,
	}
	if !a.rt5GW.upsertPending(rk, pending) {
		a.removeVPNRoute(rk, nil)
		a.logger.Warn("EVPN RT5 GW-IP pending table full; dropping route",
			zap.String("prefix", prefix), zap.String("gw_ip", gwStr), zap.Int("limit", maxRT5PendingGW))
		return
	}
	a.reconcilePendingRT5Locked(rk, &pending, a.resolveGWByVRFLocked(gwStr))
}

func (a *Applier) reconcilePendingRT5Locked(rk vpnRouteKey, p *rt5PendingEntry, bestByVRF map[uint32]rt5GWTarget) {
	if len(bestByVRF) == 0 {
		a.removeVPNRoute(rk, nil)
		return
	}
	var resolvedVRFs []uint32
	perVRF := make(map[uint32]*vpnPath, len(p.vrfs))
	for _, vrfID := range p.vrfs {
		target, ok := bestByVRF[vrfID]
		if !ok {
			continue
		}
		nh := target.nextHop
		if nh == "" {
			nh = p.nextHop
		}
		path := &vpnPath{sid: target.sid, reduced: target.reduced, nh: nh}
		if p.color != 0 {
			if ep, err := netip.ParseAddr(nh); err == nil && ep.Is6() {
				path.steer = &policyKey{color: p.color, endpoint: ep}
			}
		}
		resolvedVRFs = append(resolvedVRFs, vrfID)
		perVRF[vrfID] = path
	}
	if len(resolvedVRFs) == 0 {
		a.removeVPNRoute(rk, nil)
		return
	}
	a.placeVPNRoutePerVRF(rk, resolvedVRFs, perVRF)
}

func (a *Applier) reconcilePendingForGWLocked(gwIP string) {
	if gwIP == "" {
		return
	}
	rks := make([]vpnRouteKey, 0, len(a.rt5GW.pendingByGW[gwIP]))
	for rk := range a.rt5GW.pendingByGW[gwIP] {
		rks = append(rks, rk)
	}
	if len(rks) == 0 {
		return
	}
	bestByVRF := a.resolveGWByVRFLocked(gwIP)
	for _, rk := range rks {
		if p, ok := a.rt5GW.pending[rk]; ok {
			a.reconcilePendingRT5Locked(rk, p, bestByVRF)
		}
	}
}

func rt2OverlaySID(r *bgp.EVPNRoute) (sid string, reduced bool, ok bool) {
	if r.L3SRv6SID != "" && isUsableSRv6SID(r.L3SRv6SID) {
		return r.L3SRv6SID, r.L3SIDStructure.Classification(r.L3EndpointBehavior) == bgp.SIDClassNextCSID, true
	}
	return "", false, false
}

func (a *Applier) reconcileRT5GWFromRT2(r *bgp.EVPNRoute, src bgp.PathSource, withdraw bool) {
	// Per RFC 7432 §7.2, MAC-only RT2 and MAC+IP RT2 are distinct NLRIs (even
	// on withdrawal, MP_UNREACH_NLRI carries the IP address field). Ignore
	// MAC-only RT2 routes so their withdrawal never evicts an active MAC+IP GW.
	if r.MAC == "" || r.IPAddr == "" {
		return
	}
	ip, err := netip.ParseAddr(r.IPAddr)
	if err != nil || !ip.IsValid() || ip.IsUnspecified() {
		return
	}
	ipStr := ip.Unmap().String()
	k := rt5RT2Key{rd: r.RD, etag: r.EthernetTag, mac: r.MAC, ip: ipStr, source: src}

	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	defer a.flushTrackedFailure(&a.vpnWriteFailed)
	defer a.flushVPNFreedLocked()
	release := a.vrfBindings.VRF().HoldIDs()
	defer release()

	if withdraw {
		if oldIP, existed, freed := a.rt5GW.deleteRT2(k); existed {
			if freed {
				a.vpnGroups.replay[bgp.FamilyEVPN] = struct{}{}
			}
			a.reconcilePendingForGWLocked(oldIP)
		}
		return
	}
	sid, reduced, usable := rt2OverlaySID(r)
	if !usable {
		if oldIP, existed, freed := a.rt5GW.deleteRT2(k); existed {
			if freed {
				a.vpnGroups.replay[bgp.FamilyEVPN] = struct{}{}
			}
			a.reconcilePendingForGWLocked(oldIP)
		}
		return
	}
	oldIP, ok := a.rt5GW.upsertRT2(k, rt5GWTarget{
		ip:      ipStr,
		sid:     sid,
		reduced: reduced,
		nextHop: r.NextHop,
		rts:     slices.Clone(r.RTs),
	})
	if !ok {
		return
	}
	if oldIP != "" && oldIP != ipStr {
		a.reconcilePendingForGWLocked(oldIP)
	}
	a.reconcilePendingForGWLocked(ipStr)
}
