package apply

import (
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// maxRT5PendingGW bounds the RT5s with a gateway IP. maxRT5GWRT2 bounds the
// RT2 paths kept to resolve gateway IPs. When it is reached, a path whose IP
// a pending RT5 names (awaited) takes the place of one whose IP none names
// (spare): the host routes of a fabric, which no RT5 needs, must not take the
// room of the gateways RT5s wait for. Spare paths are kept while there is room
// so that an RT5 that comes later finds its gateway without a replay.
const (
	maxRT5PendingGW = 4096
	maxRT5GWRT2     = 8192
)

type rt5GWTarget struct {
	ip        string
	sid       string
	reduced   bool
	llgrStale bool
	nextHop   string
	rts       []string
}

type rt5PendingEntry struct {
	gwIP      string
	vrfs      []uint32
	color     uint32
	nextHop   string
	llgrStale bool
	waiting   bool // counted in WaitingRT5 while no VRF resolves the gateway
}

type rt5RT2Key struct {
	rd     string
	etag   uint32
	mac    string
	ip     string
	source bgp.PathSource
}

// rt5GWState resolves the gateway IP of RT5s (RFC 9136 §3.2) to the RT2s that
// carry it. An RT2 path is awaited while an RT5 in pending names its IP and
// spare otherwise; spareIPs holds the IPs with spare paths.
type rt5GWState struct {
	pending     map[vpnRouteKey]*rt5PendingEntry
	pendingByGW map[string]map[vpnRouteKey]struct{}
	rt2ByKey    map[rt5RT2Key]rt5GWTarget
	rt2ByIP     map[string][]rt5RT2Key
	spareIPs    map[string]struct{}
	// pendingRefused and rt2Refused record that an RT5, or an awaited RT2,
	// was refused at its bound; the change that makes room owes a replay.
	// droppedIPs holds the IPs of spare RT2s that were dropped, or gave
	// their place to an awaited one, since the last replay one of them
	// owed; droppedOverflow that there were more than it holds. An RT5 that
	// comes to wait for such an IP (any IP, after an overflow) owes a
	// replay. A dropped spare RT2 owes nothing on its own.
	pendingRefused  bool
	rt2Refused      bool
	droppedIPs      map[string]struct{}
	droppedOverflow bool
	// replayOwed is a replay of the EVPN rib one of the above owes, taken by
	// takeReplayOwed.
	replayOwed bool
}

func newRT5GWState() *rt5GWState {
	return &rt5GWState{
		pending:     make(map[vpnRouteKey]*rt5PendingEntry),
		pendingByGW: make(map[string]map[vpnRouteKey]struct{}),
		rt2ByKey:    make(map[rt5RT2Key]rt5GWTarget),
		rt2ByIP:     make(map[string][]rt5RT2Key),
		spareIPs:    make(map[string]struct{}),
		droppedIPs:  make(map[string]struct{}),
	}
}

func (s *rt5GWState) takeReplayOwed() bool {
	owed := s.replayOwed
	s.replayOwed = false
	return owed
}

func (s *rt5GWState) awaited(ip string) bool {
	return len(s.pendingByGW[ip]) > 0
}

func (s *rt5GWState) upsertPending(rk vpnRouteKey, entry rt5PendingEntry) *rt5PendingEntry {
	if old, exists := s.pending[rk]; exists {
		entry.waiting = old.waiting
		if old.gwIP != entry.gwIP {
			s.unlinkPendingGW(old.gwIP, rk)
		}
	} else if len(s.pending) >= maxRT5PendingGW {
		s.pendingRefused = true
		return nil
	}
	cp := entry
	s.pending[rk] = &cp
	s.linkPendingGW(entry.gwIP, rk)
	return &cp
}

func (s *rt5GWState) deletePending(rk vpnRouteKey) *rt5PendingEntry {
	old, ok := s.pending[rk]
	if !ok {
		return nil
	}
	s.unlinkPendingGW(old.gwIP, rk)
	delete(s.pending, rk)
	if s.pendingRefused && len(s.pending) < maxRT5PendingGW {
		s.pendingRefused = false
		s.replayOwed = true
	}
	return old
}

// linkPendingGW records that rk waits for gwIP. The RT2 paths of an IP that
// becomes awaited are awaited from then on. If a spare path of the IP was
// dropped (or more IPs than droppedIPs holds), a replay is owed.
func (s *rt5GWState) linkPendingGW(gwIP string, rk vpnRouteKey) {
	set := s.pendingByGW[gwIP]
	if set == nil {
		set = make(map[vpnRouteKey]struct{})
		s.pendingByGW[gwIP] = set
		delete(s.spareIPs, gwIP)
		if _, dropped := s.droppedIPs[gwIP]; dropped || s.droppedOverflow {
			clear(s.droppedIPs)
			s.droppedOverflow = false
			s.replayOwed = true
		}
	}
	set[rk] = struct{}{}
}

// unlinkPendingGW records that rk no longer waits for gwIP. The paths of an
// IP no RT5 waits for any more are kept as spare ones, which a refused
// awaited path may take the place of now.
func (s *rt5GWState) unlinkPendingGW(gwIP string, rk vpnRouteKey) {
	set := s.pendingByGW[gwIP]
	if set == nil {
		return
	}
	delete(set, rk)
	if len(set) > 0 {
		return
	}
	delete(s.pendingByGW, gwIP)
	if len(s.rt2ByIP[gwIP]) > 0 {
		s.spareIPs[gwIP] = struct{}{}
	}
	s.noteRoom()
}

// noteRoom owes a replay when an awaited RT2 was refused and there is room
// for one now.
func (s *rt5GWState) noteRoom() {
	if s.rt2Refused && (len(s.rt2ByKey) < maxRT5GWRT2 || len(s.spareIPs) > 0) {
		s.rt2Refused = false
		s.replayOwed = true
	}
}

// upsertRT2 records target for the RT2 path k, and reports whether k is
// recorded. The IP is part of k, so a recorded path keeps its kind until an
// RT5 starts or stops waiting for its IP.
func (s *rt5GWState) upsertRT2(k rt5RT2Key, target rt5GWTarget) bool {
	if _, exists := s.rt2ByKey[k]; exists {
		s.rt2ByKey[k] = target
		return true
	}
	awaited := s.awaited(target.ip)
	if len(s.rt2ByKey) >= maxRT5GWRT2 {
		if !awaited {
			s.noteDropped(target.ip)
			return false
		}
		if !s.evictSpare() {
			s.rt2Refused = true
			return false
		}
	}
	s.rt2ByKey[k] = target
	s.rt2ByIP[target.ip] = append(s.rt2ByIP[target.ip], k)
	if !awaited {
		s.spareIPs[target.ip] = struct{}{}
	}
	return true
}

// evictSpare removes one spare path, if there is one, to make room for an
// awaited one.
func (s *rt5GWState) evictSpare() bool {
	for ip := range s.spareIPs {
		keys := s.rt2ByIP[ip]
		s.deleteRT2(keys[len(keys)-1])
		s.noteDropped(ip)
		return true
	}
	return false
}

// noteDropped records that a spare RT2 of ip was dropped.
func (s *rt5GWState) noteDropped(ip string) {
	if _, known := s.droppedIPs[ip]; known {
		return
	}
	if len(s.droppedIPs) >= maxRT5GWRT2 {
		s.droppedOverflow = true
		return
	}
	s.droppedIPs[ip] = struct{}{}
}

func (s *rt5GWState) deleteRT2(k rt5RT2Key) bool {
	prev, ok := s.rt2ByKey[k]
	if !ok {
		return false
	}
	s.unlinkRT2IP(prev.ip, k)
	delete(s.rt2ByKey, k)
	s.noteRoom()
	return true
}

func (s *rt5GWState) unlinkRT2IP(ip string, k rt5RT2Key) {
	keys := s.rt2ByIP[ip]
	idx := slices.Index(keys, k)
	if idx < 0 {
		return
	}
	last := len(keys) - 1
	keys[idx] = keys[last]
	keys[last] = rt5RT2Key{}
	keys = keys[:last]
	if len(keys) == 0 {
		delete(s.rt2ByIP, ip)
		delete(s.spareIPs, ip)
		return
	}
	s.rt2ByIP[ip] = keys
}

func rt5GWTargetBetter(a, b rt5GWTarget) bool {
	if a.llgrStale != b.llgrStale {
		return !a.llgrStale
	}
	if a.sid != b.sid {
		return a.sid < b.sid
	}
	if a.nextHop != b.nextHop {
		return a.nextHop < b.nextHop
	}
	return a.reduced && !b.reduced
}

func (a *Applier) resolveGWByVRFLocked(gwIP string) map[uint32]rt5GWTarget {
	keys := a.rt5GW.rt2ByIP[gwIP]
	if len(keys) == 0 {
		return nil
	}
	bestByVRF := make(map[uint32]rt5GWTarget)
	for _, k := range keys {
		cand, ok := a.rt5GW.rt2ByKey[k]
		if !ok {
			continue
		}
		targets, _ := a.vrfBindings.ImportTargetsForEVPNL3(cand.rts, "")
		for _, t := range targets {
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

// ImportVRFsForEVPNL3 returns the VRFs the built-in applier places an EVPN
// L3 route (RT5 IP Prefix or Dual-TLV RT2 IRB host route) in. The demux uses
// it to scope plugin-claimed prefix takeovers to the overlapping VRFs only.
func (a *Applier) ImportVRFsForEVPNL3(r *bgp.EVPNRoute) []uint32 {
	if r == nil {
		return nil
	}
	switch r.Type {
	case bgp.EVPNRouteTypeIPPrefix:
		return a.evpnL3ImportVRFs(r.RTs, "", nil).vrfs
	case bgp.EVPNRouteTypeMACIP:
		if r.IPAddr == "" || r.L3SRv6SID == "" {
			return nil
		}
		return a.evpnL3ImportVRFs(r.RTs, vrfbgp.EVPNL3HostFamily(r), nil).vrfs
	default:
		return nil
	}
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
	if p := a.rt5GW.deletePending(rk); p != nil && p.waiting {
		a.vpnGroups.stats.WaitingRT5--
	}
}

func (a *Applier) applyEVPNIPPrefix(r *bgp.EVPNRoute, src bgp.PathSource, withdraw bool, excluded []uint32, llgrStale bool) {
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

	imp := a.evpnL3ImportVRFs(r.RTs, "", excluded)
	a.noteEVPNL3Default(imp, r)
	vrfs, importAllowed := imp.vrfs, imp.imported
	if r.GWIPAddr != "" {
		a.applyEVPNIPPrefixGWLocked(rk, r, fam, prefix, vrfs, importAllowed, llgrStale)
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
	path.llgrStale = llgrStale
	a.placeVPNRoute(rk, path, vrfs)
}

func (a *Applier) applyEVPNIPPrefixGWLocked(rk vpnRouteKey, r *bgp.EVPNRoute, fam bgp.Family, prefix string, vrfs []uint32, importAllowed, llgrStale bool) {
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
		gwIP:      gwStr,
		vrfs:      slices.Clone(vrfs),
		color:     r.Color,
		nextHop:   r.NextHop,
		llgrStale: llgrStale,
	}
	wasRefused := a.rt5GW.pendingRefused
	stored := a.rt5GW.upsertPending(rk, pending)
	if stored == nil {
		a.removeVPNRoute(rk, nil)
		if !wasRefused {
			a.logger.Warn("EVPN RT5 GW-IP pending table full; dropping routes until there is room",
				zap.String("prefix", prefix), zap.String("gw_ip", gwStr), zap.Int("limit", maxRT5PendingGW))
		}
		return
	}
	a.reconcilePendingRT5Locked(rk, stored, a.resolveGWByVRFLocked(gwStr))
}

func (a *Applier) reconcilePendingRT5Locked(rk vpnRouteKey, p *rt5PendingEntry, bestByVRF map[uint32]rt5GWTarget) {
	if len(bestByVRF) == 0 {
		a.setGatewayWaitLocked(p, true)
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
		path := &vpnPath{sid: target.sid, reduced: target.reduced, nh: nh, llgrStale: p.llgrStale || target.llgrStale}
		if p.color != 0 {
			if ep, err := netip.ParseAddr(nh); err == nil && ep.Is6() {
				path.steer = &policyKey{color: p.color, endpoint: ep}
			}
		}
		resolvedVRFs = append(resolvedVRFs, vrfID)
		perVRF[vrfID] = path
	}
	a.setGatewayWaitLocked(p, len(resolvedVRFs) == 0)
	if len(resolvedVRFs) == 0 {
		a.removeVPNRoute(rk, nil)
		return
	}
	a.placeVPNRoutePerVRF(rk, resolvedVRFs, perVRF)
}

func (a *Applier) setGatewayWaitLocked(p *rt5PendingEntry, waiting bool) {
	if a.vpnGroups.stats == nil || p.waiting == waiting {
		return
	}
	p.waiting = waiting
	if waiting {
		a.vpnGroups.stats.WaitingRT5++
	} else {
		a.vpnGroups.stats.WaitingRT5--
	}
}

func (a *Applier) reconcilePendingForGWLocked(gwIP string) {
	if gwIP == "" {
		return
	}
	pendingSet := a.rt5GW.pendingByGW[gwIP]
	if len(pendingSet) == 0 {
		return
	}
	rks := make([]vpnRouteKey, 0, len(pendingSet))
	for rk := range pendingSet {
		rks = append(rks, rk)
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

// reconcileRT5GWFromRT2Locked updates RT5 GW-IP overlay index resolution from
// an EVPN RT2 MAC+IP event. An RT2 that no VRF imports for L3 is not kept: it
// cannot resolve a gateway, and a binding that imports it later replays the
// EVPN rib. Caller holds vpnMu and VRF ID lease.
func (a *Applier) reconcileRT5GWFromRT2Locked(r *bgp.EVPNRoute, src bgp.PathSource, ipStr string, withdraw, llgrStale bool) {
	k := rt5RT2Key{rd: r.RD, etag: r.EthernetTag, mac: r.MAC, ip: ipStr, source: src}
	sid, reduced, usable := rt2OverlaySID(r)
	// The rule of RT5s, as where the gateway is looked up (resolveGWByVRFLocked).
	targets, _ := a.vrfBindings.ImportTargetsForEVPNL3(r.RTs, "")
	if withdraw || !usable || len(targets) == 0 {
		if a.rt5GW.deleteRT2(k) {
			a.reconcilePendingForGWLocked(ipStr)
		}
		return
	}
	wasRefused := a.rt5GW.rt2Refused
	if !a.rt5GW.upsertRT2(k, rt5GWTarget{
		ip:        ipStr,
		sid:       sid,
		reduced:   reduced,
		llgrStale: llgrStale,
		nextHop:   r.NextHop,
		rts:       slices.Clone(r.RTs),
	}) {
		if !wasRefused && a.rt5GW.rt2Refused {
			a.logger.Warn("EVPN RT2 that a GW-IP RT5 waits for refused: table full; the RT5 stays uninstalled until there is room",
				zap.String("ip", ipStr), zap.String("rd", r.RD), zap.Int("limit", maxRT5GWRT2))
		}
		return
	}
	a.reconcilePendingForGWLocked(ipStr)
}
