package apply

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// IRBNeighOps manages kernel SVI NUD_PERMANENT | NTF_EXT_LEARNED neighbor
// entries populated from remote EVPN RT2 MAC+IP routes for Asymmetric IRB and
// ARP/ND suppression.
type IRBNeighOps interface {
	SetPermanentNeigh(sviIfindex int, ip netip.Addr, mac net.HardwareAddr) error
	DelPermanentNeigh(sviIfindex int, ip netip.Addr) error
	ListPermanentLearnedNeigh(sviIfindex int) (map[netip.Addr]net.HardwareAddr, error)
}

type netlinkIRBNeighOps struct{}

// NewNetlinkIRBNeighOps returns the default Linux netlink IRBNeighOps
// implementation that manages NUD_PERMANENT | NTF_EXT_LEARNED SVI neighbors.
func NewNetlinkIRBNeighOps() IRBNeighOps { return netlinkIRBNeighOps{} }

func (netlinkIRBNeighOps) SetPermanentNeigh(sviIfindex int, ip netip.Addr, mac net.HardwareAddr) error {
	ip = ip.Unmap()
	if sviIfindex <= 0 || !ip.IsValid() || len(mac) != 6 {
		return fmt.Errorf("invalid SVI neighbor params: ifindex=%d ip=%v mac=%v", sviIfindex, ip, mac)
	}
	af := unix.AF_INET6
	if ip.Is4() {
		af = unix.AF_INET
	}
	return netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    sviIfindex,
		Family:       af,
		State:        netlink.NUD_PERMANENT,
		Flags:        netlink.NTF_EXT_LEARNED,
		IP:           net.IP(ip.AsSlice()),
		HardwareAddr: mac,
	})
}

func (netlinkIRBNeighOps) DelPermanentNeigh(sviIfindex int, ip netip.Addr) error {
	ip = ip.Unmap()
	if sviIfindex <= 0 || !ip.IsValid() {
		return nil
	}
	af := unix.AF_INET6
	if ip.Is4() {
		af = unix.AF_INET
	}
	err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: sviIfindex,
		Family:    af,
		IP:        net.IP(ip.AsSlice()),
	})
	if err == nil || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

func (netlinkIRBNeighOps) ListPermanentLearnedNeigh(sviIfindex int) (map[netip.Addr]net.HardwareAddr, error) {
	if sviIfindex <= 0 {
		return nil, nil
	}
	neighs, err := netlink.NeighList(sviIfindex, 0)
	if err != nil {
		if errors.Is(err, unix.ENODEV) {
			return nil, nil
		}
		return nil, err
	}
	out := make(map[netip.Addr]net.HardwareAddr)
	for _, n := range neighs {
		if addr, mac, ok := permanentLearnedNeigh(n); ok {
			out[addr] = mac
		}
	}
	return out, nil
}

// ListAllPermanentLearnedNeigh returns the permanent extern_learn IPv4 and
// IPv6 neighbours of every device of the network namespace, by ifindex:
// one dump per family.
func (netlinkIRBNeighOps) ListAllPermanentLearnedNeigh() (map[int]map[netip.Addr]net.HardwareAddr, error) {
	out := make(map[int]map[netip.Addr]net.HardwareAddr)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		neighs, err := netlink.NeighList(0, family)
		if err != nil {
			return nil, err
		}
		for _, n := range neighs {
			addr, mac, ok := permanentLearnedNeigh(n)
			if !ok {
				continue
			}
			if out[n.LinkIndex] == nil {
				out[n.LinkIndex] = make(map[netip.Addr]net.HardwareAddr)
			}
			out[n.LinkIndex][addr] = mac
		}
	}
	return out, nil
}

// permanentLearnedNeigh returns the address and MAC of n if it is an IPv4
// or IPv6 entry with NUD_PERMANENT and NTF_EXT_LEARNED, as
// SetPermanentNeigh writes it.
func permanentLearnedNeigh(n netlink.Neigh) (netip.Addr, net.HardwareAddr, bool) {
	if (n.State&netlink.NUD_PERMANENT) == 0 || (n.Flags&netlink.NTF_EXT_LEARNED) == 0 {
		return netip.Addr{}, nil, false
	}
	if n.Family != unix.AF_INET && n.Family != unix.AF_INET6 {
		return netip.Addr{}, nil, false
	}
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok || len(n.HardwareAddr) != 6 {
		return netip.Addr{}, nil, false
	}
	return addr.Unmap(), append(net.HardwareAddr(nil), n.HardwareAddr...), true
}

type irbNeighDPKey struct {
	bdID uint16
	ip   netip.Addr
}

type irbNeighInstalled struct {
	sviIfindex int
	mac        [6]byte
}

func parseEVPNIRBHostIP(ip netip.Addr, ipStr string) (bgp.Family, string, bool) {
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "", "", false
	}
	if ip.Is4() {
		if ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", "", false
		}
		return bgp.FamilyVPNv4, ipStr + "/32", true
	}
	return bgp.FamilyVPNv6, ipStr + "/128", true
}

func isCanonicalLowerMAC(s string) bool {
	if len(s) != 17 {
		return false
	}
	for i := range 17 {
		c := s[i]
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func normalizeEVPNMAC(raw string) string {
	if isCanonicalLowerMAC(raw) {
		return raw
	}
	if hw, err := net.ParseMAC(raw); err == nil && len(hw) == 6 {
		return hw.String()
	}
	return strings.ToLower(raw)
}

// evpnL3Import is where an EVPN L3 route goes (evpnL3ImportVRFs).
type evpnL3Import struct {
	// vrfs are the VRFs that import it, without those a plugin claims.
	vrfs []uint32
	// imported says some VRF imports it, claimed or not.
	imported bool
	// defaultAllow says vrfs is the global VRF because no binding declares
	// EVPN route targets (vrfbgp.Manager.ImportTargetsForEVPNL3).
	defaultAllow bool
	// bridged says a bridge-only VRF imports it and was skipped.
	bridged bool
}

// evpnL3ImportVRFs returns where an RT5 (hostFam "") or the host route of
// a Dual-TLV RT2 of IP family hostFam with route targets rts goes, without
// the VRFs in excluded (claimed by a plugin). A host route skips a
// bridge-only VRF. An RT5 does not: it goes to every VRF that imports it,
// so a VRF that gets its first device or L3 AC after its binding already
// holds the RT5s received before.
func (a *Applier) evpnL3ImportVRFs(rts []string, hostFam bgp.Family, excluded []uint32) evpnL3Import {
	targets, defaultAllow := a.vrfBindings.ImportTargetsForEVPNL3(rts, hostFam)
	out := evpnL3Import{defaultAllow: defaultAllow}
	for _, t := range targets {
		if hostFam != "" && t.ID != vrf.GlobalVRFID && a.vrfBindings.VRF().IsBridgeOnly(t.Name) {
			out.bridged = true
			continue
		}
		out.imported = true
		if !slices.Contains(excluded, t.ID) {
			out.vrfs = append(out.vrfs, t.ID)
		}
	}
	return out
}

// noteEVPNL3Default logs once, each time EVPN L3 routes become default-allow,
// that a received route goes to the global VRF because no binding declares
// EVPN route targets: a node that has not opted in to EVPN installs the RT5s
// and host routes it receives in its global table. The caller holds vpnMu.
func (a *Applier) noteEVPNL3Default(imp evpnL3Import, r *bgp.EVPNRoute) {
	if !imp.defaultAllow {
		a.evpnL3DefaultLogged = false
		return
	}
	if a.evpnL3DefaultLogged || len(imp.vrfs) == 0 {
		return
	}
	a.evpnL3DefaultLogged = true
	a.logger.Warn("no VRF binding declares EVPN route targets; received RT5s and RT2 host routes are installed in the global VRF "+
		"(bind the VRF that should take them with their EVPN import RTs); logged once until a binding declares EVPN route targets",
		zap.String("rd", r.RD), zap.Strings("rts", r.RTs))
}

// irbUnimportedSets bounds irbUnimported: past it the record starts again,
// so a peer sending ever new route target sets costs memory it bounds and,
// at worst, a repeated line per set.
const irbUnimportedSets = 1024

// firstUnimported reports whether r is the first route of its type with
// its route target set that noteIRBHostRouteUnimported is told about since
// the last EVPN replay. The caller
// holds vpnMu.
func (a *Applier) firstUnimported(r *bgp.EVPNRoute) bool {
	rts := slices.Clone(r.RTs)
	slices.Sort(rts)
	key := fmt.Sprintf("%d:%s", r.Type, strings.Join(slices.Compact(rts), ","))
	if _, seen := a.irbUnimported[key]; seen {
		return false
	}
	if a.irbUnimported == nil || len(a.irbUnimported) >= irbUnimportedSets {
		a.irbUnimported = make(map[string]struct{})
	}
	a.irbUnimported[key] = struct{}{}
	return true
}

// noteIRBHostRouteUnimported logs, once per route target set, that an RT2
// carries an L3 SID for a host route no L3 VRF imports. The caller holds
// vpnMu.
func (a *Applier) noteIRBHostRouteUnimported(r *bgp.EVPNRoute) {
	if !a.firstUnimported(r) {
		return
	}
	a.logger.Warn("EVPN RT2 carries an L3 SID but no L3 VRF imports its route targets; its host route is not installed "+
		"(bind the L3 VRF with these EVPN import RTs, or, for the L3 VRF of a symmetric IRB bridge domain without EVPN RTs, with them as vpnv4/vpnv6 import RTs); "+
		"logged once per route target set",
		zap.Strings("rts", r.RTs), zap.String("rd", r.RD), zap.String("ip", r.IPAddr))
}

func (a *Applier) logEVPNIRBDiagnostic(r *bgp.EVPNRoute, prefix string, diag vpnDiagnostic) {
	switch diag {
	case vpnSteeringInvalidNextHop:
		a.logger.Warn("colored EVPN RT2 IRB route has no parseable next hop; not steering",
			zap.String("prefix", prefix), zap.Uint32("color", r.Color), zap.String("nexthop", r.NextHop))
	case vpnSteeringNonIPv6NextHop:
		a.logger.Warn("colored EVPN RT2 IRB route next hop is not IPv6; not steering",
			zap.String("prefix", prefix), zap.Uint32("color", r.Color), zap.String("nexthop", r.NextHop))
	}
}

// installsEVPNIRBHostRoute reports whether applyEVPNMACIPL3 places the L3 part
// of the non-withdrawn RT2 r as a host route in at least one VRF.
func (a *Applier) installsEVPNIRBHostRoute(r *bgp.EVPNRoute, excluded []uint32) bool {
	if r == nil || r.Type != bgp.EVPNRouteTypeMACIP || r.MAC == "" || r.IPAddr == "" || !isUsableSRv6SID(r.L3SRv6SID) {
		return false
	}
	ip, err := netip.ParseAddr(r.IPAddr)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	fam, _, ok := parseEVPNIRBHostIP(ip, ip.String())
	return ok && len(a.evpnL3ImportVRFs(r.RTs, fam, excluded).vrfs) > 0
}

// applyEVPNMACIPL3 handles the L3 phases of an EVPN RT2 MAC+IP event under a
// single vpnMu critical section, strictly AFTER evpnMu has been released:
//  1. RT5 GW-IP overlay index resolution (reconcileRT5GWFromRT2Locked)
//  2. Symmetric IRB /32 or /128 host route programming (applyEVPNIRBHostRouteLocked)
//
// MAC-only RT2 events (r.IPAddr == "") return immediately without touching vpnMu.
func (a *Applier) applyEVPNMACIPL3(r *bgp.EVPNRoute, src bgp.PathSource, withdraw bool, excluded []uint32, llgrStale bool) {
	if r == nil || r.MAC == "" || r.IPAddr == "" {
		return
	}
	ip, err := netip.ParseAddr(r.IPAddr)
	if err != nil {
		return
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return
	}

	ipStr := ip.String()
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	defer a.flushTrackedFailure(&a.vpnWriteFailed)
	defer a.flushVPNFreedLocked()
	release := a.vrfBindings.VRF().HoldIDs()
	defer release()

	a.reconcileRT5GWFromRT2Locked(r, src, ipStr, withdraw, llgrStale)
	a.applyEVPNIRBHostRouteLocked(r, src, ip, ipStr, withdraw, excluded, llgrStale)
}

func (a *Applier) applyEVPNIRBHostRouteLocked(r *bgp.EVPNRoute, src bgp.PathSource, ip netip.Addr, ipStr string, withdraw bool, excluded []uint32, llgrStale bool) {
	fam, hostPrefix, ok := parseEVPNIRBHostIP(ip, ipStr)
	if !ok {
		return
	}
	rk := vpnRouteKey{
		family: fam,
		prefix: hostPrefix,
		path: vpnPathKey{
			origin: vpnOriginEVPNRT2IRB,
			rd:     r.RD,
			etag:   r.EthernetTag,
			mac:    normalizeEVPNMAC(r.MAC),
			source: src,
		},
	}
	if withdraw || r.L3SRv6SID == "" || !isUsableSRv6SID(r.L3SRv6SID) {
		a.removeVPNRoute(rk, nil)
		return
	}
	imp := a.evpnL3ImportVRFs(r.RTs, fam, excluded)
	// A PE that only bridges the segment wants no host route: a symmetric
	// IRB elsewhere sends them, with their L3 VRF's route targets too.
	if !imp.imported && (!imp.bridged || a.vrfBindings.VRF().HasSymmetricIRB()) {
		a.noteIRBHostRouteUnimported(r)
	}
	a.noteEVPNL3Default(imp, r)
	vrfs, importAllowed := imp.vrfs, len(imp.vrfs) > 0
	vr := &bgp.VPNRoute{
		Family:           fam,
		Prefix:           hostPrefix,
		RD:               r.RD,
		RTs:              r.RTs,
		SRv6SID:          r.L3SRv6SID,
		SIDStructure:     r.L3SIDStructure,
		EndpointBehavior: r.L3EndpointBehavior,
		NextHop:          r.NextHop,
		Color:            r.Color,
	}
	path, diag := selectVPNPath(vr, importAllowed)
	a.logEVPNIRBDiagnostic(r, hostPrefix, diag)
	if path == nil {
		a.removeVPNRoute(rk, nil)
		return
	}
	path.llgrStale = llgrStale
	a.placeVPNRoute(rk, path, vrfs)
}

func isZeroMAC(mac net.HardwareAddr) bool {
	for _, b := range mac {
		if b != 0 {
			return false
		}
	}
	return true
}

func irbNeighKeyOf(bdID uint16, fk evpnFdbKey, mac net.HardwareAddr) (irbNeighDPKey, bool) {
	if bdID == 0 || fk.ip == "" || len(mac) != 6 || mac[0]&0x01 != 0 || isZeroMAC(mac) {
		return irbNeighDPKey{}, false
	}
	ip, err := netip.ParseAddr(fk.ip)
	if err != nil {
		return irbNeighDPKey{}, false
	}
	ip = ip.Unmap()
	if _, _, ok := parseEVPNIRBHostIP(ip, ip.String()); !ok {
		return irbNeighDPKey{}, false
	}
	return irbNeighDPKey{bdID: bdID, ip: ip}, true
}

func matchesAnycastGW(irb vrf.IRB, ip netip.Addr, mac net.HardwareAddr) bool {
	if irb.AnycastIPv4 != "" {
		if p, err := netip.ParsePrefix(irb.AnycastIPv4); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	if irb.AnycastIPv6 != "" {
		if p, err := netip.ParsePrefix(irb.AnycastIPv6); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	if irb.AnycastMAC != "" {
		if gwMAC, err := net.ParseMAC(irb.AnycastMAC); err == nil && bytes.Equal(gwMAC, mac) {
			return true
		}
	}
	return false
}

func (t *evpnTable) laterIRBNeigh(x, y evpnFdbKey, bdID uint16) bool {
	xStale := t.fdb[x].llgrStale
	yStale := t.fdb[y].llgrStale
	if xStale != yStale {
		return !xStale
	}
	seq := func(k evpnFdbKey) uint64 {
		if p := t.places[k.route()]; p.bdID == bdID {
			return p.seq
		}
		return 0
	}
	return cmp.Or(
		cmp.Compare(seq(x), seq(y)),
		cmp.Compare(y.rd, x.rd),
		cmp.Compare(y.etag, x.etag),
		cmp.Compare(y.mac, x.mac),
		cmp.Compare(y.ip, x.ip),
	) > 0
}

func sortedIRBNeighKeys(m map[irbNeighDPKey]struct{}) []irbNeighDPKey {
	return slices.SortedFunc(maps.Keys(m), func(a, b irbNeighDPKey) int {
		return cmp.Or(cmp.Compare(a.bdID, b.bdID), a.ip.Compare(b.ip))
	})
}

func (a *Applier) addIRBNeighContribLocked(fk evpnFdbKey, st evpnFdbState) {
	nk, ok := irbNeighKeyOf(st.bdID, fk, st.mac)
	if !ok {
		return
	}
	if a.evpn.irbNeighContribs[nk] == nil {
		a.evpn.irbNeighContribs[nk] = make(map[evpnFdbKey]struct{})
	}
	a.evpn.irbNeighContribs[nk][fk] = struct{}{}
}

func (a *Applier) removeIRBNeighContribLocked(fk evpnFdbKey, st evpnFdbState) {
	nk, ok := irbNeighKeyOf(st.bdID, fk, st.mac)
	if !ok {
		return
	}
	contribs := a.evpn.irbNeighContribs[nk]
	if contribs == nil {
		return
	}
	delete(contribs, fk)
	if len(contribs) == 0 {
		delete(a.evpn.irbNeighContribs, nk)
	}
}

func (a *Applier) survivingIRBNeighContribLocked(nk irbNeighDPKey) (evpnFdbKey, evpnFdbState, bool) {
	var best evpnFdbKey
	found := false
	for fk := range a.evpn.irbNeighContribs[nk] {
		if !a.backed(fk) {
			continue
		}
		if !found || a.evpn.laterIRBNeigh(fk, best, nk.bdID) {
			best, found = fk, true
		}
	}
	if !found {
		return evpnFdbKey{}, evpnFdbState{}, false
	}
	return best, a.evpn.fdb[best], true
}

func (a *Applier) desiredIRBNeighLocked(nk irbNeighDPKey) (want bool, sviIfindex int, mac [6]byte) {
	if a.vrfBindings == nil {
		return false, 0, mac
	}
	sviIdx, irb, hasIRB := a.vrfBindings.VRF().IRBInfoForBD(nk.bdID)
	if !hasIRB || sviIdx == 0 || !irb.EffectiveArpNdSuppression() {
		return false, 0, mac
	}
	_, winSt, ok := a.survivingIRBNeighContribLocked(nk)
	if !ok || len(winSt.mac) != 6 || matchesAnycastGW(irb, nk.ip, winSt.mac) {
		return false, 0, mac
	}
	copy(mac[:], winSt.mac)
	return true, int(sviIdx), mac
}

func (a *Applier) reconcileIRBNeighForEntryLocked(fk evpnFdbKey, st evpnFdbState) {
	nk, ok := irbNeighKeyOf(st.bdID, fk, st.mac)
	if !ok {
		return
	}
	a.reconcileIRBNeighKeyLocked(nk, false)
}

func (a *Applier) reconcileIRBNeighKeyLocked(nk irbNeighDPKey, force bool) bool {
	if a.irbNeigh == nil {
		return true
	}
	want, wantIfindex, wantMAC := a.desiredIRBNeighLocked(nk)
	cur, installed := a.evpn.irbNeigh[nk]
	if !want {
		return a.deleteIRBNeighLocked(nk, cur, installed)
	}
	if !force && installed && cur.sviIfindex == wantIfindex && cur.mac == wantMAC {
		delete(a.evpn.irbNeighPending, nk)
		return true
	}
	if installed && cur.sviIfindex != wantIfindex {
		if !a.deleteIRBNeighLocked(nk, cur, true) {
			return false
		}
	}
	if err := a.irbNeigh.SetPermanentNeigh(wantIfindex, nk.ip, net.HardwareAddr(wantMAC[:])); err != nil {
		a.logger.Error("install SVI permanent neighbor",
			zap.Uint16("bd_id", nk.bdID), zap.Int("svi_ifindex", wantIfindex),
			zap.Stringer("ip", nk.ip), zap.Error(err))
		if force {
			// The kernel may have flushed the SVI neighbor table (e.g. VRF
			// re-enslave); drop the stale ledger record so retryIRBNeighborsLocked
			// does not short-circuit on installed && same.
			delete(a.evpn.irbNeigh, nk)
		}
		a.evpn.irbNeighPending[nk] = struct{}{}
		a.evpn.writeFailed = true
		return false
	}
	a.evpn.irbNeigh[nk] = irbNeighInstalled{sviIfindex: wantIfindex, mac: wantMAC}
	delete(a.evpn.irbNeighPending, nk)
	a.adoptRetainedIRBNeighLocked(wantIfindex, nk.ip)
	return true
}

func (a *Applier) deleteIRBNeighLocked(nk irbNeighDPKey, cur irbNeighInstalled, installed bool) bool {
	if !installed {
		delete(a.evpn.irbNeighPending, nk)
		// If SweepRetained already ran and left an earlier-run retained SVI
		// neighbor for nk.ip in place while this route's install was pending,
		// schedule the tracked pass so retrySweepRetainedEVPNLocked sweeps it.
		if re := a.evpn.retained; re != nil && re.swept {
			for k := range re.irbNeigh {
				if k.ip == nk.ip.Unmap() {
					a.evpn.writeFailed = true
					break
				}
			}
		}
		return true
	}
	if err := a.irbNeigh.DelPermanentNeigh(cur.sviIfindex, nk.ip); err != nil {
		a.logger.Error("delete SVI permanent neighbor",
			zap.Uint16("bd_id", nk.bdID), zap.Int("svi_ifindex", cur.sviIfindex),
			zap.Stringer("ip", nk.ip), zap.Error(err))
		a.evpn.irbNeighPending[nk] = struct{}{}
		a.evpn.writeFailed = true
		return false
	}
	delete(a.evpn.irbNeigh, nk)
	delete(a.evpn.irbNeighPending, nk)
	a.adoptRetainedIRBNeighLocked(cur.sviIfindex, nk.ip)
	return true
}

func (a *Applier) retryIRBNeighborsLocked() int {
	failed := 0
	for _, nk := range sortedIRBNeighKeys(a.evpn.irbNeighPending) {
		if !a.reconcileIRBNeighKeyLocked(nk, false) {
			failed++
		}
	}
	return failed
}

// SyncIRBNeighborsForBD reconciles kernel SVI permanent neighbors for bdID
// against the current VRF IRB suppression configuration and active remote
// EVPN RT2 MAC+IP routes. It forces re-installation via NeighSet because SVI
// reconfiguration (VRF master change, MAC or address update) can cause the
// kernel to flush existing NUD_PERMANENT entries without notifying the applier.
func (a *Applier) SyncIRBNeighborsForBD(bdID uint16) {
	if a == nil || a.evpn == nil || bdID == 0 {
		return
	}
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)

	keys := make(map[irbNeighDPKey]struct{})
	for nk := range a.evpn.irbNeighContribs {
		if nk.bdID == bdID {
			keys[nk] = struct{}{}
		}
	}
	for nk := range a.evpn.irbNeigh {
		if nk.bdID == bdID {
			keys[nk] = struct{}{}
		}
	}
	for _, nk := range sortedIRBNeighKeys(keys) {
		a.reconcileIRBNeighKeyLocked(nk, true)
	}
}

// ClearIRBNeighborsForBD deletes all NUD_PERMANENT | NTF_EXT_LEARNED remote
// neighbors installed for bdID / sviIfindex. Active RT2 contributions stay
// indexed so re-attaching IRB with suppression repopulates them immediately.
func (a *Applier) ClearIRBNeighborsForBD(bdID uint16, sviIfindex int) {
	if a == nil || a.evpn == nil || a.irbNeigh == nil {
		return
	}
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)

	for nk, inst := range a.evpn.irbNeigh {
		if nk.bdID != bdID {
			continue
		}
		ifIdx := inst.sviIfindex
		if ifIdx <= 0 {
			ifIdx = sviIfindex
		}
		if err := a.irbNeigh.DelPermanentNeigh(ifIdx, nk.ip); err != nil {
			a.logger.Error("delete SVI permanent neighbor on IRB clear",
				zap.Uint16("bd_id", bdID), zap.Stringer("ip", nk.ip), zap.Error(err))
			a.evpn.irbNeighPending[nk] = struct{}{}
			a.evpn.writeFailed = true
			continue
		}
		delete(a.evpn.irbNeigh, nk)
		delete(a.evpn.irbNeighPending, nk)
	}
	for nk := range a.evpn.irbNeighPending {
		if nk.bdID == bdID {
			if _, still := a.evpn.irbNeigh[nk]; !still {
				delete(a.evpn.irbNeighPending, nk)
			}
		}
	}
	if sviIfindex > 0 {
		if err := a.sweepPermanentLearnedNeighLocked(sviIfindex); err == nil {
			a.clearRetainedIRBNeighForSVILocked(sviIfindex)
		}
	}
}

func (a *Applier) sweepPermanentLearnedNeighLocked(sviIfindex int) error {
	learned, err := a.irbNeigh.ListPermanentLearnedNeigh(sviIfindex)
	if err != nil {
		a.logger.Warn("list SVI permanent learned neighbors for sweep",
			zap.Int("svi_ifindex", sviIfindex), zap.Error(err))
		return err
	}
	var errs []error
	for ip := range learned {
		if derr := a.irbNeigh.DelPermanentNeigh(sviIfindex, ip); derr != nil {
			errs = append(errs, derr)
		}
	}
	return errors.Join(errs...)
}

func (a *Applier) cleanupIRBNeighbors() error {
	if a == nil || a.evpn == nil || a.irbNeigh == nil {
		return nil
	}
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()

	var errs []error
	swept := make(map[int]struct{})
	for nk, inst := range a.evpn.irbNeigh {
		if err := a.irbNeigh.DelPermanentNeigh(inst.sviIfindex, nk.ip); err != nil {
			errs = append(errs, err)
		}
	}
	clear(a.evpn.irbNeigh)
	clear(a.evpn.irbNeighPending)
	clear(a.evpn.irbNeighContribs)

	if a.vrfBindings != nil {
		for _, v := range a.vrfBindings.VRF().List() {
			if v.Bridge == nil || v.IRB == nil || !v.IRB.EffectiveArpNdSuppression() || v.Bridge.Ifindex == 0 {
				continue
			}
			idx := int(v.Bridge.Ifindex)
			if _, done := swept[idx]; done {
				continue
			}
			swept[idx] = struct{}{}
			if err := a.sweepPermanentLearnedNeighLocked(idx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
