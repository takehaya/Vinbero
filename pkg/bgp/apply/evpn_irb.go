package apply

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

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

func (a *Applier) evpnIRBImportVRFs(rts []string, excluded []uint32) ([]uint32, bool) {
	targets := a.vrfBindings.ImportTargetsForEVPNL3(rts)
	if len(targets) == 0 {
		return nil, false
	}
	vrfs := make([]uint32, 0, len(targets))
	for _, t := range targets {
		if slices.Contains(excluded, t.ID) {
			continue
		}
		if t.ID != vrf.GlobalVRFID && a.vrfBindings.VRF().IsBridgeOnly(t.Name) {
			continue
		}
		vrfs = append(vrfs, t.ID)
	}
	if len(vrfs) == 0 {
		return nil, false
	}
	return vrfs, true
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
	vrfs, importAllowed := a.evpnIRBImportVRFs(r.RTs, excluded)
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
