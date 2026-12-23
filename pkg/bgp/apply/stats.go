package apply

import (
	"net/netip"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// ApplierStats is a point-in-time read-only snapshot of BGP route-applier
// operational counters exposed to Prometheus /metrics.
type ApplierStats struct {
	LLGRStaleVPNv4         int
	LLGRStaleVPNv6         int
	LLGRStaleEVPN          int
	LLGRStaleSRPolicyIPv6  int
	LLGRStaleMUP           int
	LLGRStaleIPv4Unicast   int
	LLGRStaleIPv6Unicast   int
	EVPNRT5RoutesV4        int
	EVPNRT5RoutesV6        int
	EVPNRT5PendingGWRoutes int
	EVPNIRBHostRoutesV4    int
	EVPNIRBHostRoutesV6    int
	EVPNIRBSVINeighbors    int
}

type staleIRBKey struct {
	rd     string
	etag   uint32
	mac    string
	ip     string
	source bgp.PathSource
}

// StatsSnapshot returns a lock-safe read-only snapshot of the applier's
// RFC 9494 LLGR stale path counts, EVPN RT5 routes, and EVPN IRB state.
// Locks are acquired one subsystem at a time and never nested.
func (a *Applier) StatsSnapshot() ApplierStats {
	if a == nil {
		return ApplierStats{}
	}
	var out ApplierStats
	staleIRB := a.snapshotVPNStats(&out)
	a.snapshotEVPNStats(&out, staleIRB)
	a.snapshotUnicastStats(&out)
	a.snapshotSRPolicyStats(&out)
	a.snapshotMUPStats(&out)
	return out
}

func (a *Applier) snapshotVPNStats(out *ApplierStats) []staleIRBKey {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	var staleIRB []staleIRBKey
	if a.vpnGroups != nil {
		for rk, vrfs := range a.vpnGroups.placed {
			p := a.activeVPNPathLocked(rk, vrfs)
			if p == nil {
				continue
			}
			countPlacedVPNRoute(rk, p, out, &staleIRB)
		}
	}
	if a.rt5GW != nil {
		for rk, pend := range a.rt5GW.pending {
			if a.rt5PendingResolvedLocked(rk) {
				continue
			}
			out.EVPNRT5PendingGWRoutes++
			if pend.llgrStale {
				out.LLGRStaleEVPN++
			}
		}
	}
	return staleIRB
}

func (a *Applier) activeVPNPathLocked(rk vpnRouteKey, vrfs []uint32) *vpnPath {
	for _, vrfID := range vrfs {
		if d := a.vpnGroups.dests[rk.dest(vrfID)]; d != nil {
			if p, ok := d.paths[rk.path]; ok {
				return p
			}
		}
	}
	return nil
}

func countPlacedVPNRoute(rk vpnRouteKey, p *vpnPath, out *ApplierStats, staleIRB *[]staleIRBKey) {
	isV4 := rk.family == bgp.FamilyVPNv4
	switch rk.path.origin {
	case vpnOriginEVPNRT5:
		addFamilyCount(isV4, &out.EVPNRT5RoutesV4, &out.EVPNRT5RoutesV6)
		if p.llgrStale {
			out.LLGRStaleEVPN++
		}
	case vpnOriginEVPNRT2IRB:
		addFamilyCount(isV4, &out.EVPNIRBHostRoutesV4, &out.EVPNIRBHostRoutesV6)
		if p.llgrStale {
			*staleIRB = append(*staleIRB, staleIRBKey{
				rd:     rk.path.rd,
				etag:   rk.path.etag,
				mac:    rk.path.mac,
				ip:     hostIPFromPrefix(rk.prefix),
				source: rk.path.source,
			})
		}
	default:
		if p.llgrStale {
			addFamilyCount(isV4, &out.LLGRStaleVPNv4, &out.LLGRStaleVPNv6)
		}
	}
}

func hostIPFromPrefix(prefix string) string {
	if p, err := netip.ParsePrefix(prefix); err == nil {
		return p.Addr().Unmap().String()
	}
	return prefix
}

func canonicalEVPNIP(raw string) string {
	if a, err := netip.ParseAddr(raw); err == nil {
		return a.Unmap().String()
	}
	return raw
}

func addFamilyCount(isV4 bool, v4, v6 *int) {
	if isV4 {
		*v4++
		return
	}
	*v6++
}

func (a *Applier) rt5PendingResolvedLocked(rk vpnRouteKey) bool {
	if a.vpnGroups == nil {
		return false
	}
	return a.activeVPNPathLocked(rk, a.vpnGroups.placed[rk]) != nil
}

func (a *Applier) snapshotEVPNStats(out *ApplierStats, staleIRB []staleIRBKey) {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	var seenStaleRT2 map[staleIRBKey]struct{}
	if len(staleIRB) > 0 {
		seenStaleRT2 = make(map[staleIRBKey]struct{}, len(staleIRB))
	}
	if a.evpn != nil {
		for k, paths := range a.evpn.paths {
			for _, p := range paths {
				if !p.llgrStale {
					continue
				}
				out.LLGRStaleEVPN++
				if seenStaleRT2 != nil && k.typ == bgp.EVPNRouteTypeMACIP {
					seenStaleRT2[staleIRBKey{
						rd:     k.rd,
						etag:   k.etag,
						mac:    normalizeEVPNMAC(k.mac),
						ip:     canonicalEVPNIP(k.ip),
						source: p.source,
					}] = struct{}{}
				}
			}
		}
		out.EVPNIRBSVINeighbors = len(a.evpn.irbNeigh)
	}
	for _, s := range staleIRB {
		if _, dup := seenStaleRT2[s]; !dup {
			out.LLGRStaleEVPN++
		}
	}
}

func (a *Applier) snapshotUnicastStats(out *ApplierStats) {
	if a.unicast == nil {
		return
	}
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	for pfx, sources := range a.unicast.paths {
		isV4 := pfx.Addr().Unmap().Is4()
		for _, up := range sources {
			if up.llgrStale {
				addFamilyCount(isV4, &out.LLGRStaleIPv4Unicast, &out.LLGRStaleIPv6Unicast)
			}
		}
	}
}

func (a *Applier) snapshotSRPolicyStats(out *ApplierStats) {
	if a.srPolicy == nil {
		return
	}
	a.srPolicy.mu.Lock()
	defer a.srPolicy.mu.Unlock()
	for _, st := range a.srPolicy.byKey {
		for _, cps := range st.candidates {
			for _, cp := range cps {
				if cp.LLGRStale {
					out.LLGRStaleSRPolicyIPv6++
				}
			}
		}
	}
}

func (a *Applier) snapshotMUPStats(out *ApplierStats) {
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	for _, st := range a.mupT1ST {
		if st.llgrStale {
			out.LLGRStaleMUP++
		}
	}
	for _, st := range a.mupT2ST {
		if !st.withdrawn && st.llgrStale {
			out.LLGRStaleMUP++
		}
	}
	for _, e := range a.mupISD {
		if e.llgrStale {
			out.LLGRStaleMUP++
		}
	}
	for _, e := range a.mupDSD {
		if e.llgrStale {
			out.LLGRStaleMUP++
		}
	}
}
