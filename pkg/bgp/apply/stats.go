package apply

import "github.com/takehaya/vinbero/pkg/bgp"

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

// StatsSnapshot returns a lock-safe read-only snapshot of the applier's
// RFC 9494 LLGR stale path counts, EVPN RT5 routes, and EVPN IRB state.
// Locks are acquired one subsystem at a time and never nested.
func (a *Applier) StatsSnapshot() ApplierStats {
	if a == nil {
		return ApplierStats{}
	}
	var out ApplierStats
	a.snapshotVPNStats(&out)
	a.snapshotEVPNStats(&out)
	a.snapshotUnicastStats(&out)
	a.snapshotSRPolicyStats(&out)
	a.snapshotMUPStats(&out)
	return out
}

func (a *Applier) snapshotVPNStats(out *ApplierStats) {
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	if a.vpnGroups != nil {
		for dk, d := range a.vpnGroups.dests {
			countVPNDestStats(dk.family, d, out)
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
}

func countVPNDestStats(fam bgp.Family, d *vpnDest, out *ApplierStats) {
	isV4 := fam == bgp.FamilyVPNv4
	for pk, p := range d.paths {
		switch pk.origin {
		case vpnOriginEVPNRT5:
			addFamilyCount(isV4, &out.EVPNRT5RoutesV4, &out.EVPNRT5RoutesV6)
		case vpnOriginEVPNRT2IRB:
			addFamilyCount(isV4, &out.EVPNIRBHostRoutesV4, &out.EVPNIRBHostRoutesV6)
		}
		if !p.llgrStale {
			continue
		}
		if pk.origin == vpnOriginL3VPN {
			addFamilyCount(isV4, &out.LLGRStaleVPNv4, &out.LLGRStaleVPNv6)
			continue
		}
		out.LLGRStaleEVPN++
	}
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
	for _, vrfID := range a.vpnGroups.placed[rk] {
		if d := a.vpnGroups.dests[rk.dest(vrfID)]; d != nil {
			if _, ok := d.paths[rk.path]; ok {
				return true
			}
		}
	}
	return false
}

func (a *Applier) snapshotEVPNStats(out *ApplierStats) {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	if a.evpn == nil {
		return
	}
	for _, paths := range a.evpn.paths {
		for _, p := range paths {
			if p.llgrStale {
				out.LLGRStaleEVPN++
			}
		}
	}
	out.EVPNIRBSVINeighbors = len(a.evpn.irbNeigh)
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
