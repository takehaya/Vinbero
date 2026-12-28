package apply

import "github.com/takehaya/vinbero/pkg/bgp"

// ImportStats counts paths held in the applier's VPN destinations, including
// backups. A path imported into two VRFs contributes once in each VRF.
// Gateway waits count received RT5s with no resolution in any importing VRF.
type ImportStats struct {
	RT5, IRBHosts                     int
	WaitingRT5, SVINeighbors          int
	StaleVPNv4, StaleVPNv6, StaleEVPN int
}

// WithImportStats enables counters before the first route is applied.
func WithImportStats() Option {
	return func(a *Applier) { a.vpnGroups.stats = &ImportStats{} }
}

// ImportStats copies counters under their respective locks. No route or
// neighbour enumeration or metric delivery happens under either lock.
func (a *Applier) ImportStats() ImportStats {
	a.vpnMu.Lock()
	if a.vpnGroups.stats == nil {
		a.vpnMu.Unlock()
		return ImportStats{}
	}
	out := *a.vpnGroups.stats
	a.vpnMu.Unlock()
	a.evpnMu.Lock()
	out.SVINeighbors = len(a.evpn.irbNeigh)
	a.evpnMu.Unlock()
	return out
}

func (s *ImportStats) path(f bgp.Family, key vpnPathKey, p *vpnPath, delta int) {
	switch key.origin {
	case vpnOriginEVPNRT5:
		s.RT5 += delta
	case vpnOriginEVPNRT2IRB:
		s.IRBHosts += delta
	}
	if !p.llgrStale {
		return
	}
	switch key.replayFamily(f) {
	case bgp.FamilyVPNv4:
		s.StaleVPNv4 += delta
	case bgp.FamilyVPNv6:
		s.StaleVPNv6 += delta
	case bgp.FamilyEVPN:
		s.StaleEVPN += delta
	}
}
