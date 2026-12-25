package vrfbgp

import (
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// IRBHostRouteRTFamily returns the family whose route targets in direction
// dir go with the Dual-TLV RT2 host routes of IP family ipFam (FamilyVPNv4
// or FamilyVPNv6) when b's VRF is the L3 VRF of a Symmetric IRB bridge
// domain: FamilyEVPN when b declares an EVPN route target in dir, else ipFam.
// The exporter puts the export route targets on the RT2s it originates and
// the applier imports host routes by the import route targets, so two PEs
// whose L3 VRFs are bound alike, with or without EVPN route targets, agree.
// b is a normalized binding.
func (b Binding) IRBHostRouteRTFamily(dir Direction, ipFam bgp.Family) bgp.Family {
	for _, rt := range b.Families[bgp.FamilyEVPN].RouteTargets {
		if rt.Direction.Has(dir) {
			return bgp.FamilyEVPN
		}
	}
	return ipFam
}

// IRBHostRouteRTs returns the route targets in dir under
// IRBHostRouteRTFamily(dir, ipFam).
func (b Binding) IRBHostRouteRTs(dir Direction, ipFam bgp.Family) []string {
	fam := b.IRBHostRouteRTFamily(dir, ipFam)
	var out []string
	for _, rt := range b.Families[fam].RouteTargets {
		if rt.Direction.Has(dir) {
			out = append(out, rt.RT)
		}
	}
	return out
}

// EVPNL3HostFamily returns the family of the host route an EVPN route
// carries for the L3 import: FamilyVPNv4 or FamilyVPNv6 for an RT2 with an
// IP address, "" for any other route (an RT5 IP Prefix route).
func EVPNL3HostFamily(r *bgp.EVPNRoute) bgp.Family {
	if r == nil || r.Type != bgp.EVPNRouteTypeMACIP {
		return ""
	}
	ip, err := netip.ParseAddr(r.IPAddr)
	if err != nil {
		return ""
	}
	if ip.Unmap().Is4() {
		return bgp.FamilyVPNv4
	}
	return bgp.FamilyVPNv6
}

// ImportTargetsForEVPNL3 returns every VRF that imports an EVPN L3 route
// with route targets rts, without requiring a bridge facet: an RT5 IP
// Prefix route (hostFam "") or the host route of a Dual-TLV RT2 (hostFam
// FamilyVPNv4 or FamilyVPNv6, its IP family). A VRF imports either by its
// EVPN import route targets. A host route also goes to the L3 VRF of a
// Symmetric IRB bridge domain whose binding declares no EVPN import route
// target, by its import route targets of hostFam (IRBHostRouteRTFamily), the
// route targets the exporter puts on such a VRF's RT2s. defaultAllow is true
// while no binding declares FamilyEVPN with any RT: targets is then the
// global VRF. The binding of a bridge-only VRF ends that default too, so a
// PE that only bridges EVPN does not install the L3 routes of every tenant
// in its global VRF. The lookup costs the route's own route targets
// (bindingIndex).
func (m *Manager) ImportTargetsForEVPNL3(rts []string, hostFam bgp.Family) (targets []ImportTarget, defaultAllow bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.emptyForFamilyLocked(bgp.FamilyEVPN) {
		return []ImportTarget{{Name: vrf.GlobalVRFName, ID: vrf.GlobalVRFID}}, true
	}
	var names []string
	add := func(name string) { names = append(names, name) }
	m.importersLocked(rts, bgp.FamilyEVPN, add)
	if hostFam != "" {
		m.irbHostRouteImportersLocked(rts, hostFam, add)
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if id, ok := m.vrf.IDForName(name); ok {
			targets = append(targets, ImportTarget{Name: name, ID: id})
		}
	}
	return targets, false
}

// irbHostRouteImportersLocked calls fn with each binding that imports one of
// rts under ipFam and takes the host routes of IP family ipFam by those route
// targets (IRBHostRouteRTFamily): the L3 VRF of a Symmetric IRB bridge
// domain without an EVPN import route target. The caller holds m.mu.
func (m *Manager) irbHostRouteImportersLocked(rts []string, ipFam bgp.Family, fn func(name string)) {
	m.importersLocked(rts, ipFam, func(name string) {
		if m.bindings[name].IRBHostRouteRTFamily(DirectionImport, ipFam) == ipFam && m.vrf.IsSymmetricIRBL3(name) {
			fn(name)
		}
	})
}

// irbHostRouteImportPairsLocked lists, for ImportFilterKey of FamilyEVPN,
// each route target an IRB L3 VRF takes host routes by under vpnv4 or vpnv6
// (irbHostRouteImportersLocked). The caller holds m.mu.
func (m *Manager) irbHostRouteImportPairsLocked() []string {
	var pairs []string
	for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
		for rt, names := range m.index.imports[fam] {
			for name := range names {
				if m.bindings[name].IRBHostRouteRTFamily(DirectionImport, fam) == fam && m.vrf.IsSymmetricIRBL3(name) {
					pairs = append(pairs, name+"="+string(fam)+":"+rt)
				}
			}
		}
	}
	return pairs
}

// EVPNImporters reports which VRFs import EVPN routes by an EVPN import
// route target: routes says one of them routes (it is not bridge-only),
// bridgeOnly lists, sorted, the bridge-only ones, which take RT5s but no
// host route, and where no packet is looked up yet. The L3 VRF of a
// Symmetric IRB bridge domain that takes host routes by vpnv4 / vpnv6
// import RTs takes no RT5 and is not counted. The import filter hook uses it to say what the end of the EVPN L3
// default leaves. It walks the EVPN import index: call it on a binding
// change, not per route.
func (m *Manager) EVPNImporters() (routes bool, bridgeOnly []string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, names := range m.index.imports[bgp.FamilyEVPN] {
		for name := range names {
			if m.vrf.IsBridgeOnly(name) {
				bridgeOnly = append(bridgeOnly, name)
			} else {
				routes = true
			}
		}
	}
	slices.Sort(bridgeOnly)
	return routes, slices.Compact(bridgeOnly)
}
