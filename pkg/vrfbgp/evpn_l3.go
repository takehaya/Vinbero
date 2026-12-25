package vrfbgp

import (
	"net/netip"
	"slices"
	"strings"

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
// while no binding imports EVPN L3 routes (evpnL3DefaultAllowLocked):
// targets is then the global VRF. The lookup costs the route's own route
// targets (bindingIndex).
func (m *Manager) ImportTargetsForEVPNL3(rts []string, hostFam bgp.Family) (targets []ImportTarget, defaultAllow bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.evpnL3DefaultAllowLocked() {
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

// ImportFilterEVPNL3DefaultAllow ends the ImportFilterKey of FamilyEVPN while
// no binding imports EVPN L3 routes, and every received RT5 and host route
// of an RT2 goes to the global VRF (ImportTargetsForEVPNL3).
const ImportFilterEVPNL3DefaultAllow = ";l3=allow"

// ImportFilterBridgeOnly follows the name of a bridge-only VRF in the
// ImportFilterKey of FamilyEVPN, so a VRF that becomes bridge-only, or
// stops being so, changes the key.
const ImportFilterBridgeOnly = "(bridge-only)"

// evpnImportFilterKeyLocked is ImportFilterKey(FamilyEVPN): every VRF and
// route target that imports EVPN routes, marked ImportFilterBridgeOnly for a
// bridge-only VRF (which takes RT2s and RT3s but no L3 route), those an IRB
// L3 VRF takes host routes by under vpnv4 / vpnv6, and
// ImportFilterEVPNL3DefaultAllow while EVPN L3 routes are default-allow.
// RT2s and RT3s have no default-allow (they fail closed without a bridged
// binding), so there is no other. The caller holds m.mu.
func (m *Manager) evpnImportFilterKeyLocked() string {
	pairs := m.irbHostRouteImportPairsLocked()
	for rt, names := range m.index.imports[bgp.FamilyEVPN] {
		for name := range names {
			if m.vrf.IsBridgeOnly(name) {
				pairs = append(pairs, name+ImportFilterBridgeOnly+"="+rt)
			} else {
				pairs = append(pairs, name+"="+rt)
			}
		}
	}
	slices.Sort(pairs)
	key := "import:" + strings.Join(slices.Compact(pairs), ",")
	if m.evpnL3DefaultAllowLocked() {
		key += ImportFilterEVPNL3DefaultAllow
	}
	return key
}

// evpnL3Count is how many bindings imported EVPN L3 routes at the bindings'
// gen and the VRFs' ShapeGen it was counted at.
type evpnL3Count struct {
	gen, shapeGen uint64
	importers     int
}

// evpnL3DefaultAllowLocked reports whether no binding imports EVPN L3
// routes, so that RT5s and the host routes of RT2s go to the global VRF, the
// default of a node that has not opted in. A binding imports them when it
// declares FamilyEVPN with an RT and its VRF is not bridge-only (it routes),
// or when its VRF takes host routes by vpnv4 / vpnv6 import RTs
// (irbHostRouteImportersLocked). The binding of an L2-only EVPN instance so
// leaves the default alone. The count walks the bindings once after each
// change of a binding or of a VRF's facets and is then read from the cache,
// so a received route does not walk them. The caller holds m.mu.
func (m *Manager) evpnL3DefaultAllowLocked() bool {
	shapeGen := m.vrf.ShapeGen()
	if c := m.evpnL3.Load(); c != nil && c.gen == m.gen && c.shapeGen == shapeGen {
		return c.importers == 0
	}
	n := 0
	for name, b := range m.bindings {
		if m.importsEVPNL3Locked(name, b) {
			n++
		}
	}
	m.evpnL3.Store(&evpnL3Count{gen: m.gen, shapeGen: shapeGen, importers: n})
	return n == 0
}

// importsEVPNL3Locked reports whether the binding b of name imports EVPN L3
// routes (evpnL3DefaultAllowLocked). The caller holds m.mu.
func (m *Manager) importsEVPNL3Locked(name string, b Binding) bool {
	if len(b.Families[bgp.FamilyEVPN].RouteTargets) > 0 {
		return !m.vrf.IsBridgeOnly(name)
	}
	for _, fam := range []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6} {
		if len(b.IRBHostRouteRTs(DirectionImport, fam)) > 0 && m.vrf.IsSymmetricIRBL3(name) {
			return true
		}
	}
	return false
}
