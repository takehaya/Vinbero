package cplane

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An EVPN route's SID Structure reaches the plugin in the flattened route,
// as a VPN route's does.
func TestEncodeRouteEvent_EVPNSIDStructure(t *testing.T) {
	out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type:         bgp.EVPNRouteTypeMACIP,
		SRv6SID:      "fd00:1:2:3:10::",
		SIDStructure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
	}})
	st := out.GetSidStructure()
	if st == nil || st.GetLocatorBlockLen() != 48 || st.GetLocatorNodeLen() != 16 || st.GetFunctionLen() != 16 {
		t.Errorf("SidStructure = %v, want 48/16/16/0", st)
	}
}

// An RT5 carries its prefix and its only service SID, the L3 one, in the
// flattened route.
func TestEncodeRouteEvent_EVPNIPPrefixFlattened(t *testing.T) {
	out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type:           bgp.EVPNRouteTypeIPPrefix,
		Prefix:         "10.1.0.0/24",
		NextHop:        "2001:db8::2",
		L3SRv6SID:      "fd00:1:2:3:20::",
		L3SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
	}})
	if out.GetPrefix() != "10.1.0.0/24" || out.GetSrv6Sid() != "fd00:1:2:3:20::" || out.GetNextHop() != "2001:db8::2" {
		t.Errorf("prefix, srv6_sid, next_hop = %q, %q, %q", out.GetPrefix(), out.GetSrv6Sid(), out.GetNextHop())
	}
	st := out.GetSidStructure()
	if st == nil || st.GetLocatorBlockLen() != 32 || st.GetLocatorNodeLen() != 16 || st.GetFunctionLen() != 16 {
		t.Errorf("SidStructure = %v, want 32/16/16/0", st)
	}
}

// An RT2's flattened service SID is its L2 one; the L3 one does not replace it.
func TestEncodeRouteEvent_EVPNMACIPKeepsL2SID(t *testing.T) {
	out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type:      bgp.EVPNRouteTypeMACIP,
		SRv6SID:   "fd00:1:2:3:10::",
		L3SRv6SID: "fd00:1:2:3:20::",
	}})
	if out.GetSrv6Sid() != "fd00:1:2:3:10::" || out.GetPrefix() != "" {
		t.Errorf("srv6_sid, prefix = %q, %q", out.GetSrv6Sid(), out.GetPrefix())
	}
}

// A MUP route carries its service SID and next hop in the flattened route,
// with the SID Structure that describes that SID.
func TestEncodeRouteEvent_MUPSIDAndNextHop(t *testing.T) {
	out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type:         bgp.MUPRouteTypeISD,
		RD:           "100:1",
		Prefix:       "10.0.0.0/24",
		SRv6SID:      "fd00:a:b::",
		NextHop:      "2001:db8::1",
		SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16},
	}})
	if out.GetSrv6Sid() != "fd00:a:b::" || out.GetNextHop() != "2001:db8::1" {
		t.Errorf("srv6_sid, next_hop = %q, %q", out.GetSrv6Sid(), out.GetNextHop())
	}
	if out.GetSidStructure().GetLocatorBlockLen() != 32 {
		t.Errorf("SidStructure = %v", out.GetSidStructure())
	}
}

// An EVPN route's Color extended community reaches the plugin in the
// flattened route, as a VPN route's does; 0 there means "no Color".
func TestEncodeRouteEvent_EVPNColor(t *testing.T) {
	for _, typ := range []bgp.EVPNRouteType{bgp.EVPNRouteTypeMACIP, bgp.EVPNRouteTypeIPPrefix} {
		out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{Type: typ, Color: 100}})
		if out.GetColor() != 100 {
			t.Errorf("route type %d: color = %d, want 100", typ, out.GetColor())
		}
	}
}

// A MUP SID whose structure signals transposition is not reassembled (an
// ISD has no label to fold the bits back from), so srv6_sid, which holds a
// reassembled SID, stays empty; sid_structure says why.
func TestEncodeRouteEvent_MUPTransposedSIDIsNotFlattened(t *testing.T) {
	out := EncodeRouteEvent(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type:         bgp.MUPRouteTypeISD,
		Prefix:       "10.0.0.0/24",
		SRv6SID:      "fd00:a:b::",
		NextHop:      "2001:db8::1",
		SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, TranspositionLen: 16, TranspositionOffset: 48},
	}})
	if out.GetSrv6Sid() != "" {
		t.Errorf("srv6_sid = %q, want empty for a SID that is not reassembled", out.GetSrv6Sid())
	}
	if out.GetNextHop() != "2001:db8::1" || out.GetSidStructure().GetTranspositionLen() != 16 {
		t.Errorf("next_hop, sid_structure = %q, %v", out.GetNextHop(), out.GetSidStructure())
	}
}
