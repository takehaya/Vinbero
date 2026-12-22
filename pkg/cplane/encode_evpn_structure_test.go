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
