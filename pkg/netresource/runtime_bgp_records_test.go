package netresource

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"go.uber.org/zap"
)

func TestRuntimeBgpStateRoundTripAndPreservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	policies := []ManagedSrPolicy{
		{Color: 200, Endpoint: "fd00:2::1", Preference: 100, Segments: []string{"fd00:10::1"}, Advertise: true},
		{Color: 100, Endpoint: "fd00:1::1", Preference: 200, Segments: []string{"fd00:20::1", "fd00:20::2"}},
	}
	if err := m.SaveRuntimeSrPolicies(policies); err != nil {
		t.Fatalf("SaveRuntimeSrPolicies: %v", err)
	}

	mups := []ManagedMupRoute{
		{RouteType: "t1st", RD: "65000:1", Prefix: "10.0.0.0/24", TEID: 100, Endpoint: "192.0.2.1", SRv6SID: "fd00:1:1:10::", NextHop: "2001:db8::1"},
		{RouteType: "dsd", RD: "65000:1", Address: "192.0.2.2", SRv6SID: "fd00:1:1:11::", NextHop: "2001:db8::1"},
	}
	if err := m.SaveRuntimeMupRoutes(mups); err != nil {
		t.Fatalf("SaveRuntimeMupRoutes: %v", err)
	}

	bgpRoutes := &ManagedBgpRoutes{
		VPN:      []ManagedBgpVpnRoute{{Family: "vpnv4", Prefix: "10.1.0.0/24", RD: "65000:1", RouteTargets: []string{"65000:1"}, SRv6SID: "fd00:1:1:20::", NextHop: "2001:db8::1", Color: 100}},
		Unicast:  []ManagedBgpUnicastRoute{{Prefix: "2001:db8:1::/48", NextHop: "2001:db8::1"}},
		SrPolicy: []ManagedBgpSrPolicy{{Color: 300, Endpoint: "fd00:3::1", Distinguisher: 1, Preference: 100, Segments: []string{"fd00:30::1"}, NextHop: "2001:db8::1"}},
		EvpnMac: []ManagedBgpEvpnMac{
			{RD: "65000:10", RouteTargets: []string{"65000:10"}, MAC: "aa:bb:cc:dd:ee:ff", SID: "fd00:1:1:30::", NextHop: "2001:db8::1"},
			{RD: "65000:10", RouteTargets: []string{"65000:10"}, MAC: "aa:bb:cc:dd:ee:ff", IPAddr: "10.10.0.10", SID: "fd00:1:1:30::", L3SID: "fd00:1:1:40::", L3RouteTargets: []string{"65000:200"}, RouterMAC: "02:00:00:00:01:00", L3EndpointBehavior: 19, NextHop: "2001:db8::1"},
		},
		EvpnImet:   []ManagedBgpEvpnImet{{RD: "65000:10", RouteTargets: []string{"65000:10"}, SID: "fd00:1:1:31::", NextHop: "2001:db8::1"}},
		EvpnEs:     []ManagedBgpEvpnEs{{RD: "65000:10", ESI: "00:11:22:33:44:55:66:77:88:99", EsImportRT: "11:22:33:44:55:66", NextHop: "2001:db8::1"}},
		EvpnAd:     []ManagedBgpEvpnAd{{RD: "65000:10", RouteTargets: []string{"65000:10"}, ESI: "00:11:22:33:44:55:66:77:88:99", SID: "fd00:1:1:32::", NextHop: "2001:db8::1", SingleActive: true}},
		EvpnPrefix: []ManagedBgpEvpnPrefix{{RD: "65000:10", RouteTargets: []string{"65000:200"}, EthernetTag: 0, Prefix: "10.50.0.0/24", SID: "fd00:1:1:33::", NextHop: "2001:db8::1", Color: 100, RouterMAC: "02:aa:bb:cc:dd:ee"}},
		Mup:        []ManagedMupRoute{{RouteType: "isd", RD: "65000:1", Prefix: "10.2.0.0/16", SRv6SID: "fd00:1:1:40::", NextHop: "2001:db8::1"}},
	}
	if err := m.SaveRuntimeBgpRoutes(bgpRoutes); err != nil {
		t.Fatalf("SaveRuntimeBgpRoutes: %v", err)
	}

	m2, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reload state: %v", err)
	}
	if err := m2.SaveRuntimeVrfPolicy(ManagedVrfPolicy{DefaultDeny: true, DenyAction: "drop"}); err != nil {
		t.Fatalf("SaveRuntimeVrfPolicy: %v", err)
	}

	m3, err := NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reload after unrelated save: %v", err)
	}
	gotPols := m3.RuntimeSrPolicies()
	if len(gotPols) != 2 || gotPols[0].Color != 100 || gotPols[1].Color != 200 {
		t.Fatalf("RuntimeSrPolicies not sorted/preserved: %+v", gotPols)
	}
	gotMups := m3.RuntimeMupRoutes()
	if len(gotMups) != 2 || gotMups[0].RouteType != "dsd" || gotMups[1].RouteType != "t1st" {
		t.Fatalf("RuntimeMupRoutes not sorted/preserved: %+v", gotMups)
	}
	if gotBgp := m3.RuntimeBgpRoutes(); !reflect.DeepEqual(gotBgp, bgpRoutes) {
		t.Fatalf("RuntimeBgpRoutes mismatch:\ngot  %+v\nwant %+v", gotBgp, bgpRoutes)
	}

	if err := m3.SaveRuntimeBgpRoutes(&ManagedBgpRoutes{}); err != nil {
		t.Fatalf("SaveRuntimeBgpRoutes(empty): %v", err)
	}
	if got := m3.RuntimeBgpRoutes(); got != nil {
		t.Errorf("empty RuntimeBgpRoutes = %+v, want nil", got)
	}
}

func TestRuntimeBgpRecordsRejectUnknownFields(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"sr_policy", `{"runtime_sr_policies":[{"color":1,"endpoint":"::1","segments":["::2"],"future":true}]}`},
		{"mup", `{"runtime_mup_routes":[{"route_type":"dsd","rd":"1:1","future":true}]}`},
		{"bgp_root", `{"runtime_bgp_routes":{"future":[]}}`},
		{"bgp_vpn", `{"runtime_bgp_routes":{"vpn":[{"family":"vpnv4","future":1}]}}`},
		{"bgp_unicast", `{"runtime_bgp_routes":{"unicast":[{"prefix":"::/64","future":1}]}}`},
		{"bgp_sr_policy", `{"runtime_bgp_routes":{"sr_policy":[{"color":1,"future":1}]}}`},
		{"bgp_evpn_mac", `{"runtime_bgp_routes":{"evpn_mac":[{"rd":"1:1","future":1}]}}`},
		{"bgp_evpn_imet", `{"runtime_bgp_routes":{"evpn_imet":[{"rd":"1:1","future":1}]}}`},
		{"bgp_evpn_es", `{"runtime_bgp_routes":{"evpn_es":[{"rd":"1:1","future":1}]}}`},
		{"bgp_evpn_ad", `{"runtime_bgp_routes":{"evpn_ad":[{"rd":"1:1","future":1}]}}`},
		{"bgp_evpn_prefix", `{"runtime_bgp_routes":{"evpn_prefix":[{"rd":"1:1","prefix":"10.0.0.0/24","future":1}]}}`},
		{"vrf_binding_evpn_rt5", `{"runtime_vrf_bindings":[{"vrf_name":"v1","evpn_rt5":{"enabled":true,"future":1}}]}`},
		{"bgp_mup", `{"runtime_bgp_routes":{"mup":[{"route_type":"isd","future":1}]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var st ManagedState
			if err := json.Unmarshal([]byte(tc.raw), &st); err == nil {
				t.Errorf("expected unknown-field decode error for %s", tc.name)
			}
		})
	}
}
