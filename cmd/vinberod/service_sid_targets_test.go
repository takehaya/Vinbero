package main

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The boot reservation of an IRB-only L3 VRF without default_locator names
// the locator of its saved SIDs, the one EnsureIRBL3SIDs takes, and the
// bridge domain's locator only when there is none.
func TestCollectServiceSIDTargetsPrefersTheSavedL3Locator(t *testing.T) {
	cfg := &config.Config{}
	cfg.BGP.Global.AutoAdvertise = true
	cfg.BGP.Global.EVPNAutoAdvertise = true
	m := vrfbgp.NewManager()
	for _, b := range []vrfbgp.Binding{
		{VRFName: "tenant", RD: "65000:1", ExportRTs: []string{"65000:1"}},
		{VRFName: "evi", RD: "65000:2", DefaultLocator: "LOC-EVI", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:2", Direction: vrfbgp.DirectionBoth}}},
		}},
	} {
		if err := m.Bind(b); err != nil {
			t.Fatalf("Bind %s: %v", b.VRFName, err)
		}
	}
	if _, err := m.VRF().SetDevice("tenant", vrf.Device{TableID: 100, Ifindex: 6}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if _, err := m.VRF().SetBridge("evi", vrf.Bridge{BdID: 100, Name: "br100", Ifindex: 7}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if _, err := m.VRF().SetIRB("evi", vrf.IRB{L3VRF: "tenant", AnycastMAC: "02:00:00:00:00:01", AnycastIPv4: "10.0.0.1/24"}); err != nil {
		t.Fatalf("SetIRB: %v", err)
	}
	dt4 := uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
	l3Locator := func(targets []export.ServiceSIDTarget) string {
		for _, tg := range targets {
			if tg.VRF == "tenant" && tg.Action == dt4 {
				return tg.LocatorName
			}
		}
		return ""
	}
	saved := func(vrf string) string {
		if vrf == "tenant" {
			return "LOC-SAVED"
		}
		return ""
	}
	if got := l3Locator(collectServiceSIDTargets(cfg, m, saved)); got != "LOC-SAVED" {
		t.Errorf("with a saved SID: End.DT4 of tenant reserved in %q, want LOC-SAVED", got)
	}
	if got := l3Locator(collectServiceSIDTargets(cfg, m, nil)); got != "LOC-EVI" {
		t.Errorf("without one: End.DT4 of tenant reserved in %q, want the bridge domain's LOC-EVI", got)
	}
}
