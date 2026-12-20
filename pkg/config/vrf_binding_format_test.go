package config

import (
	"fmt"
	"strings"
	"testing"
)

// The config file refuses the RDs and route targets the API refuses. Loaded,
// such a route target matches nothing, and its binding still ends
// default-allow, so every route of the family would be dropped.
func TestLoad_VrfBindingRDAndRouteTargetFormat(t *testing.T) {
	places := map[string]string{
		"rd":         "rd: %q",
		"import_rts": "import_rts: [%q]",
		"export_rts": "export_rts: [%q]",
		"families":   "families: {vpnv4: {route_targets: [{rt: %q, direction: import}]}}",
	}
	load := func(place, value string) error {
		_, err := Load("bgp:\n  vrf_bindings:\n    - vrf_name: tenant-a\n      " + fmt.Sprintf(places[place], value) + "\n")
		return err
	}
	for place := range places {
		for _, good := range []string{"65000:1", "70000:100", "1.4464:100", "192.0.2.1:100"} {
			if err := load(place, good); err != nil {
				t.Errorf("%s %s: %v", place, good, err)
			}
		}
		for _, bad := range []string{"65000", "tenant-a:1", "70000:65536", "192.0.2.1:65536", "2001:db8::1:100"} {
			if err := load(place, bad); err == nil || !strings.Contains(err.Error(), "tenant-a") || !strings.Contains(err.Error(), bad) {
				t.Errorf("%s %s: error = %v, want one that names the binding and the value", place, bad, err)
			}
		}
		if place == "rd" {
			continue
		}
		for _, bad := range []string{"65000:01", "065000:1", ""} {
			if err := load(place, bad); err == nil {
				t.Errorf("%s %q was accepted", place, bad)
			}
		}
	}
	// Leading zeros in an RD have always reached the wire as the same RD.
	if err := load("rd", "65000:01"); err != nil {
		t.Errorf("rd 65000:01: %v", err)
	}
}
