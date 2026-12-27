package customcontroller

import (
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// The headend entries of received routes are declared in the configured
// headend VRF, and in the global VRF without one.
func TestHeadendEntriesCarryTheHeadendVRF(t *testing.T) {
	for _, vrf := range []string{"", "vpn-a"} {
		c := &Controller{config: Config{Behavior: 0x8001, HeadendVRF: vrf}}
		c.routes.Accept = c.acceptsRoute
		c.routes.Update([]cplane.Event{{Kind: cplane.EventRoute, Route: cplane.Route{
			Family: "vpnv4", Peer: "2001:db8::2", RD: "65000:1", Prefix: "10.2.0.0/24",
			EndpointBehavior: 0x8001, SRv6SID: "fd00:2::1",
		}}})
		entries := c.headendEntries()
		if len(entries) != 1 || entries[0].VRF != vrf || entries[0].TriggerPrefix != "10.2.0.0/24" {
			t.Errorf("headend VRF %q: entries = %+v", vrf, entries)
		}
	}
}

// A registration that grants capabilities but no VRFs makes the host refuse
// every decap SID and advertisement in a VRF, and every headend entry in a
// VRF other than the global one. Such a configuration was accepted before,
// so it still starts, with a warning naming each such key; zero grants,
// and a headend entry in the global VRF, which needs no grant, warn about
// nothing.
func TestVRFsARegistrationWithoutVRFsCannotHoldAreWarnedAbout(t *testing.T) {
	g := senderGrants
	g.VRFs = nil
	for _, tc := range []struct {
		name, routing string
		grants        cplane.Grants
		want          []string
	}{
		{"decap", `"decap_vrf":"vpn-a"`, g, []string{"routing.decap_vrf vpn-a"}},
		{"headend", `"headend_vrf":"vpn-a"`, g, []string{"routing.headend_vrf vpn-a"}},
		{"advertise", `"vrf":"vpn-a","prefix":"10.1.0.0/16","next_hop":"2001:db8::1"`, g, []string{"routing.vrf vpn-a"}},
		{"global headend", `"headend_vrf":"global"`, g, nil},
		{"global decap", `"decap_vrf":"global"`, g, []string{"routing.decap_vrf global"}},
		{"headend without its capability", `"headend_vrf":"vpn-a"`, cplane.Grants{Capabilities: []string{"local_sid"}}, nil},
		{"zero grants", `"decap_vrf":"vpn-a","locator":"main","slot":33,"behavior":32769`, cplane.Grants{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var warnings []string
			log := func(level cplane.LogLevel, msg string) {
				if level == cplane.LogWarn {
					warnings = append(warnings, msg)
				}
			}
			data := `{"schema_version":1,"routing":{` + tc.routing + `}}`
			if _, err := New([]byte(data), tc.grants, &cplane.Client{Host: &recordingHost{}}, log); err != nil {
				t.Fatalf("New: %v", err)
			}
			if len(warnings) != len(tc.want) {
				t.Fatalf("warnings = %q, want %q", warnings, tc.want)
			}
			for i, w := range tc.want {
				if !strings.HasPrefix(warnings[i], w+": the registration grants no VRFs") {
					t.Errorf("warning %d = %q, want one about %s", i, warnings[i], w)
				}
			}
		})
	}
}
