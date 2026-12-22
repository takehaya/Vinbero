package cplane

import (
	"strings"
	"testing"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// A grant of a 4-octet AS route target admits the routes that carry it, and
// not the ones that carry what its AS is when cut to 2 octets.
func TestInputGrant_FourOctetASRouteTarget(t *testing.T) {
	for _, granted := range []string{"70000:100", "1.4464:100"} {
		policy := compositionPolicy()
		policy.Contexts[0].Grants[0].RouteTargets = []string{granted}
		p, err := parseInputPolicy(policy, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name string
			rt   gp.ExtendedCommunityInterface
			want bool
		}{
			{"70000:100", gp.NewFourOctetAsSpecificExtended(gp.EC_SUBTYPE_ROUTE_TARGET, 70000, 100, true), true},
			{"65535:100", gp.NewTwoOctetAsSpecificExtended(gp.EC_SUBTYPE_ROUTE_TARGET, 65535, 100, true), false},
		} {
			d := &inputDelivery{policy: p}
			out, err := d.prepare(inputBatch(nativeInput(t, testISD(), gp.NewPathAttributeExtendedCommunities([]gp.ExtendedCommunityInterface{tc.rt}))))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(out.Events) == 1; got != tc.want {
				t.Errorf("grant %s: a route with %s delivered = %v, want %v", granted, tc.name, got, tc.want)
			}
		}
	}
}

// A route target no received route can match is refused with the registration
// instead of leaving a plugin that silently gets nothing.
func TestInputGrant_RefusesUnmatchableRouteTarget(t *testing.T) {
	for _, rt := range []string{"2001:db8::1:100", "70000:65536", "192.0.2.1:65536", "65000"} {
		policy := compositionPolicy()
		policy.Contexts[0].Grants[0].RouteTargets = []string{"65000:7", rt}
		_, err := parseInputPolicy(policy, nil)
		if err == nil || !strings.Contains(err.Error(), rt) {
			t.Errorf("grant of %s: error = %v, want one that names it", rt, err)
		}
	}
}
