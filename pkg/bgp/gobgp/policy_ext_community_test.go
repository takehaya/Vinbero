package gobgp

import (
	"context"
	"slices"
	"testing"
	"time"

	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
)

func TestExtCommunityPatternToAPI(t *testing.T) {
	cases := []struct{ in, pattern, value string }{
		// One value: anchored and escaped, a 4-octet AS in the dotted text GoBGP prints.
		{"rt:65000:100", `rt:^65000:100$`, "rt:65000:100"},
		{"rt:65000:4294967295", `rt:^65000:4294967295$`, "rt:65000:4294967295"},
		{"rt:70000:100", `rt:^1\.4464:100$`, "rt:1.4464:100"},
		{"RT:1.4464:100", `RT:^1\.4464:100$`, "RT:1.4464:100"},
		{"rt:1.1:200", `rt:^1\.1:200$`, "rt:1.1:200"},
		{"rt:0.65000:100", `rt:^0\.65000:100$`, "rt:0.65000:100"},
		{"soo:70000:7", `soo:^1\.4464:7$`, "soo:1.4464:7"},
		{"rt:192.0.2.1:100", `rt:^192\.0\.2\.1:100$`, "rt:192.0.2.1:100"},
		// Preserve explicit regexps and the bare number shorthand.
		{`rt:^1\.4464:.*$`, `rt:^1\.4464:.*$`, `rt:^1\.4464:.*$`},
		{"rt:65000:.*", "rt:65000:.*", "rt:65000:.*"},
		{"rt:70000", "rt:70000", "rt:70000"},
		// A leading zero: the pattern never matched and still does not; the
		// value of an add drops it.
		{"rt:065000:1", "rt:^065000:1$", "rt:65000:1"},
		{"rt:070000:01", "rt:^070000:01$", "rt:1.4464:1"},
		{"rt:70000:70000", "rt:^70000:70000$", "rt:70000:70000"},
		{"rt:2001:db8::1:10", "rt:(?:2001:db8::1:10)", "rt:2001:db8::1:10"},
		{"lb:65000:1000", "lb:^65000:1000$", "lb:65000:1000"},
		{"rt:1.2.3:100", "rt:^1.2.3:100$", "rt:1.2.3:100"},
		{"sOo:65.00:100", "sOo:^65.00:100$", "sOo:65.0:100"},
		{"SOO:2001:db8::1:70000", "SOO:(?:2001:db8::1:70000)", "SOO:2001:db8::1:70000"},
		{"rt:1x2:100", "rt:^1x2:100$", "rt:1x2:100"},
		{"encap:vxlan", "encap:vxlan", "encap:vxlan"},
	}
	for _, tc := range cases {
		if got := extCommunityPatternToAPI(tc.in); got != tc.pattern {
			t.Errorf("extCommunityPatternToAPI(%q) = %q, want %q", tc.in, got, tc.pattern)
		}
		if got := extCommunityValueToAPI(tc.in); got != tc.value {
			t.Errorf("extCommunityValueToAPI(%q) = %q, want %q", tc.in, got, tc.value)
		}
	}
}

// TestPolicy_ExtCommunityFourOctetASAsPrinted checks, over a real session,
// that an ext_community set entry or action written the way vinbero prints a
// 4-octet AS route target (70000:100) matches, adds and removes that target,
// that the dot of a dotted entry matches only a dot, and that a regular
// expression written against GoBGP's dotted text keeps its meaning.
func TestPolicy_ExtCommunityFourOctetASAsPrinted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	s1 := startPolicyTestSession(t, 65101, "192.0.2.1", bgptest.Candidate(t), true)
	s2 := startPolicyTestSession(t, 65102, "192.0.2.2", bgptest.Candidate(t), true)

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	adv := func(rd, prefix string, rts ...string) {
		t.Helper()
		must(s1.Advertise(ctx, bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: prefix, RD: rd, RTs: rts,
			SRv6SID: "fd00:1:1:e001::", NextHop: "2001:db8::1",
		}))
	}
	adv("65101:1", "172.16.1.0/24", "70000:100")                                    // set rt:70000:100
	adv("65101:2", "172.16.2.0/24", "101:200")                                      // rt:1.1:200 must not match it
	adv("65101:3", "172.16.3.0/24", "65537:200")                                    // 1.1:200
	adv("65101:4", "172.16.4.0/24", "70000:300")                                    // regexp on the dotted text
	adv("65101:5", "172.16.5.0/24", "65100:1", "70000:400", "65000:1", "10203:100") // remove 70000:400, add 70000:500
	adv("65101:6", "172.16.6.0/24", "65100:2")                                      // replace with 70000:600
	adv("65101:7", "172.16.7.0/24", "65000:1")                                      // leading zero must not match
	adv("65101:8", "172.16.8.0/24", "10203:100")                                    // both dots are wildcards
	adv("65101:9", "172.16.9.0/24", "65000:100")                                    // 65.00 is a regexp

	put := func(name string, list ...string) {
		t.Helper()
		must(s2.PutDefinedSet(ctx, bgp.DefinedSet{Type: bgp.DefinedSetExtCommunity, Name: name, List: list}))
	}
	put("common", "rt:65100:1")
	put("four", "rt:65099:9") // replaced below, once a policy refers to it
	put("dot", "rt:1.1:200")
	put("re", `rt:^1\.4464:3.*$`, "rt:065000:1", "rt:1.2.3:100", "rt:65.00:100")
	put("repl", "rt:65100:2")
	accept := func(name, set string) bgp.PolicyStatement {
		return bgp.PolicyStatement{
			Name:       name,
			Conditions: bgp.PolicyConditions{ExtCommunitySet: &bgp.MatchSetRef{Name: set}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}
	}
	rm := accept("10", "common")
	rm.Actions.ExtCommunity = &bgp.CommunityModAction{Op: bgp.CommunityModRemove, Values: []string{"rt:70000:400", "rt:065000:1", "rt:1.2.3:100"}}
	add := accept("11", "common")
	add.Actions.Disposition = ""
	add.Actions.ExtCommunity = &bgp.CommunityModAction{Op: bgp.CommunityModAdd, Values: []string{"rt:70000:500"}}
	repl := accept("50", "repl")
	repl.Actions.ExtCommunity = &bgp.CommunityModAction{Op: bgp.CommunityModReplace, Values: []string{"rt:70000:600"}}
	must(s2.PutPolicy(ctx, bgp.RoutePolicy{
		Name:       "in",
		Statements: []bgp.PolicyStatement{add, rm, accept("20", "four"), accept("30", "dot"), accept("40", "re"), repl},
	}))
	// A set a policy refers to is replaced through SetPolicies
	// (syncAllPoliciesLocked), which must translate its entries too.
	put("four", "rt:70000:100")
	must(s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target: "127.0.0.1", Direction: bgp.PolicyDirectionImport,
		Policies: []string{"in"}, DefaultAction: bgp.RouteDispositionReject,
	}, false))

	families := []bgp.Family{bgp.FamilyVPNv4}
	must(s2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65101, Passive: true,
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: families,
	}))
	port2 := listenDeferred(t, ctx, s2)
	must(s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65102, RemotePort: uint16(port2),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: families,
	}))
	listenDeferred(t, ctx, s1)
	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	waitPeerState(t, s2, "127.0.0.1", "established", 10*time.Second)

	// 172.16.3.0/24 and 172.16.5.0/24 are accepted with or without the fix,
	// so their arrival bounds the wait for the others.
	waitCond(t, "control routes in s2 loc-rib", 10*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, "172.16.3.0/24") &&
			hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, "172.16.5.0/24") &&
			hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, "172.16.6.0/24")
	})
	time.Sleep(500 * time.Millisecond)

	for prefix, want := range map[string]bool{
		"172.16.1.0/24": true,
		"172.16.2.0/24": false,
		"172.16.4.0/24": true,
		"172.16.7.0/24": false,
		"172.16.8.0/24": true,
		"172.16.9.0/24": true,
	} {
		if got := hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, prefix); got != want {
			t.Errorf("%s in loc-rib = %v, want %v", prefix, got, want)
		}
	}
	got := decodeRouteTargets(getRibPath(t, s2, gobgppkt.RF_IPv4_VPN, "172.16.5.0/24").Attrs)
	slices.Sort(got)
	if want := []string{"65000:1", "65100:1", "70000:500"}; !slices.Equal(got, want) {
		t.Errorf("route targets of 172.16.5.0/24 after add rt:70000:500 and remove rt:70000:400 = %v, want %v", got, want)
	}
	got = decodeRouteTargets(getRibPath(t, s2, gobgppkt.RF_IPv4_VPN, "172.16.6.0/24").Attrs)
	if want := []string{"70000:600"}; !slices.Equal(got, want) {
		t.Errorf("route targets of 172.16.6.0/24 after replace rt:70000:600 = %v, want %v", got, want)
	}

	// Listings show what was written, not what GoBGP was given.
	sets, err := s2.ListDefinedSets(ctx, bgp.DefinedSetExtCommunity)
	must(err)
	for _, ds := range sets {
		if ds.Name == "four" && !slices.Equal(ds.List, []string{"rt:70000:100"}) {
			t.Errorf("listed set four = %v, want [rt:70000:100]", ds.List)
		}
	}
	pols, err := s2.ListPolicies(ctx)
	must(err)
	if len(pols) != 1 || len(pols[0].Statements) != 6 {
		t.Fatalf("listed policies = %+v, want in with 6 statements", pols)
	}
	if got := pols[0].Statements[1].Actions.ExtCommunity.Values; !slices.Equal(got, []string{"rt:70000:400", "rt:065000:1", "rt:1.2.3:100"}) {
		t.Errorf("listed remove values = %v, want original patterns", got)
	}
}
