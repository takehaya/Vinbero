package gobgp

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func policyFreePort(t *testing.T) int32 {
	t.Helper()
	return freePort(t)
}

func startPolicyTestSession(t *testing.T, asn uint32, routerID string, port int32, deferListen bool) *Session {
	t.Helper()
	s := NewSession(zap.NewNop())
	if err := s.Start(context.Background(), bgp.GlobalConfig{
		LocalASN:    asn,
		RouterID:    routerID,
		ListenPort:  port,
		DeferListen: deferListen,
	}); err != nil {
		t.Fatalf("Start(%d): %v", asn, err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s
}

func TestPolicy_StatementNameIsolationAndDAGGuards(t *testing.T) {
	ctx := context.Background()
	s := startPolicyTestSession(t, 65001, "192.0.2.1", -1, false)

	// Missing defined set -> PutPolicy refused.
	err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "p1",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "missing"}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	})
	if !errors.Is(err, bgp.ErrDefinedSetNotFound) {
		t.Fatalf("PutPolicy missing defined set: err = %v, want ErrDefinedSetNotFound", err)
	}

	// Create defined set and two distinct policies sharing identical statement names ("10", "allow").
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "net-a",
		Prefixes: []bgp.PrefixMatch{{CIDR: "10.0.0.0/8", MaskLengthMin: 16, MaskLengthMax: 24}},
	}); err != nil {
		t.Fatalf("PutDefinedSet: %v", err)
	}
	for _, pname := range []string{"pol-a", "pol-b"} {
		if err := s.PutPolicy(ctx, bgp.RoutePolicy{
			Name: pname,
			Statements: []bgp.PolicyStatement{
				{
					Name:       "10",
					Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "net-a"}},
					Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
				},
				{
					Name:    "allow",
					Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
				},
			},
		}); err != nil {
			t.Fatalf("PutPolicy(%s): %v", pname, err)
		}
	}

	// Verify GoBGP's internal statementMap holds namespaced names ("pol-a/10", "pol-b/10") without collision.
	var gotInternal []string
	if err := s.bgpServer().ListPolicy(ctx, &gobgpapi.ListPolicyRequest{}, func(p *gobgpapi.Policy) {
		if p.GetName() == acceptLocal {
			return
		}
		for _, st := range p.GetStatements() {
			gotInternal = append(gotInternal, st.GetName())
			stripped := stripGobgpStatementName(p.GetName(), st.GetName())
			if stripped != "10" && stripped != "allow" {
				t.Errorf("stripGobgpStatementName(%q, %q) = %q", p.GetName(), st.GetName(), stripped)
			}
		}
	}); err != nil {
		t.Fatalf("srv.ListPolicy: %v", err)
	}
	slices.Sort(gotInternal)
	wantInternal := []string{"pol-a/10", "pol-a/allow", "pol-b/10", "pol-b/allow"}
	if !slices.Equal(gotInternal, wantInternal) {
		t.Fatalf("GoBGP internal statements = %v, want %v", gotInternal, wantInternal)
	}

	// Vinbero ListPolicies returns un-prefixed statement names.
	pols, err := s.ListPolicies(ctx)
	if err != nil || len(pols) != 2 {
		t.Fatalf("ListPolicies = %+v, err=%v", pols, err)
	}
	for _, p := range pols {
		if p.Statements[0].Name != "10" || p.Statements[1].Name != "allow" {
			t.Fatalf("policy %q statements = %+v, want [10, allow]", p.Name, p.Statements)
		}
	}

	// DeleteDefinedSet refused while referenced by policies.
	if err := s.DeleteDefinedSet(ctx, bgp.DefinedSetPrefix, "net-a"); !errors.Is(err, bgp.ErrDefinedSetInUse) {
		t.Fatalf("DeleteDefinedSet in-use: err = %v, want ErrDefinedSetInUse", err)
	}

	// SetPolicyAssignment refuses unknown policy.
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"no-such-policy"},
		DefaultAction: bgp.RouteDispositionReject,
	}, false); !errors.Is(err, bgp.ErrPolicyNotFound) {
		t.Fatalf("SetPolicyAssignment unknown policy: err = %v, want ErrPolicyNotFound", err)
	}

	// Pre-staged neighbor assignment references pol-a; DeletePolicy must refuse.
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "192.0.2.10",
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"pol-a"},
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("SetPolicyAssignment pre-staged: %v", err)
	}
	if err := s.DeletePolicy(ctx, "pol-a"); !errors.Is(err, bgp.ErrPolicyInUse) {
		t.Fatalf("DeletePolicy in-use: err = %v, want ErrPolicyInUse", err)
	}

	// In-place PutPolicy update while assigned succeeds cleanly.
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "pol-a",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{PrefixSet: &bgp.MatchSetRef{Name: "net-a"}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
		}},
	}); err != nil {
		t.Fatalf("in-place PutPolicy while assigned: %v", err)
	}

	// Teardown in reverse DAG order succeeds.
	if err := s.DeletePolicyAssignment(ctx, "192.0.2.10", bgp.PolicyDirectionImport, false); err != nil {
		t.Fatalf("DeletePolicyAssignment: %v", err)
	}
	if err := s.DeletePolicy(ctx, "pol-a"); err != nil {
		t.Fatalf("DeletePolicy(pol-a): %v", err)
	}
	if err := s.DeletePolicy(ctx, "pol-b"); err != nil {
		t.Fatalf("DeletePolicy(pol-b): %v", err)
	}
	if err := s.DeleteDefinedSet(ctx, bgp.DefinedSetPrefix, "net-a"); err != nil {
		t.Fatalf("DeleteDefinedSet(net-a): %v", err)
	}
}

func TestPolicy_DeleteDefinedSetCrossTypeNameCollision(t *testing.T) {
	ctx := context.Background()
	s := startPolicyTestSession(t, 65100, "192.0.2.1", policyFreePort(t), false)

	// Two sets of different types sharing the same name "cust".
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "cust",
		Prefixes: []bgp.PrefixMatch{{CIDR: "10.0.0.0/8"}},
	}); err != nil {
		t.Fatalf("PutDefinedSet(prefix/cust): %v", err)
	}
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetCommunity,
		Name: "cust",
		List: []string{"65001:100"},
	}); err != nil {
		t.Fatalf("PutDefinedSet(community/cust): %v", err)
	}
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "match-comm",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{CommunitySet: &bgp.MatchSetRef{Name: "cust"}},
			Actions:    bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}); err != nil {
		t.Fatalf("PutPolicy: %v", err)
	}
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"match-comm"},
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("SetPolicyAssignment: %v", err)
	}

	// Deleting the unreferenced prefix/cust must succeed even though community/cust is in use.
	if err := s.DeleteDefinedSet(ctx, bgp.DefinedSetPrefix, "cust"); err != nil {
		t.Fatalf("DeleteDefinedSet(prefix/cust) failed despite being unreferenced: %v", err)
	}

	// community/cust must still exist and remain undeletable while referenced.
	sets, err := s.ListDefinedSets(ctx, "")
	if err != nil {
		t.Fatalf("ListDefinedSets: %v", err)
	}
	if len(sets) != 1 || sets[0].Type != bgp.DefinedSetCommunity || sets[0].Name != "cust" {
		t.Fatalf("ListDefinedSets = %+v, want only community/cust", sets)
	}
	if err := s.DeleteDefinedSet(ctx, bgp.DefinedSetCommunity, "cust"); !errors.Is(err, bgp.ErrDefinedSetInUse) {
		t.Fatalf("DeleteDefinedSet(community/cust): err = %v, want ErrDefinedSetInUse", err)
	}

	// Verify GoBGP's own definedSetMap removed prefix/cust while keeping community/cust and the global assignment.
	var gobgpPrefixes, gobgpCommunities int
	if err := s.bgpServer().ListDefinedSet(ctx, &gobgpapi.ListDefinedSetRequest{
		DefinedType: gobgpapi.DefinedType_DEFINED_TYPE_PREFIX,
	}, func(ds *gobgpapi.DefinedSet) {
		gobgpPrefixes++
	}); err != nil {
		t.Fatalf("gobgp ListDefinedSet(prefix): %v", err)
	}
	if err := s.bgpServer().ListDefinedSet(ctx, &gobgpapi.ListDefinedSetRequest{
		DefinedType: gobgpapi.DefinedType_DEFINED_TYPE_COMMUNITY,
	}, func(ds *gobgpapi.DefinedSet) {
		gobgpCommunities++
	}); err != nil {
		t.Fatalf("gobgp ListDefinedSet(community): %v", err)
	}
	if gobgpPrefixes != 0 || gobgpCommunities != 1 {
		t.Fatalf("gobgp defined sets after delete: prefixes=%d communities=%d, want 0 and 1", gobgpPrefixes, gobgpCommunities)
	}
	var gotAssigns int
	if err := s.bgpServer().ListPolicyAssignment(ctx, &gobgpapi.ListPolicyAssignmentRequest{
		Name:      bgp.PolicyTargetGlobal,
		Direction: gobgpapi.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(a *gobgpapi.PolicyAssignment) {
		if len(a.GetPolicies()) == 2 && a.GetPolicies()[0].GetName() == acceptLocal && a.GetPolicies()[1].GetName() == "match-comm" {
			gotAssigns++
		}
	}); err != nil {
		t.Fatalf("gobgp ListPolicyAssignment: %v", err)
	}
	if gotAssigns != 1 {
		t.Fatalf("gobgp global import assignment lost after SetPolicies delete: gotAssigns=%d", gotAssigns)
	}

	// Re-putting + deleting prefix/cust works cleanly.
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "cust",
		Prefixes: []bgp.PrefixMatch{{CIDR: "10.1.0.0/16"}},
	}); err != nil {
		t.Fatalf("re-PutDefinedSet(prefix/cust): %v", err)
	}
	if err := s.DeleteDefinedSet(ctx, bgp.DefinedSetPrefix, "cust"); err != nil {
		t.Fatalf("second DeleteDefinedSet(prefix/cust): %v", err)
	}
}

func TestPolicy_GoBGPExtAndLargeCommunityParity(t *testing.T) {
	ctx := context.Background()
	s := startPolicyTestSession(t, 65001, "192.0.2.1", -1, false)

	// Every valid ExtCommunity / LargeCommunity format accepted by pkg/bgp must
	// be accepted by GoBGP v4 in both DefinedSet and PolicyAction paths.
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetExtCommunity,
		Name: "ec-set",
		List: []string{"rt:65001:100", "rt:1.0:100", "rt:192.0.2.1:10", "soo:65001:200", "encap:gre", "lb:65001:1000"},
	}); err != nil {
		t.Fatalf("PutDefinedSet(ext_community): %v", err)
	}
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetLargeCommunity,
		Name: "lc-set",
		List: []string{"65001:1:100", "^65001:.*:200$"},
	}); err != nil {
		t.Fatalf("PutDefinedSet(large_community): %v", err)
	}
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "comm-pol",
		Statements: []bgp.PolicyStatement{
			{
				Name: "10",
				Conditions: bgp.PolicyConditions{
					ExtCommunitySet:   &bgp.MatchSetRef{Name: "ec-set", Option: bgp.MatchSetAny},
					LargeCommunitySet: &bgp.MatchSetRef{Name: "lc-set", Option: bgp.MatchSetAny},
				},
				Actions: bgp.PolicyActions{
					ExtCommunity: &bgp.CommunityModAction{
						Op:     bgp.CommunityModAdd,
						Values: []string{"rt:65001:100", "rt:1.0:100", "rt:192.0.2.1:10", "rt:2001:db8::1:10", "soo:65001:200", "encap:gre", "lb:65001:1000", "valid"},
					},
					LargeCommunity: &bgp.CommunityModAction{
						Op:     bgp.CommunityModAdd,
						Values: []string{"65001:1:100", "4200000001:2:3"},
					},
					Disposition: bgp.RouteDispositionAccept,
				},
			},
			{
				Name: "20",
				Actions: bgp.PolicyActions{
					ExtCommunity:   &bgp.CommunityModAction{Op: bgp.CommunityModRemove, Values: []string{"rt:65001:.*"}},
					LargeCommunity: &bgp.CommunityModAction{Op: bgp.CommunityModRemove, Values: []string{"^65001:.*:100$"}},
					Disposition:    bgp.RouteDispositionAccept,
				},
			},
		},
	}); err != nil {
		t.Fatalf("PutPolicy(comm-pol): %v", err)
	}
	// Replace in place to also verify GoBGP SetPolicies round-trip preserves all community forms.
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "comm-pol",
		Statements: []bgp.PolicyStatement{{
			Name: "10",
			Conditions: bgp.PolicyConditions{
				ExtCommunitySet:   &bgp.MatchSetRef{Name: "ec-set", Option: bgp.MatchSetAny},
				LargeCommunitySet: &bgp.MatchSetRef{Name: "lc-set", Option: bgp.MatchSetAny},
			},
			Actions: bgp.PolicyActions{
				ExtCommunity:   &bgp.CommunityModAction{Op: bgp.CommunityModReplace, Values: []string{"rt:1.0:100", "rt:2001:db8::1:10"}},
				LargeCommunity: &bgp.CommunityModAction{Op: bgp.CommunityModReplace, Values: []string{"65001:1:100"}},
				Disposition:    bgp.RouteDispositionAccept,
			},
		}},
	}); err != nil {
		t.Fatalf("in-place PutPolicy(comm-pol): %v", err)
	}
}

func TestPolicy_UpdatePeerPreservesApplyPolicy(t *testing.T) {
	ctx := context.Background()
	port1 := policyFreePort(t)
	port2 := policyFreePort(t)
	s1 := startPolicyTestSession(t, 65101, "192.0.2.1", port1, true)
	s2 := startPolicyTestSession(t, 65102, "192.0.2.2", port2, true)

	// Pre-stage import reject-all policy on s2 for neighbor 127.0.0.1 BEFORE AddPeer.
	if err := s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("s2.SetPolicyAssignment: %v", err)
	}

	p2 := bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65101, Description: "before",
		Passive: true, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	p1 := bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65102, RemotePort: uint16(port2),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	if err := s2.AddPeer(ctx, p2); err != nil {
		t.Fatalf("s2.AddPeer: %v", err)
	}
	if err := s2.StartListening(ctx); err != nil {
		t.Fatalf("s2.StartListening: %v", err)
	}
	if err := s1.AddPeer(ctx, p1); err != nil {
		t.Fatalf("s1.AddPeer: %v", err)
	}
	if err := s1.StartListening(ctx); err != nil {
		t.Fatalf("s1.StartListening: %v", err)
	}
	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	waitPeerState(t, s2, "127.0.0.1", "established", 10*time.Second)

	// Update timers & description on s2; per-neighbor ApplyPolicy must remain intact and session hitless.
	beforeSt, err := s2.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("s2.GetPeer before: %v", err)
	}
	p2.Description = "after"
	p2.HoldTimeSec = 60
	p2.KeepaliveSec = 20
	if _, err := s2.UpdatePeer(ctx, p2, false); err != nil {
		t.Fatalf("s2.UpdatePeer: %v", err)
	}
	afterSt, err := s2.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("s2.GetPeer after: %v", err)
	}
	if afterSt.Flops != beforeSt.Flops || afterSt.SessionState != "established" {
		t.Fatalf("UpdatePeer disrupted session: flops %d->%d state=%s", beforeSt.Flops, afterSt.Flops, afterSt.SessionState)
	}

	// Verify GoBGP still has import REJECT on 127.0.0.1 after UpdatePeer.
	var gotDef gobgpapi.RouteAction
	if err := s2.bgpServer().ListPolicyAssignment(ctx, &gobgpapi.ListPolicyAssignmentRequest{
		Name:      "127.0.0.1",
		Direction: gobgpapi.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(a *gobgpapi.PolicyAssignment) {
		gotDef = a.GetDefaultAction()
	}); err != nil {
		t.Fatalf("ListPolicyAssignment: %v", err)
	}
	if gotDef != gobgpapi.RouteAction_ROUTE_ACTION_REJECT {
		t.Fatalf("peer import default action after UpdatePeer = %v, want REJECT", gotDef)
	}

	// DeletePeer then re-AddPeer must automatically re-attach desired policy without leaking routes.
	if err := s2.DeletePeer(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("s2.DeletePeer: %v", err)
	}
	if err := s2.AddPeer(ctx, p2); err != nil {
		t.Fatalf("s2 re-AddPeer: %v", err)
	}
	gotDef = gobgpapi.RouteAction_ROUTE_ACTION_UNSPECIFIED
	if err := s2.bgpServer().ListPolicyAssignment(ctx, &gobgpapi.ListPolicyAssignmentRequest{
		Name:      "127.0.0.1",
		Direction: gobgpapi.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(a *gobgpapi.PolicyAssignment) {
		gotDef = a.GetDefaultAction()
	}); err != nil {
		t.Fatalf("ListPolicyAssignment after re-add: %v", err)
	}
	if gotDef != gobgpapi.RouteAction_ROUTE_ACTION_REJECT {
		t.Fatalf("peer import default action after DeletePeer+AddPeer = %v, want REJECT", gotDef)
	}
}

func TestLivePolicyFilterAndAttrRewrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	port1 := policyFreePort(t)
	port2 := policyFreePort(t)
	// s1 = sender (AS 65101), s2 = receiver under test (AS 65102)
	s1 := startPolicyTestSession(t, 65101, "192.0.2.1", port1, true)
	s2 := startPolicyTestSession(t, 65102, "192.0.2.2", port2, true)

	// Stage ALL routes in s1 BEFORE establishing the session so that on the very
	// first OPEN/UPDATE exchange, any route-leak window on s2 would immediately
	// surface as a received/leaked route!
	addTestIPv4Path(t, s1, "10.10.0.0/24", "192.0.2.1", nil)
	addTestIPv4Path(t, s1, "10.20.0.0/24", "192.0.2.1", nil)
	addTestIPv6Path(t, s1, "2001:db8:10::/48", "2001:db8::1")
	addTestIPv6Path(t, s1, "2001:db8:20::/48", "2001:db8::1")
	addTestVPNv4Path(t, s1, "65101:100", "172.16.1.0/24", "192.0.2.1", "65100:100")
	addTestVPNv4Path(t, s1, "65101:999", "172.16.2.0/24", "192.0.2.1", "65100:999")
	addTestEVPNRT5Path(t, s1, "65101:500", "198.51.100.0/24", "192.0.2.1", "65100:100")
	addTestEVPNRT5Path(t, s1, "65101:501", "198.51.200.0/24", "192.0.2.1", "65100:100")

	// Pre-listen policy setup on s2 (strictly before AddPeer and StartListening).
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s2.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "allow-v4",
		Prefixes: []bgp.PrefixMatch{{CIDR: "10.10.0.0/24"}},
	}))
	must(s2.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "allow-v6",
		Prefixes: []bgp.PrefixMatch{{CIDR: "2001:db8:10::/48"}},
	}))
	must(s2.PutDefinedSet(ctx, bgp.DefinedSet{
		Type:     bgp.DefinedSetPrefix,
		Name:     "deny-evpn-v4",
		Prefixes: []bgp.PrefixMatch{{CIDR: "198.51.200.0/24"}},
	}))
	must(s2.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetExtCommunity,
		Name: "allow-rt",
		List: []string{"rt:65100:100"},
	}))

	lp := uint32(250)
	must(s2.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "edge-in",
		Statements: []bgp.PolicyStatement{
			{
				Name: "10-ipv4-allow-rewrite",
				Conditions: bgp.PolicyConditions{
					Families:  []bgp.Family{bgp.FamilyIPv4Unicast},
					PrefixSet: &bgp.MatchSetRef{Name: "allow-v4"},
				},
				Actions: bgp.PolicyActions{
					Disposition:    bgp.RouteDispositionAccept,
					LocalPref:      &lp,
					Med:            &bgp.MedModAction{Op: bgp.MedModSet, Value: 75},
					AsPrepend:      &bgp.AsPrependAction{ASN: 65101, Repeat: 2},
					Community:      &bgp.CommunityModAction{Op: bgp.CommunityModAdd, Values: []string{"65102:42"}},
					LargeCommunity: &bgp.CommunityModAction{Op: bgp.CommunityModAdd, Values: []string{"65102:1:42"}},
				},
			},
			{
				Name: "20-ipv6-allow",
				Conditions: bgp.PolicyConditions{
					Families:  []bgp.Family{bgp.FamilyIPv6Unicast},
					PrefixSet: &bgp.MatchSetRef{Name: "allow-v6"},
				},
				Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
			},
			{
				Name: "30-evpn-deny-prefix",
				Conditions: bgp.PolicyConditions{
					Families:  []bgp.Family{bgp.FamilyEVPN},
					PrefixSet: &bgp.MatchSetRef{Name: "deny-evpn-v4"},
				},
				Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
			},
			{
				Name: "40-vpn-evpn-allow-rt",
				Conditions: bgp.PolicyConditions{
					Families:        []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
					ExtCommunitySet: &bgp.MatchSetRef{Name: "allow-rt"},
				},
				Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
			},
		},
	}))

	// Attach pre-staged per-neighbor import policy (default reject!) BEFORE AddPeer.
	must(s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"edge-in"},
		DefaultAction: bgp.RouteDispositionReject,
	}, false))

	// Subscribe on s2 BEFORE AddPeer to verify zero leaked RouteEvents for rejected prefixes!
	var leakedMu sync.Mutex
	var leaked []string
	cancelSub, err := s2.Subscribe("", func(ev bgp.RouteEvent) {
		if ev.IsWithdraw || ev.EndOfRIB {
			return
		}
		leakedMu.Lock()
		defer leakedMu.Unlock()
		if ev.Unicast != nil && ev.Unicast.Prefix == "2001:db8:20::/48" {
			leaked = append(leaked, "ipv6:"+ev.Unicast.Prefix)
		}
		if ev.VPN != nil && ev.VPN.Prefix == "172.16.2.0/24" {
			leaked = append(leaked, "vpnv4:"+ev.VPN.Prefix)
		}
		if ev.EVPN != nil && ev.EVPN.Prefix == "198.51.200.0/24" {
			leaked = append(leaked, "evpn:"+ev.EVPN.Prefix)
		}
	})
	if err != nil {
		t.Fatalf("s2.Subscribe: %v", err)
	}
	defer cancelSub()

	families := []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast, bgp.FamilyVPNv4, bgp.FamilyEVPN}
	must(s2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65101, Passive: true,
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: families,
	}))
	must(s2.StartListening(ctx))
	must(s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65102, RemotePort: uint16(port2),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: families,
	}))
	must(s1.StartListening(ctx))

	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	waitPeerState(t, s2, "127.0.0.1", "established", 10*time.Second)

	// Wait for the 4 permitted prefixes (one in each of IPv4, IPv6, VPNv4, EVPN) to arrive in s2's loc-rib.
	waitCond(t, "initial filtered routes in s2 loc-rib", 10*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24") &&
			hasRibPrefix(s2, gobgppkt.RF_IPv6_UC, "2001:db8:10::/48") &&
			hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, "172.16.1.0/24") &&
			hasRibPrefix(s2, gobgppkt.RF_EVPN, "198.51.100.0/24")
	})

	// Give a brief settle window and confirm zero rejected routes entered loc-rib or subscriber!
	time.Sleep(250 * time.Millisecond)
	if hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.20.0.0/24") {
		t.Fatal("rejected IPv4 prefix 10.20.0.0/24 leaked into s2 loc-rib")
	}
	if hasRibPrefix(s2, gobgppkt.RF_IPv6_UC, "2001:db8:20::/48") {
		t.Fatal("rejected IPv6 prefix 2001:db8:20::/48 leaked into s2 loc-rib")
	}
	if hasRibPrefix(s2, gobgppkt.RF_IPv4_VPN, "172.16.2.0/24") {
		t.Fatal("rejected VPNv4 RT 65100:999 route leaked into s2 loc-rib")
	}
	if hasRibPrefix(s2, gobgppkt.RF_EVPN, "198.51.200.0/24") {
		t.Fatal("rejected EVPN RT5 prefix 198.51.200.0/24 leaked into s2 loc-rib")
	}
	leakedMu.Lock()
	if len(leaked) > 0 {
		t.Fatalf("rejected routes leaked to subscriber on initial establish: %v", leaked)
	}
	leakedMu.Unlock()

	// Verify attribute rewrites on 10.10.0.0/24 (LocalPref=250, MED=75, AS_PATH prepended x2, community 65102:42, large community 65102:1:42).
	v4Path := getRibPath(t, s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24")
	assertPathAttrs(t, v4Path, 250, 75, []uint32{65101, 65101, 65101}, 65102<<16|42, "65102:1:42")

	// Live DefinedSet update (add 10.20.0.0/24 to allow-v4) + soft_reset without dropping the BGP session!
	stBefore, err := s2.GetPeer(ctx, "127.0.0.1")
	must(err)
	must(s2.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetPrefix,
		Name: "allow-v4",
		Prefixes: []bgp.PrefixMatch{
			{CIDR: "10.10.0.0/24"},
			{CIDR: "10.20.0.0/24"},
		},
	}))
	must(s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"edge-in"},
		DefaultAction: bgp.RouteDispositionReject,
	}, true))

	waitCond(t, "10.20.0.0/24 accepted after live defined-set update + soft_reset", 10*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.20.0.0/24")
	})

	// Live in-place Policy update (flip allow-v4 action to reject + soft_reset) withdraws both IPv4 prefixes without flop!
	must(s2.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "edge-in",
		Statements: []bgp.PolicyStatement{
			{
				Name: "10-ipv4-deny",
				Conditions: bgp.PolicyConditions{
					Families:  []bgp.Family{bgp.FamilyIPv4Unicast},
					PrefixSet: &bgp.MatchSetRef{Name: "allow-v4"},
				},
				Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
			},
		},
	}))
	must(s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		Policies:      []string{"edge-in"},
		DefaultAction: bgp.RouteDispositionReject,
	}, true))

	waitCond(t, "IPv4 prefixes withdrawn after live policy update + soft_reset", 10*time.Second, func() bool {
		return !hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24") &&
			!hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.20.0.0/24")
	})

	// Delete peer assignment + soft_reset falls back to global accept-all default!
	must(s2.DeletePolicyAssignment(ctx, "127.0.0.1", bgp.PolicyDirectionImport, true))
	waitCond(t, "IPv4 prefixes restored after deleting peer import policy", 10*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24") &&
			hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.20.0.0/24")
	})

	// Global assignment set + delete must restore global accept-all (never blackhole all routes!).
	must(s2.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        bgp.PolicyTargetGlobal,
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, true))
	waitCond(t, "global import reject drops routes", 10*time.Second, func() bool {
		return !hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24")
	})
	addTestIPv4Path(t, s2, "10.30.0.0/24", "192.0.2.2", nil)
	waitCond(t, "neighbor receives the local route under global import reject", 10*time.Second, func() bool {
		return hasRibPrefix(s1, gobgppkt.RF_IPv4_UC, "10.30.0.0/24")
	})
	must(s2.DeletePolicyAssignment(ctx, bgp.PolicyTargetGlobal, bgp.PolicyDirectionImport, true))
	waitCond(t, "deleting global import policy restores accept-all", 10*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24")
	})

	stAfter, err := s2.GetPeer(ctx, "127.0.0.1")
	must(err)
	if stAfter.Flops != stBefore.Flops || stAfter.SessionState != "established" {
		t.Fatalf("live policy updates caused session flop: flops %d->%d state=%s", stBefore.Flops, stAfter.Flops, stAfter.SessionState)
	}
}

func waitCond(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func addTestIPv4Path(t *testing.T, s *Session, cidr, nh string, comms []uint32) {
	t.Helper()
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix(cidr))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix(%s): %v", cidr, err)
	}
	nhAttr, err := gobgppkt.NewPathAttributeNextHop(netip.MustParseAddr(nh))
	if err != nil {
		t.Fatalf("NewPathAttributeNextHop: %v", err)
	}
	attrs := []gobgppkt.PathAttributeInterface{
		gobgppkt.NewPathAttributeOrigin(0),
		nhAttr,
	}
	if len(comms) > 0 {
		attrs = append(attrs, gobgppkt.NewPathAttributeCommunities(comms))
	}
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{{Family: gobgppkt.RF_IPv4_UC, Nlri: nlri, Attrs: attrs}},
	}); err != nil {
		t.Fatalf("AddPath ipv4 %s: %v", cidr, err)
	}
}

func addTestIPv6Path(t *testing.T, s *Session, cidr, nh string) {
	t.Helper()
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix(cidr))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix(%s): %v", cidr, err)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv6_UC, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr(nh))
	if err != nil {
		t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
	}
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{{
			Family: gobgppkt.RF_IPv6_UC,
			Nlri:   nlri,
			Attrs:  []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), mpReach},
		}},
	}); err != nil {
		t.Fatalf("AddPath ipv6 %s: %v", cidr, err)
	}
}

func addTestVPNv4Path(t *testing.T, s *Session, rdStr, cidr, nh, rtStr string) {
	t.Helper()
	rd, err := gobgppkt.ParseRouteDistinguisher(rdStr)
	if err != nil {
		t.Fatalf("ParseRouteDistinguisher: %v", err)
	}
	rt, err := gobgppkt.ParseRouteTarget(rtStr)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(cidr), *gobgppkt.NewMPLSLabelStack(100), rd)
	if err != nil {
		t.Fatalf("NewLabeledVPNIPAddrPrefix: %v", err)
	}
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv4_VPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr(nh))
	if err != nil {
		t.Fatalf("NewPathAttributeMpReachNLRI vpnv4: %v", err)
	}
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{{
			Family: gobgppkt.RF_IPv4_VPN,
			Nlri:   nlri,
			Attrs: []gobgppkt.PathAttributeInterface{
				gobgppkt.NewPathAttributeOrigin(0),
				mpReach,
				gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
			},
		}},
	}); err != nil {
		t.Fatalf("AddPath vpnv4 %s: %v", cidr, err)
	}
}

func addTestEVPNRT5Path(t *testing.T, s *Session, rdStr, cidr, nh, rtStr string) {
	t.Helper()
	rd, err := gobgppkt.ParseRouteDistinguisher(rdStr)
	if err != nil {
		t.Fatalf("ParseRouteDistinguisher: %v", err)
	}
	rt, err := gobgppkt.ParseRouteTarget(rtStr)
	if err != nil {
		t.Fatalf("ParseRouteTarget: %v", err)
	}
	pfx := netip.MustParsePrefix(cidr)
	nlri := gobgppkt.NewEVPNNLRI(gobgppkt.EVPN_IP_PREFIX, &gobgppkt.EVPNIPPrefixRoute{
		RD:             rd,
		ESI:            gobgppkt.EthernetSegmentIdentifier{Type: gobgppkt.ESI_ARBITRARY},
		ETag:           0,
		IPPrefixLength: uint8(pfx.Bits()),
		IPPrefix:       pfx.Addr(),
		GWIPAddress:    netip.MustParseAddr("0.0.0.0"),
		Label:          100,
	})
	mpReach, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_EVPN, []gobgppkt.PathNLRI{{NLRI: nlri}}, netip.MustParseAddr(nh))
	if err != nil {
		t.Fatalf("NewPathAttributeMpReachNLRI evpn: %v", err)
	}
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{{
			Family: gobgppkt.RF_EVPN,
			Nlri:   nlri,
			Attrs: []gobgppkt.PathAttributeInterface{
				gobgppkt.NewPathAttributeOrigin(0),
				mpReach,
				gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{rt}),
			},
		}},
	}); err != nil {
		t.Fatalf("AddPath evpn %s: %v", cidr, err)
	}
}

func ribPrefixOf(nlri gobgppkt.NLRI) string {
	switch n := nlri.(type) {
	case *gobgppkt.IPAddrPrefix:
		return n.Prefix.String()
	case *gobgppkt.LabeledVPNIPAddrPrefix:
		return n.Prefix.String()
	case *gobgppkt.EVPNNLRI:
		if r, ok := n.RouteTypeData.(*gobgppkt.EVPNIPPrefixRoute); ok {
			return netip.PrefixFrom(r.IPPrefix, int(r.IPPrefixLength)).String()
		}
	}
	return ""
}

func hasRibPrefix(s *Session, rf gobgppkt.Family, wantPrefix string) bool {
	found := false
	_ = s.bgpServer().ListPath(apiutil.ListPathRequest{
		TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL,
		Family:    rf,
	}, func(p gobgppkt.NLRI, paths []*apiutil.Path) {
		if ribPrefixOf(p) == wantPrefix && len(paths) > 0 {
			found = true
		}
	})
	return found
}

func getRibPath(t *testing.T, s *Session, rf gobgppkt.Family, wantPrefix string) *apiutil.Path {
	t.Helper()
	var found *apiutil.Path
	if err := s.bgpServer().ListPath(apiutil.ListPathRequest{
		TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL,
		Family:    rf,
	}, func(p gobgppkt.NLRI, paths []*apiutil.Path) {
		if ribPrefixOf(p) == wantPrefix && len(paths) > 0 {
			found = paths[0]
		}
	}); err != nil {
		t.Fatalf("ListPath: %v", err)
	}
	if found == nil {
		t.Fatalf("prefix %s not found in loc-rib", wantPrefix)
	}
	return found
}

func assertPathAttrs(t *testing.T, p *apiutil.Path, wantLP, wantMED uint32, wantAS []uint32, wantComm uint32, wantLarge string) {
	t.Helper()
	var gotLP, gotMED uint32
	var gotAS []uint32
	var gotComms []uint32
	var gotLarge []string
	for _, attr := range p.Attrs {
		switch a := attr.(type) {
		case *gobgppkt.PathAttributeLocalPref:
			gotLP = a.Value
		case *gobgppkt.PathAttributeMultiExitDisc:
			gotMED = a.Value
		case *gobgppkt.PathAttributeAsPath:
			for _, seg := range a.Value {
				gotAS = append(gotAS, seg.GetAS()...)
			}
		case *gobgppkt.PathAttributeCommunities:
			gotComms = append(gotComms, a.Value...)
		case *gobgppkt.PathAttributeLargeCommunities:
			for _, lc := range a.Values {
				gotLarge = append(gotLarge, lc.String())
			}
		}
	}
	if gotLP != wantLP {
		t.Errorf("LocalPref = %d, want %d", gotLP, wantLP)
	}
	if gotMED != wantMED {
		t.Errorf("MED = %d, want %d", gotMED, wantMED)
	}
	if !slices.Equal(gotAS, wantAS) {
		t.Errorf("AS_PATH = %v, want %v", gotAS, wantAS)
	}
	if !slices.Contains(gotComms, wantComm) {
		t.Errorf("Communities = %v, want %d", gotComms, wantComm)
	}
	if !slices.Contains(gotLarge, wantLarge) {
		t.Errorf("LargeCommunities = %v, want %s", gotLarge, wantLarge)
	}
}

// A global import assignment must filter received routes (see
// TestLivePolicyFilterAndAttrRewrite) without filtering our own paths,
// including after SetPolicies rebuilds the routing policy.
func TestGlobalImportKeepsLocalAdvertisements(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	a := bgp.PolicyAssignment{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport, DefaultAction: bgp.RouteDispositionReject}
	if err := s.SetPolicyAssignment(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T) {
		t.Helper()
		r := bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100",
			RTs: []string{"65000:100"}, SRv6SID: "fd00:1:1:a::", NextHop: "2001:db8::1"}
		if err := s.Advertise(ctx, r); err != nil {
			t.Fatal(err)
		}
		if got := localPathCount(t, s, r.Family); got != 1 {
			t.Fatalf("local VPN paths after Advertise = %d, want 1", got)
		}
		if err := s.Withdraw(ctx, r.Key()); err != nil {
			t.Fatal(err)
		}
		if got := localPathCount(t, s, r.Family); got != 0 {
			t.Fatalf("local VPN paths after Withdraw = %d, want 0", got)
		}
	}
	t.Run("default reject", check)
	p := bgp.RoutePolicy{Name: "deny", Statements: []bgp.PolicyStatement{{
		Name: "all", Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
	}}}
	if err := s.PutPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	a.Policies = []string{p.Name}
	a.DefaultAction = bgp.RouteDispositionAccept
	if err := s.SetPolicyAssignment(ctx, a, true); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Run("explicit reject after rebuild", check)
}

// Give the path a peer so the global import policy sees its communities.
func addImportTestPath(t *testing.T, s *Session, prefix string, communities gobgppkt.PathAttributeInterface) {
	t.Helper()
	peer := netip.MustParseAddr("192.0.2.2")
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	nh, err := gobgppkt.NewPathAttributeNextHop(peer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		PeerASN: 65002, PeerAddress: peer, PeerID: peer,
		Family: gobgppkt.RF_IPv4_UC, Nlri: nlri,
		Attrs: []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), nh, communities},
	}}}); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyStandardCommunityWildcard(t *testing.T) {
	ctx := t.Context()
	s := startPolicyTestSession(t, 65001, "192.0.2.1", -1, false)
	if err := s.PutDefinedSet(ctx, bgp.DefinedSet{
		Type: bgp.DefinedSetCommunity, Name: "wildcard", List: []string{"65.00:100"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "in",
		Statements: []bgp.PolicyStatement{{
			Name:       "10",
			Conditions: bgp.PolicyConditions{CommunitySet: &bgp.MatchSetRef{Name: "wildcard"}},
			Actions: bgp.PolicyActions{
				Disposition: bgp.RouteDispositionAccept,
				Community:   &bgp.CommunityModAction{Op: bgp.CommunityModRemove, Values: []string{"65.00:100"}},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport,
		Policies: []string{"in"}, DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatal(err)
	}
	const prefix = "192.0.2.0/24"
	const keep = 65000<<16 | 101
	addImportTestPath(t, s, prefix, gobgppkt.NewPathAttributeCommunities([]uint32{65000<<16 | 100, keep}))
	for _, attr := range getRibPath(t, s, gobgppkt.RF_IPv4_UC, prefix).Attrs {
		if comms, ok := attr.(*gobgppkt.PathAttributeCommunities); ok {
			if !slices.Equal(comms.Value, []uint32{keep}) {
				t.Fatalf("communities after removal = %v, want only 65000:101", comms.Value)
			}
			return
		}
	}
	t.Fatal("missing 65000:101 after removal")
}
