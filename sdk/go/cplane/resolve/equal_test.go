package resolve_test

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/evpn"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

// The EVPN controller pairs an RT2 with the RT3 of the same remote peer and
// Ethernet tag; Equal carries that key, so this mirrors the shipped caller.
type evpnPeerKey struct {
	Remote netip.Addr
	Tag    uint32
}

func evpnRule() resolve.Rule[evpn.RT2, evpn.RT3] {
	left := resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 peer", Get: func(r evpn.RT2) resolve.Value[evpnPeerKey] {
		return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
	}}
	right := resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 peer", Get: func(r evpn.RT3) resolve.Value[evpnPeerKey] {
		return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
	}}
	return resolve.Rule[evpn.RT2, evpn.RT3]{Name: "imet-gated-mac", Context: "tenant",
		Left: evpn.RT2Selector(), Right: evpn.RT3Selector(),
		Match: resolve.Equal(resolve.Left(left), resolve.Right(right)), Choose: resolve.Unique}
}

func evpnEngine(t *testing.T, rule resolve.Rule[evpn.RT2, evpn.RT3], limits resolve.Limits) (*resolve.Engine, *resolve.Plan[evpn.RT2, evpn.RT3]) {
	t.Helper()
	v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec,
		Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"evpn"}}}}, routes.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := resolve.NewEngine(v, limits)
	if err != nil {
		t.Fatal(err)
	}
	p, err := resolve.Register(e, rule)
	if err != nil {
		t.Fatal(err)
	}
	return e, p
}

func evpnRoute(t *testing.T, n *bgp.EVPNNLRI, attrs []bgp.PathAttributeInterface, peer string) cplane.Event {
	t.Helper()
	path, err := gobgppath.Encode(bgp.RF_EVPN, n, attrs)
	if err != nil {
		t.Fatal(err)
	}
	path.RouteKey = []byte(n.String())
	return cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{Family: "evpn", Peer: peer, Contexts: []string{"tenant"}, BGPPath: path}}
}

// evpnAttrs supplies the MP_REACH next hop every projection reads and, when
// requested, the one service SID its service type requires.
func evpnAttrs(t *testing.T, n *bgp.EVPNNLRI, remote string, behavior bgp.SRBehavior, withSID bool) []bgp.PathAttributeInterface {
	t.Helper()
	mp, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_EVPN, []bgp.PathNLRI{{NLRI: n}}, netip.MustParseAddr(remote))
	if err != nil {
		t.Fatal(err)
	}
	if !withSID {
		return []bgp.PathAttributeInterface{mp}
	}
	sid := bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service,
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:2::1"), behavior)))
	return []bgp.PathAttributeInterface{mp, sid}
}

func evpnRT2(t *testing.T, rd uint32, remote string, tag uint32, withSID bool) cplane.Event {
	t.Helper()
	n, err := bgp.NewEVPNMacIPAdvertisementRoute(bgp.NewRouteDistinguisherTwoOctetAS(65000, rd),
		bgp.EthernetSegmentIdentifier{}, tag, "02:00:00:00:00:01", netip.Addr{}, []uint32{0})
	if err != nil {
		t.Fatal(err)
	}
	return evpnRoute(t, n, evpnAttrs(t, n, remote, bgp.END_DT2U, withSID), "192.0.2.1")
}

func evpnRT3(t *testing.T, rd uint32, remote string, tag uint32, withSID bool) cplane.Event {
	t.Helper()
	return evpnRT3From(t, rd, remote, "192.0.2.1", tag, withSID)
}

func evpnRT3From(t *testing.T, rd uint32, remote, originator string, tag uint32, withSID bool) cplane.Event {
	t.Helper()
	n, err := bgp.NewEVPNMulticastEthernetTagRoute(bgp.NewRouteDistinguisherTwoOctetAS(65000, rd), tag, netip.MustParseAddr(originator))
	if err != nil {
		t.Fatal(err)
	}
	return evpnRoute(t, n, evpnAttrs(t, n, remote, bgp.END_DT2M, withSID), "192.0.2.1")
}

func TestEqualRulePairsByRemoteAndTag(t *testing.T) {
	const remote = "2001:db8::1"
	for name, tc := range map[string]struct {
		events    func(t *testing.T) []cplane.Event
		pairs     int
		issueCode string
	}{
		"same remote and tag": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true)}
			},
			pairs: 1,
		},
		"different remote": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, "2001:db8::2", 0, true)}
			},
			issueCode: "unresolved",
		},
		"different tag": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 1, true)}
			},
			issueCode: "unresolved",
		},
		"only a route the left selector skips": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT3(t, 8, remote, 0, true)}
			},
		},
		"only a route the right selector skips": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true)}
			},
			issueCode: "unresolved",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
			e.Update(replay(tc.events(t)...))
			pairs := p.Results()
			if !e.Status().Ready || len(pairs) != tc.pairs {
				t.Fatalf("pairs=%+v status=%+v", pairs, e.Status())
			}
			if tc.issueCode == "" {
				if len(e.Status().Issues) != 0 {
					t.Fatalf("unexpected issues: %+v", e.Status().Issues)
				}
				return
			}
			if !issue(e, tc.issueCode) || len(e.Status().Issues) != 1 {
				t.Fatalf("want one %q issue: %+v", tc.issueCode, e.Status().Issues)
			}
		})
	}
}

func TestEqualRuleKeepsSupportersButRejectsDistinctKeys(t *testing.T) {
	const remote = "2001:db8::1"
	t.Run("identical right routes support one pair", func(t *testing.T) {
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
		supporter := evpnRT3(t, 8, remote, 0, true)
		supporter.Route.Peer = "192.0.2.9"
		e.Update(replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true), supporter))
		pairs := p.Results()
		if len(pairs) != 1 || len(pairs[0].RightPaths) != 2 || len(pairs[0].LeftPaths) != 1 {
			t.Fatalf("supporters: %+v", pairs)
		}
	})
	t.Run("distinct left keys are ambiguous", func(t *testing.T) {
		// Two RT3s with different RDs stay distinct candidates under one
		// remote/tag key, so no single winner exists.
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
		e.Update(replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true), evpnRT3(t, 9, remote, 0, true)))
		if len(p.Results()) != 0 || !issue(e, "ambiguous") {
			t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
		}
	})
	t.Run("the highest rank wins", func(t *testing.T) {
		rule := evpnRule()
		rank := resolve.Field[evpn.RT3, int]{Name: "originator byte", Get: func(r evpn.RT3) resolve.Value[int] {
			b := r.Originator.As16()
			return resolve.Known(int(b[15]))
		}}
		rule.Rank = &rank
		e, p := evpnEngine(t, rule, resolve.Limits{})
		e.Update(replay(evpnRT2(t, 7, remote, 0, true),
			evpnRT3From(t, 8, remote, "192.0.2.1", 0, true),
			evpnRT3From(t, 9, remote, "192.0.2.2", 0, true)))
		pairs := p.Results()
		if len(pairs) != 1 || pairs[0].Right.Originator != netip.MustParseAddr("192.0.2.2") {
			t.Fatalf("pairs=%+v status=%+v", pairs, e.Status())
		}
	})
}

func TestIssueLimitBoundsReportedProblems(t *testing.T) {
	const remote = "2001:db8::1"
	// Both projections fail, which would report two issues without a cap.
	e, p := evpnEngine(t, evpnRule(), resolve.Limits{MaxIssues: 1})
	e.Update(replay(evpnRT2(t, 7, remote, 0, false), evpnRT3(t, 8, remote, 0, false)))
	if len(p.Results()) != 0 || len(e.Status().Issues) != 1 || !e.Status().Ready {
		t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
	}
}

func TestEqualRuleReportsUnusableRoutes(t *testing.T) {
	const remote = "2001:db8::1"
	for name, tc := range map[string]struct {
		events func(t *testing.T) []cplane.Event
		code   string
	}{
		"left projection fails": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, false), evpnRT3(t, 8, remote, 0, true)}
			},
			code: "invalid_left",
		},
		"right projection fails": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, false)}
			},
			code: "invalid_right",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
			e.Update(replay(tc.events(t)...))
			if len(p.Results()) != 0 || !issue(e, tc.code) {
				t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
			}
		})
	}
}

func TestEqualRuleReportsFieldReadsAndRanks(t *testing.T) {
	const remote = "2001:db8::1"
	normal := func() resolve.Field[evpn.RT3, evpnPeerKey] {
		return resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 key", Get: func(r evpn.RT3) resolve.Value[evpnPeerKey] {
			return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
		}}
	}
	withRightField := func(rule resolve.Rule[evpn.RT2, evpn.RT3], f resolve.Field[evpn.RT3, evpnPeerKey]) resolve.Rule[evpn.RT2, evpn.RT3] {
		left := resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 key", Get: func(r evpn.RT2) resolve.Value[evpnPeerKey] {
			return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
		}}
		rule.Match = resolve.Equal(resolve.Left(left), resolve.Right(f))
		return rule
	}
	for name, tc := range map[string]struct {
		rule   func() resolve.Rule[evpn.RT2, evpn.RT3]
		events func(t *testing.T) []cplane.Event
		code   string
	}{
		"right key read fails": {
			rule: func() resolve.Rule[evpn.RT2, evpn.RT3] {
				return withRightField(evpnRule(), resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 key",
					Get: func(evpn.RT3) resolve.Value[evpnPeerKey] { return resolve.Bad[evpnPeerKey]("unusable key") }})
			},
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true)}
			},
			code: "invalid_right_field",
		},
		"left key read fails": {
			rule: func() resolve.Rule[evpn.RT2, evpn.RT3] {
				rule := evpnRule()
				left := resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 key",
					Get: func(evpn.RT2) resolve.Value[evpnPeerKey] { return resolve.Bad[evpnPeerKey]("unusable key") }}
				right := normal()
				rule.Match = resolve.Equal(resolve.Left(left), resolve.Right(right))
				return rule
			},
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true)}
			},
			code: "invalid_left_field",
		},
		"rank read fails": {
			rule: func() resolve.Rule[evpn.RT2, evpn.RT3] {
				rule := evpnRule()
				rule.Rank = &resolve.Field[evpn.RT3, int]{Name: "rank",
					Get: func(evpn.RT3) resolve.Value[int] { return resolve.Bad[int]("unusable rank") }}
				return rule
			},
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true)}
			},
			code: "invalid_rank",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, tc.rule(), resolve.Limits{})
			e.Update(replay(tc.events(t)...))
			if len(p.Results()) != 0 || !issue(e, tc.code) {
				t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
			}
		})
	}
}

func TestEqualRuleReportsMatchingAccessorFailures(t *testing.T) {
	const remote = "2001:db8::1"
	// Each accessor succeeds while the right index is built or the left key is
	// read, then fails when Equal reads the same field again to match. The
	// failure must surface as an issue instead of a silent non-match.
	for name, tc := range map[string]struct {
		rule resolve.Rule[evpn.RT2, evpn.RT3]
	}{
		"left field fails during match": {rule: func() resolve.Rule[evpn.RT2, evpn.RT3] {
			calls, failAt := 0, 2
			left := resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 key", Get: func(r evpn.RT2) resolve.Value[evpnPeerKey] {
				calls++
				if calls == failAt {
					return resolve.Bad[evpnPeerKey]("match read failed")
				}
				return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
			}}
			right := resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 key", Get: func(r evpn.RT3) resolve.Value[evpnPeerKey] {
				return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
			}}
			rule := evpnRule()
			rule.Match = resolve.Equal(resolve.Left(left), resolve.Right(right))
			return rule
		}()},
		"right field fails during match": {rule: func() resolve.Rule[evpn.RT2, evpn.RT3] {
			calls, failAt := 0, 2
			right := resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 key", Get: func(r evpn.RT3) resolve.Value[evpnPeerKey] {
				calls++
				if calls == failAt {
					return resolve.Bad[evpnPeerKey]("match read failed")
				}
				return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
			}}
			left := resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 key", Get: func(r evpn.RT2) resolve.Value[evpnPeerKey] {
				return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
			}}
			rule := evpnRule()
			rule.Match = resolve.Equal(resolve.Left(left), resolve.Right(right))
			return rule
		}()},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, tc.rule, resolve.Limits{})
			e.Update(replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true)))
			if len(p.Results()) != 0 || !issue(e, "invalid_match") {
				t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
			}
		})
	}
}

func TestEqualRuleWorkBudgetStopsMatching(t *testing.T) {
	const remote = "2001:db8::1"
	events := func(t *testing.T) []cplane.Event {
		return replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true))
	}
	// Two right scans, one left key read with its single probe, one candidate
	// match and one skipped left route spend six units in total. Four runs out
	// inside the candidate match; six completes.
	t.Run("exhausted inside the candidate match", func(t *testing.T) {
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{MaxWork: 4})
		results := e.Update(events(t))
		if e.Status().Ready || len(p.Results()) != 0 || len(results) != 1 || results[0].Disposition != cplane.InputIncomplete {
			t.Fatalf("results=%+v status=%+v pairs=%+v", results, e.Status(), p.Results())
		}
	})
	t.Run("exact budget completes", func(t *testing.T) {
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{MaxWork: 6})
		if results := e.Update(events(t)); len(results) != 0 || !e.Status().Ready || len(p.Results()) != 1 {
			t.Fatalf("results=%+v status=%+v pairs=%+v", results, e.Status(), p.Results())
		}
	})
}

func TestAllRequiresEveryCondition(t *testing.T) {
	const remote = "2001:db8::1"
	rule := evpnRule()
	remoteLeft := resolve.Field[evpn.RT2, netip.Addr]{Name: "RT2 remote", Get: func(r evpn.RT2) resolve.Value[netip.Addr] {
		return resolve.Known(r.Remote)
	}}
	remoteRight := resolve.Field[evpn.RT3, netip.Addr]{Name: "RT3 remote", Get: func(r evpn.RT3) resolve.Value[netip.Addr] {
		return resolve.Known(r.Remote)
	}}
	tagLeft := resolve.Field[evpn.RT2, uint32]{Name: "RT2 tag", Get: func(r evpn.RT2) resolve.Value[uint32] {
		return resolve.Known(r.EthernetTag)
	}}
	tagRight := resolve.Field[evpn.RT3, uint32]{Name: "RT3 tag", Get: func(r evpn.RT3) resolve.Value[uint32] {
		return resolve.Known(r.EthernetTag)
	}}
	// The first condition supplies the index; the tag condition filters the
	// candidates that share a remote.
	rule.Match = resolve.All(
		resolve.Equal(resolve.Left(remoteLeft), resolve.Right(remoteRight)),
		resolve.Equal(resolve.Left(tagLeft), resolve.Right(tagRight)),
	)
	t.Run("both conditions hold", func(t *testing.T) {
		e, p := evpnEngine(t, rule, resolve.Limits{})
		e.Update(replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 0, true), evpnRT3(t, 9, remote, 1, true)))
		pairs := p.Results()
		if len(pairs) != 1 || pairs[0].Right.EthernetTag != 0 {
			t.Fatalf("pairs=%+v status=%+v", pairs, e.Status())
		}
	})
	t.Run("tag condition rejects the indexed candidate", func(t *testing.T) {
		e, p := evpnEngine(t, rule, resolve.Limits{})
		e.Update(replay(evpnRT2(t, 7, remote, 0, true), evpnRT3(t, 8, remote, 1, true)))
		if len(p.Results()) != 0 || !issue(e, "unresolved") {
			t.Fatalf("pairs=%+v status=%+v", p.Results(), e.Status())
		}
	})
}
