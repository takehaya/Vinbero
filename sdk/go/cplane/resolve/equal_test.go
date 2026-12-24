package resolve_test

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/evpn"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

// evpnPeerKey and evpnRule are copied from the rule of evpncontroller, which
// pairs an RT2 with the RT3 of the same remote peer and Ethernet tag. They give
// Equal a realistic composite key; they do not check the controller's own rule.
type evpnPeerKey struct {
	Remote netip.Addr
	Tag    uint32
}

func evpnLeft() resolve.Field[evpn.RT2, evpnPeerKey] {
	return resolve.Field[evpn.RT2, evpnPeerKey]{Name: "RT2 peer", Get: func(r evpn.RT2) resolve.Value[evpnPeerKey] {
		return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
	}}
}

func evpnRight() resolve.Field[evpn.RT3, evpnPeerKey] {
	return resolve.Field[evpn.RT3, evpnPeerKey]{Name: "RT3 peer", Get: func(r evpn.RT3) resolve.Value[evpnPeerKey] {
		return resolve.Known(evpnPeerKey{r.Remote, r.EthernetTag})
	}}
}

func evpnRule() resolve.Rule[evpn.RT2, evpn.RT3] {
	return resolve.Rule[evpn.RT2, evpn.RT3]{Name: "imet-gated-mac", Context: "tenant",
		Left: evpn.RT2Selector(), Right: evpn.RT3Selector(),
		Match: resolve.Equal(resolve.Left(evpnLeft()), resolve.Right(evpnRight())), Choose: resolve.Unique}
}

// unusable replaces every value a projection produces with an Invalid one and
// leaves the routes it skips alone.
func unusable[T comparable](project func(routes.Entry) resolve.Value[T], reason string) func(routes.Entry) resolve.Value[T] {
	return func(entry routes.Entry) resolve.Value[T] {
		if x := project(entry); x.State != resolve.Present {
			return x
		}
		return resolve.Bad[T](reason)
	}
}

// failingOn returns get, except that its nth call reports an Invalid value.
func failingOn[T, V comparable](n int, get func(T) resolve.Value[V], reason string) func(T) resolve.Value[V] {
	calls := 0
	return func(v T) resolve.Value[V] {
		calls++
		if calls == n {
			return resolve.Bad[V](reason)
		}
		return get(v)
	}
}

// wantIssue describes one diagnostic. The reason need only contain the given
// text, because the engine may add which field and state it came from.
type wantIssue struct {
	code, reason string
	route        cplane.Event
}

func pathKeys(t *testing.T, events ...cplane.Event) []cplane.BGPPathKey {
	t.Helper()
	var keys []cplane.BGPPathKey
	for _, event := range events {
		key, ok := event.Route.BGPKey()
		if !ok {
			t.Fatalf("fixture route has no key: %+v", event.Route)
		}
		keys = append(keys, key)
	}
	return keys
}

func requireIssues(t *testing.T, e *resolve.Engine, want ...wantIssue) {
	t.Helper()
	got := e.Status().Issues
	if len(got) != len(want) {
		t.Fatalf("got %d issues, want %d: got %+v, want %+v", len(got), len(want), got, want)
	}
	for i, w := range want {
		key := pathKeys(t, w.route)[0]
		if got[i].Rule != "imet-gated-mac" || got[i].Code != w.code || got[i].Key != key || !strings.Contains(got[i].Reason, w.reason) {
			t.Fatalf("issue %d: got %+v, want code %q, reason containing %q, key %+v", i, got[i], w.code, w.reason, key)
		}
	}
}

// deliver replays routes the view must accept. A quarantined fixture would leave
// the engine without the route and could pass for a rule that did not match.
func deliver(t *testing.T, e *resolve.Engine, events ...cplane.Event) {
	t.Helper()
	if results := e.Update(replay(events...)); len(results) != 0 || !e.Status().Ready {
		t.Fatalf("fixture routes were not accepted: results=%+v status=%+v", results, e.Status())
	}
}

func evpnEngine(t *testing.T, rule resolve.Rule[evpn.RT2, evpn.RT3], limits resolve.Limits) (*resolve.Engine, *resolve.Plan[evpn.RT2, evpn.RT3]) {
	t.Helper()
	v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec, CallTimeoutMs: wasmTimeoutMs,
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
	return cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{Family: "evpn", Peer: peer, PathID: 5, Contexts: []string{"tenant"}, BGPPath: path}}
}

// evpnAttrs supplies the MP_REACH next hop every projection reads and the one
// service SID its service type requires.
func evpnAttrs(t *testing.T, n *bgp.EVPNNLRI, remote string, behavior bgp.SRBehavior) []bgp.PathAttributeInterface {
	t.Helper()
	mp, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_EVPN, []bgp.PathNLRI{{NLRI: n}}, netip.MustParseAddr(remote))
	if err != nil {
		t.Fatal(err)
	}
	sid := bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service,
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:2::1"), behavior)))
	return []bgp.PathAttributeInterface{mp, sid}
}

func evpnRT2(t *testing.T, rd uint32, remote string, tag uint32) cplane.Event {
	t.Helper()
	n, err := bgp.NewEVPNMacIPAdvertisementRoute(bgp.NewRouteDistinguisherTwoOctetAS(65000, rd),
		bgp.EthernetSegmentIdentifier{}, tag, "02:00:00:00:00:01", netip.Addr{}, []uint32{0})
	if err != nil {
		t.Fatal(err)
	}
	return evpnRoute(t, n, evpnAttrs(t, n, remote, bgp.END_DT2U), "192.0.2.1")
}

func evpnRT3(t *testing.T, rd uint32, remote string, tag uint32) cplane.Event {
	t.Helper()
	return evpnRT3From(t, rd, remote, "192.0.2.1", tag)
}

func evpnRT3From(t *testing.T, rd uint32, remote, originator string, tag uint32) cplane.Event {
	t.Helper()
	n, err := bgp.NewEVPNMulticastEthernetTagRoute(bgp.NewRouteDistinguisherTwoOctetAS(65000, rd), tag, netip.MustParseAddr(originator))
	if err != nil {
		t.Fatal(err)
	}
	return evpnRoute(t, n, evpnAttrs(t, n, remote, bgp.END_DT2M), "192.0.2.1")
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
				return []cplane.Event{evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0)}
			},
			pairs: 1,
		},
		"different remote": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, "2001:db8::2", 0)}
			},
			issueCode: "unresolved",
		},
		"different tag on the right": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 1)}
			},
			issueCode: "unresolved",
		},
		"different tag on the left": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 1), evpnRT3(t, 8, remote, 0)}
			},
			issueCode: "unresolved",
		},
		"only a route the left selector skips": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT3(t, 8, remote, 0)}
			},
		},
		"only a route the right selector skips": {
			events: func(t *testing.T) []cplane.Event {
				return []cplane.Event{evpnRT2(t, 7, remote, 0)}
			},
			issueCode: "unresolved",
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
			deliver(t, e, tc.events(t)...)
			pairs := p.Results()
			if !e.Status().Ready || len(pairs) != tc.pairs {
				t.Fatalf("got %d pairs, want %d: pairs=%+v status=%+v", len(pairs), tc.pairs, pairs, e.Status())
			}
			for _, pair := range pairs {
				if pair.Context != "tenant" {
					t.Fatalf("got context %q, want the rule's context \"tenant\"", pair.Context)
				}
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

func TestEqualRuleSelectsAmongCandidates(t *testing.T) {
	const remote = "2001:db8::1"
	t.Run("identical right routes support one pair", func(t *testing.T) {
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
		left, right, supporter := evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0), evpnRT3(t, 8, remote, 0)
		supporter.Route.Peer = "192.0.2.9"
		deliver(t, e, left, right, supporter)
		pairs := p.Results()
		if len(pairs) != 1 || !slices.Equal(pairs[0].LeftPaths, pathKeys(t, left)) || !slices.Equal(pairs[0].RightPaths, pathKeys(t, right, supporter)) {
			t.Fatalf("want one pair supported by both right routes: %+v", pairs)
		}
	})
	t.Run("unranked distinct right candidates under one key are ambiguous", func(t *testing.T) {
		// Two RT3s with different RDs stay distinct candidates under one
		// remote/tag key, and without a rank they tie.
		e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
		left := evpnRT2(t, 7, remote, 0)
		deliver(t, e, left, evpnRT3(t, 8, remote, 0), evpnRT3(t, 9, remote, 0))
		if len(p.Results()) != 0 {
			t.Fatalf("want no pair: %+v", p.Results())
		}
		requireIssues(t, e, wantIssue{"ambiguous", "multiple distinct", left})
	})
	t.Run("equal projections of different destinations stay distinct", func(t *testing.T) {
		rule := evpnRule()
		project := rule.Right.Project
		rule.Right.Project = func(entry routes.Entry) resolve.Value[evpn.RT3] {
			x := project(entry)
			x.Value.RD = ""
			return x
		}
		e, p := evpnEngine(t, rule, resolve.Limits{})
		left := evpnRT2(t, 7, remote, 0)
		deliver(t, e, left, evpnRT3(t, 8, remote, 0), evpnRT3(t, 9, remote, 0))
		if len(p.Results()) != 0 {
			t.Fatalf("want no pair: %+v", p.Results())
		}
		requireIssues(t, e, wantIssue{"ambiguous", "multiple distinct", left})
	})
	// Candidates are visited in RD order. Trying the higher rank in both
	// positions separates "highest" from "first" and from "last".
	for name, originators := range map[string][2]string{
		"the highest rank wins when visited last":  {"192.0.2.1", "192.0.2.2"},
		"the highest rank wins when visited first": {"192.0.2.2", "192.0.2.1"},
	} {
		t.Run(name, func(t *testing.T) {
			rule := evpnRule()
			rule.Rank = &resolve.Field[evpn.RT3, int]{Name: "originator byte", Get: func(r evpn.RT3) resolve.Value[int] {
				b := r.Originator.As16()
				return resolve.Known(int(b[15]))
			}}
			e, p := evpnEngine(t, rule, resolve.Limits{})
			rights := []cplane.Event{evpnRT3From(t, 8, remote, originators[0], 0), evpnRT3From(t, 9, remote, originators[1], 0)}
			deliver(t, e, evpnRT2(t, 7, remote, 0), rights[0], rights[1])
			winner := rights[slices.Index(originators[:], "192.0.2.2")]
			pairs := p.Results()
			if len(pairs) != 1 || pairs[0].Right.Originator != netip.MustParseAddr("192.0.2.2") || !slices.Equal(pairs[0].RightPaths, pathKeys(t, winner)) {
				t.Fatalf("want one pair with originator 192.0.2.2 and its path: pairs=%+v status=%+v", pairs, e.Status())
			}
		})
	}
}

func TestIssueLimitKeepsTheFirstProblems(t *testing.T) {
	const remote = "2001:db8::1"
	rule := evpnRule()
	rule.Left.Project = unusable(rule.Left.Project, "unusable left")
	rule.Right.Project = unusable(rule.Right.Project, "unusable right")
	left, right := evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0)
	// The right routes are read first, so their problem is reported first.
	first := wantIssue{"invalid_right", "unusable right", right}
	second := wantIssue{"invalid_left", "unusable left", left}
	for name, tc := range map[string]struct {
		maxIssues int
		want      []wantIssue
	}{
		"default limit reports both":     {want: []wantIssue{first, second}},
		"a limit of one drops the later": {maxIssues: 1, want: []wantIssue{first}},
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, rule, resolve.Limits{MaxIssues: tc.maxIssues})
			deliver(t, e, left, right)
			if len(p.Results()) != 0 {
				t.Fatalf("want no pair: pairs=%+v status=%+v", p.Results(), e.Status())
			}
			requireIssues(t, e, tc.want...)
		})
	}
}

func TestFullIssueListDoesNotStopMatching(t *testing.T) {
	const remote = "2001:db8::1"
	rule := evpnRule()
	right := evpnRight()
	get := right.Get
	usable := netip.MustParseAddr("192.0.2.9")
	right.Get = func(r evpn.RT3) resolve.Value[evpnPeerKey] {
		if r.Originator != usable {
			return resolve.Bad[evpnPeerKey]("unusable key")
		}
		return get(r)
	}
	rule.Match = resolve.Equal(resolve.Left(evpnLeft()), resolve.Right(right))
	e, p := evpnEngine(t, rule, resolve.Limits{MaxIssues: 1})
	// The first broken route fills the issue list and the second overflows it.
	// Routes are visited in RD order, so the usable one comes after both.
	broken := evpnRT3(t, 1, remote, 0)
	deliver(t, e, evpnRT2(t, 7, remote, 0), broken, evpnRT3(t, 2, remote, 0), evpnRT3From(t, 3, remote, usable.String(), 0))
	if len(p.Results()) != 1 {
		t.Fatalf("want the usable right route to pair: pairs=%+v status=%+v", p.Results(), e.Status())
	}
	requireIssues(t, e, wantIssue{"invalid_right_field", "unusable key", broken})
}

// The view accepts an EVPN route without a service SID, and the selectors report
// it instead of skipping it.
func TestRoutesWithoutAServiceSIDAreReported(t *testing.T) {
	const remote = "2001:db8::1"
	const reason = "missing_service_sid"
	left, right := evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0)
	for _, event := range []cplane.Event{left, right} {
		// evpnAttrs puts the SID last, after the MP_REACH next hop.
		event.Route.BGPPath.Attributes = event.Route.BGPPath.Attributes[:1]
	}
	e, p := evpnEngine(t, evpnRule(), resolve.Limits{})
	deliver(t, e, left, right)
	if len(p.Results()) != 0 {
		t.Fatalf("want no pair: %+v", p.Results())
	}
	requireIssues(t, e, wantIssue{"invalid_right", reason, right}, wantIssue{"invalid_left", reason, left})
}

// Every failure names the route it concerns and carries the accessor's reason,
// and a left route that loses its only candidate is also reported unresolved.
func TestEqualRuleReportsFailures(t *testing.T) {
	const remote = "2001:db8::1"
	left, right := evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0)
	unresolved := wantIssue{"unresolved", "no matching candidate", left}
	for name, tc := range map[string]struct {
		breakRule func(*resolve.Rule[evpn.RT2, evpn.RT3])
		want      []wantIssue
	}{
		"left projection fails": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				r.Left.Project = unusable(r.Left.Project, "unusable route")
			},
			want: []wantIssue{{"invalid_left", "unusable route", left}},
		},
		"right projection fails": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				r.Right.Project = unusable(r.Right.Project, "unusable route")
			},
			want: []wantIssue{{"invalid_right", "unusable route", right}, unresolved},
		},
		"left key read fails": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				f := evpnLeft()
				f.Get = failingOn(1, f.Get, "unusable key")
				r.Match = resolve.Equal(resolve.Left(f), resolve.Right(evpnRight()))
			},
			want: []wantIssue{{"invalid_left_field", "unusable key", left}},
		},
		"right key read fails": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				f := evpnRight()
				f.Get = failingOn(1, f.Get, "unusable key")
				r.Match = resolve.Equal(resolve.Left(evpnLeft()), resolve.Right(f))
			},
			want: []wantIssue{{"invalid_right_field", "unusable key", right}, unresolved},
		},
		// The next two accessors succeed while the right index is built or the
		// left key is read, then fail when Equal reads the same field again to
		// match. That must surface as an issue instead of a silent non-match.
		"left field fails during match": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				f := evpnLeft()
				f.Get = failingOn(2, f.Get, "match read failed")
				r.Match = resolve.Equal(resolve.Left(f), resolve.Right(evpnRight()))
			},
			want: []wantIssue{{"invalid_match", "match read failed", left}, unresolved},
		},
		"right field fails during match": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				f := evpnRight()
				f.Get = failingOn(2, f.Get, "match read failed")
				r.Match = resolve.Equal(resolve.Left(evpnLeft()), resolve.Right(f))
			},
			want: []wantIssue{{"invalid_match", "match read failed", left}, unresolved},
		},
		// The read for the left key succeeds, so only the match that All runs
		// for its first condition can report this one.
		"first condition of an all fails during match": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				f := evpnLeft()
				f.Get = failingOn(2, f.Get, "match read failed")
				r.Match = resolve.All(resolve.Equal(resolve.Left(f), resolve.Right(evpnRight())), r.Match)
			},
			want: []wantIssue{{"invalid_match", "match read failed", left}, unresolved},
		},
		"rank read fails": {
			breakRule: func(r *resolve.Rule[evpn.RT2, evpn.RT3]) {
				r.Rank = &resolve.Field[evpn.RT3, int]{Name: "rank",
					Get: func(evpn.RT3) resolve.Value[int] { return resolve.Bad[int]("unusable rank") }}
			},
			want: []wantIssue{{"invalid_rank", "unusable rank", left}, unresolved},
		},
	} {
		t.Run(name, func(t *testing.T) {
			rule := evpnRule()
			tc.breakRule(&rule)
			e, p := evpnEngine(t, rule, resolve.Limits{})
			deliver(t, e, left, right)
			if len(p.Results()) != 0 {
				t.Fatalf("want no pair: pairs=%+v status=%+v", p.Results(), e.Status())
			}
			requireIssues(t, e, tc.want...)
		})
	}
}

func TestEqualRuleWorkBudgetStopsMatching(t *testing.T) {
	const remote = "2001:db8::1"
	// Two right scans, one left route with its single probe, one candidate
	// match, the supporting path copied into the pair and one skipped left
	// route spend seven units in total, so each smaller budget stops at a
	// different one of these steps. Each scan runs one projection, and the left
	// field is read for the key and again for the match, so their counts show
	// that none of these callbacks ran behind an exhausted budget.
	// The RT2 is visited before the RT3: at six the pair already exists when
	// the skipped RT3 exhausts the budget, and the engine has to discard it.
	for _, tc := range []struct{ work, rights, lefts, leftReads int }{{1, 1, 0, 0}, {2, 2, 0, 0}, {3, 2, 1, 1}, {4, 2, 1, 1}, {5, 2, 1, 2}, {6, 2, 1, 2}, {7, 2, 2, 2}} {
		t.Run(fmt.Sprintf("budget %d of 7", tc.work), func(t *testing.T) {
			rights, lefts, reads := 0, 0, 0
			left := evpnLeft()
			get := left.Get
			left.Get = func(r evpn.RT2) resolve.Value[evpnPeerKey] {
				reads++
				return get(r)
			}
			rule := evpnRule()
			rule.Match = resolve.Equal(resolve.Left(left), resolve.Right(evpnRight()))
			projectLeft, projectRight := rule.Left.Project, rule.Right.Project
			rule.Left.Project = func(entry routes.Entry) resolve.Value[evpn.RT2] {
				lefts++
				return projectLeft(entry)
			}
			rule.Right.Project = func(entry routes.Entry) resolve.Value[evpn.RT3] {
				rights++
				return projectRight(entry)
			}
			e, p := evpnEngine(t, rule, resolve.Limits{MaxWork: tc.work})
			results := e.Update(replay(evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0)))
			if rights != tc.rights || lefts != tc.lefts || reads != tc.leftReads {
				t.Fatalf("got %d right projections, %d left projections and %d left reads, want %+v", rights, lefts, reads, tc)
			}
			if tc.work == 7 {
				if len(results) != 0 || !e.Status().Ready || len(p.Results()) != 1 {
					t.Fatalf("want one pair and no incomplete input: results=%+v status=%+v pairs=%+v", results, e.Status(), p.Results())
				}
				return
			}
			if e.Status().Ready || len(p.Results()) != 0 || len(results) != 1 || results[0].Disposition != cplane.InputIncomplete {
				t.Fatalf("want only an incomplete input: results=%+v status=%+v pairs=%+v", results, e.Status(), p.Results())
			}
		})
	}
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
		deliver(t, e, evpnRT2(t, 7, remote, 0), evpnRT3(t, 8, remote, 0), evpnRT3(t, 9, remote, 1))
		pairs := p.Results()
		if len(pairs) != 1 || pairs[0].Right.EthernetTag != 0 {
			t.Fatalf("want one pair with tag 0: pairs=%+v status=%+v", pairs, e.Status())
		}
	})
	for name, right := range map[string]cplane.Event{
		"only the remote holds": evpnRT3(t, 8, remote, 1),
		"only the tag holds":    evpnRT3(t, 8, "2001:db8::2", 0),
	} {
		t.Run(name, func(t *testing.T) {
			e, p := evpnEngine(t, rule, resolve.Limits{})
			left := evpnRT2(t, 7, remote, 0)
			deliver(t, e, left, right)
			if len(p.Results()) != 0 {
				t.Fatalf("want no pair: %+v", p.Results())
			}
			requireIssues(t, e, wantIssue{"unresolved", "no matching candidate", left})
		})
	}
}
