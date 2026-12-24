package resolve_test

import (
	"fmt"
	"math"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

func resolveView(t *testing.T, limits routes.Limits) *routes.View {
	t.Helper()
	return timedView(t, limits, 0)
}

// timedView is a View whose configure envelope carries the host's call
// timeout, as a WASM instance's does.
func timedView(t *testing.T, limits routes.Limits, callTimeoutMs uint32) *routes.View {
	t.Helper()
	v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec, CallTimeoutMs: callTimeoutMs}, limits)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNewEngineRejectsMissingInputsAndDerivesLimits(t *testing.T) {
	if _, err := resolve.NewEngine(nil, resolve.Limits{}); err == nil {
		t.Fatal("nil view accepted")
	}
	for name, limits := range map[string]resolve.Limits{
		"negative rules":  {MaxRules: -1},
		"negative work":   {MaxWork: -1},
		"negative issues": {MaxIssues: -1},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resolve.NewEngine(resolveView(t, routes.Limits{}), limits); err == nil {
				t.Fatalf("limits %+v accepted", limits)
			}
		})
	}
	// The numbers below are stated instead of derived, so that changing a default
	// is a visible decision. sdk/cplane-route-api.md documents them.
	t.Run("zero limits take the defaults", func(t *testing.T) {
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{}), resolve.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		want := resolve.Limits{MaxRules: 16, MaxWork: 1 << 20, MaxIssues: 128}
		if got := e.Limits(); got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})
	for _, tc := range []struct {
		name    string
		paths   int
		timeout uint32
		work    int
	}{
		// Without a call timeout, from a host that does not send one or for
		// a native controller: 256 units per path, never less than 2^20.
		{"no timeout, a smaller view keeps the floor", 1024, 0, 1 << 20},
		{"no timeout, a larger view raises the bound", 8192, 0, 8192 * 256},
		{"no timeout, the largest view", 65536, 0, 65536 * 256},
		// With one: 2^18 units per second of it, whatever the View holds.
		{"the default timeout", 0, 2000, 1 << 19},
		{"the default timeout, the largest view", 65536, 2000, 1 << 19},
		{"a raised timeout", 4096, 10000, 5 << 19},
		{"a lowered timeout", 65536, 500, 1 << 17},
		{"the shortest timeout", 4096, 1, 262},
		{"the longest timeout fits 32 bits", 4096, math.MaxUint32, math.MaxInt32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := resolve.NewEngine(timedView(t, routes.Limits{MaxPaths: tc.paths}, tc.timeout), resolve.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			if got := e.Limits().MaxWork; got != tc.work {
				t.Fatalf("got work %d, want %d", got, tc.work)
			}
		})
	}
	t.Run("a stated work bound is kept whatever the timeout", func(t *testing.T) {
		for _, timeout := range []uint32{0, 500, 2000, 10000} {
			for _, work := range []int{7, 1 << 22} {
				e, err := resolve.NewEngine(timedView(t, routes.Limits{}, timeout), resolve.Limits{MaxWork: work})
				if err != nil {
					t.Fatal(err)
				}
				if got := e.Limits().MaxWork; got != work {
					t.Fatalf("timeout %d ms: got work %d, want the stated %d", timeout, got, work)
				}
			}
		}
	})
	t.Run("explicit limits are preserved", func(t *testing.T) {
		limits := resolve.Limits{MaxRules: 3, MaxWork: 7, MaxIssues: 5}
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{}), limits)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Limits(); got != limits {
			t.Fatalf("got %+v, want %+v", got, limits)
		}
	})
}

func unnamed[T, V comparable](f resolve.Field[T, V]) resolve.Field[T, V] {
	f.Name = ""
	return f
}

func withoutGetter[T, V comparable](f resolve.Field[T, V]) resolve.Field[T, V] {
	f.Get = nil
	return f
}

func TestRegisterValidatesRuleShape(t *testing.T) {
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] { return resolve.Known(v.Service.Address) }}
	vpnPrefix := resolve.Field[vpnRoute, netip.Prefix]{Name: "vpn prefix", Get: func(v vpnRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	equal := func(l resolve.Field[vpnRoute, netip.Prefix], r resolve.Field[underlayRoute, netip.Prefix]) func(*resolve.Rule[vpnRoute, underlayRoute]) {
		return func(rule *resolve.Rule[vpnRoute, underlayRoute]) {
			rule.Match = resolve.Equal(resolve.Left(l), resolve.Right(r))
		}
	}
	contains := func(r resolve.Field[underlayRoute, netip.Prefix], l resolve.Field[vpnRoute, netip.Addr]) func(*resolve.Rule[vpnRoute, underlayRoute]) {
		return func(rule *resolve.Rule[vpnRoute, underlayRoute]) {
			rule.Match = resolve.Contains(resolve.Right(r), resolve.Left(l))
		}
	}
	rank := func(name string, get func(underlayRoute) resolve.Value[int]) *resolve.Field[underlayRoute, int] {
		return &resolve.Field[underlayRoute, int]{Name: name, Get: get}
	}
	longest := func(f resolve.Field[underlayRoute, netip.Prefix]) func(*resolve.Rule[vpnRoute, underlayRoute]) {
		return func(rule *resolve.Rule[vpnRoute, underlayRoute]) {
			rank := resolve.LongestPrefix(resolve.Right(f))
			rule.Rank = &rank
		}
	}
	for name, mutate := range map[string]func(*resolve.Rule[vpnRoute, underlayRoute]){
		"empty name": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Name = "" },
		// The duplicate also behaves differently, so it would show if it
		// replaced the rule that holds the name.
		"duplicate name": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Name = vpnRule().Name
			r.Left.Project = unusable(r.Left.Project, "refused rule evaluated")
		},
		"nil left projection":    func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Left.Project = nil },
		"nil right projection":   func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Project = nil },
		"empty left families":    func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Left.Families = nil },
		"empty right families":   func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Families = nil },
		"ungranted right family": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Families = []string{"ipv4_unicast"} },
		"missing match":          func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Match = resolve.Condition[vpnRoute, underlayRoute]{} },
		"unusable first condition in an all": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Match = resolve.All(resolve.Contains(resolve.Right(withoutGetter(prefix)), resolve.Left(sid)), r.Match)
		},
		"empty condition in an all": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Match = resolve.All(r.Match, resolve.Condition[vpnRoute, underlayRoute]{})
		},
		"non-unique choice": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Choose = 0 },
		"rank without a name": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Rank = rank("", func(underlayRoute) resolve.Value[int] { return resolve.Known(0) })
		},
		"rank without a getter":            func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Rank = rank("rank", nil) },
		"longest prefix, unnamed field":    longest(unnamed(prefix)),
		"longest prefix, unreadable field": longest(withoutGetter(prefix)),
		"equal, unnamed left field":        equal(unnamed(vpnPrefix), prefix),
		"equal, unreadable left field":     equal(withoutGetter(vpnPrefix), prefix),
		"equal, unnamed right field":       equal(vpnPrefix, unnamed(prefix)),
		"equal, unreadable right field":    equal(vpnPrefix, withoutGetter(prefix)),
		"contains, unnamed left field":     contains(prefix, unnamed(sid)),
		"contains, unreadable left field":  contains(prefix, withoutGetter(sid)),
		"contains, unnamed right field":    contains(unnamed(prefix), sid),
		"contains, unreadable right field": contains(withoutGetter(prefix), sid),
	} {
		t.Run(name, func(t *testing.T) {
			// engine registers one rule, which leaves room for exactly one more.
			e, first := engine(t, routes.Limits{}, resolve.Limits{MaxRules: 2})
			valid := vpnRule()
			valid.Name = "case"
			broken := valid
			mutate(&broken)
			if _, err := resolve.Register(e, broken); err == nil {
				t.Fatalf("a rule with %s was accepted", name)
			}
			// A refused rule holds neither its name nor a place in the quota,
			// and is not evaluated: each accepted rule reports the route once.
			second, err := resolve.Register(e, valid)
			if err != nil {
				t.Fatalf("valid rule after the refusal: %v", err)
			}
			e.Update(replay(vpn(t)))
			if got := e.Status().Issues; len(got) != 2 || got[0].Rule != vpnRule().Name || got[1].Rule != valid.Name {
				t.Fatalf("want one issue from each accepted rule: %+v", got)
			}
			e.Update([]cplane.Event{underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")})
			if len(first.Results()) != 1 || len(second.Results()) != 1 {
				t.Fatalf("want a pair in each accepted plan: first=%+v second=%+v", first.Results(), second.Results())
			}
		})
	}
	t.Run("a condition replaced after All does not enter the rule", func(t *testing.T) {
		rest := []resolve.Condition[vpnRoute, underlayRoute]{resolve.Contains(resolve.Right(prefix), resolve.Left(sid))}
		r := vpnRule()
		r.Match = resolve.All(r.Match, rest...)
		rest[0] = resolve.Contains(resolve.Right(withoutGetter(prefix)), resolve.Left(sid))
		e, p := probeEngine(t, r)
		e.Update(replay(vpn(t), underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")))
		if len(p.Results()) != 1 || len(e.Status().Issues) != 0 {
			t.Fatalf("want one pair and no issue: pairs=%+v status=%+v", p.Results(), e.Status())
		}
	})
	t.Run("nil engine", func(t *testing.T) {
		if _, err := resolve.Register[vpnRoute, underlayRoute](nil, vpnRule()); err == nil {
			t.Fatal("nil engine accepted")
		}
	})
	t.Run("a distinct rule is accepted", func(t *testing.T) {
		e, _ := engine(t, routes.Limits{}, resolve.Limits{})
		r := vpnRule()
		r.Name = "second"
		if _, err := resolve.Register(e, r); err != nil {
			t.Fatal(err)
		}
	})
}

// The default work bound follows the host's call timeout, also in a View
// sized for more paths: an evaluation that would run past the timeout is
// refused, a longer timeout admits more, and a shorter one less. Without a
// timeout the bound grows with the View as before. Here every left path visits
// every candidate of one shared bucket.
func TestDefaultWorkFollowsTheCallTimeout(t *testing.T) {
	const candidates = 1024
	var underlays []cplane.Event
	for i := 0; i < candidates; i++ {
		u := underlay(t, "2001:db8::/32", fmt.Sprintf("192.0.2.%d", 1+i%250), fmt.Sprintf("2001:db8:ffff::%x", i+1))
		u.Route.PathID = uint32(i)
		underlays = append(underlays, u)
	}
	// Units: 1,024 right paths, then for each left path 1 for the path, 1
	// probe at /32 and 1,024 candidates, so n left paths spend
	// 1,024 + 1,026n. The bound is 2^18 per second of the timeout: 2^19 at
	// 2 s lies between 500 (514,024) and 512 (526,336) left paths, 2^18 at
	// 1 s between 250 (257,524) and 256 (263,680), and 2^20 at 4 s above
	// 512. Without a timeout a View of 8,192 paths allows 2^21.
	for _, tc := range []struct {
		timeout  uint32
		left     int
		complete bool
	}{
		{2000, 500, true}, {2000, 512, false},
		{4000, 512, true},
		{1000, 250, true}, {1000, 256, false},
		{0, 512, true},
	} {
		t.Run(fmt.Sprintf("%dms/%d", tc.timeout, tc.left), func(t *testing.T) {
			e, _ := timedEngine(t, routes.Limits{MaxPaths: 8192}, resolve.Limits{}, tc.timeout)
			events := append([]cplane.Event(nil), underlays...)
			for i := 0; i < tc.left; i++ {
				ev := vpn(t)
				ev.Route.PathID = uint32(i)
				events = append(events, ev)
			}
			results := e.Update(replay(events...))
			if tc.complete {
				if len(results) != 0 || !e.Status().Ready || !issue(e, "ambiguous") {
					t.Fatalf("results=%+v ready=%t, want a complete evaluation", results, e.Status().Ready)
				}
				return
			}
			if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || e.Status().Ready {
				t.Fatalf("results=%+v ready=%t, want the work bound to refuse the input", results, e.Status().Ready)
			}
		})
	}
}
