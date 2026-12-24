package resolve_test

import (
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"testing"
	"unsafe"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

func probeEngine(t *testing.T, rule resolve.Rule[vpnRoute, underlayRoute]) (*resolve.Engine, *resolve.Plan[vpnRoute, underlayRoute]) {
	t.Helper()
	v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec,
		Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"vpnv4", "ipv6_unicast"}}}}, routes.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := resolve.NewEngine(v, resolve.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := resolve.Register(e, rule)
	if err != nil {
		t.Fatal(err)
	}
	return e, p
}

func TestContainsRepeatedAddressPreservesAccessorReadsAndFreshEvaluation(t *testing.T) {
	rule := vpnRule()
	address := netip.MustParseAddr("2001:db8:1::7")
	calls, failAt := 0, 0
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "dynamic_sid", Get: func(vpnRoute) resolve.Value[netip.Addr] {
		calls++
		if calls == failAt {
			return resolve.Bad[netip.Addr]("accessor failure")
		}
		return resolve.Known(address)
	}}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	// All must retain the first condition's index and still execute each match.
	rule.Match = resolve.All(resolve.Contains(resolve.Right(prefix), resolve.Left(sid)))
	e, p := probeEngine(t, rule)
	a, b := vpn(t), vpn(t)
	b.Route.Peer = "192.0.2.5"
	wide := underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")
	narrow := underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2")
	e.Update(replay(a, b, wide, narrow))
	if calls != 6 || len(p.Results()) != 2 {
		t.Fatalf("every left probe and both candidate matches must read accessor: calls=%d pairs=%+v", calls, p.Results())
	}
	for _, pair := range p.Results() {
		if pair.Right.Prefix.Bits() != 48 {
			t.Fatal("longest-prefix selection changed")
		}
	}
	// Accessors have no purity contract: unchanged routes must be evaluated
	// again, even when the callback now returns a different address.
	address = netip.MustParseAddr("2001:db8:2::7")
	calls = 0
	e.Update(nil)
	if calls != 4 || len(p.Results()) != 2 {
		t.Fatalf("fresh evaluation: calls=%d pairs=%+v", calls, p.Results())
	}
	for _, pair := range p.Results() {
		if pair.Right.Prefix.Bits() != 32 {
			t.Fatal("stale prefix probes influenced a later evaluation")
		}
	}
	for _, check := range []struct {
		failAt int
		code   string
		calls  int
	}{{3, "invalid_left_field", 3}, {4, "invalid_match", 4}} {
		calls, failAt = 0, check.failAt
		e.Update(nil)
		if calls != check.calls || len(p.Results()) != 1 || !issue(e, check.code) {
			t.Fatalf("failure at %d bypassed: calls=%d pairs=%+v status=%+v", failAt, calls, p.Results(), e.Status())
		}
	}
}

func TestContainsSameAddressRebuildsChangedRightIndex(t *testing.T) {
	rule := vpnRule()
	address := netip.MustParseAddr("2001:db8:1::7")
	wide := netip.MustParsePrefix("2001:db8::/32")
	narrow := netip.MustParsePrefix("2001:db8:2::/48")
	swapped, reads := false, 0
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "sid", Get: func(vpnRoute) resolve.Value[netip.Addr] {
		return resolve.Known(address)
	}}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "dynamic_prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] {
		reads++
		p := v.Prefix
		if swapped {
			if p == wide {
				p = narrow
			} else {
				p = wide
			}
		}
		return resolve.Known(p)
	}}
	rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
	rule.Rank = nil
	e, p := probeEngine(t, rule)
	a, b := vpn(t), vpn(t)
	b.Route.Peer = "192.0.2.5"
	events := replay(a, b,
		underlay(t, wide.String(), "192.0.2.2", "2001:db8:ffff::1"),
		underlay(t, narrow.String(), "192.0.2.3", "2001:db8:ffff::2"))
	for phase, want := range []netip.Prefix{wide, narrow, wide} {
		swapped, reads = phase == 1, 0
		e.Update(events)
		events = nil // Same left address and routes; only accessor state changes.
		if !e.Status().Ready || len(p.Results()) != 2 || reads != 4 {
			t.Fatalf("phase %d: reads=%d status=%+v pairs=%+v", phase, reads, e.Status(), p.Results())
		}
		for _, pair := range p.Results() {
			if pair.Right.Prefix != want {
				t.Fatalf("phase %d reused a previous index bucket: got %s, want %s", phase, pair.Right.Prefix, want)
			}
		}
	}
}

func TestContainsAddressChangesWithinEvaluation(t *testing.T) {
	// The sequence includes repeated, alternate-family, invalid, and mapped
	// addresses; each valid path must resolve through its own address family.
	addresses := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("192.0.2.1"),
		{}, netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("192.0.2.1"),
	}
	rule := vpnRule()
	calls := 0
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "dynamic_sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] {
		calls++
		return resolve.Known(v.Service.Address)
	}}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
	leftProject, rightProject := rule.Left.Project, rule.Right.Project
	rule.Left.Project = func(entry routes.Entry) resolve.Value[vpnRoute] {
		x := leftProject(entry)
		x.Value.Service.Address = addresses[entry.Key.PathID]
		return x
	}
	rule.Right.Project = func(entry routes.Entry) resolve.Value[underlayRoute] {
		x := rightProject(entry)
		if entry.Key.PathID == 1 {
			x.Value.Prefix = netip.MustParsePrefix("192.0.2.0/24")
		}
		return x
	}
	e, p := probeEngine(t, rule)
	var events []cplane.Event
	for i := range addresses {
		ev := vpn(t)
		ev.Route.PathID = uint32(i)
		events = append(events, ev)
	}
	right6 := underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")
	right4 := underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2")
	right4.Route.PathID = 1
	events = append(events, right6, right4)
	e.Update(replay(events...))
	invalid, unresolved := 0, 0
	for _, i := range e.Status().Issues {
		switch i.Code {
		case "invalid_left_field":
			invalid++
		case "unresolved":
			unresolved++
		}
	}
	if calls != 12 || invalid != 2 || unresolved != 0 || len(p.Results()) != 5 || !e.Status().Ready {
		t.Fatalf("calls=%d status=%+v pairs=%+v", calls, e.Status(), p.Results())
	}
	for _, pair := range p.Results() {
		if !pair.Right.Prefix.Contains(pair.Left.Service.Address) {
			t.Fatalf("wrong address-family match: %+v", pair)
		}
	}
}

func TestContainsRepeatedAddressStillChargesEveryProbe(t *testing.T) {
	for _, maxWork := range []int{8, 9} {
		t.Run(strconv.Itoa(maxWork), func(t *testing.T) {
			e, p := timedEngine(t, routes.Limits{}, resolve.Limits{MaxWork: maxWork}, wasmTimeoutMs)
			a, b := vpn(t), vpn(t)
			b.Route.Peer = "192.0.2.5"
			// One right scan plus two left scans, each spending 1 for the
			// left path, 1 probe at the only indexed length, 1 matching
			// candidate and 1 supporting path copied into the pair: 9. The
			// second address is cached and still charged.
			results := e.Update(replay(a, b, underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1")))
			if maxWork == 9 {
				if len(results) != 0 || !e.Status().Ready || len(p.Results()) != 2 {
					t.Fatalf("exact budget failed: %+v %+v", results, e.Status())
				}
				return
			}
			if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || e.Status().Ready || len(p.Results()) != 0 {
				t.Fatalf("cached probes bypassed budget: %+v %+v", results, e.Status())
			}
			e.Update(nil)
			if e.Status().Ready {
				t.Fatal("ordinary evaluation recovered an incomplete view")
			}
			e.Update(replay(a))
			if !e.Status().Ready || len(p.Results()) != 0 {
				t.Fatal("fresh smaller replay did not recover")
			}
		})
	}
}

// A left address probes the right index only at the prefix lengths it holds
// for the address's family, and only once per evaluation however often the
// address recurs. Each visit is still charged, so the work is the same in
// any path order.
func TestContainsProbesIndexedLengthsOncePerAddress(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:2::7"), netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:2::7"), netip.MustParseAddr("192.0.2.1"),
	}
	rule := vpnRule()
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] { return resolve.Known(v.Service.Address) }}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
	leftProject, rightProject := rule.Left.Project, rule.Right.Project
	rule.Left.Project = func(entry routes.Entry) resolve.Value[vpnRoute] {
		x := leftProject(entry)
		x.Value.Service.Address = addresses[entry.Key.PathID]
		return x
	}
	rule.Right.Project = func(entry routes.Entry) resolve.Value[underlayRoute] {
		x := rightProject(entry)
		if entry.Key.PathID == 1 {
			x.Value.Prefix = netip.MustParsePrefix("192.0.2.0/24")
		}
		return x
	}
	var events []cplane.Event
	for i := range addresses {
		ev := vpn(t)
		ev.Route.PathID = uint32(i)
		events = append(events, ev)
	}
	right4 := underlay(t, "2001:db8:9::/64", "192.0.2.4", "2001:db8:ffff::3")
	right4.Route.PathID = 1
	events = append(events,
		underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1"),
		underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2"),
		right4)
	// Right: 3. Left, per pass over the three addresses: 2001:db8:1::7 spends
	// 1 + 2 lengths + 2 candidates, 2001:db8:2::7 1 + 2 + 1, 192.0.2.1
	// 1 + 1 + 1, and each pair 1 for its supporting path. Two passes:
	// 2 * 15 + 3 = 33.
	for _, maxWork := range []int{32, 33} {
		t.Run(strconv.Itoa(maxWork), func(t *testing.T) {
			v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec, CallTimeoutMs: wasmTimeoutMs,
				Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"vpnv4", "ipv6_unicast"}}}}, routes.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			e, err := resolve.NewEngine(v, resolve.Limits{MaxWork: maxWork})
			if err != nil {
				t.Fatal(err)
			}
			p, err := resolve.Register(e, rule)
			if err != nil {
				t.Fatal(err)
			}
			results := e.Update(replay(events...))
			if maxWork == 32 {
				if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || e.Status().Ready {
					t.Fatalf("results=%+v status=%+v, want the budget exceeded", results, e.Status())
				}
				return
			}
			if len(results) != 0 || !e.Status().Ready || len(p.Results()) != 6 || len(e.Status().Issues) != 0 {
				t.Fatalf("results=%+v status=%+v pairs=%+v", results, e.Status(), p.Results())
			}
			// Two IPv6 addresses at /48 and /32, one IPv4 address at /24.
			if got := resolve.ProbeLookups(p); got != 5 {
				t.Fatalf("index lookups = %d, want 5", got)
			}
			for _, pair := range p.Results() {
				a := pair.Left.Service.Address
				want := map[netip.Addr]int{addresses[0]: 48, addresses[1]: 32, addresses[2]: 24}[a]
				if pair.Right.Prefix.Bits() != want || !pair.Right.Prefix.Contains(a) {
					t.Fatalf("%s resolved to %s, want the longest containing prefix /%d", a, pair.Right.Prefix, want)
				}
			}
		})
	}
}

// A bucket is charged before the index is read, so an exhausted budget stops
// a left path before any lookup: none is made for Contains, and an Equal key
// that cannot be hashed is never used as one.
func TestExhaustedWorkStopsBeforeTheIndexLookup(t *testing.T) {
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] { return resolve.Known(v.Service.Address) }}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	leftAny := resolve.Field[vpnRoute, any]{Name: "left", Get: func(vpnRoute) resolve.Value[any] { return resolve.Known[any]([]byte("x")) }}
	rightAny := resolve.Field[underlayRoute, any]{Name: "right", Get: func(underlayRoute) resolve.Value[any] { return resolve.Known[any]("x") }}
	for name, match := range map[string]resolve.Condition[vpnRoute, underlayRoute]{
		"contains": resolve.Contains(resolve.Right(prefix), resolve.Left(sid)),
		"equal":    resolve.Equal(resolve.Left(leftAny), resolve.Right(rightAny)),
	} {
		t.Run(name, func(t *testing.T) {
			rule := vpnRule()
			rule.Match, rule.Rank = match, nil
			v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec,
				Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"vpnv4", "ipv6_unicast"}}}}, routes.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			// Right: 2 paths. Left: 1 for the path, then the first bucket.
			e, err := resolve.NewEngine(v, resolve.Limits{MaxWork: 3})
			if err != nil {
				t.Fatal(err)
			}
			p, err := resolve.Register(e, rule)
			if err != nil {
				t.Fatal(err)
			}
			results := e.Update(replay(vpn(t),
				underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1"),
				underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2")))
			if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || resolve.ProbeLookups(p) != 0 {
				t.Fatalf("results=%+v lookups=%d, want the budget exceeded before any lookup", results, resolve.ProbeLookups(p))
			}
		})
	}
}

// Copying a candidate's supporting paths into each pair is charged when the
// bound follows the host's call timeout, so many pairs that share one widely
// supported candidate cannot copy without bound in a WASM instance. Without a
// call timeout, in a native controller or from a host that does not send one,
// the copies are not charged, so what was accepted before is still accepted.
func TestPairsChargeTheSupportingPathsTheyCopy(t *testing.T) {
	const supporters, lefts = 64, 16
	var events []cplane.Event
	for i := 0; i < supporters; i++ {
		// Same prefix and next hop: one candidate with 64 supporting paths.
		events = append(events, underlay(t, "2001:db8::/32", fmt.Sprintf("192.0.2.%d", i+1), "2001:db8:ffff::1"))
	}
	for i := 0; i < lefts; i++ {
		ev := vpn(t)
		ev.Route.PathID = uint32(i)
		events = append(events, ev)
	}
	// Right: 64. Each left path: 1 for the path, 1 probe, 1 candidate and,
	// with a call timeout, 64 supporting paths: 64 + 16 * 67 = 1,136.
	// Without one: 64 + 16 * 3 = 112.
	for _, tc := range []struct {
		timeout  uint32
		maxWork  int
		complete bool
	}{
		{wasmTimeoutMs, 1135, false}, {wasmTimeoutMs, 1136, true},
		{0, 111, false}, {0, 112, true},
	} {
		t.Run(fmt.Sprintf("%dms/%d", tc.timeout, tc.maxWork), func(t *testing.T) {
			e, p := timedEngine(t, routes.Limits{}, resolve.Limits{MaxWork: tc.maxWork}, tc.timeout)
			results := e.Update(replay(events...))
			if !tc.complete {
				if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || e.Status().Ready {
					t.Fatalf("results=%+v status=%+v, want the work to exceed the budget", results, e.Status())
				}
				return
			}
			pairs := p.Results()
			if len(results) != 0 || len(pairs) != lefts || len(pairs[0].RightPaths) != supporters {
				t.Fatalf("results=%+v pairs=%d", results, len(pairs))
			}
		})
	}
}

func TestContainsLooksUpOnlyThePaidBuckets(t *testing.T) {
	// Right: 2 paths. Left: 1 for the path, 1 for the /48 bucket; its
	// candidate match exhausts a budget of 4.
	e, p := engine(t, routes.Limits{}, resolve.Limits{MaxWork: 4})
	results := e.Update(replay(vpn(t),
		underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1"),
		underlay(t, "2001:db8:1::/48", "192.0.2.3", "2001:db8:ffff::2")))
	if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete || resolve.ProbeLookups(p) != 1 {
		t.Fatalf("results=%+v lookups=%d, want the budget exceeded after one lookup", results, resolve.ProbeLookups(p))
	}
}

// The probe cache holds a bounded number of buckets, whatever the work bound
// allows. An address first met once it is full is looked up at every visit,
// with the same results and the same charges as a cached one.
func TestContainsProbeCacheIsBounded(t *testing.T) {
	a, b, c := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::3")
	addresses := []netip.Addr{a, a, b, b, c, c, a}
	rule := vpnRule()
	sid := resolve.Field[vpnRoute, netip.Addr]{Name: "dynamic_sid", Get: func(v vpnRoute) resolve.Value[netip.Addr] { return resolve.Known(v.Service.Address) }}
	prefix := resolve.Field[underlayRoute, netip.Prefix]{Name: "prefix", Get: func(v underlayRoute) resolve.Value[netip.Prefix] { return resolve.Known(v.Prefix) }}
	rule.Match = resolve.Contains(resolve.Right(prefix), resolve.Left(sid))
	leftProject := rule.Left.Project
	rule.Left.Project = func(entry routes.Entry) resolve.Value[vpnRoute] {
		x := leftProject(entry)
		x.Value.Service.Address = addresses[entry.Key.PathID]
		return x
	}
	var events []cplane.Event
	for i := range addresses {
		ev := vpn(t)
		ev.Route.PathID = uint32(i)
		events = append(events, ev)
	}
	events = append(events, underlay(t, "2001:db8::/32", "192.0.2.2", "2001:db8:ffff::1"))
	// One indexed length, so one bucket per address. Right 1, each left path
	// 1 + 1 probe + 1 candidate: 22 units, so 21 refuses the input.
	for _, tc := range []struct{ buckets, lookups int }{
		{1 << 16, 3}, // a, b and c once each
		{2, 4},       // a and b cached, c looked up at both of its visits
		{0, 7},       // nothing cached
	} {
		t.Run(fmt.Sprint(tc.buckets), func(t *testing.T) {
			defer resolve.SetProbeCacheBuckets(tc.buckets)()
			for _, work := range []int{21, 22} {
				v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec,
					Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"vpnv4", "ipv6_unicast"}}}}, routes.Limits{})
				if err != nil {
					t.Fatal(err)
				}
				e, err := resolve.NewEngine(v, resolve.Limits{MaxWork: work})
				if err != nil {
					t.Fatal(err)
				}
				p, err := resolve.Register(e, rule)
				if err != nil {
					t.Fatal(err)
				}
				results := e.Update(replay(events...))
				if work == 21 {
					if len(results) != 1 || results[0].Disposition != cplane.InputIncomplete {
						t.Fatalf("results=%+v, want 21 units to refuse the input", results)
					}
					continue
				}
				if len(results) != 0 || len(p.Results()) != len(addresses) || resolve.ProbeLookups(p) != tc.lookups || resolve.ProbeRetained(p) {
					t.Fatalf("results=%+v pairs=%d lookups=%d, want %d pairs and %d lookups", results, len(p.Results()), resolve.ProbeLookups(p), len(addresses), tc.lookups)
				}
			}
		})
	}
}

// An address of a family the right index holds no prefix of has no bucket to
// cache, so the probe does not keep it.
func TestProbeCachesNoAddressWithoutIndexedLengths(t *testing.T) {
	v6 := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	if start, cached := resolve.ProbeStart(v6, netip.MustParseAddr("192.0.2.1")); start != -1 || cached != 0 {
		t.Fatalf("IPv4 address with only IPv6 prefixes indexed: start %d, %d cached, want -1 and none", start, cached)
	}
	if start, cached := resolve.ProbeStart(v6, netip.MustParseAddr("2001:db8::1")); start != 0 || cached != 1 {
		t.Fatalf("IPv6 address: start %d, %d cached, want 0 and one", start, cached)
	}
}

// The pairs of one candidate share its supporting paths instead of each
// holding a copy, so the memory an evaluation keeps does not grow with pairs
// times supporting paths. Callers still get independent copies.
func TestPairsShareTheirCandidatesPaths(t *testing.T) {
	const supporters, lefts = 256, 256
	var events []cplane.Event
	for i := 0; i < supporters; i++ {
		events = append(events, underlay(t, "2001:db8::/32", fmt.Sprintf("192.0.%d.%d", 2+i/250, 1+i%250), "2001:db8:ffff::1"))
	}
	for i := 0; i < lefts; i++ {
		ev := vpn(t)
		ev.Route.PathID = uint32(i)
		events = append(events, ev)
	}
	e, p := engine(t, routes.Limits{}, resolve.Limits{})
	if results := e.Update(replay(events...)); len(results) != 0 {
		t.Fatalf("results=%+v", results)
	}
	// Evaluate again and count what the evaluation allocates. A copy per pair
	// would take lefts * supporters keys.
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	e.Update(nil)
	runtime.ReadMemStats(&after)
	copies := uint64(lefts*supporters) * uint64(unsafe.Sizeof(cplane.BGPPathKey{}))
	if got := after.TotalAlloc - before.TotalAlloc; got >= copies/4 {
		t.Fatalf("evaluation allocated %d bytes, want well under the %d of a copy per pair", got, copies)
	}
	results := p.Results()
	if len(results) != lefts || len(results[0].RightPaths) != supporters {
		t.Fatalf("pairs=%d", len(results))
	}
	results[0].RightPaths[0] = cplane.BGPPathKey{}
	results[0].RightPaths = append(results[0].RightPaths, cplane.BGPPathKey{})
	if again := p.Results(); again[0].RightPaths[0] == (cplane.BGPPathKey{}) || again[1].RightPaths[0] == (cplane.BGPPathKey{}) || len(again[0].RightPaths) != supporters {
		t.Fatal("a caller's copy changed the plan's results")
	}
}
