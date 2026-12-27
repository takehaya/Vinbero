package srpce

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

type policyHost struct {
	calls  int
	status cplane.Status
}

func (*policyHost) Features() uint64                 { return cplane.FeatureSRPolicy }
func (*policyHost) Begin(cplane.Kind) uint64         { return 1 }
func (*policyHost) Put(uint64, []byte) cplane.Status { return cplane.StatusOK }
func (h *policyHost) Commit(uint64) cplane.Status    { h.calls++; return h.status }
func (*policyHost) Abort(uint64)                     {}

func TestPolicyConfig(t *testing.T) {
	const item = `{"color":100,"endpoint":"2001:db8::7","metric":"igp","exclude":["3","31"],"preference":90}`
	const raw = `{"root":"0a000001","intents":[` + item + `]}`
	grants := cplane.Grants{Capabilities: []string{"sr_policy"}, SRPolicyColors: []string{"99-101"}, SRPolicyEndpoints: []string{"2001:db8::/64"}, SRPolicyMaxPreference: 100}
	c := Controller{client: &cplane.Client{}}
	for _, tc := range [][2]string{
		{"igp", "cost"}, {"100", "0"}, {"100", "102"}, {"90", "101"}, {"90", "0"}, {"2001:db8::7", "192.0.2.1"}, {"2001:db8::7", "fd00::1"},
		{"31", "32"}, {"31", "-1"}, {"root", "extra"}, {"exclude", "foo"}, {item, item + "," + item}, {raw, raw + "{}"},
	} {
		if _, err := c.configure(strings.Replace(raw, tc[0], tc[1], 1), cplane.FeatureSRPolicy, grants); err == nil {
			t.Errorf("accepted %v", tc)
		}
	}
	if _, err := c.configure(raw, cplane.FeatureSRPolicy, cplane.Grants{}); err == nil {
		t.Fatal("missing grant")
	}
	if _, err := c.configure(raw, 0, grants); err == nil {
		t.Fatal("missing feature")
	}
	root, err := c.configure(raw, cplane.FeatureSRPolicy, grants)
	if err != nil || root != "0a000001" || c.intents[0].mask != 0x80000008 {
		t.Fatalf("%s %v %v", root, c.intents, err)
	}
}

func TestPolicyReplayAndRetry(t *testing.T) {
	h := &policyHost{status: cplane.StatusDenied}
	var logs []string
	c := Controller{client: &cplane.Client{Host: h}, intents: []intent{{Metric: "igp"}}, log: func(_ cplane.LogLevel, s string) { logs = append(logs, s) }}
	start := cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}
	end := cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}
	check := func(n int) {
		t.Helper()
		if h.calls != n {
			t.Fatalf("commits %d want %d", h.calls, n)
		}
	}
	c.Update([]cplane.Event{start, end})
	check(1)
	h.status = cplane.StatusWaiting
	c.Tick(0)
	check(2)
	c.dirty = true
	h.status = cplane.StatusOK
	c.Tick(0)
	check(3)
	c.dirty = true
	c.Tick(0)
	check(3)
	c.Update([]cplane.Event{start})
	c.Tick(0)
	check(3)
	c.Update([]cplane.Event{end})
	check(4)
	if len(logs) != 1 {
		t.Fatal(logs)
	}
}

func routers(n int) []*vertex {
	nodes := make([]*vertex, n)
	for i := range nodes {
		nodes[i] = &vertex{router: fmt.Sprint(i), sid: netip.MustParseAddr(fmt.Sprintf("fd00::%x", i+1))}
	}
	return nodes
}

func connect(a, b *vertex, igp, te, group uint32, adj string) {
	attr := &gobgppath.LSAttributes{AdminGroup: group}
	if te != 0 {
		attr.TEMetric = &te
	}
	e := edge{to: b, cost: uint64(igp), attr: attr, key: fmt.Sprint(len(a.edges))}
	if adj != "" {
		e.adj = netip.MustParseAddr(adj)
	}
	a.edges = append(a.edges, e)
}

func TestPolicyPaths(t *testing.T) {
	for _, tc := range []struct {
		name, metric string
		mask         uint32
		want         string
	}{
		{"direct", "igp", 0, "fd00::3"},
		{"exclude", "igp", 8, "fd00::2 fd00::3"},
		{"te", "te", 0, "fd00::2 fd00::3"},
		{"missing TE", "te", 0, ""},
		{"ECMP", "igp", 8, "fd00::2 fd00::3"},
		{"parallel", "igp", 8, "fd01::1 fd00::3"},
		{"parallel without adjacency", "igp", 8, ""},
		{"unreachable", "igp", 8, ""},
		{"missing SID", "te", 0, ""},
		{"zero TE", "te", 0, "fd00::3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := routers(3)
			a, b, d := nodes[0], nodes[1], nodes[2]
			connect(a, b, 1, 1, 0, "")
			connect(b, d, 1, 1, 0, "")
			connect(a, d, 1, 5, 8, "")
			switch tc.name {
			case "missing TE":
				a.edges[1].attr.TEMetric = nil
				b.edges[0].attr.TEMetric = nil
			case "zero TE":
				a.edges[1].attr.TEMetric = new(uint32)
			case "ECMP":
				a.edges[1].cost = 2
			case "parallel", "parallel without adjacency":
				connect(a, b, 1, 1, 8, "fd01::2")
				if tc.name == "parallel" {
					a.edges[0].adj = netip.MustParseAddr("fd01::1")
				}
			case "unreachable":
				b.edges = nil
			case "missing SID":
				b.sid = netip.Addr{}
			}
			i := intent{Metric: tc.metric, mask: tc.mask}
			got, reason := i.compute(nodes, a, d)
			if strings.Join(got, " ") != tc.want {
				t.Fatalf("%v (%s), want %s", got, reason, tc.want)
			}
		})
	}
}

func TestSegmentLimit(t *testing.T) {
	nodes := routers(11)
	for j := range 10 {
		connect(nodes[j], nodes[j+1], 1, 1, 0, fmt.Sprintf("fd01::%x", j+1))
		connect(nodes[j], nodes[j+1], 1, 1, 0, "")
	}
	i := intent{Metric: "igp"}
	if list, _ := i.compute(nodes, nodes[0], nodes[9]); len(list) != 9 {
		t.Fatal(list)
	}
	if list, why := i.compute(nodes, nodes[0], nodes[10]); list != nil || !strings.Contains(why, "nine") {
		t.Fatal(list, why)
	}
}

func TestPolicyAreaAndPrefix(t *testing.T) {
	a := gobgppath.LSNode{IGPRouterID: "1", Descriptor: "area0:1"}
	b := gobgppath.LSNode{IGPRouterID: "2", Descriptor: "area0:2"}
	other := gobgppath.LSNode{IGPRouterID: "2", Descriptor: "area1:2"}
	ip := netip.MustParseAddr("2001:db8::7")
	sid := netip.MustParseAddr("fd00::2")
	attr := gobgppath.LSAttributes{IGPMetric: new(uint32), End: &gobgppath.LSEndpoint{Behavior: 1}}
	paths := map[cplane.BGPPathKey]*gobgppath.LSPath{
		{Destination: "1"}: {Type: 1, Local: a}, {Destination: "2"}: {Type: 1, Local: b}, {Destination: "other"}: {Type: 1, Local: other},
		{Destination: "12"}:               {Type: 2, Local: a, Remote: b, Attributes: attr},
		{Destination: "12", Peer: "copy"}: {Type: 2, Local: a, Remote: b, Attributes: attr},
		{Destination: "aggregate"}:        {Type: 4, Local: other, Prefix: netip.MustParsePrefix("2001:db8::/64")},
		{Destination: "specific"}:         {Type: 4, Local: b, Prefix: netip.PrefixFrom(ip, 128)},
		{Destination: "sid"}:              {Type: 6, Local: b, SID: sid, Attributes: attr},
	}
	for _, p := range []struct {
		behavior  uint16
		algorithm uint8
		ok        bool
	}{{1, 0, true}, {31, 0, true}, {1, 128, false}, {5, 0, false}, {0, 0, false}} {
		attr.End.Behavior, attr.End.Algorithm = p.behavior, p.algorithm
		nodes, links, d := graph(paths, true)
		if links != 1 || d.lookup(ip).sid.IsValid() != p.ok || d.lookup(ip.Next()).sid.IsValid() || len(nodes) != 3 {
			t.Fatalf("%+v: %v", p, d)
		}
	}
	if got := choose(netip.Addr{}, sid, gobgppath.LSEndpoint{Behavior: 5}, bgp.ENDX); got != sid {
		t.Fatal(got)
	}
}

// Enumerate simple paths. Check only loop-free forwarding choices.
// A nil intent asks for all ordinary IGP forwarding choices.
func referencePaths(root, dst *vertex, want *intent) [][]*edge {
	best := ^uint64(0)
	var paths [][]*edge
	seen := map[*vertex]bool{}
	var visit func(*vertex, uint64, []*edge)
	visit = func(v *vertex, cost uint64, path []*edge) {
		if cost > best || seen[v] {
			return
		}
		if v == dst {
			if cost < best {
				paths = nil
				best = cost
			}
			paths = append(paths, slices.Clone(path))
			return
		}
		seen[v] = true
		for j := range v.edges {
			e := &v.edges[j]
			weight := e.cost
			if want != nil {
				if e.attr.AdminGroup&want.mask != 0 {
					continue
				}
				if want.Metric == "te" {
					if e.attr.TEMetric == nil {
						continue
					}
					weight = uint64(*e.attr.TEMetric)
				}
			}
			visit(e.to, cost+weight, append(path, e))
		}
		seen[v] = false
	}
	visit(root, 0, nil)
	return paths
}

func referenceSegments(root *vertex, path []*edge) []string {
	var list []string
	for len(path) > 0 {
		span, sid := 1, path[0].adj
		for j := len(path); j > 0; j-- {
			dst := path[j-1].to
			choices := referencePaths(root, dst, nil)
			if dst.sid.IsValid() && len(choices) == 1 && slices.Equal(choices[0], path[:j]) {
				span, sid = j, dst.sid
				break
			}
		}
		if !sid.IsValid() {
			return nil
		}
		list = append(list, sid.String())
		root, path = path[span-1].to, path[span:]
	}
	return list
}

func TestRandomForwarding(t *testing.T) {
	r := rand.New(rand.NewPCG(1234, 5678))
	for round := range 300 {
		n := r.IntN(5) + 2
		nodes := routers(n)
		for j := range n * 3 {
			a, b := nodes[r.IntN(n)], nodes[r.IntN(n)]
			if a == b {
				continue
			}
			adj := ""
			if r.IntN(3) != 0 {
				adj = fmt.Sprintf("fd01::%x", j+1)
			}
			connect(a, b, r.Uint32N(5), r.Uint32N(5), r.Uint32N(4), adj)
		}
		want := intent{Metric: []string{"igp", "te"}[round%2], mask: r.Uint32N(3)}
		root, dst := nodes[0], nodes[n-1]
		choices := referencePaths(root, dst, &want)
		shortest(nodes, root, &want)
		var path []*edge
		for v := dst; v.via != nil; v = v.parent {
			path = append(path, v.via)
		}
		slices.Reverse(path)
		if len(choices) == 0 && len(path) != 0 || len(choices) != 0 && !slices.ContainsFunc(choices, func(p []*edge) bool { return slices.Equal(path, p) }) {
			t.Fatalf("round %d: path %v, shortest choices %v", round, path, choices)
		}
		expected := referenceSegments(root, path)
		got, reason := want.compute(nodes, root, dst)
		if !slices.Equal(got, expected) {
			t.Fatalf("round %d: %v (%s), want %v", round, got, reason, expected)
		}
	}
}

func TestSharedSIDs(t *testing.T) {
	a := gobgppath.LSNode{IGPRouterID: "1", Descriptor: "a"}
	b := gobgppath.LSNode{IGPRouterID: "2", Descriptor: "b"}
	shared, unique := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	metric := uint32(1)
	end := gobgppath.LSAttributes{End: &gobgppath.LSEndpoint{Behavior: 1}}
	paths := map[cplane.BGPPathKey]*gobgppath.LSPath{
		{Destination: "a"}: {Type: 1, Local: a}, {Destination: "b"}: {Type: 1, Local: b},
		{Destination: "ab"}:    {Type: 2, Local: a, Remote: b, Attributes: gobgppath.LSAttributes{IGPMetric: &metric}},
		{Destination: "sid-a"}: {Type: 6, Local: a, SID: shared, Attributes: end},
		{Destination: "sid-b"}: {Type: 6, Local: b, SID: shared, Attributes: end},
	}
	check := func(want ...string) {
		t.Helper()
		nodes, _, _ := graph(paths, true)
		i := intent{Metric: "igp", mask: 8}
		got, _ := i.compute(nodes, nodes[0], nodes[1])
		if !slices.Equal(got, want) {
			t.Errorf("got %v want %v", got, want)
		}
	}
	check()
	otherSID := paths[cplane.BGPPathKey{Destination: "sid-a"}]
	otherSID.Attributes.End = &gobgppath.LSEndpoint{Behavior: 1, Algorithm: 128}
	check()
	otherSID.Attributes.End = nil
	check()
	paths[cplane.BGPPathKey{Destination: "unique-b"}] = &gobgppath.LSPath{Type: 6, Local: b, SID: unique, Attributes: end}
	check(unique.String())
	adj := gobgppath.LSEndX{LSEndpoint: gobgppath.LSEndpoint{Behavior: 5}, SID: netip.MustParseAddr("fd01::1")}
	link := paths[cplane.BGPPathKey{Destination: "ab"}]
	link.Attributes.EndX = []gobgppath.LSEndX{adj}
	other := *link
	other.Attributes.AdminGroup = 8
	paths[cplane.BGPPathKey{Destination: "parallel"}] = &other
	check()
	adj.SID = netip.MustParseAddr("fd01::2")
	adj.Flags = 0x40
	link.Attributes.EndX = append(link.Attributes.EndX, adj)
	check()
	link.Attributes.EndX[1].Flags = 0
	check(adj.SID.String())
	// A link's own End.X can also appear in an SRv6 SID NLRI.
	also := &gobgppath.LSPath{Type: 6, Local: a, SID: adj.SID, Attributes: gobgppath.LSAttributes{End: &adj.LSEndpoint}}
	also.Attributes.End.Flags = 0
	paths[cplane.BGPPathKey{Destination: "also"}] = also
	check(adj.SID.String())
	link.Attributes.EndX[1].Flags = 0x80
	check(adj.SID.String())
	also.Local = b
	check()
}

func TestZeroCostReturn(t *testing.T) {
	nodes := routers(3)
	a, b, c := nodes[0], nodes[1], nodes[2]
	connect(a, b, 1, 1, 0, "")
	connect(b, c, 0, 1, 0, "")
	connect(c, b, 0, 1, 0, "")
	i := intent{Metric: "igp"}
	if got, _ := i.compute(nodes, a, b); !slices.Equal(got, []string{b.sid.String()}) {
		t.Fatalf("return link is not a second path: %v", got)
	}
}

func TestWeightedPolicyMetrics(t *testing.T) {
	nodes := routers(3)
	a, b, d := nodes[0], nodes[1], nodes[2]
	connect(a, b, 1, 1, 0, "")
	connect(b, d, 1, 1, 0, "")
	connect(a, d, 1, 5, 8, "")
	c := Controller{log: func(cplane.LogLevel, string) {}, intents: []intent{{Metric: "igp", Weights: []uint32{1, 3}, Endpoint: d.sid}}}
	c.compute(nodes, a, destinations{netip.PrefixFrom(d.sid, 128): d})
	if len(c.wanted) != 1 || len(c.wanted[0].Lists) != 2 {
		t.Fatal(c.wanted)
	}
	ls := c.wanted[0].Lists
	if ls[0].Weight != 1 || ls[1].Weight != 3 || len(ls[0].Segments) != 1 || len(ls[1].Segments) != 2 {
		t.Fatal(ls)
	}
}
