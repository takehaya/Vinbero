package srpce

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

func TestReplayAndPathIdentity(t *testing.T) {
	const features = cplane.FeatureBGPPath | cplane.FeatureInputContexts | cplane.FeatureLS
	config := func(root, family string) []byte {
		t.Helper()
		b, err := proto.Marshal(&v1.PluginInputConfig{
			Version: 1, Codec: cplane.BGPPathCodec, Payload: []byte(root), MaxPaths: 2,
			Contexts: []*v1.PluginInputContext{{Name: "area", Families: []string{family}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var lines []string
	log := func(_ cplane.LogLevel, msg string) { lines = append(lines, msg) }
	cfg := config("0a000001", "ls")
	if _, err := New(cfg, features&^cplane.FeatureLS, log); err == nil {
		t.Fatal("accepted old host")
	}
	for _, bad := range [][]byte{config("0a000001", "evpn"), config("0a", "ls"), config("10.0.0.1", "ls")} {
		if _, err := New(bad, features, log); err == nil {
			t.Fatal("accepted missing grant or invalid root")
		}
	}
	c, err := New(cfg, features, log)
	if err != nil {
		t.Fatal(err)
	}
	n := []byte{0, 1, 0, 21, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 8, 2, 3, 0, 4, 10, 0, 0, 1}
	ev := cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{
		Family: "ls", Peer: "192.0.2.1", BGPPath: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 16388, SAFI: 71, NLRI: n, RouteKey: n},
	}}
	other := ev
	other.Route.PathID = 1
	start := cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}
	end := cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}
	if r := c.Update([]cplane.Event{start, ev, other, ev}); len(r) != 0 || len(c.paths) != 2 {
		t.Fatalf("replace at limit: %v, paths=%d", r, len(c.paths))
	}
	c.Tick(0)
	if len(lines) != 0 {
		t.Fatal("reported a partial replay")
	}
	c.Update([]cplane.Event{end})
	c.Tick(0)
	if len(lines) != 1 || !strings.Contains(lines[0], "nodes=1 links=0") {
		t.Fatal(lines)
	}
	third := ev
	third.Route.Peer = "192.0.2.2"
	if r := c.Update([]cplane.Event{third}); len(r) != 1 || r[0].Disposition != cplane.Quarantine {
		t.Fatal("exceeded limit")
	}
	ev.Route.Withdraw = true
	c.Update([]cplane.Event{ev})
	if len(c.paths) != 1 {
		t.Fatal("withdrew another path")
	}
	other.Route.BGPPath.EncodingError = "invalid"
	if r := c.Update([]cplane.Event{other}); len(r) != 1 || r[0].Disposition != cplane.Quarantine || len(c.paths) != 0 {
		t.Fatal("stale path after bad replacement")
	}
}

func TestShortest(t *testing.T) {
	a, b, c, d, e := &vertex{router: "a"}, &vertex{router: "b"}, &vertex{router: "c"}, &vertex{router: "d"}, &vertex{router: "e"}
	a.edges = []edge{{to: c, cost: 1}, {to: b, cost: 8}, {to: b, cost: 1}, {to: d, cost: 9}}
	b.edges = []edge{{to: c, cost: 0}, {to: d, cost: 2}}
	c.edges = []edge{{to: b, cost: 0}, {to: d, cost: 2}}
	e.edges = []edge{{to: a, cost: 1}}
	shortest([]*vertex{a, b, c, d, e}, a, nil)
	if b.cost != 1 || c.cost != 1 || d.cost != 3 || d.parent != b || e.parent != nil {
		t.Fatalf("parallel links, tie, zero-cost cycle or reverse link: b=%+v c=%+v d=%+v e=%+v", b, c, d, e)
	}
}

func TestTopologyAndDomain(t *testing.T) {
	a := gobgppath.LSNode{Descriptor: "a", IGPRouterID: "a"}
	b := gobgppath.LSNode{Descriptor: "b", IGPRouterID: "b"}
	metric := uint32(0)
	attr := gobgppath.LSAttributes{IGPMetric: &metric}
	paths := map[cplane.BGPPathKey]*gobgppath.LSPath{
		{Destination: "a"}:   {Type: 1, Local: a},
		{Destination: "b"}:   {Type: 1, Local: b},
		{Destination: "ab"}:  {Type: 2, Local: a, Remote: b, Attributes: attr, Topologies: []uint16{1, 0}},
		{Destination: "ba"}:  {Type: 2, Local: b, Remote: a, Attributes: attr, Topologies: []uint16{1}},
		{Destination: "ba2"}: {Type: 2, Local: b, Remote: a, Attributes: attr, Identifier: 1},
		{Destination: "ba3"}: {Type: 2, Local: b, Remote: a, Attributes: attr, ProtocolID: 1},
	}
	nodes, links, _ := graph(paths, false)
	if len(nodes) != 2 || links != 1 || len(nodes[0].edges) != 1 || nodes[0].edges[0].cost != 0 {
		t.Fatalf("nodes=%v links=%d", nodes, links)
	}
}
