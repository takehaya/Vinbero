// Package srpce implements the read-only BGP-LS shortest-path example.
package srpce

import (
	"cmp"
	"container/heap"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// Controller retains one record per received path. Only the host's
// serialized event and tick callbacks touch it.
type Controller struct {
	root         string
	log          func(cplane.LogLevel, string)
	paths        map[cplane.BGPPathKey]*gobgppath.LSPath
	limit        int
	ready, dirty bool
}

// New expects an input envelope whose payload is the hex IGP Router-ID.
func New(config []byte, features uint64, log func(cplane.LogLevel, string)) (*Controller, error) {
	if features&cplane.FeatureLS == 0 {
		return nil, fmt.Errorf("srpce: host lacks BGP-LS input")
	}
	in, err := cplane.DecodeInputConfig(config, features)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(in.Contexts, func(c cplane.InputContext) bool { return slices.Contains(c.Families, "ls") }) {
		return nil, fmt.Errorf("srpce: grant ls in an input context")
	}
	id, err := hex.DecodeString(strings.TrimSpace(string(in.Payload)))
	if err != nil || !slices.Contains([]int{4, 6, 7, 8}, len(id)) {
		return nil, fmt.Errorf("srpce: expected the root IGP Router-ID in hex")
	}
	if log == nil {
		log = func(cplane.LogLevel, string) {}
	}
	limit := int(in.MaxPaths)
	if limit == 0 {
		limit = 4096
	}
	return &Controller{root: string(id), log: log, limit: limit, paths: make(map[cplane.BGPPathKey]*gobgppath.LSPath)}, nil
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	var results []cplane.EventResult
	for _, ev := range events {
		switch ev.Kind {
		case cplane.EventStartOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				clear(c.paths)
				c.ready = false
			}
		case cplane.EventEndOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				c.ready, c.dirty = true, true
				c.Tick(0)
			}
		case cplane.EventRoute:
			if ev.Route.Family != "ls" {
				continue
			}
			if err := c.replace(ev.Route); err != nil {
				results = append(results, cplane.EventResult{Sequence: ev.Sequence, Disposition: cplane.Quarantine, Reason: err.Error()})
			}
		}
	}
	return results
}

func (c *Controller) replace(r cplane.Route) error {
	key, ok := r.BGPKey()
	if !ok {
		return gobgppath.ErrMalformed
	}
	// Even an unusable update replaces the previous edge.
	delete(c.paths, key)
	c.dirty = true
	if r.Withdraw {
		return nil
	}
	l, err := gobgppath.DecodeLS(r)
	if err != nil {
		return err
	}
	if len(c.paths) >= c.limit {
		return fmt.Errorf("srpce: max_paths exceeded")
	}
	c.paths[key] = l
	return nil
}

// Tick coalesces live changes. A replay produces exactly one tree at its end.
func (c *Controller) Tick(_ int64) {
	if !c.ready || !c.dirty {
		return
	}
	c.dirty = false
	nodes, links := graph(c.paths)
	var root *vertex
	for _, n := range nodes {
		if n.router != c.root {
			continue
		}
		if root != nil {
			c.log(cplane.LogInfo, fmt.Sprintf("srpce root=%x ambiguous", c.root))
			return
		}
		root = n
	}
	if root == nil {
		c.log(cplane.LogInfo, fmt.Sprintf("srpce nodes=%d links=%d root=%x absent", len(nodes), links, c.root))
		return
	}
	shortest(root)
	c.report(nodes, links)
}

// A descriptor is unique within a protocol and routing domain. In particular,
// two nodes with the same OSPF router ID can belong to different areas.
type nodeKey struct {
	protocol   uint8
	identifier uint64
	descriptor string
}
type vertex struct {
	key    nodeKey
	router string
	edges  []edge
	parent *vertex
	cost   uint64
}
type edge struct {
	to   *vertex
	cost uint64
}

func graph(paths map[cplane.BGPPathKey]*gobgppath.LSPath) ([]*vertex, int) {
	byKey := map[nodeKey]*vertex{}
	for _, p := range paths {
		if p.Type != bgp.LS_NLRI_TYPE_NODE || p.Local.IGPRouterID == "" {
			continue
		}
		k := nodeKey{p.ProtocolID, p.Identifier, p.Local.Descriptor}
		byKey[k] = &vertex{key: k, router: p.Local.IGPRouterID}
	}
	links := 0
	for _, p := range paths {
		if p.Type != bgp.LS_NLRI_TYPE_LINK || p.Attributes.IGPMetric == nil {
			continue
		}
		if len(p.Topologies) > 0 && !slices.Contains(p.Topologies, 0) {
			continue
		}
		a := byKey[nodeKey{p.ProtocolID, p.Identifier, p.Local.Descriptor}]
		b := byKey[nodeKey{p.ProtocolID, p.Identifier, p.Remote.Descriptor}]
		if a != nil && b != nil {
			a.edges = append(a.edges, edge{b, uint64(*p.Attributes.IGPMetric)})
			links++
		}
	}
	nodes := make([]*vertex, 0, len(byKey))
	for _, n := range byKey {
		nodes = append(nodes, n)
	}
	slices.SortFunc(nodes, compare)
	return nodes, links
}

func compare(a, b *vertex) int {
	return cmp.Or(cmp.Compare(a.router, b.router), cmp.Compare(a.key.protocol, b.key.protocol), cmp.Compare(a.key.identifier, b.key.identifier), cmp.Compare(a.key.descriptor, b.key.descriptor))
}

// Dijkstra with immutable queue entries. A cheaper path leaves a stale
// entry which is ignored when popped. Equal costs settle in node order.
func shortest(root *vertex) {
	root.parent = root
	q := queue{{root, 0}}
	for len(q) > 0 {
		best := heap.Pop(&q).(edge)
		u := best.to
		if best.cost != u.cost {
			continue
		}
		for _, e := range u.edges {
			v, d := e.to, u.cost+e.cost
			if v.parent != nil && d >= v.cost {
				continue
			}
			v.parent, v.cost = u, d
			heap.Push(&q, edge{v, d})
		}
	}
}

type queue []edge

func (q queue) Len() int { return len(q) }
func (q queue) Less(i, j int) bool {
	if q[i].cost != q[j].cost {
		return q[i].cost < q[j].cost
	}
	return compare(q[i].to, q[j].to) < 0
}
func (q queue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *queue) Push(x any)   { *q = append(*q, x.(edge)) }
func (q *queue) Pop() any {
	last := len(*q) - 1
	x := (*q)[last]
	*q = (*q)[:last]
	return x
}

// Print the predecessor tree in bounded lines. Printing the entire path
// for each destination would take quadratic space on a chain.
func (c *Controller) report(nodes []*vertex, links int) {
	var line strings.Builder
	fmt.Fprintf(&line, "srpce nodes=%d links=%d root=%x", len(nodes), links, c.root)
	flush := func() {
		if line.Len() > 4000 {
			c.log(cplane.LogInfo, line.String())
			line.Reset()
			line.WriteString("srpce")
		}
	}
	for _, v := range nodes {
		flush()
		if v.parent == nil {
			fmt.Fprintf(&line, " %x=unreachable", v.router)
			continue
		}
		fmt.Fprintf(&line, " %x=%d via=%x", v.router, v.cost, v.parent.router)
	}
	for _, u := range nodes {
		slices.SortFunc(u.edges, func(a, b edge) int {
			return cmp.Or(compare(a.to, b.to), cmp.Compare(a.cost, b.cost))
		})
		for _, e := range u.edges {
			flush()
			fmt.Fprintf(&line, " %x->%x=%d", u.router, e.to.router, e.cost)
		}
	}
	c.log(cplane.LogInfo, line.String())
}
