// Package srpce implements the BGP-LS shortest-path and SR Policy example.
package srpce

import (
	"cmp"
	"container/heap"
	"encoding/hex"
	"fmt"
	"net/netip"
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

	client           *cplane.Client
	intents          []intent
	wanted, accepted []cplane.SRPolicyCandidate
	pending, force   bool
}

// New expects an input envelope whose payload is the hex IGP Router-ID.
func New(config []byte, features uint64, log func(cplane.LogLevel, string)) (*Controller, error) {
	return NewWithClient(config, features, log, cplane.Grants{}, nil)
}

// NewWithClient also accepts JSON intents when the host grants SR Policy writes.
func NewWithClient(config []byte, features uint64, log func(cplane.LogLevel, string), grants cplane.Grants, client *cplane.Client) (*Controller, error) {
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
	c := &Controller{client: client, paths: make(map[cplane.BGPPathKey]*gobgppath.LSPath)}
	raw, err := c.configure(strings.TrimSpace(string(in.Payload)), features, grants)
	if err != nil {
		return nil, err
	}
	id, err := hex.DecodeString(raw)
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
	c.root, c.log, c.limit = string(id), log, limit
	return c, nil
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
				c.ready, c.dirty, c.force = true, true, true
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
	if !c.ready {
		return
	}
	if c.dirty {
		c.rebuild()
	}
	if c.pending {
		err := c.client.ApplySRPolicies(c.wanted)
		if cplane.Accepted(err) {
			c.accepted = c.wanted
			c.force, c.pending = err != nil, err != nil
		}
	}
}

func (c *Controller) rebuild() {
	c.dirty = false
	nodes, links, d := graph(c.paths, c.intents != nil)
	var root *vertex
	for _, n := range nodes {
		if n.router != c.root {
			continue
		}
		if root != nil {
			if c.intents != nil {
				c.compute(nodes, nil, d)
			} else {
				c.log(cplane.LogInfo, fmt.Sprintf("srpce root=%x ambiguous", c.root))
			}
			return
		}
		root = n
	}
	if c.intents != nil {
		c.compute(nodes, root, d)
		return
	}
	if root == nil {
		c.log(cplane.LogInfo, fmt.Sprintf("srpce nodes=%d links=%d root=%x absent", len(nodes), links, c.root))
		return
	}
	shortest(nodes, root, nil)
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
	key      nodeKey
	router   string
	edges    []edge
	sid      netip.Addr
	via      *edge
	seen     *bool
	ordinary *intent
	index    int
	parent   *vertex
	cost     uint64
}
type edge struct {
	to   *vertex
	cost uint64
	attr *gobgppath.LSAttributes
	adj  netip.Addr
	key  string
}

func graph(paths map[cplane.BGPPathKey]*gobgppath.LSPath, policies bool) ([]*vertex, int, destinations) {
	byKey := map[nodeKey]*vertex{}
	for _, p := range paths {
		if p.Type != bgp.LS_NLRI_TYPE_NODE || p.Local.IGPRouterID == "" {
			continue
		}
		k := nodeKey{p.ProtocolID, p.Identifier, p.Local.Descriptor}
		byKey[k] = &vertex{key: k, router: p.Local.IGPRouterID}
	}
	links := 0
	d := destinations{}
	var owners map[netip.Addr]*gobgppath.LSPath
	if policies {
		paths = uniquePaths(paths)
		owners = sidOwners(paths)
	}
	for key, p := range paths {
		if len(p.Topologies) > 0 && !slices.Contains(p.Topologies, 0) {
			continue
		}
		a := byKey[nodeKey{p.ProtocolID, p.Identifier, p.Local.Descriptor}]
		if p.Type == bgp.LS_NLRI_TYPE_PREFIX_IPV6 {
			if prev, ok := d[p.Prefix]; ok && prev != a {
				a = nil
			}
			d[p.Prefix] = a
			continue
		}
		if a == nil {
			continue
		}
		if p.Type == bgp.LS_NLRI_TYPE_SRV6_SID && p.Attributes.End != nil && owners[p.SID] == p {
			a.sid = choose(a.sid, p.SID, *p.Attributes.End, bgp.END)
		}
		b := byKey[nodeKey{p.ProtocolID, p.Identifier, p.Remote.Descriptor}]
		if p.Type == bgp.LS_NLRI_TYPE_LINK && b != nil && a.link(b, p, key.Destination, policies, owners) {
			links++
		}
	}
	nodes := make([]*vertex, 0, len(byKey))
	for _, n := range byKey {
		nodes = append(nodes, n)
	}
	slices.SortFunc(nodes, compare)
	return nodes, links, d
}

// Copies of the same NLRI from two peers are not parallel links.
func uniquePaths(paths map[cplane.BGPPathKey]*gobgppath.LSPath) map[cplane.BGPPathKey]*gobgppath.LSPath {
	out := make(map[cplane.BGPPathKey]*gobgppath.LSPath, len(paths))
	for k, p := range paths {
		id := cplane.BGPPathKey{Destination: k.Destination}
		old := out[id]
		if old == nil || cmp.Or(cmp.Compare(k.Peer, old.Key.Peer), cmp.Compare(k.PathID, old.Key.PathID)) < 0 {
			out[id] = p
		}
	}
	return out
}

// Resolve ownership before choosing the lowest usable SID. Even a link
// excluded from the desired path can share an adjacency SID with it.
func sidOwners(paths map[cplane.BGPPathKey]*gobgppath.LSPath) map[netip.Addr]*gobgppath.LSPath {
	owners := map[netip.Addr]*gobgppath.LSPath{}
	claim := func(sid netip.Addr, p *gobgppath.LSPath, x gobgppath.LSEndX) {
		if prev, ok := owners[sid]; ok && prev != p && !sameAdjacency(prev, p, x) {
			p = nil
		}
		owners[sid] = p
	}
	// The packet carries only the address. Even an unusable behavior
	// or a different algorithm at a second node makes it ambiguous.
	for _, p := range paths {
		if p.Type == bgp.LS_NLRI_TYPE_SRV6_SID {
			claim(p.SID, p, gobgppath.LSEndX{})
		}
	}
	for _, p := range paths {
		if p.Type != bgp.LS_NLRI_TYPE_LINK {
			continue
		}
		for _, x := range p.Attributes.EndX {
			claim(x.SID, p, x)
		}
	}
	return owners
}

// An End.X can appear in both the node's SID NLRI and its Link attribute.
func sameAdjacency(sid, link *gobgppath.LSPath, x gobgppath.LSEndX) bool {
	return link.Type == bgp.LS_NLRI_TYPE_LINK && sid != nil && sid.Type == bgp.LS_NLRI_TYPE_SRV6_SID &&
		sid.ProtocolID == link.ProtocolID && sid.Identifier == link.Identifier &&
		sid.Local.Descriptor == link.Local.Descriptor && sid.Attributes.End != nil &&
		sid.Attributes.End.Behavior == x.Behavior && sid.Attributes.End.Algorithm == x.Algorithm
}

const noMetric = ^uint64(0)

func (a *vertex) link(b *vertex, p *gobgppath.LSPath, key string, policies bool, owners map[netip.Addr]*gobgppath.LSPath) bool {
	e := edge{to: b, cost: noMetric, attr: &p.Attributes, key: key}
	if e.attr.IGPMetric != nil {
		e.cost = uint64(*e.attr.IGPMetric)
	} else if !policies || e.attr.TEMetric == nil {
		return false
	}
	for _, x := range e.attr.EndX {
		// The S flag denotes a set of adjacencies (RFC 9352 section 8.1).
		if x.Flags&0x40 == 0 && owners[x.SID] == p {
			e.adj = choose(e.adj, x.SID, x.LSEndpoint, bgp.ENDX)
		}
	}
	a.edges = append(a.edges, e)
	return true
}

func compare(a, b *vertex) int {
	return cmp.Or(cmp.Compare(a.router, b.router), cmp.Compare(a.key.protocol, b.key.protocol), cmp.Compare(a.key.identifier, b.key.identifier), cmp.Compare(a.key.descriptor, b.key.descriptor))
}

// Keep one queue entry per unsettled vertex. A cheaper route moves it
// up the heap without allocating another entry in the WASM guest.
// Return whether all reachable edges had their ordinary IGP costs.
func shortest(nodes []*vertex, root *vertex, want *intent) bool {
	if prev := root.ordinary; prev != nil && want != nil && prev.mask == want.mask && prev.Metric == want.Metric {
		return true
	}
	ordinary := true
	for _, v := range nodes {
		v.parent, v.via, v.ordinary, v.cost = nil, nil, nil, noMetric
	}
	root.parent, root.cost = root, 0
	q := queue{root}
	for len(q) > 0 {
		u := heap.Pop(&q).(*vertex)
		for j := range u.edges {
			e := &u.edges[j]
			cost := e.metric(want)
			ordinary = ordinary && cost == e.cost
			if cost == noMetric {
				continue
			}
			v, d := e.to, u.cost+cost
			if d == v.cost && v.parent == u && v.via != nil && e.key < v.via.key {
				v.via = e
			}
			if d >= v.cost {
				continue
			}
			fresh := v.parent == nil
			v.parent, v.via, v.cost = u, e, d
			if fresh {
				heap.Push(&q, v)
			} else {
				heap.Fix(&q, v.index)
			}
		}
	}
	if ordinary {
		root.ordinary = want
	}
	return ordinary
}

func (e *edge) metric(want *intent) uint64 {
	if want == nil {
		return e.cost
	}
	if e.attr.AdminGroup&want.mask != 0 {
		return noMetric
	}
	if want.Metric == "te" {
		if e.attr.TEMetric == nil {
			return noMetric
		}
		return uint64(*e.attr.TEMetric)
	}
	return e.cost
}

type queue []*vertex

func (q queue) Len() int { return len(q) }
func (q queue) Less(i, j int) bool {
	if q[i].cost != q[j].cost {
		return q[i].cost < q[j].cost
	}
	return compare(q[i], q[j]) < 0
}
func (q queue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].index, q[j].index = i, j
}
func (q *queue) Push(x any) {
	v := x.(*vertex)
	v.index = len(*q)
	*q = append(*q, v)
}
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
