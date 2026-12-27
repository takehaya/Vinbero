package srpce

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

type intent struct {
	Color      uint32
	Endpoint   netip.Addr
	Metric     string
	Exclude    []string
	Preference uint32
	mask       uint32
	status     string
}

func validIP(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.IsGlobalUnicast()
}

func (i *intent) validate(g cplane.Grants) error {
	if i.Color == 0 || !validIP(i.Endpoint) || i.Preference == 0 {
		return fmt.Errorf("need nonzero color and preference and a global IPv6 unicast endpoint")
	}
	if i.Metric != "igp" && i.Metric != "te" {
		return fmt.Errorf("metric must be igp or te")
	}
	for _, raw := range i.Exclude {
		bit, err := strconv.ParseUint(raw, 10, 5)
		if err != nil {
			return fmt.Errorf("exclude bit %q must be 0..31", raw)
		}
		i.mask |= 1 << bit
	}
	allowedColor := slices.ContainsFunc(g.SRPolicyColors, func(raw string) bool {
		lo, hi, span := strings.Cut(raw, "-")
		if !span {
			hi = lo
		}
		a, _ := strconv.ParseUint(lo, 10, 32)
		b, _ := strconv.ParseUint(hi, 10, 32)
		return a <= uint64(i.Color) && uint64(i.Color) <= b
	})
	allowedEndpoint := slices.ContainsFunc(g.SRPolicyEndpoints, func(raw string) bool {
		p, _ := netip.ParsePrefix(raw)
		return p.Contains(i.Endpoint)
	})
	if !allowedColor || !allowedEndpoint || i.Preference > g.SRPolicyMaxPreference {
		return fmt.Errorf("color %d endpoint %s preference %d outside SR Policy grant", i.Color, i.Endpoint, i.Preference)
	}
	return nil
}

func (c *Controller) configure(raw string, features uint64, g cplane.Grants) (string, error) {
	if !strings.HasPrefix(raw, "{") {
		return raw, nil
	}
	if c.client == nil || features&cplane.FeatureSRPolicy == 0 || !slices.Contains(g.Capabilities, cplane.CapabilitySRPolicy) {
		return "", fmt.Errorf("srpce: JSON requires sr_policy")
	}
	var cfg struct {
		Root    string
		Intents []intent
	}
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return "", fmt.Errorf("srpce: %w", err)
	}
	if d.InputOffset() != int64(len(raw)) || cfg.Intents == nil {
		return "", fmt.Errorf("srpce: expected one object with an intents array")
	}
	seen := map[string]bool{}
	for n := range cfg.Intents {
		i := &cfg.Intents[n]
		if err := i.validate(g); err != nil {
			return "", fmt.Errorf("srpce: intent %d: %w", n, err)
		}
		key := fmt.Sprintf("%d/%s", i.Color, i.Endpoint)
		if seen[key] {
			return "", fmt.Errorf("srpce: duplicate intent %s", key)
		}
		seen[key] = true
	}
	c.intents = cfg.Intents
	return cfg.Root, nil
}

// Restrict both node and adjacency SIDs to algorithm zero and the
// End or End.X behaviors, including their PSP, USP and USD flavors.
func choose(old, sid netip.Addr, e gobgppath.LSEndpoint, first bgp.SRBehavior) netip.Addr {
	b := bgp.SRBehavior(e.Behavior)
	if b >= bgp.END_WITH_USD {
		first += bgp.END_WITH_USD - bgp.END
	}
	if e.Algorithm == 0 && b >= first && b < first+4 && validIP(sid) && (!old.IsValid() || sid.Less(old)) {
		return sid
	}
	return old
}

type destinations map[netip.Prefix]*vertex

func (d destinations) lookup(a netip.Addr) *vertex {
	for n := 128; n >= 0; n-- {
		if v, ok := d[netip.PrefixFrom(a, n).Masked()]; ok {
			return v
		}
	}
	return nil
}

func (i *intent) compute(nodes []*vertex, root, dst *vertex) ([]string, string) {
	if root == nil || dst == nil || root == dst {
		return nil, "no distinct root and destination"
	}
	ordinary := shortest(nodes, root, i)
	if dst.parent == nil {
		return nil, "unreachable"
	}
	var path []*edge
	for v := dst; v != root; v = v.parent {
		path = append(path, v.via)
	}
	slices.Reverse(path)
	var list []string
	for len(path) > 0 {
		if len(list) == 9 {
			return nil, "more than nine segments"
		}
		// Reuse the intent tree for the first waypoint when the
		// constraints did not change any reachable edge.
		if !ordinary {
			shortest(nodes, root, nil)
		}
		ordinary = false
		n, sid := waypoint(path)
		if !sid.IsValid() {
			return nil, "missing End or End.X SID"
		}
		list = append(list, sid.String())
		root, path = path[n-1].to, path[n:]
	}
	return list, "available"
}

// An equal-cost incoming edge at any point makes the entire remaining
// prefix ambiguous. Compare edge identities so parallel links count too.
func waypoint(path []*edge) (int, netip.Addr) {
	n, sid := 1, path[0].adj
	for j, e := range path {
		if e.to.via != e || e.to.tie {
			break
		}
		if e.to.sid.IsValid() {
			n, sid = j+1, e.to.sid
		}
	}
	return n, sid
}

func (c *Controller) compute(nodes []*vertex, root *vertex, d destinations) {
	c.wanted = nil
	for n := range c.intents {
		i := &c.intents[n]
		list, status := i.compute(nodes, root, d.lookup(i.Endpoint))
		if status != i.status {
			i.status = status
			c.log(cplane.LogInfo, fmt.Sprintf("srpce color=%d endpoint=%s %s", i.Color, i.Endpoint, status))
		}
		if list != nil {
			c.wanted = append(c.wanted, cplane.SRPolicyCandidate{Color: i.Color, Endpoint: i.Endpoint.String(), Preference: i.Preference, Segments: list})
		}
	}
	// Intent order and all fields except Segments are fixed at configure.
	c.pending = c.force || !slices.EqualFunc(c.accepted, c.wanted, func(a, b cplane.SRPolicyCandidate) bool {
		return a.Color == b.Color && a.Endpoint == b.Endpoint && slices.Equal(a.Segments, b.Segments)
	})
}

func (c *Controller) declare() {
	if !c.pending {
		return
	}
	err := c.client.ApplySRPolicies(c.wanted)
	if cplane.Accepted(err) {
		c.accepted = c.wanted
		c.force = err != nil
	}
	if err == nil {
		c.pending = false
	}
}
