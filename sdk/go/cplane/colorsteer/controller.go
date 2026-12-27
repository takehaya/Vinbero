// Package colorsteer maps algorithm 128 locator routes to SR Policy candidates.
package colorsteer

import (
	"container/heap"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

type Controller struct {
	client *cplane.Client
	log    func(cplane.LogLevel, string)
	accept func(cplane.Route) bool
	paths  map[cplane.PathKey]*locator
	byBGP  map[cplane.BGPPathKey]cplane.PathKey
	// Color is fixed at 128. Each endpoint has its own minimum SID.
	byEndpoint         map[netip.Addr]*locators
	touched            map[netip.Addr]struct{}
	best               map[string]netip.Addr
	replaying, pending bool
}

func grants128(raw string) bool {
	lo, hi, span := strings.Cut(raw, "-")
	if !span {
		hi = lo
	}
	a, e1 := strconv.ParseUint(lo, 10, 32)
	b, e2 := strconv.ParseUint(hi, 10, 32)
	return e1 == nil && e2 == nil && a <= 128 && 128 <= b
}

func New(grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if !slices.Contains(grants.Capabilities, cplane.CapabilitySRPolicy) || !slices.ContainsFunc(grants.SRPolicyColors, grants128) || grants.SRPolicyMaxPreference < 100 || len(grants.SRPolicyEndpoints) == 0 {
		return nil, errors.New("color-steer requires sr_policy, color 128, endpoint prefixes and preference 100")
	}
	var endpoints []netip.Prefix
	for _, raw := range grants.SRPolicyEndpoints {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, p)
	}
	c := &Controller{client: client, log: log}
	c.reset()
	c.accept = func(r cplane.Route) bool {
		p, _ := netip.ParsePrefix(r.Prefix)
		nh, _ := netip.ParseAddr(r.NextHop)
		return r.Family == "ipv6_unicast" && p.Bits() == 64 && p.Addr().IsGlobalUnicast() && nh.Is6() && !nh.Is4In6() && nh.Zone() == "" && nh.IsGlobalUnicast() &&
			slices.ContainsFunc(endpoints, func(p netip.Prefix) bool { return p.Contains(nh) }) &&
			slices.Contains(r.LargeCommunities, cplane.LargeCommunity{GlobalAdmin: 65000, LocalData1: 128, LocalData2: 1})
	}
	return c, nil
}

// Keeping each path's heap index makes withdrawal logarithmic even when
// many locators share a next hop. Equal SIDs can come from different peers.
type locator struct {
	endpoint, sid netip.Addr
	bgp           cplane.BGPPathKey
	index         int
}

type locators []*locator

func (h locators) Len() int           { return len(h) }
func (h locators) Less(i, j int) bool { return h[i].sid.Less(h[j].sid) }
func (h locators) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *locators) Push(x any) {
	l := x.(*locator)
	l.index = len(*h)
	*h = append(*h, l)
}
func (h *locators) Pop() any {
	last := len(*h) - 1
	l := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return l
}

func (c *Controller) reset() {
	c.paths = make(map[cplane.PathKey]*locator)
	c.byBGP = make(map[cplane.BGPPathKey]cplane.PathKey)
	c.byEndpoint = make(map[netip.Addr]*locators)
	c.touched = make(map[netip.Addr]struct{})
	c.best = make(map[string]netip.Addr)
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	complete := false
	for _, ev := range events {
		switch ev.Kind {
		case cplane.EventStartOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				c.reset()
				c.replaying = true
			}
		case cplane.EventEndOfReplay:
			if ev.ReplaySource == cplane.BGPSource {
				// An empty or identical replay must also release a restart hold.
				c.replaying, complete = false, true
			}
		case cplane.EventRoute:
			c.route(ev.Route)
		}
	}
	c.apply(complete)
	return nil
}

func (c *Controller) route(r cplane.Route) {
	key, ok := r.Key()
	bgp, hasBGP := r.BGPKey()
	if !ok && r.Withdraw && hasBGP {
		key, ok = c.byBGP[bgp]
	}
	if !ok {
		return
	}
	// Replace by path identity even when the next hop or algorithm changed.
	if old := c.paths[key]; old != nil {
		h := c.byEndpoint[old.endpoint]
		heap.Remove(h, old.index)
		if h.Len() == 0 {
			delete(c.byEndpoint, old.endpoint)
		}
		c.touched[old.endpoint] = struct{}{}
		delete(c.paths, key)
		if c.byBGP[old.bgp] == key {
			delete(c.byBGP, old.bgp)
		}
	}
	if r.Withdraw || !c.accept(r) {
		return
	}
	ep := netip.MustParseAddr(r.NextHop)
	// Each PE assigns the first address after the /64 base to End.
	l := &locator{endpoint: ep, sid: netip.MustParsePrefix(key.Prefix).Addr().Next(), bgp: bgp}
	if c.byEndpoint[ep] == nil {
		c.byEndpoint[ep] = new(locators)
	}
	heap.Push(c.byEndpoint[ep], l)
	c.paths[key] = l
	if hasBGP {
		c.byBGP[bgp] = key
	}
	c.touched[ep] = struct{}{}
}

func (c *Controller) Tick(_ int64) {
	// Retry a refused set on a tick, never just because a losing path arrived.
	c.apply(c.pending)
}

func (c *Controller) apply(send bool) {
	if c.replaying {
		return
	}
	for ep := range c.touched {
		key := ep.String()
		if h := c.byEndpoint[ep]; h == nil {
			if _, ok := c.best[key]; ok {
				delete(c.best, key)
				send = true
			}
		} else if sid := (*h)[0].sid; sid != c.best[key] {
			c.best[key] = sid
			send = true
		}
	}
	if len(c.touched) != 0 {
		c.touched = make(map[netip.Addr]struct{})
	}
	if !send {
		return
	}
	var entries []cplane.SRPolicyCandidate
	for _, ep := range slices.Sorted(maps.Keys(c.best)) {
		entries = append(entries, cplane.SRPolicyCandidate{Color: 128, Endpoint: ep, Preference: 100, Segments: []string{c.best[ep].String()}})
	}
	if err := c.client.ApplySRPolicies(entries); !cplane.Accepted(err) {
		c.pending = true
		if c.log != nil {
			c.log(cplane.LogWarn, err.Error())
		}
		return
	}
	c.pending = false
}
