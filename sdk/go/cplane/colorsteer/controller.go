// Package colorsteer maps algorithm 128 locator routes to SR Policy candidates.
package colorsteer

import (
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
	view   cplane.RouteView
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
	c.view.Accept = func(r cplane.Route) bool {
		p, _ := netip.ParsePrefix(r.Prefix)
		nh, _ := netip.ParseAddr(r.NextHop)
		return r.Family == "ipv6_unicast" && p.Bits() == 64 && p.Addr().IsGlobalUnicast() && nh.Is6() && !nh.Is4In6() && nh.Zone() == "" && nh.IsGlobalUnicast() &&
			slices.ContainsFunc(endpoints, func(p netip.Prefix) bool { return p.Contains(nh) }) &&
			slices.Contains(r.LargeCommunities, cplane.LargeCommunity{GlobalAdmin: 65000, LocalData1: 128, LocalData2: 1})
	}
	return c, nil
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	c.view.Update(events)
	c.Tick(0)
	return nil
}

func (c *Controller) Tick(_ int64) {
	if !c.view.Pending() {
		return
	}
	// Each PE assigns its first address in each /64 to End. For several
	// matching locators of one PE, choose the numerically lowest SID.
	best := map[string]netip.Addr{}
	c.view.Range(func(_ cplane.PathKey, r cplane.Route) {
		endpoint := netip.MustParseAddr(r.NextHop).String()
		sid := netip.MustParsePrefix(r.Prefix).Addr().Next()
		if old, ok := best[endpoint]; !ok || sid.Less(old) {
			best[endpoint] = sid
		}
	})
	var entries []cplane.SRPolicyCandidate
	for _, ep := range slices.Sorted(maps.Keys(best)) {
		entries = append(entries, cplane.SRPolicyCandidate{Color: 128, Endpoint: ep, Preference: 100, Segments: []string{best[ep].String()}})
	}
	if err := c.client.ApplySRPolicies(entries); !cplane.Accepted(err) {
		c.log(cplane.LogWarn, err.Error())
		return
	}
	c.view.Applied()
}
