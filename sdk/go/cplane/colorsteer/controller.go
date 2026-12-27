// Package colorsteer maps algorithm 128 locator routes to SR Policy candidates.
package colorsteer

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

type Controller struct {
	client *cplane.Client
	log    func(cplane.LogLevel, string)
	view   cplane.RouteView
}

func New(client *cplane.Client, log func(cplane.LogLevel, string)) *Controller {
	c := &Controller{client: client, log: log}
	c.view.Accept = func(r cplane.Route) bool {
		p, _ := netip.ParsePrefix(r.Prefix)
		nh, _ := netip.ParseAddr(r.NextHop)
		return r.Family == "ipv6_unicast" && p.Bits() == 64 && p.Addr().IsGlobalUnicast() && nh.Is6() && !nh.Is4In6() && nh.Zone() == "" && nh.IsGlobalUnicast() &&
			slices.Contains(r.LargeCommunities, cplane.LargeCommunity{GlobalAdmin: 65000, LocalData1: 128, LocalData2: 1})
	}
	return c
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
