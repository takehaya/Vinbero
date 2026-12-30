// Package anycast originates one service address while a link or kernel route is available.
package anycast

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

type Controller struct {
	client           *cplane.Client
	log              func(cplane.LogLevel, string)
	topic, key       string
	route            cplane.AdvertisedRoute
	up, ready, dirty bool
	lastLogged       observe.LinkState
}

func New(config []byte, g cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if len(g.Observe) != 1 || len(g.AdvertisePrefixes) != 1 || !slices.Contains(g.Capabilities, cplane.CapabilityAdvertise) {
		return nil, fmt.Errorf("anycast needs advertise, one advertise-prefix and one observation")
	}
	topic, key, _ := strings.Cut(g.Observe[0], ":")
	prefix, err := netip.ParsePrefix(g.AdvertisePrefixes[0])
	if err != nil || prefix.Bits() != 128 || (topic != "route" && topic != "link") || strings.Contains(key, "[") {
		return nil, fmt.Errorf("grant a /128 and an exact link or route")
	}
	hop, err := netip.ParseAddr(strings.TrimSpace(string(config)))
	if err != nil || !hop.Is6() || hop.Is4In6() || !hop.IsGlobalUnicast() || hop.Zone() != "" {
		return nil, fmt.Errorf("configure a routable IPv6 next hop")
	}
	route := cplane.AdvertisedRoute{Family: "ipv6_unicast", Prefix: prefix.String(), NextHop: hop.String()}
	return &Controller{client: client, log: log, topic: topic, key: key, route: route}, nil
}

func (c *Controller) Update([]cplane.Event) []cplane.EventResult { return nil }

func (c *Controller) Observe(events []cplane.Event) {
	for _, e := range events {
		o := e.Observation
		if o.Topic != c.topic {
			continue
		}
		switch e.Kind {
		case cplane.EventStartOfReplay:
			c.ready, c.up = false, false
		case cplane.EventObservation:
			if o.Key != c.key {
				continue
			}
			c.up, c.dirty = !o.Removed, true
			if o.Removed {
				c.lastLogged = observe.LinkState{}
			}
			if c.up && c.topic == "link" {
				state, err := observe.DecodeLink(o.Value)
				c.up = err == nil && state.Oper == "up"
				if err == nil {
					c.logOper(state)
				}
			}
		case cplane.EventEndOfReplay:
			c.ready, c.dirty = true, true
		}
	}
	c.Tick(0)
}

// Compare the ifindex too. A link can be replaced between snapshots
// without a removal event reaching the controller.
func (c *Controller) logOper(state observe.LinkState) {
	if c.up {
		c.lastLogged = observe.LinkState{}
		return
	}
	if state.Oper != "" && state != c.lastLogged {
		c.log(cplane.LogInfo, "link "+c.key+" is "+state.Oper+". Advertising "+c.route.Prefix+" requires an up link")
		c.lastLogged = state
	}
}

func (c *Controller) Tick(int64) {
	if !c.ready || !c.dirty {
		return
	}
	var routes []cplane.AdvertisedRoute
	if c.up {
		routes = append(routes, c.route)
	}
	if err := c.client.ApplyAdvertise(routes); !cplane.Accepted(err) {
		c.log(cplane.LogWarn, err.Error())
		return
	}
	c.dirty = false
}
