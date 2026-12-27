// Package servicechain declares two configured service chains for one IPv4 prefix.
package servicechain

import (
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

type chain struct {
	Segments []string
	Probe    string
}

type Controller struct {
	entry  cplane.HeadendEntry
	client *cplane.Client
	log    func(cplane.LogLevel, string)
}

func New(data []byte, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	var cfg struct {
		Prefix, Source  string
		Primary, Backup chain
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	prefix, err := netip.ParsePrefix(cfg.Prefix)
	if err != nil || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("an IPv4 prefix is required")
	}
	e := cplane.HeadendEntry{TriggerPrefix: prefix.Masked().String(), FailClosed: true}
	for tier, c := range []chain{cfg.Primary, cfg.Backup} {
		if len(c.Segments) == 0 || c.Probe == "" {
			return nil, fmt.Errorf("tier %d needs segments and a probe destination", tier)
		}
		e.Paths = append(e.Paths, cplane.HeadendPath{Segments: c.Segments, SrcAddr: cfg.Source, Tier: uint32(tier), Probe: &cplane.Probe{Dst: c.Probe}})
	}
	return &Controller{e, client, log}, client.ApplyHeadendV4([]cplane.HeadendEntry{e})
}

// Redeclare after replay to release any restart hold. The host owns failover.
func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	for _, event := range events {
		if event.Kind == cplane.EventEndOfReplay {
			if err := c.client.ApplyHeadendV4([]cplane.HeadendEntry{c.entry}); err != nil {
				c.log(cplane.LogWarn, err.Error())
			}
		}
	}
	return nil
}
func (*Controller) Tick(int64) {}
