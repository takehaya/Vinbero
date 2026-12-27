// Package l4lb builds a Maglev lookup table for directly attached backends.
package l4lb

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

const table = "headend_v4:16/maglev"
const size = 257

type Controller struct {
	view   cplane.RouteView
	client *cplane.Client
	log    func(cplane.LogLevel, string)
}

func New(g cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if !slices.Contains(g.Maps, table) || !slices.Contains(g.Capabilities, cplane.CapabilityMap) {
		return nil, errors.New("grant map " + table)
	}
	c := &Controller{client: client, log: log}
	pool := netip.MustParsePrefix("2001:db8:7::/120")
	c.view.Accept = func(r cplane.Route) bool {
		p, err := netip.ParsePrefix(r.Prefix)
		return err == nil && r.Family == "ipv6_unicast" && p.Bits() == 128 && pool.Contains(p.Addr())
	}
	return c, nil
}

func (c *Controller) Update(events []cplane.Event) []cplane.EventResult {
	c.view.Update(events)
	for _, e := range events {
		if e.Kind == cplane.EventEndOfReplay && e.ReplaySource == cplane.BGPSource {
			c.Tick(0)
			break
		}
	}
	return nil
}

func (c *Controller) Tick(_ int64) {
	if !c.view.Pending() {
		return
	}
	var active [256]bool
	c.view.Range(func(k cplane.PathKey, _ cplane.Route) {
		active[netip.MustParsePrefix(k.Prefix).Addr().As16()[15]] = true
	})
	if err := c.client.ApplyMaps(maglev(active)...); !cplane.Accepted(err) {
		c.log(cplane.LogWarn, err.Error())
		return
	}
	c.view.Applied()
}

// Each backend visits every bucket in its own permutation. The table
// length is prime, so every stride from 1 to size-1 is coprime to it.
func maglev(active [256]bool) []cplane.MapEntry {
	type backend struct {
		next, stride int
		value        []byte
	}
	var peers []backend
	for i, ok := range active {
		if ok {
			mac := []byte{2, 0, 0, 0, 0, byte(i)}
			h := crc32.ChecksumIEEE(mac)
			// struct backend has two padding bytes and a 64-bit packet count.
			value := make([]byte, 16)
			copy(value, mac)
			peers = append(peers, backend{int(h % size), 1 + int(h>>16)%(size-1), value})
		}
	}
	if len(peers) == 0 {
		return []cplane.MapEntry{{Map: table}}
	}
	out := make([]cplane.MapEntry, size)
	for i := range size {
		p := &peers[i%len(peers)]
		for out[p.next].Map != "" {
			p.next = (p.next + p.stride) % size
		}
		out[p.next] = cplane.MapEntry{Map: table, Key: binary.LittleEndian.AppendUint32(nil, uint32(p.next)), Value: p.value}
	}
	return out
}
