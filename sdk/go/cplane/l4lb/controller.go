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
	view         cplane.RouteView
	feedback     bool
	active, busy [256]bool
	previous     [size]uint64
	client       *cplane.Client
	log          func(cplane.LogLevel, string)
}

func New(g cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (*Controller, error) {
	if !slices.Contains(g.Maps, table) || !slices.Contains(g.Capabilities, cplane.CapabilityMap) {
		return nil, errors.New("grant map " + table)
	}
	c := &Controller{client: client, log: log, feedback: slices.Contains(g.Observe, "map:"+table)}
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
	active, busy := c.active, c.busy
	if c.view.Pending() {
		active, busy = [256]bool{}, [256]bool{}
		c.view.Range(func(k cplane.PathKey, _ cplane.Route) {
			active[netip.MustParsePrefix(k.Prefix).Addr().As16()[15]] = true
		})
	} else {
		if !c.feedback || c.view.Replaying() || c.view.Len() == 0 {
			return
		}
		busy = c.sample()
		if busy == c.busy {
			return
		}
	}
	if err := c.client.ApplyMaps(maglev(active, busy)...); !cplane.Accepted(err) {
		c.log(cplane.LogWarn, err.Error())
		return
	}
	c.active, c.busy = active, busy
	c.view.Applied()
}

// Each backend visits every bucket in its own permutation. The table
// length is prime, so every stride from 1 to size-1 is coprime to it.
func maglev(active, busy [256]bool) []cplane.MapEntry {
	type backend struct {
		next, stride int
		busy         bool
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
			peers = append(peers, backend{int(h % size), 1 + int(h>>16)%(size-1), busy[i], value})
		}
	}
	if len(peers) == 0 {
		return []cplane.MapEntry{{Map: table}}
	}
	out := make([]cplane.MapEntry, size)
	for i, placed := 0, 0; placed < size; i++ {
		p := &peers[i%len(peers)]
		if p.busy && (i/len(peers))%2 == 1 {
			continue
		}
		placed++
		for out[p.next].Map != "" {
			p.next = (p.next + p.stride) % size
		}
		out[p.next] = cplane.MapEntry{Map: table, Key: binary.LittleEndian.AppendUint32(nil, uint32(p.next)), Value: p.value}
	}
	return out
}

// Give a backend above the equal share every other turn. A rewrite can
// reset a bucket's count. Use the new count when the old one is larger.
func (c *Controller) sample() [256]bool {
	var packets [256]uint64
	var total, backends uint64
	for _, ok := range c.active {
		if ok {
			backends++
		}
	}
	var next [size]uint64
	var cursor []byte
	for {
		page, err := c.client.ReadMap(table, nil, cursor)
		if err != nil {
			return c.busy
		}
		for _, row := range page.Rows {
			if len(row.Key) != 4 || len(row.Values) != 1 || len(row.Values[0]) != 16 {
				return c.busy
			}
			i := binary.LittleEndian.Uint32(row.Key)
			if i >= size {
				return c.busy
			}
			v := row.Values[0]
			next[i] = binary.LittleEndian.Uint64(v[8:])
			delta := next[i]
			if delta >= c.previous[i] {
				delta -= c.previous[i]
			}
			packets[v[5]] += delta
			total += delta
		}
		cursor = page.Cursor
		if len(cursor) == 0 {
			break
		}
	}
	c.previous = next
	if total == 0 || backends < 2 {
		return c.busy
	}
	var busy [256]bool
	for i, n := range packets {
		busy[i] = c.active[i] && n > total/backends
	}
	return busy
}
