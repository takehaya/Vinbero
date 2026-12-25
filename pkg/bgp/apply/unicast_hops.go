package apply

import (
	"net/netip"
	"slices"

	"github.com/gaissmai/bart"
)

// hopIndex are the prefixes that go over each address (a next hop, or a
// gateway a next hop resolved to), and the addresses in a prefix trie, so
// that the prefixes behind a network whose routes changed are found without
// going through every prefix or every address.
type hopIndex struct {
	// prefixes counts, for each address, the paths or routes of each prefix
	// over it.
	prefixes map[netip.Addr]map[netip.Prefix]int
	// zones are the keys of prefixes at each address without its zone.
	zones map[netip.Addr][]netip.Addr
	// tree holds each address without its zone as a host prefix.
	tree bart.Table[struct{}]
}

func newHopIndex() hopIndex {
	return hopIndex{prefixes: make(map[netip.Addr]map[netip.Prefix]int), zones: make(map[netip.Addr][]netip.Addr)}
}

// add records that p goes over nh once more.
func (x *hopIndex) add(nh netip.Addr, p netip.Prefix) {
	if !nh.IsValid() {
		return
	}
	ps := x.prefixes[nh]
	if ps == nil {
		ps = make(map[netip.Prefix]int)
		x.prefixes[nh] = ps
		bare := nh.WithZone("")
		if len(x.zones[bare]) == 0 {
			x.tree.Insert(netip.PrefixFrom(bare, bare.BitLen()), struct{}{})
		}
		x.zones[bare] = append(x.zones[bare], nh)
	}
	ps[p]++
}

// remove records that p goes over nh once less.
func (x *hopIndex) remove(nh netip.Addr, p netip.Prefix) {
	ps := x.prefixes[nh]
	if ps == nil {
		return
	}
	if ps[p]--; ps[p] > 0 {
		return
	}
	delete(ps, p)
	if len(ps) > 0 {
		return
	}
	delete(x.prefixes, nh)
	bare := nh.WithZone("")
	x.zones[bare] = slices.DeleteFunc(x.zones[bare], func(a netip.Addr) bool { return a == nh })
	if len(x.zones[bare]) == 0 {
		delete(x.zones, bare)
		x.tree.Delete(netip.PrefixFrom(bare, bare.BitLen()))
	}
}

// within calls fn with each address in network n, once per zone.
func (x *hopIndex) within(n netip.Prefix, fn func(nh netip.Addr)) {
	for host := range x.tree.Subnets(n.Masked()) {
		for _, nh := range x.zones[host.Addr()] {
			fn(nh)
		}
	}
}

func (x *hopIndex) clear() {
	clear(x.prefixes)
	clear(x.zones)
	x.tree = bart.Table[struct{}]{}
}
