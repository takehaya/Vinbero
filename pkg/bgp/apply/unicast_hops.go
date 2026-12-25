package apply

import (
	"net/netip"
	"slices"
)

// hopIndex are the prefixes with a path over each next hop, and the next hops
// in address order, so that the prefixes behind a network whose routes
// changed are found without going through every prefix.
type hopIndex struct {
	// prefixes counts, for each next hop, the paths of each prefix over it.
	prefixes map[netip.Addr]map[netip.Prefix]int
	// order are the keys of prefixes by address (netip.Addr.Compare): the
	// next hops in a network are next to each other in it, with an address
	// in several zones once per zone.
	order []netip.Addr
}

func newHopIndex() hopIndex {
	return hopIndex{prefixes: make(map[netip.Addr]map[netip.Prefix]int)}
}

// add records a path of p over nh.
func (x *hopIndex) add(nh netip.Addr, p netip.Prefix) {
	if !nh.IsValid() {
		return
	}
	ps := x.prefixes[nh]
	if ps == nil {
		ps = make(map[netip.Prefix]int)
		x.prefixes[nh] = ps
		i, _ := slices.BinarySearchFunc(x.order, nh, netip.Addr.Compare)
		x.order = slices.Insert(x.order, i, nh)
	}
	ps[p]++
}

// remove forgets a path of p over nh.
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
	if i, ok := slices.BinarySearchFunc(x.order, nh, netip.Addr.Compare); ok {
		x.order = slices.Delete(x.order, i, i+1)
	}
}

// within calls fn with each next hop in network n, whatever its zone.
func (x *hopIndex) within(n netip.Prefix, fn func(nh netip.Addr)) {
	n = n.Masked()
	i, _ := slices.BinarySearchFunc(x.order, n.Addr(), netip.Addr.Compare)
	for ; i < len(x.order) && n.Contains(x.order[i].WithZone("")); i++ {
		fn(x.order[i])
	}
}

func (x *hopIndex) clear() {
	clear(x.prefixes)
	x.order = x.order[:0]
}
