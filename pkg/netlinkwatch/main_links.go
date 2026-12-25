package netlinkwatch

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The kernel removes the IPv4 routes through a link that is deleted or set
// down without an RTM_DELROUTE, and marks a next hop of a multipath route
// dead, and alive again when the link comes up, without one either; IPv6 does
// the same with net.ipv6.route.skip_notify_on_dev_down set. With
// ignore_routes_with_linkdown set, the next hops over a link that loses its
// carrier are dead, again without an event. followLinks has a copy of the
// MainTable listed again when a link that a route of it goes over is deleted,
// set up or down, or gains or loses its carrier, and once more settleDelay
// later: the kernel sends the link event before it removes or revives the
// routes, and a dump does not wait for that.
//
// A link event can be read before the event of a route over that link that
// was added just before, which then goes into the copy after the kernel
// removed it. So a route over a link set down or deleted lately, even one set
// up again since, also has the table listed again, and so does a listing that
// still holds one over a link that is still down (listCopies). A link that
// only lost its carrier keeps its routes, and is not recorded so.
//
// The kernel also removes without an event the IPv4 routes through a link
// that loses its last IPv4 address, and marks dead the next hops over it of
// a multipath route; it revives those, again without an event, when an IPv4
// address is added to the link, which has the IPv4 copy listed again when it
// has a dead next hop over the link, or, while it is listed, a route that
// may go over it, which the listing may have read before. Before Linux 6.9
// or so it also removes the IPv4 routes whose preferred source was a deleted
// address, over any link. IPv6 routes stay when the addresses of a link are
// deleted, even all of them. followAddrs has the IPv4 copy
// listed again, as a link change does, when an IPv4 address is deleted from a
// link that a route of the copy goes over, or is the preferred source of a
// route of the copy, counting those of the events that arrive while it is
// listed, and when one is deleted before the copy is filled, whose listing
// may have passed such a route already. The deletions of other addresses,
// such as those of the links of a VRF, whose routes are in other tables,
// list nothing, and those that arrive while the copy is listed are taken by
// one listing. An IPv4 route over a link that the copy takes in within
// downFor after any IPv4 address of that link is deleted has the table
// listed again too, as after a link set down: its event may have been read
// after the address event, and the kernel may have removed it.
//
// The routes over a deleted nexthop object are not followed: the copy keeps
// such a route until the program that added it replaces it, or the table is
// listed again for another reason.

// subscribeLinks opens the link event stream; closing end ends it.
func (w *mainRouteWatch) subscribeLinks() (<-chan netlink.LinkUpdate, chan struct{}, error) {
	updates, end := make(chan netlink.LinkUpdate, 64), make(chan struct{})
	if err := netlink.LinkSubscribeWithOptions(updates, end, netlink.LinkSubscribeOptions{
		Namespace:         &w.ns,
		ReceiveBufferSize: 1 << 20,
		ErrorCallback:     w.linkSub.OnError,
	}); err != nil {
		close(end)
		return nil, nil, fmt.Errorf("subscribe to the links of the main routing table: %w", err)
	}
	return updates, end, nil
}

// followLinks follows the link events until ctx ends, and subscribes again
// each time the subscription ends; the copies are listed again then, since a
// link may have changed meanwhile.
func (w *mainRouteWatch) followLinks(ctx context.Context) {
	up := make(map[int]uint32)
	keepSubscribed(ctx, w.linkSub, w.subscribeLinks,
		func(ctx context.Context, updates <-chan netlink.LinkUpdate) { w.readLinks(ctx, updates, up) },
		func() {
			clear(up)
			for fam := range w.fams {
				w.requestListing(fam, true)
			}
		})
}

// readLinks handles link events until updates is closed or ctx ends. up has
// the state each link had in its last event (linkState).
func (w *mainRouteWatch) readLinks(ctx context.Context, updates <-chan netlink.LinkUpdate, up map[int]uint32) {
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-updates:
			if !ok {
				return
			}
			if !linkChanged(u, up) {
				continue
			}
			i := int(u.Index)
			w.markLink(i, u.Header.Type == unix.RTM_DELLINK || u.Flags&unix.IFF_UP == 0)
			for fam := range w.fams {
				if w.table.hasLink(fam, i, false) {
					w.requestListing(fam, true)
				}
			}
		}
	}
}

// subscribeAddrs opens the address event stream; closing end ends it.
func (w *mainRouteWatch) subscribeAddrs() (<-chan netlink.AddrUpdate, chan struct{}, error) {
	updates, end := make(chan netlink.AddrUpdate, 64), make(chan struct{})
	if err := netlink.AddrSubscribeWithOptions(updates, end, netlink.AddrSubscribeOptions{
		Namespace:         &w.ns,
		ReceiveBufferSize: 1 << 20,
		ErrorCallback:     w.addrSub.OnError,
	}); err != nil {
		close(end)
		return nil, nil, fmt.Errorf("subscribe to the addresses of the main routing table: %w", err)
	}
	return updates, end, nil
}

// followAddrs follows the address events until ctx ends, and subscribes
// again each time the subscription ends; the IPv4 copy is listed again then,
// since an address may have been deleted meanwhile.
func (w *mainRouteWatch) followAddrs(ctx context.Context) {
	keepSubscribed(ctx, w.addrSub, w.subscribeAddrs, w.readAddrs, func() { w.requestListing(0, true) })
}

// readAddrs handles address events until updates is closed or ctx ends.
func (w *mainRouteWatch) readAddrs(ctx context.Context, updates <-chan netlink.AddrUpdate) {
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-updates:
			if !ok {
				return
			}
			if w.addrAdded(u) {
				w.requestListing(0, true)
			}
			if w.addrDeleted(u) {
				w.markAddrDeleted(u.LinkIndex)
			}
			if w.removesRoutes(u) {
				w.requestListing(0, true)
			}
		}
	}
}

// removesRoutes reports whether the kernel may remove, without an event,
// IPv4 routes of the copy for the address event u: it deletes an IPv4
// address of a link they go over, or their preferred source
// (MainTable.mayHoldIPv4).
func (w *mainRouteWatch) removesRoutes(u netlink.AddrUpdate) bool {
	if !w.addrDeleted(u) {
		return false
	}
	over, from := w.table.mayHoldIPv4(u.LinkIndex, netip.AddrFrom4([4]byte(u.LinkAddress.IP)))
	return over || from
}

// addrAdded reports whether u adds an IPv4 address to a link that the copy
// may hold a dead next hop over (MainTable.mayHoldDeadIPv4), which the kernel
// revives without an event.
func (w *mainRouteWatch) addrAdded(u netlink.AddrUpdate) bool {
	addr, ok := netip.AddrFromSlice(u.LinkAddress.IP)
	return u.NewAddr && ok && addr.Is4() && w.table.mayHoldDeadIPv4(u.LinkIndex)
}

// addrDeleted reports whether u deletes an IPv4 address; an IPv6 address
// deletion removes no route silently.
func (w *mainRouteWatch) addrDeleted(u netlink.AddrUpdate) bool {
	addr, ok := netip.AddrFromSlice(u.LinkAddress.IP)
	return !u.NewAddr && ok && addr.Is4()
}

// linkState are the flags of a link whose change the kernel may follow by
// removing or reviving routes without an event: whether it is up, and whether
// it has its carrier.
const linkState = unix.IFF_UP | unix.IFF_LOWER_UP

// linkChanged records u in up and reports whether it deletes the link or
// changes its linkState, which a first event of a link may have done.
func linkChanged(u netlink.LinkUpdate, up map[int]uint32) bool {
	i := int(u.Index)
	if u.Header.Type == unix.RTM_DELLINK {
		delete(up, i)
		return true
	}
	now := u.Flags & linkState
	was, known := up[i]
	up[i] = now
	return !known || was != now
}
