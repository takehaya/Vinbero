package netlinkwatch

import (
	"context"
	"fmt"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The kernel removes the IPv4 routes through a link that is deleted or set
// down without an RTM_DELROUTE, and marks a next hop of a multipath route
// dead, and alive again when the link comes up, without one either; IPv6 does
// the same with net.ipv6.route.skip_notify_on_dev_down set. With
// ignore_routes_with_linkdown set, the next hops over a link that loses its
// carrier are dead, again without an event. followLinks has the MainTable
// listed again when a link that a route of the copy goes over is deleted, set
// up or down, or gains or loses its carrier, and once more settleDelay later:
// the kernel sends the link event before it removes the routes, and an IPv4
// dump does not wait for that.
//
// A link event can be read before the event of a route over that link that
// was added just before, which then goes into the copy after the kernel
// removed it. So a route over a link set down or deleted lately, even one set
// up again since, also has the table listed again, and so does a listing that
// still holds one over a link that is still down (listAgain). A link that
// only lost its carrier keeps its routes, and is not recorded so.
//
// Other removals without an event, of the IPv4 routes of a link that loses
// its last IPv4 address and of the routes over a deleted nexthop object, are
// not followed: the copy keeps such a route until the program that added it
// replaces it, or the table is listed again for another reason.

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
// each time the subscription ends; the table is listed again then, since a
// link may have changed meanwhile.
func (w *mainRouteWatch) followLinks(ctx context.Context, updates <-chan netlink.LinkUpdate, end chan struct{}) {
	up := make(map[int]uint32)
	for {
		w.readLinks(ctx, updates, up)
		close(end)
		go drain(updates)
		if ctx.Err() != nil || !w.linkSub.Again(ctx.Done(), func() (err error) {
			updates, end, err = w.subscribeLinks()
			return err
		}) {
			return
		}
		clear(up)
		w.requestListing()
	}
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
			if w.table.HasLink(i, false) {
				w.requestListing()
			}
		}
	}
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
