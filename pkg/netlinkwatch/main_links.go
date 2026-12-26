package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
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
// address is added to the link. Before Linux 6.9 or so it also removes the
// IPv4 routes whose preferred source was a deleted address, over any link.
// IPv6 routes stay when the addresses of a link are deleted, even all of
// them. followAddrs has the IPv4 copy listed again, as a link change does:
//   - when an IPv4 address is deleted that is the preferred source of a route
//     of the copy other than the kernel's own (countLinks), and when one is
//     deleted before the copy is filled, whose listing may have passed such a
//     route already;
//   - when an IPv4 address is deleted from a link that a route of the copy
//     goes over, and a lookup of that link's addresses (linkHasIPv4) finds
//     none left. A burst of deletions costs one lookup a link, made once the
//     events that came are read, and none once a listing is asked for. As the
//     lookup comes after the event, it may find an address added since; so an
//     IPv4 address added to the link before the lookup, or within downFor
//     after one that found an address, has the copy listed too. An
//     RTM_NEWADDR that only refreshes the lifetime of an address cannot be
//     told from an addition, and lists the copy then as well;
//   - when an IPv4 address is added to a link that the copy has a dead next
//     hop over.
//
// For each of these the routes the events logged while the copy is listed
// add count too, since the listing may have read them already. The deletions
// of other addresses, such as a VIP of a link that keeps another address, or
// an address of the links of a VRF, whose routes are in other tables, list
// nothing, and those that arrive while the copy is listed are taken by one
// listing. An IPv4 route over a link that the copy takes in within downFor
// after an IPv4 address of that link is deleted has the table listed again
// too, as after a link set down: its event may have been read after the
// address event, and the kernel may have removed it. A lookup that finds an
// address left forgets the deletion, and an addition within downFor after
// it records one again.
//
// The routes over a deleted nexthop object are not followed: the copy keeps
// such a route until the program that added it replaces it, or the table is
// listed again for another reason.

// subscribeLinks opens the link event stream; closing end ends it.
func (w *mainRouteWatch) subscribeLinks() (<-chan netlink.LinkUpdate, chan struct{}, error) {
	updates, end := make(chan netlink.LinkUpdate, 64), make(chan struct{})
	if err := netlinksub.Subscribe(func(force bool) error {
		return netlink.LinkSubscribeWithOptions(updates, end, netlink.LinkSubscribeOptions{
			Namespace:              &w.ns,
			ReceiveBufferSize:      1 << 20,
			ReceiveBufferForceSize: force,
			ErrorCallback:          w.linkSub.OnError,
		})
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
	if err := netlinksub.Subscribe(func(force bool) error {
		return netlink.AddrSubscribeWithOptions(updates, end, netlink.AddrSubscribeOptions{
			Namespace:              &w.ns,
			ReceiveBufferSize:      1 << 20,
			ReceiveBufferForceSize: force,
			ErrorCallback:          w.addrSub.OnError,
		})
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

// addrChecks is what readAddrs keeps between address events.
type addrChecks struct {
	// pending are the links whose IPv4 addresses are to be looked up once
	// the events read so far are handled: an IPv4 address of a link that a
	// route of the copy goes over was deleted. The value is set when an IPv4
	// address was added to the link since, which may have followed a moment
	// when the link had none.
	pending map[int]bool
	// kept are the links whose lookup found an IPv4 address, with when: the
	// event of an address added before the lookup can be read after it, and
	// the link may then have had none in between.
	kept map[int]time.Time
}

// readAddrs handles address events until updates is closed or ctx ends, and
// looks up the addresses of the links pending each time it has read the
// events that came, so that a burst of deletions on a link costs one lookup.
func (w *mainRouteWatch) readAddrs(ctx context.Context, updates <-chan netlink.AddrUpdate) {
	a := addrChecks{pending: make(map[int]bool), kept: make(map[int]time.Time)}
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-updates:
			if !ok {
				return
			}
			w.readAddr(u, &a)
			if len(updates) == 0 {
				w.lookUpAddrs(&a)
			}
		}
	}
}

// readAddr handles the address event u. An IPv6 address added or deleted
// removes or revives no route.
func (w *mainRouteWatch) readAddr(u netlink.AddrUpdate, a *addrChecks) {
	addr, ok := netip.AddrFromSlice(u.LinkAddress.IP)
	if !ok || !addr.Is4() {
		return
	}
	i := u.LinkIndex
	if u.NewAddr {
		if w.addrAdded(i, a) {
			w.requestListing(0, true)
		}
		return
	}
	w.markAddrDeleted(i)
	switch over, from := w.table.mayHoldIPv4(i, addr); {
	case from:
		w.requestListing(0, true)
	case over:
		if _, ok := a.pending[i]; !ok {
			a.pending[i] = false
		}
	}
}

// addrAdded reports whether an IPv4 address added to the link ifindex may
// have revived a dead next hop of the copy: the copy may hold one over it
// (MainTable.mayHoldDeadIPv4), or an address deletion on it was looked up
// lately and found another address, which may be this one. On a link pending
// a lookup it records the addition, which has the lookup list the copy.
func (w *mainRouteWatch) addrAdded(ifindex int, a *addrChecks) bool {
	if _, ok := a.pending[ifindex]; ok {
		a.pending[ifindex] = true
		return false
	}
	at, kept := a.kept[ifindex]
	delete(a.kept, ifindex)
	if kept && time.Since(at) < w.table.downFor {
		w.markAddrDeleted(ifindex) // as for a deletion: the link may have had no address
		return true
	}
	return w.table.mayHoldDeadIPv4(ifindex)
}

// lookUpAddrs has the IPv4 copy listed again if a link pending has no IPv4
// address left, or had one added since the deletion, and records the others
// in kept. Those had an address all along, unless one is added later
// (addrAdded), so the kernel removed no route over them, and a route over
// them read later does not list the copy (forgetAddrDeleted). With a listing
// asked for already, which comes after these events, it looks up nothing.
func (w *mainRouteWatch) lookUpAddrs(a *addrChecks) {
	for i, added := range a.pending {
		delete(a.pending, i)
		switch {
		case w.listingAsked(0):
		case added || !w.hasIPv4(i):
			w.requestListing(0, true)
		default:
			a.kept[i] = time.Now()
			w.forgetAddrDeleted(i)
		}
	}
	maps.DeleteFunc(a.kept, func(_ int, at time.Time) bool { return time.Since(at) >= w.table.downFor })
}

// linkHasIPv4 reports whether the link ifindex has an IPv4 address. It
// dumps the addresses of that link alone, which the kernel does under
// strict checking (NETLINK_GET_STRICT_CHK, as dumpMainTable); a lookup that
// fails counts as none.
func (w *mainRouteWatch) linkHasIPv4(ifindex int) bool {
	sock, err := nl.GetNetlinkSocketAt(w.ns, netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return false
	}
	defer sock.Close()
	_ = unix.SetsockoptInt(sock.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	req := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: sock}}
	m := nl.NewIfAddrmsg(unix.AF_INET)
	m.Index = uint32(ifindex)
	req.AddData(m)
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWADDR)
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return false
	}
	return slices.ContainsFunc(msgs, func(b []byte) bool {
		a := nl.DeserializeIfAddrmsg(b)
		return a.Family == unix.AF_INET && a.Index == uint32(ifindex)
	})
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
