package netlinkwatch

import (
	"context"
	"encoding/binary"
	"fmt"
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The kernel removes some routes without an RTM_DELROUTE: the IPv4 routes
// through a link that is deleted or set down, or that loses its last IPv4
// address, the IPv4 routes whose preferred source is a deleted address, and
// the IPv4 routes that use a deleted nexthop object. followUnnotified follows
// the link, IPv4 address and nexthop events that mean such a removal and has
// follow prune the tables (pruneGone). Each subscription that starts, or
// starts again, prunes every table, so an event missed while it was not
// subscribed is caught too.

// nexthopUpdate is a nexthop object deletion: oif is the link of a single
// nexthop, 0 for a group or a nexthop without one.
type nexthopUpdate struct {
	oif int
}

// subscribeOpts are the options every subscription of followUnnotified
// uses.
type subscribeOpts struct {
	ns    *netns.NsHandle
	onErr func(error)
}

// followUnnotified follows the link, address and nexthop subscriptions in ns
// until the watcher stops. A nil subscribe func leaves its events out (tests).
func (w *RouteWatcher) followUnnotified(ctx context.Context, ns netns.NsHandle) {
	quit := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-w.done:
		}
		close(quit)
	}()
	var wg sync.WaitGroup
	if sub := w.linkSubscribe; sub != nil {
		wg.Go(func() {
			followPrunes(w, quit, w.linkSt, func(ch chan<- netlink.LinkUpdate, done <-chan struct{}) error {
				return sub(ch, done, netlink.LinkSubscribeOptions{Namespace: &ns, ReceiveBufferSize: 1 << 20, ErrorCallback: w.linkSt.OnError})
			}, w.onLinkUpdate)
		})
	}
	if sub := w.addrSubscribe; sub != nil {
		wg.Go(func() {
			followPrunes(w, quit, w.addrSt, func(ch chan<- netlink.AddrUpdate, done <-chan struct{}) error {
				return sub(ch, done, netlink.AddrSubscribeOptions{Namespace: &ns, ReceiveBufferSize: 1 << 20, ErrorCallback: w.addrSt.OnError})
			}, w.onAddrUpdate)
		})
	}
	if sub := w.nexthopSubscribe; sub != nil {
		wg.Go(func() {
			followPrunes(w, quit, w.nexthopSt, func(ch chan<- nexthopUpdate, done <-chan struct{}) error {
				return sub(ch, done, subscribeOpts{ns: &ns, onErr: w.nexthopSt.OnError})
			}, w.onNexthopUpdate)
		})
	}
	wg.Wait()
}

// followPrunes keeps one subscription open until quit is closed, handing
// each event to onUpdate and asking for a prune of every table each time it
// is subscribed. A subscription that ends is opened again after a wait that
// grows with each failed attempt (netlinksub).
func followPrunes[U any](w *RouteWatcher, quit <-chan struct{}, st *netlinksub.State, subscribe func(ch chan<- U, done <-chan struct{}) error, onUpdate func(U)) {
	restored := false
	for {
		updates := make(chan U, 256)
		stop := make(chan struct{})
		err := subscribe(updates, stop)
		var d time.Duration
		if err == nil {
			if restored {
				st.Restored()
			}
			w.kickPruneAll()
			ended := forwardUpdates(quit, updates, onUpdate)
			close(stop)
			go drain(updates)
			if !ended {
				return
			}
			d = st.Ended()
		} else {
			close(stop)
			d = st.Failed(err)
		}
		restored = true
		if !netlinksub.Wait(quit, d) {
			return
		}
	}
}

// forwardUpdates hands each update to onUpdate until the subscription ends
// (true) or quit is closed (false).
func forwardUpdates[U any](quit <-chan struct{}, updates <-chan U, onUpdate func(U)) bool {
	for {
		select {
		case <-quit:
			return false
		case u, ok := <-updates:
			if !ok {
				return true
			}
			onUpdate(u)
		}
	}
}

// onLinkUpdate prunes the tables with routes through a link that is deleted
// or down: the kernel drops a link's IPv4 routes when it is set down, and
// the static ones do not come back when it is set up again. A port leaving a
// bridge also sends RTM_DELLINK (family AF_BRIDGE) and is not a deletion;
// bridge port events of that family say nothing of the link's state.
func (w *RouteWatcher) onLinkUpdate(u netlink.LinkUpdate) {
	if u.Family == unix.AF_BRIDGE {
		return
	}
	switch u.Header.Type {
	case unix.RTM_DELLINK:
	case unix.RTM_NEWLINK:
		if u.Flags&unix.IFF_UP != 0 {
			return
		}
	default:
		return
	}
	w.kickPruneLink(deletedLinkIndex(u))
}

// onAddrUpdate prunes every table when an IPv4 address is deleted: the
// kernel drops the IPv4 routes through the link when it was the link's last,
// and the routes whose preferred source it was, which can go through any
// link. An IPv6 address deletion removes no route silently.
func (w *RouteWatcher) onAddrUpdate(u netlink.AddrUpdate) {
	if u.NewAddr || u.LinkAddress.IP.To4() == nil {
		return
	}
	w.kickPruneAll()
}

// onNexthopUpdate prunes the tables with routes through the link of a
// deleted nexthop, every table for a group: the kernel deletes the IPv4
// routes using it without an RTM_DELROUTE. A route that names only the
// nexthop (net.ipv4.nexthop_compat_mode 0) has no known link and is checked
// for every deletion.
func (w *RouteWatcher) onNexthopUpdate(u nexthopUpdate) {
	w.kickPruneLink(u.oif)
}

// subscribeNexthops subscribes to the nexthop object group in o.ns and sends
// each deletion to ch until done is closed or a receive fails, then closes
// ch. The netlink library has no subscription for this group.
func subscribeNexthops(ch chan<- nexthopUpdate, done <-chan struct{}, o subscribeOpts) error {
	ns := netns.None()
	if o.ns != nil {
		ns = *o.ns
	}
	s, err := nl.SubscribeAt(ns, netns.None(), unix.NETLINK_ROUTE, unix.RTNLGRP_NEXTHOP)
	if err != nil {
		return err
	}
	if err := s.SetReceiveBufferSize(1<<20, false); err != nil {
		s.Close()
		return err
	}
	go func() {
		<-done
		s.Close()
	}()
	go func() {
		defer close(ch)
		for {
			msgs, from, err := s.Receive()
			if err != nil {
				if o.onErr != nil {
					o.onErr(fmt.Errorf("receive failed: %w", err))
				}
				return
			}
			if from.Pid != nl.PidKernel {
				continue
			}
			for _, m := range msgs {
				if m.Header.Type == unix.RTM_DELNEXTHOP {
					ch <- nexthopUpdate{oif: nexthopOif(m.Data)}
				}
			}
		}
	}()
	return nil
}

// nexthopOif returns the NHA_OIF of a nexthop message (struct nhmsg, then
// attributes), 0 when it has none or cannot be parsed.
func nexthopOif(b []byte) int {
	const nhmsgLen = 8
	if len(b) < nhmsgLen {
		return 0
	}
	attrs, err := nl.ParseRouteAttr(b[nhmsgLen:])
	if err != nil {
		return 0
	}
	for _, a := range attrs {
		if a.Attr.Type == unix.NHA_OIF && len(a.Value) >= 4 {
			return int(binary.NativeEndian.Uint32(a.Value))
		}
	}
	return 0
}
