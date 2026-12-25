package netlinkwatch

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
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
//
// Each of these prunes runs a second time one to two settle delays later.
// The kernel sends the event before it removes the routes, and an IPv4 dump
// does not wait for it on recent kernels; and an RTM_NEWROUTE sent before
// the event can still be on its way on the route subscription when the event
// is handled, and add back a prefix whose route the event removed. As a last
// resort for an RTM_NEWROUTE that comes later still, every table is pruned
// at a fixed interval as well.
//
// A link that loses carrier keeps its routes, marked down; the prunes of its
// event withdraw those held back, and carrier coming back has them read
// again with their adds (route_linkdown.go).

const (
	// defaultSettleDelay is the least wait before the second prune of an
	// event.
	defaultSettleDelay = time.Second
	// defaultPruneEvery is the interval of the prune of every table.
	defaultPruneEvery = time.Minute
)

// pruneSet are the links of pending prunes, or all of them.
type pruneSet struct {
	links map[int]struct{}
	all   bool
}

func (s *pruneSet) add(ifindex int) {
	if ifindex <= 0 || s.all || len(s.links) >= maxPendingLinks {
		s.all, s.links = true, nil
		return
	}
	if s.links == nil {
		s.links = make(map[int]struct{})
	}
	s.links[ifindex] = struct{}{}
}

func (s pruneSet) empty() bool { return !s.all && len(s.links) == 0 }

// nexthopUpdate is a nexthop object deletion.
type nexthopUpdate struct{}

// subscribeOpts are the options of the nexthop subscription.
type subscribeOpts struct {
	onErr func(error)
}

// followUnnotified follows the link, address and nexthop subscriptions in ns
// until the watcher stops. A nil subscribe func leaves its events out (tests).
// Each subscription runs on a thread of its own moved to ns (enterNetns),
// which changes namespace only when the thread is elsewhere, so it needs no
// CAP_SYS_ADMIN in the namespace the watcher started in.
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
	if w.pruneEvery > 0 {
		wg.Go(func() { w.pruneEveryInterval(quit) })
	}
	if sub := w.linkSubscribe; sub != nil {
		wg.Go(func() {
			w.enterSubscriptionNetns(ns)
			followPrunes(w, quit, w.linkSt, func(ch chan<- netlink.LinkUpdate, done <-chan struct{}) error {
				return sub(ch, done, netlink.LinkSubscribeOptions{ReceiveBufferSize: 1 << 20, ErrorCallback: w.linkSt.OnError})
			}, w.onLinkUpdate, w.kickHeldAll)
		})
	}
	if sub := w.addrSubscribe; sub != nil {
		wg.Go(func() {
			w.enterSubscriptionNetns(ns)
			followPrunes(w, quit, w.addrSt, func(ch chan<- netlink.AddrUpdate, done <-chan struct{}) error {
				return sub(ch, done, netlink.AddrSubscribeOptions{ReceiveBufferSize: 1 << 20, ErrorCallback: w.addrSt.OnError})
			}, w.onAddrUpdate, nil)
		})
	}
	if sub := w.nexthopSubscribe; sub != nil {
		wg.Go(func() {
			w.enterSubscriptionNetns(ns)
			followPrunes(w, quit, w.nexthopSt, func(ch chan<- nexthopUpdate, done <-chan struct{}) error {
				return sub(ch, done, subscribeOpts{onErr: w.nexthopSt.OnError})
			}, w.onNexthopUpdate, nil)
		})
	}
	wg.Wait()
}

// enterSubscriptionNetns moves the calling goroutine's thread to ns for good
// (enterNetns), and logs when it cannot: the subscription then follows the
// namespace the thread is in.
func (w *RouteWatcher) enterSubscriptionNetns(ns netns.NsHandle) {
	if err := enterNetns(ns); err != nil {
		w.logger.Warn("route watcher: cannot enter the network namespace it watches; a subscription may follow another", zap.Error(err))
	}
}

// pruneEveryInterval prunes every table each w.pruneEvery until quit is
// closed, and adds back what a table holds that is not delivered as added.
func (w *RouteWatcher) pruneEveryInterval(quit <-chan struct{}) {
	t := time.NewTicker(w.pruneEvery)
	defer t.Stop()
	for {
		select {
		case <-quit:
			return
		case <-t.C:
			w.kickReconcileAll()
		}
	}
}

// followPrunes keeps one subscription open until quit is closed, handing
// each event to onUpdate and asking for a prune of every table, and calling
// onSubscribed when it is not nil, each time it is subscribed. A
// subscription that ends is opened again after a wait that grows with each
// failed attempt (netlinksub).
func followPrunes[U any](w *RouteWatcher, quit <-chan struct{}, st *netlinksub.State, subscribe func(ch chan<- U, done <-chan struct{}) error, onUpdate func(U), onSubscribed func()) {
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
			w.kickPruneSettled(0)
			if onSubscribed != nil {
				onSubscribed()
			}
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

// onLinkUpdate prunes the tables with routes through a link that is
// deleted, down, or without carrier: the kernel drops a link's IPv4 routes
// when it is set down, and the static ones do not come back when it is set
// up again; it deletes the nexthop objects of a link that loses carrier,
// with the routes that use them, without an RTM_DELNEXTHOP; and it marks
// the other routes through such a link down, which holds them back once a
// settle delay has passed (heldBack), when the second prune runs. A link
// that is up and has carrier has the tables with routes held back through
// it read again (kickCarrierUp); one with carrier that is not running
// (dormant) has its tables pruned as well, as IPv6 marks its routes down
// while IPv4 does not. A port leaving a bridge also sends
// RTM_DELLINK (family AF_BRIDGE) and is not a deletion; bridge port events
// of that family say nothing of the link's state.
func (w *RouteWatcher) onLinkUpdate(u netlink.LinkUpdate) {
	if u.Family == unix.AF_BRIDGE {
		return
	}
	ifindex := deletedLinkIndex(u)
	switch u.Header.Type {
	case unix.RTM_DELLINK:
		w.forgetLink(ifindex)
	case unix.RTM_NEWLINK:
		if u.Flags&unix.IFF_UP == 0 || u.Flags&(unix.IFF_RUNNING|unix.IFF_LOWER_UP) == 0 {
			w.noteCarrierLost(ifindex)
			break
		}
		w.kickCarrierUp(ifindex)
		if u.Flags&unix.IFF_RUNNING != 0 {
			return
		}
		// Dormant: IPv4 forwards, and IPv6 marks the routes down, which
		// heldBack waits the settle delay for as for marks it finds alone.
	default:
		return
	}
	w.kickPruneSettled(ifindex)
}

// onAddrUpdate prunes every table when an IPv4 address is deleted: the
// kernel drops the IPv4 routes through the link when it was the link's last,
// and the routes whose preferred source it was, which can go through any
// link. An IPv6 address deletion removes no route silently.
func (w *RouteWatcher) onAddrUpdate(u netlink.AddrUpdate) {
	if u.NewAddr || u.LinkAddress.IP.To4() == nil {
		return
	}
	w.kickPruneSettled(0)
}

// onNexthopUpdate prunes every table when a nexthop object is deleted: the
// kernel deletes the IPv4 routes using it without an RTM_DELROUTE. The link
// a route was recorded with need not be the nexthop's any more (a nexthop
// replaced while net.ipv4.nexthop_compat_mode is 0 sends no route event).
func (w *RouteWatcher) onNexthopUpdate(nexthopUpdate) {
	w.kickPruneSettled(0)
}

// kickPruneSettled is kickPruneLink now and again one to two
// w.settleDelay later (not at all when it is 0). The second prunes of the
// events that come while the timer runs wait for the next timer, so each
// waits at least the delay, and those of one timer run together.
func (w *RouteWatcher) kickPruneSettled(ifindex int) {
	w.kickPruneLink(ifindex)
	w.pruneLater(ifindex)
}

// pruneLater has the tables with routes through ifindex (every table for 0)
// pruned one to two w.settleDelay later (never when it is 0).
func (w *RouteWatcher) pruneLater(ifindex int) {
	if w.settleDelay <= 0 {
		return
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	if w.stopped {
		return
	}
	if w.settleTimer != nil {
		w.settleNext.add(ifindex)
		return
	}
	w.settleArmed.add(ifindex)
	w.settleTimer = time.AfterFunc(w.settleDelay, w.kickSettled)
}

// kickSettled runs the second prunes of the timer that fired, and sets the
// next timer for those of the events that came while it ran.
func (w *RouteWatcher) kickSettled() {
	w.pendingMu.Lock()
	due := w.settleArmed
	w.settleArmed, w.settleNext = w.settleNext, pruneSet{}
	w.settleTimer = nil
	if !w.settleArmed.empty() && !w.stopped {
		w.settleTimer = time.AfterFunc(w.settleDelay, w.kickSettled)
	}
	w.pendingMu.Unlock()
	if due.all {
		w.kickPruneAll()
		return
	}
	for l := range due.links {
		w.kickPruneLink(l)
	}
}

// subscribeNexthops subscribes to the nexthop object group in the calling
// thread's network namespace and sends each deletion to ch until done is
// closed or a receive fails, then closes ch. The netlink library has no
// subscription for this group.
func subscribeNexthops(ch chan<- nexthopUpdate, done <-chan struct{}, o subscribeOpts) error {
	s, err := nl.SubscribeAt(netns.None(), netns.None(), unix.NETLINK_ROUTE, unix.RTNLGRP_NEXTHOP)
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
					ch <- nexthopUpdate{}
				}
			}
		}
	}()
	return nil
}
