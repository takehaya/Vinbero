package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"golang.org/x/sys/unix"
)

// downFor is the default MainTable.downFor.
const downFor = 10 * time.Second

// familyWatch follows the copy of one family of a MainTable. It is used by
// run only, but for sub and listing, which log.
type familyWatch struct {
	name    string
	sub     *netlinksub.State
	listing *netlinksub.Listing
	// stop ends the subscription of a copy kept (startCopy), nil when none
	// is; done is closed once it has ended. subscribed is set while the
	// subscription is open: the copy is listed only then, as events missed
	// otherwise would leave it stale.
	stop       func()
	done       chan struct{}
	subscribed atomic.Bool
	// again fires for the next attempt of a failed listing, dropAt when the
	// copy is to be dropped because no next hop of the family is held.
	again, dropAt <-chan time.Time
}

func newFamilyWatch(logger *zap.Logger, name string) familyWatch {
	return familyWatch{
		name:    name,
		sub:     netlinksub.New(logger, "main table copy "+name),
		listing: netlinksub.NewListing(logger, "main table copy "+name),
	}
}

// steerCopies starts the copy of each family a next hop is held of, and
// drops one whose next hops were all released keepFor ago, or, with ending
// set, every copy. dropDue are the families whose dropAt fired.
func (w *mainRouteWatch) steerCopies(ctx context.Context, dropDue [2]bool, ending bool) {
	if w.table == nil {
		return
	}
	for fam := range w.fams {
		f := &w.fams[fam]
		held := !ending && w.table.holds(fam)
		switch {
		case held && f.stop == nil:
			w.startCopy(ctx, fam)
		case held:
			f.dropAt = nil
		case f.stop == nil:
		case ending || dropDue[fam]:
			w.dropCopy(fam)
		case f.dropAt == nil:
			f.dropAt = time.After(w.table.keepFor)
		}
	}
}

// startCopy subscribes to the routes of family fam, and has the family listed
// once subscribed.
func (w *mainRouteWatch) startCopy(ctx context.Context, fam int) {
	f := &w.fams[fam]
	ctx, f.stop = context.WithCancel(ctx)
	f.done = make(chan struct{})
	w.logger.Info("keeping a copy of the main table to resolve next hops over", zap.String("family", f.name))
	go func(done chan struct{}) {
		defer close(done)
		keepSubscribed(ctx, f.sub, func() (<-chan mainUpdate, chan struct{}, error) { return w.subscribeTable(fam) },
			func(ctx context.Context, updates <-chan mainUpdate) {
				w.readTable(ctx, fam, updates)
				f.subscribed.Store(false)
			},
			func() {
				f.subscribed.Store(true)
				w.requestListing(fam, false)
			})
	}(f.done)
}

// dropCopy ends the subscription of family fam and drops its copy.
func (w *mainRouteWatch) dropCopy(fam int) {
	f := &w.fams[fam]
	f.stop()
	<-f.done
	f.stop, f.done, f.again, f.dropAt = nil, nil, nil, nil
	f.subscribed.Store(false)
	w.table.drop(fam)
	w.logger.Info("dropped the copy of the main table: no next hop to resolve over it", zap.String("family", f.name))
}

// keepSubscribed subscribes with open until it succeeds, and then, until ctx
// ends, reads the subscription with read, and subscribes again each time it
// ends; opened is called after each successful subscribe.
func keepSubscribed[T any](ctx context.Context, s *netlinksub.State, open func() (<-chan T, chan struct{}, error),
	read func(context.Context, <-chan T), opened func()) {
	updates, end, err := open()
	for err != nil {
		if !netlinksub.Wait(ctx.Done(), s.Failed(err)) {
			return
		}
		updates, end, err = open()
	}
	s.Restored()
	for {
		opened()
		read(ctx, updates)
		close(end)
		go drain(updates)
		if ctx.Err() != nil || !s.Again(ctx.Done(), func() (err error) {
			updates, end, err = open()
			return err
		}) {
			return
		}
	}
}

// routeGroups are the route groups of the families.
var routeGroups = [2]uint{unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE}

// subscribeTable opens a subscription to the routes of family fam, whose
// messages are decoded here (decodeMainMsg); closing end ends it. A message
// that cannot be decoded has the family listed again.
func (w *mainRouteWatch) subscribeTable(fam int) (<-chan mainUpdate, chan struct{}, error) {
	s, err := nl.SubscribeAt(w.ns, netns.None(), unix.NETLINK_ROUTE, routeGroups[fam])
	if err != nil {
		return nil, nil, fmt.Errorf("subscribe to the main routing table: %w", err)
	}
	if err := netlinksub.SetReceiveBuffer(s, 1<<20); err != nil {
		s.Close()
		return nil, nil, fmt.Errorf("subscribe to the main routing table: %w", err)
	}
	updates, end := make(chan mainUpdate, 256), make(chan struct{})
	go func() {
		<-end
		s.Close()
	}()
	sub := w.fams[fam].sub
	go func() {
		defer close(updates)
		for {
			msgs, from, err := s.Receive()
			if err != nil {
				sub.OnError(err)
				return
			}
			if from.Pid != nl.PidKernel {
				continue
			}
			for _, m := range msgs {
				w.receiveTable(fam, m.Header.Type, m.Header.Flags, m.Data, updates)
			}
		}
	}()
	return updates, end, nil
}

// receiveTable decodes a route event of family fam and sends it on updates.
func (w *mainRouteWatch) receiveTable(fam int, typ, flags uint16, data []byte, updates chan<- mainUpdate) {
	if typ != unix.RTM_NEWROUTE && typ != unix.RTM_DELROUTE {
		return
	}
	msg, ok, err := decodeMainMsg(data)
	if err != nil {
		w.fams[fam].sub.OnError(err)
		w.requestListing(fam, false)
		return
	}
	if ok && msgFamily(&msg) == fam {
		updates <- mainUpdate{typ: typ, nlflags: flags, msg: msg}
	}
}

// readTable applies the route events of family fam to the table until
// updates is closed or ctx ends.
func (w *mainRouteWatch) readTable(ctx context.Context, fam int, updates <-chan mainUpdate) {
	for {
		select {
		case <-ctx.Done():
			return
		case u, ok := <-updates:
			if !ok {
				return
			}
			p, ok := w.table.Update(u)
			if !ok {
				continue // not a route of the copy
			}
			w.add(MainRouteChanges{Changed: []netip.Prefix{p}})
			if u.typ == unix.RTM_NEWROUTE && w.overDownLink(fam, u.msg.hops) {
				w.requestListing(fam, true)
			}
		}
	}
}

// linkDown is when a link was last set down or deleted, and whether it still
// is.
type linkDown struct {
	at   time.Time
	down bool
}

// markLink records that a link was set down or deleted, or is up again. A
// link up again stays recorded until downFor has passed: the event of a
// route the kernel removed while it was down may still come. The links
// recorded before that are forgotten.
func (w *mainRouteWatch) markLink(ifindex int, down bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	maps.DeleteFunc(w.down, func(_ int, d linkDown) bool { return time.Since(d.at) >= w.table.downFor })
	if down {
		w.down[ifindex] = linkDown{at: time.Now(), down: true}
	} else if d, ok := w.down[ifindex]; ok {
		d.down = false
		w.down[ifindex] = d
	}
}

// markAddrDeleted records that an IPv4 address of a link was deleted, which
// may remove the IPv4 routes over it without an event, as markLink does for
// a link set down; the IPv6 routes over it stay.
func (w *mainRouteWatch) markAddrDeleted(ifindex int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	maps.DeleteFunc(w.addrGone, func(_ int, at time.Time) bool { return time.Since(at) >= w.table.downFor })
	w.addrGone[ifindex] = time.Now()
}

// forgetAddrDeleted forgets the IPv4 address deletions of a link that a
// lookup found an address on (lookUpAddrs).
func (w *mainRouteWatch) forgetAddrDeleted(ifindex int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.addrGone, ifindex)
}

// overDownLink reports whether one of hops, of a route of family fam, goes
// over a link set down or deleted lately, or for IPv4 over one that lost an
// IPv4 address lately (markAddrDeleted), whose routes the kernel removes
// without an event; the route may be gone already.
func (w *mainRouteWatch) overDownLink(fam int, hops []mainHop) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, h := range hops {
		if h.dead {
			continue
		}
		if d, ok := w.down[int(h.ifindex)]; ok && time.Since(d.at) < w.table.downFor {
			return true
		}
		if at, ok := w.addrGone[int(h.ifindex)]; ok && fam == 0 && time.Since(at) < w.table.downFor {
			return true
		}
	}
	return false
}

// downLinks are the links set down or deleted lately that are not up again,
// and forgets those set down before downFor.
func (w *mainRouteWatch) downLinks() []int {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []int
	for i, d := range w.down {
		if time.Since(d.at) >= w.table.downFor {
			delete(w.down, i)
			continue
		}
		if d.down {
			out = append(out, i)
		}
	}
	return out
}

// listCopies lists each family of relist whose copy is kept, and adds to c
// the prefixes whose routes the listing changed. A failed listing of a family
// is tried again after a wait (familyWatch.again). recheck are the families
// whose copy still has a live route over a link set down lately: the kernel
// may not have removed it yet.
func (w *mainRouteWatch) listCopies(c *MainRouteChanges, relist [2]bool) (recheck [2]bool) {
	for fam := range w.fams {
		f := &w.fams[fam]
		if !relist[fam] || f.stop == nil || !f.subscribed.Load() {
			continue
		}
		w.table.beginListing(fam)
		routes, err := listMainTable(familyAF(fam))
		changed, removed := w.table.endListing(fam, routes, err == nil)
		c.Changed = append(c.Changed, changed...)
		if err == nil && removed {
			err = errRemovedWhileListed // listed again after the listing's waits, which grow while routes keep going
		}
		f.again = f.listing.Result(err)
		for _, i := range w.downLinks() {
			recheck[fam] = recheck[fam] || w.table.hasLink(fam, i, true)
		}
	}
	return recheck
}

// errRemovedWhileListed is why a listing is made again (endListing).
var errRemovedWhileListed = errors.New("a route was removed during the listing, which may have skipped another")

// listMainTable lists the routes of the main table of address family af,
// again while the dump is interrupted. The kernel marks no route dump so
// (endListing says what it does instead), so a listing of a table that
// changes all the time still ends, and fills the copy.
func listMainTable(af int) ([]mainMsg, error) {
	var err error
	for range listAttempts {
		var routes []mainMsg
		if routes, err = dumpMainTable(af); !errors.Is(err, netlink.ErrDumpInterrupted) {
			if err != nil {
				return nil, fmt.Errorf("list the main routing table: %w", err)
			}
			return routes, nil
		}
	}
	return nil, fmt.Errorf("list the main routing table: %w", err)
}

// listAttempts bounds how often listMainTable reads the table.
const listAttempts = 5

// dumpMainTable dumps the main table's routes of address family af, decoded
// by decodeMainMsg. The
// request asks for strict checking (NETLINK_GET_STRICT_CHK), under which the
// kernel sends the main table only; a kernel that refuses it sends every
// table, and the table copies the main one's routes only.
func dumpMainTable(af int) ([]mainMsg, error) {
	sock, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer sock.Close()
	_ = unix.SetsockoptInt(sock.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: sock}}
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: uint8(af), Table: unix.RT_TABLE_MAIN}})
	msgs, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWROUTE)
	if err != nil {
		return nil, err
	}
	routes := make([]mainMsg, 0, len(msgs))
	for _, m := range msgs {
		msg, ok, err := decodeMainMsg(m)
		if err != nil {
			return nil, err
		}
		if ok {
			routes = append(routes, msg)
		}
	}
	return routes, nil
}
