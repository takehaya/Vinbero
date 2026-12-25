package netlinkwatch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// downFor is how long a link set down or deleted is remembered: a route over
// it that the copy takes in meanwhile has the table listed again.
const downFor = 10 * time.Second

// subscribeCopy opens the subscriptions the MainTable is kept from, and
// returns the loops that follow them.
func (w *mainRouteWatch) subscribeCopy() ([]func(context.Context), error) {
	routes, routesEnd, err := w.subscribeTable()
	if err != nil {
		return nil, err
	}
	links, linksEnd, err := w.subscribeLinks()
	if err != nil {
		close(routesEnd)
		go drain(routes)
		return nil, err
	}
	return []func(context.Context){
		func(ctx context.Context) { w.followTable(ctx, routes, routesEnd) },
		func(ctx context.Context) { w.followLinks(ctx, links, linksEnd) },
	}, nil
}

// subscribeTable opens a route subscription of its own, whose messages are
// decoded here (decodeMainMsg); closing end ends it. A message that cannot be
// decoded has the table listed again.
func (w *mainRouteWatch) subscribeTable() (<-chan mainUpdate, chan struct{}, error) {
	s, err := nl.SubscribeAt(w.ns, netns.None(), unix.NETLINK_ROUTE, unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE)
	if err != nil {
		return nil, nil, fmt.Errorf("subscribe to the main routing table: %w", err)
	}
	if err := s.SetReceiveBufferSize(1<<20, false); err != nil {
		s.Close()
		return nil, nil, fmt.Errorf("subscribe to the main routing table: %w", err)
	}
	updates, end := make(chan mainUpdate, 256), make(chan struct{})
	go func() {
		<-end
		s.Close()
	}()
	go func() {
		defer close(updates)
		for {
			msgs, from, err := s.Receive()
			if err != nil {
				w.tableSub.OnError(err)
				return
			}
			if from.Pid != nl.PidKernel {
				continue
			}
			for _, m := range msgs {
				w.receiveTable(m.Header.Type, m.Header.Flags, m.Data, updates)
			}
		}
	}()
	return updates, end, nil
}

// receiveTable decodes a route event and sends it on updates.
func (w *mainRouteWatch) receiveTable(typ, flags uint16, data []byte, updates chan<- mainUpdate) {
	if typ != unix.RTM_NEWROUTE && typ != unix.RTM_DELROUTE {
		return
	}
	msg, ok, err := decodeMainMsg(data)
	if err != nil {
		w.tableSub.OnError(err)
		w.requestListing()
		return
	}
	if ok {
		updates <- mainUpdate{typ: typ, nlflags: flags, msg: msg}
	}
}

// followTable applies the route events to the table until ctx ends, and
// subscribes again each time the subscription ends; the table is listed
// again then.
func (w *mainRouteWatch) followTable(ctx context.Context, updates <-chan mainUpdate, end chan struct{}) {
	for {
		w.readTable(ctx, updates)
		close(end)
		go drain(updates)
		if ctx.Err() != nil || !w.tableSub.Again(ctx.Done(), func() (err error) {
			updates, end, err = w.subscribeTable()
			return err
		}) {
			return
		}
		w.requestListing()
	}
}

func (w *mainRouteWatch) readTable(ctx context.Context, updates <-chan mainUpdate) {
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
			if u.typ == unix.RTM_NEWROUTE && w.overDownLink(u.msg.hops) {
				w.requestListing()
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
	maps.DeleteFunc(w.down, func(_ int, d linkDown) bool { return time.Since(d.at) >= downFor })
	if down {
		w.down[ifindex] = linkDown{at: time.Now(), down: true}
	} else if d, ok := w.down[ifindex]; ok {
		d.down = false
		w.down[ifindex] = d
	}
}

// overDownLink reports whether one of hops goes over a link set down or
// deleted lately, whose routes the kernel removes without an event; the
// route may be gone already.
func (w *mainRouteWatch) overDownLink(hops []mainHop) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, h := range hops {
		if d, ok := w.down[h.ifindex]; ok && !h.dead && time.Since(d.at) < downFor {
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
		if time.Since(d.at) >= downFor {
			delete(w.down, i)
			continue
		}
		if d.down {
			out = append(out, i)
		}
	}
	return out
}

// listFirst fills the table before WatchMainRoutes returns, and reports
// whether it is to be listed again settleDelay later (listAgain). When the
// listing fails, the first call of handle has Missed set, and lists it again.
func (w *mainRouteWatch) listFirst() (recheck bool) {
	if w.table == nil {
		return false
	}
	var c MainRouteChanges
	recheck, err := w.listAgain(&c)
	if err != nil {
		w.logger.Warn("list the main routing table; next hops are given to the kernel unresolved until it is listed", zap.Error(err))
		w.add(MainRouteChanges{Missed: true})
	}
	return recheck
}

// listAgain lists the table into w.table, and adds to c the prefixes whose
// routes the listing changed. recheck is set when the table still has a live
// route over a link set down lately: the kernel may not have removed it yet.
func (w *mainRouteWatch) listAgain(c *MainRouteChanges) (recheck bool, err error) {
	if w.table == nil {
		return false, nil
	}
	w.table.beginListing()
	routes, err := listMainTable()
	c.Changed = append(c.Changed, w.table.endListing(routes, err == nil)...)
	for _, i := range w.downLinks() {
		recheck = recheck || w.table.HasLink(i, true)
	}
	return recheck, err
}

// listMainTable lists the IPv4 and IPv6 routes of the main table, again while
// the kernel interrupts the dump, which it does when the table changes
// meanwhile.
func listMainTable() ([]mainMsg, error) {
	var err error
	for range listAttempts {
		var routes []mainMsg
		if routes, err = dumpMainTable(); !errors.Is(err, netlink.ErrDumpInterrupted) {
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

// dumpMainTable dumps the main table's routes, decoded by decodeMainMsg. The
// request asks for strict checking (NETLINK_GET_STRICT_CHK), under which the
// kernel sends the main table only; a kernel that refuses it sends every
// table, and the table copies the main one's routes only.
func dumpMainTable() ([]mainMsg, error) {
	sock, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open a route socket: %w", err)
	}
	defer sock.Close()
	_ = unix.SetsockoptInt(sock.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	req := nl.NewNetlinkRequest(unix.RTM_GETROUTE, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: sock}}
	req.AddData(&nl.RtMsg{RtMsg: unix.RtMsg{Family: unix.AF_UNSPEC, Table: unix.RT_TABLE_MAIN}})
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
