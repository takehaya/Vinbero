package apply

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

// WatchKernelRoutes writes unicast routes again when the kernel's main table
// changes under them, until stop is called. BGP does not send a route again
// because the kernel dropped it, which it does when the route's interface goes
// down. It also keeps the copy of the main table that next hops are resolved
// over (buildUnicastRoute), of each family while a path has a next hop of it
// (netlinkwatch.MainTable), and moves a route when the route its next hop
// resolves over changes. Call it before routes arrive.
func (a *Applier) WatchKernelRoutes(ctx context.Context) (stop func(), err error) {
	table := netlinkwatch.NewMainTable()
	a.setNextHopResolver(table)
	stopWatch, err := netlinkwatch.WatchMainRoutes(ctx, a.logger, table, a.kernelRoutesChanged)
	if err != nil {
		a.setNextHopResolver(nil)
		return nil, err
	}
	return func() {
		stopWatch()
		a.setNextHopResolver(nil)
	}, nil
}

func (a *Applier) setNextHopResolver(r nextHopResolver) {
	a.unicast.mu.Lock()
	defer a.unicast.mu.Unlock()
	a.unicast.setResolver(r)
}

// kernelRoutesChanged writes the routes that c says are gone, and those that c
// may have made possible, moved or have hidden the loss of (unicastAffected).
// Of the latter it writes a pending prefix again, and a prefix whose next hop
// resolves to other gateways now, and leaves alone any other whose route the
// kernel still holds, so a change that is reported again, as after a lost
// subscription, causes no write for those. The kernel's routes are listed only
// when c connected a network or missed changes, which is when a route may be
// gone without a report. When they cannot be listed it returns the error, and
// after missed changes writes only behind the networks c names: pending
// prefixes, those that can move to a path they prefer, and those whose next
// hop resolves to other gateways. The other pending prefixes have their own
// retries.
//
// One log line sums up the outcome, since one interface can carry many
// prefixes; a prefix that is gone and whose network is connected again can be
// tried, and counted, twice. A route that goes over a less preferred path is
// logged for itself, as ever.
func (a *Applier) kernelRoutesChanged(c netlinkwatch.MainRouteChanges) error {
	written, failed := 0, 0
	var example error
	count := func(p netip.Prefix, wrote bool, err error) {
		if errors.Is(err, errAwaitingCopy) {
			return // written again once the copy of the main table is filled
		}
		if err != nil {
			failed++
			example = fmt.Errorf("%s: %w", p, err)
		} else if wrote {
			written++
		}
	}
	for _, p := range c.Gone {
		wrote, err := a.kernelRouteGone(p)
		count(p, wrote, err)
	}
	var listErr error
	if prefixes := a.unicastAffected(c); len(prefixes) > 0 {
		var held map[kernelRoute]struct{}
		if c.Missed || len(c.Connected) > 0 {
			held, listErr = a.heldUnicast()
		}
		if listErr != nil && c.Missed {
			prefixes = a.unicastAffected(netlinkwatch.MainRouteChanges{Connected: c.Connected, LinkLocal: c.LinkLocal, Changed: c.Changed})
		}
		for _, p := range prefixes {
			wrote, err := a.restoreUnicast(p, held)
			count(p, wrote, err)
		}
	}
	const msg = "wrote unicast routes again after a change of the kernel's routes"
	switch {
	case failed > 0:
		a.logger.Warn(msg, zap.Int("written", written), zap.Int("failed", failed), zap.NamedError("last_error", example))
	case written > 0:
		a.logger.Info(msg, zap.Int("written", written))
	}
	return listErr
}

// heldUnicast are the routes the kernel holds, by each next hop. Both the
// specific (prefix, gw, ifindex) tuple (for zoned link-local next hops and
// resolved gateways) and the wildcard ifindex=0 tuple (for global next hops)
// are indexed.
func (a *Applier) heldUnicast() (map[kernelRoute]struct{}, error) {
	routes, err := a.fib.List()
	if err != nil {
		return nil, err
	}
	held := make(map[kernelRoute]struct{}, len(routes)*2)
	for _, r := range routes {
		for _, nh := range r.NextHops {
			held[kernelRoute{r.Prefix, nh.Gw, nh.Ifindex}] = struct{}{}
			held[kernelRoute{r.Prefix, nh.Gw, 0}] = struct{}{}
		}
	}
	return held, nil
}

// kernelRoute is a route as restoreUnicast looks for it in the kernel.
type kernelRoute struct {
	prefix  netip.Prefix
	gw      netip.Addr
	ifindex int
}

// isHeldUnicast reports whether the kernel holds p's route r: over each of
// the gateways r was resolved to, on their interfaces, or over r's next hop.
func (a *Applier) isHeldUnicast(held map[kernelRoute]struct{}, p netip.Prefix, r unicastRoute) bool {
	if held == nil {
		return true
	}
	if len(r.via) > 0 {
		return !slices.ContainsFunc(r.via, func(nh fib.NextHop) bool {
			_, ok := held[kernelRoute{p, nh.Gw, nh.Ifindex}]
			return !ok
		})
	}
	nh := r.hop
	if zone := nh.Zone(); zone != "" {
		resolve := a.resolveIface
		if resolve == nil {
			resolve = defaultResolveIface
		}
		ifi, err := resolve(zone)
		if err != nil {
			return false
		}
		_, ok := held[kernelRoute{p, nh.WithZone(""), ifi}]
		return ok
	}
	_, ok := held[kernelRoute{p, nh, 0}]
	return ok
}

// linkLocalNet holds every IPv6 link-local address.
var linkLocalNet = netip.MustParsePrefix("fe80::/10")

// unicastAffected are the prefixes with a path whose next hop, or a gateway
// it resolved to at the prefix's last write, is in a network c connected (an
// IPv6 link-local gateway only on the link c names in LinkLocal);
// those with a path whose next hop is in a network c changed the routes of
// and resolves to other gateways now (resolvesAgain), found through the
// indexes; and every prefix with a path when c missed changes.
func (a *Applier) unicastAffected(c netlinkwatch.MainRouteChanges) []netip.Prefix {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if c.Missed {
		return slices.Collect(maps.Keys(u.paths))
	}
	seen := make(map[netip.Prefix]struct{})
	var prefixes []netip.Prefix
	over := func(x *hopIndex) func(netip.Addr) {
		return func(addr netip.Addr) {
			for p := range x.prefixes[addr] {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					prefixes = append(prefixes, p)
				}
			}
		}
	}
	for _, n := range c.Connected {
		u.byHop.within(n, over(&u.byHop))
		if !n.Addr().Is6() || !n.Addr().IsLinkLocalUnicast() {
			u.byGateway.within(n, over(&u.byGateway))
		}
	}
	for _, i := range c.LinkLocal {
		zone := strconv.Itoa(i)
		u.byGateway.within(linkLocalNet, func(gw netip.Addr) {
			if gw.Zone() == zone {
				over(&u.byGateway)(gw)
			}
		})
	}
	for _, n := range c.Changed {
		u.byHop.within(n, func(nh netip.Addr) {
			if u.resolvesAgain(nh) {
				over(&u.byHop)(nh)
			}
		})
	}
	return prefixes
}

// restoreUnicast writes p's route if it is missing or pending, or if its next
// hop resolves to other gateways now, or moves it to a more preferred path
// the kernel takes now, and reports whether it wrote one. held is nil when
// what the kernel holds is not known; the route last written then counts as
// held.
func (a *Applier) restoreUnicast(p netip.Prefix, held map[kernelRoute]struct{}) (wrote bool, err error) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) == 0 {
		return false, nil // withdrawn since the caller listed p
	}
	r, installed := u.installed[p]
	_, pending := u.pending[p]
	if installed && !pending && a.isHeldUnicast(held, p, r) && slices.Equal(r.via, u.resolved(r.hop)) {
		return a.moveToPreferredLocked(p, r.hop)
	}
	err = a.writeUnicastLocked(p)
	return err == nil, err
}

// moveToPreferredLocked moves p's route to a path p prefers to the one over nh,
// which the route uses, and reports whether it did. A next hop the kernel
// refuses leaves the route as it is, so it is not written again. Callers hold
// a.unicast.mu.
func (a *Applier) moveToPreferredLocked(p netip.Prefix, nh netip.Addr) (bool, error) {
	var refused []error
	var tried []fib.NextHop
	for _, hop := range a.unicast.nextHops(p) {
		if hop == nh {
			break
		}
		waits := a.unicast.waits(hop)
		r, via, err := a.buildUnicastRoute(p, hop)
		if err != nil {
			refused = append(refused, fmt.Errorf("next hop %s: %w", hop, err))
			continue
		}
		tried = append(tried, via...)
		err = a.fib.Add(r)
		switch {
		case err == nil:
			a.unicastInstalledLocked(p, unicastRoute{hop: hop, via: via}, refused, false)
			a.unicast.setGateways(p, tried)
			return true, nil
		case gatewayRefused(err):
			refused = append(refused, refusal(hop, err, waits))
		default: // what the kernel holds is not known any more
			err = a.writeUnicastLocked(p)
			return err == nil, err
		}
	}
	a.unicast.setGateways(p, tried)
	a.unwarnedRefusedLocked(p, nh, refused)
	return false, nil
}

// gatewayRefused reports whether err is the kernel's answer to a gateway it
// does not take, which leaves its routes as they were: one that is not
// reachable, or is an address of this node (EINVAL).
func gatewayRefused(err error) bool {
	return slices.ContainsFunc([]error{unix.EHOSTUNREACH, unix.ENETUNREACH, unix.ENETDOWN, unix.EINVAL},
		func(target error) bool { return errors.Is(err, target) })
}

// writeRetryable reports whether err is a failure of a route write that the
// same write can get past later: the socket's buffer or the kernel's memory
// ran short, the request was interrupted or timed out, or the kernel was busy.
// Any other error, such as a route the netlink library refuses to encode,
// fails again the same way.
func writeRetryable(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) ||
		slices.ContainsFunc([]error{unix.ENOBUFS, unix.ENOMEM, unix.EAGAIN, unix.EINTR, unix.EBUSY, unix.ETIMEDOUT},
			func(target error) bool { return errors.Is(err, target) })
}

// kernelRouteGone writes p's route again after the kernel reported it removed,
// over another path's next hop if the first is not reachable any more, and
// reports whether it did. After a removal this applier made, p has no path.
// When p was installed again since, the same route is written once more.
func (a *Applier) kernelRouteGone(p netip.Prefix) (bool, error) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) == 0 {
		return false, nil
	}
	u.dropInstalled(p)
	err := a.writeUnicastLocked(p)
	return err == nil, err
}
