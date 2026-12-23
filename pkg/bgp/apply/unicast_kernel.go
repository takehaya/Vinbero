package apply

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

// WatchKernelRoutes writes unicast routes again when the kernel's main table
// changes under them, until stop is called. BGP does not send a route again
// because the kernel dropped it, which it does when the route's interface goes
// down. Call it before routes arrive.
func (a *Applier) WatchKernelRoutes(ctx context.Context) (stop func(), err error) {
	return netlinkwatch.WatchMainRoutes(ctx, a.logger, a.kernelRoutesChanged)
}

// kernelRoutesChanged writes the routes that c says are gone, and those that c
// may have made possible or have hidden the loss of (unicastAffected). Of the
// latter it writes a pending prefix again, and leaves alone any other whose
// route the kernel still holds, so a change that is reported again, as after a
// lost subscription, causes no write for those. When the kernel's routes cannot
// be listed it returns the error, and writes only where c connected a network:
// pending prefixes, and those that can move to a path they prefer. The other
// pending prefixes have their own retries.
//
// One log line sums up the outcome, since one interface can carry many
// prefixes; a prefix that is gone and whose network is connected again can be
// tried, and counted, twice. A route that goes over a less preferred path is
// logged for itself, as ever.
func (a *Applier) kernelRoutesChanged(c netlinkwatch.MainRouteChanges) error {
	written, failed := 0, 0
	var example error
	count := func(p netip.Prefix, wrote bool, err error) {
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
		held, listErr = a.heldUnicast()
		if listErr != nil && c.Missed {
			prefixes = a.unicastAffected(netlinkwatch.MainRouteChanges{Connected: c.Connected})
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
// specific (prefix, gw, ifindex) tuple (for zoned link-local next hops) and
// the wildcard ifindex=0 tuple (for global next hops) are indexed.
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

func (a *Applier) isHeldUnicast(held map[kernelRoute]struct{}, p netip.Prefix, nh netip.Addr) bool {
	if held == nil {
		return true
	}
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

// unicastAffected are the prefixes with a path whose next hop c connected, and
// every prefix with a path when c missed changes.
func (a *Applier) unicastAffected(c netlinkwatch.MainRouteChanges) []netip.Prefix {
	if len(c.Connected) == 0 && !c.Missed {
		return nil
	}
	connected := func(nh netip.Addr) bool {
		bare := nh.WithZone("")
		return slices.ContainsFunc(c.Connected, func(n netip.Prefix) bool { return n.Contains(bare) })
	}
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	hops := make(map[netip.Addr]bool) // many prefixes share few next hops
	var prefixes []netip.Prefix
	for p, paths := range u.paths {
		for _, up := range paths {
			nh := up.nextHop
			yes, known := hops[nh]
			if !known {
				yes = c.Missed || connected(nh)
				hops[nh] = yes
			}
			if yes {
				prefixes = append(prefixes, p)
				break
			}
		}
	}
	return prefixes
}

// restoreUnicast writes p's route if it is missing or pending, or moves it to a
// more preferred path the kernel takes now, and reports whether it wrote one.
// held is nil when what the kernel holds is not known; the route last written
// then counts as held.
func (a *Applier) restoreUnicast(p netip.Prefix, held map[kernelRoute]struct{}) (wrote bool, err error) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) == 0 {
		return false, nil // withdrawn since the caller listed p
	}
	nh, installed := u.installed[p]
	_, pending := u.pending[p]
	if installed && !pending && a.isHeldUnicast(held, p, nh) {
		return a.moveToPreferredLocked(p, nh)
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
	for _, hop := range a.unicast.nextHops(p) {
		if hop == nh {
			break
		}
		r, err := a.buildUnicastRoute(p, hop)
		if err != nil {
			refused = append(refused, fmt.Errorf("next hop %s: %w", hop, err))
			continue
		}
		err = a.fib.Add(r)
		switch {
		case err == nil:
			a.unicastInstalledLocked(p, hop, refused)
			return true, nil
		case gatewayRefused(err):
			refused = append(refused, fmt.Errorf("next hop %s: %w", hop, err))
		default: // what the kernel holds is not known any more
			err = a.writeUnicastLocked(p)
			return err == nil, err
		}
	}
	return false, nil
}

// gatewayRefused reports whether err is the kernel's answer to a gateway it
// does not take, which leaves its routes as they were: one that is not
// reachable, or is an address of this node (EINVAL).
func gatewayRefused(err error) bool {
	return slices.ContainsFunc([]error{unix.EHOSTUNREACH, unix.ENETUNREACH, unix.ENETDOWN, unix.EINVAL},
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
	delete(u.installed, p)
	err := a.writeUnicastLocked(p)
	return err == nil, err
}
