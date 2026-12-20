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
// latter it leaves alone what the kernel still holds, so a change that is
// reported again, as after a lost subscription, causes no write. It returns an
// error when the kernel's routes could not be listed; the routes known to be
// wrong are written all the same.
func (a *Applier) kernelRoutesChanged(c netlinkwatch.MainRouteChanges) error {
	for _, p := range c.Gone {
		a.kernelRouteGone(p)
	}
	prefixes := a.unicastAffected(c)
	if len(prefixes) == 0 {
		return nil
	}
	routes, err := a.fib.List()
	var held map[kernelRoute]struct{}
	if err == nil {
		held = make(map[kernelRoute]struct{}, len(routes))
		for _, r := range routes {
			for _, nh := range r.NextHops {
				held[kernelRoute{r.Prefix, nh.Gw}] = struct{}{}
			}
		}
	}
	written, failed := 0, 0
	var example error
	for _, p := range prefixes {
		wrote, err := a.restoreUnicast(p, held)
		if err != nil {
			failed++
			example = fmt.Errorf("%s: %w", p, err)
		} else if wrote {
			written++
		}
	}
	if written+failed > 0 {
		a.logger.Info("wrote unicast routes again after a change of the kernel's routes",
			zap.Int("written", written), zap.Int("failed", failed), zap.NamedError("last_error", example))
	}
	return err
}

// kernelRoute is a route as restoreUnicast looks for it in the kernel.
type kernelRoute struct {
	prefix netip.Prefix
	gw     netip.Addr
}

// unicastAffected are the prefixes with a path whose next hop c connected, and
// every prefix with a path when c missed changes.
func (a *Applier) unicastAffected(c netlinkwatch.MainRouteChanges) []netip.Prefix {
	if len(c.Connected) == 0 && !c.Missed {
		return nil
	}
	connected := func(nh netip.Addr) bool {
		return slices.ContainsFunc(c.Connected, func(n netip.Prefix) bool { return n.Contains(nh) })
	}
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	hops := make(map[netip.Addr]bool) // many prefixes share few next hops
	var prefixes []netip.Prefix
	for p, paths := range u.paths {
		for _, nh := range paths {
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
	_, has := held[kernelRoute{p, nh}]
	if installed && !pending && (has || held == nil) {
		return a.moveToPreferredLocked(p, nh)
	}
	err = a.writeUnicastLocked(p)
	return err == nil, err
}

// moveToPreferredLocked moves p's route to a path p prefers to the one over nh,
// which the route uses, and reports whether it did. A next hop the kernel
// refuses as unreachable leaves the route as it is, so it is not written again.
// Callers hold a.unicast.mu.
func (a *Applier) moveToPreferredLocked(p netip.Prefix, nh netip.Addr) (bool, error) {
	for _, hop := range a.unicast.nextHops(p) {
		if hop == nh {
			break
		}
		err := a.fib.Add(unicastRoute(p, hop))
		switch {
		case err == nil:
			a.unicast.installed[p] = hop
			return true, nil
		case errors.Is(err, unix.EHOSTUNREACH), errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.ENETDOWN):
		default: // what the kernel holds is not known any more
			err = a.writeUnicastLocked(p)
			return err == nil, err
		}
	}
	return false, nil
}

// kernelRouteGone writes p's route again after the kernel reported it removed,
// over another path's next hop if the first is not reachable any more. After a
// removal this applier made, p has no path. When p was installed again since,
// the same route is written once more.
func (a *Applier) kernelRouteGone(p netip.Prefix) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) == 0 {
		return
	}
	delete(u.installed, p)
	prefix := zap.String("prefix", p.String())
	if err := a.writeUnicastLocked(p); err != nil {
		a.logger.Warn("the kernel dropped a unicast route, and it cannot be installed again yet", prefix, zap.Error(err))
		return
	}
	a.logger.Info("unicast route the kernel dropped installed again", prefix, zap.Stringer("nexthop", u.installed[p]))
}
