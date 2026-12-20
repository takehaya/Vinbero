package apply

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"go.uber.org/zap"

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

// restoreUnicast writes p's route unless it is the one p prefers and the kernel
// holds it, and reports whether it did. held is nil when what the kernel holds
// is not known; the preferred route then counts as held.
func (a *Applier) restoreUnicast(p netip.Prefix, held map[kernelRoute]struct{}) (wrote bool, err error) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.paths[p]) == 0 {
		return false, nil // withdrawn since the caller listed p
	}
	if u.routed(p) {
		if _, ok := held[kernelRoute{p, u.installed[p]}]; ok || held == nil {
			return false, nil
		}
	}
	err = a.writeUnicastLocked(p)
	return err == nil, err
}

// kernelRouteGone writes p's route again after the kernel reported it removed,
// over another path's next hop if the first is not reachable any more. A
// removal this applier made finds p not installed. One that p was installed
// again since writes the same route once more.
func (a *Applier) kernelRouteGone(p netip.Prefix) {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.installed[p]; !ok {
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
