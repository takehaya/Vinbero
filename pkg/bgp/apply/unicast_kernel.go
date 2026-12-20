package apply

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

// onLinkProtocols are the protocols of the routes that can make a next hop
// directly connected, which the kernel asks of a gateway: those of the
// addresses, of router advertisements, and those an operator adds. Routing
// daemons are left out: theirs go over a gateway, and there can be very many.
var onLinkProtocols = []int{unix.RTPROT_KERNEL, unix.RTPROT_RA, unix.RTPROT_BOOT, unix.RTPROT_STATIC}

// routeSink adapts a function to netlinkwatch.RouteSink.
type routeSink func(prefix netip.Prefix, added bool)

func (f routeSink) OnRoute(_ uint32, prefix netip.Prefix, added bool) { f(prefix, added) }

// WatchKernelRoutes writes unicast routes again when the kernel's main table
// changes under them, until stop is called. BGP does not send a route again
// because the kernel dropped it, which it does when the route's interface goes
// down. Call it before routes arrive. It needs two watchers, since a sink is
// not told the protocol of a route.
func (a *Applier) WatchKernelRoutes(ctx context.Context) (stop func(), err error) {
	gone := netlinkwatch.NewRouteWatcher(routeSink(func(p netip.Prefix, added bool) {
		if !added {
			a.kernelRouteGone(p)
		}
	}), a.logger)
	onLink := netlinkwatch.NewRouteWatcher(routeSink(func(p netip.Prefix, added bool) {
		if added {
			a.networkConnected(p)
		}
	}), a.logger)
	gone.RegisterProtocols(unix.RT_TABLE_MAIN, unix.RTPROT_BGP)
	onLink.RegisterProtocols(unix.RT_TABLE_MAIN, onLinkProtocols...)
	if err := gone.Start(ctx); err != nil {
		return nil, fmt.Errorf("watch the kernel's BGP routes: %w", err)
	}
	if err := onLink.Start(ctx); err != nil {
		gone.Stop()
		return nil, fmt.Errorf("watch the kernel's connected routes: %w", err)
	}
	return func() {
		onLink.Stop()
		gone.Stop()
	}, nil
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

// networkConnected writes the routes of every prefix that has a path with its
// next hop in network, which the kernel reported as connected: those it could
// not install before, those on a less preferred path meanwhile, and those the
// kernel dropped without reporting it (net.ipv6.route.skip_notify_on_dev_down,
// or a lost event). The lock is taken per prefix, as in the unicast pass.
func (a *Applier) networkConnected(network netip.Prefix) {
	if network.Bits() == 0 {
		return // a default route connects no gateway
	}
	u := a.unicast
	u.mu.Lock()
	var prefixes []netip.Prefix
	for p, paths := range u.paths {
		for _, nh := range paths {
			if network.Contains(nh) {
				prefixes = append(prefixes, p)
				break
			}
		}
	}
	u.mu.Unlock()
	if len(prefixes) == 0 {
		return
	}
	failed := 0
	var example error
	for _, p := range prefixes {
		if err := a.rewriteVia(p, network); err != nil {
			failed++
			example = fmt.Errorf("%s: %w", p, err)
		}
	}
	a.logger.Info("wrote the unicast routes over a network that is connected again",
		zap.Stringer("network", network), zap.Int("routes", len(prefixes)), zap.Int("failed", failed),
		zap.NamedError("last_error", example))
}

// rewriteVia writes p again if it still has a path over network.
func (a *Applier) rewriteVia(p, network netip.Prefix) error {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	if !slices.ContainsFunc(u.nextHops(p), network.Contains) {
		return nil
	}
	return a.writeUnicastLocked(p)
}
