package apply

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/fib"
)

func defaultResolveIface(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	return ifi.Index, nil
}

// unicastHeld is what the applier records of the unicast prefixes it receives
// and of the kernel routes it writes for them. NewApplier sets it before it
// runs the options; an Applier built without it must not reach the unicast
// paths, ReconcileUnicast or CleanupFIB.
//
// paths are the paths BGP announces for each prefix, by the source each came
// from, with their next hop (the zero Addr for a path without one). Every
// peer's path is delivered, and gobgp does not send the others again when one
// is withdrawn, so the prefix has to be forwarded over what is recorded here.
// A prefix without a path is not in it.
//
// installed are the prefixes whose route this run wrote to the kernel and did
// not ask it to remove since, with the BGP next hop of the path last written
// and the gateways it was written over when the next hop was resolved.
//
// byHop indexes paths by next hop, so a change of the kernel's routes to a
// network reaches the prefixes behind it (kernelRoutesChanged), and hopVia
// has, for a next hop in it, the gateways it resolved to when the prefixes
// over it were last written or looked at, so a change that leaves that as it
// was reaches none of them. byGateway indexes the prefixes by the gateways
// their next hops resolved to at their last write (gateways): those of the
// route written, and those of the paths preferred to it that the kernel
// refused. So a network connected again reaches the routes over a gateway in
// it, which the kernel may have removed without a report, and the prefixes
// that may move back to the path they prefer. resolver
// is the MainTable that a next hop is resolved over (nil before
// WatchKernelRoutes and after it stops: the next hop is then the gateway);
// it holds each next hop of byHop, so it keeps the copy of a family only
// while a path has a next hop of that family.
//
// pending are the prefixes whose last kernel write failed: one still to be
// removed, when the prefix has no path, and otherwise one still to be
// installed. It also has those installed over a less preferred next hop
// after a write over a preferred one failed for a reason a retry can cure
// (installUnicastLocked), with the errors of the preferred next hops; the
// value is nil for the others. So a prefix with a path is installed,
// pending or both. The
// unicast pass (ReconcileUnicast) writes them again, from paths as they are
// then. awaiting are the pending prefixes whose last install was refused only
// for next hops that the resolver may resolve once the copy of their family
// is filled (nextHopResolver.Waits): the listing that fills it has them
// written again, not the pass, and their refusal is not logged with their
// prefix unless the write after the fill is refused too. unwarned are the
// prefixes installed over a less preferred path while the paths they prefer
// awaited the copy so: their warning waits for the try after the fill
// (unwarnedRefusedLocked).
//
// mu is held across a kernel write and its record, by applyUnicast, the
// unicast pass and the sweep, so a retry or restart timer cannot write a
// prefix between another's write and its record. At shutdown CleanupFIB
// snapshots and forgets the records under mu. A retry with an older list
// rechecks pending under mu and finds no work during the kernel cleanup.
type unicastPath struct {
	nextHop   netip.Addr
	llgrStale bool
}

type unicastHeld struct {
	mu        sync.Mutex
	paths     map[netip.Prefix]map[bgp.PathSource]unicastPath
	installed map[netip.Prefix]unicastRoute
	pending   map[netip.Prefix]error
	awaiting  map[netip.Prefix]struct{}
	unwarned  map[netip.Prefix]struct{}
	byHop     hopIndex
	byGateway hopIndex
	gateways  map[netip.Prefix][]netip.Addr
	hopVia    map[netip.Addr][]fib.NextHop
	resolver  nextHopResolver
	large     struct{ paths, installed, gateways bool }
}

// nextHopResolver resolves a next hop (netlinkwatch.MainTable). A next hop is
// held from the time a path over it is recorded until the last such path is
// dropped. Waits reports whether a next hop may resolve once the resolver has
// the routes of its family, which it does not have yet.
type nextHopResolver interface {
	Resolve(netip.Addr) []fib.NextHop
	Waits(netip.Addr) bool
	Hold(netip.Addr)
	Release(netip.Addr)
}

// unicastRoute is the kernel route written for a prefix: over the BGP next
// hop hop, as its gateway when via is nil, and otherwise over the gateways
// via that hop resolved to.
type unicastRoute struct {
	hop netip.Addr
	via []fib.NextHop
}

// logFields describe r, the route of p, in a log line.
func (r unicastRoute) logFields(p netip.Prefix) []zap.Field {
	fields := []zap.Field{zap.String("prefix", p.String()), zap.Stringer("nexthop", r.hop)}
	if len(r.via) > 0 {
		gws := make([]string, len(r.via))
		for i, nh := range r.via {
			gws[i] = nh.Gw.String()
		}
		fields = append(fields, zap.Strings("resolved_gateways", gws))
	}
	return fields
}

// recordedPrefixesLocked are the prefixes whose kernel route this run wrote
// or still has to write or remove, in no order. The caller holds u.mu.
func (u *unicastHeld) recordedPrefixesLocked() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(u.installed)+len(u.pending))
	for p := range u.installed {
		out = append(out, p)
	}
	for p := range u.pending {
		if _, ok := u.installed[p]; !ok {
			out = append(out, p)
		}
	}
	return out
}

func newUnicastHeld() *unicastHeld {
	return &unicastHeld{
		paths:     make(map[netip.Prefix]map[bgp.PathSource]unicastPath),
		installed: make(map[netip.Prefix]unicastRoute),
		pending:   make(map[netip.Prefix]error),
		awaiting:  make(map[netip.Prefix]struct{}),
		unwarned:  make(map[netip.Prefix]struct{}),
		byHop:     newHopIndex(),
		byGateway: newHopIndex(),
		gateways:  make(map[netip.Prefix][]netip.Addr),
		hopVia:    make(map[netip.Addr][]fib.NextHop),
	}
}

// setPath records src's path for p, in place of the one src sent before.
func (u *unicastHeld) setPath(p netip.Prefix, src bgp.PathSource, nextHop netip.Addr, llgrStale bool) {
	if u.paths[p] == nil {
		u.paths[p] = make(map[bgp.PathSource]unicastPath)
	}
	old, ok := u.paths[p][src]
	u.paths[p][src] = unicastPath{nextHop: nextHop, llgrStale: llgrStale}
	if ok && old.nextHop == nextHop {
		return
	}
	if ok {
		u.unindexPath(old.nextHop, p)
	}
	if _, known := u.byHop.prefixes[nextHop]; !known && nextHop.IsValid() && u.resolver != nil {
		u.resolver.Hold(nextHop)
	}
	u.byHop.add(nextHop, p)
}

// dropPath forgets src's path for p.
func (u *unicastHeld) dropPath(p netip.Prefix, src bgp.PathSource) {
	if old, ok := u.paths[p][src]; ok {
		u.unindexPath(old.nextHop, p)
	}
	delete(u.paths[p], src)
	if len(u.paths[p]) == 0 {
		delete(u.paths, p)
		trimDrainedIndex(&u.paths, &u.large.paths)
	}
}

// unindexPath takes a path of p over nh out of byHop, and forgets what nh
// resolved to with its last path.
func (u *unicastHeld) unindexPath(nh netip.Addr, p netip.Prefix) {
	u.byHop.remove(nh, p)
	if _, ok := u.byHop.prefixes[nh]; !ok {
		delete(u.hopVia, nh)
		if nh.IsValid() && u.resolver != nil {
			u.resolver.Release(nh)
		}
	}
}

// setResolver makes r the resolver, and holds the next hops of byHop in it.
func (u *unicastHeld) setResolver(r nextHopResolver) {
	u.resolver = r
	if r == nil {
		return
	}
	for nh := range u.byHop.prefixes {
		r.Hold(nh)
	}
}

// forget forgets every path and route (CleanupFIB).
func (u *unicastHeld) forget() {
	if u.resolver != nil {
		for nh := range u.byHop.prefixes {
			u.resolver.Release(nh)
		}
	}
	clear(u.paths)
	clear(u.installed)
	clear(u.pending)
	clear(u.awaiting)
	clear(u.unwarned)
	u.byHop.clear()
	u.byGateway.clear()
	clear(u.gateways)
	clear(u.hopVia)
}

// setInstalled records r as p's route.
func (u *unicastHeld) setInstalled(p netip.Prefix, r unicastRoute) { u.installed[p] = r }

// dropInstalled forgets p's route.
func (u *unicastHeld) dropInstalled(p netip.Prefix) {
	delete(u.installed, p)
	trimDrainedIndex(&u.installed, &u.large.installed)
}

// setGateways records, after a write of p, the gateways p's next hops
// resolved to: tried, those of the paths the write tried, and those of the
// route p has (byGateway). An IPv6 link-local gateway is in it with its
// interface as the zone: with skip_notify_on_dev_down, a route over one that
// the kernel removed with its link without a report is found when that link's
// link-local network is connected again (MainRouteChanges.LinkLocal), and the
// link-local network of another link does not reach it.
func (u *unicastHeld) setGateways(p netip.Prefix, tried []fib.NextHop) {
	for _, gw := range u.gateways[p] {
		u.byGateway.remove(gw, p)
	}
	var gws []netip.Addr
	for _, nh := range slices.Concat(tried, u.installed[p].via) {
		gw := nh.Gw
		if gw.Is6() && gw.IsLinkLocalUnicast() {
			gw = gw.WithZone(strconv.Itoa(nh.Ifindex))
		}
		if !slices.Contains(gws, gw) {
			gws = append(gws, gw)
		}
	}
	if len(gws) == 0 {
		delete(u.gateways, p)
		trimDrainedIndex(&u.gateways, &u.large.gateways)
		return
	}
	u.gateways[p] = gws
	for _, gw := range gws {
		u.byGateway.add(gw, p)
	}
}

// resolved are the gateways the kernel route of a prefix over nh goes over
// now: nil when nh itself is the gateway (unicastRoute). When they are not
// those of hopVia, a prefix over nh may be written over them now, and hopVia
// forgets nh.
func (u *unicastHeld) resolved(nh netip.Addr) []fib.NextHop {
	if u.resolver == nil {
		return nil
	}
	via := u.resolver.Resolve(nh)
	if old, ok := u.hopVia[nh]; ok && !slices.Equal(old, via) {
		delete(u.hopVia, nh)
	}
	return via
}

// resolvesAgain reports whether nh resolves to other gateways than those of
// hopVia, or hopVia has none for it, and records those it resolves to now.
func (u *unicastHeld) resolvesAgain(nh netip.Addr) bool {
	old, ok := u.hopVia[nh]
	via := u.resolved(nh)
	u.hopVia[nh] = via
	return !ok || !slices.Equal(old, via)
}

// nextHops are the next hops of p's paths, each once, in the order they are
// preferred: non-stale (RFC 9494 !LLGR_STALE) paths first, then LLGR_STALE
// paths, each ordered by peer address then ADD-PATH identifier. The order does
// not depend on which path arrived last, so nodes and runs with the same paths
// choose alike. BGP's own preference (LOCAL_PREF, AS path, MED) is not looked
// at: a received unicast route does not carry it.
func (u *unicastHeld) nextHops(p netip.Prefix) []netip.Addr {
	paths := u.paths[p]
	sources := slices.SortedFunc(maps.Keys(paths), comparePathSources)
	var hops []netip.Addr
	for _, wantStale := range [2]bool{false, true} {
		for _, src := range sources {
			up := paths[src]
			if up.llgrStale != wantStale {
				continue
			}
			if !slices.Contains(hops, up.nextHop) {
				hops = append(hops, up.nextHop)
			}
		}
	}
	return hops
}

// routed reports whether p's kernel route is already over the next hop p
// prefers and no write of p is pending.
func (u *unicastHeld) routed(p netip.Prefix) bool {
	r, ok := u.installed[p]
	_, pending := u.pending[p]
	hops := u.nextHops(p)
	return ok && !pending && len(hops) > 0 && hops[0] == r.hop
}

// writeUnicastLocked makes p's kernel route what its recorded paths ask for:
// one of them, or no route without a path. Callers hold a.unicast.mu.
func (a *Applier) writeUnicastLocked(p netip.Prefix) error {
	if len(a.unicast.paths[p]) == 0 {
		return a.removeUnicastLocked(p)
	}
	return a.installUnicastLocked(p)
}

// unicastPendingLocked makes p pending for the unicast pass, and asks for the
// pass unless p was pending for it already: the pass is arranged then. An
// awaiting prefix was not. Callers hold a.unicast.mu.
func (a *Applier) unicastPendingLocked(p netip.Prefix) { a.unicastPendingForLocked(p, nil) }

// unicastPendingForLocked is unicastPendingLocked for a prefix installed over a
// less preferred next hop, with cause the errors of the preferred ones (see
// pending). Callers hold a.unicast.mu.
func (a *Applier) unicastPendingForLocked(p netip.Prefix, cause error) {
	_, pending := a.unicast.pending[p]
	_, awaiting := a.unicast.awaiting[p]
	delete(a.unicast.awaiting, p)
	a.unicast.pending[p] = cause
	if !pending || awaiting {
		a.unicastRetry.ask()
	}
}

// errAwaitingCopy marks an install refused only for next hops that may
// resolve once the copy of the main table of their family is filled
// (unicastHeld.awaiting); errReported one installUnicastLocked logged with
// its prefix. The caller logs neither with its prefix.
var (
	errAwaitingCopy = errors.New("the routes the next hops are resolved over are not read yet")
	errReported     = errors.New("logged")
)

// awaitingHop is the kernel's refusal of a next hop that may resolve once the
// copy of the main table of its family is filled.
type awaitingHop struct{ error }

func (e awaitingHop) Unwrap() error { return e.error }

// waits reports whether nh may resolve once the copy of the main table of its
// family is filled. It is asked before nh is resolved for a write, so a copy
// filled between the two does not count: the listing that fills it reports
// its family after the write.
func (u *unicastHeld) waits(nh netip.Addr) bool { return u.resolver != nil && u.resolver.Waits(nh) }

// refusal is the error of nh's route that the kernel refused with err; with
// waits (unicastHeld.waits, asked before nh was resolved), an awaitingHop
// when the kernel refused nh as a gateway.
func refusal(nh netip.Addr, err error, waits bool) error {
	err = fmt.Errorf("next hop %s: %w", nh, err)
	if waits && gatewayRefused(err) {
		return awaitingHop{err}
	}
	return err
}

// allAwaiting reports whether refused are refusals of next hops that may
// resolve once the copy of the main table is filled, and there is one.
func allAwaiting(refused []error) bool {
	return len(refused) > 0 && !slices.ContainsFunc(refused, func(err error) bool {
		_, ok := err.(awaitingHop)
		return !ok
	})
}

// unicastRefusedLocked makes p pending after the kernel refused each of its
// next hops (refused). When they all may resolve once the copy of the main
// table is filled, p awaits that, and the error is errAwaitingCopy. A prefix
// that awaited it and is refused again is logged here, with errReported.
// Callers hold a.unicast.mu.
func (a *Applier) unicastRefusedLocked(p netip.Prefix, refused []error) error {
	u := a.unicast
	err := errors.Join(refused...)
	if allAwaiting(refused) {
		u.pending[p] = nil
		u.awaiting[p] = struct{}{}
		return fmt.Errorf("%w: %w", errAwaitingCopy, err)
	}
	_, unlogged := u.awaiting[p]
	delete(u.unwarned, p)
	a.unicastPendingLocked(p)
	if !unlogged {
		return err
	}
	a.logger.Error("install unicast route", zap.String("prefix", p.String()), zap.Error(err))
	return fmt.Errorf("%w: %w", errReported, err)
}

// removeUnicastLocked removes p's kernel route. When the delete fails, p is
// pending. Delete reports a route that is already gone as removed
// (fib.Injector), so that ends a pending removal too. Callers hold
// a.unicast.mu.
func (a *Applier) removeUnicastLocked(p netip.Prefix) error {
	u := a.unicast
	u.dropInstalled(p)
	u.setGateways(p, nil)
	delete(u.unwarned, p)
	if err := a.fib.Delete(p); err != nil {
		a.unicastPendingLocked(p)
		return err
	}
	delete(u.pending, p)
	delete(u.awaiting, p)
	return nil
}

// installUnicastLocked installs p's route over the most preferred next hop the
// kernel takes. When it takes none, p is pending until a write succeeds, also
// when the route written before has the same next hop: a failed write does not
// tell what the kernel holds. A route written before stays meanwhile, since
// removing it could leave an announced prefix without one for longer than the
// failure lasts. When it takes one, that ends what was pending for p, unless
// the write over a next hop p prefers failed in a way the same write can get
// past (writeRetryable: a full socket buffer, a timeout): p then stays pending
// over the route written, so the unicast pass tries that next hop again, which
// no change of the kernel's routes would. A refusal only for next hops not
// resolved yet, as the copy of the main table is not filled, is no failure to
// log (unicastRefusedLocked). Callers hold a.unicast.mu.
func (a *Applier) installUnicastLocked(p netip.Prefix) error {
	var refused []error
	var tried []fib.NextHop
	retry := false
	defer func() { a.unicast.setGateways(p, tried) }()
	for _, nh := range a.unicast.nextHops(p) {
		waits := a.unicast.waits(nh)
		r, via, err := a.buildUnicastRoute(p, nh)
		if err != nil {
			refused = append(refused, fmt.Errorf("next hop %s: %w", nh, err))
			continue
		}
		tried = append(tried, via...)
		if err := a.fib.Add(r); err != nil {
			refused = append(refused, refusal(nh, err, waits))
			retry = retry || writeRetryable(err)
			continue
		}
		a.unicastInstalledLocked(p, unicastRoute{hop: nh, via: via}, refused, retry)
		return nil
	}
	return a.unicastRefusedLocked(p, refused)
}

// unicastInstalledLocked records that the kernel took p's route r, after it
// refused the next hops p prefers with the errors refused, and leaves p
// pending with them when retry is set (installUnicastLocked). A refusal only
// for next hops not resolved yet, as the copy of the main table is not
// filled, is no warning yet: p is unwarned. A retry is never so, as a
// retryable error is no such refusal, and it is warned about at once. A write
// of a prefix waiting so that ends as the one before it did, over the same
// route with the same errors, is not logged again: the unicast pass counts it
// with the prefixes still pending. Callers hold a.unicast.mu.
func (a *Applier) unicastInstalledLocked(p netip.Prefix, r unicastRoute, refused []error, retry bool) {
	u := a.unicast
	cause := errors.Join(refused...)
	old, had := u.installed[p]
	prev := u.pending[p]
	repeated := had && prev != nil && cause != nil && old.hop == r.hop && slices.Equal(old.via, r.via) &&
		prev.Error() == cause.Error()
	delete(u.unwarned, p)
	switch {
	case allAwaiting(refused):
		u.unwarned[p] = struct{}{}
		a.logger.Debug("unicast route installed over a less preferred path", unicastRefusedFields(p, r.hop, refused)...)
	case cause != nil && !repeated:
		a.logger.Warn("unicast route installed over a less preferred path",
			append(unicastRefusedFields(p, r.hop, refused), zap.Bool("retry", retry))...)
	}
	u.setInstalled(p, r)
	if retry {
		a.unicastPendingForLocked(p, cause)
		return
	}
	delete(u.pending, p)
	delete(u.awaiting, p)
}

// unwarnedRefusedLocked logs the warning an unwarned prefix p did not get
// when it was installed over nh, now that the next hops it prefers were
// refused again (refused), unless they still await the copy of the main
// table; with none refused, nh is the one p prefers. Callers hold
// a.unicast.mu.
func (a *Applier) unwarnedRefusedLocked(p netip.Prefix, nh netip.Addr, refused []error) {
	if _, ok := a.unicast.unwarned[p]; !ok || allAwaiting(refused) {
		return
	}
	delete(a.unicast.unwarned, p)
	if len(refused) > 0 {
		a.logger.Warn("unicast route installed over a less preferred path", unicastRefusedFields(p, nh, refused)...)
	}
}

func unicastRefusedFields(p netip.Prefix, nh netip.Addr, refused []error) []zap.Field {
	return []zap.Field{zap.String("prefix", p.String()), zap.Stringer("nexthop", nh), zap.Error(errors.Join(refused...))}
}

// buildUnicastRoute builds the kernel FIB route for p over nextHop, and
// returns the gateways nextHop resolved to, nil when nextHop is the gateway.
//
// A next hop the main table reaches over a gateway, such as an iBGP peer's
// loopback behind a router, is resolved to that route's gateways and
// interfaces (MainTable.Resolve), since the kernel takes only a gateway it
// reaches directly. Any other next hop is the route's gateway, as the kernel
// gets it: one in a directly connected network, and one the kernel is to
// refuse, which leaves p pending. An interface zone (e.g. "fe80::1%veth0") is
// resolved to its ifindex and stripped before the route is handed to
// fib.Injector. If a zoned interface does not exist yet, an error is returned,
// and the caller tries the next path or, without one, marks the prefix
// pending retry.
func (a *Applier) buildUnicastRoute(p netip.Prefix, nextHop netip.Addr) (fib.Route, []fib.NextHop, error) {
	r := fib.Route{Prefix: p}
	if !nextHop.IsValid() {
		return r, nil, nil
	}
	if via := a.unicast.resolved(nextHop); len(via) > 0 {
		r.NextHops = via
		return r, via, nil
	}
	nh := fib.NextHop{Gw: nextHop.WithZone("")}
	if zone := nextHop.Zone(); zone != "" {
		resolve := a.resolveIface
		if resolve == nil {
			resolve = defaultResolveIface
		}
		ifi, err := resolve(zone)
		if err != nil {
			return fib.Route{}, nil, fmt.Errorf("resolve interface %q: %w", zone, err)
		}
		nh.Ifindex = ifi
	} else if nh.Gw.Is6() && nh.Gw.IsLinkLocalUnicast() {
		return fib.Route{}, nil, fmt.Errorf("link-local IPv6 next hop %s requires an interface zone", nextHop)
	}
	r.NextHops = []fib.NextHop{nh}
	return r, nil, nil
}

// ReconcileUnicast is the unicast pass: it writes the kernel routes of the
// pending prefixes again, and returns a *TrackedWriteError when some are still
// pending. It is apart from ReconcileTracked because a next hop can stay
// unreachable for as long as a peer announces it, and the retries of such a
// prefix must not use up those of the other families. Safe to call from any
// goroutine.
func (a *Applier) ReconcileUnicast() error {
	if n := a.retryPendingUnicast(); n > 0 {
		return &TrackedWriteError{Unicast: n}
	}
	return nil
}

// SetUnicastRetry is SetTrackedRetry for the unicast pass: f asks for another
// ReconcileUnicast after a prefix became pending.
func (a *Applier) SetUnicastRetry(f func()) { a.unicastRetry.set(f) }

// retryPendingUnicast writes each pending prefix again, once, and returns how
// many are still pending. The lock is taken per prefix, so a route event waits
// for one prefix's writes and not for all of them. The failures share one log
// line: the write that made a prefix pending was logged with its prefix, and
// one unreachable next hop can keep many prefixes pending. An awaiting
// prefix is left to the listing that fills the copy of the main table, and
// does not count.
func (a *Applier) retryPendingUnicast() int {
	u := a.unicast
	u.mu.Lock()
	var prefixes []netip.Prefix
	for p := range u.pending {
		if _, ok := u.awaiting[p]; !ok {
			prefixes = append(prefixes, p)
		}
	}
	u.mu.Unlock()
	failed := 0
	var example error
	for _, p := range prefixes {
		if err := a.retryPendingPrefix(p); err != nil && !errors.Is(err, errAwaitingCopy) {
			failed++
			example = fmt.Errorf("%s: %w", p, err)
		}
	}
	if failed > 0 {
		a.logger.Error("write pending unicast routes", zap.Int("failed", failed), zap.NamedError("last_error", example))
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.pending) - len(u.awaiting)
}

// retryPendingPrefix writes p again, unless a route event did since the
// caller listed p, or p awaits the copy of the main table since.
func (a *Applier) retryPendingPrefix(p netip.Prefix) error {
	u := a.unicast
	u.mu.Lock()
	defer u.mu.Unlock()
	_, pending := u.pending[p]
	if _, awaiting := u.awaiting[p]; !pending || awaiting {
		return nil
	}
	if err := a.writeUnicastLocked(p); err != nil {
		return err
	}
	if cause := u.pending[p]; cause != nil {
		return fmt.Errorf("installed over the less preferred next hop %s: %w", u.installed[p].hop, cause)
	}
	done := "pending unicast route removed"
	if len(u.paths[p]) > 0 {
		done = "pending unicast route installed"
	}
	a.logger.Info(done, zap.String("prefix", p.String()))
	return nil
}
