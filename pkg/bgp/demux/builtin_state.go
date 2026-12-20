package demux

import (
	"slices"
	"sort"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type routePath struct {
	nlri   string
	source bgp.PathSource
}

type builtinGroup struct {
	routes map[routePath]bgp.RouteEvent
	// arrived orders the routes by their last live advertisement. A walk of the
	// RIB lists the paths in no particular order, so it adds only the paths
	// not known yet.
	arrived   map[routePath]uint64
	delivered map[routePath]bgp.RouteEvent
}

// builtinDeliveryState retains paths and the delivery decisions made for them.
// Its transitions return ordered route actions; they never invoke an applier.
// The view serializes transitions and action dispatch under its existing lock.
// A delivery record is not an acknowledgement of a successful kernel write.
// The key adapter groups VPN paths by forwarding prefix and other families by NLRI.
//
// A claimed path takes its group away from the built-in applier only where
// the applier would put it. vrfs names those VRFs for a VPN path; the other
// paths of the prefix are then kept out of those VRFs alone (see
// bgp.RouteEvent.ExcludedVRFs) and still reach the applier for the rest. A
// path vrfs cannot place (any other family, or no vrfs at all) withholds its
// whole group when it is claimed.
type builtinDeliveryState struct {
	groups map[string]*builtinGroup
	key    func(bgp.RouteEvent) string
	scans  map[*builtinScanState]struct{}
	clock  uint64 // of the last arrival
	vrfs   func(bgp.RouteEvent) ([]uint32, bool)
}

// builtinDelivery is what one retained path should be to the applier: not
// delivered, or delivered and kept out of excluded.
type builtinDelivery struct {
	deliver  bool
	excluded []uint32
}

// Scan-local changes protect retraction from old RIB data without permanent
// tombstones. The view closes the scan after the RIB walk, including on failure.
type builtinScanState struct {
	changed map[routePath]struct{}
}

func newBuiltinDeliveryState(key func(bgp.RouteEvent) string) builtinDeliveryState {
	return builtinDeliveryState{groups: make(map[string]*builtinGroup), key: key}
}

func (s *builtinDeliveryState) beginScan() *builtinScanState {
	if s.scans == nil {
		s.scans = make(map[*builtinScanState]struct{})
	}
	scan := &builtinScanState{changed: make(map[routePath]struct{})}
	s.scans[scan] = struct{}{}
	return scan
}

func (s *builtinDeliveryState) endScan(scan *builtinScanState) {
	delete(s.scans, scan)
}

func (s *builtinDeliveryState) changed(ev bgp.RouteEvent) {
	for scan := range s.scans {
		scan.changed[routePath{nlriKey(ev), ev.Source}] = struct{}{}
	}
}

func (s *builtinDeliveryState) retract(scan *builtinScanState, ev bgp.RouteEvent, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	key := s.key(ev)
	if _, changed := scan.changed[routePath{nlriKey(ev), ev.Source}]; changed {
		return nil
	}
	if key == "" {
		if isClaimed(ev) {
			ev.IsWithdraw = true
			return []bgp.RouteEvent{ev}
		}
		return nil
	}
	return s.update(ev, true, key, false, isClaimed)
}

func (s *builtinDeliveryState) keys() []string {
	keys := make([]string, 0, len(s.groups))
	for key := range s.groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// refresh re-evaluates every group from current retained paths after a claim or
// a delegation ended. It withdraws what is claimed now and delivers what no
// longer is, in the order the paths arrived: an applier may keep only the last
// advertisement of a destination, and only the applier knows which paths share
// one. So what it already has of the same family is sent again when it arrived
// after a path delivered here, and nothing else is. The VPN applier keeps every
// path of a prefix and needs no such repetition. The EVPN applier ignores the
// repetition of a MAC route it holds: a MAC several PEs advertise goes to the
// path delivered here even when a newer one was held.
func (s *builtinDeliveryState) refresh(isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	var actions []bgp.RouteEvent
	var deliveries []builtinArrival
	oldest := make(map[bgp.Family]uint64)
	for _, key := range s.keys() {
		g := s.groups[key]
		for _, route := range g.routes {
			s.changed(route)
		}
		plan, _ := s.plan(g, isClaimed)
		actions = append(actions, g.withdrawUnplanned(plan)...)
		for path, want := range plan {
			if !want.deliver {
				continue
			}
			d := builtinArrival{group: g, path: path, at: g.arrived[path], excluded: want.excluded, held: g.holds(path, want)}
			family := g.routes[path].Family
			if first, ok := oldest[family]; !d.held && (!ok || d.at < first) {
				oldest[family] = d.at
			}
			deliveries = append(deliveries, d)
		}
	}
	sort.Slice(deliveries, func(i, j int) bool { return deliveries[i].at < deliveries[j].at })
	for _, d := range deliveries {
		route := d.group.routes[d.path]
		first, ok := oldest[route.Family]
		if d.held && (!ok || d.at < first || route.VPN != nil) {
			continue
		}
		actions = append(actions, d.group.deliver(d.path, d.excluded))
	}
	return actions
}

// builtinArrival is a path a refresh may deliver. held says that the applier
// already has it in this form.
type builtinArrival struct {
	group    *builtinGroup
	path     routePath
	at       uint64
	excluded []uint32
	held     bool
}

// holds reports whether the applier has the path in the form want describes.
func (g *builtinGroup) holds(path routePath, want builtinDelivery) bool {
	sent, ok := g.delivered[path]
	return ok && slices.Equal(sent.ExcludedVRFs, want.excluded)
}

// deliver records the retained path as delivered, kept out of excluded, and
// returns the event that does it.
func (g *builtinGroup) deliver(path routePath, excluded []uint32) bgp.RouteEvent {
	route := g.routes[path]
	route.ExcludedVRFs = excluded
	g.delivered[path] = route
	return route
}

// withdrawUnplanned withdraws the delivered paths the plan does not deliver.
func (g *builtinGroup) withdrawUnplanned(plan map[routePath]builtinDelivery) []bgp.RouteEvent {
	var actions []bgp.RouteEvent
	for _, previous := range sortedPaths(g.delivered) {
		if plan[previous].deliver {
			continue
		}
		gone := g.delivered[previous]
		gone.IsWithdraw, gone.ExcludedVRFs = true, nil
		actions = append(actions, gone)
		delete(g.delivered, previous)
	}
	return actions
}

// deliverPlanned delivers, in arrival order, the planned paths the applier does
// not have in their planned form, and the advertised one whatever it has.
func (g *builtinGroup) deliverPlanned(plan map[routePath]builtinDelivery, advertised routePath) []bgp.RouteEvent {
	paths := sortedPaths(g.routes)
	sort.Slice(paths, func(i, j int) bool { return g.arrived[paths[i]] < g.arrived[paths[j]] })
	var actions []bgp.RouteEvent
	for _, path := range paths {
		want := plan[path]
		if want.deliver && (path == advertised || !g.holds(path, want)) {
			actions = append(actions, g.deliver(path, want.excluded))
		}
	}
	return actions
}

// arrive makes path the last of all that arrived.
func (s *builtinDeliveryState) arrive(g *builtinGroup, path routePath) {
	s.clock++
	g.arrived[path] = s.clock
}

// handle takes a live event.
func (s *builtinDeliveryState) handle(ev bgp.RouteEvent, claimedWithdraw bool, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	if g := s.groups[s.key(ev)]; g != nil {
		path := routePath{nlriKey(ev), ev.Source}
		if _, known := g.routes[path]; known {
			s.arrive(g, path)
		}
	}
	return s.replay(ev, claimedWithdraw, isClaimed)
}

// replay takes an event as handle does, without counting the advertisement of a
// known path as an arrival. A walk of the RIB uses it.
func (s *builtinDeliveryState) replay(ev bgp.RouteEvent, claimedWithdraw bool, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	if ev.Source.IsLocal() {
		return nil
	}
	key := s.key(ev)
	if key == "" {
		if !claimedWithdraw && !isClaimed(ev) {
			return []bgp.RouteEvent{ev}
		}
		return nil
	}
	s.changed(ev)
	return s.update(ev, false, key, claimedWithdraw, isClaimed)
}

func (s *builtinDeliveryState) update(ev bgp.RouteEvent, retract bool, key string, claimedWithdraw bool, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	if retract && !isClaimed(ev) {
		return nil
	}
	g := s.groups[key]
	if g == nil {
		g = &builtinGroup{routes: make(map[routePath]bgp.RouteEvent), arrived: make(map[routePath]uint64), delivered: make(map[routePath]bgp.RouteEvent)}
		s.groups[key] = g
	}
	path := routePath{nlriKey(ev), ev.Source}
	_, known := g.routes[path]
	if ev.IsWithdraw {
		delete(g.routes, path)
		delete(g.arrived, path)
	} else {
		g.routes[path] = ev
		if !known {
			s.arrive(g, path)
		}
	}
	plan, whole := s.plan(g, isClaimed)
	_, delivered := g.delivered[path]
	retracted := delivered && !plan[path].deliver
	actions := g.withdrawUnplanned(plan)
	if (retract || !ev.IsWithdraw && !plan[path].deliver) && !retracted {
		// The applier may have installed this path through an independent
		// replay. Cleanup cannot depend solely on this view's history.
		gone := ev
		gone.IsWithdraw, gone.ExcludedVRFs = true, nil
		actions = append(actions, gone)
	}
	if ev.IsWithdraw && !known && !claimedWithdraw && !whole {
		// The applier can own state from an earlier daemon run or an
		// independent replay. Preserve ordinary withdrawals even when
		// this view never observed their advertisements.
		actions = append(actions, ev)
	}
	// A withdrawn path is no longer among the routes, so it is never sent again.
	actions = append(actions, g.deliverPlanned(plan, path)...)
	if len(g.routes) == 0 {
		delete(s.groups, key)
	}
	return actions
}

// plan decides every retained path of g. A claimed path is never delivered.
// An unclaimed one is kept out of the VRFs the claimed paths are placed in,
// and is not delivered when that leaves it none. whole reports a claimed
// path whose VRFs are unknown, which withholds the whole group.
func (s *builtinDeliveryState) plan(g *builtinGroup, isClaimed func(bgp.RouteEvent) bool) (map[routePath]builtinDelivery, bool) {
	plan := make(map[routePath]builtinDelivery, len(g.routes))
	taken := make(map[uint32]struct{})
	whole := false
	for path, route := range g.routes {
		if !isClaimed(route) {
			continue
		}
		plan[path] = builtinDelivery{}
		vrfs, ok := s.placement(route)
		if !ok {
			whole = true
		}
		for _, v := range vrfs {
			taken[v] = struct{}{}
		}
	}
	for path, route := range g.routes {
		if _, claimed := plan[path]; claimed {
			continue
		}
		if whole {
			plan[path] = builtinDelivery{}
			continue
		}
		if len(taken) == 0 {
			plan[path] = builtinDelivery{deliver: true}
			continue
		}
		vrfs, ok := s.placement(route)
		if !ok {
			plan[path] = builtinDelivery{}
			continue
		}
		var excluded []uint32
		for _, v := range vrfs {
			if _, ok := taken[v]; ok {
				excluded = append(excluded, v)
			}
		}
		if len(excluded) > 0 && len(excluded) == len(vrfs) {
			plan[path] = builtinDelivery{}
			continue
		}
		slices.Sort(excluded)
		plan[path] = builtinDelivery{deliver: true, excluded: excluded}
	}
	return plan, whole
}

// placement is the VRFs the applier places route in, deduplicated, and
// whether they are known.
func (s *builtinDeliveryState) placement(route bgp.RouteEvent) ([]uint32, bool) {
	if s.vrfs == nil {
		return nil, false
	}
	vrfs, ok := s.vrfs(route)
	if !ok {
		return nil, false
	}
	vrfs = slices.Clone(vrfs)
	slices.Sort(vrfs)
	return slices.Compact(vrfs), true
}

func sortedPaths(routes map[routePath]bgp.RouteEvent) []routePath {
	paths := make([]routePath, 0, len(routes))
	for path := range routes {
		paths = append(paths, path)
	}
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].nlri != paths[j].nlri {
			return paths[i].nlri < paths[j].nlri
		}
		return paths[i].source.String() < paths[j].source.String()
	})
	return paths
}
