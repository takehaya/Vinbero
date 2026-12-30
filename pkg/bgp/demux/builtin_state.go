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
	routes    map[routePath]bgp.RouteEvent
	delivered map[routePath]bgp.RouteEvent
	// plain records that no retained path was claimed when the group was
	// last planned under the claims of epoch, so every path is delivered
	// with nothing excluded. An event for an unclaimed path of a plain
	// group then decides only that path; see updatePlain.
	plain bool
	epoch claimEpoch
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
//
// While no path of a group is claimed, an event decides only its own path,
// so its cost does not grow with the paths of its prefix. The claims of the
// other paths are read again when the epoch changes, on refresh, when a
// retraction names a claimed path, and at every event while the claim
// function may change its answers without a new epoch.
type builtinDeliveryState struct {
	groups map[string]*builtinGroup
	// large records that groups held many keys since it was last made.
	large bool
	key   func(bgp.RouteEvent) string
	scans map[*builtinScanState]struct{}
	vrfs  func(bgp.RouteEvent) ([]uint32, bool)
	// epoch names the claims the claim function answers from, and reports
	// whether that function's answers change only with the epoch. A plain
	// group planned under another epoch, or while they may change at any
	// time, is planned again in full. Nil means the answers never change.
	epoch func() (claimEpoch, bool)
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
	keys    []string
	pending map[string]bool
}

func newBuiltinDeliveryState(key func(bgp.RouteEvent) string) builtinDeliveryState {
	return builtinDeliveryState{groups: make(map[string]*builtinGroup), key: key}
}

func (s *builtinDeliveryState) beginScan() *builtinScanState {
	if s.scans == nil {
		s.scans = make(map[*builtinScanState]struct{})
	}
	scan := &builtinScanState{changed: make(map[routePath]struct{}), pending: make(map[string]bool)}
	s.scans[scan] = struct{}{}
	return scan
}

func (s *builtinDeliveryState) endScan(scan *builtinScanState) {
	delete(s.scans, scan)
}

func (s *builtinDeliveryState) changed(key string, ev bgp.RouteEvent) {
	for scan := range s.scans {
		scan.changed[routePath{nlriKey(ev), ev.Source}] = struct{}{}
		// A live event, refresh or release plans the group itself.
		if scan.pending[key] {
			scan.pending[key] = false
		}
	}
}

// Withdraw the path now, even if only an independent replay installed it.
// A later wire withdrawal can be diverted by the claim on a sibling.
// Only planning the other paths can wait until the walk ends.
func (s *builtinDeliveryState) retract(scan *builtinScanState, ev bgp.RouteEvent, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	path := routePath{nlriKey(ev), ev.Source}
	if _, changed := scan.changed[path]; changed || !isClaimed(ev) {
		return nil
	}
	if key := s.key(ev); key != "" {
		g := s.group(key)
		g.plain = false
		g.routes[path] = ev
		if sent, ok := g.delivered[path]; ok {
			ev = sent
			delete(g.delivered, path)
		}
		if _, seen := scan.pending[key]; !seen {
			scan.keys = append(scan.keys, key)
		}
		scan.pending[key] = true
	}
	ev.IsWithdraw, ev.ExcludedVRFs = true, nil
	return []bgp.RouteEvent{ev}
}

func (s *builtinDeliveryState) finishRetraction(scan *builtinScanState, key string, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	if !scan.pending[key] {
		return nil
	}
	g := s.groups[key]
	plan, _, _ := s.plan(g, isClaimed)
	return g.applyPlan(sortedPaths(g.routes), plan)
}

func (s *builtinDeliveryState) keys() []string {
	keys := make([]string, 0, len(s.groups))
	for key := range s.groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// refresh re-evaluates one group from current retained paths after a claim
// rollback. The view dispatches each group's actions before evaluating the next.
func (s *builtinDeliveryState) refresh(key string, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	g := s.groups[key]
	paths := sortedPaths(g.routes)
	for _, path := range paths {
		s.changed(key, g.routes[path])
	}
	if len(paths) == 0 {
		return nil
	}
	g.plain = false
	return s.update(g.routes[paths[0]], key, false, isClaimed)
}

// releaseGroup re-plans one group after the claims on codepoints were
// released, and returns nil for a group with no path carrying one. Such a
// path stays withheld: the applier would read its codepoint as an ordinary
// service SID. The group's other paths get what those claims kept from
// them. Unlike refresh, it sends nothing that did not change.
//
// The claims go before the release is planned, and an event in between
// plans its group under the claims without them, which delivers an
// unclaimed path that carries a released codepoint too. Such a path stays
// delivered; withholding it here would withdraw what the applier was just
// given, and the path would stay away until it changed again. A path
// delivered before the claim existed is normally not in delivered any more:
// taking the claim retracted it. One that is, because that retraction did
// not run, stays with the applier as well, which holds it.
func (s *builtinDeliveryState) releaseGroup(key string, codepoints map[uint16]struct{}, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	g := s.groups[key]
	if g == nil || !carriesAny(g.routes, codepoints) {
		return nil
	}
	paths := sortedPaths(g.routes)
	for _, path := range paths {
		s.changed(key, g.routes[path])
	}
	// A path left withheld below breaks what a plain group promises, so
	// the next event plans the group in full.
	g.plain = false
	// No longer claimed, a path that carries a released codepoint keeps
	// no VRF from the others; it is only not delivered itself.
	plan, _, _ := s.plan(g, isClaimed)
	for path, route := range g.routes {
		if _, released := codepoints[route.EndpointBehavior]; !released || isClaimed(route) {
			continue
		}
		if _, sent := g.delivered[path]; sent {
			continue
		}
		plan[path] = builtinDelivery{}
	}
	return g.applyPlan(paths, plan)
}

func (g *builtinGroup) applyPlan(paths []routePath, plan map[routePath]builtinDelivery) []bgp.RouteEvent {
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
	for _, current := range paths {
		want := plan[current]
		if !want.deliver {
			continue
		}
		if sent, ok := g.delivered[current]; ok && slices.Equal(sent.ExcludedVRFs, want.excluded) {
			continue
		}
		route := g.routes[current]
		route.ExcludedVRFs = want.excluded
		actions = append(actions, route)
		g.delivered[current] = route
	}
	return actions
}

// carriesAny reports whether a route carries one of codepoints.
func carriesAny(routes map[routePath]bgp.RouteEvent, codepoints map[uint16]struct{}) bool {
	for _, route := range routes {
		if _, ok := codepoints[route.EndpointBehavior]; ok {
			return true
		}
	}
	return false
}

func (s *builtinDeliveryState) handle(ev bgp.RouteEvent, claimedWithdraw bool, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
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
	s.changed(key, ev)
	return s.update(ev, key, claimedWithdraw, isClaimed)
}

func (s *builtinDeliveryState) group(key string) *builtinGroup {
	g := s.groups[key]
	if g == nil {
		g = &builtinGroup{routes: make(map[routePath]bgp.RouteEvent), delivered: make(map[routePath]bgp.RouteEvent)}
		s.groups[key] = g
	}
	return g
}

// dropGroup forgets a group whose last path is gone. Deleting the last key
// leaves the map's storage allocated, so a map that was large is replaced once
// it is empty; a small one is kept for the next route. The caller holds the
// view lock, as for every transition.
func (s *builtinDeliveryState) dropGroup(key string) {
	const keep = 1024
	delete(s.groups, key)
	switch {
	case len(s.groups) >= keep:
		s.large = true
	case len(s.groups) == 0 && s.large:
		s.groups = make(map[string]*builtinGroup)
		s.large = false
	}
}

func (s *builtinDeliveryState) update(ev bgp.RouteEvent, key string, claimedWithdraw bool, isClaimed func(bgp.RouteEvent) bool) []bgp.RouteEvent {
	// Read the epoch before the claims the group is decided from: a change
	// after this read is then a new epoch at the next event.
	epoch, stable := s.currentEpoch()
	g := s.group(key)
	path := routePath{nlriKey(ev), ev.Source}
	if g.plain && g.epoch == epoch && (ev.IsWithdraw || !isClaimed(ev)) {
		actions := g.updatePlain(ev, path, claimedWithdraw)
		if len(g.routes) == 0 {
			s.dropGroup(key)
		}
		return actions
	}
	var actions []bgp.RouteEvent
	_, known := g.routes[path]
	if ev.IsWithdraw {
		delete(g.routes, path)
	} else {
		g.routes[path] = ev
	}
	plan, whole, claimed := s.plan(g, isClaimed)
	g.plain, g.epoch = stable && !claimed, epoch
	retracted := false
	for _, previous := range sortedPaths(g.delivered) {
		if plan[previous].deliver {
			continue
		}
		gone := g.delivered[previous]
		gone.IsWithdraw, gone.ExcludedVRFs = true, nil
		actions = append(actions, gone)
		if previous == path {
			retracted = true
		}
		delete(g.delivered, previous)
	}
	if !ev.IsWithdraw && !plan[path].deliver && !retracted {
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
	for _, current := range sortedPaths(g.routes) {
		want := plan[current]
		if !want.deliver {
			continue
		}
		if sent, ok := g.delivered[current]; ok && (ev.IsWithdraw || current != path) && slices.Equal(sent.ExcludedVRFs, want.excluded) {
			continue
		}
		route := g.routes[current]
		route.ExcludedVRFs = want.excluded
		actions = append(actions, route)
		g.delivered[current] = route
	}
	if len(g.routes) == 0 {
		s.dropGroup(key)
	}
	return actions
}

// updatePlain is update for a plain group and an event whose path is not
// claimed. Every other path stays delivered as it was, so only the event's
// path changes: the same actions plan would give, without reading the other
// paths. A withdraw retracts what was delivered, or passes through when
// nothing was and the withdraw is not a claimed one.
func (g *builtinGroup) updatePlain(ev bgp.RouteEvent, path routePath, claimedWithdraw bool) []bgp.RouteEvent {
	if !ev.IsWithdraw {
		g.routes[path] = ev
		route := ev
		route.ExcludedVRFs = nil
		g.delivered[path] = route
		return []bgp.RouteEvent{route}
	}
	sent, known := g.delivered[path]
	delete(g.routes, path)
	delete(g.delivered, path)
	if known {
		sent.IsWithdraw, sent.ExcludedVRFs = true, nil
		return []bgp.RouteEvent{sent}
	}
	if claimedWithdraw {
		return nil
	}
	return []bgp.RouteEvent{ev}
}

func (s *builtinDeliveryState) currentEpoch() (claimEpoch, bool) {
	if s.epoch == nil {
		return claimEpoch{}, true
	}
	return s.epoch()
}

// plan decides every retained path of g. A claimed path is never delivered.
// An unclaimed one is kept out of the VRFs the claimed paths are placed in,
// and is not delivered when that leaves it none. whole reports a claimed
// path whose VRFs are unknown, which withholds the whole group, and claimed
// whether any retained path is claimed.
func (s *builtinDeliveryState) plan(g *builtinGroup, isClaimed func(bgp.RouteEvent) bool) (map[routePath]builtinDelivery, bool, bool) {
	plan := make(map[routePath]builtinDelivery, len(g.routes))
	taken := make(map[uint32]struct{})
	whole, claimed := false, false
	for path, route := range g.routes {
		if !isClaimed(route) {
			continue
		}
		plan[path] = builtinDelivery{}
		claimed = true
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
	return plan, whole, claimed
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
