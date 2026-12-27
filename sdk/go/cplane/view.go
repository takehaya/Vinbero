package cplane

import (
	"net/netip"
	"sort"
)

// PathKey identifies an input path. It is not a forwarding key: paths with
// different RDs, peers or ADD-PATH IDs can still compete for the same headend.
type PathKey struct {
	Family string
	RD     string
	Prefix string
	Peer   string
	PathID uint32
}

// Key supports IPv4/IPv6 unicast and VPN prefix routes. EVPN and MUP need their
// own NLRI identities and are deliberately not represented by this view.
func (r Route) Key() (PathKey, bool) {
	v4 := r.Family == "vpnv4" || r.Family == "ipv4_unicast"
	v6 := r.Family == "vpnv6" || r.Family == "ipv6_unicast"
	if !v4 && !v6 {
		return PathKey{}, false
	}
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil || prefix.Addr().Is4In6() || prefix.Addr().Is4() != v4 {
		return PathKey{}, false
	}
	return PathKey{r.Family, r.RD, prefix.Masked().String(), r.Peer, r.PathID}, true
}

// RouteView maintains accepted BGP prefix routes and a pending-apply flag.
// It does not select a winning path. Use one view for the BGP source, update it
// with every delivered event (including rejected routes). For a whole-set
// declaration, call Applied only after it succeeded: a failed declaration stays
// pending so a later tick can retry, without needing another route update. With
// TrackPrefixes and groups, take ChangedPrefixes and call Applied before
// declaring; the host repairs a groups declaration it did not take by replaying
// the input, so nothing is kept for a retry.
//
// The zero value is ready for live events. A BGP replay suspends Pending across
// batches and ticks until its end marker; other sources do not reset this view.
// Methods are for the guest's serialized callbacks, not concurrent goroutines.
// A withdrawal that names a path only by its BGP identity, as an input policy
// sends for a path that lost its last context, removes it too.
type RouteView struct {
	// Accept filters advertisements, never withdrawals. Rejected updates remove
	// the previous version of that path, if any. Nil accepts all prefix routes.
	Accept func(Route) bool
	// Trim optionally projects an accepted route down to the fields the caller
	// reads from Range or RangePrefix. RouteView extracts Key and BGPKey before
	// calling Trim, so Trim may drop BGPPath and unused slices without affecting
	// BGPKey-only withdrawals.
	Trim func(Route) Route
	// TrackPrefixes keeps the paths indexed by prefix and the set of
	// prefixes whose paths changed since the last Applied, for a plugin
	// that declares per prefix (ChangedPrefixes, RangePrefix). A BGP replay
	// starts the set empty and the prefixes the replay delivers enter it,
	// so at the replay's end it names every prefix the view holds. Set
	// TrackPrefixes before the first event.
	TrackPrefixes bool
	paths         map[PathKey]viewEntry
	byBGPKey      map[BGPPathKey]PathKey
	byPrefix      map[string][]PathKey
	changed       map[string]struct{}
	replaying     bool
	dirty         bool
}

type viewEntry struct {
	route     Route
	bgpKey    BGPPathKey
	hasBGP    bool
	prefixIdx int
}

func (v *RouteView) Update(events []Event) {
	for _, ev := range events {
		switch ev.Kind {
		case EventStartOfReplay:
			if ev.ReplaySource == BGPSource {
				v.paths, v.byBGPKey, v.byPrefix, v.changed = nil, nil, nil, nil
				v.replaying, v.dirty = true, true
			}
		case EventEndOfReplay:
			if ev.ReplaySource == BGPSource {
				v.replaying, v.dirty = false, true
			}
		case EventRoute:
			v.route(ev.Route)
		}
	}
}

func (v *RouteView) route(route Route) {
	key, ok := route.Key()
	if !ok {
		if route.Withdraw {
			v.withdrawByBGPKey(route)
		}
		return
	}
	if route.Withdraw || (v.Accept != nil && !v.Accept(route)) {
		v.remove(key)
		return
	}
	if v.paths == nil {
		v.paths = make(map[PathKey]viewEntry)
	}
	bgpKey, hasBGP := route.BGPKey()
	route.Prefix = key.Prefix
	if v.Trim != nil {
		route = v.Trim(route)
		route.Prefix = key.Prefix
	}
	old, held := v.paths[key]
	if held && old.hasBGP && v.byBGPKey[old.bgpKey] == key {
		delete(v.byBGPKey, old.bgpKey)
	}
	prefixIdx := old.prefixIdx
	if !held {
		prefixIdx = v.indexPrefix(key)
	} else if v.TrackPrefixes {
		v.markChanged(key.Prefix)
	}
	v.paths[key] = viewEntry{route: route, bgpKey: bgpKey, hasBGP: hasBGP, prefixIdx: prefixIdx}
	if hasBGP {
		if v.byBGPKey == nil {
			v.byBGPKey = make(map[BGPPathKey]PathKey)
		}
		v.byBGPKey[bgpKey] = key
	}
	v.dirty = true
}

func (v *RouteView) withdrawByBGPKey(route Route) {
	bgpKey, ok := route.BGPKey()
	if !ok {
		return
	}
	if key, held := v.byBGPKey[bgpKey]; held {
		v.remove(key)
	}
}

func (v *RouteView) remove(key PathKey) {
	old, held := v.paths[key]
	if !held {
		return
	}
	delete(v.paths, key)
	v.unindex(key, old)
	v.dirty = true
}

func (v *RouteView) unindex(key PathKey, old viewEntry) {
	if old.hasBGP && v.byBGPKey[old.bgpKey] == key {
		delete(v.byBGPKey, old.bgpKey)
	}
	if !v.TrackPrefixes {
		return
	}
	v.markChanged(key.Prefix)
	list := v.byPrefix[key.Prefix]
	last := len(list) - 1
	if old.prefixIdx < 0 || old.prefixIdx > last {
		return
	}
	if old.prefixIdx < last {
		moved := list[last]
		list[old.prefixIdx] = moved
		e := v.paths[moved]
		e.prefixIdx = old.prefixIdx
		v.paths[moved] = e
	}
	list[last] = PathKey{}
	list = list[:last]
	if len(list) == 0 {
		delete(v.byPrefix, key.Prefix)
	} else {
		v.byPrefix[key.Prefix] = list
	}
}

func (v *RouteView) indexPrefix(key PathKey) int {
	if !v.TrackPrefixes {
		return 0
	}
	v.markChanged(key.Prefix)
	if v.byPrefix == nil {
		v.byPrefix = make(map[string][]PathKey)
	}
	list := v.byPrefix[key.Prefix]
	idx := len(list)
	v.byPrefix[key.Prefix] = append(list, key)
	return idx
}

func (v *RouteView) markChanged(prefix string) {
	if v.changed == nil {
		v.changed = make(map[string]struct{})
	}
	v.changed[prefix] = struct{}{}
}

// ChangedPrefixes is, with TrackPrefixes, the prefixes whose paths changed
// since the last Applied, sorted. A prefix whose last path went is in it
// too.
func (v *RouteView) ChangedPrefixes() []string {
	prefixes := make([]string, 0, len(v.changed))
	for prefix := range v.changed {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	return prefixes
}

// RangePrefix visits, with TrackPrefixes, the paths of one prefix in
// unspecified order.
func (v *RouteView) RangePrefix(prefix string, visit func(PathKey, Route)) {
	for _, key := range v.byPrefix[prefix] {
		visit(key, v.paths[key].route)
	}
}

// Pending reports whether there is something to declare: with
// TrackPrefixes, a changed prefix; otherwise a change since Applied, which
// the end of a replay is too. Never during a replay. With TrackPrefixes, a
// replay that changed no prefix (one that delivered no route the view
// keeps, say) leaves Pending false, so a plugin that declares groups calls
// CompleteGroups on every replay's end marker itself (unless a group of the
// replay could not be declared).
func (v *RouteView) Pending() bool {
	if v.replaying {
		return false
	}
	if v.TrackPrefixes {
		return len(v.changed) > 0
	}
	return v.dirty
}
func (v *RouteView) Replaying() bool { return v.replaying }

// Len returns the number of paths currently in the view.
func (v *RouteView) Len() int { return len(v.paths) }

// Applied records that everything pending was declared: it clears Pending
// and, with TrackPrefixes, the changed prefixes. It does nothing during a
// replay.
func (v *RouteView) Applied() {
	if !v.replaying {
		v.dirty, v.changed = false, nil
	}
}

// Range visits the current view in unspecified order. Do not mutate the view or
// the slices within a Route during iteration. Selection must be independent of
// map iteration order. During replay this view is incomplete.
func (v *RouteView) Range(visit func(PathKey, Route)) {
	for key, entry := range v.paths {
		visit(key, entry.route)
	}
}
