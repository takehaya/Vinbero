package cplane

import "sort"

// OpaqueRouteKey uniquely identifies one peer's path for an opaque BGP family
// destination using the host-framed composite RouteKey (not the full NLRI),
// so non-key session parameter updates replace the previous entry in-place.
type OpaqueRouteKey struct {
	Family   string
	RouteKey string
	Peer     string
	PathID   uint32
}

// OpaqueRouteView maintains the live received routes for one or more
// operator-defined opaque BGP families across updates, in-place non-key
// parameter replacements, withdrawals, and BGP snapshot replays.
//
// A BGP replay can come at any time, not only first: the host also replays
// the input to a running instance, for example after its delivery queue
// overflowed. The
// replay's start empties the view, and its routes come back over the
// following batches. Declare from Routes only while Replayed is true: a
// plugin without an input policy whose declaration replaces a whole set
// would otherwise declare the emptied view, and the host would remove every
// entry until the replay restored them.
type OpaqueRouteView struct {
	routes   map[OpaqueRouteKey]Route
	replayed bool
}

// NewOpaqueRouteView returns an empty view.
func NewOpaqueRouteView() *OpaqueRouteView {
	return &OpaqueRouteView{routes: make(map[OpaqueRouteKey]Route)}
}

// Replayed reports whether the latest BGP snapshot replay has completed. It
// is false before the first replay ends and from each later replay's start
// marker until a replay ends again.
func (v *OpaqueRouteView) Replayed() bool { return v.replayed }

// Apply processes one EventBatch and reports whether the view changed, a BGP
// replay began (which empties the view) or one completed. A true result
// during a replay is not a reason to declare: check Replayed first.
func (v *OpaqueRouteView) Apply(events []Event) (changed bool) {
	if v.routes == nil {
		v.routes = make(map[OpaqueRouteKey]Route)
	}
	for _, ev := range events {
		switch ev.Kind {
		case EventStartOfReplay:
			if ev.ReplaySource == BGPSource {
				clear(v.routes)
				v.replayed = false
				changed = true
			}
		case EventEndOfReplay:
			if ev.ReplaySource == BGPSource {
				v.replayed = true
				changed = true
			}
		case EventRoute:
			if v.applyRoute(ev.Route) {
				changed = true
			}
		}
	}
	return changed
}

func (v *OpaqueRouteView) applyRoute(r Route) bool {
	if r.Family == "" || len(r.OpaqueRouteKey) == 0 {
		return false
	}
	key := OpaqueRouteKey{
		Family:   r.Family,
		RouteKey: string(r.OpaqueRouteKey),
		Peer:     r.Peer,
		PathID:   r.PathID,
	}
	if r.Withdraw {
		if _, ok := v.routes[key]; !ok {
			return false
		}
		delete(v.routes, key)
		return true
	}
	v.routes[key] = r
	return true
}

// Routes returns all active routes in deterministic key order. While
// Replayed is false, it is only the part of the input the replay has
// delivered so far.
func (v *OpaqueRouteView) Routes() []Route {
	keys := make([]OpaqueRouteKey, 0, len(v.routes))
	for k := range v.routes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Family != keys[j].Family {
			return keys[i].Family < keys[j].Family
		}
		if keys[i].RouteKey != keys[j].RouteKey {
			return keys[i].RouteKey < keys[j].RouteKey
		}
		if keys[i].Peer != keys[j].Peer {
			return keys[i].Peer < keys[j].Peer
		}
		return keys[i].PathID < keys[j].PathID
	})
	out := make([]Route, 0, len(keys))
	for _, k := range keys {
		out = append(out, v.routes[k])
	}
	return out
}
