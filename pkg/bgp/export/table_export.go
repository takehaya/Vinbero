package export

import (
	"context"
	"maps"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// prefixExport is what the exporter knows of one routing table it
// advertises from: the redistributed prefixes the table holds (local),
// advertised or not, and the routes it advertised for them. Keeping the
// prefixes that are not advertised lets a prefix the advertiser refused, or
// one max_prefixes held back, be advertised later: by the retry timer, or
// as soon as a withdraw frees a place under the cap.
type prefixExport struct {
	local      map[netip.Prefix]struct{}
	advertised map[bgp.RouteKey]struct{}
	// waiting are the prefixes of local the cap held back, so a withdraw
	// finds the next one without walking the table. A claimed-behavior VRF
	// does not keep it (claimed.go).
	waiting map[netip.Prefix]struct{}
	// atLimit is set once the table crosses into the max_prefixes-capped
	// state, so the cap-reached warning logs once per crossing instead of
	// once per prefix held back. A withdraw that frees a place clears it.
	atLimit bool
}

func newPrefixExport() prefixExport {
	return prefixExport{
		local:      make(map[netip.Prefix]struct{}),
		advertised: make(map[bgp.RouteKey]struct{}),
		waiting:    make(map[netip.Prefix]struct{}),
	}
}

// exportRoute is the route of one local prefix: its key, the call that
// advertises it, and what the log lines name besides the prefix.
type exportRoute struct {
	key       bgp.RouteKey
	advertise func() error
	fields    []zap.Field
}

// exportTarget is how the prefixes of one table become routes: a VRF with
// the built-in End.DT4 / End.DT6 SIDs (VPN routes), or the underlay (IPv6
// unicast routes). A VRF bound to a claimed endpoint behavior has its own
// path (claimed.go), as its routes also follow the plugin's SID.
type exportTarget struct {
	set *prefixExport
	max uint32
	// kind names the routes in log lines ("VRF-local", "underlay").
	kind string
	// route returns the route of a local prefix; ok=false for one that has
	// no route to advertise (a family without export route targets). The
	// key is valid either way.
	route func(p netip.Prefix) (r exportRoute, ok bool)
	// capped logs the crossing into the max_prefixes cap.
	capped func()
}

// exportAddLocked records p as held by the table and advertises it when
// there is room under the cap. It reports whether an advertise failed, so
// the caller can mark the table for the retry timer. The caller holds e.mu.
func (e *Exporter) exportAddLocked(t exportTarget, p netip.Prefix) (failed bool) {
	t.set.local[p] = struct{}{}
	return e.exportAdvertiseLocked(t, p)
}

// exportRemoveLocked forgets p and withdraws its route if it was
// advertised. A withdraw that frees a place under the cap advertises the
// prefixes the cap held back. It reports whether a withdraw or an advertise
// failed; a failed withdraw keeps the route recorded, so the retry
// withdraws it. The caller holds e.mu.
func (e *Exporter) exportRemoveLocked(t exportTarget, p netip.Prefix) (failed bool) {
	delete(t.set.local, p)
	delete(t.set.waiting, p)
	r, _ := t.route(p)
	if _, ok := t.set.advertised[r.key]; !ok {
		// Never advertised (held back by the cap, refused, or without an
		// export RT): withdrawing could remove another owner's path of the
		// same NLRI.
		return false
	}
	if err := e.exportWithdrawLocked(t, r.key); err != nil {
		return true
	}
	return e.exportRefillLocked(t)
}

// exportRefillLocked advertises the prefixes the cap held back, in prefix
// order, while there is room. It stops at a failed advertise and reports it:
// the retry goes through the rest. The caller holds e.mu.
func (e *Exporter) exportRefillLocked(t exportTarget) (failed bool) {
	room := func() bool { return t.max == 0 || uint32(len(t.set.advertised)) < t.max }
	advertise := func(p netip.Prefix) bool { return e.exportAdvertiseLocked(t, p) }
	if refillWaiting(t.set.waiting, comparePrefixes, room, advertise) {
		return true
	}
	if len(t.set.waiting) > 0 && !t.set.atLimit {
		t.capped()
		t.set.atLimit = true
	}
	return false
}

// refillWaiting hands the entries of waiting to advertise, smallest first,
// while room reports a free place, and stops at the first that advertise
// reports failed. An entry leaves waiting before advertise gets it. One freed
// place, the common case, takes the smallest entry without sorting. Only
// when places remain after it (advertise passed an entry over, or more
// places are free) are the rest sorted, once, so that entries passed over
// cost no extra walk of waiting each.
func refillWaiting[K comparable](waiting map[K]struct{}, compare func(a, b K) int, room func() bool, advertise func(K) (failed bool)) (failed bool) {
	if len(waiting) == 0 || !room() {
		return false
	}
	next := minKey(waiting, compare)
	delete(waiting, next)
	if advertise(next) {
		return true
	}
	if len(waiting) == 0 || !room() {
		return false
	}
	for _, next := range slices.SortedFunc(maps.Keys(waiting), compare) {
		if !room() {
			return false
		}
		if _, ok := waiting[next]; !ok {
			continue
		}
		delete(waiting, next)
		if advertise(next) {
			return true
		}
	}
	return false
}

// minKey returns the smallest key of m, which is not empty.
func minKey[K comparable](m map[K]struct{}, compare func(a, b K) int) K {
	var (
		smallest K
		found    bool
	)
	for k := range m {
		if !found || compare(k, smallest) < 0 {
			smallest, found = k, true
		}
	}
	return smallest
}

// exportReconcileLocked makes what is advertised from the table match what
// it holds: it withdraws the routes of prefixes that left it (a withdraw
// that failed before), then advertises, in prefix order, every held prefix
// not advertised yet while the cap leaves room. It reports whether any of
// it failed. The caller holds e.mu.
func (e *Exporter) exportReconcileLocked(t exportTarget) (failed bool) {
	wanted := make(map[bgp.RouteKey]struct{}, len(t.set.local))
	for p := range t.set.local {
		if r, ok := t.route(p); ok {
			wanted[r.key] = struct{}{}
		}
	}
	// Withdraw first, so the cap frees its places before the waiting
	// prefixes are considered.
	for _, key := range slices.SortedFunc(maps.Keys(t.set.advertised), compareRouteKeys) {
		if _, keep := wanted[key]; keep {
			continue
		}
		if err := e.exportWithdrawLocked(t, key); err != nil {
			failed = true
		}
	}
	for _, p := range slices.SortedFunc(maps.Keys(t.set.local), comparePrefixes) {
		if e.exportAdvertiseLocked(t, p) {
			failed = true
		}
	}
	return failed
}

// exportAdvertiseLocked advertises one local prefix unless it is advertised
// already, has no route, or the cap is reached. It reports whether the
// advertise failed. The caller holds e.mu.
func (e *Exporter) exportAdvertiseLocked(t exportTarget, p netip.Prefix) (failed bool) {
	r, ok := t.route(p)
	if !ok {
		return false
	}
	if _, dup := t.set.advertised[r.key]; dup {
		// Already advertised (a resync, or a duplicate RTM_NEWROUTE): the
		// path is unchanged.
		return false
	}
	if t.max > 0 && uint32(len(t.set.advertised)) >= t.max {
		// max_prefixes bounds the blast radius of a flood of local routes.
		// The prefix waits for a place.
		t.set.waiting[p] = struct{}{}
		if !t.set.atLimit {
			t.capped()
			t.set.atLimit = true
		}
		return false
	}
	if err := r.advertise(); err != nil {
		e.logger.Error("advertise "+t.kind+" prefix",
			append(slices.Clone(r.fields), zap.String("prefix", r.key.Prefix), zap.Error(err))...)
		return true
	}
	// A binding disabled before may have left the same route's withdrawal
	// pending; this advertisement supersedes it.
	e.deletePendingWithdrawLocked(r.key)
	t.set.advertised[r.key] = struct{}{}
	delete(t.set.waiting, p)
	e.logger.Info("auto-advertised "+t.kind+" prefix",
		append(slices.Clone(r.fields), zap.String("prefix", r.key.Prefix))...)
	return false
}

// exportWithdrawLocked withdraws one advertised route. One whose withdraw
// fails stays recorded. The caller holds e.mu.
func (e *Exporter) exportWithdrawLocked(t exportTarget, key bgp.RouteKey) error {
	if err := e.advertiser.Withdraw(context.Background(), key); err != nil {
		e.logger.Error("withdraw "+t.kind+" prefix", zap.String("prefix", key.Prefix), zap.Error(err))
		return err
	}
	delete(t.set.advertised, key)
	// Headroom freed: the cap-reached warning fires again if it refills.
	t.set.atLimit = false
	return nil
}

// builtinTarget is the export target of st, a VRF with the built-in
// End.DT4 / End.DT6 SIDs. The caller holds e.mu while using it.
func (e *Exporter) builtinTarget(st *vrfState) exportTarget {
	vrf := zap.String("vrf", st.binding.VRFName)
	return exportTarget{
		set:  &st.prefixExport,
		max:  st.binding.MaxPrefixes,
		kind: "VRF-local",
		route: func(p netip.Prefix) (exportRoute, bool) {
			vr := e.buildVPNRoute(st, p)
			return exportRoute{
				key:       vr.Key(),
				advertise: func() error { return e.advertiser.Advertise(context.Background(), vr) },
				fields:    []zap.Field{vrf, zap.String("sid", vr.SRv6SID)},
			}, len(vr.RTs) > 0
		},
		capped: func() {
			e.logger.Warn("VRF prefix limit reached; capping auto-advertise",
				vrf, zap.Uint32("max", st.binding.MaxPrefixes))
		},
	}
}

// underlayTarget is the export target of the main table's IPv6 unicast
// underlay prefixes. The caller holds e.mu while using it, and e.underlay
// is set.
func (e *Exporter) underlayTarget() exportTarget {
	return exportTarget{
		set:  &e.underlay.prefixExport,
		max:  e.underlayCfg.MaxPrefixes,
		kind: "underlay",
		route: func(p netip.Prefix) (exportRoute, bool) {
			ur := bgp.UnicastRoute{Prefix: p.String(), NextHop: e.nextHop}
			return exportRoute{
				key:       bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: ur.Prefix},
				advertise: func() error { return e.advertiser.AdvertiseUnicast(context.Background(), ur) },
			}, true
		},
		capped: func() {
			e.logger.Warn("underlay prefix limit reached; capping auto-advertise",
				zap.Uint32("max", e.underlayCfg.MaxPrefixes))
		},
	}
}
