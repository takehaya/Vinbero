package export

import (
	"container/heap"
	"context"
	"errors"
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
	// finds the next one without walking the table.
	waiting *waitingSet[netip.Prefix]
	// refused are the prefixes of local whose route another producer
	// advertises, so the refusal is logged once rather than at every retry
	// (logAdvertiseError).
	refused map[netip.Prefix]struct{}
	// atLimit is set once the table crosses into the max_prefixes-capped
	// state, so the cap-reached warning logs once per crossing instead of
	// once per prefix held back. A withdraw that frees a place clears it.
	atLimit bool
}

func newPrefixExport() prefixExport {
	return prefixExport{
		local:      make(map[netip.Prefix]struct{}),
		advertised: make(map[bgp.RouteKey]struct{}),
		waiting:    newWaitingSet(comparePrefixes),
		refused:    make(map[netip.Prefix]struct{}),
	}
}

// logAdvertiseError logs the failed advertisement of key. An advertisement
// refused because another producer (an operator's RPC, a plugin) advertises
// the same route is tried again at every retry and goes through once that
// producer withdraws its route, so it is logged once, as a warning, and at
// debug level while it stays refused. refused holds the keys so logged; the
// caller deletes a key once it is advertised or no longer held. Any other
// error is logged at error level each time and ends the mark, so a later
// refusal is logged again.
func logAdvertiseError[K comparable](logger *zap.Logger, refused map[K]struct{}, key K, msg string, err error, fields ...zap.Field) {
	fields = append(fields, zap.Error(err))
	if !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		delete(refused, key)
		logger.Error(msg, fields...)
		return
	}
	if _, logged := refused[key]; logged {
		logger.Debug(msg, fields...)
		return
	}
	refused[key] = struct{}{}
	logger.Warn(msg+"; another producer advertises the same route, it is advertised once that one is withdrawn", fields...)
}

// exportRoute is the route of one local prefix: its key, the call that
// advertises it, and what the log lines name besides the prefix.
type exportRoute struct {
	key       bgp.RouteKey
	advertise func() error
	fields    []zap.Field
}

// exportTarget is how the prefixes of a single-route table become routes
// (currently the main-table IPv6 unicast underlay). Built-in VRFs share
// prefixExport and refillWaiting through builtin*Locked so L3VPN and EVPN RT5
// share one MaxPrefixes cap; a VRF bound to a claimed endpoint behavior has
// its own path (claimed.go), as its routes also follow the plugin's SID.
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
	t.set.waiting.remove(p)
	delete(t.set.refused, p)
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
	if refillWaiting(t.set.waiting, room, advertise) {
		return true
	}
	if t.set.waiting.Len() > 0 && !t.set.atLimit {
		t.capped()
		t.set.atLimit = true
	}
	return false
}

// waitingSet keeps the keys held back by max_prefixes in a min-heap.
// The index also lets a key leave before its turn in O(log n) time.
type waitingSet[K comparable] struct {
	keys    []K
	index   map[K]int
	compare func(K, K) int
}

func newWaitingSet[K comparable](compare func(K, K) int) *waitingSet[K] {
	return &waitingSet[K]{index: make(map[K]int), compare: compare}
}

func (w *waitingSet[K]) add(key K) {
	if _, ok := w.index[key]; !ok {
		heap.Push(w, key)
	}
}

func (w *waitingSet[K]) remove(key K) {
	if i, ok := w.index[key]; ok {
		heap.Remove(w, i)
	}
}

// heap.Interface
func (w *waitingSet[K]) Len() int           { return len(w.keys) }
func (w *waitingSet[K]) Less(i, j int) bool { return w.compare(w.keys[i], w.keys[j]) < 0 }
func (w *waitingSet[K]) Swap(i, j int) {
	w.keys[i], w.keys[j] = w.keys[j], w.keys[i]
	w.index[w.keys[i]], w.index[w.keys[j]] = i, j
}

func (w *waitingSet[K]) Push(x any) {
	key := x.(K)
	w.index[key] = len(w.keys)
	w.keys = append(w.keys, key)
}

func (w *waitingSet[K]) Pop() any {
	i := len(w.keys) - 1
	key := w.keys[i]
	delete(w.index, key)
	w.keys = slices.Delete(w.keys, i, i+1)
	return key
}

// refillWaiting takes the smallest key out before advertising it, while
// there is room. A failed advertisement stops the refill for the retry.
func refillWaiting[K comparable](waiting *waitingSet[K], room func() bool, advertise func(K) (failed bool)) (failed bool) {
	for waiting.Len() > 0 && room() {
		if advertise(heap.Pop(waiting).(K)) {
			return true
		}
	}
	return false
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
		t.set.waiting.add(p)
		if !t.set.atLimit {
			t.capped()
			t.set.atLimit = true
		}
		return false
	}
	if err := r.advertise(); err != nil {
		logAdvertiseError(e.logger, t.set.refused, p, "advertise "+t.kind+" prefix", err,
			append(slices.Clone(r.fields), zap.String("prefix", r.key.Prefix))...)
		return true
	}
	// A binding disabled before may have left the same route's withdrawal
	// pending; this advertisement supersedes it.
	e.deletePendingWithdrawLocked(r.key)
	t.set.advertised[r.key] = struct{}{}
	t.set.waiting.remove(p)
	delete(t.set.refused, p)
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

// builtinAddLocked records p as held by st's VRF table and advertises it
// across EVPN RT5 (if enabled) and L3VPN while the shared MaxPrefixes cap
// leaves room. It reports whether any advertise failed. The caller holds e.mu.
func (e *Exporter) builtinAddLocked(st *vrfState, p netip.Prefix) (failed bool) {
	st.local[p] = struct{}{}
	rt5Eligible := e.checkEVPNRT5ExportRTs(st, p)
	vr := e.buildVPNRoute(st, p)
	if len(vr.RTs) == 0 && !rt5Eligible {
		// Binding declares no export RTs for the prefix's family (e.g. a
		// vpnv4-only binding handling a v6 prefix in the same VRF table). A
		// VPN NLRI with no RT extended-communities is unimportable on every
		// peer, so it is not advertised.
		e.logger.Warn("VRF prefix has no export RTs for its family; skip auto-advertise",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", vr.Prefix),
			zap.String("family", vr.Family.String()))
	}
	return e.builtinAdvertiseLocked(st, p)
}

// builtinRemoveLocked forgets p, withdraws its EVPN RT5 and L3VPN routes if
// advertised, and refills waiting prefixes while the shared cap leaves room.
// It reports whether any withdraw or refill advertise failed. The caller holds
// e.mu.
func (e *Exporter) builtinRemoveLocked(st *vrfState, p netip.Prefix) (failed bool) {
	delete(st.local, p)
	st.waiting.remove(p)
	delete(st.refused, p)
	delete(st.evpnRT5Refused, p)
	if st.binding.EVPNRT5.Enabled && e.evpnRT5 != nil {
		_, rt5Key := e.buildEVPNRT5Route(st, p)
		if err := e.withdrawOneEVPNRT5Locked(st, rt5Key); err != nil {
			failed = true
		}
	}
	vpnKey := e.buildVPNRoute(st, p).Key()
	if err := e.builtinWithdrawVPNLocked(st, vpnKey); err != nil {
		failed = true
	}
	if !st.hasPrefixRoom() {
		return failed
	}
	if e.builtinRefillLocked(st) {
		failed = true
	}
	return failed
}

// builtinRefillLocked advertises prefixes held back by MaxPrefixes, smallest
// first, while the shared VRF prefix cap leaves room. The caller holds e.mu.
func (e *Exporter) builtinRefillLocked(st *vrfState) (failed bool) {
	advertise := func(p netip.Prefix) bool { return e.builtinAdvertiseLocked(st, p) }
	if refillWaiting(st.waiting, st.hasPrefixRoom, advertise) {
		return true
	}
	if st.waiting.Len() > 0 && !st.atLimit {
		e.logger.Warn("VRF prefix limit reached; capping auto-advertise",
			zap.String("vrf", st.binding.VRFName),
			zap.Uint32("max", st.binding.MaxPrefixes))
		st.atLimit = true
	}
	return false
}

// builtinReconcileLocked makes what is advertised from st match st.local across
// EVPN RT5 and L3VPN: it withdraws prefixes that left st first (freeing cap
// slots), then advertises held prefixes in prefix order. The caller holds e.mu.
func (e *Exporter) builtinReconcileLocked(st *vrfState) (failed bool) {
	if e.withdrawUnwantedEVPNRT5Locked(st) {
		failed = true
	}
	wanted := make(map[bgp.RouteKey]struct{}, len(st.local))
	for p := range st.local {
		if vr := e.buildVPNRoute(st, p); len(vr.RTs) > 0 {
			wanted[vr.Key()] = struct{}{}
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(st.advertised), compareRouteKeys) {
		if _, keep := wanted[key]; keep {
			continue
		}
		if err := e.builtinWithdrawVPNLocked(st, key); err != nil {
			failed = true
		}
	}
	for _, p := range slices.SortedFunc(maps.Keys(st.local), comparePrefixes) {
		if e.builtinAdvertiseLocked(st, p) {
			failed = true
		}
	}
	return failed
}

// builtinAdvertiseLocked advertises p for a built-in VRF across EVPN RT5 (if
// enabled) and L3VPN, sharing MaxPrefixes admission through st.prefixRefs.
// The caller holds e.mu.
func (e *Exporter) builtinAdvertiseLocked(st *vrfState, p netip.Prefix) (failed bool) {
	rt5Failed := e.advertiseEVPNRT5Locked(st, p)
	vpnFailed := e.builtinAdvertiseVPNLocked(st, p)
	return rt5Failed || vpnFailed
}

func (e *Exporter) builtinAdvertiseVPNLocked(st *vrfState, p netip.Prefix) (failed bool) {
	vr := e.buildVPNRoute(st, p)
	if len(vr.RTs) == 0 {
		return false
	}
	key := vr.Key()
	if _, dup := st.advertised[key]; dup {
		return false
	}
	if st.prefixCapReached(vr.Prefix) {
		st.waiting.add(p)
		if !st.atLimit {
			e.logger.Warn("VRF prefix limit reached; capping auto-advertise",
				zap.String("vrf", st.binding.VRFName),
				zap.Uint32("max", st.binding.MaxPrefixes))
			st.atLimit = true
		}
		return false
	}
	if err := e.advertiser.Advertise(context.Background(), vr); err != nil {
		logAdvertiseError(e.logger, st.refused, p, "advertise VRF-local prefix", err,
			zap.String("vrf", st.binding.VRFName), zap.String("sid", vr.SRv6SID),
			zap.String("prefix", vr.Prefix))
		return true
	}
	e.deletePendingWithdrawLocked(key)
	st.advertised[key] = struct{}{}
	st.incPrefixRef(vr.Prefix)
	st.waiting.remove(p)
	delete(st.refused, p)
	e.logger.Info("auto-advertised VRF-local prefix",
		zap.String("vrf", st.binding.VRFName), zap.String("sid", vr.SRv6SID),
		zap.String("prefix", vr.Prefix))
	return false
}

func (e *Exporter) builtinWithdrawVPNLocked(st *vrfState, key bgp.RouteKey) error {
	if _, ok := st.advertised[key]; !ok {
		return nil
	}
	if err := e.advertiser.Withdraw(context.Background(), key); err != nil {
		e.logger.Error("withdraw VRF-local prefix",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
		return err
	}
	delete(st.advertised, key)
	st.decPrefixRef(key.Prefix)
	e.deletePendingWithdrawLocked(key)
	if st.hasPrefixRoom() {
		st.atLimit = false
	}
	return nil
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
