package cplane

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"time"

	"github.com/takehaya/vinbero/pkg/ownership"
)

// routeIndex is derived from one standing declaration. applyMu protects
// it. A binding change resolves just that VRF, including its cap, then
// competes with the already resolved routes at the old and new keys.
type routeIndex struct {
	releases    ownership.Notifications
	watching    map[string]func()
	byVRF       map[string]map[string]AdvertisedRoute
	bySID       map[netip.Addr]map[string]bool
	positions   map[string]int
	liveSID     map[netip.Addr]map[livePath]bool
	byKey       map[string]map[string]AdvertisedRoute
	resolved    map[string]string // declaration id -> candidate key
	live        map[string]string // declaration id -> wire key
	satisfied   map[string]bool
	capped      map[string]bool
	withdrawing int
	retries     map[time.Duration]*list.List // FIFO per backoff, at most seven queues
	failed      map[string]routeFailure
}

// A live path may outlast its declaration or move to a new key. Keep
// the declaration ID with the wire key until both ends are refreshed.
type livePath struct{ key, id string }

type routeFailure struct {
	entry    *list.Element
	withdraw bool
	delay    time.Duration
	next     time.Time
}

func (p *PluginOps) resetIndexLocked() {
	if p.index != nil {
		for _, cancel := range p.index.watching {
			cancel()
		}
	}
	p.index = nil
}

func (p *PluginOps) indexRoutesLocked(candidates, capped, live []AdvertisedRoute) {
	p.resetIndexLocked()
	x := &routeIndex{
		watching: map[string]func(){}, releases: ownership.Notifications{Wake: p.routeWake},
		byVRF: map[string]map[string]AdvertisedRoute{}, bySID: map[netip.Addr]map[string]bool{},
		positions: map[string]int{}, liveSID: map[netip.Addr]map[livePath]bool{},
		byKey: map[string]map[string]AdvertisedRoute{}, resolved: map[string]string{},
		live: map[string]string{}, satisfied: map[string]bool{}, capped: map[string]bool{}, failed: map[string]routeFailure{}, retries: map[time.Duration]*list.List{},
	}
	for i, r := range p.advertiseDecl {
		id := r.id()
		if x.byVRF[r.VRF] == nil {
			x.byVRF[r.VRF] = map[string]AdvertisedRoute{}
		}
		x.byVRF[r.VRF][id] = r
		x.positions[id] = i
		indexSID(x.bySID, r, id, true)
	}
	for _, r := range capped {
		x.capped[r.id()] = true
	}
	for _, r := range candidates {
		x.add(r)
	}
	for _, r := range live {
		x.live[r.id()] = r.key()
		indexSID(x.liveSID, r, livePath{r.key(), r.id()}, true)
	}
	p.index = x
}

func (x *routeIndex) add(r AdvertisedRoute) {
	k, id := r.key(), r.id()
	if x.byKey[k] == nil {
		x.byKey[k] = map[string]AdvertisedRoute{}
	}
	x.byKey[k][id] = r
	x.resolved[id] = k
}

func (x *routeIndex) remove(id string, keys map[string]bool) {
	if k, ok := x.resolved[id]; ok {
		keys[k] = true
		delete(x.byKey[k], id)
		if len(x.byKey[k]) == 0 {
			delete(x.byKey, k)
		}
		delete(x.resolved, id)
	}
	if k, ok := x.live[id]; ok {
		keys[k] = true
	}
	delete(x.satisfied, id)
	delete(x.capped, id)
}

// Include a failed move's other end. A route cannot go out at the
// destination if its withdrawal at the source fails again.
func (p *PluginOps) relatedKeysLocked(keys map[string]bool) {
	x := p.index
	queue := make([]string, 0, len(keys))
	for k := range keys {
		queue = append(queue, k)
	}
	add := func(k string) {
		if k != "" && !keys[k] {
			keys[k] = true
			queue = append(queue, k)
		}
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for id := range x.byKey[k] {
			add(x.live[id])
		}
		if r, ok := p.advertise.liveRoute(p.owner, k); ok {
			add(x.resolved[r.id()])
		}
	}
}

func (p *PluginOps) liveAtLocked(keys map[string]bool) []AdvertisedRoute {
	if keys == nil {
		return p.advertise.LiveRoutes(p.owner)
	}
	var live []AdvertisedRoute
	for k := range keys {
		if r, ok := p.advertise.liveRoute(p.owner, k); ok {
			live = append(live, r)
		}
	}
	return live
}

func (p *PluginOps) refreshVRFsLocked(ctx context.Context, vrfs []string) (int, error) {
	return p.resolveRoutesLocked(ctx, vrfs, nil, map[string]bool{})
}

// resolveRoutesLocked resolves again the declared routes of vrfs and those
// in more (routes of a VRF without a cap; a cap is decided over the whole
// VRF), then refreshes their keys and keys.
func (p *PluginOps) resolveRoutesLocked(ctx context.Context, vrfs []string, more []AdvertisedRoute, keys map[string]bool) (int, error) {
	x := p.index
	var declared []AdvertisedRoute
	seen := map[string]bool{}
	for _, vrf := range vrfs {
		if seen[vrf] {
			continue
		}
		seen[vrf] = true
		for _, r := range x.byVRF[vrf] {
			declared = append(declared, r)
		}
	}
	for _, r := range more {
		if !seen[r.VRF] {
			declared = append(declared, r)
		}
	}
	if len(declared) == 0 && len(keys) == 0 {
		// Expiring an unresolved SID changes the wait count even when
		// no wire key needs refreshing.
		p.recordProgressLocked(nil, nil)
		return 0, nil
	}
	for _, r := range declared {
		x.remove(r.id(), keys)
	}
	keep, capped, _, errs := p.resolveDeclaredLocked(declared, standingRoutes, p.liveAtLocked(keys))
	if x != p.index {
		return p.reconcileBindingAdvertisedLocked(ctx)
	}
	for _, r := range capped {
		x.capped[r.id()] = true
	}
	for _, r := range keep {
		x.add(r)
		keys[r.key()] = true
	}
	n, err := p.refreshKeysLocked(ctx, keys)
	return n, errors.Join(err, joinBounded(errs))
}

func (p *PluginOps) refreshKeysLocked(ctx context.Context, keys map[string]bool) (int, error) {
	p.relatedKeysLocked(keys)
	held := p.liveAtLocked(keys)
	var candidates []AdvertisedRoute
	for k := range keys {
		if _, live := p.advertise.liveRoute(p.owner, k); !live && len(p.index.byKey[k]) == 0 {
			p.failedKeyLocked(k, nil, false)
		}
		for _, r := range p.index.byKey[k] {
			candidates = append(candidates, r)
		}
	}
	keep := p.forwardableRoutes(candidates, held)
	mode := standingRoutes
	if p.newerAdvertiseHeldLocked() {
		mode = withdrawInvalid
	}
	now, err := p.applyReconciledLocked(ctx, keep, held, mode, keys)
	p.recordProgressLocked(held, now)
	p.retryRoutes.Store(mode == withdrawInvalid || p.index.pending() || err != nil)
	return withdrawnPrefixes(held, now), err
}

func (p *PluginOps) recordProgressLocked(held, now []AdvertisedRoute) {
	x := p.index
	for _, r := range held {
		indexSID(x.liveSID, r, livePath{r.key(), r.id()}, false)
		delete(x.live, r.id())
		delete(x.satisfied, r.id())
	}
	for _, r := range now {
		x.live[r.id()] = r.key()
		indexSID(x.liveSID, r, livePath{r.key(), r.id()}, true)
		if target, ok := x.byKey[r.key()][r.id()]; ok && reflect.DeepEqual(target, r) {
			x.satisfied[r.id()] = true
		}
	}
	p.noteSIDsBoundLocked(now)
	// Every resolved key has one winner, even when its advertisement
	// failed. Count the other candidates and the routes trimmed before
	// indexing separately. A single-key retry needs no declaration scan.
	suppressed := len(x.capped) + len(x.resolved) - len(x.byKey)
	p.suppressed.Store(int64(suppressed))
	p.waiting.Store(int64(len(p.advertiseDecl) - suppressed - len(x.satisfied)))
}

func (p *PluginOps) failedKeyLocked(k string, err error, withdraw bool) {
	if p.index == nil {
		return
	}
	x := p.index
	if cancel := x.watching[k]; cancel != nil {
		cancel()
		delete(x.watching, k)
	}
	f, failed := x.failed[k]
	if failed {
		x.retries[f.delay].Remove(f.entry)
		if f.withdraw {
			x.withdrawing--
		}
		delete(x.failed, k)
	}
	if err == nil {
		return
	}
	// A withdrawal can also fail while recovering from a partial
	// forwarding write. Queue the key regardless of who reconciled it.
	p.retryRoutes.Store(true)
	if !withdraw && errors.Is(err, ErrLeaseHeld) && p.advertise.leases != nil {
		x.watching[k] = p.advertise.leases.WatchRelease(LeaseAdvertise, k, p.owner, &x.releases)
		return
	}
	f.delay = min(time.Minute, max(time.Second, 2*f.delay))
	f.next = time.Now().Add(f.delay)
	f.withdraw = withdraw
	if withdraw {
		x.withdrawing++
	}
	if x.retries[f.delay] == nil {
		x.retries[f.delay] = list.New()
	}
	f.entry = x.retries[f.delay].PushBack(k)
	x.failed[k] = f
}

func (x *routeIndex) pending() bool { return len(x.failed)+len(x.watching) > 0 }

func (p *PluginOps) queuedWithdrawal(k string) bool {
	return p.index != nil && p.routeWake != nil && p.index.failed[k].withdraw
}

func (p *PluginOps) retryKeysLocked() error {
	keys := map[string]bool{}
	x := p.index
	for k := range x.releases.Take() {
		if x.watching[k] != nil {
			keys[k] = true
		}
	}
	now := time.Now()
	// Within each delay, insertion order is deadline order. A batch
	// with nothing due inspects only the front of each queue.
	for _, q := range x.retries {
		for item := q.Front(); item != nil; item = item.Next() {
			k := item.Value.(string)
			if p.routeWake != nil && now.Before(x.failed[k].next) {
				break
			}
			keys[k] = true
		}
	}
	if p.newerAdvertiseHeldLocked() {
		for k := range keys {
			if !x.failed[k].withdraw {
				p.failedKeyLocked(k, nil, false)
				delete(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return nil
	}
	_, err := p.refreshKeysLocked(context.Background(), keys)
	return err
}

func (p *PluginOps) trackWithdrawalsLocked(stale []string, heldAt map[string]AdvertisedRoute, stuck map[string]struct{}, err error) {
	for _, k := range stale {
		if _, failed := stuck[heldAt[k].id()]; failed {
			p.failedKeyLocked(k, err, true)
		} else {
			p.failedKeyLocked(k, nil, false)
		}
	}
}

func indexSID[K comparable](index map[netip.Addr]map[K]bool, r AdvertisedRoute, key K, add bool) {
	if r.SRv6SID == "" {
		return
	}
	sid, err := netip.ParseAddr(r.SRv6SID)
	if err != nil {
		return
	}
	if !add {
		delete(index[sid], key)
		if len(index[sid]) == 0 {
			delete(index, sid)
		}
		return
	}
	if index[sid] == nil {
		index[sid] = map[K]bool{}
	}
	index[sid][key] = true
}

// Expired SIDs must not return on a subsequent binding change. Remove
// their declarations by position without scanning unrelated routes.
func (p *PluginOps) expireSIDsLocked(ctx context.Context, drop map[netip.Addr]struct{}) error {
	return p.moveSIDsLocked(ctx, drop, nil)
}

// moveSIDsLocked is expireSIDsLocked that also resolves again the routes
// naming a SID in arrived, one the plugin was just allocated, in the same
// refresh: a key whose route moves from a dropped SID to an arrived one is
// updated, not withdrawn and advertised. Other keys keep their retry delay.
func (p *PluginOps) moveSIDsLocked(ctx context.Context, drop, arrived map[netip.Addr]struct{}) error {
	x := p.index
	keys := map[string]bool{}
	var capped []string
	capOf := func(vrf string) bool {
		if vrf == "" || p.guard.bindings == nil {
			return false
		}
		b, ok := p.guard.bindings.Get(vrf)
		return ok && b.MaxPrefixes > 0
	}
	for sid := range drop {
		// LOCAL_SID may already have withdrawn the path. A drain
		// still has it on the wire. In either case recordProgressLocked
		// will put back only paths still live after the refresh.
		for path := range x.liveSID[sid] {
			keys[path.key] = true
			if to := x.resolved[path.id]; to != "" {
				keys[to] = true
			}
			delete(x.live, path.id)
			delete(x.satisfied, path.id)
		}
		delete(x.liveSID, sid)
		for id := range x.bySID[sid] {
			i := x.positions[id]
			r := p.advertiseDecl[i]
			x.remove(id, keys)
			delete(x.byVRF[r.VRF], id)
			if capOf(r.VRF) {
				capped = append(capped, r.VRF)
			}
			delete(p.advertiseSIDBound, unownedKey(r))
			last := len(p.advertiseDecl) - 1
			p.advertiseDecl[i] = p.advertiseDecl[last]
			x.positions[p.advertiseDecl[i].id()] = i
			delete(x.positions, id)
			p.advertiseDecl[last] = AdvertisedRoute{}
			p.advertiseDecl = p.advertiseDecl[:last]
		}
		delete(x.bySID, sid)
	}
	var more []AdvertisedRoute
	for sid := range arrived {
		for id := range x.bySID[sid] {
			r := p.advertiseDecl[x.positions[id]]
			if capOf(r.VRF) {
				capped = append(capped, r.VRF)
				continue
			}
			more = append(more, r)
		}
	}
	_, err := p.resolveRoutesLocked(ctx, capped, more, keys)
	return err
}
