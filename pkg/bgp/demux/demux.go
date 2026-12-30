// Package demux fans a single BGP route subscription out to several
// consumers.
//
// gobgp's watch may only be opened once per daemon: each Subscribe opens
// its own WatchEvent with current=true, so a second one would replay the
// loc-rib -- including this node's own advertisements -- into whoever
// attached late. The daemon therefore owns exactly one subscription and
// every consumer registers here instead.
//
// Two rules make that safe, and both are this package's responsibility
// rather than each consumer's:
//
//   - Local-origin paths are dropped, on the live stream as well as on the
//     snapshot replay. Once anything in the process advertises (the
//     auto-advertise exporter today, a plugin later), the post-policy
//     stream carries the node's own paths back; a consumer acting on them
//     would install self-pointing state.
//   - A consumer only sees the families it declared, so an unrelated
//     family never reaches it.
//
// Delivery is level-triggered. A consumer that registers after Start can
// see live updates before its loc-rib snapshot and may see the same route
// from both. Consumers must be idempotent per NLRI.
package demux

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// ErrAlreadyStarted is returned by Start when the demux is already
// subscribed.
var ErrAlreadyStarted = errors.New("demux: already started")

// ErrFamilyNotDelivered is bgp.ErrFamilyNotDelivered under the name it had
// before the rule moved to package bgp. Both names match with errors.Is.
var ErrFamilyNotDelivered = bgp.ErrFamilyNotDelivered

// consumer is one registered handler and the families it asked for. A nil
// families map means the default families (everything except LS for a built-in).
type consumer struct {
	name     string
	families map[bgp.Family]struct{}
	handler  bgp.RouteHandler
	// builtin marks a consumer that implements Vinbero's own behaviors, and
	// so must not see routes whose endpoint behavior a plugin has claimed.
	// A plugin consumer sees everything its families cover, claimed or not:
	// it may well need the unclaimed routes for context.
	builtin bool
	// Ordinary unicast has no forwarding group in common with VPN or
	// EVPN. All delivery paths use viewFor to choose exactly one history.
	view, unicast *builtinView
}

// wants reports whether this consumer subscribed to fam. Non-builtin (plugin)
// consumers never receive non-deliverable families (such as ipv4_unicast) even
// with a wildcard subscription (c.families == nil).
func (c *consumer) wants(fam bgp.Family) bool {
	if !c.builtin && !bgp.IsDeliverableFamily(fam) {
		return false
	}
	if c.families == nil {
		return fam != bgp.FamilyLS
	}
	_, ok := c.families[fam]
	return ok
}

// Demux owns the daemon's single BGP subscription and dispatches each
// received route to the registered consumers.
type Demux struct {
	delegations map[string]func(bgp.RouteEvent) bool
	sub         bgp.RouteSubscriber
	lister      bgp.RouteLister
	logger      *zap.Logger
	// claims decides which endpoint behaviors belong to a plugin rather
	// than to the built-in appliers. Nil until SetClaimRegistry is called,
	// in which case nothing is claimed.
	claims *ClaimRegistry
	// claimGen counts registry swaps and delegation changes, so the
	// built-in view knows when routeClaimed may answer differently.
	claimGen uint64
	// ledger remembers which NLRIs were advertised under a claimed
	// behavior, so a withdraw -- which carries no attributes to decide
	// from -- inherits the decision its advertise made.
	ledger *claimLedger
	// importVRFs names the VRFs the built-in applier places a VPN path in.
	// Nil until SetVPNImportResolver is called; see builtinDeliveryState.
	importVRFs func(*bgp.VPNRoute) []uint32
	// evpnL3ImportVRFs names the VRFs the built-in applier places an EVPN RT5
	// path in. Nil until SetEVPNL3ImportResolver is called.
	evpnL3ImportVRFs func(*bgp.EVPNRoute) []uint32
	// endOfRIB receives the End-of-RIB markers. Nil until
	// SetEndOfRIBHandler is called; the markers are dropped then.
	endOfRIB func(peer netip.Addr, family bgp.Family)

	// lifecycleMu serializes subscription publication with Stop and restart.
	lifecycleMu sync.Mutex
	mu          sync.RWMutex
	consumers   []*consumer
	nextID      uint64
	ids         []uint64
	cancelSub   func()
	started     bool
}

// New builds a demux over sub. lister supplies the loc-rib snapshot for
// consumers that register after Start; it may be nil, in which case such
// consumers only see live updates. Both are usually the same *gobgp.Session.
func New(sub bgp.RouteSubscriber, lister bgp.RouteLister, logger *zap.Logger) *Demux {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Demux{sub: sub, lister: lister, logger: logger, ledger: newClaimLedger()}
}

// SetClaimRegistry installs the registry that decides which endpoint
// behaviors belong to a plugin. Call before Start; a demux with no registry
// treats every behavior as the built-in appliers'.
func (d *Demux) SetClaimRegistry(claims *ClaimRegistry) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.claims = claims
	d.claimGen++
}

// SetVPNImportResolver installs the function that names the VRFs the
// built-in applier places a VPN path in. With it, a claimed VPN path keeps
// the other paths of its prefix out of those VRFs only, and they still
// reach the applier for every other VRF that imports them. Without it, a
// claimed path withholds every path of its prefix. Call before Start.
func (d *Demux) SetVPNImportResolver(resolve func(*bgp.VPNRoute) []uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.importVRFs = resolve
}

// SetEVPNL3ImportResolver installs the function that names the VRFs the
// built-in applier places an EVPN RT5 path in. Call before Start.
func (d *Demux) SetEVPNL3ImportResolver(resolve func(*bgp.EVPNRoute) []uint32) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.evpnL3ImportVRFs = resolve
}

// SetEndOfRIBHandler installs the function that receives each End-of-RIB
// marker a peer sends. It is called on the dispatch goroutine, after every
// route the peer sent before the marker has reached the consumers, so the
// routes it ends are applied by the time it runs. It must not block. The
// markers reach no consumer: they carry no route, and a plugin has no use
// for a session-level event it cannot tell from a route. Call before Start.
func (d *Demux) SetEndOfRIBHandler(h func(peer netip.Addr, family bgp.Family)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.endOfRIB = h
}

// Register adds a plugin consumer. See RegisterBuiltin for Vinbero's own
// appliers, which are additionally shielded from plugin-claimed routes.
func (d *Demux) Register(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error) {
	return d.register(name, families, handler, false, true)
}

// RegisterQuiet adds a consumer without replaying the rib to it.
//
// It is for a consumer that pulls its own snapshot through SnapshotTo. The
// replay Register performs delivers through the same handler as a live
// update, which a consumer that queues and drops would treat the same way
// -- and a dropped snapshot is worse than a dropped update, because a
// consumer declaring desired sets prunes what it never saw. Such a
// consumer takes the snapshot itself, where it can afford to block.
func (d *Demux) RegisterQuiet(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error) {
	return d.register(name, families, handler, false, false)
}

// RegisterBuiltin adds a consumer implementing Vinbero's own behaviors. It
// is delivered every route except those whose endpoint behavior a plugin
// has claimed: acting on a claimed route would install an entry with the
// wrong semantics and collide with the plugin's own write to that prefix.
func (d *Demux) RegisterBuiltin(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error) {
	return d.register(name, families, handler, true, true)
}

// register adds a consumer. families restricts delivery; passing none
// excludes LS. The returned cancel removes the consumer and is
// safe to call more than once. A family outside bgp.DeliverableFamilies is
// refused before anything is kept.
//
// Registering after Start replays the loc-rib for the declared families
// (the default families when none were declared) so the consumer
// converges on routes that arrived before it existed.
func (d *Demux) register(name string, families []bgp.Family, handler bgp.RouteHandler, builtin, wantReplay bool) (func(), error) {
	if handler == nil {
		return nil, fmt.Errorf("demux: register %q: nil handler", name)
	}
	c := &consumer{name: name, handler: handler, builtin: builtin}
	if builtin {
		// Keep calls to a handler serial even when the two views progress
		// independently. A snapshot holds this lock for one action at a time.
		var call sync.Mutex
		c.handler = func(ev bgp.RouteEvent) {
			call.Lock()
			defer call.Unlock()
			handler(ev)
		}
		c.view = d.newBuiltinView(c.handler)
		c.unicast = d.newBuiltinView(c.handler)
	}
	if len(families) > 0 {
		c.families = make(map[bgp.Family]struct{}, len(families))
		for _, f := range families {
			if builtin && bgp.IsBuiltinFamily(f) {
				c.families[f] = struct{}{}
				continue
			}
			// Plugin registrations are refused earlier, before anything is
			// built (cplane.Manager); this holds every other consumer, and a
			// caller that skipped that check, to the same rule.
			if err := bgp.CheckDeliverableFamily(f); err != nil {
				return nil, fmt.Errorf("demux: register %q: %w", name, err)
			}
			c.families[f] = struct{}{}
		}
	}

	// A live handler can reuse the caller's slice as soon as we publish c.
	names := familyNames(families)
	if wantReplay {
		families = c.replayFamilies(families)
	}
	d.mu.Lock()
	id := d.nextID
	d.nextID++
	d.consumers = append(d.consumers, c)
	d.ids = append(d.ids, id)
	replay := d.started && wantReplay
	d.mu.Unlock()

	d.logger.Info("BGP demux consumer registered",
		zap.String("consumer", name),
		zap.Strings("families", names),
		zap.Bool("replay", replay))

	// Replay after the consumer is live so an update between the two is
	// seen rather than lost; the overlap is a duplicate, which
	// level-triggered consumers absorb.
	if replay {
		d.replay(c, families)
	}

	var once sync.Once
	return func() { once.Do(func() { d.remove(id) }) }, nil
}

// remove drops the consumer registered under id.
func (d *Demux) remove(id uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, got := range d.ids {
		if got != id {
			continue
		}
		name := d.consumers[i].name
		d.consumers = append(d.consumers[:i], d.consumers[i+1:]...)
		d.ids = append(d.ids[:i], d.ids[i+1:]...)
		d.logger.Info("BGP demux consumer removed", zap.String("consumer", name))
		return
	}
}

// Start opens the single underlying subscription. Consumers registered
// beforehand see the current=true replay of peer-learned routes; the
// daemon calls this once, after the applier is registered and before
// anything advertises. Start and Stop must not be called synchronously from a
// route handler, including waiting there for another goroutine to call them.
func (d *Demux) Start() error {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		return ErrAlreadyStarted
	}
	d.started = true
	d.mu.Unlock()

	// Each subscription captures its own gate: an old watcher can still invoke
	// its callback after cancellation, including after a later Start.
	var callbackMu sync.Mutex
	closed := false
	cancel, err := d.sub.Subscribe("", func(ev bgp.RouteEvent) {
		callbackMu.Lock()
		defer callbackMu.Unlock()
		if !closed {
			d.dispatch(ev)
		}
	})
	stop := func() {
		// A source may wait for callbacks in cancel; do not hold their gate here.
		if cancel != nil {
			cancel()
		}
		callbackMu.Lock()
		defer callbackMu.Unlock()
		closed = true
	}
	if err != nil {
		d.mu.Lock()
		d.started = false
		d.mu.Unlock()
		stop()
		return fmt.Errorf("demux: subscribe: %w", err)
	}
	d.mu.Lock()
	d.cancelSub = stop
	d.mu.Unlock()
	return nil
}

// Stop cancels and drains the underlying subscription, rejecting its late
// callbacks. Registered consumers remain for a later Start. Callers must stop
// their own snapshot/replay operations separately before destroying resources.
// Like Start, Stop must not be called or waited for from a route handler.
func (d *Demux) Stop() {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.mu.Lock()
	cancel := d.cancelSub
	d.cancelSub = nil
	d.started = false
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// dispatch fans out a callback admitted by the subscription gate. It runs
// on a gobgp-internal goroutine, so it must not block: it only filters and
// calls the consumers, which carry the same no-blocking contract.
func (d *Demux) dispatch(ev bgp.RouteEvent) {
	if ev.EndOfRIB {
		d.mu.RLock()
		h := d.endOfRIB
		d.mu.RUnlock()
		if h != nil {
			h(ev.Source.Peer, ev.Family)
		}
		return
	}
	// Drop this node's own advertisements. The post-policy stream carries
	// them once anything in the process advertises, and a consumer acting
	// on its own route would install self-pointing state (an own EVPN RT3
	// becomes a BUM peer pointing back at this node). ListRoutes applies
	// the same rule to the snapshot.
	if ev.Source.IsLocal() {
		return
	}
	wasClaimed := d.isClaimed(ev)

	d.mu.RLock()
	targets := make([]*consumer, 0, len(d.consumers))
	for _, c := range d.consumers {
		if !c.wants(ev.Family) {
			continue
		}
		// Built-ins see the transition through their view, which retracts
		// an earlier delivery before withholding a newly claimed path.
		targets = append(targets, c)
	}
	d.mu.RUnlock()

	// Retractions must reach built-ins before a plugin can apply the UPDATE.
	for _, builtin := range []bool{true, false} {
		for _, c := range targets {
			if c.builtin == builtin {
				if c.view != nil {
					c.viewFor(ev.Family).handleWithClaim(ev, ev.IsWithdraw && wasClaimed)
				} else {
					c.handler(ev)
				}
			}
		}
	}
}

// SnapshotTo replays the loc-rib for the given families to h, applying the
// same local-origin rule as live delivery. Passing no families replays
// the default families (bgp.WildcardFamilies).
//
// A consumer needs this when its view has to be rebuilt rather than
// updated: a plugin that was restarted has no memory of anything, and one
// whose events were dropped has a view with holes in it. Both are wrong in
// the same way, and a snapshot is what makes them right again -- which
// matters most for a consumer that declares desired sets, where a partial
// view does not merely delay convergence but actively prunes the state it
// cannot see.
//
// It delivers on the calling goroutine and returns when it is done, so the
// caller knows the view is complete. A consumer registered with
// RegisterQuiet, which replays nothing, takes its replay from this when it
// chooses, on a goroutine of its own if it must not wait for it.
func (d *Demux) SnapshotTo(families []bgp.Family, h bgp.RouteHandler) error {
	if d == nil || h == nil {
		return nil
	}
	if d.lister == nil {
		return nil
	}
	want := families
	if len(want) == 0 {
		want = bgp.WildcardFamilies()
	}
	for _, fam := range want {
		err := d.lister.ListRoutes(fam, func(ev bgp.RouteEvent) {
			if ev.Family != fam || ev.Source.IsLocal() {
				return
			}
			h(ev)
		})
		if err != nil {
			return fmt.Errorf("demux: snapshot %s: %w", fam, err)
		}
	}
	return nil
}

// RetractClaimedFromBuiltins tells Vinbero's own appliers to drop every
// route in the rib whose behavior is now claimed.
//
// A claim only decides where later routes go. A route that arrived before
// the claim existed has already been handed to the built-in appliers,
// which read a codepoint they do not implement as an ordinary service SID
// and install it under their own owner -- so the plugin's write to that
// same prefix is then refused for owner mismatch, and the entry with the
// wrong meaning is the one left carrying traffic. The claim has to reach
// back over what already happened, and a withdrawal is how the appliers
// are told to let go: it is the same path an ordinary withdraw takes, so
// nothing here needs to know how each of them stores what it installed.
//
// Withdrawing what an applier does not hold is a no-op, so this is safe to
// call whenever the claimed set grows, including when it changes nothing.
func (d *Demux) RetractClaimedFromBuiltins() {
	if d.lister == nil {
		return
	}

	d.mu.Lock()
	builtins := make([]*consumer, 0, len(d.consumers))
	for _, c := range d.consumers {
		if c.builtin {
			builtins = append(builtins, c)
		}
	}
	started := d.started
	d.mu.Unlock()
	if !started || len(builtins) == 0 {
		return
	}
	scans := make(map[*builtinView]*builtinScan, 2*len(builtins))
	for _, c := range builtins {
		for _, v := range []*builtinView{c.view, c.unicast} {
			scans[v] = v.beginScan()
			defer scans[v].close()
		}
	}

	var retracted int
	for _, fam := range bgp.WildcardFamilies() {
		err := d.lister.ListRoutes(fam, func(ev bgp.RouteEvent) {
			if ev.Source.IsLocal() || ev.IsWithdraw {
				return
			}
			// Read the registry rather than isClaimed: this is not a
			// delivery, and recording it in the withdrawal ledger would
			// claim a path the appliers are being told to forget.
			if !d.routeClaimed(ev) {
				return
			}
			for _, c := range builtins {
				if len(c.families) > 0 {
					if _, want := c.families[ev.Family]; !want {
						continue
					}
				}
				scans[c.viewFor(ev.Family)].retract(ev)
			}
			retracted++
		})
		if err != nil {
			d.logger.Warn("listing routes to retract from the built-in appliers",
				zap.String("family", string(fam)), zap.Error(err))
		}
	}
	// VPN and EVPN RT5 paths of one prefix can occur in different
	// families. Finish the walk before deciding each group once.
	for _, c := range builtins {
		scans[c.view].finish()
		scans[c.unicast].finish()
	}
	if retracted > 0 {
		d.logger.Info("retracted routes from the built-in appliers because their behavior is now claimed",
			zap.Int("routes", retracted))
	}
}

// RefreshBuiltinClaims restores the built-in view after tentative claims were
// rolled back. It uses retained live paths, so it cannot reintroduce a path
// withdrawn since registration began.
func (d *Demux) RefreshBuiltinClaims() {
	d.mu.RLock()
	var views []*builtinView
	for _, c := range d.consumers {
		if c.view != nil {
			views = append(views, c.view, c.unicast)
		}
	}
	d.mu.RUnlock()
	for _, view := range views {
		view.refresh()
	}
}

// ReleaseBuiltinClaims gives the built-in appliers what the claims on
// codepoints kept from them, once those claims are released: a path of the
// same prefix without such a codepoint, which a claimed path kept out of a
// VRF, is delivered or has its exclusion lifted. The paths that carry a
// released codepoint stay withheld until they change; delivered now, the
// appliers would install a codepoint they do not implement as an ordinary
// service SID. One that was delivered after the release and before this
// call, because it or another path of its prefix changed, stays delivered.
// Call it after the release;
// RefreshBuiltinClaims would hand those paths over too.
//
// It walks the paths the views retain, in memory, and sends only what
// changes, so it is meant for a release, not for every update.
func (d *Demux) ReleaseBuiltinClaims(codepoints []uint16) {
	if d == nil || len(codepoints) == 0 {
		return
	}
	released := make(map[uint16]struct{}, len(codepoints))
	for _, cp := range codepoints {
		released[cp] = struct{}{}
	}
	d.mu.RLock()
	var views []*builtinView
	for _, c := range d.consumers {
		if c.view != nil {
			views = append(views, c.view, c.unicast)
		}
	}
	d.mu.RUnlock()
	for _, view := range views {
		view.release(released)
	}
}

// ReplayBuiltin replays the RIB through a registered applier's live view.
// In particular, EVPN import-surface rescue must retain the same path history
// as live delivery so a later claim retracts every installed sibling path.
//
// Each replayed view stays locked across the RIB read and delivery. Live
// events in that view then follow the replay. ListRoutes must not wait
// for a live handler to finish; GoBGP's management loop and watch queue satisfy
// this contract. Call without holding any lock the applier's handler needs.
func (d *Demux) ReplayBuiltin(name string, families []bgp.Family) error {
	return d.ReplayBuiltinScoped(name, families, nil)
}

// ReplayBuiltinScoped is ReplayBuiltin with the delivery run inside scope,
// which holds off live delivery of the tracked families throughout (see
// apply.ReplayScope). A replay without unicast leaves the unicast view open,
// so live unicast proceeds between its callbacks unless a live VPN, EVPN or
// other tracked update is queued ahead of it: the subscription delivers in
// order, so that update waits for the replay and all later ones wait behind
// it. A nil scope delivers directly.
func (d *Demux) ReplayBuiltinScoped(name string, families []bgp.Family, scope func(deliver func() error) error) error {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	var target *consumer
	for _, c := range d.consumers {
		if c.builtin && c.name == name {
			if target != nil {
				d.mu.RUnlock()
				return fmt.Errorf("demux: ambiguous built-in consumer %q", name)
			}
			target = c
		}
	}
	d.mu.RUnlock()
	if target == nil {
		return fmt.Errorf("demux: unknown built-in consumer %q", name)
	}
	want := target.replayFamilies(families)
	defer target.lockReplay(want)()
	deliver := func() error {
		return d.SnapshotTo(want, func(ev bgp.RouteEvent) {
			if !ev.IsWithdraw && target.wants(ev.Family) {
				target.viewFor(ev.Family).handleLocked(ev, false)
			}
		})
	}
	if scope == nil {
		return deliver()
	}
	return scope(deliver)
}

// isClaimed decides whether a route belongs to a plugin rather than to the
// built-in appliers.
//
// An advertise is decided by its endpoint behavior and the answer is
// recorded against its NLRI. A withdraw carries no attributes at all -- BGP
// sends only the NLRI being removed -- so its behavior always decodes as 0
// and the question can only be answered from what the advertise recorded.
// Without that, every withdraw of a claimed route would reach the built-in
// applier as a delete for state it never installed.
func (d *Demux) isClaimed(ev bgp.RouteEvent) bool {
	key := nlriKey(ev)
	if ev.IsWithdraw {
		if d.ledger.isClaimed(key) {
			// This path is going away; stop tracking it so the ledger
			// follows the live routes rather than growing forever. The
			// NLRI stays claimed while another peer still advertises it,
			// so that peer's own withdraw is recognized too.
			d.ledger.forget(key, ev.Source)
			return true
		}
		return false
	}

	if d.routeClaimed(ev) {
		d.ledger.recordAdvertise(key, ev.Source)
		return true
	}
	// A path can be re-advertised under a different behavior; drop any
	// stale record so a later withdraw is not diverted on old information.
	d.ledger.forget(key, ev.Source)
	return false
}

// replay feeds c a loc-rib snapshot of the families selected at registration.
// Failures are logged. A consumer that misses the snapshot still converges
// from live updates.
func (d *Demux) replay(c *consumer, want []bgp.Family) {
	if d.lister == nil {
		return
	}
	handler := c.handler
	if c.view != nil {
		defer c.lockReplay(want)()
		handler = func(ev bgp.RouteEvent) { c.viewFor(ev.Family).handleLocked(ev, false) }
	}
	for _, fam := range want {
		err := d.lister.ListRoutes(fam, func(ev bgp.RouteEvent) {
			if ev.Family != fam || ev.Source.IsLocal() {
				return // defense in depth; ListRoutes already skips these
			}
			// The snapshot applies the same claim rule as the live stream:
			// a built-in consumer registering after a plugin claimed a
			// behavior must not pick those routes up from the replay.
			d.isClaimed(ev)
			handler(ev)
		})
		if err != nil {
			d.logger.Warn("BGP demux replay failed",
				zap.String("consumer", c.name),
				zap.String("family", fam.String()),
				zap.Error(err))
		}
	}
}

// familyNames renders families for a log field, reporting the empty list
// as "all".
func familyNames(families []bgp.Family) []string {
	if len(families) == 0 {
		return []string{"all"}
	}
	out := make([]string, 0, len(families))
	for _, f := range families {
		out = append(out, f.String())
	}
	return out
}

// SetDelegation installs an operator-approved route matcher. It changes neither
// peer configuration nor plugin scope; callers must retract before publication.
//
// A matcher may read state the demux does not see. While one is installed,
// the built-in view therefore asks the claims of every path of a prefix at
// each of its events, as it does for a prefix with a claimed path.
func (d *Demux) SetDelegation(name string, match func(bgp.RouteEvent) bool) {
	d.mu.Lock()
	d.claimGen++
	if d.delegations == nil {
		d.delegations = map[string]func(bgp.RouteEvent) bool{}
	}
	if match == nil {
		delete(d.delegations, name)
	} else {
		d.delegations[name] = match
	}
	d.mu.Unlock()
}
func (d *Demux) routeClaimed(ev bgp.RouteEvent) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.claims != nil && d.claims.IsClaimed(ev.EndpointBehavior) {
		return true
	}
	for _, match := range d.delegations {
		if match(ev) {
			return true
		}
	}
	return false
}
