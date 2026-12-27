package cplane

// A model of what a plugin advertises, checked against the real PluginOps
// over sequences of events.
//
// The model (modelState) is a pure function from what the plugin declared and
// what the daemon holds -- bindings, scope, local SIDs, locators, other
// producers, injected failures -- to the routes that should be on the wire.
// It states the rules docs/design/ja/cplane-plugin.md promises, read the way
// a per-route reconcile would apply them: the later declaration decides, a
// refused declaration changes nothing, every route stands or waits on its
// own. Once the owner releases a SID its old routes stay withdrawn.

//
// The real side (modelWorld) is a PluginOps over fakes that record every
// call and fail on the keys a test names. A run drives the real side once and
// records every step (traceReal); the model is then run over the record
// (modelTrace.check). After every step the invariants hold (checkStep); once
// the failures stop and the retries ran out, the wire, allocated SIDs and forwarding are
// what the model says (checkSettled).

//
// TestAdvertiseModel runs every sequence up to VINBERO_ADVERTISE_MODEL_LENGTH
// events (2 by default, which CI runs; 3 takes about three minutes under
// -race) and modelSequences; TestAdvertiseModelRandom runs longer ones.
//
// To add an event, add a modelEvent to modelEvents: what it does to the
// world, and what it does to the model.

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

// The world: two VRFs in scope and one outside it, three prefixes, two local
// SIDs, two locators, and another owner (ownerB) holding keys.
const (
	mVRFA   = testVRF
	mVRFB   = "vpn-b"
	mVRFOut = "vpn-z"
	mP1     = "10.1.0.0/24"
	mP2     = "10.2.0.0/24"
	mP3     = "10.3.0.0/24"
	mRDA    = testRD
	mRDA2   = "65000:77"
	mRDB    = "65000:2"
	// mTaken is the trigger ownerB holds while bTakesHeadend is in force.
	mTaken = "10.0.0.9/32"
)

// The local SID declarations: s1 and s2 in main, s1 alone, s2 moved to second.
var (
	mSIDsBoth  = []LocalSID{{Name: "s1", Locator: "main", Slot: 33}, {Name: "s2", Locator: "main", Slot: 34}}
	mSIDsOne   = []LocalSID{{Name: "s1", Locator: "main", Slot: 33}}
	mSIDsMoved = []LocalSID{{Name: "s1", Locator: "main", Slot: 33}, {Name: "s2", Locator: "second", Slot: 34}}
)

// mRoute is a declared route: a prefix in a VRF naming a local SID by the
// name the plugin gave it. The plugin writes the address it was told.
type mRoute struct{ prefix, vrf, sid string }

// mDecl is one declaration.
type mDecl struct {
	kind   v1.PluginApplyKind
	routes []mRoute
	fwd    []string // a composition's headend triggers
	target string
	sids   []LocalSID // a LOCAL_SID set
}

func advertiseDecl(routes ...mRoute) mDecl {
	return mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, routes: routes}
}

func compositionDecl(fwd []string, routes ...mRoute) mDecl {
	return mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, routes: routes, fwd: fwd, target: "fd00:a::1"}
}

func localSIDDecl(sids []LocalSID) mDecl {
	return mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, sids: sids}
}

var (
	declA1    = advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFB, "s2"})
	declA2    = advertiseDecl(mRoute{mP2, mVRFA, "s1"}, mRoute{mP2, mVRFB, "s2"})
	declA0    = advertiseDecl()
	declAOut  = advertiseDecl(mRoute{mP1, mVRFA, "s1"}, mRoute{mP3, mVRFOut, "s1"})
	declC1    = compositionDecl([]string{"10.0.0.1/32"}, mRoute{mP1, mVRFA, "s1"}, mRoute{mP3, mVRFA, "s2"})
	declC1Fwd = compositionDecl([]string{"10.0.0.2/32"}, mRoute{mP1, mVRFA, "s1"}, mRoute{mP3, mVRFA, "s2"})
	declC2    = compositionDecl([]string{"10.0.0.2/32"}, mRoute{mP3, mVRFB, "s1"})
	declCTake = compositionDecl([]string{mTaken}, mRoute{mP2, mVRFA, "s1"})
	declCOut  = compositionDecl([]string{"10.0.0.1/32"}, mRoute{mP1, mVRFOut, "s1"})
)

// bKey is the key ownerB takes: mP2 under vpn-a's first RD.
var bKey = wireKey(mRDA, mP2)

func wireKey(rd, prefix string) string { return rd + " " + prefix }

func keyPrefix(key string) string { return key[strings.IndexByte(key, ' ')+1:] }

// --- the model -------------------------------------------------------------

// mWant is a route of the standing declaration. bound records that its SID
// once resolved as the plugin's own: once it leaves, the route is dropped
// from the declaration rather than waiting for the SID to come back.
type mWant struct {
	prefix, vrf string
	sid         netip.Addr
	bound       bool
}

type modelState struct {
	strict bool
	// published, ready: the plugin is live and, with an input policy, its
	// input is ready. A declaration made otherwise is staged.
	published, ready bool
	// fault: the input failed, and only a replay begun once its cleanup
	// finished (cleanupOwed false) makes it ready again.
	fault, cleanupOwed bool
	dead               bool
	staged             []mDecl
	stagedAddr         []map[string]netip.Addr
	// standing is the declaration that decides the routes, hasStanding
	// whether there is one; fwd is the forwarding target, the headends of
	// the newest accepted composition; held is a refused composition an
	// input policy keeps for retry.
	standing      []mWant
	hasStanding   bool
	fromComp      bool
	heldNewer     bool   // true until a later route declaration is accepted
	heldAdvertise bool   // a staged ADVERTISE refused at publication
	heldSIDs      *mDecl // withdrawal prevented the set from applying
	partial       bool   // the previous composition removed entries before a write failed

	fwd      []string
	target   string
	held     *mDecl
	heldAddr map[string]netip.Addr

	// The daemon's side.
	bound      map[string]string // VRF -> RD; absent is unbound
	scope      map[string]bool
	sids       map[string]netip.Addr // name -> address
	sidLocator map[netip.Addr]string
	draining   map[netip.Addr]bool
	locators   map[string]bool
	bLease     map[string]bool // keys ownerB holds
	operator   map[string]bool // keys a producer without a lease holds
	// awaitRetry: keys such a producer let go while the plugin wanted
	// them. BGP refused the plugin's route, and nothing tells the host
	// when the producer lets go: the key goes out at its retry.
	awaitRetry map[string]bool
	bHeadend   bool
	// Injected failures, which stop at heal.
	failAdv, failWd map[string]bool // by prefix
	failFwd         bool
	// wire is the last expectation, which breaks ties under a shared RD the
	// way the ledger does: the route already on the wire keeps the key, even
	// with another SID. wireVRF is the VRF of that route.
	wire, wireVRF map[string]string
	// A withdrawal can fail only for a path that was on the wire.
	// A failed advertisement may have left the desired path absent.
	liveBefore map[string]string
}

func newModelState(strict bool, addr map[string]netip.Addr) *modelState {
	s := &modelState{
		strict: strict, published: true, ready: true,
		bound:      map[string]string{mVRFA: mRDA, mVRFB: mRDB},
		scope:      map[string]bool{mVRFA: true, mVRFB: true},
		sids:       map[string]netip.Addr{},
		sidLocator: map[netip.Addr]string{},
		draining:   map[netip.Addr]bool{},
		locators:   map[string]bool{"main": true, "second": true},
		bLease:     map[string]bool{}, operator: map[string]bool{}, awaitRetry: map[string]bool{},
		failAdv: map[string]bool{}, failWd: map[string]bool{},
		wire: map[string]string{}, wireVRF: map[string]string{},
	}
	s.applySIDs(mSIDsBoth, addr)
	return s
}

func (s *modelState) clone() *modelState {
	c := *s
	c.staged = slices.Clone(s.staged)
	c.stagedAddr = slices.Clone(s.stagedAddr)
	c.standing = slices.Clone(s.standing)
	c.fwd = slices.Clone(s.fwd)
	for _, m := range []*map[string]string{&c.bound, &c.wire, &c.wireVRF} {
		*m = cloneMap(*m)
	}
	for _, m := range []*map[string]bool{&c.scope, &c.locators, &c.bLease, &c.operator, &c.awaitRetry, &c.failAdv, &c.failWd} {
		*m = cloneMap(*m)
	}
	c.sids = cloneMap(s.sids)
	c.sidLocator = cloneMap(s.sidLocator)
	c.draining = cloneMap(s.draining)

	return &c
}

func (s *modelState) live() bool { return s.published && (!s.strict || s.ready) }

func (s *modelState) owns(sid netip.Addr) bool {
	if s.draining[sid] {
		return true
	}
	for _, a := range s.sids {
		if a == sid {
			return true
		}
	}
	return false
}

// commit is a declaration the plugin committed, naming the addresses in addr.
func (s *modelState) commit(d mDecl, addr map[string]netip.Addr) {
	if s.dead {
		return
	}

	if !s.live() {
		// One staged declaration per kind, the newest moved to the end.
		for i := range s.staged {
			if s.staged[i].kind == d.kind {
				s.staged = slices.Delete(s.staged, i, i+1)
				s.stagedAddr = slices.Delete(s.stagedAddr, i, i+1)
				break
			}
		}
		s.staged = append(s.staged, d)
		s.stagedAddr = append(s.stagedAddr, cloneMap(addr))
		return
	}
	s.apply(d, addr)
	if !s.strict && d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
		// A live commit reported the refusal to this plugin.
		s.heldSIDs = nil
	}
}

func (s *modelState) apply(d mDecl, addr map[string]netip.Addr) {

	switch d.kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		s.heldSIDs = nil
		seen := map[string]bool{}
		for _, sid := range d.sids {
			if seen[sid.Name] {
				return
			}
			seen[sid.Name] = true
		}
		// A failed withdrawal leaves the SID allocated. Live plugins
		// without an input policy must themselves repeat the commit.
		for name, sid := range s.sids {
			if seen[name] {
				continue
			}
			for key, live := range s.liveBefore {
				if live == sid.String() && s.failWd[keyPrefix(key)] {
					s.heldSIDs = &d
					return
				}
			}
		}
		s.applySIDs(d.sids, addr)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		if s.refuses(d) {
			// A superseded partial group write is swept, not
			// completed. Its routes cannot go out without it.
			if s.partial {
				s.partial = false
				s.fwd = nil
				if s.fromComp {
					s.standing = nil
				}
			}
			if s.strict {
				s.held, s.heldAddr, s.heldNewer = &d, cloneMap(addr), true
			}

			return
		}
		s.held = nil

		s.partial = s.failFwd && slices.Contains(d.fwd, "10.0.0.2/32") && len(s.fwd) > 0 && !slices.Equal(s.fwd, d.fwd)
		s.accept(d, addr)
		s.fwd, s.target = slices.Clone(d.fwd), d.target

	default:
		s.heldAdvertise = false
		// An ADVERTISE declaration is refused whole only for the plugin's
		// own error; every route of an accepted one stands or waits on its
		// own.
		if s.refuses(d) {
			return
		}
		s.heldNewer = false
		s.accept(d, addr)
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// refuses is the plugin's own error: a VRF outside its scope, or a headend
// another owner holds. Everything else waits per route.
func (s *modelState) refuses(d mDecl) bool {
	for _, r := range d.routes {
		if !s.scope[r.vrf] {
			return true
		}
	}
	return s.refusesForwarding(d)
}

// refusesForwarding: a headend of the composition is another owner's.
func (s *modelState) refusesForwarding(d mDecl) bool {
	return s.bHeadend && slices.Contains(d.fwd, mTaken)
}

func (s *modelState) accept(d mDecl, addr map[string]netip.Addr) {
	s.heldAdvertise = false
	s.fromComp = d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	s.awaitRetry = map[string]bool{} // a new declaration tries every key

	s.standing = s.standing[:0:0]
	for _, r := range d.routes {
		sid := addr[r.sid]
		s.standing = append(s.standing, mWant{prefix: r.prefix, vrf: r.vrf, sid: sid})
	}
	s.hasStanding = true
}

// editBinding is an operator's binding edit, as the server reports it.
func (s *modelState) editBinding(vrf, rd string) {

	if rd == "" {
		delete(s.bound, vrf)
	} else {
		s.bound[vrf] = rd
	}

}

// acceptsHeld reports whether the held composition would be accepted now.
func (s *modelState) acceptsHeld() bool {
	return !s.refuses(*s.held)
}

// applyHeld applies the held composition.
func (s *modelState) applyHeld() {
	d, addr := *s.held, s.heldAddr
	s.held = nil
	if s.heldNewer {
		s.accept(d, addr)
	}
	s.fwd, s.target = slices.Clone(d.fwd), d.target

}

// editThenCommit is a binding edit during which the plugin commits d.
func (s *modelState) editThenCommit(vrf, rd string, d mDecl, addr map[string]netip.Addr) {
	s.editBinding(vrf, rd)
	s.commit(d, addr)
}

func (s *modelState) clear() {
	s.standing, s.hasStanding, s.fromComp, s.fwd, s.held = nil, true, false, nil, nil
	s.heldNewer = false

}

// dropHeld is what a replay, a trap or a lost input does to what waits:
// nothing staged or held for retry survives it.
func (s *modelState) dropHeld() {
	s.staged, s.stagedAddr, s.held = nil, nil, nil
	s.heldSIDs, s.heldAdvertise = nil, false

}

// applySIDs applies a LOCAL_SID set. A name moved to another locator drains
// at its old address; a name left out is released. A route naming an address
// the plugin no longer owns leaves the declaration: the wait for an unowned
// SID ends at the next LOCAL_SID apply.
func (s *modelState) applySIDs(want []LocalSID, addr map[string]netip.Addr) {
	next := map[string]netip.Addr{}
	for _, d := range want {
		a := addr[d.Name]
		if old, ok := s.sids[d.Name]; ok && old != a {
			s.draining[old] = true
		}
		next[d.Name] = a
		s.sidLocator[a] = d.Locator
	}
	s.sids = next
	s.dropUnowned()
}

// dropUnowned drops the routes naming a SID the plugin does not own any more.
func (s *modelState) dropUnowned() {

	s.standing = slices.DeleteFunc(s.standing, func(w mWant) bool { return !s.owns(w.sid) })

}

func (s *modelState) releaseSIDs() {
	s.sids = map[string]netip.Addr{}
	s.draining = map[netip.Addr]bool{}
}

// settle binds the SIDs the routes resolved to and drops the routes whose
// bound SID left (P8). Run after every event.
func (s *modelState) settle() {
	keep := s.standing[:0]
	for _, w := range s.standing {
		owned := s.owns(w.sid)
		if w.bound && !owned {
			continue
		}
		w.bound = w.bound || owned
		keep = append(keep, w)
	}
	s.standing = keep
	s.wire, s.wireVRF = s.expected()
}

// expected is the wire the model wants for the plugin: every standing route
// that resolves, less the keys another producer holds; under a shared RD the
// route already on the wire keeps the key, even if its SID changed, else the
// first VRF by name. It returns the SID and the VRF of each key's route.
func (s *modelState) expected() (map[string]string, map[string]string) {
	type cand struct {
		vrf, sid string
	}
	bound := s.bound

	byKey := map[string][]cand{}
	for _, w := range s.standing {
		rd, ok := bound[w.vrf]
		locOK := s.locators[s.sidLocator[w.sid]]
		if !s.scope[w.vrf] || !ok || !s.owns(w.sid) || !locOK {
			continue
		}
		key := wireKey(rd, w.prefix)
		// A newer held ADVERTISE can omit this key. Until it applies,
		// binding edits may withdraw but cannot originate from the old set.
		if s.heldAdvertise && s.wireVRF[key] != w.vrf {
			continue
		}
		if s.bLease[key] || s.operator[key] {
			continue
		}
		byKey[key] = append(byKey[key], cand{w.vrf, w.sid.String()})
	}
	out, vrfs := map[string]string{}, map[string]string{}
	for key, cs := range byKey {
		sort.Slice(cs, func(i, j int) bool { return cs[i].vrf < cs[j].vrf })
		pick := cs[0]
		for _, c := range cs {
			if s.wire[key] != "" && s.wireVRF[key] == c.vrf {
				pick = c
				break
			}
		}
		out[key], vrfs[key] = pick.sid, pick.vrf
	}
	return out, vrfs
}

// publish applies what was staged. A LOCAL_SID set is allocated then, so
// it takes the addresses the plugin is told at the publication (now); the
// routes keep the addresses the plugin wrote, and are applied after it.
// ADVERTISE and COMPOSITION
// both state the routes, so only the newer of the two staged ones does: an
// older ADVERTISE is not applied, and an older composition only writes its
// forwarding. If the newer one is refused, the older one states them.
func (s *modelState) publish(now sidAddrs) {
	if s.dead || (s.strict && (s.fault || s.cleanupOwed)) {
		return
	}
	s.published, s.ready = true, true

	staged, addrs := s.staged, s.stagedAddr
	s.staged, s.stagedAddr = nil, nil
	newest := -1
	for i, d := range staged {
		if d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
			// The local SID set goes first, so routes resolve against
			// the SIDs the plugin last stated.
			s.apply(d, now)
			continue
		}
		newest = i
	}
	other := -1 // the newest staged declaration of the other kind
	for i, d := range staged {
		if newest >= 0 && d.kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID && d.kind != staged[newest].kind {
			other = i
		}
	}
	refused := newest >= 0 && s.refuses(staged[newest])
	for i, d := range staged {
		switch {
		case d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
			continue
		case i == newest, i == other && refused:
		case d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
			s.applyForwarding(d, addrs[i])
			continue
		default:
			continue
		}
		s.apply(d, addrs[i])
	}
	if refused && staged[newest].kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
		// An earlier accepted composition gets to state its routes
		// first. The restriction applies to later edits.
		s.settle()
		s.heldAdvertise = true
	}
}

// applyForwarding is a composition that a newer route declaration
// supersedes: its forwarding is written, or held for retry if refused,
// and its routes are not taken.
func (s *modelState) applyForwarding(d mDecl, addr map[string]netip.Addr) {
	if s.refuses(d) {
		if s.strict {
			s.held, s.heldAddr, s.heldNewer = &d, cloneMap(addr), false
		}
		return
	}
	s.held = nil
	s.fwd, s.target = slices.Clone(d.fwd), d.target
}

// retry is what RetryPending reaches: the held composition, and an input
// cleanup owed.
func (s *modelState) retry(addr sidAddrs) {
	if s.dead {
		return
	}
	if s.cleanupOwed && !s.anyFailWd() {
		s.cleanupOwed = false
	}

	if s.heldSIDs != nil && s.live() {
		s.apply(*s.heldSIDs, addr)
	}
	if s.live() && !s.failFwd {
		s.partial = false
	}
	if s.held != nil && s.live() && s.acceptsHeld() {
		s.applyHeld()
	}
	s.awaitRetry = map[string]bool{}
}

// letGo is the producer without a lease giving key up. A route of the
// plugin it held back goes out at the key's retry.
func (s *modelState) letGo(key string) {
	held := s.operator[key]
	delete(s.operator, key)
	if want, _ := s.expected(); held && want[key] != "" {
		s.awaitRetry[key] = true
	}
}

func (s *modelState) anyFailWd() bool {
	// A failed earlier withdrawal can leave paths that the current
	// declaration no longer names. Cleanup has to remove those too.
	for key := range s.liveBefore {
		if s.failWd[keyPrefix(key)] {
			return true
		}
	}
	return false
}

func (s *modelState) heal() {
	s.failAdv, s.failWd, s.failFwd = map[string]bool{}, map[string]bool{}, false
}

// --- the real side ---------------------------------------------------------

// modelLog is the order of the calls the fakes saw.
type modelLog struct {
	mu    sync.Mutex
	calls []modelCall
}

type modelCall struct {
	op       string // advertise, withdraw, create, update, delete
	key      string // wire key, or headend trigger
	vrf      string // the VRF a route's route target names
	sid      string
	behavior uint16 // actual endpoint behavior at withdrawal
	fail     bool
}

func (l *modelLog) add(c modelCall) {
	l.mu.Lock()
	l.calls = append(l.calls, c)
	l.mu.Unlock()
}

func (l *modelLog) take() []modelCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.calls
	l.calls = nil
	return out
}

// wireRecorder is the BGP session: what is on the wire, and the failures a
// test injects by prefix, or by key for a producer that holds no lease.
type wireRecorder struct {
	fakeAdvertiser
	log      *modelLog
	mu       sync.Mutex
	routes   map[string]bgp.VPNRoute
	failAdv  map[string]bool
	failWd   map[string]bool
	operator map[string]bool
	onAdv    func()
}

func newWireRecorder(log *modelLog) *wireRecorder {
	return &wireRecorder{log: log, routes: map[string]bgp.VPNRoute{}, failAdv: map[string]bool{}, failWd: map[string]bool{}, operator: map[string]bool{}}
}

// rtVRF names the VRF of a route by its route target, which an RD edit keeps.
func rtVRF(rts []string) string {
	for _, rt := range rts {
		switch rt {
		case mRDA:
			return mVRFA
		case mRDB:
			return mVRFB
		}
	}
	return ""
}

func (w *wireRecorder) Advertise(_ context.Context, r bgp.VPNRoute) error {
	w.mu.Lock()
	key := wireKey(r.RD, r.Prefix)
	fail := w.failAdv[r.Prefix] || w.operator[key]
	if !fail {
		w.routes[key] = r
	}
	hook := w.onAdv
	w.onAdv = nil
	w.mu.Unlock()
	w.log.add(modelCall{op: "advertise", key: key, vrf: rtVRF(r.RTs), sid: r.SRv6SID, fail: fail})
	if hook != nil {
		hook()
	}
	if fail {
		return fmt.Errorf("simulated refusal of %s", key)
	}
	return nil
}

func (w *wireRecorder) Withdraw(_ context.Context, k bgp.RouteKey) error {
	w.mu.Lock()
	key := wireKey(k.RD, k.Prefix)
	behavior := w.routes[key].EndpointBehavior
	fail := w.failWd[k.Prefix]
	if !fail {
		delete(w.routes, key)
	}
	w.mu.Unlock()
	w.log.add(modelCall{op: "withdraw", key: key, behavior: behavior, fail: fail})
	if fail {
		return fmt.Errorf("simulated withdraw failure of %s", key)
	}
	return nil
}

func (w *wireRecorder) snapshot() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make(map[string]string, len(w.routes))
	for k, r := range w.routes {
		out[k] = r.SRv6SID
	}
	return out
}

// bSID is the SID ownerB's route carries, which tells it apart on the wire.
const bSID = "fd00:9::1"

type modelWorld struct {
	t        testing.TB
	strict   bool
	fix      *handoverFixture
	p        *PluginOps
	pl       *plugin
	m        *Manager
	log      *modelLog
	wire     *wireRecorder
	fwd      *fakeHeadendOps
	bindings *fakeBindingSource
	locators *fakeLocatorSource
	scope    Scope
	// addr is what the plugin was told: SID name -> address.
	addr map[string]netip.Addr
	// unregistered: the operator unregistered the plugin, and repeats it
	// until it succeeds.
	unregistered bool
	rev          uint64
}

func modelScope(vrfs ...string) Scope {
	scope := testScope()
	scope.VRFs = vrfs
	return scope
}

func newModelWorld(t testing.TB, strict bool) *modelWorld {
	w := &modelWorld{t: t, strict: strict, fix: newHandoverFixture(t.(*testing.T)), log: &modelLog{}, addr: map[string]netip.Addr{}}
	w.wire = newWireRecorder(w.log)
	w.bindings = testBindings()
	w.bindings.set(mVRFB, vrfbgp.Binding{VRFName: mVRFB, RD: mRDB, ExportRTs: []string{mRDB}}.Normalize())
	w.locators = &fakeLocatorSource{byName: map[string]locator.Locator{"main": inventoryLocator(), "second": secondLocator()}}
	w.scope = modelScope(mVRFA, mVRFB)
	if strict {
		sf := newServiceFake()
		w.fwd = sf.fakeHeadendOps
		w.p = compositionOpsOn(t.(*testing.T), sf)
		publishComposition(t.(*testing.T), w.p)
		w.p.caps[wasm.CapAdvertise] = struct{}{}
		w.p.caps[wasm.CapLocalSID] = struct{}{}
		w.p.policy.contexts[0].families = append(w.p.policy.contexts[0].families, "vpnv4")
		w.p.localSIDs = w.fix.set
		useAdvertiseSet(w.p, NewAdvertiseSet(w.wire, w.p.leases))
	} else {
		w.fwd = newFakeHeadendOps()
		w.p = w.newPlainOps(NewAdvertiseSet(w.wire, NewLeases()), false, nil)
		if err := w.p.Publish(); err != nil {
			t.Fatal(err)
		}
	}
	w.p.guard = NewGuard(w.scope, w.locators, w.bindings)
	w.p.onLocalSIDs = w.told
	w.fwd.beforeCreate = func(prefix string) {
		w.fwd.mu.Lock()
		defer w.fwd.mu.Unlock()
		op := "create"
		if w.fwd.v4[prefix] != nil {
			op = "update"
		}
		w.log.add(modelCall{op: op, key: prefix, fail: prefix == w.fwd.failOn})
	}
	w.fwd.beforeDelete = func(prefix string) {
		w.fwd.mu.Lock()
		defer w.fwd.mu.Unlock()
		w.log.add(modelCall{op: "delete", key: prefix, fail: prefix == w.fwd.failDel})
	}
	w.pl = &plugin{name: "p", ops: w.p}
	w.m = &Manager{logger: zap.NewNop(), plugins: map[string]*plugin{"p": w.pl}}
	if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
		t.Fatal(err)
	}
	w.log.take()
	return w
}

func (w *modelWorld) newPlainOps(set *AdvertiseSet, takingOver bool, applyMu *sync.Mutex) *PluginOps {
	ops, err := NewPluginOps(PluginOpsConfig{
		takingOver: takingOver, ApplyMutex: applyMu,
		Owner: ownerA, Headend: w.fwd, Leases: set.leases, Advertise: set,
		LocalSIDs: w.fix.set, Capabilities: testCaps(), Guard: NewGuard(w.scope, w.locators, w.bindings),
		OnLocalSIDs: w.told,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return ops
}

func (w *modelWorld) told(fresh []AllocatedSID) bool {
	for _, a := range fresh {
		w.addr[a.Name] = a.SID
	}
	return true
}

func (w *modelWorld) owner() bpf.OwnerTag { return w.p.owner }

// commit declares d as the plugin does: begin, put, commit.
func (w *modelWorld) commit(d mDecl) error {
	chunk := &v1.PluginApplyChunk{LocalSids: localSIDProto(d.sids)}
	switch d.kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
		for _, r := range d.routes {
			chunk.AdvertisedRoutes = append(chunk.AdvertisedRoutes, &v1.PluginAdvertisedRoute{
				Family: "vpnv4", Vrf: r.vrf, Prefix: r.prefix, Srv6Sid: w.addr[r.sid].String(), NextHop: "2001:db8::1"})
		}
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		w.rev++
		chunk.DesiredRevision = w.rev
		for _, trigger := range d.fwd {
			chunk.ForwardingHeadends = append(chunk.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile",
				Entry: &v1.PluginHeadendEntry{TriggerPrefix: trigger, Segments: []string{d.target}, SrcAddr: "fd00:feed::1"}})
		}
		for _, r := range d.routes {
			chunk.BgpAdvertisements = append(chunk.BgpAdvertisements, w.rawRoute(r))
		}
	}
	gen, err := w.p.ApplyBegin(uint32(d.kind))
	if err != nil {
		return err
	}
	raw, err := proto.Marshal(chunk)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.p.ApplyPut(gen, raw); err != nil {
		w.p.ApplyAbort(gen)
		return err
	}
	return w.p.ApplyCommit(gen)
}

func localSIDProto(sids []LocalSID) []*v1.PluginLocalSid {
	var out []*v1.PluginLocalSid
	for _, s := range sids {
		out = append(out, &v1.PluginLocalSid{Name: s.Name, Locator: s.Locator, Slot: s.Slot})
	}
	return out
}

func (w *modelWorld) rawRoute(r mRoute) *v1.PluginBgpAdvertisement {
	t := w.t.(*testing.T)
	attr := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(w.addr[r.sid], gp.END_DT4)))
	n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix(r.prefix), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, gp.NewPathAttributeOrigin(0), mp, attr)
	a.Vrf = r.vrf
	return a
}

// setRD edits a VRF's binding, as an operator does, and reports it as the
// server does.
func (w *modelWorld) setRD(vrf, rd string) {
	if rd == "" {
		w.bindings.remove(vrf)
	} else {
		w.bindings.set(vrf, vrfbgp.Binding{VRFName: vrf, RD: rd, ExportRTs: []string{map[string]string{mVRFA: mRDA, mVRFB: mRDB}[vrf]}}.Normalize())
	}
	w.m.ReconcileAdvertised(context.Background(), vrf)
}

// wireOf is what the plugin has on the wire: every route but ownerB's.
func (w *modelWorld) wireOf() map[string]string {
	out := w.wire.snapshot()
	for key, sid := range out {
		if sid == bSID {
			delete(out, key)
		}
	}
	return out
}

func (w *modelWorld) forwarding() []string {
	w.fwd.mu.Lock()
	defer w.fwd.mu.Unlock()
	var out []string
	for prefix, owner := range w.fwd.owner4 {
		if owner == w.owner() {
			out = append(out, prefix)
		}
	}
	sort.Strings(out)
	return out
}

// successor re-registers the plugin without an input policy, as Register
// does: the old generation is retired, and the new one takes the owner over
// (Manager.handOver), unpublished until the next publication. build, if set,
// is what the new instance declares while it is built, before the takeover
// (Register builds first); edit, if set, is a binding edit that arrives
// during the handover. The injected failures
// stop first: a re-registration whose prune fails ends the registration
// (Manager.failPrune), which is not about routes.
func (w *modelWorld) successor(scope Scope, build []mDecl, edit func()) {
	w.heal()
	old, oldPl := w.p, w.pl
	w.scope = scope
	succ := w.newPlainOps(old.advertise, true, old.applyMu)
	pl := &plugin{name: "p", ops: succ}
	w.p, w.pl = succ, pl
	for _, d := range build {
		_ = w.commit(d)
	}
	old.retire()
	w.m.mu.Lock()
	w.m.plugins["p"] = pl
	w.m.mu.Unlock()
	reg := Registration{Name: "p"}
	var err error
	if edit == nil {
		err = w.m.handOver(context.Background(), reg, pl, oldPl, false)
	} else {
		if !succ.beginHandover() {
			w.t.Fatal("the new generation could not begin its handover")
		}
		edit()
		err = w.m.takeOverOwnerState(context.Background(), reg, pl, oldPl, false)
		w.m.endHandover(context.Background(), pl)
	}
	if err != nil {
		w.t.Fatalf("handover: %v", err)
	}
}

// --- the events ------------------------------------------------------------

// modelEvent is one thing that happens: to the world (real) and to the model.
// strict events need an input policy, plain ones a plugin without one.
type modelEvent struct {
	name   string
	id     string // the event of DESIGN 1.2 it stands for
	strict bool
	plain  bool
	last   bool // nothing follows it
	real   func(w *modelWorld)
	model  func(s *modelState, o modelObs)
	// check, if set, is what the real side must have done in the step,
	// independent of the model ("" when it did).
	check func(st modelStep) string
	// between: the step passes a state the model does not keep, such as
	// the RD of an edit the plugin commits during, so checkPassing does
	// not apply.
	between bool
}

func commitEvent(name, id string, d mDecl) modelEvent {
	return modelEvent{name: name, id: id, strict: d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION,
		real:  func(w *modelWorld) { _ = w.commit(d) },
		model: func(s *modelState, o modelObs) { s.commit(d, o.addr) }}
}

func bindingEvent(name, vrf, rd string) modelEvent {
	return modelEvent{name: name, id: "E5",
		real:  func(w *modelWorld) { w.setRD(vrf, rd) },
		model: func(s *modelState, _ modelObs) { s.editBinding(vrf, rd) }}
}

// These operations belong together. The staged set must fit before
// the edit and be refused at publication. Its replay drops the refusal.
var holdOverCap = modelEvent{name: "hold two vpn-b routes over a lowered cap", id: "E3/E5", strict: true,
	real: func(w *modelWorld) {
		w.p.beginInputReplay()
		if err := w.commit(advertiseDecl(declA1.routes[1], mRoute{mP3, mVRFB, "s2"})); err != nil {
			w.t.Fatal(err)
		}
		b, _ := w.bindings.Get(mVRFB)
		b.MaxPrefixes = 1
		w.bindings.set(mVRFB, b)
		w.m.ReconcileAdvertised(context.Background(), mVRFB)
		w.m.publish(w.pl, nil)
		if w.p.pending[declA1.kind] == nil {
			w.t.Fatal("missing held set")
		}
	},
	model: func(s *modelState, _ modelObs) { s.heldAdvertise = true },
}

var modelEvents = []modelEvent{
	commitEvent("compose via a", "E2", compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})),
	commitEvent("redirect via b", "E2", mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, fwd: []string{mP1}, target: "fd00:b::1"}),
	commitEvent("advertise via s2", "E1", advertiseDecl(mRoute{mP1, mVRFA, "s2"})),
	commitEvent("local SIDs s2", "E10", localSIDDecl(mSIDsBoth[1:])),
	commitEvent("duplicate s2", "E10", localSIDDecl([]LocalSID{mSIDsBoth[1], mSIDsBoth[1]})),
	commitEvent("advertise A1", "E1", declA1),
	commitEvent("advertise A2", "E1", declA2),
	commitEvent("advertise none", "E1", declA0),
	commitEvent("advertise out of scope", "E1", declAOut),
	commitEvent("compose C1", "E2", declC1),
	commitEvent("compose C1 forwarding only", "E2", declC1Fwd),
	commitEvent("compose C2", "E2", declC2),
	commitEvent("compose a taken headend", "E2", declCTake),
	commitEvent("compose out of scope", "E2", declCOut),
	commitEvent("local SIDs s1 s2", "E10", localSIDDecl(mSIDsBoth)),
	commitEvent("local SIDs s1", "E10", localSIDDecl(mSIDsOne)),
	commitEvent("local SIDs s2 moved", "E10", localSIDDecl(mSIDsMoved)),
	bindingEvent("unbind vpn-b", mVRFB, ""),
	bindingEvent("bind vpn-b", mVRFB, mRDB),
	bindingEvent("vpn-a new RD", mVRFA, mRDA2),
	bindingEvent("vpn-a old RD", mVRFA, mRDA),
	bindingEvent("vpn-b shares vpn-a's RD", mVRFB, mRDA),
	{name: "retry", id: "E4",
		real:  func(w *modelWorld) { w.p.RetryPending() },
		model: func(s *modelState, o modelObs) { s.retry(o.addr) }},
	{name: "drain deadline", id: "E11",
		real: func(w *modelWorld) {
			w.fix.clock = w.fix.clock.Add(drainDeadline + time.Second)
			_ = w.p.DrainLocalSIDs(context.Background(), w.fix.clock)
		},
		model: func(s *modelState, _ modelObs) {
			if len(s.draining) == 0 {
				return
			}
			s.draining = map[netip.Addr]bool{}
			s.dropUnowned()

		}},
	{name: "replay begins", id: "E7", strict: true,
		real: func(w *modelWorld) { w.p.beginInputReplay() },
		model: func(s *modelState, _ modelObs) {
			s.ready = false
			if s.heldAdvertise {
				s.heldAdvertise = false
				desired, _ := s.expected()
				for k := range desired {
					s.awaitRetry[k] = true
				}
			}
			s.dropHeld()

			if !s.cleanupOwed {
				s.fault = false
			}
		}},
	{name: "publish", id: "E3/E8",
		real:  func(w *modelWorld) { w.m.publish(w.pl, nil) },
		model: func(s *modelState, o modelObs) { s.publish(o.addr) }},
	{name: "input fails", id: "E9", strict: true,
		real: func(w *modelWorld) { _ = w.p.failInput("model") },
		model: func(s *modelState, _ modelObs) {
			s.cleanupOwed = s.cleanupOwed || s.anyFailWd()
			s.clear()
			s.releaseSIDs()
			s.fault, s.ready = true, false
			s.dropHeld()
		}},
	{name: "trap restart", id: "E17",
		// With an input policy the trap runs the input cleanup first
		// (Manager.handleTrapInput), then the instance restarts.
		real: func(w *modelWorld) {
			_ = w.p.failInputSparing("trap")
			w.p.BeginInstance()
		},
		model: func(s *modelState, _ modelObs) {
			if s.strict {
				s.cleanupOwed = s.cleanupOwed || s.anyFailWd()
				s.clear()
				s.releaseSIDs()
				s.ready, s.fault = false, false
			}

			s.published = false
			s.dropHeld()
		}},
	{name: "re-register", id: "E15", plain: true,
		real: func(w *modelWorld) { w.successor(w.scope, nil, nil) },
		model: func(s *modelState, _ modelObs) {
			s.heal()
			s.published, s.staged, s.stagedAddr = false, nil, nil
		}},
	{name: "re-register, A2 declared in the build", id: "E15", plain: true,
		real: func(w *modelWorld) { w.successor(w.scope, []mDecl{declA2}, nil) },
		model: func(s *modelState, o modelObs) {
			s.heal()
			s.published, s.staged, s.stagedAddr = false, nil, nil
			s.commit(declA2, o.addr)
		}},
	{name: "re-register, vpn-a new RD in the handover", id: "E6", plain: true,
		real: func(w *modelWorld) { w.successor(w.scope, nil, func() { w.setRD(mVRFA, mRDA2) }) },
		model: func(s *modelState, _ modelObs) {
			s.heal()
			s.editBinding(mVRFA, mRDA2)
			s.published, s.staged, s.stagedAddr = false, nil, nil
		}},
	{name: "re-register without vpn-b", id: "E14", plain: true,
		real: func(w *modelWorld) { w.successor(modelScope(mVRFA), nil, nil) },
		model: func(s *modelState, _ modelObs) {
			s.heal()
			s.scope = map[string]bool{mVRFA: true}
			s.standing = slices.DeleteFunc(s.standing, func(r mWant) bool { return r.vrf == mVRFB })
			s.published, s.staged, s.stagedAddr = false, nil, nil
		}},
	{name: "unregister", id: "E16", last: true,
		real: func(w *modelWorld) {
			w.unregistered = true
			_ = w.p.Flush()
		},
		model: func(s *modelState, _ modelObs) {
			s.clear()
			s.releaseSIDs()
			s.dead = true
		}},
	{name: "composition during an RD edit", id: "E18", strict: true, between: true,
		real:  func(w *modelWorld) { w.commitDuringEdit(declC2, mVRFA, mRDA2) },
		model: func(s *modelState, o modelObs) { s.editThenCommit(mVRFA, mRDA2, declC2, o.addr) }},
	{name: "locator second removed", id: "E19",
		real: func(w *modelWorld) {
			w.setLocator("second", false)
			w.m.ReconcileLocator(context.Background(), "second")
		},
		model: func(s *modelState, _ modelObs) { s.locators["second"] = false }},
	{name: "locator second added", id: "E19",
		real: func(w *modelWorld) {
			w.setLocator("second", true)
			w.m.ReconcileLocator(context.Background(), "second")
		},
		model: func(s *modelState, _ modelObs) { s.locators["second"] = true }},
	{name: "owner B takes a key", id: "lease",
		real: func(w *modelWorld) {
			_, _ = putRoutes(context.Background(), w.p.advertise, ownerB, []AdvertisedRoute{{
				Family: bgp.FamilyVPNv4, VRF: mVRFA, RD: mRDA, Prefix: mP2, SRv6SID: bSID, NextHop: "2001:db8::2", RouteTargets: []string{mRDA}}}, unlimited)
		},
		model: func(s *modelState, o modelObs) { s.bLease[bKey] = o.bLease },
		check: func(st modelStep) string {
			// ownerB gets the key exactly when the plugin did not hold
			// it, nor a producer without a lease.
			if want := st.prevWire[bKey] == "" && !st.obs.operator; st.obs.bLease != want {
				return fmt.Sprintf("ownerB holds %s: %v, want %v", bKey, st.obs.bLease, want)
			}
			return ""
		}},
	{name: "owner B lets the key go", id: "lease",
		real: func(w *modelWorld) {
			_, _ = putRoutes(context.Background(), w.p.advertise, ownerB, nil, unlimited)
			w.p.retryOwnerRoutes()
		},
		model: func(s *modelState, _ modelObs) {
			delete(s.bLease, bKey)
		}},
	{name: "a producer without a lease holds a key", id: "C-183",
		real: func(w *modelWorld) {
			w.wire.mu.Lock()
			if _, mine := w.wire.routes[bKey]; !mine {
				w.wire.operator[bKey] = true
			}
			w.wire.mu.Unlock()
		},
		model: func(s *modelState, o modelObs) { s.operator[bKey] = o.operator }},
	{name: "the producer without a lease lets go", id: "C-183",
		real:  func(w *modelWorld) { w.wire.mu.Lock(); delete(w.wire.operator, bKey); w.wire.mu.Unlock() },
		model: func(s *modelState, _ modelObs) { s.letGo(bKey) }},
	{name: "owner B takes a headend", id: "C-167", strict: true,
		real: func(w *modelWorld) {
			if err := w.p.leases.Acquire(LeaseHeadendV4, mTaken, ownerB); err == nil {
				w.fwd.mu.Lock()
				w.fwd.owner4[mTaken] = ownerB
				w.fwd.mu.Unlock()
			}
		},
		model: func(s *modelState, o modelObs) { s.bHeadend = o.bHeadend }},
	{name: "owner B lets the headend go", id: "C-167", strict: true,
		real: func(w *modelWorld) {
			w.fwd.mu.Lock()
			if w.fwd.owner4[mTaken] == ownerB {
				delete(w.fwd.owner4, mTaken)
				w.p.leases.Release(LeaseHeadendV4, mTaken, ownerB)
			}
			w.fwd.mu.Unlock()
		},
		model: func(s *modelState, _ modelObs) { s.bHeadend = false }},
	{name: "advertise of 10.1 fails", id: "fault",
		real:  func(w *modelWorld) { w.wire.mu.Lock(); w.wire.failAdv[mP1] = true; w.wire.mu.Unlock() },
		model: func(s *modelState, _ modelObs) { s.failAdv[mP1] = true }},
	{name: "withdraw of 10.1 fails", id: "fault",
		real:  func(w *modelWorld) { w.wire.mu.Lock(); w.wire.failWd[mP1] = true; w.wire.mu.Unlock() },
		model: func(s *modelState, _ modelObs) { s.failWd[mP1] = true }},
	{name: "forwarding fails", id: "fault", strict: true,
		real:  func(w *modelWorld) { w.fwd.mu.Lock(); w.fwd.failOn = "10.0.0.2/32"; w.fwd.mu.Unlock() },
		model: func(s *modelState, _ modelObs) { s.failFwd = true }},
	{name: "failures stop", id: "fault",
		real:  func(w *modelWorld) { w.heal() },
		model: func(s *modelState, _ modelObs) { s.heal() }},
	holdOverCap,
	commitEvent("advertise only vpn-b", "E1", advertiseDecl(declA1.routes[1])),
}

func (w *modelWorld) heal() {
	w.wire.mu.Lock()
	w.wire.failAdv, w.wire.failWd = map[string]bool{}, map[string]bool{}
	w.wire.mu.Unlock()
	w.fwd.mu.Lock()
	w.fwd.failOn = ""
	w.fwd.mu.Unlock()
}

func (w *modelWorld) setLocator(name string, on bool) {
	if on {
		w.locators.byName[name] = secondLocator()
	} else {
		delete(w.locators.byName, name)
	}
}

// commitDuringEdit commits d while the binding edit re-derives the routes: the
// commit is recorded before the re-derivation's first advertisement returns.
func (w *modelWorld) commitDuringEdit(d mDecl, vrf, rd string) {
	done := make(chan struct{})
	started := false
	w.wire.mu.Lock()
	w.wire.onAdv = func() {
		started = true
		w.p.mu.Lock()
		before := w.p.order.Load()
		w.p.mu.Unlock()
		go func() {
			defer close(done)
			_ = w.commit(d)
		}()
		// Until the commit is recorded, or it failed before it was.
		deadline := time.Now().Add(10 * time.Second)
		for {
			w.p.mu.Lock()
			now := w.p.order.Load()
			w.p.mu.Unlock()
			if now > before {
				return
			}
			if time.Now().After(deadline) {
				w.t.Errorf("the commit during the RD edit was not recorded in 10s")
				return
			}
			select {
			case <-done:
				return
			case <-time.After(50 * time.Microsecond):
			}
		}
	}
	w.wire.mu.Unlock()
	w.setRD(vrf, rd)
	w.wire.mu.Lock()
	w.wire.onAdv = nil
	w.wire.mu.Unlock()
	if !started {
		_ = w.commit(d)
		return
	}
	<-done
}

// --- running a sequence ----------------------------------------------------

// modelProblem is one way a run differed from the model.
type modelProblem struct {
	check string // which check failed
	step  int    // the step after which it failed; -1 after settling
	what  string
}

type modelRun struct {
	strict   bool
	events   []int
	problems []modelProblem
}

func (r modelRun) names() string {
	var out []string
	for _, e := range r.events {
		out = append(out, modelEvents[e].name)
	}
	world := "plain"
	if r.strict {
		world = "strict"
	}
	return world + ": " + strings.Join(out, " -> ")
}

// sidAddrs is what the plugin was told: SID name -> address.
type sidAddrs = map[string]netip.Addr

// modelObs is what the model reads from the real side after a step rather
// than predicts: the addresses the plugin was told, and whether the other
// producers got what they asked for, which depends on what the plugin held.
type modelObs struct {
	addr     sidAddrs
	bLease   bool // ownerB holds its key
	operator bool // a producer without a lease holds ownerB's key
	bHeadend bool // ownerB holds the headend mTaken
}

// modelStep is what the real side did in one step, which every variant of the
// model is checked against.
type modelStep struct {
	obs        modelObs
	prevWire   map[string]string // the plugin's routes before the step
	wire       map[string]string // and after it
	bHolds     string            // the SID on ownerB's key after it
	fwd        []string
	target     string // first segment of the headend for mP1
	prevTarget string
	calls      []modelCall
}

// modelTrace is a run of the real side: every step, and the end once the
// failures stopped and the retries ran out.
type modelTrace struct {
	strict    bool
	addr      sidAddrs
	steps     []modelStep
	settled   modelStep
	allocated sidAddrs
	targets   map[string]string
}

func (w *modelWorld) observe() modelObs {
	o := modelObs{addr: cloneMap(w.addr), bLease: len(w.p.advertise.LiveRoutes(ownerB)) > 0}
	w.wire.mu.Lock()
	o.operator = w.wire.operator[bKey]
	w.wire.mu.Unlock()
	w.fwd.mu.Lock()
	o.bHeadend = w.fwd.owner4[mTaken] == ownerB
	w.fwd.mu.Unlock()
	return o
}

func traceReal(t *testing.T, strict bool, events []int) modelTrace {
	w := newModelWorld(t, strict)
	tr := modelTrace{strict: strict, addr: cloneMap(w.addr)}
	snap := func(prev map[string]string) modelStep {
		target := ""
		if h := w.fwd.v4[mP1]; h != nil {
			target = netip.AddrFrom16(h.Segments[0]).String()
		}
		return modelStep{obs: w.observe(), prevWire: prev, wire: w.wireOf(), bHolds: w.wire.snapshot()[bKey],
			fwd: w.forwarding(), target: target, calls: w.log.take()}
	}
	for _, e := range events {
		prev := w.wireOf()
		modelEvents[e].real(w)
		step := snap(prev)
		if n := len(tr.steps); n > 0 {
			step.prevTarget = tr.steps[n-1].target
		}
		tr.steps = append(tr.steps, step)
		// As production wires it: one route intent per owner, kept by
		// the advertise set and shared by every registration.
		if w.p.routeIntent != w.p.advertise.intent(w.p.owner) {
			t.Fatalf("after %s the plugin's route intent is not the owner's", modelEvents[e].name)
		}
	}
	// The failures stop and the retries run out: the worker's, the
	// sweeper's, and the operator's of an unregistration.
	beforeRetry := w.wireOf()
	w.heal()
	for range 5 {
		allowRouteRetry(w.p)
		w.p.RetryPending()
		if w.strict {
			w.p.retryInputCleanup()
		}
		if w.unregistered {
			_ = w.p.Flush()
		}
	}
	tr.settled = snap(beforeRetry)
	// Read back the actual allocation table and every installed segment.
	// Notices can outlive a released SID.
	tr.allocated = sidAddrs{}
	w.fix.set.mu.Lock()
	for name, got := range w.fix.set.live[w.owner()] {
		tr.allocated[name] = got.SID
	}
	w.fix.set.mu.Unlock()
	tr.targets = map[string]string{}
	for _, k := range tr.settled.fwd {
		tr.targets[k] = netip.AddrFrom16(w.fwd.v4[k].Segments[0]).String()
	}
	return tr
}

func (tr modelTrace) check(events []int) []modelProblem {
	s := newModelState(tr.strict, tr.addr)
	s.settle()
	var out []modelProblem
	// left is what injected failures left behind: keys whose last call
	// failed, and forwarding that failed and was not applied since. Such a
	// key may keep its value from before the step until a retry.
	left := modelLeft{keys: map[string]bool{}, stopped: new(bool)}
	for i, e := range events {
		step := tr.steps[i]
		before := s.clone()
		left.note(step.calls)
		ev := modelEvents[e]

		s.liveBefore = step.prevWire
		ev.model(s, step.obs)

		if ev.check != nil {
			if what := ev.check(step); what != "" {
				out = append(out, modelProblem{check: "real", step: i, what: what})
			}
		}
		s.settle()

		out = append(out, checkStep(step, before, s, left, i, !ev.between)...)
		for key := range left.keys {
			// A failed key that is on neither side is left behind by
			// nothing.
			if _, real := step.wire[key]; !real && s.wire[key] == "" {
				delete(left.keys, key)
			}
		}
		left.fwd = s.failFwd || (left.fwd && !slices.Equal(step.fwd, sortedCopy(s.fwd)))
	}
	checkWrites := !s.cleanupOwed && !s.dead
	s.heal()
	for range 3 {
		s.retry(tr.settled.obs.addr)
		s.settle()
	}
	if checkWrites {
		checkForwardingOrder(tr.settled.calls, tr.settled.prevWire, s.wire, func(rule, format string, args ...any) {
			out = append(out, modelProblem{check: rule, step: -1, what: fmt.Sprintf(format, args...)})
		})
	}
	return append(out, checkSettled(tr, s)...)
}

func checkSettled(tr modelTrace, s *modelState) []modelProblem {
	var out []modelProblem
	if !maps.Equal(tr.allocated, s.sids) {
		out = append(out, modelProblem{check: "settled SIDs", step: -1, what: fmt.Sprintf("allocated %v, model %v", tr.allocated, s.sids)})
	}
	wantWire, _ := s.expected()
	if d := wireDiff(tr.settled.wire, wantWire); d != "" {
		out = append(out, modelProblem{check: "settled wire", step: -1, what: d})
	}
	if tr.strict {
		for _, k := range s.fwd {
			if tr.targets[k] != s.target {
				out = append(out, modelProblem{check: "settled target", step: -1, what: fmt.Sprintf("%s target %s, model %s", k, tr.targets[k], s.target)})
			}
		}
		if got, want := tr.settled.fwd, sortedCopy(s.fwd); !slices.Equal(sortedCopy(got), want) {
			out = append(out, modelProblem{check: "settled forwarding", step: -1, what: fmt.Sprintf("forwarding %v, model %v", got, want)})
		}
	}
	return out
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

func wireDiff(got, want map[string]string) string {
	var diffs []string
	for key, sid := range want {
		if got[key] != sid {
			diffs = append(diffs, fmt.Sprintf("missing %s %s (have %q)", key, sid, got[key]))
		}
	}
	for key, sid := range got {
		if _, ok := want[key]; !ok {
			diffs = append(diffs, fmt.Sprintf("extra %s %s", key, sid))
		}
	}
	sort.Strings(diffs)
	return strings.Join(diffs, "; ")
}

// checkStep checks the invariants after one step: what is on the wire is the
// model's or was left by an injected failure, ownerB's key is ownerB's, and
// the calls came in an order the promises allow.
type modelLeft struct {
	keys map[string]bool
	fwd  bool
	// stopped: a call failed; it lasts until a step whose calls all
	// succeed.
	stopped *bool
}

func (l modelLeft) note(calls []modelCall) {
	if len(calls) > 0 {
		*l.stopped = anyFailed(calls)
	}
	for _, c := range calls {
		if c.op != "advertise" && c.op != "withdraw" {
			continue
		}
		if c.fail {
			l.keys[c.key] = true
		} else {
			delete(l.keys, c.key)
		}
	}
}

func checkStep(st modelStep, before, s *modelState, l modelLeft, step int, passing bool) []modelProblem {
	var out []modelProblem
	add := func(check, f string, args ...any) {
		out = append(out, modelProblem{check: check, step: step, what: fmt.Sprintf(f, args...)})
	}
	prevWire := st.prevWire
	// Compare actual targets across the step. A preceding failed
	// composition may never have installed its desired target.
	// Input cleanup deliberately removes stale forwarding even when
	// BGP is down. A replacement composition must leave it intact.
	if s.cleanupOwed && st.target != "" {
		add("input cleanup", "stale target %s still installed", st.target)
	}
	if st.prevTarget != st.target && s.failWd[mP1] && !s.cleanupOwed && !s.dead {
		for key, sid := range prevWire {
			if keyPrefix(key) == mP1 && s.wire[key] == "" && st.wire[key] == sid {
				add("forwarding changed", "%s still live, target changed from %s to %s", key, st.prevTarget, st.target)
			}
		}
	}
	for _, key := range sortedKeys(st.wire) {
		sid := st.wire[key]
		if s.wire[key] == sid {
			continue
		}
		left := (prevWire[key] == sid && (s.failWd[keyPrefix(key)] || s.failAdv[keyPrefix(key)] || s.failFwd || l.keys[key] || l.fwd))

		if !left {
			add("wire", "%s %s is on the wire, model %q", key, sid, s.wire[key])
		}
	}
	quiet := len(s.failAdv) == 0 && len(s.failWd) == 0 && !s.failFwd && len(l.keys) == 0 && !l.fwd && !*l.stopped

	if quiet {
		// Nothing failed, is left from a failure or waits for a retry:
		// what the model wants is on the wire now.
		for _, key := range sortedKeys(s.wire) {
			if sid := s.wire[key]; st.wire[key] != sid && !s.awaitRetry[key] {
				add("missing", "%s %s is not on the wire (have %q)", key, sid, st.wire[key])
			}
		}
	}
	if s.bLease[bKey] {
		if sid := st.bHolds; sid != "" && sid != bSID {
			add("one owner", "%s carries %s while ownerB holds it", bKey, sid)
		}
	}
	checkOrder(st.calls, before, s, prevWire, add)
	if passing && quiet && !anyFailed(st.calls) {
		checkPassing(st.calls, before, s, prevWire, add)
	}
	return out
}

// checkPassing: in a step where nothing fails, a route of the plugin goes out
// only if the model wants it before or after the step. One advertised and
// replaced within the step is a declaration the step superseded.
func checkPassing(calls []modelCall, before, s *modelState, prevWire map[string]string, add func(string, string, ...any)) {
	for _, c := range calls {
		if c.op != "advertise" || c.sid == bSID || prevWire[c.key] == c.sid || before.wire[c.key] == c.sid || s.wire[c.key] == c.sid {
			continue
		}
		add("passing route", "%s %s advertised though no state wants it", c.key, c.sid)
	}
}

func checkOrder(calls []modelCall, before, s *modelState, prevWire map[string]string, add func(string, string, ...any)) {
	// Same route, another key: the old key goes before the new one comes,
	// and not at all when the old one stays.
	for i, c := range calls {
		if c.op != "advertise" || c.fail {
			continue
		}
		for _, d := range calls[i+1:] {
			if d.op == "withdraw" && keyPrefix(d.key) == keyPrefix(c.key) && d.key != c.key && prevWire[d.key] != "" && routeVRF(d.key, before) == c.vrf && !d.fail {
				add("withdraw first", "%s advertised before %s was withdrawn", c.key, d.key)
			}
		}
		for _, d := range calls[:i] {
			if d.op == "withdraw" && d.fail && keyPrefix(d.key) == keyPrefix(c.key) && d.key != c.key && routeVRF(d.key, before) == c.vrf {
				add("withdraw first", "%s advertised though the withdrawal of %s failed", c.key, d.key)
			}
		}
	}
	// Input cleanup deliberately removes stale forwarding even if BGP
	// is down. A composition must protect the paths it is replacing.
	if !s.cleanupOwed && !s.dead {
		checkForwardingOrder(calls, prevWire, s.wire, add)
	}
	if s.fromComp {
		written := false
		for i := len(calls) - 1; i >= 0; i-- {
			c := calls[i]
			if (c.op == "create" || c.op == "update") && slices.Contains(s.fwd, c.key) {
				written = true
			}
			if written && c.op == "advertise" && !c.fail && prevWire[c.key] != c.sid && s.wire[c.key] == c.sid {
				add("forwarding first", "%s advertised before the forwarding", c.key)
			}
		}
	}
	// Only a composition carries an explicit endpoint behavior. A failed
	// update can leave the earlier behavior live across several steps.
	var behavior uint16
	if s.fromComp {
		behavior = uint16(gp.END_DT4)
	}
	for _, c := range calls {
		if c.op != "withdraw" || c.fail || c.behavior != behavior {
			continue
		}
		if sid := prevWire[c.key]; sid != "" && before.wire[c.key] == sid && s.wire[c.key] == sid && !s.partialRelease(sid, calls) {
			add("unchanged route withdrawn", "%s %s withdrawn though it stays", c.key, sid)
		}
	}
}

// Replay each operation, including failures. A failed withdrawal or BGP
// update leaves the old value live until a later successful operation.
// Check at the write itself, even if the step ends with the right paths.
func checkForwardingOrder(calls []modelCall, previous, desired map[string]string, add func(string, string, ...any)) {
	old := maps.Clone(previous)
	for i, c := range calls {
		if c.fail {
			continue
		}
		switch c.op {
		case "withdraw", "advertise":
			delete(old, c.key)
		case "delete", "update":
			for key, sid := range old {
				if desired[key] != sid {
					add("withdraw before forwarding goes", "call %d (%s %s) while %s via %s is live: %+v", i, c.op, c.key, key, sid, calls)
				}
			}
		}
	}
}

// A release can withdraw one reference before another withdrawal
// fails. The address stays allocated, but those paths were requested
// to leave. Retained SIDs still have the no-withdrawal guarantee.
func (s *modelState) partialRelease(sid string, calls []modelCall) bool {
	if s.heldSIDs == nil || !slices.ContainsFunc(calls, func(c modelCall) bool {
		return c.op == "withdraw" && c.fail && s.liveBefore[c.key] == sid
	}) {
		return false
	}
	for name, addr := range s.sids {
		if addr.String() == sid {
			return !slices.ContainsFunc(s.heldSIDs.sids, func(d LocalSID) bool { return d.Name == name })
		}
	}
	return false
}

// anyFailed reports whether one of calls failed, which stops an apply.
func anyFailed(calls []modelCall) bool {
	return slices.ContainsFunc(calls, func(c modelCall) bool { return c.fail })
}

// routeVRF is the VRF whose RD the key carried in state s.
func routeVRF(key string, s *modelState) string {
	rd := key[:strings.IndexByte(key, ' ')]
	var vrfs []string
	for vrf, b := range s.bound {
		if b == rd {
			vrfs = append(vrfs, vrf)
		}
	}
	if len(vrfs) != 1 {
		return ""
	}
	return vrfs[0]
}

// --- the sequences ---------------------------------------------------------

// modelAlphabet is the events a world runs.
func modelAlphabet(strict bool) []int {
	var out []int
	for i, e := range modelEvents {
		if e.name == holdOverCap.name || e.name == "advertise only vpn-b" {
			continue
		}
		if (e.strict && !strict) || (e.plain && strict) {
			continue
		}
		out = append(out, i)
	}
	return out
}

// eachSequence calls fn with every sequence of the alphabet of length n in
// which a last event is last.
func eachSequence(alphabet []int, n int, fn func([]int)) {
	seq := make([]int, n)
	var rec func(int)
	rec = func(i int) {
		if i == n {
			fn(slices.Clone(seq))
			return
		}
		for _, e := range alphabet {
			if i > 0 && modelEvents[seq[i-1]].last {
				return
			}
			seq[i] = e
			rec(i + 1)
		}
	}
	rec(0)
}

func modelLength() int {
	if v, err := strconv.Atoi(os.Getenv("VINBERO_ADVERTISE_MODEL_LENGTH")); err == nil {
		return v
	}
	return 2
}

func TestAdvertiseModel(t *testing.T) {
	report := &modelReport{}
	for _, strict := range []bool{false, true} {
		alphabet := modelAlphabet(strict)
		for n := 1; n <= modelLength(); n++ {
			eachSequence(alphabet, n, func(seq []int) {
				report.run(t, strict, seq)
			})
		}
	}
	for _, seq := range modelSequences {
		report.run(t, seq.strict, parseSequence(t, seq.events))
	}
	report.finish(t)
}

// A moved path keeps its wire key. Even a transient gap between deleting
// its forwarding and updating BGP is observable by the peer.
func TestAdvertiseModelMoveAcrossForwardingWrites(t *testing.T) {
	for _, test := range []struct {
		fault     string
		overwrite bool
	}{
		{"none", false}, {"create", false}, {"advertise", false}, {"withdraw", false},
		{"update", true}, {"advertise", true}, {"withdraw", true},
	} {
		t.Run(fmt.Sprintf("%s/overwrite=%t", test.fault, test.overwrite), func(t *testing.T) {
			w := newModelWorld(t, true)
			w.p.routeWake = make(chan struct{}, 1)
			if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"})); err != nil {
				t.Fatal(err)
			}
			w.log.take()
			key := wireKey(mRDA, mP1)
			desired := map[string]string{key: w.addr["s2"].String()}
			check := func(old map[string]string) {
				calls := w.log.take()
				checkForwardingOrder(calls, old, desired, func(rule, format string, args ...any) { t.Errorf("%s: %s", rule, fmt.Sprintf(format, args...)) })
				if got := w.wireOf()[key]; got == desired[key] && w.fwd.v4[mP2] == nil && !test.overwrite {
					t.Fatalf("new path before creation: %+v", calls)
				}
			}
			move := compositionDecl([]string{mP2}, mRoute{mP1, mVRFA, "s2"})
			if test.overwrite {
				move.fwd, move.target = []string{mP1}, "fd00:b::1"
			}
			switch test.fault {
			case "advertise":
				w.wire.failAdv[mP1] = true
			case "create", "update":
				w.fwd.failOn = move.fwd[0]
			case "withdraw":
				w.wire.failWd[mP1] = true
			}
			before := w.wireOf()
			if err := w.commit(move); (test.fault == "none" && err != nil) || (test.fault != "none" && !acceptedWaiting(err)) {
				t.Fatalf("commit: %v", err)
			}
			check(before)
			before = w.wireOf()
			w.heal()
			allowRouteRetry(w.p)
			w.p.RetryPending()
			check(before)
			h := w.fwd.v4[move.fwd[0]]
			if !maps.Equal(w.wireOf(), desired) || h == nil || netip.AddrFrom16(h.Segments[0]).String() != move.target || w.p.PendingDeclarations() != 0 {
				t.Fatalf("after recovery: wire=%v, forwarding=%v", w.wireOf(), w.forwarding())
			}
		})
	}
}

// VINBERO_ADVERTISE_MODEL_SEED selects one seed or "time".

func TestAdvertiseModelRandom(t *testing.T) {
	seeds := modelSeeds
	switch v := os.Getenv("VINBERO_ADVERTISE_MODEL_SEED"); v {
	case "":
	case "time":
		seeds = []int64{time.Now().UnixNano()}
	default:
		seed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("VINBERO_ADVERTISE_MODEL_SEED: %v", err)
		}
		seeds = []int64{seed}
	}
	report := &modelReport{}
	for _, seed := range seeds {
		t.Logf("seed %d (VINBERO_ADVERTISE_MODEL_SEED=%d reruns it)", seed, seed)
		holds := rand.New(rand.NewSource(seed))
		for i := range 12 {
			report.run(t, true, heldSequence(t, holds, i%3))
		}
		rng := rand.New(rand.NewSource(seed))
		// Uniform draws rarely put a fault between an installed route and
		// its replacement, then recover before the old SID is released.
		for range 12 {
			report.run(t, true, recoverySequence(t, rng))
		}
		for range 2000 {
			strict := rng.Intn(2) == 0
			alphabet := modelAlphabet(strict)
			n := 3 + rng.Intn(6)
			var seq []int
			for len(seq) < n {
				e := alphabet[rng.Intn(len(alphabet))]
				seq = append(seq, e)
				if modelEvents[e].last {
					break
				}
			}
			report.run(t, strict, seq)
		}
	}
	report.finish(t)

}

func heldSequence(t *testing.T, rng *rand.Rand, kind int) []int {
	var seq []string
	switch kind {
	case 0:
		seq = []string{"advertise A1", holdOverCap.name, "vpn-a new RD"}
	case 1:
		seq = []string{"vpn-b shares vpn-a's RD", "advertise A2", "replay begins", "advertise out of scope", "publish", "local SIDs s2"}
	case 2:
		seq = []string{"advertise A1", "withdraw of 10.1 fails", "advertise only vpn-b", "replay begins", "advertise out of scope", "publish", "local SIDs s1", "failures stop"}
	}
	for range rng.Intn(3) {
		seq = append(seq, "retry")
	}
	if kind != 2 {
		seq = append(seq, "replay begins")
		if rng.Intn(2) == 0 {
			seq = append(seq, "publish")
		}
		if kind == 0 {
			seq = append(seq, "vpn-b shares vpn-a's RD")
		}
	}
	return parseSequence(t, strings.Join(seq, " -> "))
}

func recoverySequence(t *testing.T, rng *rand.Rand) []int {
	start := []string{"advertise A1", "compose via a"}[rng.Intn(2)]
	seq := []string{start}
	switch rng.Intn(3) {
	case 0:
		seq = append(seq, "withdraw of 10.1 fails", "redirect via b")
	case 1:
		seq = append(seq, "withdraw of 10.1 fails", "vpn-a new RD", "advertise via s2")
	case 2:
		seq = append(seq, "replay begins", start, "duplicate s2", "publish")
	}
	for n := rng.Intn(3); n > 0; n-- {
		seq = append(seq, "retry")
	}
	seq = append(seq, "failures stop")
	if slices.Contains(seq, "advertise via s2") {
		seq = append(seq, "local SIDs s2")
	} else if slices.Contains(seq, "duplicate s2") {
		seq = append(seq, "local SIDs s1 s2")
	}
	return parseSequence(t, strings.Join(append(seq, "retry"), " -> "))
}

var modelSeeds = []int64{1, 2, 3}

// modelSequences are run besides the exhaustive ones: longer sequences that
// pin a rule of today's code.
var modelSequences = []struct {
	why    string
	strict bool
	events string
}{
	{"a retry after a failed creation can replace a path with a different endpoint behavior", true,
		"forwarding fails -> compose C2 -> advertise A1 -> compose C1 forwarding only -> advertise A2 -> compose C1"},
	{"a failed behavior update leaves the previous value until a forwarding replacement", true,
		"advertise A1 -> advertise of 10.1 fails -> advertise out of scope -> compose C1 forwarding only -> compose out of scope -> drain deadline -> vpn-a old RD -> compose via a"},
	{"takeover cannot move an old value to the new RD after a failed SID update", false,
		"advertise A1 -> advertise of 10.1 fails -> advertise via s2 -> re-register, vpn-a new RD in the handover"},
	{"a binding edit completes forwarding after the last withdrawal succeeds", true,
		"compose C1 -> vpn-a old RD -> vpn-b shares vpn-a's RD -> withdraw of 10.1 fails -> compose C2 -> failures stop -> vpn-a new RD"},
	{"a partial withdrawal retains the SID until the last reference leaves", true,
		"advertise A1 -> the producer without a lease lets go -> compose via a -> withdraw of 10.1 fails -> advertise A2 -> local SIDs s1 s2 -> withdraw of 10.1 fails -> local SIDs s2"},
	{"input cleanup includes a withdrawal the preceding declaration still owes", true,
		"failures stop -> compose C1 forwarding only -> compose C1 -> withdraw of 10.1 fails -> compose via a -> compose a taken headend -> local SIDs s1 s2 -> input fails"},
	{"a withdrawal that fails after a partial forwarding write still has a retry", true,
		"compose via a -> advertise A1 -> forwarding fails -> withdraw of 10.1 fails -> compose C1 forwarding only"},
	{"a route at a SID that drained in the generation before goes at the deadline and stays off", false,
		"advertise A1 -> local SIDs s2 moved -> re-register -> drain deadline -> unbind vpn-b -> bind vpn-b"},
	{"what the new instance declares while it is built outlives the takeover", false,
		"advertise A1 -> re-register, A2 declared in the build -> publish"},
	{"the same, with a binding edit before the publication", false,
		"advertise A1 -> re-register, A2 declared in the build -> vpn-a new RD -> publish"},
	{"a composition's routes wait for its forwarding", true,
		"compose C1 -> forwarding fails -> compose C2 -> retry -> failures stop -> retry"},
	{"forwarding stays while a route that leaves cannot be withdrawn", true,
		"compose C1 -> withdraw of 10.1 fails -> compose C2 -> retry -> failures stop -> retry"},
	{"a route whose SID left does not come back with the SID (P8)", false,
		"advertise A1 -> local SIDs s1 -> local SIDs s1 s2 -> vpn-a new RD -> unbind vpn-b -> bind vpn-b"},
	{"the same across a drain", false,
		"advertise A1 -> local SIDs s2 moved -> drain deadline -> local SIDs s1 s2 -> unbind vpn-b -> bind vpn-b"},
	{"an RD edit across a re-registration", false,
		"advertise A1 -> re-register, vpn-a new RD in the handover -> publish -> vpn-a old RD"},
	{"a staged ADVERTISE older than a staged composition does not go out at the publication", true,
		"compose C1 -> replay begins -> advertise none -> compose C1 -> publish"},
	{"a staged composition older than a staged ADVERTISE writes its forwarding and not its routes", true,
		"replay begins -> compose C1 -> advertise A1 -> publish"},
	{"the same with the ADVERTISE first", true,
		"replay begins -> advertise A1 -> compose C1 -> publish"},
	{"a route that moves from an ADVERTISE to a composition while its forwarding fails changes its behavior", true,
		"compose C1 -> forwarding fails -> advertise A1 -> compose C1 forwarding only"},
	{"the route on the wire keeps a key two VRFs share when only its SID changes", true,
		"advertise out of scope -> advertise A1 -> local SIDs s2 moved -> local SIDs s1 -> local SIDs s1 s2 -> vpn-b shares vpn-a's RD -> advertise A2"},
	{"a staged local SID set applies before the staged routes, so one naming a SID it releases does not go out", false,
		"re-register, A2 declared in the build -> local SIDs s1 -> publish"},
	{"the newer staged ADVERTISE withdraws the routes that leave before the older composition prunes their forwarding", true,
		"compose C1 -> replay begins -> compose C2 -> advertise A1 -> publish"},
	{"an older staged composition states the routes when the newer ADVERTISE is refused", true,
		"compose C1 -> replay begins -> compose C2 -> advertise out of scope -> publish"},
	{"an older staged ADVERTISE states the routes when the newer composition is refused, and the composition takes them at its retry", true,
		"owner B takes a headend -> replay begins -> advertise A1 -> compose a taken headend -> publish -> owner B lets the headend go -> retry"},
	{"a key another producer refused goes out at its retry, not when the producer lets go", false,
		"a producer without a lease holds a key -> advertise A2 -> advertise out of scope -> trap restart -> unbind vpn-b -> the producer without a lease lets go -> local SIDs s1 s2 -> trap restart"},
	{"a check of the live routes at a takeover does not move a route the declaration no longer names", false,
		"publish -> vpn-b shares vpn-a's RD -> advertise A1 -> withdraw of 10.1 fails -> withdraw of 10.1 fails -> advertise A2 -> vpn-a new RD -> re-register without vpn-b"},
}

// parseSequence reads event names joined by " -> ".
func parseSequence(t *testing.T, events string) []int {
	var out []int
	for _, name := range strings.Split(events, " -> ") {
		i := slices.IndexFunc(modelEvents, func(e modelEvent) bool { return e.name == name })
		if i < 0 {
			t.Fatalf("no event %q", name)
		}
		out = append(out, i)
	}
	return out
}

// TestAdvertiseModelOne runs the sequence VINBERO_ADVERTISE_MODEL_SEQ names
// (event names joined by " -> ", "strict: " in front for the world with an
// input policy) and logs every step: the calls, the wire, and the model's
// wire.

func TestAdvertiseModelOne(t *testing.T) {
	seq := os.Getenv("VINBERO_ADVERTISE_MODEL_SEQ")
	if seq == "" {
		t.Skip("VINBERO_ADVERTISE_MODEL_SEQ names no sequence")
	}
	strict := false
	if len(seq) > 8 && seq[:8] == "strict: " {
		strict, seq = true, seq[8:]
	} else if len(seq) > 7 && seq[:7] == "plain: " {
		seq = seq[7:]
	}

	events := parseSequence(t, seq)
	tr := traceReal(t, strict, events)
	s := newModelState(strict, tr.addr)
	s.settle()
	for i, e := range events {
		st := tr.steps[i]
		s.liveBefore = st.prevWire
		modelEvents[e].model(s, st.obs)

		s.settle()
		t.Logf("step %d %s\n  calls %+v\n  real  %v fwd %v\n  model %v fwd %v standing %+v fromComp %v held %v", i, modelEvents[e].name, st.calls, st.wire, st.fwd, s.wire, s.fwd, s.standing, s.fromComp, s.held != nil)
	}
	t.Logf("settled real %v fwd %v", tr.settled.wire, tr.settled.fwd)
	if problems := tr.check(events); len(problems) > 0 {
		t.Errorf("problems %+v", problems)
	}

}

func TestAdvertiseModelCompositions(t *testing.T) {
	report := &modelReport{}
	for _, seq := range []string{"advertise A1 -> compose C1", "unbind vpn-b -> compose C2", "compose C1 -> owner B takes a headend -> compose a taken headend", "compose C1 -> replay begins -> vpn-a new RD", "compose C1 -> compose out of scope -> vpn-a new RD", "compose C1 -> local SIDs s1 -> unbind vpn-b", "advertise of 10.1 fails -> compose C1 -> replay begins", "compose C2 -> replay begins -> publish -> vpn-a new RD", "advertise of 10.1 fails -> advertise A1 -> compose out of scope"} {
		report.run(t, true, parseSequence(t, seq))
	}
	report.finish(t)
}

type modelReport struct{ failures []modelRun }

func (r *modelReport) run(t *testing.T, strict bool, events []int) {
	tr := traceReal(t, strict, events)
	if problems := tr.check(events); len(problems) > 0 {
		r.failures = append(r.failures, modelRun{strict: strict, events: slices.Clone(events), problems: problems})
	}
}
func (r *modelReport) finish(t *testing.T) {
	for i, run := range r.failures {
		if i == 20 && os.Getenv("VINBERO_ADVERTISE_MODEL_ALL") == "" {
			t.Errorf("%d sequences failed", len(r.failures))
			break
		}
		t.Errorf("%s\n    %+v", run.names(), run.problems)
	}

}

// --- characterization ------------------------------------------------------

// A restart's adoption of the restored state (adoptRestored) withdraws the
// owner's routes and forgets the declaration they came from: routes are not
// kept across a restart (docs/design/ja/cplane-plugin.md, the 広告 row of the
// restart table: 最初に withdraw する), and a binding edit after it brings
// none back.
func TestTheRestoredStateKeepsNoAdvertisedRoute(t *testing.T) {
	w := newModelWorld(t, false)
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	if len(w.wireOf()) != 2 {
		t.Fatalf("declared routes not advertised: %v", w.wireOf())
	}
	if _, err := w.p.adoptRestored(context.Background(), false, false); err != nil {
		t.Fatal(err)
	}
	if got := w.wireOf(); len(got) != 0 {
		t.Fatalf("routes outlived the adoption: %v", got)
	}
	w.setRD(mVRFA, mRDA2)
	w.setRD(mVRFB, "")
	w.setRD(mVRFB, mRDB)
	if got := w.wireOf(); len(got) != 0 {
		t.Fatalf("a binding edit brought back a route of the declaration before the restart: %v", got)
	}
	// The plugin still advertises what it declares after the adoption.
	if err := w.commit(declA1); err != nil {
		t.Fatal(err)
	}
	if got := w.wireOf(); len(got) != 2 {
		t.Fatalf("a declaration after the adoption advertised %v", got)
	}
}

// Declarations applied together go in applyOrder: the newer of ADVERTISE
// and COMPOSITION first, in the places the two kinds take, the rest in
// commit order. A retry of held declarations, which come from a map, goes
// in the same order.
func TestApplyOrder(t *testing.T) {
	const (
		ls   = v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID
		adv  = v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE
		comp = v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
		v4   = v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	)
	for _, tc := range []struct {
		in, want []uint64
	}{
		{[]uint64{1, 2, 3, 4}, []uint64{3, 2, 1, 4}}, // comp 1, v4 2, adv 3, ls 4: adv 3 takes comp 1's place
		{[]uint64{2, 3, 4, 7}, []uint64{2, 7, 4, 3}}, // comp 7 is the newer
		{[]uint64{1, 3, 5, 6}, []uint64{3, 5, 1, 6}}, // both ADVERTISEs go before comp 1, v4 6 keeps its place
		{[]uint64{2, 3, 5}, []uint64{2, 3, 5}},
	} {
		kinds := map[uint64]v1.PluginApplyKind{1: comp, 2: v4, 3: adv, 4: ls, 5: adv, 6: v4, 7: comp}
		in := make([]*applyTxn, 0, len(tc.in))
		for _, seq := range tc.in {
			in = append(in, &applyTxn{kind: kinds[seq], seq: seq})
		}
		var got []uint64
		for _, txn := range applyOrder(in) {
			got = append(got, txn.seq)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("applyOrder(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
