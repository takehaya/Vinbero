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
// own, and a route whose SID left the plugin does not come back. Some rules
// the document states today (a rebuild withdraws every route, an edit waits
// for the replay) read otherwise; their rows say where (deviation.doc).
//
// The real side (modelWorld) is a PluginOps over fakes that record every
// call and fail on the keys a test names. A run drives the real side once and
// records every step (traceReal); the model is then run over the record
// (modelTrace.check). After every step the invariants hold (checkStep); once
// the failures stop and the retries ran out, the wire and the forwarding are
// what the model says (checkSettled). Where today's code does something else,
// the model follows a row of knownDeviations when its bit is set, and a run is
// explained by the smallest set of rows under which it passes. A run no row
// explains fails the test; a row whose reproduction passes without it fails
// TestAdvertiseModelDeviations, so the change that removes a deviation
// removes its row.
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
	fwd    []string   // a composition's headend triggers
	sids   []LocalSID // a LOCAL_SID set
}

func advertiseDecl(routes ...mRoute) mDecl {
	return mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, routes: routes}
}

func compositionDecl(fwd []string, routes ...mRoute) mDecl {
	return mDecl{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION, routes: routes, fwd: fwd}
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
	// locOK is whether the SID's locator was registered when the route was
	// last resolved (devLocator).
	locOK bool
}

type modelState struct {
	// today holds the deviations (knownDeviations) this model follows
	// instead of the promise.
	today  deviationSet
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
	standing    []mWant
	hasStanding bool
	fromComp    bool
	// compValid: a composition was applied and nothing removed it since;
	// compCommitted: one was committed since the replay began. Either makes
	// a binding edit wait for a replay (devReplayWait).
	compValid, compCommitted bool
	// heldNewer: the held composition came after the standing declaration
	// (devRefusedRebuild). compUnowned: a route of the standing composition
	// left with its SID (devRebuildUnowned). compFailed: the standing
	// composition failed to apply and is held for retry (devCompHeld).
	heldNewer, compUnowned, compFailed bool
	// compForgotten: a replay discarded the standing composition, and
	// nothing restated it (devRebuildNothing).
	compForgotten bool
	// vague: a failed composition's hold was dropped, and the model knows
	// only that the wire holds routes (key|SID) from vagueKeys, and nothing of the
	// forwarding while fwdVague, until a declaration is applied whole
	// (devCompHeld).
	vague, fwdVague bool
	vagueKeys       map[string]bool
	// failedFromFwd is the forwarding before the failed composition, and
	// vagueFwd the triggers the forwarding may hold while fwdVague.
	failedFromFwd, vagueFwd []string
	// heldSID is a LOCAL_SID set that failed and is held for retry, and
	// sidParked the routes its failed commit withdrew (devStop): off until
	// a re-derivation or a new declaration.
	heldSID     *mDecl
	heldSIDAddr map[string]netip.Addr
	sidParked   map[mRoute]bool
	// parked is the routes a stopped binding edit withdrew and did not
	// advertise again (devEditStopped), off until the edit runs again.
	parked map[mRoute]bool
	// seen is the bindings the routes still follow while an edit waits
	// for the replay's publication (devReplayWait); nil follows bound.
	seen     map[string]string
	fwd      []string
	held     *mDecl
	heldAddr map[string]netip.Addr
	// heldAdv is an ADVERTISE declaration held for retry (devWhole).
	heldAdv     *mDecl
	heldAdvAddr map[string]netip.Addr
	// frozen, when not nil, is the wire an ADVERTISE declaration that a
	// refused composition superseded may still hold (devRefusedSupersedes,
	// devRefusedRebuild): a re-derivation only withdraws, and advertises
	// nothing, until the refused composition is gone and a retry or a
	// binding edit re-derives the declaration again. freezePending asks
	// for it to be taken from what the step left on the wire.
	frozen        map[string]string
	freezePending bool
	// The daemon's side.
	bound      map[string]string // VRF -> RD; absent is unbound
	scope      map[string]bool
	sids       map[string]netip.Addr // name -> address
	sidLocator map[netip.Addr]string
	draining   map[netip.Addr]bool
	locators   map[string]bool
	bLease     map[string]bool // keys ownerB holds
	operator   map[string]bool // keys a producer without a lease holds
	bHeadend   bool
	// Injected failures, which stop at heal.
	failAdv, failWd map[string]bool // by prefix
	failFwd         bool
	// wire is the last expectation, which breaks ties under a shared RD the
	// way the ledger does: the route already on the wire keeps the key.
	wire map[string]string
}

func newModelState(strict bool, today deviationSet, addr map[string]netip.Addr) *modelState {
	s := &modelState{
		today: today, strict: strict, published: true, ready: true,
		bound:      map[string]string{mVRFA: mRDA, mVRFB: mRDB},
		scope:      map[string]bool{mVRFA: true, mVRFB: true},
		sids:       map[string]netip.Addr{},
		sidLocator: map[netip.Addr]string{},
		draining:   map[netip.Addr]bool{},
		locators:   map[string]bool{"main": true, "second": true},
		bLease:     map[string]bool{}, operator: map[string]bool{},
		failAdv: map[string]bool{}, failWd: map[string]bool{},
		wire: map[string]string{},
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
	for _, m := range []*map[string]string{&c.bound, &c.wire} {
		*m = cloneMap(*m)
	}
	for _, m := range []*map[string]bool{&c.scope, &c.locators, &c.bLease, &c.operator, &c.failAdv, &c.failWd} {
		*m = cloneMap(*m)
	}
	c.sids = cloneMap(s.sids)
	c.sidLocator = cloneMap(s.sidLocator)
	c.draining = cloneMap(s.draining)
	c.parked = cloneMap(s.parked)
	c.sidParked = cloneMap(s.sidParked)
	c.vagueKeys = cloneMap(s.vagueKeys)
	if s.frozen != nil {
		c.frozen = cloneMap(s.frozen)
	}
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
	if s.strict && d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION {
		s.compCommitted = true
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
}

func (s *modelState) apply(d mDecl, addr map[string]netip.Addr) { s.applyStaged(d, addr, false) }

// applyStaged applies d, staged telling a declaration applied at its
// publication, which is held for retry when it fails.
func (s *modelState) applyStaged(d mDecl, addr map[string]netip.Addr, staged bool) {
	switch d.kind {
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
		s.heldSID = nil
		if s.today.has(devStop) && s.sidCommitStops(d.sids, addr) {
			if s.strict {
				s.heldSID, s.heldSIDAddr = &d, cloneMap(addr)
			}
			return
		}
		s.applySIDs(d.sids, addr)
	case v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION:
		if s.refuses(d) || (s.today.has(devWhole) && s.waits(d, addr)) {
			if s.today.has(devCheckLate) && s.refusesForwarding(d) && !s.waits(d, addr) {
				// The check comes after every route was withdrawn.
				s.standing, s.hasStanding, s.fromComp = nil, true, false
			}
			if s.strict {
				s.held, s.heldAddr, s.heldNewer = &d, cloneMap(addr), true
			}
			if s.today.has(devRefusedSupersedes) && s.strict {
				// The refused commit is newer than the ADVERTISE
				// declaration held for retry, which turns stale, and
				// than the standing one, whose re-derivations only
				// withdraw from now on.
				s.heldAdv = nil
				if s.hasStanding && !s.fromComp && s.frozen == nil {
					s.freezePending = true
				}
			}
			return
		}
		// An ADVERTISE declaration held for retry is older, and stale.
		s.held, s.heldAdv = nil, nil
		s.compFailed = s.today.has(devCompHeld) && s.strict && s.compApplyFails(d, addr)
		if s.compFailed {
			s.failedFromFwd = slices.Clone(s.fwd)
		}
		s.accept(d, addr)
		s.fwd = slices.Clone(d.fwd)
		s.compValid = true
	default:
		if s.strict || !s.today.has(devOldPending) {
			// Every commit replaces what was held of its kind.
			s.heldAdv = nil
		}
		if s.refuses(d) {
			return
		}
		if s.today.has(devWhole) && s.waits(d, addr) {
			s.holdAdvertise(d, addr, staged)
			return
		}
		if s.today.has(devStop) && s.stops(d, addr) {
			s.holdAdvertise(d, addr, staged)
			return
		}
		s.heldAdv = nil
		s.heldNewer = false
		s.accept(d, addr)
	}
}

// compApplyFails reports whether applying composition d fails today
// (devCompHeld): its forwarding fails, a key of its routes is refused or
// leased by another producer, or a route on the wire, all of which it
// withdraws first (devFlap), cannot be withdrawn.
func (s *modelState) compApplyFails(d mDecl, addr map[string]netip.Addr) bool {
	if s.failFwd && slices.Contains(d.fwd, "10.0.0.2/32") {
		return true
	}
	for _, r := range d.routes {
		rd, ok := s.bound[r.vrf]
		key := wireKey(rd, r.prefix)
		if ok && s.owns(addr[r.sid]) && (s.failAdv[r.prefix] || s.bLease[key] || s.operator[key]) {
			return true
		}
	}
	for key := range s.wire {
		if s.failWd[keyPrefix(key)] {
			return true
		}
	}
	return false
}

// dropFailedHold is what an event other than a retry or a change of the
// failures does to a failed composition held for retry (devCompHeld): the
// hold may go, and what the failed apply left on the wire stays.
func (s *modelState) dropFailedHold(prevWire map[string]string) {
	if !s.compFailed {
		return
	}
	s.compFailed, s.vague, s.fwdVague = false, true, true
	s.vagueKeys = map[string]bool{}
	for key, sid := range prevWire {
		s.vagueKeys[key+"|"+sid] = true
	}
	for key, sid := range s.wire {
		s.vagueKeys[key+"|"+sid] = true
	}
	s.vagueFwd = append(slices.Clone(s.failedFromFwd), s.fwd...)
}

// holdAdvertise keeps a failed ADVERTISE declaration for retry, as today's
// code does with an input policy and at publication (devNoRetry), and as the
// promise does for every failed route.
func (s *modelState) holdAdvertise(d mDecl, addr map[string]netip.Addr, staged bool) {
	if s.strict || staged || !s.today.has(devNoRetry) {
		s.heldAdv, s.heldAdvAddr = &d, cloneMap(addr)
	}
}

// stops applies d the way AdvertiseSet.Apply does (devStop): the keys it
// drops are withdrawn in key order, then all of its keys advertised in key
// order, and the first failure stops it. What it left on the wire becomes the
// declaration. It reports whether it failed.
func (s *modelState) stops(d mDecl, addr map[string]netip.Addr) bool {
	next := s.clone()
	next.accept(d, addr)
	// It tries the keys a producer without a lease holds too.
	next.operator = map[string]bool{}
	want := next.expected()
	wire := cloneMap(s.wire)
	failed := false
	for _, key := range sortedKeys(s.wire) {
		if _, keep := want[key]; keep {
			continue
		}
		if s.failWd[keyPrefix(key)] {
			failed = true
			break
		}
		delete(wire, key)
	}
	if !failed {
		for _, key := range sortedKeys(want) {
			if s.failAdv[keyPrefix(key)] || s.operator[key] {
				failed = true
				break
			}
			wire[key] = want[key]
		}
	}
	if !failed {
		return false
	}
	if !maps.Equal(wire, s.wire) {
		var standing []mWant
		for _, w := range append(slices.Clone(next.standing), s.standing...) {
			key := wireKey(s.bound[w.vrf], w.prefix)
			if sid, ok := wire[key]; ok && sid == w.sid.String() {
				standing = append(standing, w)
				delete(wire, key)
			}
		}
		s.standing, s.hasStanding, s.fromComp = standing, true, false
	}
	return true
}

// sortedKeys orders wire keys as AdvertiseSet does (family, RD, prefix).
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// waits reports whether a route of d does not resolve now (devWhole): its VRF
// has no binding, its SID is not the plugin's or sits in a locator not
// registered, ownerB holds its key, or another route of d has the key under
// a shared RD.
func (s *modelState) waits(d mDecl, addr map[string]netip.Addr) bool {
	keys := map[string]bool{}
	for _, r := range d.routes {
		rd, ok := s.bound[r.vrf]
		sid := addr[r.sid]
		key := wireKey(rd, r.prefix)
		leased := s.bLease[key] && d.kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
		if !ok || !s.owns(sid) || !s.locators[s.sidLocator[sid]] || leased || keys[key] {
			return true
		}
		keys[key] = true
	}
	return false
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
	s.fromComp = d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	s.compUnowned, s.compForgotten, s.sidParked = false, false, nil
	s.frozen, s.freezePending = nil, false
	if !s.compFailed {
		s.vague, s.vagueKeys = false, nil
		s.fwdVague = s.fwdVague && !s.fromComp
	}
	s.standing = s.standing[:0:0]
	for _, r := range d.routes {
		sid := addr[r.sid]
		s.standing = append(s.standing, mWant{prefix: r.prefix, vrf: r.vrf, sid: sid, locOK: s.locators[s.sidLocator[sid]]})
	}
	s.hasStanding = true
}

// resolve re-resolves the routes, as a binding edit, a drain or a
// publication does: it refreshes what devLocator remembers.
func (s *modelState) resolve() {
	for i := range s.standing {
		s.standing[i].locOK = s.locators[s.sidLocator[s.standing[i].sid]]
	}
}

// editBinding is an operator's binding edit, as the server reports it.
func (s *modelState) editBinding(vrf, rd string) {
	if s.today.has(devReplayWait) && s.editWaits() && s.seen == nil {
		s.seen = cloneMap(s.bound)
	}
	if rd == "" {
		delete(s.bound, vrf)
	} else {
		s.bound[vrf] = rd
	}
	if s.seen == nil {
		s.rebuildForgotten()
		s.sidParked = nil
		s.thaw()
	}
	if s.seen == nil && s.today.has(devRefusedRebuild) && s.held != nil && s.heldNewer && s.acceptsHeld() {
		// The edit rebuilds from the held composition, which the edit
		// lets through now.
		s.applyHeld()
	}
	if s.seen == nil && ((s.today.has(devRefusedRebuild) && s.held != nil && s.heldNewer) ||
		(s.today.has(devRebuildUnowned) && s.fromComp && s.compUnowned)) {
		// The edit rebuilds the composition -- the refused one held for
		// retry, or one naming a SID the plugin no longer owns -- which
		// fails after the routes were withdrawn. An earlier ADVERTISE
		// declaration stays, its routes off until it is re-derived once
		// the refused composition is gone.
		if s.fromComp || !s.hasStanding {
			s.standing, s.compValid = nil, false
		} else {
			s.frozen, s.freezePending, s.compValid = map[string]string{}, false, false
		}
	}
	if s.seen == nil {
		s.resolve()
	}
}

// acceptsHeld reports whether the held composition would be accepted now.
func (s *modelState) acceptsHeld() bool {
	return !s.refuses(*s.held) && !(s.today.has(devWhole) && s.waits(*s.held, s.heldAddr))
}

// applyHeld applies the held composition.
func (s *modelState) applyHeld() {
	d, addr := *s.held, s.heldAddr
	s.held = nil
	s.accept(d, addr)
	s.fwd = slices.Clone(d.fwd)
	s.compValid = true
}

// thaw ends a freeze once no refused composition is held: the retry of the
// edit, or the edit, re-derives the declaration again.
func (s *modelState) thaw() {
	if s.held == nil {
		s.frozen, s.freezePending = nil, false
	}
}

// observed takes what the model reads of the step's outcome: the wire a
// freeze keeps, from the routes the model wanted that are still there.
func (s *modelState) observed(st modelStep) {
	if !s.freezePending {
		return
	}
	s.freezePending = false
	s.frozen = map[string]string{}
	for key, sid := range s.wire {
		if st.wire[key] == sid {
			s.frozen[key] = sid
		}
	}
}

// editWaits: a binding edit to a plugin whose routes come from a
// composition waits for the replay's publication (devReplayWait).
func (s *modelState) editWaits() bool {
	return s.strict && !s.ready && !s.fault && (s.compValid || s.compCommitted || s.fromComp)
}

// rebuildForgotten is a binding edit's rebuild of a composition a replay
// discarded and did not restate (devRebuildNothing): with nothing to apply
// it only withdraws, and the forwarding stays.
func (s *modelState) rebuildForgotten() {
	if s.today.has(devRebuildNothing) && s.fromComp && s.compForgotten {
		s.standing, s.compValid = nil, false
	}
}

// editStopped is a binding edit that a composition committed during a replay
// stops after its first advertisement (devEditStopped): the routes it moved
// and had not advertised yet stay off until the edit runs again.
func (s *modelState) editStopped(vrf, rd string, d mDecl, addr map[string]netip.Addr) {
	stops := s.today.has(devEditStopped) && s.published && !s.dead && !s.editWaits() && s.strict && !s.ready
	before := s.wire
	s.editBinding(vrf, rd)
	if stops {
		after := s.expected()
		if keys := sortedKeys(after); len(keys) > 0 {
			for _, w := range s.standing {
				key := wireKey(s.bound[w.vrf], w.prefix)
				if sid, ok := after[key]; ok && key != keys[0] && before[key] != sid {
					if s.parked == nil {
						s.parked = map[mRoute]bool{}
					}
					s.parked[mRoute{w.prefix, w.vrf, ""}] = true
				}
			}
		}
	}
	s.commit(d, addr)
}

func (s *modelState) clear() {
	s.standing, s.hasStanding, s.fromComp, s.fwd, s.held, s.heldAdv, s.heldSID, s.sidParked = nil, true, false, nil, nil, nil, nil, nil
	s.compValid, s.compCommitted, s.seen, s.parked = false, false, nil, nil
	s.compForgotten = false
	s.frozen, s.freezePending = nil, false
	s.heldNewer, s.compUnowned, s.compFailed, s.vague, s.fwdVague, s.vagueKeys = false, false, false, false, false, nil
}

// dropHeld is what a replay, a trap or a lost input does to what waits:
// nothing staged or held for retry survives it.
func (s *modelState) dropHeld() {
	s.staged, s.stagedAddr, s.held, s.heldAdv, s.heldSID = nil, nil, nil, nil, nil
	s.compCommitted = false
}

// sidCommitStops reports whether a LOCAL_SID commit fails today (devStop):
// it withdraws the routes naming a SID that changes by applying the rest
// again (AdvertiseSet.Apply), and a refusal of one of those fails the
// commit, which leaves the SIDs as they were. The routes it withdrew stay
// off (sidParked).
func (s *modelState) sidCommitStops(want []LocalSID, addr map[string]netip.Addr) bool {
	kept := map[netip.Addr]bool{}
	for _, d := range want {
		if old, ok := s.sids[d.Name]; ok && old == addr[d.Name] {
			kept[old] = true
		}
	}
	changes, fails := false, false
	for _, w := range s.standing {
		key := wireKey(s.bound[w.vrf], w.prefix)
		if s.wire[key] != w.sid.String() {
			continue
		}
		if !kept[w.sid] && !s.draining[w.sid] {
			changes = true
		} else if s.failAdv[w.prefix] || s.operator[key] {
			fails = true
		}
	}
	if !changes || !fails {
		return false
	}
	for _, w := range s.standing {
		if !kept[w.sid] && !s.draining[w.sid] {
			if s.sidParked == nil {
				s.sidParked = map[mRoute]bool{}
			}
			s.sidParked[mRoute{w.prefix, w.vrf, ""}] = true
		}
	}
	return true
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
	n := len(s.standing)
	s.standing = slices.DeleteFunc(s.standing, func(w mWant) bool { return !s.owns(w.sid) })
	if s.fromComp && len(s.standing) < n {
		s.compUnowned = true
	}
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
	s.wire = s.expected()
}

// expected is the wire the model wants for the plugin: every standing route
// that resolves, less the keys another producer holds; under a shared RD the
// route already on the wire keeps the key, else the first VRF by name.
func (s *modelState) expected() map[string]string {
	type cand struct {
		vrf, sid string
	}
	bound := s.bound
	if s.seen != nil {
		bound = s.seen
	}
	byKey := map[string][]cand{}
	for _, w := range s.standing {
		rd, ok := bound[w.vrf]
		locOK := s.locators[s.sidLocator[w.sid]]
		if s.today.has(devLocator) {
			locOK = w.locOK
		}
		parked := s.parked[mRoute{w.prefix, w.vrf, ""}] || s.sidParked[mRoute{w.prefix, w.vrf, ""}]
		if !s.scope[w.vrf] || !ok || !s.owns(w.sid) || !locOK || parked {
			continue
		}
		key := wireKey(rd, w.prefix)
		if s.bLease[key] || s.operator[key] {
			continue
		}
		byKey[key] = append(byKey[key], cand{w.vrf, w.sid.String()})
	}
	out := map[string]string{}
	for key, cs := range byKey {
		sort.Slice(cs, func(i, j int) bool { return cs[i].vrf < cs[j].vrf })
		pick := cs[0]
		for _, c := range cs {
			if s.wire[key] == c.sid {
				pick = c
				break
			}
		}
		out[key] = pick.sid
	}
	if s.frozen != nil && !s.fromComp {
		for key, sid := range out {
			if s.frozen[key] != sid {
				delete(out, key)
			}
		}
	}
	return out
}

// publish applies what was staged. A LOCAL_SID set is allocated then, so
// it takes the addresses the plugin is told at the publication (now); the
// routes keep the addresses the plugin wrote.
func (s *modelState) publish(now sidAddrs) {
	if s.dead || (s.strict && (s.fault || s.cleanupOwed)) {
		return
	}
	s.published, s.ready = true, true
	s.parked = nil
	edited := s.seen != nil
	if edited {
		// The publication applies the edit that waited for it.
		s.seen = nil
		s.resolve()
	}
	defer func() {
		if edited {
			s.rebuildForgotten()
		}
	}()
	staged, addrs := s.staged, s.stagedAddr
	s.staged, s.stagedAddr = nil, nil
	for i, d := range staged {
		if d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID {
			addrs[i] = now
		}
		if s.today.has(devRefusedSupersedes) && s.strict && d.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE &&
			slices.ContainsFunc(staged[i+1:], func(c mDecl) bool { return c.kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION }) {
			// A composition committed after it, refused or not, makes it
			// stale.
			continue
		}
		s.applyStaged(d, addrs[i], true)
	}
}

// retry is what RetryPending reaches: the held composition, and an input
// cleanup owed.
func (s *modelState) retry() {
	if s.dead {
		return
	}
	if s.cleanupOwed && !s.anyFailWd() {
		s.cleanupOwed = false
	}
	if s.compFailed && s.live() && !s.compApplyFails(mDecl{routes: s.standingRoutes(), fwd: s.fwd}, nil) {
		// The retry applies the composition whole.
		s.compFailed, s.vague, s.fwdVague, s.vagueKeys = false, false, false, nil
	}
	if s.parked != nil && !s.editWaits() {
		// The stopped edit is retried once it would not wait.
		s.parked = nil
	}
	s.thaw()
	if s.heldSID != nil && s.live() {
		d, addr := *s.heldSID, s.heldSIDAddr
		s.applyStaged(d, addr, true)
	}
	if s.heldAdv != nil && s.live() {
		d, addr := *s.heldAdv, s.heldAdvAddr
		s.heldAdv = nil
		s.applyStaged(d, addr, true)
	}
	if s.held != nil && s.live() && s.acceptsHeld() {
		s.applyHeld()
	}
}

// standingRoutes is the standing declaration as routes, for compApplyFails.
func (s *modelState) standingRoutes() []mRoute {
	var out []mRoute
	for _, w := range s.standing {
		out = append(out, mRoute{w.prefix, w.vrf, w.sid.String()})
	}
	return out
}

func (s *modelState) anyFailWd() bool {
	for key := range s.wire {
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
	op   string // advertise, withdraw, create, delete
	key  string // wire key, or headend trigger
	vrf  string // the VRF a route's route target names
	sid  string
	fail bool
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
	routes   map[string]string // key -> SID
	failAdv  map[string]bool
	failWd   map[string]bool
	operator map[string]bool
	onAdv    func()
}

func newWireRecorder(log *modelLog) *wireRecorder {
	return &wireRecorder{log: log, routes: map[string]string{}, failAdv: map[string]bool{}, failWd: map[string]bool{}, operator: map[string]bool{}}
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
		w.routes[key] = r.SRv6SID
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
	fail := w.failWd[k.Prefix]
	if !fail {
		delete(w.routes, key)
	}
	w.mu.Unlock()
	w.log.add(modelCall{op: "withdraw", key: key, fail: fail})
	if fail {
		return fmt.Errorf("simulated withdraw failure of %s", key)
	}
	return nil
}

func (w *wireRecorder) snapshot() map[string]string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return cloneMap(w.routes)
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
		w.p.advertise = NewAdvertiseSet(w.wire, w.p.leases)
	} else {
		w.fwd = newFakeHeadendOps()
		w.p = w.newPlainOps(NewAdvertiseSet(w.wire, NewLeases()), false, nil)
		if err := w.p.Publish(); err != nil {
			t.Fatal(err)
		}
	}
	w.p.guard = NewGuard(w.scope, w.locators, w.bindings)
	w.p.onLocalSIDs = w.told
	w.fwd.beforeCreate = func(prefix string) { w.log.add(modelCall{op: "create", key: prefix}) }
	w.fwd.beforeDelete = func(prefix string) { w.log.add(modelCall{op: "delete", key: prefix}) }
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
				Entry: &v1.PluginHeadendEntry{TriggerPrefix: trigger, Segments: []string{"fd00:a::1"}, SrcAddr: "fd00:feed::1"}})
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
	w.m.ReconcileAdvertised(context.Background())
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

var modelEvents = []modelEvent{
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
		model: func(s *modelState, _ modelObs) { s.retry() }},
	{name: "drain deadline", id: "E11",
		real: func(w *modelWorld) {
			w.fix.clock = w.fix.clock.Add(drainDeadline + time.Second)
			_ = w.p.DrainLocalSIDs(context.Background(), w.fix.clock)
		},
		model: func(s *modelState, _ modelObs) {
			if len(s.draining) == 0 {
				return
			}
			named := slices.ContainsFunc(s.standing, func(w mWant) bool { return s.draining[w.sid] })
			s.draining = map[netip.Addr]bool{}
			if s.today.has(devRebuildUnowned) && s.fromComp && named && !s.editWaits() {
				// The drain rebuilds the composition, which names the
				// drained SID and fails after the routes were withdrawn.
				s.standing, s.compValid = nil, false
			}
			if s.fromComp {
				// Only a composition's rebuild re-resolves the
				// routes; an ADVERTISE declaration loses only what
				// names the drained SID.
				s.resolve()
			}
		}},
	{name: "replay begins", id: "E7", strict: true,
		real: func(w *modelWorld) { w.p.beginInputReplay() },
		model: func(s *modelState, _ modelObs) {
			s.ready = false
			s.dropHeld()
			s.compForgotten = s.compForgotten || s.fromComp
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
			s.compValid = false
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
	{name: "composition during an RD edit", id: "E18", strict: true,
		real:  func(w *modelWorld) { w.commitDuringEdit(declC2, mVRFA, mRDA2) },
		model: func(s *modelState, o modelObs) { s.editStopped(mVRFA, mRDA2, declC2, o.addr) }},
	{name: "locator second removed", id: "E19",
		real:  func(w *modelWorld) { w.setLocator("second", false) },
		model: func(s *modelState, _ modelObs) { s.locators["second"] = false }},
	{name: "locator second added", id: "E19",
		real:  func(w *modelWorld) { w.setLocator("second", true) },
		model: func(s *modelState, _ modelObs) { s.locators["second"] = true }},
	{name: "owner B takes a key", id: "lease",
		real: func(w *modelWorld) {
			_, _ = w.p.advertise.Apply(context.Background(), ownerB, []AdvertisedRoute{{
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
		real:  func(w *modelWorld) { _, _ = w.p.advertise.Apply(context.Background(), ownerB, nil, unlimited) },
		model: func(s *modelState, _ modelObs) { delete(s.bLease, bKey) }},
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
		model: func(s *modelState, _ modelObs) { delete(s.operator, bKey) }},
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
		before := w.p.commits
		w.p.mu.Unlock()
		go func() {
			defer close(done)
			_ = w.commit(d)
		}()
		// Until the commit is recorded, or it failed before it was.
		deadline := time.Now().Add(10 * time.Second)
		for {
			w.p.mu.Lock()
			now := w.p.commits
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
	strict      bool
	events      []int
	problems    []modelProblem
	explainedBy deviationSet // -1: by none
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
	obs      modelObs
	prevWire map[string]string // the plugin's routes before the step
	wire     map[string]string // and after it
	bHolds   string            // the SID on ownerB's key after it
	fwd      []string
	calls    []modelCall
}

// modelTrace is a run of the real side: every step, and the end once the
// failures stopped and the retries ran out.
type modelTrace struct {
	strict  bool
	addr    sidAddrs
	steps   []modelStep
	settled modelStep
}

// runModel runs events in a fresh world, then checks the trace against the
// promise and, when it differs, against the known deviations, the smallest
// sets first. The run's problems are the promise's; explainedBy is the
// smallest set of deviations under which there are none.
// maxExplain bounds the sets of deviations tried on a run, which keeps a
// regression that leaves many runs unexplained from costing 2^rows checks
// each.
const maxExplain = 4

func runModel(t *testing.T, strict bool, events []int, search bool) modelRun {
	tr := traceReal(t, strict, events)
	run := modelRun{strict: strict, events: events, explainedBy: -1}
	run.problems = tr.check(events, 0)
	if len(run.problems) == 0 {
		return run
	}
	if !search {
		return run
	}
	for size := 1; size <= maxExplain; size++ {
		for v := deviationSet(1); v < 1<<len(knownDeviations); v++ {
			if bitCount(int(v)) == size && len(tr.check(events, v)) == 0 {
				run.explainedBy = v
				return run
			}
		}
	}
	return run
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
		return modelStep{obs: w.observe(), prevWire: prev, wire: w.wireOf(), bHolds: w.wire.snapshot()[bKey],
			fwd: w.forwarding(), calls: w.log.take()}
	}
	for _, e := range events {
		prev := w.wireOf()
		modelEvents[e].real(w)
		tr.steps = append(tr.steps, snap(prev))
	}
	// The failures stop and the retries run out: the worker's, the
	// sweeper's, and the operator's of an unregistration.
	w.heal()
	for range 3 {
		w.p.RetryPending()
		if w.strict {
			w.p.retryInputCleanup()
		}
		if w.unregistered {
			_ = w.p.Flush()
		}
	}
	tr.settled = snap(nil)
	return tr
}

// check runs the model that follows the deviations in today over the trace,
// and returns how the trace differed from it.
func (tr modelTrace) check(events []int, today deviationSet) []modelProblem {
	s := newModelState(tr.strict, today, tr.addr)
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
		if !slices.Contains([]string{"E4", "fault", "lease", "C-183", "C-167", "E19"}, ev.id) {
			s.dropFailedHold(step.prevWire)
		}
		ev.model(s, step.obs)
		s.observed(step)
		if ev.check != nil {
			if what := ev.check(step); what != "" {
				out = append(out, modelProblem{check: "real", step: i, what: what})
			}
		}
		s.settle()
		if s.vague {
			for key, sid := range s.wire {
				s.vagueKeys[key+"|"+sid] = true
			}
		}
		out = append(out, checkStep(step, before, s, left, i)...)
		for key := range left.keys {
			// A failed key that is on neither side is left behind by
			// nothing.
			if _, real := step.wire[key]; !real && s.wire[key] == "" {
				delete(left.keys, key)
			}
		}
		left.fwd = s.failFwd || (left.fwd && !slices.Equal(step.fwd, sortedCopy(s.fwd)))
	}
	s.heal()
	for range 3 {
		s.retry()
		s.settle()
	}
	return append(out, checkSettled(tr, s)...)
}

func bitCount(v int) int {
	n := 0
	for ; v != 0; v &= v - 1 {
		n++
	}
	return n
}

func checkSettled(tr modelTrace, s *modelState) []modelProblem {
	var out []modelProblem
	if s.fwdVague {
		for _, trigger := range tr.settled.fwd {
			if !slices.Contains(s.vagueFwd, trigger) && !slices.Contains(s.fwd, trigger) {
				out = append(out, modelProblem{check: "settled forwarding", step: -1, what: "extra " + trigger})
			}
		}
	}
	if s.vague {
		for key, sid := range tr.settled.wire {
			if !s.vagueKeys[key+"|"+sid] && s.wire[key] != sid {
				out = append(out, modelProblem{check: "settled wire", step: -1, what: "extra " + key + " " + sid})
			}
		}
		return out
	}
	if d := wireDiff(tr.settled.wire, s.wire); d != "" {
		out = append(out, modelProblem{check: "settled wire", step: -1, what: d})
	}
	if tr.strict && !s.fwdVague {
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
	// stopped: a call failed, which stops an apply or a re-derivation
	// before the keys after it (devStop); it lasts until a step whose
	// calls all succeed.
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

func checkStep(st modelStep, before, s *modelState, l modelLeft, step int) []modelProblem {
	var out []modelProblem
	add := func(check, f string, args ...any) {
		out = append(out, modelProblem{check: check, step: step, what: fmt.Sprintf(f, args...)})
	}
	prevWire := st.prevWire
	for _, key := range sortedKeys(st.wire) {
		sid := st.wire[key]
		if s.wire[key] == sid {
			continue
		}
		left := (prevWire[key] == sid && (s.failWd[keyPrefix(key)] || s.failAdv[keyPrefix(key)] || s.failFwd || l.keys[key] || l.fwd)) ||
			s.vagueKeys[key+"|"+sid] || (prevWire[key] == sid && *l.stopped && s.today.has(devStop))
		if !left {
			add("wire", "%s %s is on the wire, model %q", key, sid, s.wire[key])
		}
	}
	quiet := len(s.failAdv) == 0 && len(s.failWd) == 0 && !s.failFwd && len(l.keys) == 0 && !l.fwd && !*l.stopped && !s.vague &&
		!s.compFailed && s.heldAdv == nil && s.heldSID == nil
	if quiet {
		// Nothing failed, is left from a failure or waits for a retry:
		// what the model wants is on the wire now.
		for _, key := range sortedKeys(s.wire) {
			if sid := s.wire[key]; st.wire[key] != sid {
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
	return out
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
	// A new route comes after the forwarding; forwarding goes after the
	// routes that leave.
	lastCreate, firstDelete := -1, len(calls)
	for i, c := range calls {
		if c.op == "create" && slices.Contains(s.fwd, c.key) {
			lastCreate = i
		}
		if c.op == "delete" && i < firstDelete {
			firstDelete = i
		}
	}
	for i, c := range calls {
		if c.op == "advertise" && !c.fail && prevWire[c.key] == "" && s.fromComp && s.wire[c.key] != "" && i < lastCreate {
			add("forwarding first", "%s advertised before the forwarding", c.key)
		}
		if c.op == "withdraw" && !c.fail && s.wire[c.key] == "" && i > firstDelete {
			add("withdraw before forwarding goes", "%s withdrawn after the forwarding was removed", c.key)
		}
	}
	// A route the step does not change stays on the wire.
	for _, c := range calls {
		if c.op != "withdraw" || c.fail {
			continue
		}
		if sid := prevWire[c.key]; sid != "" && before.wire[c.key] == sid && s.wire[c.key] == sid {
			if s.vague || (s.today.has(devFlap) && (readvertised(calls, c.key) || s.failFwd || anyFailed(calls))) {
				continue
			}
			add("unchanged route withdrawn", "%s %s withdrawn though it stays", c.key, sid)
		}
	}
}

// anyFailed reports whether one of calls failed, which stops an apply.
func anyFailed(calls []modelCall) bool {
	return slices.ContainsFunc(calls, func(c modelCall) bool { return c.fail })
}

// readvertised reports whether calls advertise key again.
func readvertised(calls []modelCall, key string) bool {
	for _, c := range calls {
		if c.op == "advertise" && c.key == key {
			return true
		}
	}
	return false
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
	report := newDeviationReport()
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

// TestAdvertiseModelRandom runs longer random sequences. CI runs the seeds in
// modelSeeds, every run of which a row explains. VINBERO_ADVERTISE_MODEL_SEED
// runs one other seed, a number or "time": there about one sequence in 2,000
// is one no row of knownDeviations explains -- the failure paths of today's
// code combine in more ways than the rows say -- so up to one run in 500
// unexplained is logged, not failed. Which sequences a seed draws changes
// with modelEvents: a new event can bring such a run into modelSeeds, which
// then needs a row (or the model a rule).
func TestAdvertiseModelRandom(t *testing.T) {
	seeds, tolerate := modelSeeds, false
	switch v := os.Getenv("VINBERO_ADVERTISE_MODEL_SEED"); v {
	case "":
	case "time":
		seeds, tolerate = []int64{time.Now().UnixNano()}, true
	default:
		seed, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("VINBERO_ADVERTISE_MODEL_SEED: %v", err)
		}
		seeds, tolerate = []int64{seed}, true
	}
	report := newDeviationReport()
	for _, seed := range seeds {
		t.Logf("seed %d (VINBERO_ADVERTISE_MODEL_SEED=%d reruns it)", seed, seed)
		rng := rand.New(rand.NewSource(seed))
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
	tolerated := 0
	if tolerate {
		tolerated = report.runs / 500
	}
	report.finishTolerating(t, tolerated)
}

var modelSeeds = []int64{1, 2, 3}

// TestAdvertiseModelDeviations runs the reproduction of every known
// deviation: it must still differ from the promise, and that row must explain
// it. When the code stops doing it, the row goes.
func TestAdvertiseModelDeviations(t *testing.T) {
	for i, d := range knownDeviations {
		run := runModel(t, d.strict, parseSequence(t, d.repro), true)
		switch {
		case len(run.problems) == 0:
			t.Errorf("%s (%s, %s) no longer happens: remove its row", d.id, d.name, d.repro)
		case !run.explainedBy.has(1 << i):
			t.Errorf("%s (%s): %s is explained by %b, not by its row: %+v", d.id, d.name, d.repro, run.explainedBy, run.problems)
		}
	}
}

// modelSequences are run besides the exhaustive ones: longer sequences that
// pin a rule of today's code.
var modelSequences = []struct {
	why    string
	strict bool
	events string
}{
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
// wire under the deviations VINBERO_ADVERTISE_MODEL_DEV (a bit mask, 0 by
// default).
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
	dev, _ := strconv.Atoi(os.Getenv("VINBERO_ADVERTISE_MODEL_DEV"))
	events := parseSequence(t, seq)
	tr := traceReal(t, strict, events)
	s := newModelState(strict, deviationSet(dev), tr.addr)
	s.settle()
	for i, e := range events {
		st := tr.steps[i]
		modelEvents[e].model(s, st.obs)
		s.observed(st)
		s.settle()
		t.Logf("step %d %s\n  calls %+v\n  real  %v fwd %v\n  model %v fwd %v standing %+v fromComp %v held %v heldAdv %v", i, modelEvents[e].name, st.calls, st.wire, st.fwd, s.wire, s.fwd, s.standing, s.fromComp, s.held != nil, s.heldAdv != nil)
	}
	t.Logf("settled real %v fwd %v", tr.settled.wire, tr.settled.fwd)
	run := runModel(t, strict, events, true)
	t.Logf("problems %+v explained by %b", run.problems, run.explainedBy)
}

// --- known deviations ------------------------------------------------------

// deviation is a rule today's code follows instead of the promise. The model
// follows it when its bit is in modelState.today; a run whose problems all go
// away under some set of them is explained by the smallest such set. repro is
// the shortest sequence that shows it.
type deviation struct {
	id   string // the finding, or "new"
	name string
	// doc, when set, is where docs/design/ja/cplane-plugin.md states
	// today's rule: the deviation is from the per-route reading, not a
	// bug the document denies.
	doc    string
	what   string
	strict bool
	repro  string
}

type deviationSet int

func (d deviationSet) has(bit deviationSet) bool { return d >= 0 && d&bit != 0 }

const (
	devFlap deviationSet = 1 << iota
	devWhole
	devStop
	devNoRetry
	devCheckLate
	devLocator
	devReplayWait
	devEditStopped
	devOldPending
	devRefusedRebuild
	devRebuildUnowned
	devCompHeld
	devRebuildNothing
	devRefusedSupersedes
)

// knownDeviations is indexed by bit position. A pull request that removes a
// deviation removes its row (TestAdvertiseModelDeviations says when).
var knownDeviations = []deviation{
	{id: "C-175", name: "flap", doc: "ja:1015-1016", what: "applying a composition withdraws every route of the owner and advertises the ones it keeps again",
		strict: true, repro: "advertise A1 -> compose C1"},
	{id: "new", name: "whole", what: "a declaration with one route that cannot be resolved now (VRF without a binding, SID not the plugin's, " +
		"locator not registered, key another owner leases) is refused whole and the previous one stays; " +
		"with an input policy, or at publication, it is held for retry",
		repro: "unbind vpn-b -> advertise A1"},
	{id: "C-183", name: "stop", doc: "ja:978-979", what: "an ADVERTISE declaration, and the re-advertisement of the kept routes when a LOCAL_SID commit " +
		"withdraws the routes of a SID that changes, stop at the first key the session refuses or whose withdrawal fails; " +
		"the keys after it are not advertised, and what it left on the wire becomes the declaration. A LOCAL_SID commit " +
		"stopped so fails, and keeps its SIDs",
		repro: "a producer without a lease holds a key -> advertise A2"},
	{id: "new", name: "no retry", what: "a failed ADVERTISE commit of a plugin without an input policy is not retried",
		repro: "advertise of 10.1 fails -> advertise A1"},
	{id: "C-167", name: "check late", what: "a composition refused for a headend another owner holds has withdrawn every route of the owner first, " +
		"and they stay off while it is refused",
		strict: true, repro: "compose C1 -> owner B takes a headend -> compose a taken headend"},
	{id: "new", name: "locator", what: "nothing re-resolves the routes when a locator is removed or registered: a route naming a SID in a removed " +
		"locator stays on the wire until a binding edit, a composition's rebuild or a new declaration",
		repro: "local SIDs s2 moved -> advertise A1 -> locator second removed"},
	{id: "new", name: "replay wait", doc: "ja:1022-1024", what: "during a replay a binding edit to a plugin that committed or applied a composition waits for the " +
		"publication, also for its ADVERTISE routes, and the routes keep the old RD or the unbound VRF meanwhile",
		strict: true, repro: "compose C1 -> replay begins -> vpn-a new RD"},
	{id: "new", name: "edit stopped", doc: "ja:1007-1008", what: "a composition committed during a replay stops a binding edit after its first advertisement; " +
		"the routes the edit had withdrawn from the old RD stay off the wire until the publication, the empty wire " +
		"the replay's wait (ja:1022-1024) is there to avoid",
		strict: true, repro: "advertise A1 -> replay begins -> composition during an RD edit"},
	{id: "C-201", name: "old pending", what: "a commit of a plugin without an input policy that fails leaves an older declaration held for retry, " +
		"which the retry then applies over it",
		repro: "re-register -> advertise A1 -> advertise of 10.1 fails -> publish -> " +
			"a producer without a lease holds a key -> advertise A2 -> failures stop -> " +
			"the producer without a lease lets go -> retry"},
	{id: "C-169", name: "refused rebuild", doc: "ja:1005-1006", what: "while a refused composition is held for retry, a binding edit rebuilds from it: " +
		"the plugin's routes, also those of an earlier ADVERTISE declaration, are withdrawn, and the rebuild fails. The " +
		"ADVERTISE declaration's routes come back at the retry or edit after the refused composition is gone (a replay " +
		"began); once the edit lets the held composition through, the rebuild applies it",
		strict: true, repro: "compose C1 -> compose out of scope -> vpn-a new RD"},
	{id: "new", name: "rebuild unowned", doc: "ja:1015-1016", what: "a binding edit or a drain deadline rebuilds a composition as a whole, which fails while one of " +
		"its routes names a SID the plugin released or that drained: every route of the composition goes, not only that one",
		strict: true, repro: "compose C1 -> local SIDs s1 -> unbind vpn-b"},
	{id: "new", name: "composition held", what: "a composition that fails to apply (a refused or leased key, a failed withdrawal, failed forwarding) " +
		"is held whole for retry, and a newer commit, a replay or a failed rebuild drops the hold: the routes and " +
		"forwarding stay as the failed apply left them. The model then checks only that the wire holds keys it held before",
		strict: true, repro: "advertise of 10.1 fails -> compose C1 -> replay begins"},
	{id: "new", name: "rebuild nothing", doc: "ja:1018-1020", what: "after a replay that did not restate the composition, the next binding edit has nothing to rebuild " +
		"and withdraws the composition's routes; its forwarding stays (docs/design/ja/cplane-plugin.md, 適用し直す " +
		"composition がないとき)",
		strict: true, repro: "compose C2 -> replay begins -> publish -> vpn-a new RD"},
	{id: "new", name: "refused supersedes", what: "a composition commit that is refused makes an older ADVERTISE declaration held for retry, or staged " +
		"before it, stale, and the retry or the publication drops it; the standing ADVERTISE declaration is superseded " +
		"too, so a binding edit or its retry only withdraws what moved or was unbound until the refused composition is gone",
		strict: true, repro: "advertise of 10.1 fails -> advertise A1 -> compose out of scope"},
}

// Not reached by this world: C-160 needs an opaque route that carries an RD.

// deviationReport sorts the runs into the known deviations.
type deviationReport struct {
	runs        int
	hits        []int
	example     []string
	unexplained []modelRun
}

func newDeviationReport() *deviationReport {
	return &deviationReport{hits: make([]int, len(knownDeviations)), example: make([]string, len(knownDeviations))}
}

// run runs one sequence into the report. After maxUnexplained runs no row
// explains, it stops looking for explanations: the test fails anyway.
func (r *deviationReport) run(t *testing.T, strict bool, events []int) {
	r.runs++
	r.add(runModel(t, strict, events, len(r.unexplained) < maxUnexplained))
}

const maxUnexplained = 20

func (r *deviationReport) add(run modelRun) {
	if len(run.problems) == 0 {
		return
	}
	if run.explainedBy < 0 {
		r.unexplained = append(r.unexplained, run)
		return
	}
	for i := range knownDeviations {
		if run.explainedBy.has(1 << i) {
			r.hits[i]++
			if r.example[i] == "" || len(run.events) < strings.Count(r.example[i], " -> ")+1 {
				r.example[i] = run.names()
			}
		}
	}
}

// finish logs how often each deviation showed, and fails on a run no known
// deviation explains: a few of them for each check that failed first.
func (r *deviationReport) finish(t *testing.T) { r.finishTolerating(t, 0) }

// finishTolerating is finish that only logs up to tolerated unexplained runs.
func (r *deviationReport) finishTolerating(t *testing.T, tolerated int) {
	for i, d := range knownDeviations {
		if r.hits[i] > 0 {
			t.Logf("%s (%s): %d runs, e.g. %s", d.id, d.name, r.hits[i], r.example[i])
		}
	}
	report := t.Errorf
	if len(r.unexplained) <= tolerated {
		report = t.Logf
	}
	byCheck := map[string]int{}
	for _, run := range r.unexplained {
		byCheck[run.problems[0].check]++
	}
	if len(byCheck) > 0 {
		t.Logf("unexplained runs by first check: %v", byCheck)
	}
	shown := map[string]int{}
	for _, run := range r.unexplained {
		c := run.problems[0].check
		if shown[c] >= 4 && os.Getenv("VINBERO_ADVERTISE_MODEL_ALL") == "" {
			continue
		}
		shown[c]++
		report("%s\n    %+v", run.names(), run.problems)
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
