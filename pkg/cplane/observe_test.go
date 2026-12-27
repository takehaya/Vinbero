package cplane

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	selfview "github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

// Leave the worker stopped to control precisely when a batch is taken.
func observeForTest(p *PluginOps) *observations {
	w := &worker{observe: make(chan *observations, 1), queue: make(chan delivery, 1)}
	o := &observations{worker: w, seq: new(atomic.Uint64), limit: 4096, observationTopic: observationTopic{active: true, pending: map[string]change{}}}
	if p != nil {
		p.observations = o
	}
	return o
}

func selfBatch(t *testing.T, o *observations) []sdk.Event {
	t.Helper()
	select {
	case <-o.worker.observe:
		defer o.worker.settle()
	default:
		t.Fatal("no observation wake")
	}
	b := o.next()
	if b == nil {
		return nil
	}
	raw, err := proto.Marshal(b)
	if err != nil || len(raw) > o.limit {
		t.Fatalf("observation %d bytes: %v", len(raw), err)
	}
	ev, err := sdk.DecodeEvents(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func expectItem(t *testing.T, o *observations, key string, state selfview.State, why selfview.Reason) {
	t.Helper()
	events := selfBatch(t, o)
	if len(events) != 1 || events[0].Kind != sdk.EventObservation || events[0].Sequence == 0 {
		t.Fatalf("events %v", events)
	}
	x := events[0].Observation
	if x.Topic != "self" || x.Key != key || x.Removed != (state == 0) {
		t.Fatalf("observation %+v", x)
	}
	if x.Removed {
		if len(x.Value) != 0 {
			t.Fatal("value on removal")
		}
		t.Logf("self %s removed", x.Key)
		return
	}
	s, err := selfview.Decode(x.Value)
	if err != nil || s.State != state || s.Reason != why || s.Text == "" {
		t.Fatalf("status %+v, err %v", s, err)
	}
	t.Logf("self %s %s %s %q", x.Key, v1.PluginItemStatus_State(s.State), reason(s.Reason), s.Text)
}

func TestObservationRouteChanges(t *testing.T) {
	p, set, b := advertiseOps(t, NewLeases())
	o := observeForTest(p)
	blue, _ := b.Get(testVRF)
	b.remove(testVRF)
	r := declaredVPNRoute("10.7.0.0/24")
	const key = "advertise/vpnv4/vpn-a/10.7.0.0/24"
	if err := declareAdvertise(t, p, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	expectItem(t, o, key, selfview.Waiting, selfview.Binding)
	if err := declareAdvertise(t, p, r); !acceptedWaiting(err) || !o.worker.caughtUp() {
		t.Fatalf("restatement changed status: %v", err)
	}
	adv := set.adv.(*fakeAdvertiser)
	adv.failOn = r.Prefix
	b.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("missing BGP failure")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Advertise)
	p.RetryPending()
	if !o.worker.caughtUp() {
		t.Fatal("repeated failure sent an update")
	}
	adv.failOn = ""
	p.RetryPending()
	expectItem(t, o, key, 0, 0)
	adv.failWithdraw = r.Prefix
	if err := declareAdvertise(t, p); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Withdraw)
	adv.failWithdraw = ""
	p.RetryPending()
	expectItem(t, o, key, 0, 0)
}

func TestObservationSuppressionAndComposition(t *testing.T) {
	p, _, b := twoVRFOps(t)
	o := observeForTest(p)
	r := declaredVPNRoute("10.7.0.0/24")
	if err := declareAdvertise(t, p, r, routeInB(r.Prefix)); err != nil {
		t.Fatal(err)
	}
	blue, _ := b.Get(testVRF)
	blue.RD = "65000:2"
	b.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectItem(t, o, "advertise/vpnv4/vpn-a/10.7.0.0/24", selfview.Suppressed, selfview.SharedKey)
	p, _, _, _ = compositionVPNFixture(t, r.Prefix)
	o = observeForTest(p)
	p.guard.bindings.(*fakeBindingSource).remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectItem(t, o, "composition/vpnv4/vpn-a/10.7.0.0/24", selfview.Waiting, selfview.Binding)
}

// The delay of a refused route covers its wire key. Another VRF taking over
// the key waits for it, but BGP has not refused that VRF's route.
func TestObservationRefusalStaysWithItsRoute(t *testing.T) {
	p, set, b := twoVRFOps(t)
	o := observeForTest(p)
	p.routeWake = make(chan struct{}, 1)
	blue, _ := b.Get(testVRF)
	blue.RD = "65000:2"
	b.set(testVRF, blue)
	r := declaredVPNRoute("10.7.0.0/24")
	adv := set.adv.(*fakeAdvertiser)
	adv.failOn = r.Prefix
	if err := declareAdvertise(t, p, r, routeInB(r.Prefix)); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	adv.failOn = ""
	b.remove(testVRF)
	_, _ = p.ReconcileAdvertised(t.Context(), testVRF)
	var v selfview.View
	if err := v.Update(selfBatch(t, o)); err != nil {
		t.Fatal(err)
	}
	if got := v.Items["advertise/vpnv4/vpn-b/"+r.Prefix]; got.State != selfview.Waiting || got.Reason != selfview.Hold {
		t.Fatalf("vpn-b was never tried: %+v", got)
	}
}

func TestObservationOverflowReplaysOnlySelf(t *testing.T) {
	o := observeForTest(nil)
	o.worker.queue <- delivery{}
	o.limit = 180
	next := issues{}
	for i := range observationDepth + 100 {
		next[fmt.Sprint(i)] = v1.PluginItemStatus_REASON_LEASE
	}
	o.replace(&o.routes, next)
	if !o.start || len(o.pending) != 0 || o.worker.owesReplay() || o.worker.droppedCount() != 0 || len(o.worker.queue) != 1 {
		t.Fatal("overflow affected BGP or did not schedule self replay")
	}
	v := selfview.View{Items: map[string]selfview.ItemStatus{"old": {}}}
	if err := v.Update(selfBatch(t, o)); err != nil || !v.Replaying || len(v.Items) != 0 {
		t.Fatal("missing self start")
	}
	o.replace(&o.kinds, issues{"local_sid": v1.PluginItemStatus_REASON_APPLY})
	for v.Replaying {
		if err := v.Update(selfBatch(t, o)); err != nil {
			t.Fatal(err)
		}
	}
	if len(v.Items) != len(next) {
		t.Fatalf("snapshot holds %d items", len(v.Items))
	}
	expectItem(t, o, "local_sid", selfview.Failed, selfview.Apply)
	o.replace(&o.kinds, nil)
	o.replace(&o.kinds, issues{"local_sid": v1.PluginItemStatus_REASON_APPLY})
	if ev := selfBatch(t, o); len(ev) != 0 || !o.worker.caughtUp() {
		t.Fatal("round trip sent a duplicate")
	}
}

func TestObservationExampleParity(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", backend)
			core, logs := observer.New(zap.InfoLevel)
			b := testBindings()
			m, err := NewManager(exampleManagerConfig(ManagerConfig{Source: newFakeSource(), Headend: newFakeHeadendOps(),
				Advertiser: &fakeAdvertiser{}, Claims: newFakeClaims(), Locators: &fakeAllocator{}, SIDFunctions: newFakeSIDOps(),
				EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: b, Logger: zap.New(core)}))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(t.Context())
			reg := exampleRegistration(Registration{Name: "custom-behavior", Module: examplePlugin(t), Behaviors: []uint16{0x8001},
				Config: exampleConfig(0x8001, "main", "10.7.0.0/24", testVRF, 33, "2001:db8::1"), Capabilities: testCaps(), Scope: testScope()})
			if err := m.Register(t.Context(), reg); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, reg.Name)
			blue, _ := b.Get(testVRF)
			b.remove(testVRF)
			m.ReconcileAdvertised(t.Context())
			waitDelivered(t, m, reg.Name)
			m.ReconcileAdvertised(t.Context())
			waitDelivered(t, m, reg.Name)
			if logs.FilterMessageSnippet("waiting for advertise/vpnv4/vpn-a/10.7.0.0/24: VRF binding unavailable").Len() != 1 {
				t.Fatalf("logs: %v", logs.All())
			}
			b.set(testVRF, blue)
			m.ReconcileAdvertised(t.Context())
			waitDelivered(t, m, reg.Name)
			p := m.plugins[reg.Name]
			if p.ops.waiting.Load() != 0 || p.worker.owesReplay() {
				t.Fatal("self recovery left work outstanding")
			}
		})
	}
}

func TestObservationOldWASMGuest(t *testing.T) {
	m, _ := newTestManager(t, newFakeSource(), nil)
	for _, name := range []string{"echo", "features"} {
		if err := m.Register(t.Context(), Registration{Name: name, Module: fixtureModule(t, name), Capabilities: wasm.Capabilities{}}); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, name)
		if (m.plugins[name].ops.observations != nil) != (name == "features") {
			t.Fatalf("wrong observation support for %s", name)
		}
	}
}

func TestObservationTrapLimit(t *testing.T) {
	m, _ := newTestManager(t, newFakeSource(), nil)
	if err := m.Register(t.Context(), Registration{Name: "trapself", Module: fixtureModule(t, "trapself")}); err != nil {
		t.Fatal(err)
	}
	// WaitIdle does not cover the replay a trap starts.
	waitFor(t, "the last allowed restart to trap", func() bool {
		st, ok := m.StatsFor("trapself")
		return ok && st.Dead
	})
	st, _ := m.StatsFor("trapself")
	if st.Restarts != maxRestarts+1 {
		t.Fatalf("dead=%v restarts=%d", st.Dead, st.Restarts)
	}
}

func TestObservationKindRetry(t *testing.T) {
	w := newModelWorld(t, true)
	o := observeForTest(w.p)
	w.p.beginInputReplay()
	if err := w.commit(localSIDDecl([]LocalSID{mSIDsBoth[1], mSIDsBoth[1]})); err != nil {
		t.Fatal(err)
	}
	w.m.publish(w.pl, nil)
	expectItem(t, o, "local_sid", selfview.Failed, selfview.Apply)
	w.p.RetryPending()
	if !o.worker.caughtUp() {
		t.Fatal("same failure triggered an observation")
	}
	if err := w.commit(localSIDDecl(mSIDsBoth)); err != nil {
		t.Fatal(err)
	}
	w.p.RetryPending()
	expectItem(t, o, "local_sid", 0, 0)
}

func TestObservationRestartAndLease(t *testing.T) {
	leases := NewLeases()
	p, set, _ := advertiseOps(t, leases)
	o := observeForTest(p)
	r := declaredVPNRoute("10.7.0.0/24")
	const key = "advertise/vpnv4/vpn-a/10.7.0.0/24"
	if err := declareAdvertise(t, p, r); err != nil {
		t.Fatal(err)
	}
	k := set.LiveRoutes(ownerA)[0].key()
	if err := declareAdvertise(t, p); err != nil {
		t.Fatal(err)
	}
	if err := leases.Acquire(LeaseAdvertise, k, ownerB); err != nil {
		t.Fatal(err)
	}
	if err := declareAdvertise(t, p, r); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	expectItem(t, o, key, selfview.Waiting, selfview.Lease)
	m := &Manager{}
	pl := &plugin{ops: p, worker: o.worker}
	m.observeRestart(pl, observingInstance{})
	p.observeKinds(true)
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventStartOfReplay || e.ReplaySource != "self" || e.Observation.Topic != "self" {
		t.Fatal(e)
	}
	leases.Release(LeaseAdvertise, k, ownerB)
	p.RetryPending()
	expectItem(t, o, key, selfview.Waiting, selfview.Lease)
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventEndOfReplay || e.ReplaySource != "self" || e.Observation.Topic != "self" {
		t.Fatal(e)
	}
	expectItem(t, o, key, 0, 0)
	m.observeRestart(pl, fakeInstance{})
	if p.observations != nil {
		t.Fatal("new guest did not opt in")
	}
}

type observingInstance struct{ fakeInstance }

func (observingInstance) GuestFeatures() uint64 { return sdk.FeatureObservation }

func TestObservationTinyBuffer(t *testing.T) {
	o := observeForTest(nil)
	o.limit = 32
	w := o.worker
	w.logger = zap.NewNop()
	w.handler = func(context.Context, []byte) ([]byte, error) { t.Fatal("oversized call"); return nil, nil }
	next := issues{}
	for i := range 65 {
		next[fmt.Sprintf("advertise/vpnv4/vpn-a/10.0.%d.0/24", i)] = v1.PluginItemStatus_REASON_BINDING
	}
	o.replace(&o.routes, next)
	w.deliverObservation(<-w.observe)
	w.settle()
	if len(o.pending) != 1 {
		t.Fatal("oversized keys exceeded one batch of work")
	}
	w.deliverObservation(<-w.observe)
	w.settle()
	if !w.caughtUp() || w.owesReplay() {
		t.Fatal("oversized value damaged delivery")
	}
}

// A host refresh can fail and recover between two worker ticks, without
// any route change or guest call to carry the composition status.
func TestObservationForwardingRefresh(t *testing.T) {
	p, _ := compositionOps(t)
	o := observeForTest(p)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	resolve := p.resolveMUPInstance
	p.resolveMUPInstance = func(string) (uint32, error) { return 0, fmt.Errorf("missing MUP instance") }
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil || !p.forwardPending.Load() {
		t.Fatalf("expected failed refresh: %v", err)
	}
	expectItem(t, o, "composition", selfview.Failed, selfview.Apply)
	p.resolveMUPInstance = resolve
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectItem(t, o, "composition", 0, 0)
}

func TestObservationWithdrawCleanup(t *testing.T) {
	const prefix = "10.7.0.0/24"
	const key = "composition/vpnv4/vpn-a/" + prefix
	p, adv, _, _ := compositionVPNFixture(t, prefix)
	o := observeForTest(p)
	adv.failWithdraw = prefix
	p.guard.bindings.(*fakeBindingSource).remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Withdraw)
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if err := p.expireRoutesLocked(map[string]bool{p.advertiseDecl[0].holdKey(): true}); err == nil || !o.worker.caughtUp() {
		t.Fatalf("expiry changed a failed withdrawal: %v", err)
	}
	for range 2 {
		if err := p.withdrawAllLocked(t.Context()); err == nil || !o.worker.caughtUp() {
			t.Fatalf("cleanup changed a failed withdrawal: %v", err)
		}
	}
	adv.failWithdraw = ""
	if err := p.payRebuildWithdrawLocked(); err != nil {
		t.Fatal(err)
	}
	expectItem(t, o, key, 0, 0)
}

func TestObservationWithdrawPartial(t *testing.T) {
	const prefix = "10.7.0.0/24"
	const key = "composition/vpnv4/vpn-a/" + prefix
	p, adv, _, _ := compositionVPNFixture(t, prefix, "10.8.0.0/24")
	o := observeForTest(p)
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	adv.failWithdraw = prefix
	if err := p.withdrawAllLocked(t.Context()); err == nil {
		t.Fatal("expected partial withdrawal")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Withdraw)
	if err := p.withdrawAllLocked(t.Context()); err == nil || !o.worker.caughtUp() {
		t.Fatalf("repeat cleanup changed status: %v", err)
	}
	adv.failWithdraw = ""
	if err := p.withdrawAllLocked(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectItem(t, o, key, 0, 0)
}

func TestObservationWithdrawalAcrossKinds(t *testing.T) {
	const prefix = "10.7.0.0/24"
	const key = "composition/vpnv4/vpn-a/" + prefix
	p, adv, _, _ := compositionVPNFixture(t, prefix)
	o := observeForTest(p)
	adv.failWithdraw = prefix
	p.guard.bindings.(*fakeBindingSource).remove(testVRF)
	if _, err := p.ReconcileAdvertised(t.Context()); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Withdraw)
	if err := declareAdvertise(t, p); err == nil || p.composed || !o.worker.caughtUp() {
		t.Fatalf("empty ADVERTISE changed the stuck COMPOSITION withdrawal: %v, %v", err, o.routes)
	}
	adv.failWithdraw = ""
	p.RetryPending()
	expectItem(t, o, key, 0, 0)
}

func TestObservationLargerReason(t *testing.T) {
	const key = "advertise/vpnv4/vpn-a/10.7.0.0/24"
	o := observeForTest(nil)
	o.seq.Store(1 << 63)
	// Choose a buffer just large enough for the first update.
	o.replace(&o.routes, issues{key: v1.PluginItemStatus_REASON_BINDING})
	<-o.worker.observe
	o.limit = proto.Size(o.next())
	o.worker.settle()
	o.replace(&o.routes, issues{key: v1.PluginItemStatus_REASON_LEASE})
	var v selfview.View
	if err := v.Update(selfBatch(t, o)); err != nil || v.Items[key].Reason != selfview.Lease {
		t.Fatalf("lost reason change: %v, %v", v.Items, err)
	}
	o.replace(&o.routes, nil)
	expectItem(t, o, key, 0, 0)
}

func TestObservationRestartWhileQueued(t *testing.T) {
	p, _, _ := advertiseOps(t, NewLeases())
	old := observeForTest(p)
	old.replace(&old.routes, issues{"route": v1.PluginItemStatus_REASON_BINDING})
	w := old.worker
	m, pl := &Manager{}, &plugin{ops: p, worker: w}
	// Both instances fail before the worker takes the original wake.
	m.observeRestart(pl, fakeInstance{})
	m.observeRestart(pl, observingInstance{})
	p.observeKinds(true)
	select {
	case next := <-w.observe:
		if next != p.observations || next.next().Events[0].ReplaySource != "self" {
			t.Fatal("the retired instance blocked the new self replay")
		}
		w.settle()
	default:
		t.Fatal("no self replay")
	}
	if e := selfBatch(t, p.observations)[0]; e.Kind != sdk.EventEndOfReplay || !w.caughtUp() {
		t.Fatal("unbalanced replay")
	}
}

func TestObservationOmittedCompositionRoute(t *testing.T) {
	const prefix = "10.7.0.0/24"
	const key = "composition/vpnv4/vpn-a/" + prefix
	p, adv, _, _ := compositionVPNFixture(t, prefix)
	o := observeForTest(p)
	adv.failWithdraw = prefix
	if err := declareAdvertise(t, p); err == nil {
		t.Fatal("missing withdrawal failure")
	}
	expectItem(t, o, key, selfview.Failed, selfview.Withdraw)
	adv.failWithdraw = ""
	p.RetryPending()
	expectItem(t, o, key, 0, 0)
}

func TestObservationOptInBeforeWithdrawalRetry(t *testing.T) {
	p, set, _ := advertiseOps(t, NewLeases())
	p.routeWake = make(chan struct{}, 1)
	r := declaredVPNRoute("10.7.0.0/24")
	if err := declareAdvertise(t, p, r); err != nil {
		t.Fatal(err)
	}
	adv := set.adv.(*fakeAdvertiser)
	adv.failWithdraw = r.Prefix
	if err := declareAdvertise(t, p); err == nil {
		t.Fatal("expected a failed withdrawal")
	}
	// Keep the deadline in the future even on slow test runners.
	for k, d := range p.delays {
		d.next = time.Now().Add(time.Hour)
		p.delays[k] = d
		p.edits.retry(d.next.UnixNano())
	}
	adv.failWithdraw = ""
	p.BeginInstance()
	m := &Manager{logger: zap.NewNop()}
	pl := &plugin{ops: p, worker: observeForTest(nil).worker}
	m.observeRestart(pl, observingInstance{})
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	m.reconcileOwedBindings(t.Context(), pl)
	p.observeKinds(true)
	o := p.observations
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventStartOfReplay {
		t.Fatal(e)
	}
	expectItem(t, o, "advertise/vpnv4/vpn-a/10.7.0.0/24", selfview.Failed, selfview.Withdraw)
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventEndOfReplay {
		t.Fatal(e)
	}
}

// A cap alone schedules no retry. The first self replay must still describe
// the inherited declaration, even when the new guest never restates it.
func TestObservationInheritedSuppression(t *testing.T) {
	old, _, _, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	old.groups.sources = newSourceTracker(old.policy, old.logger)
	b := old.guard.bindings.(*fakeBindingSource)
	blue, _ := b.Get(testVRF)
	blue.MaxPrefixes = 1
	b.set(testVRF, blue)
	if _, err := old.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if old.suppressed.Load() != 1 || old.waiting.Load() != 0 || old.edits.scheduled() {
		t.Fatal("expected only a suppressed route")
	}
	next, err := NewPluginOps(PluginOpsConfig{
		Owner: old.owner, Advertise: old.advertise, HeadendReconciler: old.headend,
		Services: old.services, LocalSIDs: old.localSIDs, Policy: old.policy, StrictInputs: true,
		Capabilities: old.caps, Guard: old.guard, ApplyMutex: old.applyMu, takingOver: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	next.groups.sources = newSourceTracker(next.policy, next.logger)
	m := &Manager{logger: old.logger, ownerFlushes: map[string]uint64{}}
	pl := &plugin{name: "p", ops: next, worker: observeForTest(nil).worker}
	m.observeRestart(pl, observingInstance{})
	old.retire()
	if err := m.handOver(t.Context(), Registration{Name: "p"}, pl, &plugin{name: "p", ops: old}, true); err != nil {
		t.Fatal(err)
	}
	if !old.handoffKept {
		t.Fatal("expected the declaration to be inherited")
	}
	next.beginInputReplay()
	publishComposition(t, next)
	m.reconcileOwedBindings(t.Context(), pl)
	next.observeKinds(true)
	o := next.observations
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventStartOfReplay {
		t.Fatal(e)
	}
	expectItem(t, o, "composition/vpnv4/vpn-a/10.8.0.0/24", selfview.Suppressed, selfview.VRFCap)
	if e := selfBatch(t, o)[0]; e.Kind != sdk.EventEndOfReplay || next.edits.scheduled() {
		t.Fatalf("expected a complete replay with no retry, got %v", e)
	}
}

func TestObservationStoppedWorker(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		o := observeForTest(nil)
		w := o.worker
		w.stop = make(chan struct{})
		if buffered {
			o.replace(&o.routes, issues{"route": v1.PluginItemStatus_REASON_BINDING})
		}
		close(w.stop)
		o.replace(&o.routes, issues{"route": v1.PluginItemStatus_REASON_ADVERTISE})
		if !buffered && !w.caughtUp() {
			t.Error("worker accepted a wake after stop")
		}
		if w.abandon() || !w.caughtUp() || len(w.observe) != 0 {
			t.Error("abandon must settle a wake without reporting lost input")
		}
		// Unregister can fail to withdraw a route after teardown.
		o.replace(&o.routes, issues{"route": v1.PluginItemStatus_REASON_WITHDRAW})
		if !w.idle() || len(w.observe) != 0 || w.droppedCount() != 0 {
			t.Fatalf("buffered=%v: submitted=%d processed=%d wakes=%d", buffered, w.submitted, w.processed, len(w.observe))
		}
	}
}

type pausedUplinkDelete struct {
	*serviceFake
	entered, release chan struct{}
}

func (f *pausedUplinkDelete) DeleteMupUplinkV4Owned(id uint32, ep string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	close(f.entered)
	<-f.release
	return f.serviceFake.DeleteMupUplinkV4Owned(id, ep, teid, bits, owner)
}

func TestObservationDuringForwardingRefresh(t *testing.T) {
	p, f := compositionOps(t)
	o := observeForTest(p)
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	gate := &pausedUplinkDelete{f, make(chan struct{}), make(chan struct{})}
	p.services.maps = gate
	p.resolveMUPInstance = func(string) (uint32, error) { return 8, nil }
	pl := &plugin{name: "p", ops: p, worker: o.worker, replayed: true}
	m := &Manager{logger: p.logger}
	done := make(chan error, 1)
	go func() {
		_, err := p.ReconcileAdvertised(t.Context())
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("refresh ended before the write: %v", err)
	case <-gate.entered:
	}
	m.delivered(pl, &v1.PluginEventStatus{})
	if !o.worker.caughtUp() {
		t.Error("reported a failure before the write finished")
	}
	close(gate.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !o.worker.caughtUp() {
		t.Fatal("successful refresh produced an observation")
	}
}

// A host refresh can fall between a group commit and its first write, or
// between attempts in a worker retry. Neither is a completed worker pass.
func TestObservationRefreshLeavesWorkerResultsAlone(t *testing.T) {
	p, _ := compositionOps(t)
	o := observeForTest(p)
	const kind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID
	p.retrying = map[v1.PluginApplyKind]*applyTxn{kind: {kind: kind}}
	p.groupDecl = map[string]*pendingGroup{"new": {}}
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !o.worker.caughtUp() {
		t.Fatalf("host refresh published uncommitted results: %v", o.kinds)
	}
	p.retrying, p.groupDecl = nil, nil
	p.observeKinds(false)
	if !o.worker.caughtUp() {
		t.Fatal("successful worker pass produced an observation")
	}
}

// Compare a rebuilt SDK guest with an ABI 1 module without a feature export.
// The sequence numbers in the next replay also expose any extra events that
// the host sent on registration.
func TestObservationRebuiltGuestStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observer.wasm")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-buildmode=c-shared", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", path, "../../sdk/go/cplane/guest/testdata/observer.go")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build guest: %v: %s", err, out)
	}
	rebuilt, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stream := func(module []byte) []string {
		src := newFakeSource()
		src.seedRib(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.99.200.0/24", RD: "65100:100", SRv6SID: "fd00:a::100", NextHop: "fd00:12::2",
		}})
		m, _ := newTestManager(t, src, nil)
		if err := m.Register(t.Context(), Registration{Name: "p", Module: module}); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "p")
		p := m.plugins["p"]
		var batches []string
		onWorker(t, p, func() {
			handle := p.worker.handler
			p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
				batches = append(batches, string(raw))
				return handle(ctx, raw)
			}
		})
		if err := m.snapshotFor("p"); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "p")
		return batches
	}
	want, got := stream(fixtureModule(t, "clock")), stream(rebuilt)
	if len(want) != 3 || !slices.Equal(want, got) {
		t.Fatalf("rebuild changed the BGP event stream: got %x, want %x", got, want)
	}
}

// At sequence 127 the start marker fits in 20 bytes. The end marker at 128
// needs one more. A guest that sees only the start would wait indefinitely.
func TestObservationReplayMarkerGrowth(t *testing.T) {
	for _, limit := range []int{20, 29} {
		o := observeForTest(nil)
		o.seq.Store(126)
		o.limit, o.start = limit, true
		w := o.worker
		w.logger = zap.NewNop()
		w.onStatus = func(*v1.PluginEventStatus) {}
		var seen []sdk.EventKind
		w.handler = func(_ context.Context, raw []byte) ([]byte, error) {
			events, err := sdk.DecodeEvents(raw)
			if err != nil || len(events) != 1 || len(raw) > limit {
				t.Fatalf("limit %d: invalid marker %x: %v", limit, raw, err)
			}
			seen = append(seen, events[0].Kind)
			return nil, nil
		}
		o.mu.Lock()
		o.signalLocked()
		o.mu.Unlock()
		for len(w.observe) != 0 {
			w.deliverObservation(<-w.observe)
			w.settle()
		}
		var want []sdk.EventKind
		if limit == 29 {
			want = []sdk.EventKind{sdk.EventStartOfReplay, sdk.EventEndOfReplay}
		}
		if !slices.Equal(seen, want) || !w.caughtUp() {
			t.Errorf("limit %d: markers %v, want %v", limit, seen, want)
		}
	}
}
