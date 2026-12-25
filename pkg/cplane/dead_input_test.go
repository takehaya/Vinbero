package cplane

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// routeSequence is the sequence of the batch's first event if it is a
// route, zero otherwise.
func routeSequence(batch *v1.PluginEventBatch) uint64 {
	if len(batch.Events) == 0 || batch.Events[0].GetRoute() == nil {
		return 0
	}
	return batch.Events[0].Sequence
}

// wantStopped checks that the plugin shows as stopped for cause, with its
// state removed and nothing owed.
func wantStopped(t *testing.T, m *Manager, name, cause string) {
	t.Helper()
	st, ok := m.StatsFor(name)
	if !ok || !st.Dead {
		t.Fatalf("not stopped: listed %t, %+v", ok, st)
	}
	if !strings.Contains(st.InputFault, cause) || st.CleanupPending || st.InputReady {
		t.Fatalf("stopped plugin shows fault %q, cleanup pending %t, ready %t; want the fault %q alone",
			st.InputFault, st.CleanupPending, st.InputReady, cause)
	}
}

// A plugin that fails on every route dies on the ones queued ahead of the
// replay its first failure asked for, and the worker then reaches that
// replay. Its start would clear the fault of a running plugin; a stopped
// one is not handed it, and the cause it died of stays.
func TestReplayQueuedBeforeTheDeathKeepsTheFault(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
		t.Run(loss.String(), func(t *testing.T) {
			m, src, _, p, r0 := lossSources(t, loss)
			const routes = maxRestarts + 3
			// The snapshot may still be queuing the replay when the test
			// reads these.
			var replayed, late atomic.Bool
			hold, held := make(chan struct{}), make(chan struct{})
			p.worker.submitBarrier(func() {
				close(held)
				<-hold
				failed := 0
				prepare := p.worker.prepare
				p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
					if routeSequence(batch) == 0 {
						if p.isDead() {
							replayed.Store(true)
						}
						return prepare(batch)
					}
					failed++
					if failed == maxRestarts+1 {
						// The last failure: the replay is queued behind
						// the routes that are left.
						deadline := time.Now().Add(10 * time.Second)
						for len(p.worker.queue) <= routes-failed && !late.Load() {
							late.Store(time.Now().After(deadline))
							time.Sleep(time.Millisecond)
						}
					}
					n := failed
					p.worker.handler = func(context.Context, []byte) ([]byte, error) { return nil, fmt.Errorf("route trap %d", n) }
					return prepare(batch)
				}
			})
			<-held
			for range routes {
				src.emit(p.name, r0)
			}
			close(hold)
			waitFor(t, "the death", p.isDead)
			onWorker(t, p, func() {})
			if late.Load() {
				t.Fatal("setup: the replay was not queued before the death")
			}
			if replayed.Load() {
				t.Fatal("the replay queued before the death was prepared for the stopped plugin")
			}
			wantStopped(t, m, p.name, fmt.Sprintf("route trap %d", maxRestarts+1))
		})
	}
}

// What reaches the input of a plugin the host has stopped changes neither
// the cause it shows nor what it owes: its state is removed already, and
// nothing would pay a cleanup owed after that.
func TestInputFailureAfterTheDeathChangesNothing(t *testing.T) {
	malformed := &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Sequence: 1 << 40, Route: &v1.PluginRoute{Family: "vpnv4"},
	}}}
	for _, tc := range []struct {
		name   string
		strike func(t *testing.T, m *Manager, p *plugin)
	}{
		// A drop read the plugin as running just before it died
		// (dropInput), so it marks the loss after the death.
		{"queue drop", func(_ *testing.T, _ *Manager, p *plugin) { p.ops.noteInputLoss() }},
		// The same while an unregistration that fails is under way.
		{"queue drop during an unregistration", func(_ *testing.T, _ *Manager, p *plugin) {
			p.ops.retire()
			p.ops.noteInputLoss()
			p.ops.removalFailed()
		}},
		{"tracker over its bound", func(_ *testing.T, m *Manager, p *plugin) {
			p.input.sources.mu.Lock()
			p.input.sources.lossOwed = true
			p.input.sources.mu.Unlock()
			m.sweepSources(p)
		}},
		{"queued route the host cannot present", func(t *testing.T, _ *Manager, p *plugin) {
			p.worker.submit(malformed)
			onWorker(t, p, func() {})
		}},
		{"queued batch the guest calls incomplete", func(t *testing.T, m *Manager, p *plugin) {
			status, err := proto.Marshal(&v1.PluginEventStatus{Results: []*v1.PluginEventResult{{
				Disposition: v1.PluginEventDisposition_PLUGIN_EVENT_DISPOSITION_INPUT_INCOMPLETE, Reason: "incomplete",
			}}})
			if err != nil {
				t.Fatal(err)
			}
			onWorker(t, p, func() {
				p.worker.handler = func(context.Context, []byte) ([]byte, error) { return status, nil }
			})
			p.worker.submit(m.endOfReplayBatch(ReplaySourceBGP))
			onWorker(t, p, func() {})
		}},
	} {
		for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
			t.Run(tc.name+"/"+loss.String(), func(t *testing.T) {
				m, _, _, p, _ := lossSources(t, loss)
				kill(t, m, p)
				wantStopped(t, m, p.name, "injected failure")
				tc.strike(t, m, p)
				p.input.sweeper.wake()
				p.input.sweeper.waitIdle()
				wantStopped(t, m, p.name, "injected failure")
			})
		}
	}
}

// A drop the previous generation reports late is a loss of the one that
// replaced it. If that one dies once it was read as running, the loss
// leaves it as it died.
func TestLateDropOnASuccessorThatDied(t *testing.T) {
	m, _, ops, deliver, emitted := lateDropAfterReplacement(t)
	read, hold := make(chan struct{}), make(chan struct{})
	m.mu.Lock()
	m.beforeLateLoss = func(*plugin) {
		close(read)
		<-hold
	}
	m.mu.Unlock()
	deliver()
	waitEntered(t, read)
	p := current(m)
	kill(t, m, p)
	close(hold)
	<-emitted
	p.input.sweeper.waitIdle()
	wantStopped(t, m, p.name, "injected failure")
	if got := v4(ops); len(got) != 0 {
		t.Fatalf("left after the stop: %v", got)
	}
}

// A drop reported late by the generation before an unregistration is no
// loss of a later registration under the name: the unregistration removed
// what that generation handed over, and the later one inherits nothing of
// it, whether it runs or an unregistration of it failed in turn.
func TestLateDropStopsAtASuccessfulUnregistration(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed_unregistration=%t", failed), func(t *testing.T) {
			m, src, ops, deliver, emitted := lateDropAfterReplacement(t)
			b := current(m)
			if err := m.Unregister(context.Background(), b.name); err != nil {
				t.Fatal(err)
			}
			src.mu.Lock()
			src.snapshotErr = nil
			src.mu.Unlock()
			if err := m.Register(context.Background(), b.reg); err != nil {
				t.Fatal(err)
			}
			c := current(m)
			waitDelivered(t, m, c.name)
			if !installed(ops, "10.1.0.0/24") {
				t.Fatalf("setup: the new registration did not install its group: %v", v4(ops))
			}
			if failed {
				ops.failDelete("10.1.0.0/24")
				if err := m.Unregister(context.Background(), c.name); err == nil {
					t.Fatal("setup: an unregistration whose flush failed succeeded")
				}
			}
			var marked atomic.Bool
			m.mu.Lock()
			m.beforeLateLoss = func(next *plugin) { marked.Store(marked.Load() || next == c) }
			m.mu.Unlock()
			deliver()
			<-emitted
			if marked.Load() {
				t.Fatal("the late loss was marked on the new registration")
			}
			if !installed(ops, "10.1.0.0/24") {
				t.Fatalf("the late loss removed the new registration's group: %v", v4(ops))
			}
			if _, fault, pending := c.ops.InputState(); fault != "" || pending {
				t.Fatalf("the late loss left fault %q, cleanup pending %t", fault, pending)
			}
			if c.ops.hasStrictInputFault() {
				t.Fatal("the next registration would flush over the late loss")
			}
		})
	}
}

// A registration with another configuration does not keep its
// predecessor's outputs: with no persistent local SID to keep, its prune
// flushes the owner state, and a drop a generation before it reports late
// reaches nothing.
func TestLateDropStopsAtTheFlushOfAChangedRegistration(t *testing.T) {
	m, src, ops, deliver, emitted := lateDropAfterReplacement(t)
	b := current(m)
	// Work b still held at its teardown would make its handoff unclean, and
	// the registration would flush for that instead.
	waitFor(t, "b's worker to catch up", b.worker.caughtUp)
	src.mu.Lock()
	src.snapshotErr = nil
	src.mu.Unlock()
	reg := b.reg
	// The same settings in other bytes: not the configuration b ran with.
	reg.Config = []byte(customGroupsConfig + " ")
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	if b.ops.hasStrictInputFault() {
		t.Fatal("setup: b left work undone, so the registration flushed for that")
	}
	c := current(m)
	waitDelivered(t, m, c.name)
	if !installed(ops, "10.1.0.0/24") || installed(ops, "10.1.9.0/24") {
		t.Fatalf("setup: the changed registration did not start afresh: %v", v4(ops))
	}
	var marked atomic.Bool
	m.mu.Lock()
	m.beforeLateLoss = func(next *plugin) { marked.Store(marked.Load() || next == c) }
	m.mu.Unlock()
	deliver()
	<-emitted
	if marked.Load() {
		t.Fatal("the late loss was marked on the changed registration")
	}
	if !installed(ops, "10.1.0.0/24") {
		t.Fatalf("the late loss removed the changed registration's group: %v", v4(ops))
	}
	if _, fault, pending := c.ops.InputState(); fault != "" || pending {
		t.Fatalf("the late loss left fault %q, cleanup pending %t", fault, pending)
	}
}

// A flush that removed all of the owner's state leaves no cleanup pending:
// an unregistration whose store removal fails after it keeps the plugin
// without one.
func TestFlushEndsThePendingCleanup(t *testing.T) {
	p, _ := compositionOps(t)
	p.die("injected failure")
	if _, _, pending := p.InputState(); !pending {
		t.Fatal("setup: the stop left no cleanup pending")
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if _, fault, pending := p.InputState(); pending || fault != "injected failure" {
		t.Fatalf("after the flush: fault %q, cleanup pending %t", fault, pending)
	}
}

// A loss that lands while the host is stopping the plugin, which waits for
// a host operation holding the apply lock, does not replace the cause.
func TestLossWhileThePluginDiesKeepsTheCause(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
		t.Run(loss.String(), func(t *testing.T) {
			m, _, _, p, _ := lossSources(t, loss)
			m.applyMu.Lock()
			unlock := sync.OnceFunc(m.applyMu.Unlock)
			defer unlock()
			p.worker.submitBarrier(func() {
				m.mu.Lock()
				p.restarts = maxRestarts
				m.mu.Unlock()
				p.worker.onFail(errors.New("injected failure"))
			})
			// The stop closes the input before it waits for the lock, so a
			// group repair waiting for it too writes nothing more.
			waitFor(t, "the stop to close the input", func() bool {
				ready, _, _ := p.ops.InputState()
				return !ready
			})
			if p.isDead() {
				t.Error("stopped while a host operation held the apply lock")
			}
			p.worker.onDrop(m.routeBatch(vpnPath(t, "10.1.0.0/24", "fd00:2::99")))
			unlock()
			waitFor(t, "the death", p.isDead)
			onWorker(t, p, func() {})
			p.input.sweeper.waitIdle()
			wantStopped(t, m, p.name, "injected failure")
		})
	}
}

// A drop reported after an unregistration that could not remove the
// plugin's state leaves its stats alone, and the next registration still
// flushes what is left.
func TestLossAfterAFailedUnregistrationMakesTheTakeoverFlush(t *testing.T) {
	m, _, ops, _, p := deadSetup(t, BackendNative)
	ops.failDelete("10.1.0.0/24")
	if err := m.Unregister(context.Background(), p.name); err == nil {
		t.Fatal("an unregistration whose flush failed succeeded")
	}
	if p.ops.hasStrictInputFault() {
		t.Fatal("setup: the takeover flushes without a loss")
	}
	p.worker.onDrop(m.routeBatch(vpnPath(t, "10.1.0.0/24", "fd00:2::99")))
	if _, fault, pending := p.ops.InputState(); fault != "" || pending {
		t.Fatalf("the loss left fault %q, cleanup pending %t", fault, pending)
	}
	if !p.ops.hasStrictInputFault() {
		t.Fatal("a registration would keep what the failed unregistration left")
	}
}

// secondListFails fails the second read of the headends' owners once
// armed: the first removal after that succeeds, the next one fails.
type secondListFails struct {
	*fakeHeadendOps
	armed atomic.Bool
	calls atomic.Int32
}

func (f *secondListFails) ListHeadendV4Owners() (map[string]bpf.OwnerTag, error) {
	if f.armed.Load() && f.calls.Add(1) == 2 {
		return nil, errors.New("injected read failure")
	}
	return f.fakeHeadendOps.ListHeadendV4Owners()
}

// The worker's timer and the sweeper both retry a stopped plugin's removal.
// When they meet, the one that succeeds ends it: the other does not remove
// again, where a failure would leave the cleanup pending for good.
func TestConcurrentRetriesEndTheDeadCleanupOnce(t *testing.T) {
	ops := &secondListFails{fakeHeadendOps: newFakeHeadendOps()}
	src := newFakeSource()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	if err := m.Register(context.Background(), lossRegistration(v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, 0)); err != nil {
		t.Fatal(err)
	}
	p := current(m)
	waitDelivered(t, m, p.name)
	for _, r := range resyncRoutes(t, 2) {
		src.emit(p.name, r)
	}
	waitDelivered(t, m, p.name)
	ops.failDelete("10.1.0.0/24")
	kill(t, m, p)
	if p.ops.generation() != genDeadRemoving {
		t.Fatal("setup: the removal did not fail")
	}
	// The plugin's own sweeper must not retry first.
	p.input.sweeper.close()
	// From here on every retry waits for the lock, the worker's own timer's
	// too, so the first removal that succeeds is counted.
	m.applyMu.Lock()
	clearDeleteFailure(ops.fakeHeadendOps)
	ops.armed.Store(true)
	var retries sync.WaitGroup
	retries.Go(p.ops.RetryPending)      // the worker's timer
	retries.Go(p.ops.retryInputCleanup) // the sweeper
	// Both wait for the lock now. Taken again after they waited a while, it
	// goes to them in turn, so the second retry gets it as soon as the
	// first lets go of it. One that starts late misses the race, which
	// cannot fail the test.
	time.Sleep(5 * time.Millisecond)
	m.applyMu.Unlock()
	m.applyMu.Lock()
	time.Sleep(5 * time.Millisecond)
	m.applyMu.Unlock()
	retries.Wait()
	ops.armed.Store(false)
	if n := ops.calls.Load(); n != 1 {
		t.Errorf("%d removals read the headends, want 1", n)
	}
	if p.ops.generation() != genDeadRemoved {
		t.Fatalf("after the retries: state %d, want removed", p.ops.generation())
	}
	wantStopped(t, m, p.name, "injected failure")
}

// A cleanup whose caller read the plugin as running gets the apply lock
// after the death. It then ends the removal the death owes, like any retry
// of it, so the worker's timer does not remove again.
func TestCleanupDecidedBeforeTheDeathEndsTheRemoval(t *testing.T) {
	for name, cleanup := range map[string]func(*PluginOps){
		"input cleanup":   func(p *PluginOps) { _ = p.cleanupInput() },
		"sweeper's retry": func(p *PluginOps) { p.retryInputCleanup() },
	} {
		t.Run(name, func(t *testing.T) {
			m, _, ops, sids, p := deadSetup(t, BackendNative)
			p.input.sweeper.close()
			m.applyMu.Lock()
			p.ops.noteInputLoss()
			done := make(chan struct{})
			go func() {
				defer close(done)
				cleanup(p.ops)
			}()
			// Let it read the state and reach the lock. A late start misses
			// the race, which cannot fail the test.
			time.Sleep(10 * time.Millisecond)
			p.ops.mu.Lock()
			p.ops.dieAsHolderLocked("injected failure")
			p.ops.mu.Unlock()
			m.applyMu.Unlock()
			<-done
			if got := p.ops.generation(); got != genDeadRemoved {
				t.Fatalf("after the cleanup: state %d, want removed", got)
			}
			wantStopped(t, m, p.name, "injected failure")
			if ops.countV4() != 0 || sids.count() != 0 {
				t.Fatalf("left after the cleanup: entries %v, %d local SIDs", sortedV4(ops), sids.count())
			}
		})
	}
}

// The cleanup shows as pending from the moment the removal is owed, not
// only once an attempt failed.
func TestCleanupIsPendingFromTheDeathOn(t *testing.T) {
	for name, stop := range map[string]func(*PluginOps){
		"holder": func(p *PluginOps) { p.die("injected failure") },
		"died taking over": func(p *PluginOps) {
			forceGeneration(p, genDiedTakingOver)
			p.owesRemoval()
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := compositionOps(t)
			stop(p)
			if _, _, pending := p.InputState(); !pending || p.generation() != genDeadRemoving {
				t.Fatalf("after the stop: state %d, cleanup pending %t", p.generation(), pending)
			}
			if err := p.cleanupDead(); err != nil {
				t.Fatal(err)
			}
			if _, _, pending := p.InputState(); pending || p.generation() != genDeadRemoved {
				t.Fatalf("after the removal: state %d, cleanup pending %t", p.generation(), pending)
			}
		})
	}
}

// A replacement that does not hold the owner yet, or died before it did,
// releases no restored local SID when its bound passes: the predecessor's
// headends may still lead to it. The holder does.
func TestOnlyTheHolderExpiresRestoredSIDs(t *testing.T) {
	r := newSIDRestartRig(t, customGroupsSIDConfig, 1)
	m1 := r.firstRun(t)
	reg := current(m1).reg
	m1.Close(context.Background())
	reg.Config = []byte(customGroupsConfig)
	if err := r.store.Save(reg); err != nil {
		t.Fatal(err)
	}
	m2 := r.manager(t, true)
	if err := m2.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := current(m2)
	waitDelivered(t, m2, p.name)
	p.input.sweeper.close()
	p.ops.applyMu.Lock()
	p.ops.restoredHoldOverride = time.Millisecond
	p.ops.applyMu.Unlock()
	p.ops.mu.Lock()
	p.ops.decideRestoredLocked(time.Now().Add(-time.Second))
	p.ops.mu.Unlock()
	for _, state := range []generationState{genTakingOver, genHandingOver, genDiedTakingOver, genDiedHandingOver} {
		forceGeneration(p.ops, state)
		if wait := p.ops.expireRestored(); wait != restoredRetryEvery || !p.ops.hasUnadoptedSIDs() {
			t.Errorf("state %d: next try in %v, SID kept %t; want it kept and tried again", state, wait, p.ops.hasUnadoptedSIDs())
		}
	}
	forceGeneration(p.ops, genHolds)
	if wait := p.ops.expireRestored(); wait != 0 || p.ops.hasUnadoptedSIDs() {
		t.Fatalf("the holder: next try in %v, SID kept %t", wait, p.ops.hasUnadoptedSIDs())
	}
}
