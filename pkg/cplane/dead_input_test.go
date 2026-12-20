package cplane

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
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
// replay. Its start clears the fault of a running plugin; the cause a
// stopped one died of stays.
func TestReplayQueuedBeforeTheDeathKeepsTheFault(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
		t.Run(loss.String(), func(t *testing.T) {
			m, src, _, p, r0 := lossSources(t, loss)
			const routes = maxRestarts + 3
			replayed, queued := false, true
			hold, held := make(chan struct{}), make(chan struct{})
			p.worker.submitBarrier(func() {
				close(held)
				<-hold
				failed := 0
				prepare := p.worker.prepare
				p.worker.prepare = func(batch *v1.PluginEventBatch) (*v1.PluginEventBatch, error) {
					if routeSequence(batch) == 0 {
						replayed = replayed || p.isDead()
						return prepare(batch)
					}
					failed++
					if failed == maxRestarts+1 {
						// The last failure: the replay is queued behind
						// the routes that are left.
						deadline := time.Now().Add(10 * time.Second)
						for len(p.worker.queue) <= routes-failed && queued {
							queued = time.Now().Before(deadline)
							time.Sleep(time.Millisecond)
						}
					}
					p.worker.handler = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("route trap") }
					return prepare(batch)
				}
			})
			<-held
			for range routes {
				src.emit(p.name, r0)
			}
			close(hold)
			waitFor(t, "the death", p.isDead)
			waitFor(t, "the worker to catch up", p.worker.caughtUp)
			onWorker(t, p, func() {})
			if !queued || !replayed {
				t.Fatalf("setup: replay queued before the death %t, prepared after it %t", queued, replayed)
			}
			wantStopped(t, m, p.name, "route trap")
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

// A loss that lands while the host is stopping the plugin, which waits for
// a host operation holding the apply lock, does not replace the cause.
func TestLossWhileThePluginDiesKeepsTheCause(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT} {
		t.Run(loss.String(), func(t *testing.T) {
			m, _, _, p, _ := lossSources(t, loss)
			m.applyMu.Lock()
			p.worker.submitBarrier(func() {
				m.mu.Lock()
				p.restarts = maxRestarts
				m.mu.Unlock()
				p.worker.onFail(errors.New("injected failure"))
			})
			waitFor(t, "the last failure", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				return p.restarts > maxRestarts
			})
			// Give the worker time to reach the apply lock. A shorter wait
			// cannot fail the test, only make it miss the window.
			time.Sleep(50 * time.Millisecond)
			p.worker.onDrop(m.routeBatch(vpnPath(t, "10.1.0.0/24", "fd00:2::99")))
			m.applyMu.Unlock()
			waitFor(t, "the death", p.isDead)
			onWorker(t, p, func() {})
			p.input.sweeper.waitIdle()
			wantStopped(t, m, p.name, "injected failure")
		})
	}
}
