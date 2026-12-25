package cplane

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
)

// An event queued behind the failure that stops a plugin for good is not
// handed to its instance: the failed call left that instance's memory
// undefined, and a stopped plugin is not run again.
func TestStoppedPluginIsNotHandedItsQueuedEvents(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, _, _, _, p := deadSetup(t, backend)
		var calls atomic.Int32
		onWorker(t, p, func() {
			handler := p.worker.handler
			p.worker.handler = func(ctx context.Context, batch []byte) ([]byte, error) {
				calls.Add(1)
				return handler(ctx, batch)
			}
			// Queued before the failure, as an event the demux handed over
			// while the fatal call ran.
			if !p.worker.submitLiveRoute(m.routeBatch(resyncRoutes(t, 3)[2])) {
				t.Error("the event was not queued")
			}
			m.mu.Lock()
			p.restarts = maxRestarts
			m.mu.Unlock()
			p.worker.onFail(errors.New("injected failure"))
		})
		if st, _ := m.StatsFor(p.name); !st.Dead {
			t.Fatal("the plugin was not stopped")
		}
		// The barrier runs after the queued event.
		onWorker(t, p, func() {})
		if n := calls.Load(); n != 0 {
			t.Fatalf("the stopped plugin's instance was called %d times", n)
		}
	})
}
