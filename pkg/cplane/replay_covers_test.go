package cplane

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// An event the watch handed to the old instance's worker that the worker
// never runs -- here held behind a snapshot in flight when the replacement
// tears the worker down -- needs no delivery of its own. The successor's
// registration replay runs after the teardown and reads the routes as
// they are then, the lost event's path included; when that replay fails,
// its retry does.
func TestReplayCoversAnEventTheOldWorkerLost(t *testing.T) {
	for _, failFirst := range []bool{false, true} {
		name := "replay"
		if failFirst {
			name = "replay retried after a failure"
		}
		t.Run(name, func(t *testing.T) {
			m, src, ops, old, _ := resyncManager(t, BackendNative, time.Hour)
			routes := resyncRoutes(t, 2)
			src.setRib(routes[0])
			src.emit("custom-behavior", routes[0])
			waitDelivered(t, m, "custom-behavior")

			// A snapshot is in flight on the old instance: live events are
			// held, not run, until it ends, and it never ends.
			old.worker.beginSnapshot()
			src.setRib(routes[0], routes[1])
			src.emit("custom-behavior", routes[1])
			old.worker.mu.Lock()
			held := len(old.worker.pending)
			old.worker.mu.Unlock()
			if held != 1 {
				t.Fatalf("the old worker holds %d events", held)
			}

			if failFirst {
				src.mu.Lock()
				src.snapshotErr = errors.New("no rib")
				src.mu.Unlock()
			}
			if err := m.Register(context.Background(), old.reg); err != nil {
				t.Fatal(err)
			}
			select {
			case <-old.worker.done:
			default:
				t.Fatal("the old worker still runs")
			}
			m.mu.Lock()
			succ := m.plugins["custom-behavior"]
			m.mu.Unlock()
			if failFirst {
				if !m.WaitIdle("custom-behavior", 5*time.Second) {
					t.Fatal("the new instance did not go idle")
				}
				if got := sortedV4(ops); slices.Contains(got, "10.1.1.0/24") {
					t.Fatalf("installed before any replay succeeded: %v", got)
				}
				src.mu.Lock()
				src.snapshotErr = nil
				src.mu.Unlock()
				// The next event repays the snapshot the failure owes.
				src.emit("custom-behavior", routes[0])
			}
			waitFor(t, "the lost event's route on the new instance", func() bool {
				return slices.Contains(sortedV4(ops), "10.1.1.0/24")
			})
			if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("entries: %v", got)
			}
			if succ.worker.droppedCount() != 0 {
				t.Fatalf("the new instance dropped %d events", succ.worker.droppedCount())
			}
		})
	}
}
