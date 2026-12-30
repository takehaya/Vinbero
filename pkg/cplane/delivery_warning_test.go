package cplane

import (
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestDeliveryDropWarnings(t *testing.T) {
	for _, phase := range []string{"live", "hold", "final drain"} {
		t.Run(phase, func(t *testing.T) {
			core, logs := observer.New(zap.WarnLevel)
			w := &worker{name: "slow", logger: zap.New(core), queue: make(chan delivery)}
			batch := testBatch(t, "route")
			if phase == "final drain" {
				drainToFullQueue(t, w)
			} else {
				if phase == "hold" {
					w.beginSnapshot()
					for range deliveryQueueDepth {
						w.submitLiveRoute(batch)
					}
				}
				w.submitLiveRoute(batch)
			}
			if w.droppedCount() != 1 || !w.owesReplay() || w.takeHoldOverflow() != (phase != "live") {
				t.Fatal("first loss was not recorded")
			}
			// A notice retried by its sender must not repeat the first warning.
			w.submitDelivery(delivery{lost: func() {}})
			for range 999 {
				w.submitLiveRoute(batch)
			}
			got := logs.FilterMessage("dropping events for a plugin that cannot keep up").All()
			if len(got) != 2 || w.droppedCount() != 1000 {
				t.Fatalf("got %d warnings for %d drops, want 2 for 1000", len(got), w.droppedCount())
			}
			for i, want := range []uint64{1, 1000} {
				fields := got[i].ContextMap()
				if fields["plugin"] != w.name || fields["dropped_total"] != want {
					t.Errorf("warning %d: %v, want plugin %s and total %d", i, fields, w.name, want)
				}
			}
		})
	}
}

// Each blocking round has two sends. Refill the hold between them, then
// leave the final nonblocking round with one event and no receiver.
func drainToFullQueue(t *testing.T, w *worker) {
	t.Helper()
	w.beginSnapshot()
	batch := testBatch(t, "route")
	w.submitLiveRoute(batch)
	w.submitLiveRoute(batch)
	done := make(chan struct{})
	go func() {
		w.endSnapshot()
		close(done)
	}()
	timeout := time.After(5 * time.Second)
	for i := range maxDrainRounds {
		for j := range 2 {
			select {
			case <-w.queue:
			case <-timeout:
				t.Fatal("drain stalled")
			}
			if j == 0 {
				w.submitLiveRoute(batch)
				if i+1 < maxDrainRounds {
					w.submitLiveRoute(batch)
				}
			}
		}
	}
	select {
	case <-done:
	case <-timeout:
		t.Fatal("final drain blocked")
	}
}
