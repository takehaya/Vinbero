//go:build bench

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// batchOptions bound how many route events one write carries.
type batchOptions struct {
	// max is the largest number of events per write; 1 disables batching.
	max int
	// window, when positive, keeps collecting for this long after the first
	// event of a batch unless max arrives first. Zero takes only what is
	// already queued, so batching never adds waiting time.
	window time.Duration
}

// Preserve callback order without blocking GoBGP's delivery goroutine. A
// backlog overflow or failed write invalidates the measurement, rather than
// silently dropping an update and reporting a shorter convergence time.
// With block set, a full queue instead holds the callback, so the backlog
// waits inside the speaker until the worker catches up.
type relayWorker struct {
	queue  chan bgp.RouteEvent
	failed chan error
	done   chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
	batch  batchOptions
	block  bool
}

func newRelayWorker(ctx context.Context, depth int, batch batchOptions, block bool, apply func(context.Context, []bgp.RouteEvent) error) *relayWorker {
	ctx, cancel := context.WithCancel(ctx)
	if batch.max < 1 {
		batch.max = 1
	}
	w := &relayWorker{queue: make(chan bgp.RouteEvent, depth), failed: make(chan error, 1), done: make(chan struct{}),
		ctx: ctx, cancel: cancel, batch: batch, block: block}
	go func() {
		defer close(w.done)
		for {
			var first bgp.RouteEvent
			select {
			case <-ctx.Done():
				return
			case first = <-w.queue:
			}
			events := w.collect(first)
			callCtx, release := context.WithTimeout(ctx, 5*time.Second)
			err := apply(callCtx, events)
			release()
			if err != nil {
				w.fail(err)
				return
			}
		}
	}()
	return w
}

// collect forms one batch, in arrival order, starting with first.
func (w *relayWorker) collect(first bgp.RouteEvent) []bgp.RouteEvent {
	events := []bgp.RouteEvent{first}
	if w.batch.window <= 0 {
		for len(events) < w.batch.max {
			select {
			case ev := <-w.queue:
				events = append(events, ev)
			default:
				return events
			}
		}
		return events
	}
	timer := time.NewTimer(w.batch.window)
	defer timer.Stop()
	for len(events) < w.batch.max {
		select {
		case ev := <-w.queue:
			events = append(events, ev)
		case <-timer.C:
			return events
		case <-w.ctx.Done():
			return events
		}
	}
	return events
}

func (w *relayWorker) submit(ev bgp.RouteEvent) {
	if ev.VPN == nil {
		return
	}
	// Only immutable route strings are used by the RPC worker. Copy the route
	// value so its pointer need not remain owned by the callback.
	route := *ev.VPN
	ev.VPN = &route
	if w.block {
		select {
		case w.queue <- ev:
		case <-w.ctx.Done():
		}
		return
	}
	select {
	case w.queue <- ev:
	default:
		w.fail(fmt.Errorf("relay queue is full"))
	}
}

func (w *relayWorker) fail(err error) {
	select {
	case w.failed <- err:
	default:
	}
	w.cancel()
}

func (w *relayWorker) close() {
	w.cancel()
	<-w.done
}

// coalesce reduces a batch to the last event of every prefix, in the order
// the prefixes first appear. The writes for different prefixes are then
// independent, so creates and deletes can each go out in one call.
func coalesce(events []bgp.RouteEvent) (creates []*bgp.VPNRoute, deletes []string) {
	last := make(map[string]int, len(events))
	var order []string
	for i, ev := range events {
		if _, seen := last[ev.VPN.Prefix]; !seen {
			order = append(order, ev.VPN.Prefix)
		}
		last[ev.VPN.Prefix] = i
	}
	for _, prefix := range order {
		ev := events[last[prefix]]
		if ev.IsWithdraw {
			deletes = append(deletes, prefix)
		} else {
			creates = append(creates, ev.VPN)
		}
	}
	return creates, deletes
}
