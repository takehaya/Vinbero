//go:build bench

package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func event(prefix string) bgp.RouteEvent {
	return bgp.RouteEvent{VPN: &bgp.VPNRoute{Prefix: prefix, SRv6SID: "fd00::1"}}
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(time.Second):
		t.Fatal("worker did not make progress")
		var zero T
		return zero
	}
}

func prefixes(events []bgp.RouteEvent) []string {
	var out []string
	for _, ev := range events {
		out = append(out, ev.VPN.Prefix)
	}
	return out
}

func TestRelayWorkerPreservesOrderWithoutBlockingCallback(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	applied := make(chan string, 3)
	w := newRelayWorker(context.Background(), 2, batchOptions{max: 1}, false, func(ctx context.Context, events []bgp.RouteEvent) error {
		if len(events) != 1 {
			t.Errorf("batch of %d with -batch 1", len(events))
		}
		if events[0].VPN.Prefix == "first" {
			started <- struct{}{}
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		applied <- events[0].VPN.Prefix
		return nil
	})
	defer w.close()
	w.submit(event("first"))
	receive(t, started)
	submitted := make(chan struct{})
	go func() { w.submit(event("second")); w.submit(event("third")); close(submitted) }()
	receive(t, submitted) // still waiting on the first RPC
	close(release)
	for _, want := range []string{"first", "second", "third"} {
		if got := receive(t, applied); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestRelayWorkerRejectsOverflowAndWriteFailure(t *testing.T) {
	started := make(chan struct{}, 1)
	w := newRelayWorker(context.Background(), 1, batchOptions{max: 1}, false, func(ctx context.Context, _ []bgp.RouteEvent) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	})
	w.submit(event("first"))
	receive(t, started)
	w.submit(event("queued"))
	w.submit(event("overflow"))
	if err := receive(t, w.failed); err == nil {
		t.Fatal("overflow was ignored")
	}
	w.close()
	want := errors.New("write failed")
	w = newRelayWorker(context.Background(), 1, batchOptions{max: 1}, false, func(context.Context, []bgp.RouteEvent) error { return want })
	defer w.close()
	w.submit(event("prefix"))
	if err := receive(t, w.failed); !errors.Is(err, want) {
		t.Fatalf("write failure: %v", err)
	}
}

// With block, a full queue holds the callback instead of failing, and every
// event is still written in order.
func TestRelayWorkerBlocksOnOverflow(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var got []string
	w := newRelayWorker(context.Background(), 1, batchOptions{max: 1}, true, func(ctx context.Context, events []bgp.RouteEvent) error {
		<-release
		mu.Lock()
		got = append(got, prefixes(events)...)
		mu.Unlock()
		return nil
	})
	defer w.close()
	submitted := make(chan struct{})
	go func() {
		for _, p := range []string{"a", "b", "c", "d"} {
			w.submit(event(p))
		}
		close(submitted)
	}()
	select {
	case <-submitted:
		t.Fatal("a full queue did not hold the callback")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	receive(t, submitted)
	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case err := <-w.failed:
		t.Fatalf("blocking overflow failed: %v", err)
	default:
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, []string{"a", "b", "c", "d"}) {
		t.Fatalf("order: %v", got)
	}
}

// A batch takes what is queued, up to -batch, without waiting; a window
// keeps collecting until it closes or the batch is full.
func TestRelayWorkerBatches(t *testing.T) {
	gate := make(chan struct{})
	batches := make(chan []string, 16)
	apply := func(ctx context.Context, events []bgp.RouteEvent) error {
		if events[0].VPN.Prefix == "hold" {
			<-gate
		}
		batches <- prefixes(events)
		return nil
	}
	w := newRelayWorker(context.Background(), 16, batchOptions{max: 3}, false, apply)
	w.submit(event("hold"))
	time.Sleep(20 * time.Millisecond) // the worker is now inside apply
	for _, p := range []string{"a", "b", "c", "d"} {
		w.submit(event(p))
	}
	close(gate)
	for _, want := range [][]string{{"hold"}, {"a", "b", "c"}, {"d"}} {
		if got := receive(t, batches); !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	w.close()

	w = newRelayWorker(context.Background(), 16, batchOptions{max: 100, window: 80 * time.Millisecond}, false, apply)
	defer w.close()
	began := time.Now()
	w.submit(event("x"))
	time.Sleep(20 * time.Millisecond)
	w.submit(event("y"))
	if got := receive(t, batches); !slices.Equal(got, []string{"x", "y"}) || time.Since(began) < 80*time.Millisecond {
		t.Fatalf("window batch %v after %s", got, time.Since(began))
	}
	w.batch.max = 2
	began = time.Now()
	w.submit(event("p"))
	w.submit(event("q"))
	if got := receive(t, batches); !slices.Equal(got, []string{"p", "q"}) || time.Since(began) >= 80*time.Millisecond {
		t.Fatalf("a full batch must not wait for its window: %v after %s", got, time.Since(began))
	}
}

func TestCoalesceKeepsTheLastEventPerPrefix(t *testing.T) {
	a1, b, a2, c := event("a"), event("b"), event("a"), event("c")
	a2.VPN.SRv6SID = "fd00::2"
	c.IsWithdraw = true
	creates, deletes := coalesce([]bgp.RouteEvent{a1, b, a2, c})
	if len(creates) != 2 || creates[0].Prefix != "a" || creates[0].SRv6SID != "fd00::2" || creates[1].Prefix != "b" || !slices.Equal(deletes, []string{"c"}) {
		t.Fatalf("creates=%+v deletes=%v", creates, deletes)
	}
	readd := event("c")
	creates, deletes = coalesce([]bgp.RouteEvent{c, readd})
	if len(creates) != 1 || len(deletes) != 0 {
		t.Fatal("a withdraw followed by a re-advertisement must install the route")
	}
}

type recordingWrites struct {
	vinberov1connect.UnimplementedHeadendv4ServiceHandler
	mu      sync.Mutex
	creates [][]string
	deletes [][]string
	reject  bool
	absent  bool // every delete finds no entry
}

func (r *recordingWrites) Headendv4Create(_ context.Context, req *connect.Request[v1.Headendv4CreateRequest]) (*connect.Response[v1.Headendv4CreateResponse], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var got []string
	for _, h := range req.Msg.Headendv4S {
		if h.Mode != v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS || h.SrcAddr != "fd00:100::" || h.DstAddr != h.Segments[0] {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unexpected entry"))
		}
		got = append(got, h.TriggerPrefix)
	}
	r.creates = append(r.creates, got)
	if r.reject {
		return connect.NewResponse(&v1.Headendv4CreateResponse{Errors: []*v1.OperationError{{Reason: "owner conflict"}}}), nil
	}
	return connect.NewResponse(&v1.Headendv4CreateResponse{}), nil
}

func (r *recordingWrites) Headendv4Delete(_ context.Context, req *connect.Request[v1.Headendv4DeleteRequest]) (*connect.Response[v1.Headendv4DeleteResponse], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deletes = append(r.deletes, req.Msg.TriggerPrefixes)
	if r.reject {
		return connect.NewResponse(&v1.Headendv4DeleteResponse{Errors: []*v1.OperationError{{Reason: "delete refused"}}}), nil
	}
	if r.absent {
		return connect.NewResponse(&v1.Headendv4DeleteResponse{Errors: []*v1.OperationError{{Reason: v1.ReasonNotFound + ": no entry"}}}), nil
	}
	return connect.NewResponse(&v1.Headendv4DeleteResponse{}), nil
}

func TestRPCSinkWritesOneCallPerKind(t *testing.T) {
	writes := &recordingWrites{}
	_, handler := vinberov1connect.NewHeadendv4ServiceHandler(writes)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := vinberov1connect.NewHeadendv4ServiceClient(srv.Client(), srv.URL)
	stats := &sinkStats{}
	apply := rpcApply(client, "fd00:100::", stats)
	withdrawn := event("10.1.0.3/32")
	withdrawn.IsWithdraw = true
	if err := apply(context.Background(), []bgp.RouteEvent{event("10.1.0.1/32"), event("10.1.0.2/32"), withdrawn, event("10.1.0.1/32")}); err != nil {
		t.Fatal(err)
	}
	if len(writes.creates) != 1 || !slices.Equal(writes.creates[0], []string{"10.1.0.1/32", "10.1.0.2/32"}) ||
		len(writes.deletes) != 1 || !slices.Equal(writes.deletes[0], []string{"10.1.0.3/32"}) {
		t.Fatalf("creates=%v deletes=%v", writes.creates, writes.deletes)
	}
	if stats.Calls != 2 || stats.Events != 4 || stats.Entries != 3 || stats.MaxBatch != 4 || stats.Withdraws != 1 {
		t.Fatalf("stats: %s", stats.json())
	}
	writes.reject = true
	for _, ev := range []bgp.RouteEvent{event("10.0.2.0/24"), withdrawn} {
		if err := apply(context.Background(), []bgp.RouteEvent{ev}); err == nil {
			t.Fatalf("withdraw=%v: ignored operation error", ev.IsWithdraw)
		}
	}
}

// A route advertised and withdrawn within one batch was never installed.
// Its withdrawal finds no entry, and the rest of the batch still goes out.
func TestRPCSinkWithdrawOfAbsentPrefix(t *testing.T) {
	writes := &recordingWrites{absent: true}
	_, handler := vinberov1connect.NewHeadendv4ServiceHandler(writes)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	apply := rpcApply(vinberov1connect.NewHeadendv4ServiceClient(srv.Client(), srv.URL), "fd00:100::", &sinkStats{})
	withdrawn := event("10.1.0.3/32")
	withdrawn.IsWithdraw = true
	if err := apply(context.Background(), []bgp.RouteEvent{event("10.1.0.3/32"), withdrawn, event("10.1.0.1/32")}); err != nil {
		t.Fatal(err)
	}
	if len(writes.deletes) != 1 || len(writes.creates) != 1 || !slices.Equal(writes.creates[0], []string{"10.1.0.1/32"}) {
		t.Errorf("creates=%v deletes=%v", writes.creates, writes.deletes)
	}
}
