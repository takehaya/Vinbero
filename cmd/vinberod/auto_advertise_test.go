package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// replayingExporter is an auto-advertiser whose replay of the VRF-local
// routes finishes on a goroutine of its own, when the test releases it, as
// the route watcher's listing does.
type replayingExporter struct {
	mu       sync.Mutex
	log      []string
	startErr error
	release  chan struct{} // closed by the test: the replay may finish
	replayed chan struct{} // closed once it did
	waiting  chan struct{} // closed when WaitInitialReplay starts waiting
}

func newReplayingExporter() *replayingExporter {
	return &replayingExporter{release: make(chan struct{}), replayed: make(chan struct{}), waiting: make(chan struct{})}
}

func (r *replayingExporter) record(s string) {
	r.mu.Lock()
	r.log = append(r.log, s)
	r.mu.Unlock()
}

func (r *replayingExporter) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.log)
}

func (r *replayingExporter) Start(context.Context) error {
	r.record("start")
	if r.startErr != nil {
		return r.startErr
	}
	go func() {
		<-r.release
		r.record("advertised the VRF-local routes")
		close(r.replayed)
	}()
	return nil
}

func (r *replayingExporter) WaitInitialReplay(_ context.Context, bound time.Duration) bool {
	close(r.waiting)
	select {
	case <-r.replayed:
		return true
	case <-time.After(bound):
		return false
	}
}

func (r *replayingExporter) Stop()   { r.record("stop") }
func (r *replayingExporter) Detach() { r.record("detach") }

// The neighbors are added only once auto-advertise has advertised the
// VRF-local routes: a neighbor added first can be sent this speaker's
// initial update, and under graceful restart its End-of-RIB, without them.
// The replay is released only once the step either waits for it or has
// added the neighbors, so the order does not depend on timing.
func TestAutoAdvertiseBeforeNeighbors(t *testing.T) {
	e := newReplayingExporter()
	peersAdded := make(chan struct{})
	type result struct {
		cleanup func()
		err     error
	}
	done := make(chan result, 1)
	go func() {
		cleanup, err := startAutoAdvertiseThenPeers(context.Background(), e, true, time.Minute, func() error {
			e.record("added the neighbors")
			close(peersAdded)
			return nil
		}, zap.NewNop())
		done <- result{cleanup, err}
	}()
	select {
	case <-e.waiting:
	case <-peersAdded:
	}
	close(e.release)
	res := <-done
	if res.err != nil {
		t.Fatal(res.err)
	}
	want := []string{"start", "advertised the VRF-local routes", "added the neighbors"}
	if got := e.calls(); !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	res.cleanup()
	if got := e.calls(); got[len(got)-1] != "detach" {
		t.Errorf("cleanup under graceful restart = %v, want detach", got)
	}
}

// A replay that does not finish within the bound does not keep the
// neighbors out.
func TestAutoAdvertiseBoundedWait(t *testing.T) {
	e := newReplayingExporter()
	added := false
	if _, err := startAutoAdvertiseThenPeers(context.Background(), e, false, 10*time.Millisecond, func() error {
		added = true
		return nil
	}, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	if !added {
		t.Error("the neighbors were not added after the bound")
	}
	close(e.release)
}

// Without auto-advertise the neighbors are added and there is nothing to
// stop. When it fails to start, no neighbor is added; when adding them
// fails, the exporter's cleanup is still returned, for the caller to unwind.
func TestAutoAdvertiseErrors(t *testing.T) {
	added := 0
	addPeers := func() error { added++; return nil }
	if cleanup, err := startAutoAdvertiseThenPeers(context.Background(), nil, false, time.Second, addPeers, zap.NewNop()); err != nil || cleanup != nil || added != 1 {
		t.Errorf("without auto-advertise: cleanup set %v, err %v, peers added %d", cleanup != nil, err, added)
	}

	e := newReplayingExporter()
	e.startErr = errors.New("bad binding")
	if cleanup, err := startAutoAdvertiseThenPeers(context.Background(), e, false, time.Second, addPeers, zap.NewNop()); err == nil || cleanup != nil || added != 1 {
		t.Errorf("auto-advertise failing: cleanup set %v, err %v, peers added %d", cleanup != nil, err, added-1)
	}

	e = newReplayingExporter()
	close(e.release)
	cleanup, err := startAutoAdvertiseThenPeers(context.Background(), e, false, time.Second,
		func() error { return errors.New("peer rejected") }, zap.NewNop())
	if err == nil || cleanup == nil {
		t.Fatalf("neighbors failing: cleanup set %v, err %v", cleanup != nil, err)
	}
	cleanup()
	if got := e.calls(); got[len(got)-1] != "stop" {
		t.Errorf("cleanup without graceful restart = %v, want stop", got)
	}
}
