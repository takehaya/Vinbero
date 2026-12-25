package cplane

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// stalledReplaySource is a fakeSource whose rib replay stops after its
// first route until release is called, as a replay does that waits for room
// in the queue of a slow plugin.
type stalledReplaySource struct {
	*fakeSource
	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once
}

func newStalledReplaySource() *stalledReplaySource {
	return &stalledReplaySource{fakeSource: newFakeSource(), entered: make(chan struct{}), release: make(chan struct{})}
}

func (s *stalledReplaySource) SnapshotTo(families []bgp.Family, h bgp.RouteHandler) error {
	first := true
	return s.fakeSource.SnapshotTo(families, func(ev bgp.RouteEvent) {
		h(ev)
		if first {
			first = false
			s.enterOnce.Do(func() { close(s.entered) })
			<-s.release
		}
	})
}

func (s *stalledReplaySource) unstall() { s.releaseOnce.Do(func() { close(s.release) }) }

// returnsWithin reports whether f returns within d. f keeps running after a
// false answer; the test's cleanup lets it finish.
func returnsWithin(d time.Duration, f func()) bool {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// The first replay of a registration does not hold the registration lock.
// It waits for room in the plugin's queue for as long as the rib takes, and
// Unregister, Forget, another registration and Close all take that lock:
// held, they would wait for a slow plugin's whole replay. WaitIdle still
// covers the replay Register started.
func TestRegisterReplaysOutsideTheRegistrationLock(t *testing.T) {
	for _, stop := range []string{"unregister", "close"} {
		t.Run(stop, func(t *testing.T) {
			src := newStalledReplaySource()
			// Released before the manager's Close in the cleanup, which
			// runs first-in last-out.
			m, _ := newTestManager(t, src, newFakeClaims())
			t.Cleanup(src.unstall)
			src.seedRib(bgp.RouteEvent{Family: bgp.FamilyVPNv4}, bgp.RouteEvent{Family: bgp.FamilyVPNv4})

			registered := make(chan error, 1)
			go func() {
				registered <- m.Register(context.Background(), Registration{
					Name: "declare", Module: declareModule(t),
					Capabilities: testCaps(), Scope: testScope(),
				})
			}()
			select {
			case <-src.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("the registration replay did not start")
			}
			select {
			case err := <-registered:
				if err != nil {
					t.Fatalf("register: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Register waited for its replay to be queued")
			}
			if m.WaitIdle("declare", 50*time.Millisecond) {
				t.Fatal("WaitIdle reported the plugin caught up before its registration replay was queued")
			}

			ok := returnsWithin(5*time.Second, func() {
				if stop == "close" {
					m.Close(context.Background())
					return
				}
				if err := m.Unregister(context.Background(), "declare"); err != nil {
					t.Errorf("unregister: %v", err)
				}
			})
			if !ok {
				t.Fatalf("%s waited for the registration replay", stop)
			}
		})
	}
}
