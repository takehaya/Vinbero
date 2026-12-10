package cplane

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// holdCall makes p's worker block inside the guest call for the first
// batch that carries prefix, until release is called.
func holdCall(t *testing.T, p *plugin, prefix string) (entered <-chan struct{}, release func()) {
	t.Helper()
	in, out := make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	call := p.worker.handler
	p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
		batch := &v1.PluginEventBatch{}
		if err := proto.Unmarshal(raw, batch); err == nil {
			for _, ev := range batch.Events {
				if ev.Route != nil && strings.HasPrefix(ev.Route.Prefix, prefix) {
					once.Do(func() { close(in); <-out })
				}
			}
		}
		return call(ctx, raw)
	}
	release = func() { releaseOnce.Do(func() { close(out) }) }
	t.Cleanup(release)
	return in, release
}

// A registration that replaces a running plugin makes the new instance
// visible while teardown still waits for the old one's last call. A
// snapshot asked of the new instance then -- a dropped event's debt, say --
// starts nothing: it would publish into a store the takeover is about to
// replace, and a group published that way would stay installed with no
// group tracking it once the route behind it is gone. The registration
// replay, after the takeover, is the new instance's first publication.
func TestSnapshotWaitsForTheHandover(t *testing.T) {
	for _, stillShown := range []bool{false, true} {
		name := "route gone by the registration replay"
		if stillShown {
			name = "route still shown at the registration replay"
		}
		t.Run(name, func(t *testing.T) {
			m, src, ops, p, _ := resyncManager(t, BackendNative, time.Hour)
			routes := resyncRoutes(t, 3)
			src.setRib(routes[0])
			src.emit("custom-behavior", routes[0])
			waitDelivered(t, m, "custom-behavior")

			entered, release := holdCall(t, p, "10.1.1.")
			src.setRib(routes[0], routes[1])
			src.emit("custom-behavior", routes[1])
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the old instance did not reach the call")
			}

			done := make(chan error, 1)
			go func() { done <- m.Register(context.Background(), p.reg) }()
			var succ *plugin
			waitFor(t, "the new instance to be visible", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				succ = m.plugins["custom-behavior"]
				return succ != p
			})

			// Route 2 is one only the new instance could see. A snapshot
			// of it now would declare and publish its group.
			src.setRib(routes[0], routes[2])
			m.snapshot(succ)
			if !m.WaitIdle("custom-behavior", 5*time.Second) {
				t.Fatal("the new instance did not go idle")
			}
			if slices.Contains(sortedV4(ops), "10.1.2.0/24") {
				t.Errorf("the new instance published before the takeover: %v", sortedV4(ops))
			}

			if stillShown {
				src.setRib(routes[0], routes[2])
			} else {
				src.setRib(routes[0])
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, "custom-behavior")
			got := sortedV4(ops)
			if slices.Contains(got, "10.1.2.0/24") != stillShown {
				t.Fatalf("entries after the registration replay: %v", got)
			}
			// After the registration, a snapshot runs as before, and what
			// it no longer shows goes: the store tracks every group.
			src.setRib(routes[0], routes[1])
			m.snapshot(succ)
			waitDelivered(t, m, "custom-behavior")
			if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
				t.Fatalf("a snapshot after the registration: %v", got)
			}
		})
	}
}
