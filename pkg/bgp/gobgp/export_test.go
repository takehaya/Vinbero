package gobgp

import (
	"context"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/bgptest"
)

// Only give the port to the dialing peer once StartListening succeeds.
// A failed bind leaves the deferred session and its policies intact.
// Change only the port of that pending bind before trying again.
func listenDeferred(t *testing.T, ctx context.Context, s *Session) int32 {
	t.Helper()
	s.srvMu.RLock()
	pending := s.deferredListenPort
	s.srvMu.RUnlock()
	if pending == 0 {
		t.Fatal("no deferred BGP listener")
	}
	return bgptest.Listen(t, pending, func(port int32) error {
		if port != pending {
			pending = port
			s.srvMu.Lock()
			s.deferredListenPort = port
			s.srvMu.Unlock()
		}
		return s.StartListening(ctx)
	})
}

func TestListenDeferredRetriesBusyPort(t *testing.T) {
	busy := bgptest.BusyPort(t)
	s := newTestSession(t)
	if err := s.Start(t.Context(), bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.0.0.1", ListenPort: busy, DeferListen: true}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Stop(context.Background()) }()
	port := listenDeferred(t, t.Context(), s)
	if got := gobgpListenPort(t, s); got == busy || got != port {
		t.Fatalf("listener on %d, want %d after collision on %d", got, port, busy)
	}
}
