package gobgp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func freePort(t *testing.T) int32 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := int32(l.Addr().(*net.TCPAddr).Port)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func dialPort(port int32) error {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), time.Second)
	if err == nil {
		_ = c.Close()
	}
	return err
}

func gobgpListenPort(t *testing.T, s *Session) int32 {
	t.Helper()
	rsp, err := s.bgpServer().GetBgp(context.Background(), &gobgpapi.GetBgpRequest{})
	if err != nil {
		t.Fatalf("GetBgp: %v", err)
	}
	return rsp.GetGlobal().GetListenPort()
}

// With DeferListen the port stays closed after Start, so the kernel refuses
// a connection, and StartListening opens it. A second StartListening does
// nothing.
func TestSession_DeferListen(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	s := newTestSession(t)
	if err := s.StartListening(ctx); !errors.Is(err, bgp.ErrSessionNotStarted) {
		t.Fatalf("StartListening before Start: %v, want ErrSessionNotStarted", err)
	}
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: port, DeferListen: true}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	if err := dialPort(port); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial before StartListening: %v, want ECONNREFUSED", err)
	}
	if err := s.StartListening(ctx); err != nil {
		t.Fatalf("StartListening: %v", err)
	}
	if err := dialPort(port); err != nil {
		t.Fatalf("dial after StartListening: %v", err)
	}
	if got := gobgpListenPort(t, s); got != port {
		t.Errorf("gobgp listen port = %d, want %d", got, port)
	}
	if err := s.StartListening(ctx); err != nil {
		t.Errorf("second StartListening: %v", err)
	}
}

// Without DeferListen, Start listens as it always has, and StartListening
// does nothing; with no listen port, neither listens.
func TestSession_StartListeningWithoutDeferredPort(t *testing.T) {
	ctx := context.Background()
	port := freePort(t)
	s := newTestSession(t)
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: port}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	if err := dialPort(port); err != nil {
		t.Fatalf("dial after Start: %v", err)
	}
	if err := s.StartListening(ctx); err != nil {
		t.Errorf("StartListening: %v", err)
	}

	off := newTestSession(t)
	if err := off.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.2", ListenPort: -1, DeferListen: true}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = off.Stop(context.Background()) })
	if err := off.StartListening(ctx); err != nil {
		t.Errorf("StartListening with no listen port: %v", err)
	}
	if got := gobgpListenPort(t, off); got != -1 {
		t.Errorf("gobgp listen port = %d, want -1", got)
	}
}

// gobgp reads a listen port of 0 as its default port; a deferred 0 opens
// that port later.
func TestStartListenPort(t *testing.T) {
	for _, tc := range []struct {
		port           int32
		deferListen    bool
		listen, defers int32
	}{
		{179, false, 179, 0},
		{-1, true, -1, 0},
		{10179, true, -1, 10179},
		{0, true, -1, 179},
		{0, false, 0, 0},
	} {
		listen, defers := startListenPort(bgp.GlobalConfig{ListenPort: tc.port, DeferListen: tc.deferListen})
		if listen != tc.listen || defers != tc.defers {
			t.Errorf("port %d defer %v: (%d, %d), want (%d, %d)", tc.port, tc.deferListen, listen, defers, tc.listen, tc.defers)
		}
	}
}
