package server

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// lifecycleAddr is an address no other test listens on.
const lifecycleAddr = "127.77.4.75:18475"

func newLifecycleServer(logger *zap.Logger) *Server {
	cfg := &config.Config{}
	cfg.InternalConfig.Server.BindAddress = lifecycleAddr
	replay := func([]bgp.Family) error { return nil }
	return NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, replay, logger)
}

// requireNotListening fails when the address cannot be bound, which is when
// a server still listens on it.
func requireNotListening(t *testing.T, when string) {
	t.Helper()
	ln, err := net.Listen("tcp", lifecycleAddr)
	if err != nil {
		t.Fatalf("%s: the server still listens: %v", when, err)
	}
	_ = ln.Close()
}

// A Shutdown that returns while Setup is still running keeps the server from
// listening afterwards, whichever way it was started.
func TestShutdownDuringSetupPreventsStart(t *testing.T) {
	for name, start := range map[string]func(*Server) error{
		"ListenAndServe": (*Server).ListenAndServe,
		"StartAsync":     (*Server).StartAsync,
	} {
		t.Run(name, func(t *testing.T) {
			inSetup, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			// Setup logs each service it registers: the first line holds it.
			core, _ := observer.New(zapcore.InfoLevel)
			logger := zap.New(core, zap.Hooks(func(zapcore.Entry) error {
				once.Do(func() {
					close(inSetup)
					<-release
				})
				return nil
			}))
			s := newLifecycleServer(logger)
			started := make(chan error, 1)
			go func() { started <- start(s) }()
			waitClosed(t, inSetup)
			if err := s.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown = %v", err)
			}
			close(release)
			select {
			case err := <-started:
				if !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("start after Shutdown = %v, want %v", err, http.ErrServerClosed)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the server serves after Shutdown returned")
			}
			requireNotListening(t, "after Shutdown")
		})
	}
}

// Wherever Shutdown falls around the listen, the address is free once it
// returns and stays free once the start returns. Setup is done beforehand: it
// takes far longer than the listen, which Shutdown would then always precede.
func TestShutdownRacingStart(t *testing.T) {
	listened := 0
	for i := range 200 {
		s := newLifecycleServer(zap.NewNop())
		s.Setup()
		started := make(chan error, 1)
		go func() { started <- s.Start() }()
		time.Sleep(time.Duration(i%20) * 10 * time.Microsecond)
		if err := s.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown = %v", err)
		}
		requireNotListening(t, "when Shutdown returned")
		if err := <-started; !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Start = %v, want %v", err, http.ErrServerClosed)
		}
		requireNotListening(t, "when the start returned")
		if s.listener != nil {
			listened++
		}
	}
	t.Logf("Shutdown came after the listen in %d of 200 starts", listened)
}

// StartAsync returns nil only once the server accepts connections.
func TestStartAsyncListensBeforeItReturns(t *testing.T) {
	s := newLifecycleServer(zap.NewNop())
	if err := s.StartAsync(); err != nil {
		t.Fatalf("StartAsync = %v", err)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Get("http://" + lifecycleAddr + "/health")
	if err != nil {
		t.Fatalf("health check right after StartAsync: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("health check = %d", resp.StatusCode)
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	requireNotListening(t, "after Shutdown")
}

// An address that cannot be listened on fails the start, and the retries
// Setup wired do not outlive it.
func TestStartAsyncReportsListenFailure(t *testing.T) {
	ln, err := net.Listen("tcp", lifecycleAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	s := newLifecycleServer(zap.NewNop())
	if err := s.StartAsync(); !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("StartAsync on an address in use = %v, want %v", err, syscall.EADDRINUSE)
	}
	s.replayer.mu.Lock()
	defer s.replayer.mu.Unlock()
	if !s.replayer.stopped {
		t.Error("the replayer still runs after a failed start")
	}
}

// A server that stops serving without a Shutdown says so.
func TestStartAsyncLogsServeFailure(t *testing.T) {
	core, logs := observer.New(zapcore.ErrorLevel)
	s := newLifecycleServer(zap.New(core))
	if err := s.StartAsync(); err != nil {
		t.Fatalf("StartAsync = %v", err)
	}
	_ = s.listener.Close()
	deadline := time.Now().Add(10 * time.Second)
	for logs.Len() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if logs.FilterMessageSnippet("stopped serving").Len() != 1 {
		t.Errorf("error lines = %v, want one about the server", logs.All())
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
}

// A listener that Serve has not taken over yet is closed by Shutdown too.
func TestShutdownClosesListenerBeforeServe(t *testing.T) {
	s := newLifecycleServer(zap.NewNop())
	srv, ln, err := s.listen()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	requireNotListening(t, "after Shutdown")
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("Serve after Shutdown = %v, want %v", err, http.ErrServerClosed)
	}
}
