package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// lifecycleAddr is an address only this process listens on: the tests tell a
// server that still listens by failing to bind it, and other checkouts may run
// them at the same time.
var lifecycleAddr = func() string {
	pid := os.Getpid()
	return fmt.Sprintf("127.%d.%d.%d:18475", 64+pid>>16&63, pid>>8&255, pid&255)
}()

func newLifecycleServer(logger *zap.Logger) *Server {
	cfg := &config.Config{}
	cfg.InternalConfig.Server.BindAddress = lifecycleAddr
	replay := func([]bgp.Family) error { return nil }
	return NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, replay, logger)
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

// openedListener is the listener s opened, if any. One that changes after
// Shutdown returned means that the server listened again, if only briefly.
func openedListener(s *Server) net.Listener {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	return s.listener
}

// A Shutdown that returns while Setup is still running leaves nothing
// listening, and nothing listens once the start returns.
func TestShutdownDuringSetup(t *testing.T) {
	for name, tc := range map[string]struct {
		start func(*Server) error
		want  error
	}{
		"ListenAndServe":  {(*Server).ListenAndServe, http.ErrServerClosed},
		"StartAsync":      {(*Server).StartAsync, nil},
		"Setup and Start": {func(s *Server) error { s.Setup(); return s.Start() }, http.ErrServerClosed},
	} {
		t.Run(name, func(t *testing.T) {
			inSetup, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			// Setup logs each service it registers: the first such line
			// holds it.
			core, _ := observer.New(zapcore.InfoLevel)
			logger := zap.New(core, zap.Hooks(func(e zapcore.Entry) error {
				if strings.HasPrefix(e.Message, "Registered ") {
					once.Do(func() {
						close(inSetup)
						<-release
					})
				}
				return nil
			}))
			s := newLifecycleServer(logger)
			started := make(chan error, 1)
			go func() { started <- tc.start(s) }()
			waitClosed(t, inSetup)
			if err := s.Shutdown(t.Context()); err != nil {
				t.Fatalf("Shutdown = %v", err)
			}
			requireNotListening(t, "when Shutdown returned")
			opened := openedListener(s)
			close(release)
			select {
			case err := <-started:
				if !errors.Is(err, tc.want) {
					t.Errorf("start = %v, want %v", err, tc.want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the server serves after Shutdown returned")
			}
			requireNotListening(t, "when the start returned")
			if openedListener(s) != opened {
				t.Error("the server listened after Shutdown returned")
			}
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
		opened := openedListener(s)
		if err := <-started; !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("Start = %v, want %v", err, http.ErrServerClosed)
		}
		requireNotListening(t, "when the start returned")
		if openedListener(s) != opened {
			t.Fatal("the server listened after Shutdown returned")
		}
		if opened != nil {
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

// An address that cannot be listened on fails the start before Setup wires
// anything, so no retry of a failed write runs against what the caller closes.
func TestStartAsyncReportsListenFailure(t *testing.T) {
	ln, err := net.Listen("tcp", lifecycleAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	core, logs := observer.New(zapcore.InfoLevel)
	s := newLifecycleServer(zap.New(core))
	if err := s.StartAsync(); !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("StartAsync on an address in use = %v, want %v", err, syscall.EADDRINUSE)
	}
	if n := logs.FilterMessageSnippet("Registered ").Len(); n != 0 {
		t.Errorf("a start that cannot listen registered %d services, want Setup not run", n)
	}
}

// A second start is refused: Shutdown would close only the last listener.
func TestSecondStartIsRefused(t *testing.T) {
	s := newLifecycleServer(zap.NewNop())
	s.cfg.InternalConfig.Server.BindAddress = "127.0.0.1:0"
	if err := s.StartAsync(); err != nil {
		t.Fatalf("StartAsync = %v", err)
	}
	if _, ln, err := s.listen(); err == nil {
		_ = ln.Close()
		t.Error("a second start listens too")
	}
	if err := s.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown = %v", err)
	}
	if err := s.StartAsync(); !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("StartAsync after Shutdown = %v, want %v", err, http.ErrServerClosed)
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

// A Shutdown whose deadline passes still closes the listener, and closes the
// connections: no further call arrives on them.
func TestShutdownDeadlineClosesConnections(t *testing.T) {
	t.Run("Shutdown", func(t *testing.T) { checkShutdownDeadline(t, false) })
	t.Run("ShutdownAndWait", func(t *testing.T) { checkShutdownDeadline(t, true) })
}

func checkShutdownDeadline(t *testing.T, wait bool) {
	s := newLifecycleServer(zap.NewNop())
	inHandler, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	s.Mux().HandleFunc("/block", func(http.ResponseWriter, *http.Request) {
		close(inHandler)
		<-release
	})
	if err := s.StartAsync(); err != nil {
		t.Fatalf("StartAsync = %v", err)
	}
	conn, err := net.Dial("tcp", lifecycleAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("GET /block HTTP/1.1\r\nHost: vinbero\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	waitClosed(t, inHandler)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	stop := s.Shutdown
	if wait {
		stop = s.ShutdownAndWait
	}
	done := make(chan error, 1)
	go func() { done <- stop(ctx) }()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read on a connection left open at the deadline = %v, want it closed", err)
	}
	requireNotListening(t, "after the deadline")
	if wait {
		select {
		case err := <-done:
			t.Fatalf("ShutdownAndWait returned %v while a handler was still running", err)
		case <-time.After(50 * time.Millisecond):
		}
		unblock()
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("shutdown error = %v, want %v", err, context.DeadlineExceeded)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not return")
	}
}

// Dispatch directly through the listener's handler so closing the listener
// cannot by itself keep a late request out or wait for the running one.
func TestShutdownDrainsHandlersBeforeTeardown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newLifecycleServer(zap.NewNop())
		started, release := make(chan struct{}), make(chan struct{})
		s.Mux().HandleFunc("/block", func(http.ResponseWriter, *http.Request) {
			close(started)
			<-release
		})
		s.Mux().HandleFunc("/late", func(http.ResponseWriter, *http.Request) {
			t.Error("a late request reached the mux")
		})
		srv, _, err := s.openListener()
		if err != nil {
			t.Fatal(err)
		}
		go srv.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/block", nil))
		<-started
		done := make(chan error, 1)
		go func() { done <- s.ShutdownAndWait(t.Context()) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Error("teardown could start with a handler still running")
		}
		w := httptest.NewRecorder()
		srv.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/late", nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("late dispatch returned %d, want 503", w.Code)
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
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

type blockingCloseListener struct {
	net.Listener
	closing, release chan struct{}
}

func (l *blockingCloseListener) Close() error {
	close(l.closing)
	<-l.release
	return nil
}

// Shutdown and Serve may both close the listener: whichever is second waits
// for the first to have closed the socket.
func TestOnceCloseListenerWaitsForTheFirstClose(t *testing.T) {
	inner := &blockingCloseListener{closing: make(chan struct{}), release: make(chan struct{})}
	l := &onceCloseListener{Listener: inner}
	first, second := make(chan struct{}), make(chan struct{})
	go func() { defer close(first); _ = l.Close() }()
	waitClosed(t, inner.closing)
	go func() { defer close(second); _ = l.Close() }()
	select {
	case <-second:
		t.Error("the second Close returned while the first was closing")
	case <-time.After(50 * time.Millisecond):
	}
	close(inner.release)
	waitClosed(t, first)
	waitClosed(t, second)
}
