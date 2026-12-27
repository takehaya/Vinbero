package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"testing"
	"time"
)

// The timeouts are the ones the docs give, and there is no global limit on the handler or
// a client that reads its answer slowly.
func TestHTTPServerTimeouts(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NotFoundHandler())
	if srv.ReadHeaderTimeout != 10*time.Second || srv.ReadTimeout != 5*time.Minute || srv.IdleTimeout != 2*time.Minute || srv.WriteTimeout != 0 {
		t.Errorf("header %v, read %v, idle %v, write %v; want 10s, 5m, 2m, none",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout, srv.WriteTimeout)
	}
}

// startShortTimeouts serves h with the timeouts of newHTTPServer, which must
// all be set, scaled down to tenths of a second.
func startShortTimeouts(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer(ln.Addr().String(), h)
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout = %v, which bounds how long a handler runs", srv.WriteTimeout)
	}
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("timeouts = %v, %v, %v, want all set", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.IdleTimeout)
	}
	srv.ReadHeaderTimeout /= 50 // 200ms
	srv.ReadTimeout /= 600      // 500ms
	srv.IdleTimeout /= 400      // 300ms
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// preface opens an HTTP/2 connection, with an empty SETTINGS frame.
const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00"

// An HTTP/2 connection may wait for its first request as long as any idle
// connection, not only as long as headers may take.
func TestHTTP2MayWaitBeforeFirstRequest(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newHTTPServer(ln.Addr().String(), http.NotFoundHandler())
	srv.ReadHeaderTimeout = 200 * time.Millisecond
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := io.WriteString(conn, preface); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	// HEADERS of a whole GET request on stream 1.
	if _, err := io.WriteString(conn, "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01x"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	for {
		var head [9]byte // length (3), type, flags, stream
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			t.Fatalf("no answer to the first request: %v", err)
		}
		if head[3] == 1 { // HEADERS
			return
		}
		length := int64(head[0])<<16 | int64(head[1])<<8 | int64(head[2])
		if _, err := io.CopyN(io.Discard, conn, length); err != nil {
			t.Fatal(err)
		}
	}
}

// A connection whose client stops sending is closed, wherever it stops, and
// not before the timeout that applies there: headers 200ms, a request 500ms,
// an idle connection 300ms.
func TestStalledConnectionsAreClosed(t *testing.T) {
	const header, request, idle = 150 * time.Millisecond, 450 * time.Millisecond, 250 * time.Millisecond
	for name, tc := range map[string]struct {
		sent string
		min  time.Duration
	}{
		"nothing sent":                {"", header},
		"HTTP/1.1 headers unfinished": {"POST /read HTTP/1.1\r\nHost: x\r\n", header},
		"HTTP/1.1 body unfinished":    {"POST /read HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc", request},
		"HTTP/1.1 idle":               {"GET /read HTTP/1.1\r\nHost: x\r\n\r\n", idle},
		"HTTP/2 preface unfinished":   {preface[:10], header},
		"HTTP/2 idle":                 {preface, idle},
		// HEADERS of a POST on stream 1 without END_STREAM, and no DATA: the
		// request fails, and the connection is idle after it.
		"HTTP/2 body unfinished": {preface + "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x86\x84\x41\x01x", request + idle + 50*time.Millisecond},
		// HEADERS on stream 1 without END_HEADERS.
		"HTTP/2 headers unfinished": {preface + "\x00\x00\x01\x01\x00\x00\x00\x00\x01\x82", idle},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr := startShortTimeouts(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
			}))
			start := time.Now()
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			if _, err := io.WriteString(conn, tc.sent); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("the server still holds the connection")
			}
			if took := time.Since(start); took < tc.min {
				t.Errorf("closed after %v, before its timeout", took)
			}
		})
	}
}

// A connection that was silent for longer than headers may take is closed: a
// late request gets no answer, not one with a canceled context.
func TestLateFirstRequestGetsNoAnswer(t *testing.T) {
	addr := startShortTimeouts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "context: %v", r.Context().Err())
	}))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Well past the 200ms, which count from when the server accepts.
	time.Sleep(time.Second)
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	answer, err := io.ReadAll(conn)
	if len(answer) != 0 {
		t.Errorf("answer to a late request: %s, want none", answer)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Error("the server still holds the connection")
	}
}

// The timeouts bound how long a request takes to arrive, not the handler: one
// that runs past all of them keeps its context, and the client its answer.
func TestTimeoutsLeaveRunningHandlersAlone(t *testing.T) {
	for name, set := range map[string]func(*http.Protocols){
		"HTTP/1.1": func(p *http.Protocols) { p.SetHTTP1(true) },
		"HTTP/2":   func(p *http.Protocols) { p.SetUnencryptedHTTP2(true) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr := startShortTimeouts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
				case <-time.After(1500 * time.Millisecond):
					_, _ = io.WriteString(w, "done")
				}
			}))
			protocols := new(http.Protocols)
			set(protocols)
			client := &http.Client{Transport: &http.Transport{Protocols: protocols}, Timeout: 30 * time.Second}
			resp, err := client.Post("http://"+addr+"/", "application/proto", strings.NewReader("request"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if body, err := io.ReadAll(resp.Body); string(body) != "done" || err != nil {
				t.Errorf("answer = %q, %v, want %q", body, err, "done")
			}
		})
	}
}

// closeRecorder is a connection that only records whether it was closed.
type closeRecorder struct {
	net.Conn
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// A timer that fires as the connection leaves the new state, too late for
// the hook to stop it, does not close the connection; one that fires while
// the connection is still new does.
func TestSilentTimerFiringLateLeavesConnectionOpen(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after []http.ConnState
		want  bool
	}{
		{"still new", nil, true},
		{"headers read", []http.ConnState{http.StateActive}, false},
		{"HTTP/2 idle", []http.ConnState{http.StateIdle}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fire func()
			hook := closeSilentConns(&http.Server{ReadHeaderTimeout: time.Second}, func(_ time.Duration, f func()) *time.Timer {
				fire = f
				timer := time.NewTimer(time.Hour)
				t.Cleanup(func() { timer.Stop() })
				return timer
			})
			c := &closeRecorder{}
			hook(c, http.StateNew)
			for _, state := range tc.after {
				hook(c, state)
			}
			fire()
			if c.closed != tc.want {
				t.Errorf("closed = %v, want %v", c.closed, tc.want)
			}
		})
	}
}

// On HTTP/2 a request whose body stops arriving fails alone: the next one
// runs on the same connection.
func TestHTTP2BodyTimeoutKeepsConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	srv := newHTTPServer(addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		_, _ = fmt.Fprintf(w, "%v", err)
	}))
	srv.ReadTimeout = 500 * time.Millisecond // the idle timeout stays as it is
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	client := &http.Client{Transport: &http.Transport{Protocols: protocols}, Timeout: 10 * time.Second}
	t.Cleanup(client.CloseIdleConnections)

	post := func(body io.Reader) (string, bool) {
		t.Helper()
		reused := false
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodPost, "http://"+addr+"/", body)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		answer, _ := io.ReadAll(resp.Body)
		return string(answer), reused
	}

	stalled, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	go func() { _, _ = io.WriteString(w, "abc") }() // and then nothing
	if answer, _ := post(stalled); !strings.Contains(answer, os.ErrDeadlineExceeded.Error()) {
		t.Fatalf("answer to the stalled request = %q, want %q", answer, os.ErrDeadlineExceeded)
	}
	if answer, reused := post(strings.NewReader("request")); answer != "<nil>" || !reused {
		t.Errorf("next request: answer %q, same connection %v; want %q on the same connection", answer, reused, "<nil>")
	}
}
