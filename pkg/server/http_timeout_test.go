package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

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

// A connection whose client stops sending is closed, wherever it stops.
func TestStalledConnectionsAreClosed(t *testing.T) {
	for name, sent := range map[string]string{
		"nothing sent":                "",
		"HTTP/1.1 headers unfinished": "POST /read HTTP/1.1\r\nHost: x\r\n",
		"HTTP/1.1 body unfinished":    "POST /read HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
		"HTTP/1.1 idle":               "GET /read HTTP/1.1\r\nHost: x\r\n\r\n",
		"HTTP/2 preface unfinished":   preface[:10],
		"HTTP/2 idle":                 preface,
		// HEADERS of a POST on stream 1 without END_STREAM, and no DATA.
		"HTTP/2 body unfinished": preface + "\x00\x00\x06\x01\x04\x00\x00\x00\x01\x83\x86\x84\x41\x01x",
		// HEADERS on stream 1 without END_HEADERS.
		"HTTP/2 headers unfinished": preface + "\x00\x00\x01\x01\x00\x00\x00\x00\x01\x82",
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
			if _, err := io.WriteString(conn, sent); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
				t.Error("the server still holds the connection")
			}
			if took := time.Since(start); took < 150*time.Millisecond {
				t.Errorf("closed after %v, before any timeout", took)
			}
		})
	}
}

// A connection that was silent for longer than headers may take is closed, and
// does not answer a late request with a canceled context.
func TestLateFirstRequestIsNotCanceled(t *testing.T) {
	addr := startShortTimeouts(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "context: %v", r.Context().Err())
	}))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	time.Sleep(300 * time.Millisecond)
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if answer, _ := io.ReadAll(conn); strings.Contains(string(answer), context.Canceled.Error()) {
		t.Errorf("answer to a late request: %s", answer)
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
