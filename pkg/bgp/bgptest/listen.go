// Package bgptest starts listeners for tests that run GoBGP on loopback.
package bgptest

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// ErrEarlyListener reports that a probe connected before the speaker
// should have opened its listener. Require a refusal on a fresh port.
var ErrEarlyListener = errors.New("connection succeeded before the neighbors were added")

func probe(t *testing.T) (net.Listener, int32) {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	return l, int32(l.Addr().(*net.TCPAddr).Port)
}

// BusyPort holds a port through test cleanup to force a bind conflict.
func BusyPort(t *testing.T) int32 {
	t.Helper()
	l, port := probe(t)
	t.Cleanup(func() { _ = l.Close() })
	return port
}

// Candidate probes the wildcard address GoBGP binds. GoBGP takes a
// number and interprets zero as its default port. Closing the probe
// leaves a window for another listener, so bind through Listen.
func Candidate(t *testing.T) int32 {
	t.Helper()
	l, port := probe(t)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// Listen returns the bound port. Try first before probing if nonzero.
// If a peer already knows the port, run must include its setup and
// clean up the failed attempt before returning.
func Listen(t *testing.T, first int32, run func(int32) error) int32 {
	t.Helper()
	const attempts = 10
	for i := range attempts {
		port := first
		if port == 0 || i > 0 {
			port = Candidate(t)
		}
		err := run(port)
		if err == nil {
			return port
		}
		retry := errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, ErrEarlyListener)
		if !retry || i == attempts-1 {
			t.Fatalf("BGP listen attempt %d on port %d: %v", i+1, port, err)
		}
		t.Logf("retrying BGP on another port: %v", err)
	}
	return 0
}

// Start starts a session and returns the port its peers should dial.
// On a failed bind Session.Start tears down the server it created.
func Start(t *testing.T, ctx context.Context, s bgp.Session, asn uint32, routerID string) int32 {
	t.Helper()
	return Listen(t, 0, func(port int32) error {
		return s.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: routerID, ListenPort: port})
	})
}
