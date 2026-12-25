package apply

import (
	"net"
	"sync"
	"testing"
)

// freePort returns a TCP port that nothing listens on now, for a test speaker
// to listen on, and that no earlier call in this test binary returned. Tests
// never use fixed ports: two runs of a package on one host, or two packages
// that go test runs at the same time, would take each other's. The port is
// probed on the wildcard address, where GoBGP listens.
func freePort(t *testing.T) int32 {
	t.Helper()
	freePortsMu.Lock()
	defer freePortsMu.Unlock()
	for {
		l, err := net.Listen("tcp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := int32(l.Addr().(*net.TCPAddr).Port)
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		if !freePortsGiven[port] {
			freePortsGiven[port] = true
			return port
		}
	}
}

var (
	freePortsMu    sync.Mutex
	freePortsGiven = map[int32]bool{}
)

// FreePort is freePort for the tests in package apply_test.
func FreePort(t *testing.T) int32 { return freePort(t) }
