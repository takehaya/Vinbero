package apply

import (
	"net"
	"testing"
)

// freePort returns a TCP port that nothing listens on now, for a test speaker
// to listen on. Tests never use fixed ports: two runs of a package on one
// host, or two packages that go test runs at the same time, would take each
// other's.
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

// FreePort is freePort for the tests in package apply_test.
func FreePort(t *testing.T) int32 { return freePort(t) }
