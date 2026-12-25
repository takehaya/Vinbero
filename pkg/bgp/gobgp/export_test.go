package gobgp

import "testing"

// Hooks for the tests in package gobgp_test.

// FreePort returns a TCP port that nothing listens on now, for a test speaker
// to listen on. Tests never use fixed ports: two runs of a package on one
// host, or two packages that go test runs at the same time, would take each
// other's.
func FreePort(t *testing.T) int32 { return freePort(t) }
