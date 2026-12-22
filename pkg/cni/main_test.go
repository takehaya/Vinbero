package cni

import (
	"os"
	"testing"
)

// The tests bound how long commands take. A busy disk made one fsync take
// longer than what they measure, so records are not synced in them.
func TestMain(m *testing.M) {
	syncFile = func(*os.File) error { return nil }
	os.Exit(m.Run())
}
