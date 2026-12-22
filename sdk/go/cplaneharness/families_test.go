package cplaneharness_test

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplaneharness"
)

// fatalRecorder keeps the message New fails the test with.
type fatalRecorder struct {
	testing.TB
	fatal string
}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// startFailure starts a small plugin for families and returns what New failed
// with, or "" when the plugin started.
func startFailure(t *testing.T, families ...string) string {
	t.Helper()
	module, err := os.ReadFile("../../../pkg/cplane/wasm/testdata/clock.wasm")
	if err != nil {
		t.Fatal(err)
	}
	rec := &fatalRecorder{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		cplaneharness.New(rec, module, cplaneharness.Options{Families: families})
	}()
	<-done
	return rec.fatal
}

// A plugin that subscribes to a family the daemon never delivers must not pass
// here and be refused in production. An opaque family exists only in the
// daemon's configuration, so its name is taken as written.
func TestHarnessRefusesUndeliveredFamily(t *testing.T) {
	if got := startFailure(t, "vpnv4", "ipv4_unicast"); !strings.Contains(got, `"ipv4_unicast" is not delivered`) {
		t.Errorf("ipv4_unicast: failure = %q", got)
	}
	for _, f := range []string{"vpnv4", "slice_session_v4"} {
		if got := startFailure(t, f); got != "" {
			t.Errorf("%s: failure = %q", f, got)
		}
	}
}
