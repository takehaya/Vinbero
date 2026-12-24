package routes_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

func limitsInput(maxPaths uint32) cplane.InputConfig {
	return cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec, MaxPaths: maxPaths,
		Contexts: []cplane.InputContext{{Name: "tenant", Families: []string{"vpnv4"}}}}
}

// Unset limits follow the host's input max_paths, with the byte budget scaled
// to the same size and never below its default. The work budget stays at its
// default: it is sized to the host's call timeout, not to the View.
func TestLimitsFollowTheHostsMaxPaths(t *testing.T) {
	for _, tc := range []struct {
		host        uint32
		given       routes.Limits
		paths, size int
		work        int
	}{
		{0, routes.Limits{}, routes.DefaultMaxPaths, routes.DefaultMaxBytes, resolve.DefaultMaxWork},
		{1024, routes.Limits{}, 1024, routes.DefaultMaxBytes, resolve.DefaultMaxWork},
		{4096, routes.Limits{}, 4096, routes.DefaultMaxBytes, resolve.DefaultMaxWork},
		{65536, routes.Limits{}, 65536, 65536 * routes.BytesPerPath, resolve.DefaultMaxWork},
		// A plugin that states its limits keeps them.
		{65536, routes.Limits{MaxPaths: 10, MaxBytes: 4096}, 10, 4096, resolve.DefaultMaxWork},
	} {
		v, err := routes.NewView(limitsInput(tc.host), tc.given)
		if err != nil {
			t.Fatal(err)
		}
		if got := v.Limits(); got.MaxPaths != tc.paths || got.MaxBytes != tc.size {
			t.Errorf("host %d, given %+v: limits %+v, want %d paths and %d bytes", tc.host, tc.given, got, tc.paths, tc.size)
		}
		e, err := resolve.NewEngine(v, resolve.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Limits().MaxWork; got != tc.work {
			t.Errorf("host %d, given %+v: work %d, want %d", tc.host, tc.given, got, tc.work)
		}
	}
}
