package server

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
	"go.uber.org/zap"
)

// A daemon that runs without the plugin store it was configured with
// refuses every control-plane plugin RPC with the reason, which names the
// path, rather than registering plugins that would not outlive a restart.
func TestCplaneRPCsNameTheStoreThatCouldNotBeCreated(t *testing.T) {
	f := &fakeCplane{}
	s := &PluginServer{cplane: f, logger: zap.NewNop()}
	path := "/var/lib/vinbero/cplane-plugins"
	s.SetCplaneStoreUnavailable(fmt.Errorf("%w: %q: read-only file system", cplane.ErrStoreNotCreated, path))

	ctx := context.Background()
	calls := map[string]func() error{
		"register": func() error {
			_, err := s.CplanePluginRegister(ctx, connect.NewRequest(&v1.CplanePluginRegisterRequest{Name: "p", Backend: "native", NativeId: "mup-composition", NativeVersion: "1"}))
			return err
		},
		"unregister": func() error {
			_, err := s.CplanePluginUnregister(ctx, connect.NewRequest(&v1.CplanePluginUnregisterRequest{Name: "p"}))
			return err
		},
		"list": func() error {
			_, err := s.CplanePluginList(ctx, connect.NewRequest(&v1.CplanePluginListRequest{}))
			return err
		},
		"stats": func() error {
			_, err := s.CplanePluginStats(ctx, connect.NewRequest(&v1.CplanePluginStatsRequest{}))
			return err
		},
		"forget": func() error {
			_, err := s.CplanePluginForget(ctx, connect.NewRequest(&v1.CplanePluginForgetRequest{Name: "p"}))
			return err
		},
	}
	check := func(manager string) {
		for name, call := range calls {
			err := call()
			if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), path) {
				t.Errorf("%s, %s: %v, want FailedPrecondition naming %s", manager, name, err, path)
			}
		}
	}
	check("with a manager")
	// Without BGP there is no manager; the reason is still the store's.
	s.cplane = nil
	check("without a manager")
}
