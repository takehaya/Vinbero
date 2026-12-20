package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/urfave/cli/v2"
)

// In a flush request 0 means every BD or table, so a typed 0 is refused
// instead of widening the flush from one ID to all of them.
func TestFlushRefusesScopeZero(t *testing.T) {
	rpcs := map[string]fakeRPC{
		"fdb":        &rpc[v1.FdbFlushRequest, v1.FdbFlushResponse]{procedure: vinberov1connect.FdbServiceFdbFlushProcedure},
		"bd-peer":    &rpc[v1.BdPeerFlushRequest, v1.BdPeerFlushResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerFlushProcedure},
		"vlan-table": &rpc[v1.VlanTableFlushRequest, v1.VlanTableFlushResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableFlushProcedure},
	}
	// Every flush with a numeric scope is covered, one added later included.
	for _, resource := range NewApp().Commands {
		for _, sub := range resource.Subcommands {
			if sub.Name != "flush" {
				continue
			}
			for _, f := range sub.Flags {
				scope, ok := f.(*cli.UintFlag)
				if !ok {
					continue
				}
				r := rpcs[resource.Name]
				if r == nil {
					t.Errorf("%s flush --%s has no case here", resource.Name, scope.Name)
					continue
				}
				checkRejected(t, r, []rejectCase{{name: resource.Name,
					args:    []string{resource.Name, "flush", "--yes", "--" + scope.Name, "0"},
					wantErr: "--" + scope.Name + " 0 does not select ID 0"}})
				delete(rpcs, resource.Name)
			}
		}
	}
	for name := range rpcs {
		t.Errorf("%s flush has no numeric scope flag", name)
	}
}
