package cli

import (
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/urfave/cli/v2"
)

// In a flush request 0 means every BD or table, so a typed 0 is refused
// instead of widening the flush from one ID to all of them.
func TestFlushRefusesScopeZero(t *testing.T) {
	rpcs := map[string]fakeRPC{
		"fdb flush":        &rpc[v1.FdbFlushRequest, v1.FdbFlushResponse]{procedure: vinberov1connect.FdbServiceFdbFlushProcedure},
		"bd-peer flush":    &rpc[v1.BdPeerFlushRequest, v1.BdPeerFlushResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerFlushProcedure},
		"vlan-table flush": &rpc[v1.VlanTableFlushRequest, v1.VlanTableFlushResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableFlushProcedure},
	}
	// Every flush with a numeric scope anywhere in the command tree is covered,
	// nested subcommands added later included.
	var walk func(cmds []*cli.Command, parent []string)
	walk = func(cmds []*cli.Command, parent []string) {
		for _, cmd := range cmds {
			path := append(slices.Clone(parent), cmd.Name)
			if cmd.Name == "flush" {
				key := strings.Join(path, " ")
				for _, f := range cmd.Flags {
					scope, ok := f.(*cli.UintFlag)
					if !ok {
						continue
					}
					r := rpcs[key]
					if r == nil {
						t.Errorf("%s --%s has no case here", key, scope.Name)
						continue
					}
					args := append(slices.Clone(path), "--yes", "--"+scope.Name, "0")
					checkRejected(t, r, []rejectCase{{name: key,
						args:    args,
						wantErr: "--" + scope.Name + " 0 does not select ID 0"}})
					delete(rpcs, key)
				}
			}
			walk(cmd.Subcommands, path)
		}
	}
	walk(NewApp().Commands, nil)
	for name := range rpcs {
		t.Errorf("%s has no numeric scope flag", name)
	}
}
