package cli

import (
	"errors"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// Every plugin command surfaces a failing RPC as a non-zero exit.
func TestPluginCommandsFailWhenTheServerDoes(t *testing.T) {
	err := errors.New("plugin service unavailable")
	elf := writeTemp(t, "plugin.o", "\x7fELF plugin bytes")
	rpcs := []fakeRPC{
		&rpc[v1.PluginRegisterRequest, v1.PluginRegisterResponse]{procedure: vinberov1connect.PluginServicePluginRegisterProcedure, err: err},
		&rpc[v1.PluginUnregisterRequest, v1.PluginUnregisterResponse]{procedure: vinberov1connect.PluginServicePluginUnregisterProcedure, err: err},
		&rpc[v1.PluginListRequest, v1.PluginListResponse]{procedure: vinberov1connect.PluginServicePluginListProcedure, err: err},
		&rpc[v1.PluginAuxAllocRequest, v1.PluginAuxAllocResponse]{procedure: vinberov1connect.PluginServicePluginAuxAllocProcedure, err: err},
		&rpc[v1.PluginAuxUpdateRequest, v1.PluginAuxUpdateResponse]{procedure: vinberov1connect.PluginServicePluginAuxUpdateProcedure, err: err},
		&rpc[v1.PluginAuxGetRequest, v1.PluginAuxGetResponse]{procedure: vinberov1connect.PluginServicePluginAuxGetProcedure, err: err},
		&rpc[v1.PluginAuxFreeRequest, v1.PluginAuxFreeResponse]{procedure: vinberov1connect.PluginServicePluginAuxFreeProcedure, err: err},
		&rpc[v1.PluginAuxPurgeRequest, v1.PluginAuxPurgeResponse]{procedure: vinberov1connect.PluginServicePluginAuxPurgeProcedure, err: err},
		&rpc[v1.PluginAuxListRequest, v1.PluginAuxListResponse]{procedure: vinberov1connect.PluginServicePluginAuxListProcedure, err: err},
	}
	owner := []string{"plugin", "aux"}
	aux := func(op string, args ...string) []string {
		return append(append(append([]string{}, owner...), op, "--map-type", "endpoint", "--slot", "32"), args...)
	}
	run := vinberoCLI(t, rpcs...)
	for _, args := range [][]string{
		{"plugin", "register", "--type", "endpoint", "--index", "32", "--prog", elf, "--program", "p"},
		{"plugin", "unregister", "--type", "endpoint", "--index", "32"},
		{"plugin", "list"},
		aux("alloc", "--json", "{}"),
		aux("update", "--index", "7", "--json", "{}"),
		aux("get", "--index", "7"),
		aux("free", "--index", "7"),
		aux("purge"),
		aux("list"),
	} {
		if _, _, err := run(args...); err == nil {
			t.Errorf("%v exited 0 after the RPC failed", args)
		}
	}
}

// A slot or index wider than the request field is refused before the RPC.
func TestPluginRejectsOutOfRangeSlotAndIndex(t *testing.T) {
	auxAlloc := &rpc[v1.PluginAuxAllocRequest, v1.PluginAuxAllocResponse]{procedure: vinberov1connect.PluginServicePluginAuxAllocProcedure}
	auxUpdate := &rpc[v1.PluginAuxUpdateRequest, v1.PluginAuxUpdateResponse]{procedure: vinberov1connect.PluginServicePluginAuxUpdateProcedure}
	auxGet := &rpc[v1.PluginAuxGetRequest, v1.PluginAuxGetResponse]{procedure: vinberov1connect.PluginServicePluginAuxGetProcedure}
	auxFree := &rpc[v1.PluginAuxFreeRequest, v1.PluginAuxFreeResponse]{procedure: vinberov1connect.PluginServicePluginAuxFreeProcedure}
	auxPurge := &rpc[v1.PluginAuxPurgeRequest, v1.PluginAuxPurgeResponse]{procedure: vinberov1connect.PluginServicePluginAuxPurgeProcedure}
	auxList := &rpc[v1.PluginAuxListRequest, v1.PluginAuxListResponse]{procedure: vinberov1connect.PluginServicePluginAuxListProcedure}
	const wide = "4294967296"
	owner := []string{"plugin", "aux"}
	checkRejected(t, auxAlloc, []rejectCase{
		{name: "alloc slot", args: []string{"plugin", "aux", "alloc", "--map-type", "endpoint", "--slot", wide, "--json", "{}"}, wantErr: "--slot"},
	})
	checkRejected(t, auxUpdate, []rejectCase{
		{name: "update index", args: append(owner, "update", "--map-type", "endpoint", "--slot", "32", "--index", wide, "--json", "{}"), wantErr: "--index"},
		{name: "update slot", args: []string{"plugin", "aux", "update", "--map-type", "endpoint", "--slot", wide, "--index", "7", "--json", "{}"}, wantErr: "--slot"},
	})
	checkRejected(t, auxGet, []rejectCase{
		{name: "get index", args: append(owner, "get", "--map-type", "endpoint", "--slot", "32", "--index", wide), wantErr: "--index"},
		{name: "get slot", args: []string{"plugin", "aux", "get", "--map-type", "endpoint", "--slot", wide, "--index", "7"}, wantErr: "--slot"},
	})
	checkRejected(t, auxFree, []rejectCase{
		{name: "free index", args: append(owner, "free", "--map-type", "endpoint", "--slot", "32", "--index", wide), wantErr: "--index"},
		{name: "free slot", args: []string{"plugin", "aux", "free", "--map-type", "endpoint", "--slot", wide, "--index", "7"}, wantErr: "--slot"},
	})
	checkRejected(t, auxPurge, []rejectCase{
		{name: "purge slot", args: []string{"plugin", "aux", "purge", "--map-type", "endpoint", "--slot", wide}, wantErr: "--slot"},
	})
	checkRejected(t, auxList, []rejectCase{
		{name: "list slot", args: []string{"plugin", "aux", "list", "--slot", wide}, wantErr: "--slot"},
	})
}
