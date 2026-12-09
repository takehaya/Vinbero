package cli

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestVlanTableCommands(t *testing.T) {
	create := &rpc[v1.VlanTableCreateRequest, v1.VlanTableCreateResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableCreateProcedure}
	del := &rpc[v1.VlanTableDeleteRequest, v1.VlanTableDeleteResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableDeleteProcedure}
	flush := &rpc[v1.VlanTableFlushRequest, v1.VlanTableFlushResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableFlushProcedure}
	list := &rpc[v1.VlanTableListRequest, v1.VlanTableListResponse]{procedure: vinberov1connect.VlanTableServiceVlanTableListProcedure}
	rpcs := []fakeRPC{create, del, flush, list}
	checkRequests(t, rpcs, []requestCase{
		{name: "create", rpc: create, args: []string{"vt", "create", "--table-id", "5", "--vlan-id", "100", "--interface", "eth1"},
			want: &v1.VlanTableCreateRequest{Entries: []*v1.VlanTableEntry{{TableId: 5, VlanId: 100, InterfaceName: "eth1"}}}},
		{name: "delete", rpc: del, args: []string{"vlan-table", "delete", "--table-id", "5", "--vlan-id", "100"},
			want: &v1.VlanTableDeleteRequest{Entries: []*v1.VlanTableEntry{{TableId: 5, VlanId: 100}}}},
		// Without --table-id, flush and list cover every table (table_id 0).
		{name: "flush every table", rpc: flush, args: []string{"vt", "flush", "--yes"}, want: &v1.VlanTableFlushRequest{}},
		{name: "flush one table", rpc: flush, args: []string{"vt", "flush", "--yes", "--table-id", "5"}, want: &v1.VlanTableFlushRequest{TableId: 5}},
		{name: "list every table", rpc: list, args: []string{"vt", "list"}, want: &v1.VlanTableListRequest{}},
		{name: "list one table", rpc: list, args: []string{"vt", "list", "--table-id", "5"}, want: &v1.VlanTableListRequest{TableId: 5}},
	})
	checkRejected(t, create, []rejectCase{
		{name: "interface is required", args: []string{"vt", "create", "--table-id", "5", "--vlan-id", "100"}, wantErr: `"interface"`},
		{name: "VLAN past 32 bits", args: []string{"vt", "create", "--table-id", "5", "--vlan-id", "4294967296", "--interface", "eth1"}, wantErr: "--vlan-id"},
	})
	checkRejected(t, flush, []rejectCase{{name: "flush needs --yes", args: []string{"vt", "flush"}, wantErr: `"yes"`}})

	create.resp = &v1.VlanTableCreateResponse{Created: []*v1.VlanTableEntry{{TableId: 5, VlanId: 100}}}
	del.resp = &v1.VlanTableDeleteResponse{Deleted: []*v1.VlanTableEntry{{TableId: 5, VlanId: 100}}}
	flush.resp = &v1.VlanTableFlushResponse{DeletedCount: 3}
	list.resp = &v1.VlanTableListResponse{Entries: []*v1.VlanTableEntry{
		{TableId: 5, VlanId: 100, InterfaceName: "eth1"},
		{TableId: 6, VlanId: 0, InterfaceName: "eth2"},
	}}
	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"vt", "create", "--table-id", "5", "--vlan-id", "100", "--interface", "eth1"}, "VLAN table entry created: 1\n"},
		{[]string{"vt", "delete", "--table-id", "5", "--vlan-id", "100"}, "VLAN table entry deleted: 1\n"},
		{[]string{"vt", "flush", "--yes"}, "Flushed 3 VLAN cross-connect entries\n"},
	})

	// A per-entry error is reported and fails the command.
	del.resp = &v1.VlanTableDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "5/100", Reason: "refused"}}}
	refusedOut, errOut, refusedErr := run("vt", "delete", "--table-id", "5", "--vlan-id", "100")
	if refusedErr == nil || !strings.Contains(refusedErr.Error(), "1 error(s)") {
		t.Errorf("refused delete: err = %v, want a failure", refusedErr)
	}
	if refusedOut != "" || errOut != "Error [5/100]: refused\n" {
		t.Errorf("refused delete: stdout=%q stderr=%q", refusedOut, errOut)
	}
	out, _, err := run("vt", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"TABLE_ID": "5", "VLAN_ID": "100", "INTERFACE": "eth1"},
		{"TABLE_ID": "6", "VLAN_ID": "0", "INTERFACE": "eth2"},
	})
	checkJSON(t, run, list.resp.Entries, "vt", "list")
}
