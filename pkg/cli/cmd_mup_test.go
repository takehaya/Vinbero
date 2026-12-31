package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestMupCommands(t *testing.T) {
	create := &rpc[v1.MupCreateRequest, v1.MupCreateResponse]{procedure: vinberov1connect.MupServiceMupCreateProcedure}
	update := &rpc[v1.MupUpdateRequest, v1.MupUpdateResponse]{procedure: vinberov1connect.MupServiceMupUpdateProcedure}
	del := &rpc[v1.MupDeleteRequest, v1.MupDeleteResponse]{procedure: vinberov1connect.MupServiceMupDeleteProcedure}
	rpcs := []fakeRPC{create, update, del}
	t1st := []string{"--route-type", "t1st", "--rd", "65000:1", "--route-targets", "65000:10, 65000:11", "--prefix", "10.0.0.1/32",
		"--teid", "0x1234", "--qfi", "9", "--rqi", "1", "--endpoint", "192.0.2.1", "--source", "192.0.2.9",
		"--segment-id2", "7", "--segment-id4", "8", "--sid", "fd00::1", "--next-hop", "fc00::1"}
	t1stRoute := func() []*v1.BgpMupRoute {
		return []*v1.BgpMupRoute{{RouteType: "t1st", Rd: "65000:1", RouteTargets: []string{"65000:10", "65000:11"}, Prefix: "10.0.0.1/32",
			Teid: 0x1234, TeidLen: 32, Qfi: 9, Rqi: 1, Endpoint: "192.0.2.1", Source: "192.0.2.9",
			SegmentId2: 7, SegmentId4: 8, Srv6Sid: "fd00::1", NextHop: "fc00::1"}}
	}
	checkRequests(t, rpcs, []requestCase{
		{name: "create t1st with every field", rpc: create, args: append([]string{"mup", "create"}, t1st...),
			want: &v1.MupCreateRequest{Routes: t1stRoute()}},
		{name: "update t1st", rpc: update, args: append([]string{"mup", "update"}, t1st...),
			want: &v1.MupUpdateRequest{Routes: t1stRoute()}},
		// The next hop may be left to bgp.global.next_hop; --teid-len
		// defaults to 32.
		{name: "create isd without a next hop", rpc: create,
			args: []string{"mup", "create", "--route-type", "isd", "--rd", "65000:1", "--prefix", "10.0.0.0/24", "--sid", "fd00::2"},
			want: &v1.MupCreateRequest{Routes: []*v1.BgpMupRoute{{RouteType: "isd", Rd: "65000:1", Prefix: "10.0.0.0/24", TeidLen: 32, Srv6Sid: "fd00::2"}}}},
		{name: "delete t2st by its key", rpc: del,
			args: []string{"mup", "delete", "--route-type", "t2st", "--rd", "65000:1", "--endpoint", "192.0.2.1", "--teid", "100", "--teid-len", "16"},
			want: &v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: 100, TeidLen: 16}}}},
		{name: "delete dsd by its key", rpc: del,
			args: []string{"mup", "delete", "--route-type", "dsd", "--rd", "65000:1", "--address", "192.0.2.5"},
			want: &v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.5", TeidLen: 32}}}},
	})
	checkRejected(t, create, []rejectCase{
		{name: "route type is required", args: []string{"mup", "create", "--rd", "65000:1"}, wantErr: `"route-type"`},
		{name: "qfi past 32 bits", args: []string{"mup", "create", "--route-type", "t1st", "--rd", "65000:1", "--qfi", "4294967296"}, wantErr: "--qfi"},
		{name: "segment-id4 past 32 bits", args: []string{"mup", "create", "--route-type", "isd", "--rd", "65000:1", "--segment-id4", "4294967296"}, wantErr: "--segment-id4"},
	})

	run := vinberoCLI(t, rpcs...)
	key := []string{"--route-type", "dsd", "--rd", "65000:1", "--address", "192.0.2.5"}
	checkOutputs(t, run, []outputCase{
		{append([]string{"mup", "create"}, key...), "MUP route created: 1\n"},
		{append([]string{"mup", "update"}, key...), "MUP route updated: 1\n"},
		{append([]string{"mup", "delete"}, key...), "MUP route deleted: 1\n"},
	})
	update.resp = &v1.MupUpdateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "dsd/65000:1", Reason: "no such route"}}}
	if out, errOut, err := run(append([]string{"mup", "update"}, key...)...); err == nil || out != "" || errOut != "Error [dsd/65000:1]: no such route\n" {
		t.Errorf("refused update: out=%q stderr=%q err=%v", out, errOut, err)
	}
}

// The PREFIX/ADDR/ENDPOINT column shows the field that locates each route
// type: the segment prefix (isd), the direct-segment address (dsd), the UE
// prefix (t1st) and the tunnel endpoint (t2st).
func TestMupList(t *testing.T) {
	route := func(typ string, teid uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: typ, Rd: "65000:" + typ, Prefix: "10.0.0.0/24", Address: "192.0.2.10", Endpoint: "192.0.2.20",
			Teid: teid, Srv6Sid: "fd00::" + typ, NextHop: "fc00::1"}
	}
	list := &rpc[v1.MupListRequest, v1.MupListResponse]{procedure: vinberov1connect.MupServiceMupListProcedure,
		resp: &v1.MupListResponse{Routes: []*v1.BgpMupRoute{route("isd", 0), route("dsd", 0), route("t1st", 0x1234), route("t2st", 100)}}}
	list.resp.Routes[2].Srv6Sid = ""
	list.resp.Routes[2].Rqi = 1
	list.resp.Routes[3].TeidLen = 30
	list.resp.Routes[3].RouteTargetsDerived = true
	list.resp.Routes[3].RouteTargets = []string{"65000:1", "65000:2"}
	run := vinberoCLI(t, list)
	out, _, err := run("mup", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"TYPE": "isd", "RD": "65000:isd", "PREFIX/ADDR/ENDPOINT": "10.0.0.0/24", "TEID": "0", "NEXT_HOP": "fc00::1", "SID": "fd00::isd"},
		{"TYPE": "dsd", "RD": "65000:dsd", "PREFIX/ADDR/ENDPOINT": "192.0.2.10", "SID": "fd00::dsd"},
		{"TYPE": "t1st", "PREFIX/ADDR/ENDPOINT": "10.0.0.0/24", "TEID": "4660", "SID": "-", "RQI": "1", "ROUTE_TARGETS": "-", "ROUTE_TARGETS_DERIVED": "false"},
		{"TYPE": "t2st", "PREFIX/ADDR/ENDPOINT": "192.0.2.20", "TEID": "100", "TEID_LEN": "30", "ROUTE_TARGETS": "65000:1,65000:2", "ROUTE_TARGETS_DERIVED": "true"},
	})
	checkJSON(t, run, list.resp.Routes, "mup", "list")
}
