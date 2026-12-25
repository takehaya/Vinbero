package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestBdPeerCommands(t *testing.T) {
	create := &rpc[v1.BdPeerCreateRequest, v1.BdPeerCreateResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerCreateProcedure}
	del := &rpc[v1.BdPeerDeleteRequest, v1.BdPeerDeleteResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerDeleteProcedure}
	flush := &rpc[v1.BdPeerFlushRequest, v1.BdPeerFlushResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerFlushProcedure}
	list := &rpc[v1.BdPeerListRequest, v1.BdPeerListResponse]{procedure: vinberov1connect.BdPeerServiceBdPeerListProcedure}
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	checkRequests(t, []fakeRPC{create, del, flush, list}, []requestCase{
		// --mode defaults to H_ENCAPS_L2.
		{name: "create", rpc: create,
			args: []string{"peer", "create", "--bd-id", "100", "--src-addr", "fc00:1::1", "--segments", "fc00:2::1,fc00:3::3"},
			want: &v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:2::1", "fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2}}}},
		{name: "create with the remote source", rpc: create,
			args: []string{"peer", "create", "--bd-id", "100", "--src-addr", "fc00:1::1", "--remote-src-addr", "fc00:3::3", "--segments", "fc00:2::1,fc00:3::3"},
			want: &v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{{BdId: 100, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:3::3", Segments: []string{"fc00:2::1", "fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2}}}},
		{name: "create reduced, multi-homed", rpc: create,
			args: []string{"bd-peer", "create", "--bd-id", "100", "--src-addr", "fc00:1::1", "--segments", "fc00:3::3", "--mode", "H.Encaps.L2.Red", "--esi", esi},
			want: &v1.BdPeerCreateRequest{Peers: []*v1.BdPeer{{BdId: 100, SrcAddr: "fc00:1::1", Segments: []string{"fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, Esi: esi}}}},
		{name: "delete", rpc: del,
			args: []string{"peer", "delete", "--bd-id", "100"},
			want: &v1.BdPeerDeleteRequest{BdIds: []uint32{100}}},
		// Without --bd-id the flush covers every BD (bd_id 0).
		{name: "flush every BD", rpc: flush, args: []string{"peer", "flush", "--yes"}, want: &v1.BdPeerFlushRequest{}},
		{name: "flush one BD", rpc: flush, args: []string{"peer", "flush", "--yes", "--bd-id", "100"}, want: &v1.BdPeerFlushRequest{BdId: 100}},
		{name: "list every BD", rpc: list, args: []string{"peer", "list"}, want: &v1.BdPeerListRequest{}},
		{name: "list one BD", rpc: list, args: []string{"peer", "list", "--bd-id", "100"}, want: &v1.BdPeerListRequest{BdId: 100}},
	})
	checkRejected(t, create, []rejectCase{
		{name: "unknown mode", args: []string{"peer", "create", "--bd-id", "1", "--src-addr", "fc00::1", "--segments", "fc00::2", "--mode", "H_BOGUS"}, wantErr: "unknown value: H_BOGUS"},
		{name: "segments are required", args: []string{"peer", "create", "--bd-id", "1", "--src-addr", "fc00::1"}, wantErr: `"segments"`},
	})
	checkRejected(t, flush, []rejectCase{{name: "flush needs --yes", args: []string{"peer", "flush"}, wantErr: `"yes"`}})

	create.resp = &v1.BdPeerCreateResponse{Created: []*v1.BdPeer{{BdId: 100}}}
	del.resp = &v1.BdPeerDeleteResponse{DeletedBdIds: []uint32{100}}
	flush.resp = &v1.BdPeerFlushResponse{DeletedCount: 2}
	list.resp = &v1.BdPeerListResponse{Peers: []*v1.BdPeer{
		{BdId: 100, SrcAddr: "fc00:1::1", RemoteSrcAddr: "fc00:3::3", Segments: []string{"fc00:2::1", "fc00:3::3"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
		{BdId: 200, SrcAddr: "fc00:1::2", Segments: []string{"fc00:4::4"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, Esi: esi},
	}}
	run := vinberoCLI(t, create, del, flush, list)
	checkOutputs(t, run, []outputCase{
		{[]string{"peer", "create", "--bd-id", "100", "--src-addr", "fc00:1::1", "--segments", "fc00:3::3"}, "BD peer created: 1\n"},
		{[]string{"peer", "delete", "--bd-id", "100"}, "Deleted peers for BD 100\n"},
		{[]string{"peer", "flush", "--yes"}, "Flushed 2 BD peers\n"},
	})

	// A per-BD error is printed and fails the command instead of exiting 0.
	del.resp = &v1.BdPeerDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "BD 100", Reason: "refused"}}}
	refusedOut, errOut, refusedErr := run("peer", "delete", "--bd-id", "100")
	if refusedErr == nil {
		t.Errorf("refused delete exited 0: stdout=%q stderr=%q", refusedOut, errOut)
	}
	if refusedOut != "" || errOut != "Error [BD 100]: refused\n" {
		t.Errorf("refused delete: stdout=%q stderr=%q", refusedOut, errOut)
	}
	out, _, err := run("peer", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"BD_ID": "100", "SRC ADDR": "fc00:1::1", "REMOTE SRC": "fc00:3::3", "SEGMENTS": "fc00:2::1,fc00:3::3", "MODE": "H_ENCAPS_L2", "ESI": ""},
		{"BD_ID": "200", "SRC ADDR": "fc00:1::2", "REMOTE SRC": "", "SEGMENTS": "fc00:4::4", "MODE": "H_ENCAPS_L2_RED", "ESI": esi},
	})
	checkJSON(t, run, list.resp.Peers, "peer", "list")
}
