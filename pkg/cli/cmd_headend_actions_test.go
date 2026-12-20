package cli

import (
	"errors"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestHeadendV6Commands(t *testing.T) {
	create := &rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure,
		resp: &v1.Headendv6CreateResponse{Created: []*v1.Headendv6{{TriggerPrefix: "2001:db8::/32"}}}}
	del := &rpc[v1.Headendv6DeleteRequest, v1.Headendv6DeleteResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6DeleteProcedure,
		resp: &v1.Headendv6DeleteResponse{DeletedTriggerPrefixes: []string{"2001:db8::/32"}}}
	flush := &rpc[v1.Headendv6FlushRequest, v1.Headendv6FlushResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6FlushProcedure,
		resp: &v1.Headendv6FlushResponse{DeletedCount: 3}}
	list := &rpc[v1.Headendv6ListRequest, v1.Headendv6ListResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6ListProcedure,
		resp: &v1.Headendv6ListResponse{Headendv6S: []*v1.Headendv6{
			{TriggerPrefix: "2001:db8::/32", SrcAddr: "fc00::1", Segments: []string{"fc00::a", "fc00::b"}, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS},
			{TriggerPrefix: "2001:db8:1::/48", SrcAddr: "fc00::1", Segments: []string{"fc00::c"}, VrfName: "tenant-a", VrfId: 3},
			{TriggerPrefix: "2001:db8:2::/48", SrcAddr: "fc00::1", Segments: []string{"fc00::d"}, VrfId: 9},
		}}}
	rpcs := []fakeRPC{create, del, flush, list}

	checkRequests(t, rpcs, []requestCase{
		{name: "create with a mode and args offset", rpc: create,
			args: []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1",
				"--segments", "fc00::a,fc00::b", "--mode", "H_M_GTP6_D", "--args-offset", "4", "--vrf", "tenant-a"},
			want: &v1.Headendv6CreateRequest{Headendv6S: []*v1.Headendv6{{
				Mode:          v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D,
				TriggerPrefix: "2001:db8::/32",
				SrcAddr:       "fc00::1",
				Segments:      []string{"fc00::a", "fc00::b"},
				ArgsOffset:    4,
				VrfName:       "tenant-a",
			}}}},
		{name: "create defaults to H.Encaps", rpc: create,
			args: []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a"},
			want: &v1.Headendv6CreateRequest{Headendv6S: []*v1.Headendv6{{
				Mode:          v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS,
				TriggerPrefix: "2001:db8::/32",
				SrcAddr:       "fc00::1",
				Segments:      []string{"fc00::a"},
			}}}},
		{name: "delete", rpc: del,
			args: []string{"headend-v6", "delete", "--trigger-prefix", "2001:db8::/32", "--vrf", "tenant-a"},
			want: &v1.Headendv6DeleteRequest{TriggerPrefixes: []string{"2001:db8::/32"}, VrfName: "tenant-a"}},
		// A numeric mode goes to the daemon as given; 16 is a plugin slot.
		{name: "create with a plugin slot as the mode", rpc: create,
			args: []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a", "--mode", "16"},
			want: &v1.Headendv6CreateRequest{Headendv6S: []*v1.Headendv6{{
				Mode:          16,
				TriggerPrefix: "2001:db8::/32",
				SrcAddr:       "fc00::1",
				Segments:      []string{"fc00::a"},
			}}}},
		// Without --vrf or --all-vrfs, flush and list stay in the global VRF.
		{name: "flush the global VRF", rpc: flush, args: []string{"headend-v6", "flush", "--yes"},
			want: &v1.Headendv6FlushRequest{}},
		{name: "list the global VRF", rpc: list, args: []string{"headend-v6", "list"},
			want: &v1.Headendv6ListRequest{}},
		{name: "flush every VRF", rpc: flush, args: []string{"headend-v6", "flush", "--yes", "--all-vrfs"},
			want: &v1.Headendv6FlushRequest{AllVrfs: true}},
		{name: "flush one VRF", rpc: flush, args: []string{"headend-v6", "flush", "--yes", "--vrf", "tenant-a"},
			want: &v1.Headendv6FlushRequest{VrfName: "tenant-a"}},
		{name: "list all VRFs", rpc: list, args: []string{"headend-v6", "list", "--all-vrfs"},
			want: &v1.Headendv6ListRequest{AllVrfs: true}},
		{name: "list one VRF", rpc: list, args: []string{"headend-v6", "list", "--vrf", "tenant-a"},
			want: &v1.Headendv6ListRequest{VrfName: "tenant-a"}},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a"}, "Headend v6 created: 1\n"},
		{[]string{"headend-v6", "delete", "--trigger-prefix", "2001:db8::/32"}, "Deleted: 2001:db8::/32\n"},
		{[]string{"headend-v6", "flush", "--yes"}, "Flushed 3 Headend v6 entries\n"},
	})

	out, _, err := run("headend-v6", "list", "--all-vrfs")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"TRIGGER PREFIX": "2001:db8::/32", "VRF": "global", "MODE": "H_ENCAPS", "SRC ADDR": "fc00::1", "SEGMENTS": "fc00::a,fc00::b"},
		{"TRIGGER PREFIX": "2001:db8:1::/48", "VRF": "tenant-a", "MODE": "", "SRC ADDR": "fc00::1", "SEGMENTS": "fc00::c"},
		{"TRIGGER PREFIX": "2001:db8:2::/48", "VRF": "vrf_id=9", "MODE": "", "SRC ADDR": "fc00::1", "SEGMENTS": "fc00::d"},
	})
	checkJSON(t, run, list.resp.Headendv6S, "headend-v6", "list", "--all-vrfs")

	// The default list is the global VRF, whose entries carry no VRF name.
	list.resp = &v1.Headendv6ListResponse{Headendv6S: list.resp.Headendv6S[:1]}
	out, _, err = run("headend-v6", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"TRIGGER PREFIX": "2001:db8::/32", "VRF": "global", "MODE": "H_ENCAPS", "SRC ADDR": "fc00::1", "SEGMENTS": "fc00::a,fc00::b"},
	})
	checkJSON(t, run, list.resp.Headendv6S, "headend-v6", "list")
}

func TestHeadendL2Commands(t *testing.T) {
	create := &rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure,
		resp: &v1.HeadendL2CreateResponse{Created: []*v1.HeadendL2{{InterfaceName: "eth1"}}}}
	del := &rpc[v1.HeadendL2DeleteRequest, v1.HeadendL2DeleteResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2DeleteProcedure,
		resp: &v1.HeadendL2DeleteResponse{Deleted: []*v1.HeadendL2DeleteTarget{{InterfaceName: "eth1", VlanId: 100}}}}
	flush := &rpc[v1.HeadendL2FlushRequest, v1.HeadendL2FlushResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2FlushProcedure,
		resp: &v1.HeadendL2FlushResponse{DeletedCount: 2}}
	list := &rpc[v1.HeadendL2ListRequest, v1.HeadendL2ListResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2ListProcedure,
		resp: &v1.HeadendL2ListResponse{HeadendL2S: []*v1.HeadendL2{
			{InterfaceName: "eth1", VlanId: 100, SrcAddr: "fc00::1", Segments: []string{"fc00::a", "fc00::b"}, BdId: 20,
				Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, Esi: "00:11:22:33:44:55:66:77:88:99"},
			{InterfaceName: "eth2", VlanId: 0, SrcAddr: "fc00::2", Segments: []string{"fc00::c"}},
		}}}
	rpcs := []fakeRPC{create, del, flush, list}

	checkRequests(t, rpcs, []requestCase{
		{name: "create", rpc: create,
			args: []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1",
				"--segments", "fc00::a,fc00::b", "--bd-id", "20", "--mode", "H_ENCAPS_L2_RED", "--esi", "00:11:22:33:44:55:66:77:88:99"},
			want: &v1.HeadendL2CreateRequest{HeadendL2S: []*v1.HeadendL2{{
				InterfaceName: "eth1",
				VlanId:        100,
				SrcAddr:       "fc00::1",
				Segments:      []string{"fc00::a", "fc00::b"},
				BdId:          20,
				Mode:          v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED,
				Esi:           "00:11:22:33:44:55:66:77:88:99",
			}}}},
		{name: "delete", rpc: del,
			args: []string{"headend-l2", "delete", "--interface", "eth1", "--vlan-id", "100"},
			want: &v1.HeadendL2DeleteRequest{Targets: []*v1.HeadendL2DeleteTarget{{InterfaceName: "eth1", VlanId: 100}}}},
		{name: "flush", rpc: flush, args: []string{"headend-l2", "flush", "--yes"},
			want: &v1.HeadendL2FlushRequest{}},
		{name: "list", rpc: list, args: []string{"headend-l2", "list"},
			want: &v1.HeadendL2ListRequest{}},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--segments", "fc00::a"}, "Headend L2 created: 1\n"},
		{[]string{"headend-l2", "delete", "--interface", "eth1", "--vlan-id", "100"}, "Headend L2 deleted: 1\n"},
		{[]string{"headend-l2", "flush", "--yes"}, "Flushed 2 Headend L2 entries\n"},
	})

	out, _, err := run("headend-l2", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"INTERFACE": "eth1", "VLAN": "100", "SRC ADDR": "fc00::1", "SEGMENTS": "fc00::a,fc00::b", "BD_ID": "20",
			"MODE": "H_ENCAPS_L2_RED", "ESI": "00:11:22:33:44:55:66:77:88:99"},
		{"INTERFACE": "eth2", "VLAN": "0", "SRC ADDR": "fc00::2", "SEGMENTS": "fc00::c", "BD_ID": "0", "MODE": "", "ESI": ""},
	})
	checkJSON(t, run, list.resp.HeadendL2S, "headend-l2", "list")

	// A required numeric flag wider than its request field is refused before
	// anything is sent.
	checkRejected(t, del, []rejectCase{
		{name: "vlan-id past 32 bits", args: []string{"headend-l2", "delete", "--interface", "eth1", "--vlan-id", "4294967296"}, wantErr: "--vlan-id"},
	})
}

// A per-item error from a create fails the command instead of exiting 0 with
// nothing but the error text on stdout.
func TestHeadendCreateReportsPerItemErrors(t *testing.T) {
	hv4 := &rpc[v1.Headendv4CreateRequest, v1.Headendv4CreateResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4CreateProcedure,
		resp: &v1.Headendv4CreateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "10.0.0.0/24", Reason: "missing VRF"}}}}
	hv6 := &rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure,
		resp: &v1.Headendv6CreateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "2001:db8::/32", Reason: "missing VRF"}}}}
	hl2 := &rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure,
		resp: &v1.HeadendL2CreateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "eth1:vlan_100", Reason: "missing VRF"}}}}
	run := vinberoCLI(t, hv4, hv6, hl2)
	for _, tc := range []struct {
		name   string
		args   []string
		prefix string
	}{
		{"headend-v4", []string{"headend-v4", "create", "--trigger-prefix", "10.0.0.0/24", "--src-addr", "fc00::1", "--segments", "fc00::a"}, "10.0.0.0/24"},
		{"headend-v6", []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a"}, "2001:db8::/32"},
		{"headend-l2", []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--segments", "fc00::a"}, "eth1:vlan_100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, err := run(tc.args...)
			if err == nil {
				t.Fatalf("create reported success for a per-item error: stdout=%q stderr=%q", out, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want the error only", out)
			}
			if errOut != "Error ["+tc.prefix+"]: missing VRF\n" {
				t.Errorf("stderr = %q, want the per-item error", errOut)
			}
		})
	}
}

// A mode name the CLI does not know is rejected before the request is sent.
// A numeric mode is not checked here: it may be a plugin slot, which only the
// daemon can judge.
func TestHeadendRejectsUnknownMode(t *testing.T) {
	const wantErr = "unknown value: H_BOGUS "
	checkRejected(t, &rpc[v1.Headendv4CreateRequest, v1.Headendv4CreateResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4CreateProcedure}, []rejectCase{
		{name: "v4", args: []string{"headend-v4", "create", "--trigger-prefix", "10.0.0.0/24", "--src-addr", "fc00::1", "--segments", "fc00::a", "--mode", "H_BOGUS"}, wantErr: wantErr},
	})
	checkRejected(t, &rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure}, []rejectCase{
		{name: "v6", args: []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a", "--mode", "H_BOGUS"}, wantErr: wantErr},
	})
	checkRejected(t, &rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure}, []rejectCase{
		{name: "l2", args: []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--segments", "fc00::a", "--mode", "H_BOGUS"}, wantErr: wantErr},
	})
}

// A failing RPC fails the command for every headend family and verb.
func TestHeadendCommandsFailWhenTheServerDoes(t *testing.T) {
	err := errors.New("headend service unavailable")
	rpcs := []fakeRPC{
		&rpc[v1.Headendv4CreateRequest, v1.Headendv4CreateResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4CreateProcedure, err: err},
		&rpc[v1.Headendv4DeleteRequest, v1.Headendv4DeleteResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4DeleteProcedure, err: err},
		&rpc[v1.Headendv4FlushRequest, v1.Headendv4FlushResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4FlushProcedure, err: err},
		&rpc[v1.Headendv4ListRequest, v1.Headendv4ListResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4ListProcedure, err: err},
		&rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure, err: err},
		&rpc[v1.Headendv6DeleteRequest, v1.Headendv6DeleteResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6DeleteProcedure, err: err},
		&rpc[v1.Headendv6FlushRequest, v1.Headendv6FlushResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6FlushProcedure, err: err},
		&rpc[v1.Headendv6ListRequest, v1.Headendv6ListResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6ListProcedure, err: err},
		&rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure, err: err},
		&rpc[v1.HeadendL2DeleteRequest, v1.HeadendL2DeleteResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2DeleteProcedure, err: err},
		&rpc[v1.HeadendL2FlushRequest, v1.HeadendL2FlushResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2FlushProcedure, err: err},
		&rpc[v1.HeadendL2ListRequest, v1.HeadendL2ListResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2ListProcedure, err: err},
	}
	checkFails(t, vinberoCLI(t, rpcs...), err, [][]string{
		{"headend-v4", "create", "--trigger-prefix", "10.0.0.0/24", "--src-addr", "fc00::1", "--segments", "fc00::a"},
		{"headend-v4", "delete", "--trigger-prefix", "10.0.0.0/24"},
		{"headend-v4", "flush", "--yes"},
		{"headend-v4", "list"},
		{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a"},
		{"headend-v6", "delete", "--trigger-prefix", "2001:db8::/32"},
		{"headend-v6", "flush", "--yes"},
		{"headend-v6", "list"},
		{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--segments", "fc00::a"},
		{"headend-l2", "delete", "--interface", "eth1", "--vlan-id", "100"},
		{"headend-l2", "flush", "--yes"},
		{"headend-l2", "list"},
	})
}

// Numeric flags whose value does not survive the narrowing to the request
// field are refused before the request is sent.
func TestHeadendRejectsOutOfRangeFlags(t *testing.T) {
	rpcs := []fakeRPC{
		&rpc[v1.Headendv4CreateRequest, v1.Headendv4CreateResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4CreateProcedure},
		&rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure},
		&rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure},
	}
	checkRejected(t, rpcs[0], []rejectCase{
		{name: "v4 args-offset past 32 bits", args: []string{"headend-v4", "create", "--trigger-prefix", "10.0.0.0/24", "--src-addr", "fc00::1", "--segments", "fc00::a", "--args-offset", "4294967296"}, wantErr: "--args-offset"},
	})
	checkRejected(t, rpcs[1], []rejectCase{
		{name: "v6 args-offset past 32 bits", args: []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--segments", "fc00::a", "--args-offset", "4294967296"}, wantErr: "--args-offset"},
	})
	checkRejected(t, rpcs[2], []rejectCase{
		{name: "l2 vlan-id past 32 bits", args: []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "4294967296", "--src-addr", "fc00::1", "--segments", "fc00::a"}, wantErr: "--vlan-id"},
		{name: "l2 bd-id past 32 bits", args: []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--segments", "fc00::a", "--bd-id", "4294967296"}, wantErr: "--bd-id"},
	})
}
