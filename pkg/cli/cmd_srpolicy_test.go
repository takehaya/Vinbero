package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestSrPolicyCommands(t *testing.T) {
	create := &rpc[v1.SrPolicyCreateRequest, v1.SrPolicyCreateResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyCreateProcedure}
	update := &rpc[v1.SrPolicyUpdateRequest, v1.SrPolicyUpdateResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyUpdateProcedure}
	del := &rpc[v1.SrPolicyDeleteRequest, v1.SrPolicyDeleteResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyDeleteProcedure}
	rpcs := []fakeRPC{create, update, del}
	checkRequests(t, rpcs, []requestCase{
		{name: "weighted", rpc: create, args: []string{"srp", "create", "--color", "7", "--endpoint", "fc00::1", "--list", "1@fd00::1", "--list", "3@fd00::2+fd00::3"},
			want: &v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{{Color: 7, Endpoint: "fc00::1", Lists: []*v1.SrPolicyTransport{{Weight: 1, Segments: []string{"fd00::1"}}, {Weight: 3, Segments: []string{"fd00::2", "fd00::3"}}}}}}},
		{name: "create advertised", rpc: create,
			args: []string{"sr-policy", "create", "--color", "100", "--endpoint", "fc00:2::1", "--segments", "fd00:2::1, fd00:2::2", "--preference", "200", "--advertise"},
			want: &v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{{Color: 100, Endpoint: "fc00:2::1", Segments: []string{"fd00:2::1", "fd00:2::2"}, Preference: 200, Advertise: true}}}},
		// update is a full replace: no --advertise means advertise=false.
		{name: "update with defaults", rpc: update,
			args: []string{"srp", "update", "--color", "100", "--endpoint", "fc00:2::1", "--segments", "fd00:2::3"},
			want: &v1.SrPolicyUpdateRequest{Policies: []*v1.SrPolicyDef{{Color: 100, Endpoint: "fc00:2::1", Segments: []string{"fd00:2::3"}}}}},
		{name: "delete", rpc: del,
			args: []string{"sr-policy", "delete", "--color", "100", "--endpoint", "fc00:2::1"},
			want: &v1.SrPolicyDeleteRequest{Keys: []*v1.SrPolicyKey{{Color: 100, Endpoint: "fc00:2::1"}}}},
	})
	checkRejected(t, create, []rejectCase{
		{name: "segments are required", args: []string{"sr-policy", "create", "--color", "1", "--endpoint", "fc00::1"}, wantErr: `"segments"`},
		{name: "color past 32 bits", args: []string{"sr-policy", "create", "--color", "4294967396", "--endpoint", "fc00::1", "--segments", "fd00::1"}, wantErr: "--color"},
		{name: "preference past 32 bits", args: []string{"sr-policy", "create", "--color", "1", "--endpoint", "fc00::1", "--segments", "fd00::1", "--preference", "4294967296"}, wantErr: "--preference"},
	})
	checkRejected(t, del, []rejectCase{
		{name: "delete color past 32 bits", args: []string{"sr-policy", "delete", "--color", "4294967296", "--endpoint", "fc00::1"}, wantErr: "--color"},
	})

	// One policy per command: success is the absence of a per-item error.
	run := vinberoCLI(t, rpcs...)
	key := []string{"--color", "100", "--endpoint", "fc00:2::1"}
	def := append(key[:4:4], "--segments", "fd00:2::1")
	checkOutputs(t, run, []outputCase{
		{append([]string{"sr-policy", "create"}, def...), "SR Policy created: 1\n"},
		{append([]string{"sr-policy", "update"}, def...), "SR Policy updated: 1\n"},
		{append([]string{"sr-policy", "delete"}, key...), "SR Policy deleted: 1\n"},
	})
	del.resp = &v1.SrPolicyDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "100/fc00:2::1", Reason: "BGP-learned policies are read-only"}}}
	out, errOut, err := run(append([]string{"sr-policy", "delete"}, key...)...)
	if err == nil || out != "" || errOut != "Error [100/fc00:2::1]: BGP-learned policies are read-only\n" {
		t.Errorf("refused delete: out=%q stderr=%q err=%v", out, errOut, err)
	}
}

// A policy without a candidate path yet shows one placeholder row; one with
// candidates shows a row per candidate with the active one starred, and the
// segment lists a candidate cannot use with why.
func TestSrPolicyList(t *testing.T) {
	list := &rpc[v1.SrPolicyListRequest, v1.SrPolicyListResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyListProcedure,
		resp: &v1.SrPolicyListResponse{Entries: []*v1.SrPolicyEntry{
			{Color: 100, Endpoint: "fc00:2::1", PolicyId: 7, Candidates: []*v1.SrPolicyCandidate{
				{Origin: v1.SrPolicyOrigin_SR_POLICY_ORIGIN_LOCAL, Preference: 200, Segments: []string{"fd00:2::1", "fd00:2::2"}, Active: true},
				{Origin: v1.SrPolicyOrigin_SR_POLICY_ORIGIN_BGP, Preference: 100, Segments: []string{"fd00:3::1"}},
				{Origin: v1.SrPolicyOrigin_SR_POLICY_ORIGIN_BGP, Distinguisher: 2, Preference: 150, InvalidSegmentLists: []string{
					"segment list 1: segment 2 is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry",
					"segment list 2: its weight is 0",
				}},
			}},
			{Color: 200, Endpoint: "fc00:3::1", PolicyId: 8},
		}}}
	run := vinberoCLI(t, list)
	out, _, err := run("sr-policy", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"COLOR": "100", "ENDPOINT": "fc00:2::1", "POLICY_ID": "7", "ORIGIN": "LOCAL", "PREF": "200", "ACTIVE": "*", "SEGMENTS": "fd00:2::1,fd00:2::2", "INVALID_LISTS": ""},
		{"COLOR": "100", "ENDPOINT": "fc00:2::1", "POLICY_ID": "7", "ORIGIN": "BGP", "PREF": "100", "ACTIVE": "", "SEGMENTS": "fd00:3::1", "INVALID_LISTS": ""},
		{"COLOR": "100", "ENDPOINT": "fc00:2::1", "POLICY_ID": "7", "ORIGIN": "BGP", "PREF": "150", "ACTIVE": "", "SEGMENTS": "", "INVALID_LISTS": "segment list 1: segment 2 is of Type A, an SR-MPLS label, which an SRv6 headend cannot carry; segment list 2: its weight is 0"},
		{"COLOR": "200", "ENDPOINT": "fc00:3::1", "POLICY_ID": "8", "ORIGIN": "-", "PREF": "-", "ACTIVE": "-", "SEGMENTS": "(awaiting candidate)", "INVALID_LISTS": "-"},
	})
	checkJSON(t, run, list.resp.Entries, "srp", "list")
}

func TestWeightedPolicyList(t *testing.T) {
	c := &v1.SrPolicyCandidate{Lists: []*v1.SrPolicyTransport{
		{Segments: []string{"fd00::1"}, Weight: 1, Reason: "too long"},
		{Segments: []string{"fd00::2"}, Weight: 3, Installed: true}}}
	retained := retainedPolicyRows(&v1.SrPolicyEntry{RetainedLists: c.Lists[1:]})
	if len(retained) != 1 || retained[0][5] != "retained" || retained[0][6] != "fd00::2" || retained[0][7] != "3" || retained[0][8] != "true" {
		t.Fatal(retained)
	}
	rows := policyListRows(&v1.SrPolicyEntry{}, c, "*")
	if len(rows) != 2 || rows[0][8] != "false" || rows[0][9] != "too long" || rows[1][6] != "fd00::2" || rows[1][7] != "3" || rows[1][8] != "true" {
		t.Fatal(rows)
	}
}
