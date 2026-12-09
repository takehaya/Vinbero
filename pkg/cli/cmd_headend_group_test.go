package cli

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// LIVE tells "no prober has reported" (unprobed) apart from a liveness
// bitmap, which is shown as the count of members that are up.
func TestHeadendGroupList(t *testing.T) {
	list := &rpc[v1.HeadendGroupListRequest, v1.HeadendGroupListResponse]{procedure: vinberov1connect.HeadendGroupServiceHeadendGroupListProcedure,
		resp: &v1.HeadendGroupListResponse{Groups: []*v1.HeadendGroup{
			{GroupId: 1, Prefixes: []string{"10.0.0.0/24", "10.0.1.0/24"}, Owner: "bgp", LiveKnown: true,
				Members: []*v1.HeadendGroupMember{{Live: true}, {Live: false}, {Live: true}}},
			{GroupId: 2, Owner: "api", Members: []*v1.HeadendGroupMember{{Live: true}, {Live: true}}},
		}}}
	run := vinberoCLI(t, list)
	out, _, err := run("headend-group", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"GROUP": "1", "PREFIXES": "10.0.0.0/24,10.0.1.0/24", "PATHS": "3", "LIVE": "2/3 up", "OWNER": "bgp"},
		{"GROUP": "2", "PREFIXES": "-", "PATHS": "2", "LIVE": "unprobed", "OWNER": "api"},
	})
	checkJSON(t, run, list.resp.Groups, "hgroup", "list")
}

func TestHeadendGroupGet(t *testing.T) {
	group := &v1.HeadendGroup{GroupId: 7, Prefixes: []string{"10.0.0.0/24"}, Owner: "bgp", LiveKnown: true, Members: []*v1.HeadendGroupMember{
		{Index: 0, Segments: []string{"fc00:2::1", "fc00:3::1"}, Weight: 1, Live: true},
		{Index: 1, Weight: 3, PolicyId: 5},
	}}
	get := &rpc[v1.HeadendGroupGetRequest, v1.HeadendGroupGetResponse]{procedure: vinberov1connect.HeadendGroupServiceHeadendGroupGetProcedure,
		resp: &v1.HeadendGroupGetResponse{Group: group}}
	run := vinberoCLI(t, get)
	out, _, err := run("headend-group", "get", "7")
	if err != nil {
		t.Fatal(err)
	}
	if get.got.GetGroupId() != 7 {
		t.Errorf("get asked for group %d", get.got.GetGroupId())
	}
	lines := strings.SplitAfterN(out, "\n", 5)
	if len(lines) != 5 || strings.Join(lines[:4], "") != "Group:    7\nPrefixes: 10.0.0.0/24\nOwner:    bgp\nLiveness: 1/2 up\n" {
		t.Fatalf("get printed:\n%s", out)
	}
	checkRows(t, lines[4], []map[string]string{
		{"INDEX": "0", "SEGMENTS": "fc00:2::1,fc00:3::1", "WEIGHT": "1", "POLICY": "-", "LIVE": "yes"},
		{"INDEX": "1", "SEGMENTS": "-", "WEIGHT": "3", "POLICY": "5", "LIVE": "no"},
	})
	checkJSON(t, run, group, "headend-group", "get", "7")

	checkRejected(t, get, []rejectCase{
		{name: "no group id", args: []string{"headend-group", "get"}, wantErr: "usage: headend-group get <group-id>"},
		{name: "two group ids", args: []string{"headend-group", "get", "1", "2"}, wantErr: "usage: headend-group get <group-id>"},
		{name: "not a number", args: []string{"headend-group", "get", "seven"}, wantErr: `group id "seven"`},
		{name: "past 32 bits", args: []string{"headend-group", "get", "4294967296"}, wantErr: `group id "4294967296"`},
	})
}

// The server reports a missing group as NotFound, so a reply that carries no
// group is a protocol violation. Both output modes must fail the command
// instead of panicking on the nil entry or printing null.
func TestHeadendGroupGetFailsOnMissingGroup(t *testing.T) {
	get := &rpc[v1.HeadendGroupGetRequest, v1.HeadendGroupGetResponse]{
		procedure: vinberov1connect.HeadendGroupServiceHeadendGroupGetProcedure,
		resp:      &v1.HeadendGroupGetResponse{},
	}
	run := vinberoCLI(t, get)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "text", args: []string{"headend-group", "get", "7"}},
		{name: "json", args: []string{"--json", "headend-group", "get", "7"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), "server returned no group") {
				t.Fatalf("%v: err = %v, want one containing %q", tc.args, err, "server returned no group")
			}
			if out != "" {
				t.Errorf("%v printed %q, want nothing", tc.args, out)
			}
		})
	}
}
