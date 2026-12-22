package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestBgpPolicyCLICommands(t *testing.T) {
	dsPut := &rpc[v1.BgpDefinedSetPutRequest, v1.BgpDefinedSetPutResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpDefinedSetPutProcedure,
		resp: &v1.BgpDefinedSetPutResponse{DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
			Name: "p4",
		}},
	}
	dsDelete := &rpc[v1.BgpDefinedSetDeleteRequest, v1.BgpDefinedSetDeleteResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpDefinedSetDeleteProcedure,
		resp:      &v1.BgpDefinedSetDeleteResponse{},
	}
	dsList := &rpc[v1.BgpDefinedSetListRequest, v1.BgpDefinedSetListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpDefinedSetListProcedure,
		resp: &v1.BgpDefinedSetListResponse{DefinedSets: []*v1.BgpDefinedSet{{
			Type:     v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
			Name:     "p4",
			Prefixes: []*v1.BgpPrefixMatch{{Cidr: "10.0.0.0/8", MaskLengthMin: 16, MaskLengthMax: 24}},
		}}},
	}
	polPut := &rpc[v1.BgpPolicyPutRequest, v1.BgpPolicyPutResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyPutProcedure,
		resp:      &v1.BgpPolicyPutResponse{Policy: &v1.BgpRoutePolicy{Name: "in-pol"}},
	}
	polDelete := &rpc[v1.BgpPolicyDeleteRequest, v1.BgpPolicyDeleteResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyDeleteProcedure,
		resp:      &v1.BgpPolicyDeleteResponse{},
	}
	polList := &rpc[v1.BgpPolicyListRequest, v1.BgpPolicyListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyListProcedure,
		resp:      &v1.BgpPolicyListResponse{},
	}
	assignSet := &rpc[v1.BgpPolicyAssignmentSetRequest, v1.BgpPolicyAssignmentSetResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyAssignmentSetProcedure,
		resp: &v1.BgpPolicyAssignmentSetResponse{Assignment: &v1.BgpPolicyAssignment{
			Target:        "192.0.2.2",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
			Policies:      []string{"in-pol"},
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
		}},
	}
	assignDelete := &rpc[v1.BgpPolicyAssignmentDeleteRequest, v1.BgpPolicyAssignmentDeleteResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyAssignmentDeleteProcedure,
		resp:      &v1.BgpPolicyAssignmentDeleteResponse{},
	}
	assignList := &rpc[v1.BgpPolicyAssignmentListRequest, v1.BgpPolicyAssignmentListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyAssignmentListProcedure,
		resp:      &v1.BgpPolicyAssignmentListResponse{},
	}

	yamlFile := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(yamlFile, []byte(`
name: multi-stmt
statements:
  - name: "10"
    conditions:
      prefix_set:
        name: p4
        option: invert
      families: [ipv4_unicast]
    actions:
      disposition: reject
  - name: "20"
    actions:
      disposition: accept
      local_pref: 300
`), 0o600); err != nil {
		t.Fatalf("write yamlFile: %v", err)
	}

	jsonFile := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(jsonFile, []byte(`{
  "name": "json-pol",
  "statements": [
    {"name": "10", "actions": {"disposition": "accept", "med": {"op": "add", "value": -10}}}
  ]
}`), 0o600); err != nil {
		t.Fatalf("write jsonFile: %v", err)
	}

	checkRequests(t, []fakeRPC{
		dsPut, dsDelete, dsList, polPut, polDelete, polList, assignSet, assignDelete, assignList,
	}, []requestCase{
		{
			name: "defined-set put prefix",
			args: []string{"bgp", "policy", "defined-set", "put", "--type", "prefix", "--name", "p4", "--prefix", "10.0.0.0/8:16..24", "--prefix", "192.0.2.0/24"},
			rpc:  dsPut,
			want: &v1.BgpDefinedSetPutRequest{
				DefinedSet: &v1.BgpDefinedSet{
					Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
					Name: "p4",
					Prefixes: []*v1.BgpPrefixMatch{
						{Cidr: "10.0.0.0/8", MaskLengthMin: 16, MaskLengthMax: 24},
						{Cidr: "192.0.2.0/24"},
					},
				},
			},
		},
		{
			name: "defined-set put ext_community",
			args: []string{"bgp", "policy", "defined-set", "put", "--type", "ext_community", "--name", "rts", "--entry", "rt:65001:100"},
			rpc:  dsPut,
			want: &v1.BgpDefinedSetPutRequest{
				DefinedSet: &v1.BgpDefinedSet{
					Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_EXT_COMMUNITY,
					Name: "rts",
					List: []string{"rt:65001:100"},
				},
			},
		},
		{
			name: "defined-set put as_path regex with comma quantifiers preserved verbatim",
			args: []string{
				"bgp", "policy", "defined-set", "put",
				"--type", "as_path", "--name", "cust-as",
				"--entry", "_6500[0-9]{1,2}_",
				"--entry", "^65001_[0-9]{2,4}$",
			},
			rpc: dsPut,
			want: &v1.BgpDefinedSetPutRequest{
				DefinedSet: &v1.BgpDefinedSet{
					Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_AS_PATH,
					Name: "cust-as",
					List: []string{"_6500[0-9]{1,2}_", "^65001_[0-9]{2,4}$"},
				},
			},
		},
		{
			name: "defined-set put community regex with comma does not leak prior entries",
			args: []string{
				"bgp", "policy", "defined-set", "put",
				"--type", "community", "--name", "comm-re",
				"--entry", "^65001:[0-9]{1,3}$",
			},
			rpc: dsPut,
			want: &v1.BgpDefinedSetPutRequest{
				DefinedSet: &v1.BgpDefinedSet{
					Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_COMMUNITY,
					Name: "comm-re",
					List: []string{"^65001:[0-9]{1,3}$"},
				},
			},
		},
		{
			name: "defined-set delete",
			args: []string{"bgp", "policy", "defined-set", "delete", "--type", "prefix", "--name", "p4"},
			rpc:  dsDelete,
			want: &v1.BgpDefinedSetDeleteRequest{
				Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
				Name: "p4",
			},
		},
		{
			name: "defined-set list filtered",
			args: []string{"bgp", "policy", "defined-set", "list", "--type", "prefix"},
			rpc:  dsList,
			want: &v1.BgpDefinedSetListRequest{
				Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
			},
		},
		{
			name: "policy put inline single statement",
			args: []string{
				"bgp", "policy", "put",
				"--name", "in-pol",
				"--statement", "10",
				"--prefix-set", "p4",
				"--as-path-length", "le:5",
				"--families", "ipv4_unicast,vpnv4",
				"--disposition", "accept",
				"--local-pref", "200",
				"--med-op", "set", "--med", "50",
				"--as-prepend-asn", "65001", "--as-prepend-repeat", "2",
				"--community-op", "add", "--community-values", "65001:100,no-export",
				"--next-hop", "self",
			},
			rpc: polPut,
			want: &v1.BgpPolicyPutRequest{
				Policy: &v1.BgpRoutePolicy{
					Name: "in-pol",
					Statements: []*v1.BgpPolicyStatement{{
						Name: "10",
						Conditions: &v1.BgpPolicyConditions{
							PrefixSet:    &v1.BgpMatchSetRef{Name: "p4", Option: v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_ANY},
							AsPathLength: &v1.BgpAsPathLengthMatch{Op: v1.BgpAsPathLengthOp_BGP_AS_PATH_LENGTH_OP_LE, Value: 5},
							Families:     []string{"ipv4_unicast", "vpnv4"},
						},
						Actions: &v1.BgpPolicyActions{
							Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
							LocalPref:   proto.Uint32(200),
							Med:         &v1.BgpMedModAction{Op: v1.BgpMedModOp_BGP_MED_MOD_OP_SET, Value: 50},
							AsPrepend:   &v1.BgpAsPrependAction{Asn: 65001, Repeat: 2},
							Community:   &v1.BgpCommunityModAction{Op: v1.BgpCommunityModOp_BGP_COMMUNITY_MOD_OP_ADD, Values: []string{"65001:100", "no-export"}},
							NextHop:     "self",
						},
					}},
				},
			},
		},
		{
			name: "policy put from YAML file",
			args: []string{"bgp", "policy", "put", "--from-file", yamlFile},
			rpc:  polPut,
			want: &v1.BgpPolicyPutRequest{
				Policy: &v1.BgpRoutePolicy{
					Name: "multi-stmt",
					Statements: []*v1.BgpPolicyStatement{
						{
							Name: "10",
							Conditions: &v1.BgpPolicyConditions{
								PrefixSet: &v1.BgpMatchSetRef{Name: "p4", Option: v1.BgpMatchSetOption_BGP_MATCH_SET_OPTION_INVERT},
								Families:  []string{"ipv4_unicast"},
							},
							Actions: &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT},
						},
						{
							Name:       "20",
							Conditions: &v1.BgpPolicyConditions{},
							Actions:    &v1.BgpPolicyActions{Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT, LocalPref: proto.Uint32(300)},
						},
					},
				},
			},
		},
		{
			name: "policy put from JSON file",
			args: []string{"bgp", "policy", "put", "--from-file", jsonFile},
			rpc:  polPut,
			want: &v1.BgpPolicyPutRequest{
				Policy: &v1.BgpRoutePolicy{
					Name: "json-pol",
					Statements: []*v1.BgpPolicyStatement{{
						Name:       "10",
						Conditions: &v1.BgpPolicyConditions{},
						Actions: &v1.BgpPolicyActions{
							Disposition: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_ACCEPT,
							Med:         &v1.BgpMedModAction{Op: v1.BgpMedModOp_BGP_MED_MOD_OP_ADD, Value: -10},
						},
					}},
				},
			},
		},
		{
			name: "policy delete",
			args: []string{"bgp", "policy", "delete", "--name", "in-pol"},
			rpc:  polDelete,
			want: &v1.BgpPolicyDeleteRequest{Name: "in-pol"},
		},
		{
			name: "policy list",
			args: []string{"bgp", "policy", "list"},
			rpc:  polList,
			want: &v1.BgpPolicyListRequest{},
		},
		{
			name: "assign set with soft-reset",
			args: []string{
				"bgp", "policy", "assign", "set",
				"--target", "192.0.2.2", "--direction", "import",
				"--policy", "in-pol", "--policy", "extra-pol",
				"--default-action", "reject", "--soft-reset",
			},
			rpc: assignSet,
			want: &v1.BgpPolicyAssignmentSetRequest{
				Assignment: &v1.BgpPolicyAssignment{
					Target:        "192.0.2.2",
					Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
					Policies:      []string{"in-pol", "extra-pol"},
					DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
				},
				SoftReset: true,
			},
		},
		{
			name: "assign delete with soft-reset",
			args: []string{"bgp", "policy", "assign", "delete", "--target", "global", "--direction", "export", "--soft-reset"},
			rpc:  assignDelete,
			want: &v1.BgpPolicyAssignmentDeleteRequest{
				Target:    "global",
				Direction: v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_EXPORT,
				SoftReset: true,
			},
		},
		{
			name: "assign list",
			args: []string{"bgp", "policy", "assign", "list"},
			rpc:  assignList,
			want: &v1.BgpPolicyAssignmentListRequest{},
		},
	})
}

func TestJSONBgpPolicyCommands(t *testing.T) {
	dsList := &rpc[v1.BgpDefinedSetListRequest, v1.BgpDefinedSetListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpDefinedSetListProcedure,
		resp: &v1.BgpDefinedSetListResponse{DefinedSets: []*v1.BgpDefinedSet{{
			Type:        v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_PREFIX,
			Name:        "p4",
			Prefixes:    []*v1.BgpPrefixMatch{{Cidr: "10.0.0.0/8", MaskLengthMin: 8, MaskLengthMax: 24}},
			ConfigOwned: false,
		}}},
	}
	polList := &rpc[v1.BgpPolicyListRequest, v1.BgpPolicyListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyListProcedure,
		resp:      &v1.BgpPolicyListResponse{},
	}
	assignList := &rpc[v1.BgpPolicyAssignmentListRequest, v1.BgpPolicyAssignmentListResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpPolicyAssignmentListProcedure,
		resp: &v1.BgpPolicyAssignmentListResponse{Assignments: []*v1.BgpPolicyAssignment{{
			Target:        "global",
			Direction:     v1.BgpPolicyDirection_BGP_POLICY_DIRECTION_IMPORT,
			DefaultAction: v1.BgpRouteDisposition_BGP_ROUTE_DISPOSITION_REJECT,
			ConfigOwned:   true,
		}}},
	}
	run := vinberoCLI(t, dsList, polList, assignList)

	out, _, err := run("--json", "bgp", "policy", "defined-set", "list")
	if err != nil {
		t.Fatal(err)
	}
	var sets []map[string]any
	decodeJSON(t, out, &sets)
	if len(sets) != 1 || sets[0]["name"] != "p4" || sets[0]["config_owned"] != false {
		t.Fatalf("unexpected defined-set JSON: %s", out)
	}

	checkOutputs(t, run, []outputCase{{[]string{"--json", "bgp", "policy", "list"}, "[]\n"}})

	out, _, err = run("--json", "bgp", "policy", "assign", "list")
	if err != nil {
		t.Fatal(err)
	}
	var assigns []map[string]any
	decodeJSON(t, out, &assigns)
	if len(assigns) != 1 || assigns[0]["target"] != "global" || assigns[0]["config_owned"] != true {
		t.Fatalf("unexpected assignment JSON: %s", out)
	}
	if pols, ok := assigns[0]["policies"].([]any); !ok || len(pols) != 0 {
		t.Fatalf("empty policies should print as []: %s", out)
	}
}

func TestBgpDefinedSetPutVerbatimEntryReuseAndHelp(t *testing.T) {
	dsPut := &rpc[v1.BgpDefinedSetPutRequest, v1.BgpDefinedSetPutResponse]{
		procedure: vinberov1connect.BgpPolicyServiceBgpDefinedSetPutProcedure,
		resp: &v1.BgpDefinedSetPutResponse{DefinedSet: &v1.BgpDefinedSet{
			Type: v1.BgpDefinedSetType_BGP_DEFINED_SET_TYPE_AS_PATH,
			Name: "x",
		}},
	}
	mux := http.NewServeMux()
	dsPut.route(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	app := NewApp()
	var helpBuf bytes.Buffer
	app.Writer = &helpBuf
	if err := app.Run([]string{"vinbero", "bgp", "policy", "defined-set", "put", "--help"}); err != nil {
		t.Fatalf("help run: %v", err)
	}
	if !strings.Contains(helpBuf.String(), "--entry value [ --entry value ]") {
		t.Fatalf("unexpected --entry help formatting:\n%s", helpBuf.String())
	}

	// Reuse the same *cli.App across two runs to verify Apply allocates fresh slice state per run.
	if err := app.Run([]string{
		"vinbero", "-s", srv.URL, "bgp", "policy", "defined-set", "put",
		"--type", "as_path", "--name", "first",
		"--entry", "_6500[0-9]{1,2}_",
		"--entry", "_65010,65011_",
	}); err != nil {
		t.Fatalf("first run: %v", err)
	}
	gotFirst := dsPut.got.GetDefinedSet().GetList()
	if !slices.Equal(gotFirst, []string{"_6500[0-9]{1,2}_", "_65010,65011_"}) {
		t.Fatalf("first run entries = %q, want verbatim entries", gotFirst)
	}

	if err := app.Run([]string{
		"vinbero", "-s", srv.URL, "bgp", "policy", "defined-set", "put",
		"--type", "as_path", "--name", "second",
		"--entry", "^65001_[0-9]{2,3}$",
	}); err != nil {
		t.Fatalf("second run: %v", err)
	}
	gotSecond := dsPut.got.GetDefinedSet().GetList()
	if !slices.Equal(gotSecond, []string{"^65001_[0-9]{2,3}$"}) {
		t.Fatalf("second run entries = %q, leaked prior run state", gotSecond)
	}
}
