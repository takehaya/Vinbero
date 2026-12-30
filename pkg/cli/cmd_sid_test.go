package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"google.golang.org/protobuf/proto"
)

func sidCreateRPC() *rpc[v1.SidFunctionCreateRequest, v1.SidFunctionCreateResponse] {
	return &rpc[v1.SidFunctionCreateRequest, v1.SidFunctionCreateResponse]{procedure: vinberov1connect.SidFunctionServiceSidFunctionCreateProcedure}
}

func TestSidCreateRequest(t *testing.T) {
	jsonFile := filepath.Join(t.TempDir(), "aux.json")
	if err := os.WriteFile(jsonFile, []byte(`{"increment": 10}`), 0o600); err != nil {
		t.Fatal(err)
	}
	create := func(args ...string) []string { return append([]string{"sid", "create"}, args...) }
	sid := func(s *v1.SidFunction) *v1.SidFunctionCreateRequest {
		return &v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{s}}
	}
	const p = "fc00:1::1/128"
	checkRequests(t, []fakeRPC{sidCreateRPC()}, []requestCase{
		{name: "End.DT4 by its RFC name, with a flavor",
			args: create("--trigger-prefix", p, "--action", "End.DT4", "--vrf-name", "vrf100", "--flavor", "psp"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, VrfName: "vrf100", Flavor: v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP})},
		{name: "End.DT2 into a bridge",
			args: create("--trigger-prefix", p, "--action", "END_DT2", "--bd-id", "100", "--bridge-name", "br100"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2, BdId: 100, BridgeName: "br100"})},
		{name: "NEXT binding SID",
			args: create("--trigger-prefix", "fd00:1:a:b::/64", "--action", "END_B6_ENCAPS_NEXT", "--usid-block-len", "32", "--csid-len", "16", "--src-addr", "fc00::1", "--segments", "fc00::2", "--headend-mode", "H_ENCAPS_RED"),
			want: sid(&v1.SidFunction{TriggerPrefix: "fd00:1:a:b::/64", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT, UsidBlockLen: proto.Uint32(32), CsidLen: proto.Uint32(16), SrcAddr: "fc00::1", Segments: []string{"fc00::2"}, HeadendMode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED})},
		{name: "REPLACE binding SID from locator",
			args: create("--locator-ref", "L", "--action", "END_B6_ENCAPS_REPLACE", "--src-addr", "fc00::1", "--segments", "fc00::2"),
			want: sid(&v1.SidFunction{LocatorRef: &v1.LocatorRef{Name: "L"}, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE, SrcAddr: "fc00::1", Segments: []string{"fc00::2"}})},
		{name: "End.B6 policy segments and mode",
			args: create("--trigger-prefix", p, "--action", "END_B6", "--segments", "fc00::a, fc00::b", "--headend-mode", "H_INSERT_RED", "--src-addr", "fc00::1", "--dst-addr", "fc00::2"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6, Segments: []string{"fc00::a", "fc00::b"}, HeadendMode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, SrcAddr: "fc00::1", DstAddr: "fc00::2"})},
		{name: "End.X next hop and End.DX2 interface",
			args: create("--trigger-prefix", p, "--action", "END_X", "--nexthop", "fc00:23::1", "--oif", "7"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, Nexthop: "fc00:23::1", Oif: 7})},
		{name: "End.DX2V table",
			args: create("--trigger-prefix", p, "--action", "END_DX2V", "--table-id", "5"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V, TableId: 5})},
		{name: "GTP4.E source position 0 is sent, not dropped as unset",
			args: create("--trigger-prefix", "fc00:1::/56", "--action", "END_M_GTP4_E", "--args-offset", "7", "--gtp-v4-src-position", "0"),
			want: sid(&v1.SidFunction{TriggerPrefix: "fc00:1::/56", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E, ArgsOffset: 7, GtpV4SrcPosition: proto.Uint32(0)})},
		{name: "GTP4.E fixed source address leaves the position unset",
			args: create("--trigger-prefix", "fc00:1::/56", "--action", "END_M_GTP4_E", "--gtp-v4-src-addr", "192.0.2.1"),
			want: sid(&v1.SidFunction{TriggerPrefix: "fc00:1::/56", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E, GtpV4SrcAddr: "192.0.2.1"})},
		{name: "End.AS untagged L2 return circuit",
			args: create("--trigger-prefix", p, "--action", "END_AS", "--iface-in", "5", "--vlan-in", "0", "--inner-type", "l2", "--service-mac", "02:00:00:00:00:01"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS, IfaceIn: proto.Uint32(5), VlanIn: proto.Uint32(0), InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, ServiceMac: proto.String("02:00:00:00:00:01")})},
		{name: "End.AD hop-limit margin",
			args: create("--trigger-prefix", p, "--action", "END_AD", "--iface-in", "3", "--inner-type", "ipv6", "--hop-limit-margin", "2"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD, IfaceIn: proto.Uint32(3), InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6, HopLimitMargin: proto.Uint32(2)})},
		{name: "End.AN service name",
			args: create("--trigger-prefix", p, "--action", "END_AN", "--service-name", "fw1"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN, ServiceName: proto.String("fw1")})},
		{name: "REPLACE-CSID block and C-SID lengths",
			args: create("--trigger-prefix", "fd00:aaaa::/32", "--action", "END_REPLACE", "--usid-block-len", "32", "--csid-len", "16"),
			want: sid(&v1.SidFunction{TriggerPrefix: "fd00:aaaa::/32", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, UsidBlockLen: proto.Uint32(32), CsidLen: proto.Uint32(16)})},
		{name: "End.LBS target block",
			args: create("--trigger-prefix", "fd00:aaaa::/32", "--action", "END_LBS", "--target-block", "fd00:bbbb::/32"),
			want: sid(&v1.SidFunction{TriggerPrefix: "fd00:aaaa::/32", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, TargetBlock: proto.String("fd00:bbbb::/32")})},
		{name: "locator-minted SID with a pinned function",
			args: create("--locator-ref", "LOC1", "--locator-function", "0x40", "--action", "END_DT4", "--vrf-name", "vrf100"),
			want: sid(&v1.SidFunction{LocatorRef: &v1.LocatorRef{Name: "LOC1", Function: proto.Uint32(0x40)}, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, VrfName: "vrf100"})},
		{name: "locator-minted SID with an auto-allocated function",
			args: create("--locator-ref", "LOC1", "--action", "END"),
			want: sid(&v1.SidFunction{LocatorRef: &v1.LocatorRef{Name: "LOC1"}, Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END})},
		{name: "plugin slot with a hex aux payload",
			args: create("--trigger-prefix", p, "--action", "32", "--plugin-aux-hex", "0a0B"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: 32, PluginAuxRaw: []byte{0x0a, 0x0b}})},
		{name: "hex aux payload of exactly 256 bytes",
			args: create("--trigger-prefix", p, "--action", "32", "--plugin-aux-hex", strings.Repeat("ab", 256)),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: 32, PluginAuxRaw: []byte(strings.Repeat("\xab", 256))})},
		{name: "inline JSON aux payload",
			args: create("--trigger-prefix", p, "--action", "32", "--plugin-aux-json", `{"increment": 10}`),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: 32, PluginAuxJson: `{"increment": 10}`})},
		{name: "JSON aux payload from a file",
			args: create("--trigger-prefix", p, "--action", "32", "--plugin-aux-json-file", jsonFile),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: 32, PluginAuxJson: `{"increment": 10}`})},
		{name: "aux index from plugin aux alloc",
			args: create("--trigger-prefix", p, "--action", "32", "--plugin-aux-index", "7"),
			want: sid(&v1.SidFunction{TriggerPrefix: p, Action: 32, PluginAuxIndex: 7})},
	})
}

func TestSidCreateRejected(t *testing.T) {
	create := func(args ...string) []string {
		return append([]string{"sid", "create", "--action", "32"}, args...)
	}
	withPrefix := func(args ...string) []string {
		return create(append([]string{"--trigger-prefix", "fc00::1/128"}, args...)...)
	}
	checkRejected(t, sidCreateRPC(), []rejectCase{
		{name: "action is required", args: []string{"sid", "create", "--trigger-prefix", "fc00::1/128"}, wantErr: `"action"`},
		{name: "unknown action", args: []string{"sid", "create", "--trigger-prefix", "fc00::1/128", "--action", "END_BOGUS"}, wantErr: "unknown value: END_BOGUS"},
		{name: "unknown flavor", args: withPrefix("--flavor", "XSP"), wantErr: "unknown value: XSP"},
		{name: "unknown headend mode", args: withPrefix("--headend-mode", "H_BOGUS"), wantErr: "unknown value: H_BOGUS"},
		{name: "unknown proxy inner type", args: withPrefix("--inner-type", "ipx"), wantErr: "unknown value: ipx"},
		{name: "neither trigger prefix nor locator", args: create(), wantErr: "either --trigger-prefix or --locator-ref"},
		{name: "trigger prefix and locator", args: withPrefix("--locator-ref", "LOC1"), wantErr: "mutually exclusive"},
		{name: "locator function without a locator", args: withPrefix("--locator-function", "64"), wantErr: "--locator-function requires --locator-ref"},
		{name: "locator function past 32 bits", args: create("--locator-ref", "LOC1", "--locator-function", "4294967296"), wantErr: "--locator-function"},
		{name: "iface-in past 32 bits", args: withPrefix("--iface-in", "4294967296"), wantErr: "--iface-in"},
		{name: "aux hex that is not hex", args: withPrefix("--plugin-aux-hex", "zz"), wantErr: "invalid plugin-aux-hex"},
		{name: "aux hex over 256 bytes", args: withPrefix("--plugin-aux-hex", strings.Repeat("ab", 257)), wantErr: "257 bytes, max 256"},
		{name: "inline JSON and JSON file", args: withPrefix("--plugin-aux-json", "{}", "--plugin-aux-json-file", "aux.json"), wantErr: "mutually exclusive"},
		{name: "missing JSON file", args: withPrefix("--plugin-aux-json-file", filepath.Join(t.TempDir(), "missing.json")), wantErr: "missing.json"},
		{name: "hex and JSON", args: withPrefix("--plugin-aux-hex", "01", "--plugin-aux-json", "{}"), wantErr: "mutually exclusive"},
		{name: "aux index and hex", args: withPrefix("--plugin-aux-index", "7", "--plugin-aux-hex", "01"), wantErr: "--plugin-aux-index is mutually exclusive"},
		{name: "aux index and JSON", args: withPrefix("--plugin-aux-index", "7", "--plugin-aux-json", "{}"), wantErr: "--plugin-aux-index is mutually exclusive"},
	})
}

// A create reports the count of created SIDs, and a per-SID error goes to
// stderr with its prefix and fails the command.
func TestSidCreateResult(t *testing.T) {
	create := sidCreateRPC()
	run := vinberoCLI(t, create)
	args := []string{"sid", "create", "--trigger-prefix", "fc00::1/128", "--action", "END"}

	create.resp = &v1.SidFunctionCreateResponse{Created: []*v1.SidFunction{{TriggerPrefix: "fc00::1/128"}}}
	out, _, err := run(args...)
	if err != nil || out != "SID function created: 1\n" {
		t.Errorf("success: out=%q err=%v", out, err)
	}

	create.resp = &v1.SidFunctionCreateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "fc00::1/128", Reason: "prefix already in use"}}}
	out, errOut, err := run(args...)
	if err == nil || !strings.Contains(err.Error(), "1 error(s)") {
		t.Errorf("per-SID error: err = %v, want a failure", err)
	}
	if out != "" || errOut != "Error [fc00::1/128]: prefix already in use\n" {
		t.Errorf("per-SID error: stdout=%q stderr=%q", out, errOut)
	}

	create.resp, create.err = nil, connect.NewError(connect.CodeUnavailable, nil)
	if _, _, err := run(args...); err == nil {
		t.Error("an RPC failure was not reported")
	}
}

func TestSidListAndGet(t *testing.T) {
	sids := []*v1.SidFunction{
		{TriggerPrefix: "fc00:1::1/128", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4, Flavor: v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP, VrfName: "vrf100"},
		{TriggerPrefix: "fc00:2::/48", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2, Flavor: v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE, BdId: 100, BridgeName: "br100"},
		{TriggerPrefix: "fc00:3::5/128", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS, Oif: 4, IfaceIn: proto.Uint32(0), InnerType: v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4},
		{TriggerPrefix: "fc00:4::/64", Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V, TableId: 5, Oif: 9},
	}
	list := &rpc[v1.SidFunctionListRequest, v1.SidFunctionListResponse]{procedure: vinberov1connect.SidFunctionServiceSidFunctionListProcedure,
		resp: &v1.SidFunctionListResponse{SidFunctions: sids}}
	get := &rpc[v1.SidFunctionGetRequest, v1.SidFunctionGetResponse]{procedure: vinberov1connect.SidFunctionServiceSidFunctionGetProcedure,
		resp: &v1.SidFunctionGetResponse{SidFunction: sids[2]}}
	run := vinberoCLI(t, list, get)

	out, _, err := run("sid", "list")
	if err != nil {
		t.Fatal(err)
	}
	// NONE and UNSPECIFIED render empty; IFACE_IN is empty only when unset,
	// since 0 is a valid return circuit.
	checkRows(t, out, []map[string]string{
		{"TRIGGER PREFIX": "fc00:1::1/128", "ACTION": "END_DT4", "FLAVOR": "PSP", "VRF": "vrf100", "BD_ID": "0", "BRIDGE": "", "OIF": "0", "TABLE_ID": "0", "IFACE_IN": "", "INNER": ""},
		{"TRIGGER PREFIX": "fc00:2::/48", "ACTION": "END_DT2", "FLAVOR": "", "VRF": "", "BD_ID": "100", "BRIDGE": "br100"},
		{"TRIGGER PREFIX": "fc00:3::5/128", "ACTION": "END_AS", "OIF": "4", "IFACE_IN": "0", "INNER": "ipv4"},
		{"TRIGGER PREFIX": "fc00:4::/64", "ACTION": "END_DX2V", "OIF": "9", "TABLE_ID": "5"},
	})

	checkJSON(t, run, sids, "sid", "list")

	// get always prints the SID as JSON.
	out, _, err = run("sid", "get", "--trigger-prefix", "fc00:3::5/128")
	if err != nil {
		t.Fatal(err)
	}
	if get.got.GetTriggerPrefix() != "fc00:3::5/128" {
		t.Errorf("get asked for %q", get.got.GetTriggerPrefix())
	}
	var got v1.SidFunction
	decodeJSON(t, out, &got)
	if !proto.Equal(&got, sids[2]) {
		t.Errorf("get printed %v, want %v", &got, sids[2])
	}
}

func TestSidDeleteAndFlush(t *testing.T) {
	del := &rpc[v1.SidFunctionDeleteRequest, v1.SidFunctionDeleteResponse]{procedure: vinberov1connect.SidFunctionServiceSidFunctionDeleteProcedure,
		resp: &v1.SidFunctionDeleteResponse{DeletedTriggerPrefixes: []string{"fc00::1/128"}}}
	flush := &rpc[v1.SidFunctionFlushRequest, v1.SidFunctionFlushResponse]{procedure: vinberov1connect.SidFunctionServiceSidFunctionFlushProcedure,
		resp: &v1.SidFunctionFlushResponse{DeletedCount: 3}}
	run := vinberoCLI(t, del, flush)

	checkOutputs(t, run, []outputCase{{[]string{"sid", "delete", "--trigger-prefix", "fc00::1/128"}, "Deleted: fc00::1/128\n"}})
	if want := (&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{"fc00::1/128"}}); !proto.Equal(del.got, want) {
		t.Errorf("delete sent %v, want %v", del.got, want)
	}

	// A per-prefix error is printed and fails the command instead of exiting 0.
	del.resp = &v1.SidFunctionDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "fc00::1/128", Reason: "refused"}}}
	refusedOut, errOut, refusedErr := run("sid", "delete", "--trigger-prefix", "fc00::1/128")
	if refusedErr == nil || !strings.Contains(refusedErr.Error(), "1 error(s)") {
		t.Errorf("refused delete: err = %v, want a failure", refusedErr)
	}
	if refusedOut != "" || errOut != "Error [fc00::1/128]: refused\n" {
		t.Errorf("refused delete: stdout=%q stderr=%q", refusedOut, errOut)
	}

	out, _, err := run("sid", "flush", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	// Flush leaves plugin-owned aux entries behind; the output says so.
	wantLines(t, out, "Flushed 3 SID functions\n", "NOT freed", "`vinbero plugin aux free", "`vinbero plugin aux list`")

	checkRejected(t, flush, []rejectCase{{name: "flush needs --yes", args: []string{"sid", "flush"}, wantErr: `"yes"`}})
}
