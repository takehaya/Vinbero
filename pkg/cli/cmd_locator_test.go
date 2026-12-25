package cli

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"google.golang.org/protobuf/proto"
)

func TestLocatorCreateRequest(t *testing.T) {
	create := &rpc[v1.LocatorCreateRequest, v1.LocatorCreateResponse]{procedure: vinberov1connect.LocatorServiceLocatorCreateProcedure}
	base := []string{"locator", "create", "--name", "LOC1", "--prefix", "fd00:1:1::/48", "--block-len", "32", "--node-len", "16", "--function-len", "16"}
	loc := func(l *v1.Locator) *v1.LocatorCreateRequest {
		l.Name, l.Prefix, l.BlockLen, l.NodeLen, l.FunctionLen = "LOC1", "fd00:1:1::/48", 32, 16, 16
		return &v1.LocatorCreateRequest{Locators: []*v1.Locator{l}}
	}
	checkRequests(t, []fakeRPC{create}, []requestCase{
		// Help: --behavior classic, no argument bits, and no auto range, so
		// that the daemon picks the default of the behavior.
		{name: "defaults", args: base,
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC})},
		{name: "uSID without an auto range leaves both bounds unset",
			args: append(base, "--behavior", "usid"),
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID})},
		{name: "only the end keeps the start at 0x10",
			args: append(base, "--function-auto-end", "0x1ff"),
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC, FunctionAutoStart: proto.Uint32(0x10), FunctionAutoEnd: proto.Uint32(0x1ff)})},
		{name: "only the start keeps the end at 0xFFFE",
			args: append(base, "--behavior", "usid", "--function-auto-start", "0x100"),
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID, FunctionAutoStart: proto.Uint32(0x100), FunctionAutoEnd: proto.Uint32(0xFFFE)})},
		{name: "an explicit 0 and 0 is sent",
			args: append(base, "--function-auto-start", "0", "--function-auto-end", "0"),
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC, FunctionAutoStart: proto.Uint32(0), FunctionAutoEnd: proto.Uint32(0)})},
		{name: "uSID with argument bits and an auto range",
			args: append(base, "--behavior", "usid", "--argument-len", "64", "--function-auto-start", "0x100", "--function-auto-end", "0x1ff"),
			want: loc(&v1.Locator{Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID, ArgumentLen: 64, FunctionAutoStart: proto.Uint32(0x100), FunctionAutoEnd: proto.Uint32(0x1ff)})},
	})
	checkRejected(t, create, []rejectCase{
		{name: "unknown behavior", args: append(base, "--behavior", "flat"), wantErr: "unknown value: flat"},
		{name: "node length is required", args: []string{"locator", "create", "--name", "L", "--prefix", "fd00::/48", "--block-len", "32", "--function-len", "16"}, wantErr: `"node-len"`},
		{name: "block length past 32 bits", args: append(base[:6:6], "--block-len", "4294967328", "--node-len", "16", "--function-len", "16"), wantErr: "--block-len"},
		{name: "auto end past 32 bits", args: append(base, "--function-auto-end", "4294967296"), wantErr: "--function-auto-end"},
	})

	run := vinberoCLI(t, create)
	create.resp = &v1.LocatorCreateResponse{Created: []*v1.Locator{{Name: "LOC1"}}}
	checkOutputs(t, run, []outputCase{{base, "Locator created: 1\n"}})
	create.resp = &v1.LocatorCreateResponse{Errors: []*v1.OperationError{{TriggerPrefix: "LOC1", Reason: "lengths must sum to 128"}}}
	if _, errOut, err := run(base...); err == nil || errOut != "Error [LOC1]: lengths must sum to 128\n" {
		t.Errorf("refused create: stderr=%q err=%v", errOut, err)
	}
}

// A delete that fails for any name exits non-zero, so scripts can tell.
func TestLocatorDelete(t *testing.T) {
	del := &rpc[v1.LocatorDeleteRequest, v1.LocatorDeleteResponse]{procedure: vinberov1connect.LocatorServiceLocatorDeleteProcedure}
	checkRequests(t, []fakeRPC{del}, []requestCase{
		{name: "delete", args: []string{"locator", "delete", "--name", "LOC1"}, want: &v1.LocatorDeleteRequest{Names: []string{"LOC1"}}},
		{name: "forced delete", args: []string{"loc", "delete", "--name", "LOC1", "--force"}, want: &v1.LocatorDeleteRequest{Names: []string{"LOC1"}, Force: true}},
	})
	run := vinberoCLI(t, del)
	del.resp = &v1.LocatorDeleteResponse{DeletedNames: []string{"LOC1"}}
	checkOutputs(t, run, []outputCase{{[]string{"locator", "delete", "--name", "LOC1"}, "Deleted: LOC1\n"}})
	del.resp = &v1.LocatorDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "LOC1", Reason: "referenced by 2 SIDs"}}}
	out, errOut, err := run("locator", "delete", "--name", "LOC1")
	if err == nil || out != "" || !strings.Contains(errOut, "LOC1") || !strings.Contains(errOut, "referenced by 2 SIDs") {
		t.Errorf("refused delete: out=%q stderr=%q err=%v", out, errOut, err)
	}
}

func TestLocatorListAndGet(t *testing.T) {
	locs := []*v1.Locator{
		{Name: "LOC1", Prefix: "fd00:1:1::/48", Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC, BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, FunctionAutoStart: proto.Uint32(0x10), FunctionAutoEnd: proto.Uint32(0xfffe)},
		{Name: "LOC2", Prefix: "fd00:2::/48", Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID, BlockLen: 32, NodeLen: 16, FunctionLen: 16, FunctionAutoStart: proto.Uint32(0xe000), FunctionAutoEnd: proto.Uint32(0xffff)},
	}
	list := &rpc[v1.LocatorListRequest, v1.LocatorListResponse]{procedure: vinberov1connect.LocatorServiceLocatorListProcedure, resp: &v1.LocatorListResponse{Locators: locs}}
	get := &rpc[v1.LocatorGetRequest, v1.LocatorGetResponse]{procedure: vinberov1connect.LocatorServiceLocatorGetProcedure, resp: &v1.LocatorGetResponse{Locator: locs[0]}}
	run := vinberoCLI(t, list, get)

	out, _, err := run("locator", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"NAME": "LOC1", "PREFIX": "fd00:1:1::/48", "BEHAVIOR": "CLASSIC", "BLOCK": "32", "NODE": "16", "FUNC": "16", "ARG": "64", "AUTO_RANGE": "0x10..0xfffe"},
		{"NAME": "LOC2", "PREFIX": "fd00:2::/48", "BEHAVIOR": "USID", "ARG": "0", "AUTO_RANGE": "0xe000..0xffff"},
	})
	checkJSON(t, run, locs, "locator", "list")

	checkOutputs(t, run, []outputCase{{[]string{"locator", "get", "--name", "LOC1"}, "Name:           LOC1\n" +
		"Prefix:         fd00:1:1::/48\n" +
		"Behavior:       CLASSIC\n" +
		"Block / Node:   32 / 16\n" +
		"Func / Arg:     16 / 64\n" +
		"Auto range:     0x10 .. 0xfffe\n"}})
	if get.got.GetName() != "LOC1" {
		t.Errorf("get asked for %q", get.got.GetName())
	}
	checkJSON(t, run, locs[0], "locator", "get", "--name", "LOC1")

	get.err = connect.NewError(connect.CodeNotFound, errors.New("locator LOC9 not found"))
	if out, _, err := run("locator", "get", "--name", "LOC9"); err == nil || !strings.Contains(err.Error(), "locator LOC9 not found") || out != "" {
		t.Errorf("missing locator: out=%q err=%v", out, err)
	}
}

// The server reports a missing locator as NotFound, so a reply that carries
// no locator is a protocol violation. Both output modes must fail the command
// instead of panicking on the nil entry or printing null.
func TestLocatorGetFailsOnMissingEntry(t *testing.T) {
	get := &rpc[v1.LocatorGetRequest, v1.LocatorGetResponse]{
		procedure: vinberov1connect.LocatorServiceLocatorGetProcedure,
		resp:      &v1.LocatorGetResponse{},
	}
	run := vinberoCLI(t, get)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "text", args: []string{"locator", "get", "--name", "LOC1"}},
		{name: "json", args: []string{"--json", "locator", "get", "--name", "LOC1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := run(tc.args...)
			if err == nil || !strings.Contains(err.Error(), "server returned no locator") {
				t.Fatalf("%v: err = %v, want one containing %q", tc.args, err, "server returned no locator")
			}
			if out != "" {
				t.Errorf("%v printed %q, want nothing", tc.args, out)
			}
		})
	}
}
