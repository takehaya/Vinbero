package cli

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestVrfBgpBindAndUnbind(t *testing.T) {
	bind := &rpc[v1.VrfBgpBindRequest, v1.VrfBgpBindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpBindProcedure,
		resp: &v1.VrfBgpBindResponse{Bound: []*v1.VrfBgpBinding{{VrfName: "tenant-a"}}}}
	unbind := &rpc[v1.VrfBgpUnbindRequest, v1.VrfBgpUnbindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpUnbindProcedure,
		resp: &v1.VrfBgpUnbindResponse{UnboundVrfNames: []string{"tenant-a"}}}

	checkRequests(t, []fakeRPC{bind, unbind}, []requestCase{
		{name: "bind with legacy lists and families", rpc: bind,
			args: []string{"vrf-bgp", "bind", "--vrf", "tenant-a",
				"--import-rts", "65000:1, 65000:2", "--export-rts", "65000:3",
				"--rt", "vpnv4:65000:200:import", "--rt", "mup_ipv4:100:6000:export",
				"--default-locator", "loc1", "--rd", "65100:200",
				"--redistribute", "connected, static", "--max-prefixes", "1000",
				"--mup-gtp4-source-prefix", "fc00:1::/96", "--endpoint-behavior", "0x8001"},
			want: &v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
				VrfName:        "tenant-a",
				ImportRts:      []string{"65000:1", "65000:2"},
				ExportRts:      []string{"65000:3"},
				DefaultLocator: "loc1",
				Rd:             "65100:200",
				Redistribute:   []string{"connected", "static"},
				MaxPrefixes:    1000,
				Families: map[string]*v1.VrfBgpFamily{
					"vpnv4":    {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}}},
					"mup_ipv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "100:6000", Direction: "export"}}},
				},
				MupGtp4SourcePrefix: "fc00:1::/96",
				EndpointBehavior:    0x8001,
			}}}},
		{name: "bind without RTs", rpc: bind, args: []string{"vrf-bgp", "bind", "--vrf", "tenant-b"},
			want: &v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{VrfName: "tenant-b"}}}},
		{name: "unbind", rpc: unbind, args: []string{"vrf-bgp", "unbind", "--vrf", "tenant-a"},
			want: &v1.VrfBgpUnbindRequest{VrfNames: []string{"tenant-a"}}},
	})

	checkOutputs(t, vinberoCLI(t, bind, unbind), []outputCase{
		{[]string{"vrf-bgp", "bind", "--vrf", "tenant-a"}, "VrfBgpBinding bound: 1\n"},
		{[]string{"vrf-bgp", "unbind", "--vrf", "tenant-a"}, "Unbound: tenant-a\n"},
	})

	checkRejected(t, bind, []rejectCase{
		{name: "vrf is required", args: []string{"vrf-bgp", "bind"}, wantErr: `"vrf"`},
		{name: "rt that is only a family", args: []string{"vrf-bgp", "bind", "--vrf", "v", "--rt", "vpnv4"}, wantErr: "want FAMILY:RT"},
		{name: "rt that is not a pair", args: []string{"vrf-bgp", "bind", "--vrf", "v", "--rt", "vpnv4:65000"}, wantErr: "want ASN:value or IP:value"},
		{name: "rt direction without an RT", args: []string{"vrf-bgp", "bind", "--vrf", "v", "--rt", "vpnv4:65000:import"}, wantErr: "direction without an RT"},
		{name: "max-prefixes past 32 bits", args: []string{"vrf-bgp", "bind", "--vrf", "v", "--max-prefixes", "4294967296"}, wantErr: "--max-prefixes"},
		{name: "endpoint behavior outside the plugin range", args: []string{"vrf-bgp", "bind", "--vrf", "v", "--endpoint-behavior", "0x7FFF"}, wantErr: "--endpoint-behavior"},
	})
}

// A binding the server refused fails the command rather than exiting 0.
func TestVrfBgpBindReportsServerRefusal(t *testing.T) {
	bind := &rpc[v1.VrfBgpBindRequest, v1.VrfBgpBindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpBindProcedure,
		resp: &v1.VrfBgpBindResponse{Errors: []*v1.OperationError{{TriggerPrefix: "tenant-a", Reason: "unknown VRF"}}}}
	out, errOut, err := vinberoCLI(t, bind)("vrf-bgp", "bind", "--vrf", "tenant-a")
	if err == nil {
		t.Fatalf("bind reported success for a refused binding: stdout=%q stderr=%q", out, errOut)
	}
	if out != "" || errOut != "Error [tenant-a]: unknown VRF\n" {
		t.Errorf("stdout=%q stderr=%q, want the per-binding error only", out, errOut)
	}
}

// unbind reports the VRFs the server could not remove and exits non-zero.
func TestVrfBgpUnbindReportsErrors(t *testing.T) {
	unbind := &rpc[v1.VrfBgpUnbindRequest, v1.VrfBgpUnbindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpUnbindProcedure}
	run := vinberoCLI(t, unbind)
	unbind.resp = &v1.VrfBgpUnbindResponse{Errors: []*v1.OperationError{{TriggerPrefix: "tenant-a", Reason: "still referenced"}}}
	out, _, err := run("vrf-bgp", "unbind", "--vrf", "tenant-a")
	if err == nil {
		t.Fatalf("unbind reported success: stdout=%q", out)
	}
	if out != "error: tenant-a: still referenced\n" {
		t.Errorf("stdout = %q, want the failing VRF named", out)
	}
}

func TestVrfBgpListTable(t *testing.T) {
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure,
		resp: &v1.VrfBgpListResponse{Bindings: []*v1.VrfBgpBinding{
			{
				VrfName: "tenant-a", Rd: "65100:200", MaxPrefixes: 100, DefaultLocator: "loc1",
				Redistribute: []string{"connected", "static"},
				Families: map[string]*v1.VrfBgpFamily{
					"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}, {Rt: "65000:201"}}},
				},
				EndpointBehavior: 0x8001,
			},
			{VrfName: "tenant-b", Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:300"}}},
				"evpn":  {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "import"}}},
			}},
		}}}
	run := vinberoCLI(t, list)
	out, _, err := run("vrf-bgp", "list")
	if err != nil {
		t.Fatal(err)
	}
	// Families are listed alphabetically whatever the server sent them in;
	// an empty direction is shown as both.
	checkRows(t, out, []map[string]string{
		{"VRF": "tenant-a", "RD": "65100:200", "FAMILIES": "vpnv4=[65000:200(import),65000:201(both)]",
			"REDISTRIBUTE": "connected,static", "MAX_PFX": "100", "DEFAULT_LOCATOR": "loc1", "ENDPOINT_BEHAVIOR": "0x8001"},
		{"VRF": "tenant-b", "FAMILIES": "evpn=[65000:100(import)]; vpnv4=[65000:300(both)]",
			"REDISTRIBUTE": "", "MAX_PFX": "0", "ENDPOINT_BEHAVIOR": "-"},
	})
	checkJSON(t, run, list.resp.Bindings, "vrf-bgp", "list")
}

// update is a patch: a flag the caller passed wins, an empty or zero value
// included (--rt has no empty form), and every flag the caller did not pass
// keeps the stored value. The
// RT inputs are one group, so touching any of them replaces the stored families
// and legacy lists instead of merging with them.
func TestVrfBgpUpdatePatchesOnlyPassedFlags(t *testing.T) {
	prior := &v1.VrfBgpBinding{
		VrfName:             "tenant-a",
		ImportRts:           []string{"65000:1"},
		ExportRts:           []string{"65000:2"},
		DefaultLocator:      "loc1",
		Rd:                  "65100:200",
		Redistribute:        []string{"connected"},
		MaxPrefixes:         100,
		MupGtp4SourcePrefix: "fc00:1::/96",
		EndpointBehavior:    0x8001,
		Families: map[string]*v1.VrfBgpFamily{
			"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}}},
			"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:201"}}},
		},
	}
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure,
		resp: &v1.VrfBgpListResponse{Bindings: []*v1.VrfBgpBinding{{VrfName: "tenant-z", Rd: "65100:1"}, prior}}}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure,
		resp: &v1.UpdateBindingResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}

	full := func(mutate func(*v1.VrfBgpBinding)) *v1.UpdateBindingRequest {
		binding := &v1.VrfBgpBinding{
			VrfName:             "tenant-a",
			ImportRts:           []string{"65000:1"},
			ExportRts:           []string{"65000:2"},
			DefaultLocator:      "loc1",
			Rd:                  "65100:200",
			Redistribute:        []string{"connected"},
			MaxPrefixes:         100,
			MupGtp4SourcePrefix: "fc00:1::/96",
			EndpointBehavior:    0x8001,
			Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}}},
				"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:201"}}},
			},
		}
		mutate(binding)
		return &v1.UpdateBindingRequest{Binding: binding}
	}

	clearRTs := func(b *v1.VrfBgpBinding) { b.ImportRts, b.ExportRts, b.Families = nil, nil, nil }

	// One flag at a time, so a flag whose guard looks at another one is seen
	// both when it is passed and when it is not.
	var single []requestCase
	for _, tc := range []struct {
		flag, value string
		mutate      func(*v1.VrfBgpBinding)
	}{
		{"--rd", "65100:999", func(b *v1.VrfBgpBinding) { b.Rd = "65100:999" }},
		{"--rd", "", func(b *v1.VrfBgpBinding) { b.Rd = "" }},
		{"--default-locator", "loc2", func(b *v1.VrfBgpBinding) { b.DefaultLocator = "loc2" }},
		{"--default-locator", "", func(b *v1.VrfBgpBinding) { b.DefaultLocator = "" }},
		{"--redistribute", "static", func(b *v1.VrfBgpBinding) { b.Redistribute = []string{"static"} }},
		{"--redistribute", "", func(b *v1.VrfBgpBinding) { b.Redistribute = nil }},
		{"--max-prefixes", "7", func(b *v1.VrfBgpBinding) { b.MaxPrefixes = 7 }},
		{"--max-prefixes", "0", func(b *v1.VrfBgpBinding) { b.MaxPrefixes = 0 }},
		{"--mup-gtp4-source-prefix", "fc00:2::/96", func(b *v1.VrfBgpBinding) { b.MupGtp4SourcePrefix = "fc00:2::/96" }},
		{"--mup-gtp4-source-prefix", "", func(b *v1.VrfBgpBinding) { b.MupGtp4SourcePrefix = "" }},
		{"--endpoint-behavior", "0x8002", func(b *v1.VrfBgpBinding) { b.EndpointBehavior = 0x8002 }},
		{"--endpoint-behavior", "0", func(b *v1.VrfBgpBinding) { b.EndpointBehavior = 0 }},
		{"--endpoint-behavior", "", func(b *v1.VrfBgpBinding) { b.EndpointBehavior = 0 }},
	} {
		single = append(single, requestCase{name: tc.flag + "=" + tc.value, rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", tc.flag, tc.value}, want: full(tc.mutate)})
	}
	checkRequests(t, []fakeRPC{list, update}, single)

	checkRequests(t, []fakeRPC{list, update}, []requestCase{
		// --endpoint-behavior 0 is an explicit return to the built-in behavior,
		// not an omitted flag.
		{name: "rd and endpoint behavior replaced", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--rd", "65100:999", "--endpoint-behavior", "0"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.Rd = "65100:999"
				b.EndpointBehavior = 0
			})},
		// Each legacy list alone also counts as touching the RT group.
		{name: "import list replaced", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--import-rts", "65000:9"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.ImportRts = []string{"65000:9"}
				b.ExportRts = nil
				b.Families = nil
			})},
		{name: "export list replaced", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--export-rts", "65000:8"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.ImportRts = nil
				b.ExportRts = []string{"65000:8"}
				b.Families = nil
			})},
		{name: "route targets cleared through the import list", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--import-rts", ""}, want: full(clearRTs)},
		{name: "route targets cleared through the export list", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--export-rts", ""}, want: full(clearRTs)},
		// Touching --rt replaces the family map and clears the legacy lists,
		// which the caller did not pass.
		{name: "families replaced", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--rt", "vpnv4:65000:999"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.ImportRts = nil
				b.ExportRts = nil
				b.Families = map[string]*v1.VrfBgpFamily{
					"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:999"}}},
				}
			})},
		{name: "another family replaces the stored one", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--rt", "evpn:65000:999"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.ImportRts = nil
				b.ExportRts = nil
				b.Families = map[string]*v1.VrfBgpFamily{
					"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:999"}}},
				}
			})},
		{name: "every route target flag together", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a", "--import-rts", "65000:9", "--export-rts", "65000:8",
				"--rt", "evpn:65000:999", "--rt", "vpnv6:65000:998"},
			want: full(func(b *v1.VrfBgpBinding) {
				b.ImportRts = []string{"65000:9"}
				b.ExportRts = []string{"65000:8"}
				b.Families = map[string]*v1.VrfBgpFamily{
					"evpn":  {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:999"}}},
					"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:998"}}},
				}
			})},
		{name: "no flag keeps everything", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-a"},
			want: full(func(*v1.VrfBgpBinding) {})},
		// No prior binding: nothing to preserve.
		{name: "no prior binding", rpc: update,
			args: []string{"vrf-bgp", "update", "--vrf", "tenant-b"},
			want: &v1.UpdateBindingRequest{Binding: &v1.VrfBgpBinding{VrfName: "tenant-b"}}},
	})

	run := vinberoCLI(t, list, update)
	checkOutputs(t, run, []outputCase{
		{[]string{"vrf-bgp", "update", "--vrf", "tenant-a", "--rd", "65100:999"}, "Updated: tenant-a\n"},
	})
	checkJSON(t, run, &v1.VrfBgpBinding{VrfName: "tenant-a"}, "vrf-bgp", "update", "--vrf", "tenant-a")
}

// Flags that cannot be parsed stop update before it reads or writes
// anything.
func TestVrfBgpUpdateRejectsBadFlags(t *testing.T) {
	for _, r := range []fakeRPC{
		&rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure},
		&rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure},
	} {
		checkRejected(t, r, []rejectCase{
			{name: "rt that is only a family", args: []string{"vrf-bgp", "update", "--vrf", "v", "--rt", "vpnv4"}, wantErr: "want FAMILY:RT"},
			{name: "endpoint behavior outside the plugin range", args: []string{"vrf-bgp", "update", "--vrf", "v", "--endpoint-behavior", "0x7FFF"}, wantErr: "--endpoint-behavior"},
			{name: "max-prefixes past 32 bits", args: []string{"vrf-bgp", "update", "--vrf", "v", "--max-prefixes", "4294967296"}, wantErr: "--max-prefixes"},
		})
	}
}

// A failure to read the stored binding stops the update before it is sent:
// patching against an unknown prior state could clear fields it cannot see.
func TestVrfBgpUpdateStopsWhenPriorStateIsUnknown(t *testing.T) {
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure, err: errors.New("list unavailable")}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure}
	_, _, err := vinberoCLI(t, list, update)("vrf-bgp", "update", "--vrf", "tenant-a", "--rd", "65100:999")
	if err == nil || !strings.Contains(err.Error(), "fetch prior binding state: ") || !strings.Contains(err.Error(), "list unavailable") {
		t.Fatalf("err = %v, want the failed read of the prior binding", err)
	}
	if update.request() != nil {
		t.Errorf("update was sent: %v", update.request())
	}
}

func TestVrfBgpRouteTargetCommands(t *testing.T) {
	add := &rpc[v1.AddRouteTargetRequest, v1.AddRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceAddRouteTargetProcedure,
		resp: &v1.AddRouteTargetResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}
	remove := &rpc[v1.RemoveRouteTargetRequest, v1.RemoveRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveRouteTargetProcedure,
		resp: &v1.RemoveRouteTargetResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}
	list := &rpc[v1.ListRouteTargetsRequest, v1.ListRouteTargetsResponse]{procedure: vinberov1connect.VrfBgpServiceListRouteTargetsProcedure,
		resp: &v1.ListRouteTargetsResponse{Families: []*v1.FamilyRouteTargets{
			{Family: "vpnv4", RouteTargets: []*v1.VrfBgpRouteTarget{
				{Rt: "65000:200", Direction: "import"},
				{Rt: "65000:201", Direction: "export"},
			}},
		}}}
	batch := &rpc[v1.BatchModifyRouteTargetsRequest, v1.BatchModifyRouteTargetsResponse]{procedure: vinberov1connect.VrfBgpServiceBatchModifyRouteTargetsProcedure,
		resp: &v1.BatchModifyRouteTargetsResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}
	rpcs := []fakeRPC{add, remove, list, batch}

	opsFile := writeTemp(t, "ops.yaml", "ops:\n  - kind: add\n    family: vpnv4\n    rt: \"65000:200\"\n    direction: import\n  - kind: remove\n    family: vpnv4\n    rt: \"65000:200\"\n")

	checkRequests(t, rpcs, []requestCase{
		{name: "rt add defaults to both directions", rpc: add,
			args: []string{"vrf-bgp", "rt", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200"},
			want: &v1.AddRouteTargetRequest{VrfName: "tenant-a", Family: "vpnv4",
				RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "both"}}},
		{name: "rt add with a direction", rpc: add,
			args: []string{"vrf-bgp", "rt", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200", "--direction", "import"},
			want: &v1.AddRouteTargetRequest{VrfName: "tenant-a", Family: "vpnv4",
				RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "import"}}},
		{name: "rt remove", rpc: remove,
			args: []string{"vrf-bgp", "rt", "remove", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200", "--direction", "export"},
			want: &v1.RemoveRouteTargetRequest{VrfName: "tenant-a", Family: "vpnv4", Rt: "65000:200", Direction: "export"}},
		{name: "rt list with filters", rpc: list,
			args: []string{"vrf-bgp", "rt", "list", "--vrf", "tenant-a", "--family", "vpnv4", "--direction", "import"},
			want: &v1.ListRouteTargetsRequest{VrfName: "tenant-a", Family: "vpnv4", Direction: "import"}},
		{name: "rt batch keeps file order", rpc: batch,
			args: []string{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", opsFile},
			want: &v1.BatchModifyRouteTargetsRequest{VrfName: "tenant-a", Ops: []*v1.RouteTargetOp{
				{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "import"}},
				{Kind: v1.RouteTargetOp_KIND_REMOVE, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200"}},
			}}},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"vrf-bgp", "rt", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200"}, "Added: tenant-a\n"},
		{[]string{"vrf-bgp", "rt", "remove", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200"}, "Removed: tenant-a\n"},
		{[]string{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", opsFile}, "Batched: tenant-a\n"},
	})

	out, _, err := run("vrf-bgp", "rt", "list", "--vrf", "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"FAMILY": "vpnv4", "RT": "65000:200", "DIRECTION": "import"},
		{"FAMILY": "vpnv4", "RT": "65000:201", "DIRECTION": "export"},
	})
	checkJSON(t, run, list.resp.Families, "vrf-bgp", "rt", "list", "--vrf", "tenant-a")
	checkJSON(t, run, &v1.VrfBgpBinding{VrfName: "tenant-a"}, "vrf-bgp", "rt", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200")

	checkRejected(t, batch, []rejectCase{
		{name: "ops file missing", args: []string{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", filepath.Join(t.TempDir(), "missing.yaml")}, wantErr: "read "},
	})
	badFile := writeTemp(t, "bad.yaml", "ops: [\n")
	kindFile := writeTemp(t, "kind.yaml", "ops:\n  - kind: toggle\n    family: vpnv4\n    rt: \"65000:200\"\n")
	checkRejected(t, batch, []rejectCase{
		{name: "ops file unparsable", args: []string{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", badFile}, wantErr: "parse "},
		{name: "unknown op kind", args: []string{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", kindFile}, wantErr: "ops[0]"},
	})
}

func TestVrfBgpFamilyCommands(t *testing.T) {
	add := &rpc[v1.AddFamilyRequest, v1.AddFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceAddFamilyProcedure,
		resp: &v1.AddFamilyResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}
	remove := &rpc[v1.RemoveFamilyRequest, v1.RemoveFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveFamilyProcedure,
		resp: &v1.RemoveFamilyResponse{Binding: &v1.VrfBgpBinding{VrfName: "tenant-a"}}}

	checkRequests(t, []fakeRPC{add, remove}, []requestCase{
		// --rt on `family add` omits the family token because --family names it;
		// the last colon-separated token is a direction only when it is a
		// direction word, so an IP-form RT survives whole.
		{name: "add family with initial RTs", rpc: add,
			args: []string{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "vpnv4",
				"--rt", "65000:200:import", "--rt", "10.0.0.1:200"},
			want: &v1.AddFamilyRequest{VrfName: "tenant-a", Family: "vpnv4", Config: &v1.VrfBgpFamily{
				RouteTargets: []*v1.VrfBgpRouteTarget{
					{Rt: "65000:200", Direction: "import"},
					{Rt: "10.0.0.1:200"},
				},
			}}},
		{name: "add empty family", rpc: add,
			args: []string{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "evpn"},
			want: &v1.AddFamilyRequest{VrfName: "tenant-a", Family: "evpn", Config: &v1.VrfBgpFamily{}}},
		{name: "remove family", rpc: remove,
			args: []string{"vrf-bgp", "family", "remove", "--vrf", "tenant-a", "--family", "evpn"},
			want: &v1.RemoveFamilyRequest{VrfName: "tenant-a", Family: "evpn"}},
	})

	run := vinberoCLI(t, add, remove)
	checkOutputs(t, run, []outputCase{
		{[]string{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "vpnv4"}, "AddedFamily: tenant-a\n"},
		{[]string{"vrf-bgp", "family", "remove", "--vrf", "tenant-a", "--family", "evpn"}, "RemovedFamily: tenant-a\n"},
	})

	checkRejected(t, add, []rejectCase{
		{name: "rt without a colon", args: []string{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "import"}, wantErr: "want ASN:value"},
		{name: "direction without an RT", args: []string{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:import"}, wantErr: "direction without an RT"},
	})
}

// splitRTAndDirection peels only a trailing direction word; the rest of the
// colon-separated input is the RT.
func TestSplitRTAndDirection(t *testing.T) {
	for _, tc := range []struct {
		in, rt, dir string
		wantErr     string
	}{
		{in: "65000:200", rt: "65000:200"},
		{in: "65000:200:import", rt: "65000:200", dir: "import"},
		{in: "65000:200:BOTH", rt: "65000:200", dir: "both"},
		{in: "10.0.0.1:200", rt: "10.0.0.1:200"},
		// An empty last part is not a direction; the daemon refuses the RT.
		{in: "65000:200:", rt: "65000:200:"},
		{in: "10.0.0.1:200:export", rt: "10.0.0.1:200", dir: "export"},
		{in: "65000", wantErr: "want ASN:value or IP:value"},
		{in: "import", wantErr: "want ASN:value or IP:value"},
		{in: "65000:import", wantErr: "direction without an RT"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			rt, dir, err := splitRTAndDirection(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got rt=%q dir=%q err=%v, want an error containing %q", rt, dir, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if rt != tc.rt || dir != tc.dir {
				t.Errorf("got (%q, %q), want (%q, %q)", rt, dir, tc.rt, tc.dir)
			}
		})
	}
}

// The server's answer is the command's result: a failing RPC exits non-zero
// for every vrf-bgp verb that sends one RPC. update reads before it writes;
// TestVrfBgpUpdateStopsWhenPriorStateIsUnknown and
// TestVrfBgpUpdateFailsWhenUpdateRPCFails cover its two failures.
func TestVrfBgpCommandsFailWhenTheServerDoes(t *testing.T) {
	err := errors.New("vrf-bgp service unavailable")
	rpcs := []fakeRPC{
		&rpc[v1.VrfBgpBindRequest, v1.VrfBgpBindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpBindProcedure, err: err},
		&rpc[v1.VrfBgpUnbindRequest, v1.VrfBgpUnbindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpUnbindProcedure, err: err},
		&rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure, err: err},
		&rpc[v1.AddRouteTargetRequest, v1.AddRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceAddRouteTargetProcedure, err: err},
		&rpc[v1.RemoveRouteTargetRequest, v1.RemoveRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveRouteTargetProcedure, err: err},
		&rpc[v1.ListRouteTargetsRequest, v1.ListRouteTargetsResponse]{procedure: vinberov1connect.VrfBgpServiceListRouteTargetsProcedure, err: err},
		&rpc[v1.BatchModifyRouteTargetsRequest, v1.BatchModifyRouteTargetsResponse]{procedure: vinberov1connect.VrfBgpServiceBatchModifyRouteTargetsProcedure, err: err},
		&rpc[v1.AddFamilyRequest, v1.AddFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceAddFamilyProcedure, err: err},
		&rpc[v1.RemoveFamilyRequest, v1.RemoveFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveFamilyProcedure, err: err},
	}
	opsFile := writeTemp(t, "ops.yaml", "ops:\n  - kind: add\n    family: vpnv4\n    rt: \"65000:200\"\n")
	checkFails(t, vinberoCLI(t, rpcs...), err, [][]string{
		{"vrf-bgp", "bind", "--vrf", "tenant-a"},
		{"vrf-bgp", "unbind", "--vrf", "tenant-a"},
		{"vrf-bgp", "list"},
		{"vrf-bgp", "rt", "add", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200"},
		{"vrf-bgp", "rt", "remove", "--vrf", "tenant-a", "--family", "vpnv4", "--rt", "65000:200"},
		{"vrf-bgp", "rt", "list", "--vrf", "tenant-a"},
		{"vrf-bgp", "rt", "batch", "--vrf", "tenant-a", "--from-file", opsFile},
		{"vrf-bgp", "family", "add", "--vrf", "tenant-a", "--family", "vpnv4"},
		{"vrf-bgp", "family", "remove", "--vrf", "tenant-a", "--family", "vpnv4"},
	})
}

// update fails when the update RPC itself does, even though the prior state
// was read successfully.
func TestVrfBgpUpdateFailsWhenUpdateRPCFails(t *testing.T) {
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure, err: errors.New("update refused")}
	checkFails(t, vinberoCLI(t, list, update), update.err, [][]string{
		{"vrf-bgp", "update", "--vrf", "tenant-a", "--rd", "65100:999"},
	})
}
