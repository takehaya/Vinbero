package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/urfave/cli/v2"
)

// A command whose required flag is missing must stop in the flag parser,
// before any request is sent. Otherwise the same input reaches the server
// with an empty name or key, and the operator sees a server-side error for a
// request the CLI should never have made.
func TestRequiredFlagsStopTheCommandBeforeTheRPC(t *testing.T) {
	elf := writeTemp(t, "plugin.o", "elf")
	cases := []struct {
		name    string
		rpc     fakeRPC
		args    []string
		wantErr string
	}{
		// --vrf is what vrfBgpBindFlags(true) makes required; bind and update
		// both pass true.
		{name: "vrf-bgp bind without vrf", rpc: &rpc[v1.VrfBgpBindRequest, v1.VrfBgpBindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpBindProcedure},
			args: []string{"vrf-bgp", "bind"}, wantErr: `"vrf"`},
		{name: "vrf-bgp update without vrf", rpc: &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure},
			args: []string{"vrf-bgp", "update"}, wantErr: `"vrf"`},
		// The family-scoped RT commands take both the family and the RT from
		// separate required flags.
		{name: "rt add without family", rpc: &rpc[v1.AddRouteTargetRequest, v1.AddRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceAddRouteTargetProcedure},
			args: []string{"vrf-bgp", "rt", "add", "--vrf", "v", "--rt", "65000:200"}, wantErr: `"family"`},
		{name: "rt add without rt", rpc: &rpc[v1.AddRouteTargetRequest, v1.AddRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceAddRouteTargetProcedure},
			args: []string{"vrf-bgp", "rt", "add", "--vrf", "v", "--family", "vpnv4"}, wantErr: `"rt"`},
		{name: "rt remove without family", rpc: &rpc[v1.RemoveRouteTargetRequest, v1.RemoveRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveRouteTargetProcedure},
			args: []string{"vrf-bgp", "rt", "remove", "--vrf", "v", "--rt", "65000:200"}, wantErr: `"family"`},
		{name: "rt remove without rt", rpc: &rpc[v1.RemoveRouteTargetRequest, v1.RemoveRouteTargetResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveRouteTargetProcedure},
			args: []string{"vrf-bgp", "rt", "remove", "--vrf", "v", "--family", "vpnv4"}, wantErr: `"rt"`},
		{name: "rt batch without from-file", rpc: &rpc[v1.BatchModifyRouteTargetsRequest, v1.BatchModifyRouteTargetsResponse]{procedure: vinberov1connect.VrfBgpServiceBatchModifyRouteTargetsProcedure},
			args: []string{"vrf-bgp", "rt", "batch", "--vrf", "v"}, wantErr: `"from-file"`},
		{name: "family add without family", rpc: &rpc[v1.AddFamilyRequest, v1.AddFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceAddFamilyProcedure},
			args: []string{"vrf-bgp", "family", "add", "--vrf", "v"}, wantErr: `"family"`},
		{name: "family remove without family", rpc: &rpc[v1.RemoveFamilyRequest, v1.RemoveFamilyResponse]{procedure: vinberov1connect.VrfBgpServiceRemoveFamilyProcedure},
			args: []string{"vrf-bgp", "family", "remove", "--vrf", "v"}, wantErr: `"family"`},
		{name: "locator create without block-len", rpc: &rpc[v1.LocatorCreateRequest, v1.LocatorCreateResponse]{procedure: vinberov1connect.LocatorServiceLocatorCreateProcedure},
			args: []string{"locator", "create", "--name", "L", "--prefix", "fd00::/48", "--node-len", "16", "--function-len", "16"}, wantErr: `"block-len"`},
		{name: "sr-policy create without endpoint", rpc: &rpc[v1.SrPolicyCreateRequest, v1.SrPolicyCreateResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyCreateProcedure},
			args: []string{"sr-policy", "create", "--color", "1", "--segments", "fd00::1"}, wantErr: `"endpoint"`},
		{name: "sr-policy delete without endpoint", rpc: &rpc[v1.SrPolicyDeleteRequest, v1.SrPolicyDeleteResponse]{procedure: vinberov1connect.SrPolicyServiceSrPolicyDeleteProcedure},
			args: []string{"sr-policy", "delete", "--color", "1"}, wantErr: `"endpoint"`},
		// Every plugin aux command addresses one (map-type, slot) owner.
		{name: "aux alloc without slot", rpc: &rpc[v1.PluginAuxAllocRequest, v1.PluginAuxAllocResponse]{procedure: vinberov1connect.PluginServicePluginAuxAllocProcedure},
			args: []string{"plugin", "aux", "alloc", "--map-type", "endpoint", "--raw", "01"}, wantErr: `"slot"`},
		{name: "aux update without slot", rpc: &rpc[v1.PluginAuxUpdateRequest, v1.PluginAuxUpdateResponse]{procedure: vinberov1connect.PluginServicePluginAuxUpdateProcedure},
			args: []string{"plugin", "aux", "update", "--map-type", "endpoint", "--index", "7", "--raw", "01"}, wantErr: `"slot"`},
		{name: "aux update without index", rpc: &rpc[v1.PluginAuxUpdateRequest, v1.PluginAuxUpdateResponse]{procedure: vinberov1connect.PluginServicePluginAuxUpdateProcedure},
			args: []string{"plugin", "aux", "update", "--map-type", "endpoint", "--slot", "32", "--raw", "01"}, wantErr: `"index"`},
		{name: "aux get without slot", rpc: &rpc[v1.PluginAuxGetRequest, v1.PluginAuxGetResponse]{procedure: vinberov1connect.PluginServicePluginAuxGetProcedure},
			args: []string{"plugin", "aux", "get", "--map-type", "endpoint", "--index", "7"}, wantErr: `"slot"`},
		{name: "aux free without index", rpc: &rpc[v1.PluginAuxFreeRequest, v1.PluginAuxFreeResponse]{procedure: vinberov1connect.PluginServicePluginAuxFreeProcedure},
			args: []string{"plugin", "aux", "free", "--map-type", "endpoint", "--slot", "32"}, wantErr: `"index"`},
		{name: "aux purge without slot", rpc: &rpc[v1.PluginAuxPurgeRequest, v1.PluginAuxPurgeResponse]{procedure: vinberov1connect.PluginServicePluginAuxPurgeProcedure},
			args: []string{"plugin", "aux", "purge", "--map-type", "endpoint"}, wantErr: `"slot"`},
		{name: "plugin register without index", rpc: &rpc[v1.PluginRegisterRequest, v1.PluginRegisterResponse]{procedure: vinberov1connect.PluginServicePluginRegisterProcedure},
			args: []string{"plugin", "register", "--type", "endpoint", "--prog", elf, "--program", "p"}, wantErr: `"index"`},
		{name: "plugin register without type", rpc: &rpc[v1.PluginRegisterRequest, v1.PluginRegisterResponse]{procedure: vinberov1connect.PluginServicePluginRegisterProcedure},
			args: []string{"plugin", "register", "--index", "32", "--prog", elf, "--program", "p"}, wantErr: `"type"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkRejected(t, tc.rpc, []rejectCase{{name: tc.name, args: tc.args, wantErr: tc.wantErr}})
		})
	}
}

// vrfBgpBindFlags takes the requiredness of --vrf as its argument: bind and
// update must refuse a missing VRF, while the same flag set can describe an
// optional VRF for a caller that patches every binding. Other flags stay
// optional in both forms.
func TestVrfBgpBindFlagsVRFRequiredness(t *testing.T) {
	for _, tc := range []struct {
		name       string
		requireVRF bool
		want       bool
	}{
		{name: "required", requireVRF: true, want: true},
		{name: "optional", requireVRF: false, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var vrf *cli.StringFlag
			for _, f := range vrfBgpBindFlags(tc.requireVRF) {
				sf, ok := f.(*cli.StringFlag)
				if !ok {
					continue
				}
				if sf.Name == "vrf" {
					vrf = sf
					continue
				}
				if sf.Required {
					t.Errorf("--%s is required, want only --vrf to follow requireVRF", sf.Name)
				}
			}
			if vrf == nil {
				t.Fatal("vrfBgpBindFlags has no --vrf flag")
			}
			if vrf.Required != tc.want {
				t.Errorf("--vrf Required = %t, want %t for requireVRF=%t", vrf.Required, tc.want, tc.requireVRF)
			}
		})
	}
}
