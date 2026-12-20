package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// rtFamily builds one family from RT, direction pairs.
func rtFamily(pairs ...string) *v1.VrfBgpFamily {
	fam := &v1.VrfBgpFamily{}
	for i := 0; i < len(pairs); i += 2 {
		fam.RouteTargets = append(fam.RouteTargets, &v1.VrfBgpRouteTarget{Rt: pairs[i], Direction: pairs[i+1]})
	}
	return fam
}

// An RT flag of update replaces the families and directions it names. Every
// other route target of the binding is sent back as it was stored, so that
// the full-replace RPC does not drop it.
func TestVrfBgpUpdateKeepsUnnamedRouteTargets(t *testing.T) {
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure,
		resp: &v1.VrfBgpListResponse{Bindings: []*v1.VrfBgpBinding{
			{
				VrfName: "blue", ImportRts: []string{"65000:1", "65000:3"}, ExportRts: []string{"65000:1", "65000:2", "65000:3"},
				Families: map[string]*v1.VrfBgpFamily{
					"vpnv4": rtFamily("65000:1", "both", "65000:2", "export"),
					"vpnv6": rtFamily("65000:1", "both", "65000:2", "export"),
					"evpn":  rtFamily("65000:3", "both"),
				},
			},
			{VrfName: "l2", Families: map[string]*v1.VrfBgpFamily{"evpn": rtFamily("65000:3", "both")}},
		}}}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure}

	l3 := func(fam *v1.VrfBgpFamily) map[string]*v1.VrfBgpFamily {
		return map[string]*v1.VrfBgpFamily{"vpnv4": fam, "vpnv6": fam, "evpn": rtFamily("65000:3", "both")}
	}
	var cases []requestCase
	for _, tc := range []struct {
		name, vrf string
		flags     []string
		want      map[string]*v1.VrfBgpFamily
	}{
		{"import-rts keeps the export RTs and evpn", "blue", []string{"--import-rts", "65000:5"},
			l3(rtFamily("65000:1", "export", "65000:2", "export", "65000:5", "import"))},
		{"export-rts keeps the import RTs and evpn", "blue", []string{"--export-rts", "65000:5"},
			l3(rtFamily("65000:1", "import", "65000:5", "export"))},
		{"both lists keep evpn", "blue", []string{"--import-rts", "65000:5", "--export-rts", "65000:6"},
			l3(rtFamily("65000:5", "import", "65000:6", "export"))},
		{"an empty import-rts clears the import direction only", "blue", []string{"--import-rts", ""},
			l3(rtFamily("65000:1", "export", "65000:2", "export"))},
		{"rt with a direction keeps the other one", "blue", []string{"--rt", "vpnv4:65000:5:import"},
			map[string]*v1.VrfBgpFamily{
				"vpnv4": rtFamily("65000:1", "export", "65000:2", "export", "65000:5", "import"),
				"vpnv6": rtFamily("65000:1", "both", "65000:2", "export"),
				"evpn":  rtFamily("65000:3", "both"),
			}},
		{"rt given once per direction replaces both", "blue", []string{"--rt", "evpn:65000:5:export", "--rt", "evpn:65000:6:import"},
			map[string]*v1.VrfBgpFamily{
				"vpnv4": rtFamily("65000:1", "both", "65000:2", "export"),
				"vpnv6": rtFamily("65000:1", "both", "65000:2", "export"),
				"evpn":  rtFamily("65000:5", "export", "65000:6", "import"),
			}},
		{"rt without a direction replaces the family", "blue", []string{"--rt", "evpn:65000:5", "--rt", "evpn:65000:6"},
			map[string]*v1.VrfBgpFamily{
				"vpnv4": rtFamily("65000:1", "both", "65000:2", "export"),
				"vpnv6": rtFamily("65000:1", "both", "65000:2", "export"),
				"evpn":  rtFamily("65000:5", "", "65000:6", ""),
			}},
		{"rt of a new family adds it", "blue", []string{"--rt", "mup_ipv4:100:6000:import"},
			map[string]*v1.VrfBgpFamily{
				"vpnv4":    rtFamily("65000:1", "both", "65000:2", "export"),
				"vpnv6":    rtFamily("65000:1", "both", "65000:2", "export"),
				"evpn":     rtFamily("65000:3", "both"),
				"mup_ipv4": rtFamily("100:6000", "import"),
			}},
		{"an empty list declares no family", "l2", []string{"--import-rts", ""},
			map[string]*v1.VrfBgpFamily{"evpn": rtFamily("65000:3", "both")}},
	} {
		cases = append(cases, requestCase{name: tc.name, rpc: update,
			args: append([]string{"vrf-bgp", "update", "--vrf", tc.vrf}, tc.flags...),
			want: &v1.UpdateBindingRequest{Binding: &v1.VrfBgpBinding{VrfName: tc.vrf, Families: tc.want}}})
	}
	checkRequests(t, []fakeRPC{list, update}, cases)
}

// A binding made of the legacy lists alone is updated in that form: the
// server accepts RT spellings there that it refuses under families. One whose
// two families differ is not such a binding.
func TestVrfBgpUpdateKeepsALegacyBindingLegacy(t *testing.T) {
	l3 := rtFamily("1.10:42", "both", "65000:2", "export")
	list := &rpc[v1.VrfBgpListRequest, v1.VrfBgpListResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpListProcedure,
		resp: &v1.VrfBgpListResponse{Bindings: []*v1.VrfBgpBinding{
			{VrfName: "red", ImportRts: []string{"1.10:42"}, ExportRts: []string{"1.10:42", "65000:2"},
				Families: map[string]*v1.VrfBgpFamily{"vpnv4": l3, "vpnv6": l3}},
			{VrfName: "none"},
			{VrfName: "uneven", ImportRts: []string{"65000:1"}, Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": rtFamily("65000:1", "import"), "vpnv6": {}}},
			{VrfName: "v4", ImportRts: []string{"65000:1"}, Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": rtFamily("65000:1", "import")}},
		}}}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure}
	want := func(b *v1.VrfBgpBinding) *v1.UpdateBindingRequest { return &v1.UpdateBindingRequest{Binding: b} }
	withExport := map[string]*v1.VrfBgpFamily{
		"vpnv4": rtFamily("65000:1", "import", "65000:5", "export"), "vpnv6": rtFamily("65000:5", "export")}
	checkRequests(t, []fakeRPC{list, update}, []requestCase{
		{name: "import only", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "red", "--import-rts", "1.10:43"},
			want: want(&v1.VrfBgpBinding{VrfName: "red", ImportRts: []string{"1.10:43"}, ExportRts: []string{"1.10:42", "65000:2"}})},
		{name: "export only", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "red", "--export-rts", "1.10:43"},
			want: want(&v1.VrfBgpBinding{VrfName: "red", ImportRts: []string{"1.10:42"}, ExportRts: []string{"1.10:43"}})},
		{name: "export cleared", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "red", "--export-rts", ""},
			want: want(&v1.VrfBgpBinding{VrfName: "red", ImportRts: []string{"1.10:42"}})},
		{name: "binding without route targets", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "none", "--import-rts", "1.10:43"},
			want: want(&v1.VrfBgpBinding{VrfName: "none", ImportRts: []string{"1.10:43"}})},
		{name: "families that differ", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "uneven", "--export-rts", "65000:5"},
			want: want(&v1.VrfBgpBinding{VrfName: "uneven", Families: withExport})},
		{name: "one family", rpc: update, args: []string{"vrf-bgp", "update", "--vrf", "v4", "--export-rts", "65000:5"},
			want: want(&v1.VrfBgpBinding{VrfName: "v4", Families: withExport})},
	})
}

// The server would let the families win and drop the legacy lists, so the
// two forms are refused together before anything is read or sent.
func TestVrfBgpRefusesLegacyListsWithRT(t *testing.T) {
	bind := &rpc[v1.VrfBgpBindRequest, v1.VrfBgpBindResponse]{procedure: vinberov1connect.VrfBgpServiceVrfBgpBindProcedure}
	update := &rpc[v1.UpdateBindingRequest, v1.UpdateBindingResponse]{procedure: vinberov1connect.VrfBgpServiceUpdateBindingProcedure}
	for verb, r := range map[string]fakeRPC{"bind": bind, "update": update} {
		var cases []rejectCase
		for _, flag := range []string{"--import-rts", "--export-rts"} {
			cases = append(cases, rejectCase{name: verb + " " + flag,
				args:    []string{"vrf-bgp", verb, "--vrf", "blue", flag, "65000:5", "--rt", "evpn:65000:6"},
				wantErr: "cannot be used together"})
		}
		checkRejected(t, r, cases)
	}
}
