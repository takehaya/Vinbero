package cli

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type vrfRPCs struct {
	create       *rpc[v1.VrfCreateRequest, v1.VrfCreateResponse]
	del          *rpc[v1.VrfDeleteRequest, v1.VrfDeleteResponse]
	attach       *rpc[v1.VrfBridgeAttachRequest, v1.VrfBridgeAttachResponse]
	detach       *rpc[v1.VrfBridgeDetachRequest, v1.VrfBridgeDetachResponse]
	memberAdd    *rpc[v1.VrfBridgeMemberAddRequest, v1.VrfBridgeMemberAddResponse]
	memberRemove *rpc[v1.VrfBridgeMemberRemoveRequest, v1.VrfBridgeMemberRemoveResponse]
	irbAttach    *rpc[v1.VrfIrbAttachRequest, v1.VrfIrbAttachResponse]
	irbDetach    *rpc[v1.VrfIrbDetachRequest, v1.VrfIrbDetachResponse]
	irbList      *rpc[v1.VrfIrbListRequest, v1.VrfIrbListResponse]
	acAdd        *rpc[v1.VrfAcAddRequest, v1.VrfAcAddResponse]
	acRemove     *rpc[v1.VrfAcRemoveRequest, v1.VrfAcRemoveResponse]
	policy       *rpc[v1.VrfSetPolicyRequest, v1.VrfSetPolicyResponse]
	show         *rpc[v1.VrfShowRequest, v1.VrfShowResponse]
}

func newVrfRPCs() *vrfRPCs {
	return &vrfRPCs{
		create:       &rpc[v1.VrfCreateRequest, v1.VrfCreateResponse]{procedure: vinberov1connect.VrfServiceVrfCreateProcedure},
		del:          &rpc[v1.VrfDeleteRequest, v1.VrfDeleteResponse]{procedure: vinberov1connect.VrfServiceVrfDeleteProcedure},
		attach:       &rpc[v1.VrfBridgeAttachRequest, v1.VrfBridgeAttachResponse]{procedure: vinberov1connect.VrfServiceVrfBridgeAttachProcedure},
		detach:       &rpc[v1.VrfBridgeDetachRequest, v1.VrfBridgeDetachResponse]{procedure: vinberov1connect.VrfServiceVrfBridgeDetachProcedure},
		memberAdd:    &rpc[v1.VrfBridgeMemberAddRequest, v1.VrfBridgeMemberAddResponse]{procedure: vinberov1connect.VrfServiceVrfBridgeMemberAddProcedure},
		memberRemove: &rpc[v1.VrfBridgeMemberRemoveRequest, v1.VrfBridgeMemberRemoveResponse]{procedure: vinberov1connect.VrfServiceVrfBridgeMemberRemoveProcedure},
		irbAttach:    &rpc[v1.VrfIrbAttachRequest, v1.VrfIrbAttachResponse]{procedure: vinberov1connect.VrfServiceVrfIrbAttachProcedure},
		irbDetach:    &rpc[v1.VrfIrbDetachRequest, v1.VrfIrbDetachResponse]{procedure: vinberov1connect.VrfServiceVrfIrbDetachProcedure},
		irbList:      &rpc[v1.VrfIrbListRequest, v1.VrfIrbListResponse]{procedure: vinberov1connect.VrfServiceVrfIrbListProcedure},
		acAdd:        &rpc[v1.VrfAcAddRequest, v1.VrfAcAddResponse]{procedure: vinberov1connect.VrfServiceVrfAcAddProcedure},
		acRemove:     &rpc[v1.VrfAcRemoveRequest, v1.VrfAcRemoveResponse]{procedure: vinberov1connect.VrfServiceVrfAcRemoveProcedure},
		policy:       &rpc[v1.VrfSetPolicyRequest, v1.VrfSetPolicyResponse]{procedure: vinberov1connect.VrfServiceVrfSetPolicyProcedure},
		show:         &rpc[v1.VrfShowRequest, v1.VrfShowResponse]{procedure: vinberov1connect.VrfServiceVrfShowProcedure},
	}
}

func (r *vrfRPCs) all() []fakeRPC {
	return []fakeRPC{r.create, r.del, r.attach, r.detach, r.memberAdd, r.memberRemove, r.irbAttach, r.irbDetach, r.irbList, r.acAdd, r.acRemove, r.policy, r.show}
}

func TestVrfRequests(t *testing.T) {
	r := newVrfRPCs()
	checkRequests(t, r.all(), []requestCase{
		{name: "create with members and the l3mdev rule", rpc: r.create,
			args: []string{"vrf", "create", "--name", "vrf100", "--table-id", "100", "--members", "eth0, eth1,", "--enable-l3mdev-rule"},
			want: &v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf100", TableId: 100, Members: []string{"eth0", "eth1"}, EnableL3MdevRule: proto.Bool(true)}}}},
		{name: "create opting out of the l3mdev rule", rpc: r.create,
			args: []string{"vrf", "create", "--name", "vrf100", "--table-id", "100", "--enable-l3mdev-rule=false"},
			want: &v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf100", TableId: 100, EnableL3MdevRule: proto.Bool(false)}}}},
		{name: "create without the unreachable default", rpc: r.create,
			args: []string{"vrf", "create", "--name", "vrf100", "--table-id", "100", "--no-unreachable-default"},
			want: &v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf100", TableId: 100, NoUnreachableDefault: true}}}},
		{name: "create with defaults", rpc: r.create,
			args: []string{"vrf", "create", "--name", "vrf200", "--table-id", "200"},
			want: &v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf200", TableId: 200}}}},
		{name: "delete", rpc: r.del,
			args: []string{"vrf", "delete", "--name", "vrf100"},
			want: &v1.VrfDeleteRequest{Names: []string{"vrf100"}}},
		{name: "bridge-attach", rpc: r.attach,
			args: []string{"vrf", "bridge-attach", "--vrf", "evi-100", "--name", "br100", "--bd-id", "100", "--members", "eth1"},
			want: &v1.VrfBridgeAttachRequest{VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100, Members: []string{"eth1"}}}},
		{name: "bridge-detach", rpc: r.detach,
			args: []string{"vrf", "bridge-detach", "--vrf", "evi-100"},
			want: &v1.VrfBridgeDetachRequest{VrfName: "evi-100"}},
		{name: "bridge-member-add", rpc: r.memberAdd,
			args: []string{"vrf", "bridge-member-add", "--vrf", "evi-100", "--interface", "veth0"},
			want: &v1.VrfBridgeMemberAddRequest{VrfName: "evi-100", InterfaceName: "veth0"}},
		{name: "bridge-member-remove", rpc: r.memberRemove,
			args: []string{"vrf", "bridge-member-remove", "--vrf", "evi-100", "--interface", "veth0"},
			want: &v1.VrfBridgeMemberRemoveRequest{VrfName: "evi-100", InterfaceName: "veth0"}},
		{name: "irb-attach", rpc: r.irbAttach,
			args: []string{"vrf", "irb-attach", "--vrf", "evi-100", "--l3-vrf", "tenant-a", "--anycast-mac", "02:00:00:00:01:00", "--anycast-ipv4", "10.10.0.1/24", "--anycast-ipv6", "2001:db8:10::1/64"},
			want: &v1.VrfIrbAttachRequest{VrfName: "evi-100", Irb: &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24", AnycastIpv6: "2001:db8:10::1/64"}}},
		{name: "irb-attach asymmetric", rpc: r.irbAttach,
			args: []string{"vrf", "irb-attach", "--vrf", "evi-100", "--l3-vrf", "tenant-a", "--anycast-mac", "02:00:00:00:01:00", "--anycast-ipv4", "10.10.0.1/24", "--mode", "asymmetric", "--arp-nd-suppression"},
			want: &v1.VrfIrbAttachRequest{VrfName: "evi-100", Irb: &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00", AnycastIpv4: "10.10.0.1/24", Mode: "asymmetric", ArpNdSuppression: true}}},
		{name: "irb-detach", rpc: r.irbDetach,
			args: []string{"vrf", "irb-detach", "--vrf", "evi-100"},
			want: &v1.VrfIrbDetachRequest{VrfName: "evi-100"}},
		{name: "irb-list", rpc: r.irbList,
			args: []string{"vrf", "irb-list"},
			want: &v1.VrfIrbListRequest{}},
		{name: "ac-add tagged, removed with its interface", rpc: r.acAdd,
			args: []string{"vrf", "ac-add", "--vrf", "vrf100", "--interface", "eth0", "--vlan", "100", "--remove-with-interface"},
			want: &v1.VrfAcAddRequest{Name: "vrf100", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100, RemoveWithInterface: true}}},
		{name: "ac-add untagged by default", rpc: r.acAdd,
			args: []string{"vrf", "ac-add", "--vrf", "global", "--interface", "eth2"},
			want: &v1.VrfAcAddRequest{Name: "global", Ac: &v1.VrfAc{InterfaceName: "eth2"}}},
		{name: "ac-remove", rpc: r.acRemove,
			args: []string{"vrf", "ac-remove", "--vrf", "vrf100", "--interface", "eth0", "--vlan", "100"},
			want: &v1.VrfAcRemoveRequest{Name: "vrf100", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100}}},
		{name: "policy defaults to drop", rpc: r.policy,
			args: []string{"vrf", "policy", "--default-deny"},
			want: &v1.VrfSetPolicyRequest{Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true), DenyAction: "drop"}}},
	})
	checkRejected(t, r.create, []rejectCase{
		{name: "table id is required", args: []string{"vrf", "create", "--name", "vrf100"}, wantErr: `"table-id"`},
		{name: "table id past 32 bits", args: []string{"vrf", "create", "--name", "vrf100", "--table-id", "4294967296"}, wantErr: "--table-id"},
	})
}

// Each mutation reports what the server returned for the VRF.
func TestVrfOutput(t *testing.T) {
	r := newVrfRPCs()
	bridge := &v1.Bridge{Name: "br100", BdId: 100, Ifindex: 9, Members: []string{"eth1", "veth0"}}
	r.create.resp = &v1.VrfCreateResponse{Created: []*v1.Vrf{{Name: "vrf100", VrfId: 3, TableId: 100, Ifindex: 12,
		DroppedMembers: []*v1.DroppedMember{{Device: "vrf100", InterfaceName: "eth2", Reason: "it has another master, br-op"}}}}}
	r.attach.resp = &v1.VrfBridgeAttachResponse{Vrf: &v1.Vrf{Name: "evi-100", Bridge: bridge,
		DroppedMembers: []*v1.DroppedMember{{Device: "br100", InterfaceName: "eth3", Reason: "its AC is in VRF other"}}}}
	r.memberAdd.resp = &v1.VrfBridgeMemberAddResponse{Vrf: &v1.Vrf{Name: "evi-100", Bridge: bridge}}
	r.memberRemove.resp = &v1.VrfBridgeMemberRemoveResponse{Vrf: &v1.Vrf{Name: "evi-100", Bridge: bridge}}
	r.irbAttach.resp = &v1.VrfIrbAttachResponse{Vrf: &v1.Vrf{Name: "evi-100", Bridge: bridge, Irb: &v1.VrfIrb{L3Vrf: "tenant-a", AnycastMac: "02:00:00:00:01:00"}}}
	r.acAdd.resp = &v1.VrfAcAddResponse{Vrf: &v1.Vrf{Name: "vrf100", VrfId: 3, Acs: []*v1.VrfAc{{InterfaceName: "eth0"}, {InterfaceName: "eth0", Vlan: 100}}}}
	r.policy.resp = &v1.VrfSetPolicyResponse{Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true), DenyAction: "pass"}}
	checkOutputs(t, vinberoCLI(t, r.all()...), []outputCase{
		// The created line replaces the "VRF created: N" count line.
		{[]string{"vrf", "create", "--name", "vrf100", "--table-id", "100"}, "vrf vrf100 created (vrf_id=3 table_id=100 ifindex=12)\n" +
			"vrf vrf100: vinberod dropped eth2 from the members of vrf100: it has another master, br-op. If it belongs there, rejoin it by command now or check that the config lists it for the next start.\n"},
		{[]string{"vrf", "bridge-attach", "--vrf", "evi-100", "--name", "br100", "--bd-id", "100"}, "vrf evi-100: bridge br100 attached (bd_id=100 ifindex=9)\n" +
			"vrf evi-100: vinberod dropped eth3 from the members of br100: its AC is in VRF other. If it belongs there, rejoin it by command now or check that the config lists it for the next start.\n"},
		{[]string{"vrf", "bridge-detach", "--vrf", "evi-100"}, "detached\n"},
		{[]string{"vrf", "bridge-member-add", "--vrf", "evi-100", "--interface", "veth0"}, "vrf evi-100: veth0 added to bridge br100 (members: eth1,veth0)\n"},
		{[]string{"vrf", "bridge-member-remove", "--vrf", "evi-100", "--interface", "veth1"}, "vrf evi-100: veth1 removed from bridge br100\n"},
		{[]string{"vrf", "irb-attach", "--vrf", "evi-100", "--l3-vrf", "tenant-a", "--anycast-mac", "02:00:00:00:01:00", "--anycast-ipv4", "10.10.0.1/24"}, "vrf evi-100: irb attached (l3_vrf=tenant-a mode=symmetric arp_nd_suppression=false anycast_mac=02:00:00:00:01:00)\n"},
		{[]string{"vrf", "irb-detach", "--vrf", "evi-100"}, "detached\n"},
		{[]string{"vrf", "ac-add", "--vrf", "vrf100", "--interface", "eth0", "--vlan", "100"}, "vrf vrf100 (vrf_id=3): 2 access circuit(s)\n"},
		{[]string{"vrf", "ac-remove", "--vrf", "vrf100", "--interface", "eth0"}, "removed\n"},
		{[]string{"vrf", "policy", "--default-deny", "--deny-action", "pass"}, "ingress policy: default_deny=true deny_action=pass\n"},
	})
}

func TestVrfIrbList(t *testing.T) {
	r := newVrfRPCs()
	run := vinberoCLI(t, r.irbList)
	r.irbList.resp = &v1.VrfIrbListResponse{}
	checkOutputs(t, run, []outputCase{{[]string{"--json", "vrf", "irb-list"}, "[]\n"}})

	r.irbList.resp = &v1.VrfIrbListResponse{
		Irbs: []*v1.VrfIrbEntry{{
			VrfName:    "evi-100",
			BridgeName: "br100",
			BdId:       100,
			SviIfindex: 9,
			L3VrfId:    3,
			Irb: &v1.VrfIrb{
				L3Vrf:            "tenant-a",
				AnycastMac:       "02:00:00:00:01:00",
				AnycastIpv4:      "10.10.0.1/24",
				Mode:             "asymmetric",
				ArpNdSuppression: true,
			},
		}},
	}
	out, _, err := run("vrf", "irb-list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{{
		"VRF": "evi-100", "BRIDGE": "br100", "BD_ID": "100",
		"L3_VRF": "tenant-a", "L3_VRF_ID": "3", "MODE": "asymmetric", "ARP_ND_SUPP": "true",
		"ANYCAST_MAC": "02:00:00:00:01:00", "ANYCAST_IPV4": "10.10.0.1/24", "ANYCAST_IPV6": "-",
	}})
	checkJSON(t, run, r.irbList.resp.Irbs, "vrf", "irb-list")
}

// A refused delete prints the reason with the VRF name and fails; a
// successful one names the deleted VRF.
func TestVrfDeleteResult(t *testing.T) {
	r := newVrfRPCs()
	run := vinberoCLI(t, r.del)
	r.del.resp = &v1.VrfDeleteResponse{DeletedNames: []string{"vrf100"}}
	checkOutputs(t, run, []outputCase{{[]string{"vrf", "delete", "--name", "vrf100"}, "Deleted: vrf100\n"}})
	r.del.resp = &v1.VrfDeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "vrf100", Reason: "referenced by SID fc00:3::3/128"}}}
	out, errOut, err := run("vrf", "delete", "--name", "vrf100")
	if err == nil || out != "" || !strings.Contains(errOut, "vrf100") || !strings.Contains(errOut, "referenced by SID fc00:3::3/128") {
		t.Errorf("refused delete: out=%q stderr=%q err=%v", out, errOut, err)
	}
}

// show prints one row per access circuit, with "-" for a facet the VRF does
// not have (ifindex 0 is a deviceless VRF), then the server's warnings.
func TestVrfShow(t *testing.T) {
	r := newVrfRPCs()
	r.show.resp = &v1.VrfShowResponse{
		Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true), DenyAction: "drop"},
		Vrfs: []*v1.Vrf{
			{Name: "vrf100", VrfId: 3, TableId: 100, Ifindex: 12, Acs: []*v1.VrfAc{{InterfaceName: "eth0"}, {InterfaceName: "eth0", Vlan: 100}}, MembersWithoutAc: []string{"eth2", "eth3"}},
			{Name: "evi-100", VrfId: 4, TableId: 7, Bridge: &v1.Bridge{Name: "br100", BdId: 100}, Irb: &v1.VrfIrb{L3Vrf: "vrf100", AnycastMac: "02:00:00:00:01:00"},
				DroppedMembers: []*v1.DroppedMember{{InterfaceName: "eth7", Device: "br100", Reason: "its AC is in VRF vrf300"}}},
			{Name: "vrf300", VrfId: 5, TableId: 300, Ifindex: 14, TableHeldOpen: "End.DT4 SID fc00::4/128"},
		},
	}
	run := vinberoCLI(t, r.show)
	out, _, err := run("vrf", "show")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 9 || lines[0] != "policy: default_deny=true deny_action=drop" {
		t.Fatalf("vrf show:\n%s", out)
	}
	checkRows(t, strings.Join(lines[1:6], "\n"), []map[string]string{
		{"VRF": "vrf100", "VRF_ID": "3", "TABLE_ID": "100", "IFINDEX": "12", "BD_ID": "-", "BRIDGE": "-", "INTERFACE": "eth0", "VLAN": "0"},
		{"VRF": "vrf100", "VRF_ID": "3", "TABLE_ID": "100", "IFINDEX": "12", "BD_ID": "-", "BRIDGE": "-", "INTERFACE": "eth0", "VLAN": "100"},
		{"VRF": "evi-100", "VRF_ID": "4", "TABLE_ID": "-", "IFINDEX": "-", "BD_ID": "100", "BRIDGE": "br100", "IRB_VRF": "vrf100", "IRB_MAC": "02:00:00:00:01:00", "INTERFACE": "-", "VLAN": "-"},
		{"VRF": "vrf300", "VRF_ID": "5", "TABLE_ID": "300", "IFINDEX": "14", "INTERFACE": "-"},
	})
	wantLines(t, strings.Join(lines[6:], "\n"),
		"vrf vrf100: member ports without an AC, whose encapsulation the VRF table drops: eth2, eth3",
		"vrf evi-100: vinberod dropped eth7 from the members of br100: its AC is in VRF vrf300. If it belongs there, rejoin it",
		"vrf vrf300: table 300 is open, without the unreachable default, for the End.DT4 SID fc00::4/128")
	checkJSON(t, run, r.show.resp, "vrf", "show")
}
