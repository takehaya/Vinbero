package cli

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

func TestDeviceCommands(t *testing.T) {
	attach := &rpc[v1.DeviceAttachRequest, v1.DeviceAttachResponse]{procedure: vinberov1connect.DeviceServiceDeviceAttachProcedure,
		resp: &v1.DeviceAttachResponse{Device: &v1.Device{Name: "eth1", Ifindex: 4, Mode: "generic",
			RxVlanOffload: v1.RxVlanOffload_RX_VLAN_OFFLOAD_TURNED_OFF}}}
	detach := &rpc[v1.DeviceDetachRequest, v1.DeviceDetachResponse]{procedure: vinberov1connect.DeviceServiceDeviceDetachProcedure}
	list := &rpc[v1.DeviceListRequest, v1.DeviceListResponse]{procedure: vinberov1connect.DeviceServiceDeviceListProcedure,
		resp: &v1.DeviceListResponse{Devices: []*v1.Device{
			{Name: "eth0", Ifindex: 2, Mode: "driver", Config: true, RxVlanOffload: v1.RxVlanOffload_RX_VLAN_OFFLOAD_ON},
			{Name: "eth1", Ifindex: 4, Mode: "generic", RxVlanOffload: v1.RxVlanOffload_RX_VLAN_OFFLOAD_TURNED_OFF},
			{Name: "veth0", Ifindex: 5, Mode: "generic", RxVlanOffload: v1.RxVlanOffload_RX_VLAN_OFFLOAD_SOFTWARE},
			{Name: "eth2", Ifindex: 6, Mode: "generic"},
		}}}
	rpcs := []fakeRPC{attach, detach, list}
	checkRequests(t, rpcs, []requestCase{
		// No --mode leaves the choice to the daemon's configured default.
		{name: "attach with the default mode", rpc: attach, args: []string{"device", "attach", "--name", "eth1"}, want: &v1.DeviceAttachRequest{Name: "eth1"}},
		{name: "attach generic", rpc: attach, args: []string{"device", "attach", "--name", "eth1", "--mode", "generic"}, want: &v1.DeviceAttachRequest{Name: "eth1", Mode: "generic"}},
		{name: "detach", rpc: detach, args: []string{"device", "detach", "--name", "eth1"}, want: &v1.DeviceDetachRequest{Name: "eth1"}},
	})

	run := vinberoCLI(t, rpcs...)
	checkOutputs(t, run, []outputCase{
		{[]string{"device", "attach", "--name", "eth1"}, "device eth1 attached (ifindex=4 mode=generic rx_vlan_offload=turned-off)\n"},
		{[]string{"device", "detach", "--name", "eth1"}, "device eth1 detached\n"},
	})
	checkJSON(t, run, attach.resp, "device", "attach", "--name", "eth1")
	// A device from the config file is refused by the daemon; the CLI must
	// not claim it was detached.
	detach.err = connect.NewError(connect.CodeFailedPrecondition, errors.New("eth0 is declared in internal.devices"))
	if out, _, err := run("device", "detach", "--name", "eth0"); err == nil || !strings.Contains(err.Error(), "internal.devices") || out != "" {
		t.Errorf("refused detach: out=%q err=%v", out, err)
	}

	out, _, err := run("device", "list")
	if err != nil {
		t.Fatal(err)
	}
	checkRows(t, out, []map[string]string{
		{"NAME": "eth0", "IFINDEX": "2", "MODE": "driver", "SOURCE": "config", "RX_VLAN_OFFLOAD": "on"},
		{"NAME": "eth1", "IFINDEX": "4", "MODE": "generic", "SOURCE": "api", "RX_VLAN_OFFLOAD": "turned-off"},
		{"NAME": "veth0", "IFINDEX": "5", "MODE": "generic", "SOURCE": "api", "RX_VLAN_OFFLOAD": "software"},
		{"NAME": "eth2", "IFINDEX": "6", "MODE": "generic", "SOURCE": "api", "RX_VLAN_OFFLOAD": "unknown"},
	})
	checkJSON(t, run, list.resp, "device", "list")
	checkJSON(t, run, list.resp.Devices, "device", "list", "--json-array")
	list.resp.Devices = nil
	checkOutputs(t, run, []outputCase{{[]string{"device", "list", "--json-array"}, "[]\n"}})
}
