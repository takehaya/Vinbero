package vinbero

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// observedCircuits is newTestCircuits with its warnings recorded and the
// given VLAN devices as bridge ports.
func observedCircuits(t *testing.T, links map[uint32]LinkID, ports map[portVLAN]bridgeVlanPort) (*L2Circuits, *fakeL2Maps, *observer.ObservedLogs) {
	t.Helper()
	c, m, _ := newTestCircuits(links)
	core, logs := observer.New(zapcore.WarnLevel)
	c.logger = zap.New(core)
	c.bridgeVlanPorts = func() (map[portVLAN]bridgeVlanPort, error) { return ports, nil }
	return c, m, logs
}

func warningsWith(logs *observer.ObservedLogs, text string) []observer.LoggedEntry {
	return logs.FilterMessageSnippet(text).TakeAll()
}

const (
	mixedWarning = "on different Ethernet Segments"
	vlanWarning  = "VLAN device of an L2 headend circuit is a bridge port"
)

// A create warns when it leaves ACs of one port in a BD on different
// segments, or on a segment and on none, and not otherwise: ACs of one
// segment on a port, segments on ports of their own, a port shared by two
// BDs, and BD 0 are what split horizon and the DF filter can serve.
func TestL2CircuitsCreateWarnsMixedSegmentPort(t *testing.T) {
	var none [bpf.ESILen]byte
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	l2 := LinkID{Name: "eth2", Ifindex: 12, MAC: macB}
	links := map[uint32]LinkID{11: l1, 12: l2}
	cases := []struct {
		name string
		acs  []L2Circuit
		warn bool
	}{
		{"two segments on one port", []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l1, 200, 10, esi2)}, true},
		{"a segment and none on one port", []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l1, 200, 10, none)}, true},
		{"none then a segment on one port", []L2Circuit{circuitOn(l1, 100, 10, none), circuitOn(l1, 200, 10, esi1)}, true},
		{"one segment on one port", []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l1, 200, 10, esi1)}, false},
		{"segments on ports of their own", []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l2, 100, 10, esi2)}, false},
		{"one port in two BDs", []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l1, 200, 20, esi2)}, false},
		{"BD 0", []L2Circuit{circuitOn(l1, 100, 0, esi1), circuitOn(l1, 200, 0, esi2)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _, logs := observedCircuits(t, links, nil)
			for _, ckt := range tc.acs {
				if err := c.Create(ckt); err != nil {
					t.Fatal(err)
				}
			}
			got := warningsWith(logs, mixedWarning)
			if tc.warn != (len(got) == 1) {
				t.Fatalf("warnings %v, want one: %v", got, tc.warn)
			}
			if !tc.warn {
				return
			}
			f := got[0].ContextMap()
			if fmt.Sprint(f["bd_id"]) != "10" || f["interface"] != "eth1" {
				t.Errorf("fields %v", f)
			}
			if acs := fmt.Sprint(f["acs"]); !strings.Contains(acs, "vlan 100: ") || !strings.Contains(acs, "vlan 200: ") {
				t.Errorf("acs %s, want both", acs)
			}
		})
	}
}

// A create of an AC with a VLAN in a BD warns when the VLAN device of that
// VLAN on the same port is a bridge port; an AC without a VLAN, another
// VLAN, a VLAN device on another port, or an AC of BD 0 does not.
func TestL2CircuitsCreateWarnsBridgedVlanDevice(t *testing.T) {
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	l2 := LinkID{Name: "eth2", Ifindex: 12, MAC: macB}
	ports := map[portVLAN]bridgeVlanPort{{11, 100}: {name: "eth1.100", bridge: "br10"}}
	links := map[uint32]LinkID{11: l1, 12: l2}

	c, _, logs := observedCircuits(t, links, ports)
	for _, ckt := range []L2Circuit{
		circuitOn(l1, 0, 10, [bpf.ESILen]byte{}),
		circuitOn(l1, 200, 10, [bpf.ESILen]byte{}),
		circuitOn(l2, 100, 10, [bpf.ESILen]byte{}),
		circuitOn(l1, 100, 0, [bpf.ESILen]byte{}),
	} {
		if err := c.Create(ckt); err != nil {
			t.Fatal(err)
		}
	}
	if got := warningsWith(logs, vlanWarning); len(got) != 0 {
		t.Fatalf("warned for %v", got)
	}
	if err := c.Create(circuitOn(l1, 100, 10, [bpf.ESILen]byte{})); err != nil {
		t.Fatal(err)
	}
	got := warningsWith(logs, vlanWarning)
	if len(got) != 1 {
		t.Fatalf("warnings %v, want one", got)
	}
	f := got[0].ContextMap()
	if f["interface"] != "eth1" || fmt.Sprint(f["vlan"]) != "100" || f["vlan_device"] != "eth1.100" || f["bridge"] != "br10" {
		t.Errorf("fields %v", f)
	}
}

// At start every such setup in the maps is warned about once, including
// ACs with no record in the state file.
func TestL2CircuitsCheckSetupsAtStart(t *testing.T) {
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	ports := map[portVLAN]bridgeVlanPort{{11, 100}: {name: "eth1.100", bridge: "br10"}}
	c, m, logs := observedCircuits(t, map[uint32]LinkID{11: l1}, ports)
	for _, ckt := range []L2Circuit{circuitOn(l1, 100, 10, esi1), circuitOn(l1, 200, 10, esi2)} {
		if err := m.CreateHeadendL2(ckt.Link.Ifindex, ckt.VLAN, ckt.Entry, ckt.ESI); err != nil {
			t.Fatal(err)
		}
	}
	c.CheckSetups()
	if got := warningsWith(logs, mixedWarning); len(got) != 1 {
		t.Errorf("segment warnings %v, want one", got)
	}
	if got := warningsWith(logs, vlanWarning); len(got) != 1 {
		t.Errorf("VLAN device warnings %v, want one", got)
	}
	if n := logs.Len(); n != 2 {
		t.Errorf("%d warnings, want 2", n)
	}
}

// A VLAN device made a bridge port warns when its port and VLAN carry an
// AC in a BD, and not for another VLAN, an AC of BD 0, a link that is no
// VLAN device, or a failed read.
func TestL2CircuitsCheckBridgeMembers(t *testing.T) {
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	c, _, logs := observedCircuits(t, map[uint32]LinkID{11: l1}, nil)
	c.vlanDevice = func(name string) (portVLAN, bool, error) {
		switch name {
		case "eth1.100":
			return portVLAN{11, 100}, true, nil
		case "eth1.200":
			return portVLAN{11, 200}, true, nil
		case "eth1.300":
			return portVLAN{11, 300}, true, nil
		case "broken":
			return portVLAN{}, false, errors.New("injected")
		}
		return portVLAN{}, false, nil
	}
	for _, ckt := range []L2Circuit{circuitOn(l1, 100, 10, [bpf.ESILen]byte{}), circuitOn(l1, 300, 0, [bpf.ESILen]byte{})} {
		if err := c.Create(ckt); err != nil {
			t.Fatal(err)
		}
	}
	c.CheckBridgeMembers("br10", []string{"eth1.200", "eth1.300", "veth0", "broken"})
	if got := warningsWith(logs, vlanWarning); len(got) != 0 {
		t.Fatalf("warned for %v", got)
	}
	c.CheckBridgeMembers("br10", []string{"eth1.100"})
	got := warningsWith(logs, vlanWarning)
	if len(got) != 1 {
		t.Fatalf("warnings %v, want one", got)
	}
	f := got[0].ContextMap()
	if f["interface"] != "eth1" || fmt.Sprint(f["vlan"]) != "100" || f["vlan_device"] != "eth1.100" || f["bridge"] != "br10" {
		t.Errorf("fields %v", f)
	}
}
