package vinbero

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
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

const vlanWarning = "VLAN device of an L2 headend circuit is a bridge port"

// The circuits a request created warn when the VLAN device of an AC's VLAN
// on the same port is a bridge port; an AC without a VLAN, another VLAN, a
// VLAN device on another port, or an AC of BD 0 does not. The links are
// read once per request, and not for a request without an AC that could
// warn. The warning tells the BUM modes apart: an xdp-mode BD floods to the
// ACs' ports from XDP, and only the frames that fall back reach the bridge.
func TestL2CircuitsCheckCreatedWarnsBridgedVlanDevice(t *testing.T) {
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	l2 := LinkID{Name: "eth2", Ifindex: 12, MAC: macB}
	ports := map[portVLAN]bridgeVlanPort{{11, 100}: {name: "eth1.100", bridge: "br10"}}
	links := map[uint32]LinkID{11: l1, 12: l2}

	c, _, logs := observedCircuits(t, links, ports)
	dumps := 0
	c.bridgeVlanPorts = func() (map[portVLAN]bridgeVlanPort, error) {
		dumps++
		return ports, nil
	}
	create := func(ckts ...L2Circuit) {
		t.Helper()
		for _, ckt := range ckts {
			if err := c.Create(ckt); err != nil {
				t.Fatal(err)
			}
		}
		c.CheckCreated(ckts)
	}
	create(circuitOn(l1, 0, 10, [bpf.ESILen]byte{}), circuitOn(l1, 100, 0, [bpf.ESILen]byte{}))
	if dumps != 0 {
		t.Fatalf("%d link dumps for ACs without a VLAN or a BD, want none", dumps)
	}
	create(circuitOn(l1, 200, 10, [bpf.ESILen]byte{}), circuitOn(l2, 100, 10, [bpf.ESILen]byte{}), circuitOn(l2, 300, 10, [bpf.ESILen]byte{}))
	if got := warningsWith(logs, vlanWarning); len(got) != 0 || dumps != 1 {
		t.Fatalf("warned for %v after %d link dumps, want none after one", got, dumps)
	}
	create(circuitOn(l1, 100, 10, [bpf.ESILen]byte{}))
	got := warningsWith(logs, vlanWarning)
	if len(got) != 1 {
		t.Fatalf("warnings %v, want one", got)
	}
	f := got[0].ContextMap()
	if f["interface"] != "eth1" || fmt.Sprint(f["vlan"]) != "100" || f["vlan_device"] != "eth1.100" || f["bridge"] != "br10" {
		t.Errorf("fields %v", f)
	}
	if msg := got[0].Message; !strings.Contains(msg, "in tc BUM mode every BUM frame") ||
		!strings.Contains(msg, "in xdp BUM mode the frames that fall back to the bridge") {
		t.Errorf("warning %q does not tell the BUM modes apart", msg)
	}
}

// At start every such setup in the maps is warned about once, including
// ACs with no record in the state file: the VLAN device here, and the BD's
// ports on segments by the data plane's check, which runs once. A create
// leaves the segments to the data plane, which warns as it derives the BD.
func TestL2CircuitsCheckSetupsAtStart(t *testing.T) {
	l1 := LinkID{Name: "eth1", Ifindex: 11, MAC: macA}
	ports := map[portVLAN]bridgeVlanPort{{11, 100}: {name: "eth1.100", bridge: "br10"}}
	c, m, logs := observedCircuits(t, map[uint32]LinkID{11: l1}, ports)
	if err := c.Create(circuitOn(l1, 200, 10, esi1)); err != nil {
		t.Fatal(err)
	}
	if m.bdChecks != 0 || logs.Len() != 0 {
		t.Fatalf("a create ran %d BD checks and logged %v", m.bdChecks, logs.All())
	}
	ckt := circuitOn(l1, 100, 10, esi2)
	if err := m.CreateHeadendL2(ckt.Link.Ifindex, ckt.VLAN, ckt.Entry, ckt.ESI); err != nil {
		t.Fatal(err)
	}
	c.CheckSetups()
	if m.bdChecks != 1 {
		t.Errorf("%d BD checks, want one", m.bdChecks)
	}
	if got := warningsWith(logs, vlanWarning); len(got) != 1 {
		t.Errorf("VLAN device warnings %v, want one", got)
	}
	if n := logs.Len(); n != 1 {
		t.Errorf("%d warnings, want 1", n)
	}

	// A BD check that fails is logged and the VLAN check still runs.
	m.failBdCheck = true
	c.CheckSetups()
	if got := warningsWith(logs, "bridge-domain segment check skipped"); len(got) != 1 {
		t.Errorf("skip warnings %v, want one", got)
	}
	if got := warningsWith(logs, vlanWarning); len(got) != 2 {
		t.Errorf("VLAN device warnings %v after a failed BD check, want a second one", got)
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

// A link dump the kernel interrupts is read again, up to linkDumpAttempts
// times; another error is not.
func TestBridgeVlanPortsRetriesInterruptedDump(t *testing.T) {
	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "br10"}}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 6, Name: "eth1.100", ParentIndex: 11, MasterIndex: 5}, VlanId: 100}
	dumpFailing := func(failures int, err error) (func() ([]netlink.Link, error), *int) {
		calls := 0
		return func() ([]netlink.Link, error) {
			calls++
			if calls <= failures {
				return nil, err
			}
			return []netlink.Link{br, vlan}, nil
		}, &calls
	}
	list, calls := dumpFailing(linkDumpAttempts-1, netlink.ErrDumpInterrupted)
	ports, err := bridgeVlanPortsOf(list)
	if err != nil || *calls != linkDumpAttempts || ports[portVLAN{11, 100}] != (bridgeVlanPort{name: "eth1.100", bridge: "br10"}) {
		t.Fatalf("after %d interrupted dumps: %v, %v after %d calls", linkDumpAttempts-1, ports, err, *calls)
	}
	list, calls = dumpFailing(linkDumpAttempts, netlink.ErrDumpInterrupted)
	if _, err := bridgeVlanPortsOf(list); !errors.Is(err, netlink.ErrDumpInterrupted) || *calls != linkDumpAttempts {
		t.Fatalf("every dump interrupted: %v after %d calls, want the error after %d", err, *calls, linkDumpAttempts)
	}
	list, calls = dumpFailing(1, errors.New("injected"))
	if _, err := bridgeVlanPortsOf(list); err == nil || *calls != 1 {
		t.Fatalf("another error: %v after %d calls, want it after one", err, *calls)
	}
}

type bootCircuitSink struct {
	up, unknown bool
	changes     int
}

func (s *bootCircuitSink) CircuitUnknown(_ uint32, _, _ uint16, _ [bpf.ESILen]byte, up bool) {
	s.up, s.unknown = up, true
}

func (s *bootCircuitSink) CircuitChanged(_ uint32, _, _ uint16, _ [bpf.ESILen]byte, up bool) {
	s.changes++
	s.up = up
}
func (*bootCircuitSink) CircuitPortChanged(uint32, bool) {}

func TestCircuitSinkCreateLookupError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bootCircuitSink
	}{
		{unix.EINTR, bootCircuitSink{unknown: true}},
		{netlink.LinkNotFoundError{}, bootCircuitSink{changes: 1}},
	} {
		port := LinkID{Name: "veth0", Ifindex: 7, MAC: macA}
		c, _, _ := newTestCircuits(map[uint32]LinkID{7: port})
		var sink bootCircuitSink
		if err := c.setCircuitSink(&sink, func() ([]netlink.Link, error) { return nil, nil }, nil); err != nil {
			t.Fatal(err)
		}
		if err := c.create(circuitOn(port, 10, 100, esi1), func(int) (netlink.Link, error) {
			return nil, tc.err
		}); err != nil {
			t.Fatal(err)
		}
		if sink != tc.want {
			t.Fatalf("post-create lookup %T: got %+v, want %+v", tc.err, sink, tc.want)
		}
	}
}

func TestCircuitSinkInterruptedDump(t *testing.T) {
	c, m, logs := observedCircuits(t, nil, nil)
	m.entries[circuitKey{7, 10}] = bpf.HeadendEntry{BdId: 1}
	var sink bootCircuitSink
	calls := 0
	err := c.setCircuitSink(&sink, func() ([]netlink.Link, error) {
		calls++
		return []netlink.Link{&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 7, RawFlags: unix.IFF_RUNNING}}}, netlink.ErrDumpInterrupted
	}, nil)
	if err != nil || calls != linkDumpAttempts || !sink.up || logs.Len() != 1 {
		t.Fatalf("boot with partial dump: %v calls=%d up=%v warnings=%d", err, calls, sink.up, logs.Len())
	}
}

func TestCircuitSinkMissingLink(t *testing.T) {
	for _, tc := range []struct {
		err error
		up  bool
	}{{nil, true}, {netlink.LinkNotFoundError{}, false}, {unix.EINTR, true}} {
		c, m, _ := observedCircuits(t, nil, nil)
		m.entries[circuitKey{7, 10}] = bpf.HeadendEntry{BdId: 1}
		m.entries[circuitKey{7, 20}] = bpf.HeadendEntry{BdId: 1}
		var sink bootCircuitSink
		calls := 0
		err := c.setCircuitSink(&sink, func() ([]netlink.Link, error) { return nil, netlink.ErrDumpInterrupted }, func(i int) (netlink.Link, error) {
			calls++
			if i != 7 {
				t.Fatal(i)
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: i, RawFlags: unix.IFF_RUNNING}}, tc.err
		})
		if err != nil || calls != 1 || sink.up != tc.up || sink.unknown != errors.Is(tc.err, unix.EINTR) {
			t.Fatalf("lookup %v: %v calls=%d up=%v", tc.err, err, calls, sink.up)
		}
	}
}

type interruptedCircuitMaps struct {
	*fakeL2Maps
	read int
}

func (m *interruptedCircuitMaps) GetHeadendL2Ext(i uint32, v uint16) (bpf.BpfHeadendL2ExtVal, error) {
	m.read++
	if m.read == 2 {
		return bpf.BpfHeadendL2ExtVal{}, unix.EIO
	}
	return m.fakeL2Maps.GetHeadendL2Ext(i, v)
}

func TestCircuitSinkRetryClearsPartialSnapshot(t *testing.T) {
	c, m, _ := observedCircuits(t, nil, nil)
	c.maps = &interruptedCircuitMaps{fakeL2Maps: m}
	m.entries[circuitKey{7, 10}] = bpf.HeadendEntry{BdId: 1}
	m.entries[circuitKey{7, 20}] = bpf.HeadendEntry{BdId: 1}
	var sink bootCircuitSink
	list := func() ([]netlink.Link, error) {
		return []netlink.Link{&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 7, RawFlags: unix.IFF_RUNNING}}}, nil
	}
	if err := c.setCircuitSink(&sink, list, nil); !errors.Is(err, unix.EIO) || sink.changes != 0 || c.sink != nil {
		t.Fatalf("failed dump exposed a partial snapshot: err=%v changes=%d", err, sink.changes)
	}
	if err := c.setCircuitSink(&sink, list, nil); err != nil || !sink.up || len(c.published) != 2 {
		t.Fatalf("retry: err=%v up=%t published=%d", err, sink.up, len(c.published))
	}
}
