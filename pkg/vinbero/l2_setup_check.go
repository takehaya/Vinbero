package vinbero

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// The checks below warn about bridge-domain setups the data plane accepts
// but cannot serve. They refuse nothing: each setup works in part (a BD
// whose segments this PE is the DF of, a bridge that only carries local
// frames), and a refusal would take that away from a running node.
//
//   - A BD whose ACs are on more than one segment, or on a segment and on
//     none, that the per-port filter cannot take (ACs with different VLAN
//     IDs, too many ACs or segments). The data plane warns about it when a
//     create makes the BD such a BD (bpf.MapOperations.deriveBdLocalEsi),
//     and CheckSetups at start.
//   - An AC with a VLAN whose VLAN device on the same port is a bridge
//     port. A frame decapsulated from a remote PE keeps the AC's tag, and
//     the VLAN device adds a second one when the frame leaves through it:
//     what the bridge floods or sends by its FDB in a tc-mode BD, what
//     falls back to the bridge in an xdp-mode BD.
//
// docs/design/*/bridge_domain.md ("Setups the data plane cannot serve")
// states both for the operator.

// l2AC is one AC as the setup checks see it.
type l2AC struct {
	ifindex uint32
	vlan    uint16
	bd      uint16
}

// portVLAN is a VLAN ID on a port.
type portVLAN struct {
	ifindex uint32
	vlan    uint16
}

// bridgeVlanPort is a VLAN device enslaved to a bridge.
type bridgeVlanPort struct {
	name, bridge string
}

// linkDumpAttempts is how many times a link dump the kernel interrupts
// (netlink.ErrDumpInterrupted: the links changed meanwhile) is read.
const linkDumpAttempts = 5

func dumpLinks(list func() ([]netlink.Link, error)) ([]netlink.Link, error) {
	var links []netlink.Link
	var err error
	for range linkDumpAttempts {
		if links, err = list(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	return links, err
}

// netlinkBridgeVlanPorts lists the VLAN devices that are ports of a
// bridge, by their lower device's ifindex and VLAN ID.
func netlinkBridgeVlanPorts() (map[portVLAN]bridgeVlanPort, error) {
	return bridgeVlanPortsOf(netlink.LinkList)
}

// bridgeVlanPortsOf is netlinkBridgeVlanPorts over the dump list, read
// again while the kernel interrupts it.
func bridgeVlanPortsOf(list func() ([]netlink.Link, error)) (map[portVLAN]bridgeVlanPort, error) {
	links, err := dumpLinks(list)
	if err != nil {
		return nil, fmt.Errorf("list links: %w", err)
	}
	bridges := map[int]string{}
	for _, l := range links {
		if _, ok := l.(*netlink.Bridge); ok {
			bridges[l.Attrs().Index] = l.Attrs().Name
		}
	}
	out := map[portVLAN]bridgeVlanPort{}
	for _, l := range links {
		v, ok := l.(*netlink.Vlan)
		if !ok || v.ParentIndex <= 0 || v.VlanId <= 0 {
			continue
		}
		if br, ok := bridges[v.MasterIndex]; ok {
			out[portVLAN{uint32(v.ParentIndex), uint16(v.VlanId)}] = bridgeVlanPort{name: v.Name, bridge: br}
		}
	}
	return out, nil
}

// headendL2ACs reads the ACs in the maps.
func headendL2ACs(maps l2CircuitMaps) ([]l2AC, error) {
	entries, err := maps.ListHeadendL2()
	if err != nil {
		return nil, err
	}
	acs := make([]l2AC, 0, len(entries))
	for k, e := range entries {
		acs = append(acs, l2AC{ifindex: k.Ifindex, vlan: k.VlanId, bd: e.BdId})
	}
	return acs, nil
}

// warnBridgedVlanDevice logs an AC whose VLAN device is a bridge port.
func (c *L2Circuits) warnBridgedVlanDevice(ac l2AC, dev bridgeVlanPort) {
	c.logger.Warn("the VLAN device of an L2 headend circuit is a bridge port; a frame decapsulated from a remote PE "+
		"keeps the circuit's VLAN tag and gets a second one when it leaves through the VLAN device: in tc BUM mode every BUM frame "+
		"the bridge floods and a known unicast while the FDB entry the bridge learned points at the VLAN device, in xdp BUM mode "+
		"the frames that fall back to the bridge (BUM_XDP_FALLBACK; on a kernel without xdp BUM replication the BD runs as in tc mode). "+
		"Hosts behind the port then miss broadcasts from remote PEs. "+
		"Make the port itself the bridge member",
		zap.String("interface", c.linkName(ac.ifindex)), zap.Uint32("ifindex", ac.ifindex), zap.Uint16("vlan", ac.vlan),
		zap.String("vlan_device", dev.name), zap.String("bridge", dev.bridge))
}

// CheckCreated warns about the VLAN device setup above that ckts, just
// created by one request, are part of. It reads the host's links once for
// all of them, and not at all when none has a VLAN and a BD; never per
// frame, MAC or route. A failed read is logged and checks nothing. The
// creates themselves warn about the BDs' ports on segments.
func (c *L2Circuits) CheckCreated(ckts []L2Circuit) {
	acs := make([]l2AC, 0, len(ckts))
	for _, ckt := range ckts {
		if ckt.Entry != nil && ckt.Entry.BdId != 0 && ckt.VLAN != 0 {
			acs = append(acs, l2AC{ifindex: ckt.Link.Ifindex, vlan: ckt.VLAN, bd: ckt.Entry.BdId})
		}
	}
	if len(acs) > 0 {
		c.checkBridgedVlanDevices(acs)
	}
}

// checkBridgedVlanDevices warns for each of acs in a BD with a VLAN whose
// VLAN device is a bridge port. A circuit of BD 0 sends what it decaps to
// its port, past any bridge, and is left out.
func (c *L2Circuits) checkBridgedVlanDevices(acs []l2AC) {
	ports, err := c.bridgeVlanPorts()
	if err != nil {
		c.logger.Warn("bridge VLAN port check skipped", zap.Error(err))
		return
	}
	for _, ac := range acs {
		if dev, ok := ports[portVLAN{ac.ifindex, ac.vlan}]; ok && ac.vlan != 0 && ac.bd != 0 {
			c.warnBridgedVlanDevice(ac, dev)
		}
	}
}

// CheckSetups warns, at start, about every setup above in the maps,
// including ACs a version that saved no circuits left in pinned maps. The
// daemon runs it once the bridges of the state file and of the config are
// there.
func (c *L2Circuits) CheckSetups() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.maps.CheckBdLocalEsi(); err != nil {
		c.logger.Warn("bridge-domain segment check skipped", zap.Error(err))
	}
	acs, err := headendL2ACs(c.maps)
	if err != nil {
		c.logger.Warn("bridge VLAN port check skipped", zap.Error(err))
		return
	}
	slices.SortFunc(acs, func(a, b l2AC) int {
		return cmp.Or(cmp.Compare(a.ifindex, b.ifindex), cmp.Compare(a.vlan, b.vlan))
	})
	c.checkBridgedVlanDevices(acs)
}

// CheckBridgeMembers warns for each of members, just made ports of bridge,
// that is the VLAN device of a port and VLAN that carry an AC in a BD. It reads
// each member and looks its AC up by key, whatever the number of ACs.
func (c *L2Circuits) CheckBridgeMembers(bridge string, members []string) {
	for _, name := range members {
		dev, found, err := c.vlanDevice(name)
		if err != nil {
			c.logger.Warn("bridge VLAN port check skipped", zap.String("interface", name), zap.Error(err))
			continue
		}
		if !found {
			continue
		}
		entry, err := c.maps.GetHeadendL2(dev.ifindex, dev.vlan)
		if err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				c.logger.Warn("bridge VLAN port check skipped", zap.String("interface", name), zap.Error(err))
			}
			continue
		}
		if entry == nil || entry.BdId == 0 {
			continue
		}
		c.warnBridgedVlanDevice(l2AC{ifindex: dev.ifindex, vlan: dev.vlan}, bridgeVlanPort{name: name, bridge: bridge})
	}
}

// netlinkVlanDevice reads the lower device and VLAN ID of the VLAN device
// name; found is false when name is no VLAN device, or not there.
func netlinkVlanDevice(name string) (portVLAN, bool, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return portVLAN{}, false, nil
		}
		return portVLAN{}, false, fmt.Errorf("read link %s: %w", name, err)
	}
	v, ok := l.(*netlink.Vlan)
	if !ok || v.ParentIndex <= 0 || v.VlanId <= 0 {
		return portVLAN{}, false, nil
	}
	return portVLAN{uint32(v.ParentIndex), uint16(v.VlanId)}, true, nil
}

// linkName is the name of the interface at ifindex, or "" when there is
// none or the lookup fails.
func (c *L2Circuits) linkName(ifindex uint32) string {
	link, found, err := c.linkByIndex(ifindex)
	if err != nil || !found {
		return ""
	}
	return link.Name
}
