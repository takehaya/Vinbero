package vinbero

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// The checks below warn about bridge-domain setups the data plane accepts
// but cannot serve. They refuse nothing: each setup works in part (a port
// whose segments this PE is the DF of, a bridge that only carries local
// frames), and a refusal would take that away from a running node.
//
//   - ACs of one port in a BD on different Ethernet Segments, or on a
//     segment and on none. Split horizon and the DF filter decide per port
//     at best, so a BUM frame from a remote PE leaves that port for all of
//     its ACs or for none of them, by the verdict of one segment.
//   - An AC with a VLAN whose VLAN device on the same port is a bridge
//     port. A frame decapsulated from a remote PE keeps the AC's tag, and
//     the VLAN device adds a second one when the frame leaves through it.
//
// docs/design/*/bridge_domain.md ("Setups the data plane cannot serve")
// states both for the operator.

// l2AC is one AC as the setup checks see it.
type l2AC struct {
	ifindex uint32
	vlan    uint16
	bd      uint16
	esi     [bpf.ESILen]byte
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

// netlinkBridgeVlanPorts lists the VLAN devices that are ports of a
// bridge, by their lower device's ifindex and VLAN ID.
func netlinkBridgeVlanPorts() (map[portVLAN]bridgeVlanPort, error) {
	links, err := netlink.LinkList()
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

// headendL2ACs reads the ACs in the maps that keep selects (all of them
// when it is nil), with their ESIs: only those it keeps cost an ESI lookup.
func headendL2ACs(maps l2CircuitMaps, keep func(bpf.HeadendL2Key, *bpf.HeadendEntry) bool) ([]l2AC, error) {
	entries, err := maps.ListHeadendL2()
	if err != nil {
		return nil, err
	}
	acs := make([]l2AC, 0, len(entries))
	for k, e := range entries {
		if keep != nil && !keep(k, e) {
			continue
		}
		esi, err := maps.GetHeadendL2Esi(k.Ifindex, k.VlanId)
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return nil, err
		}
		acs = append(acs, l2AC{ifindex: k.Ifindex, vlan: k.VlanId, bd: e.BdId, esi: esi})
	}
	return acs, nil
}

// l2PortKey is one port of one BD.
type l2PortKey struct {
	bd      uint16
	ifindex uint32
}

// mixedSegmentPorts returns, sorted, the ports of a BD whose ACs in that BD
// are not all on the same segment (zero counting as none). A BD of 0 has no
// flooding and is left out.
func mixedSegmentPorts(acs []l2AC) map[l2PortKey][]l2AC {
	byPort := map[l2PortKey][]l2AC{}
	for _, ac := range acs {
		if ac.bd == 0 {
			continue
		}
		k := l2PortKey{ac.bd, ac.ifindex}
		byPort[k] = append(byPort[k], ac)
	}
	for k, port := range byPort {
		if !slices.ContainsFunc(port, func(ac l2AC) bool { return ac.esi != port[0].esi }) {
			delete(byPort, k)
			continue
		}
		slices.SortFunc(port, func(a, b l2AC) int { return cmp.Compare(a.vlan, b.vlan) })
	}
	return byPort
}

// warnMixedSegmentPort logs a port of a BD whose ACs are on different
// segments.
func (c *L2Circuits) warnMixedSegmentPort(k l2PortKey, port []l2AC) {
	vlans := make([]string, 0, len(port))
	for _, ac := range port {
		esi := "none"
		if ac.esi != ([bpf.ESILen]byte{}) {
			esi = hex.EncodeToString(ac.esi[:])
		}
		vlans = append(vlans, fmt.Sprintf("vlan %d: esi %s", ac.vlan, esi))
	}
	c.logger.Warn("the ACs of one port in a bridge domain are on different Ethernet Segments, or on one and on none; "+
		"split horizon and the DF filter cannot tell them apart, so a BUM frame from a remote PE leaves the port for all of them "+
		"or for none of them by the verdict of one segment: a multi-homed CE can get it twice, and a host behind another AC of the port not at all. "+
		"Put the ACs of each segment on a port of their own",
		zap.Uint16("bd_id", k.bd), zap.String("interface", c.linkName(k.ifindex)), zap.Uint32("ifindex", k.ifindex),
		zap.Strings("acs", vlans))
}

// warnBridgedVlanDevice logs an AC whose VLAN device is a bridge port.
func (c *L2Circuits) warnBridgedVlanDevice(ac l2AC, dev bridgeVlanPort) {
	c.logger.Warn("the VLAN device of an L2 headend circuit is a bridge port; a frame decapsulated from a remote PE "+
		"keeps the circuit's VLAN tag and gets a second one when it leaves through the VLAN device (a BUM frame the bridge floods, "+
		"every one in tc BUM mode, and a known unicast while the FDB entry the bridge learned points at the VLAN device), "+
		"so hosts behind the port do not get broadcasts from remote PEs. Make the port itself the bridge member",
		zap.String("interface", c.linkName(ac.ifindex)), zap.Uint32("ifindex", ac.ifindex), zap.Uint16("vlan", ac.vlan),
		zap.String("vlan_device", dev.name), zap.String("bridge", dev.bridge))
}

// checkSetup warns about the setups above that ckt, just created, is part
// of. It runs once per create of an AC in a BD, never per frame, MAC or
// route. The segment check walks the entries of headend_l2_map (the
// create of an AC on a segment walks it once more to derive the BD's
// local ESI) and reads the ESIs of the ACs on ckt's port in ckt's BD only.
// The VLAN device check, for an AC with a VLAN, reads the host's links. A
// failed read is logged and checks nothing.
func (c *L2Circuits) checkSetup(ckt L2Circuit) {
	if ckt.Entry == nil || ckt.Entry.BdId == 0 {
		return
	}
	if ckt.VLAN != 0 {
		c.checkBridgedVlanDevices([]l2AC{{ifindex: ckt.Link.Ifindex, vlan: ckt.VLAN, bd: ckt.Entry.BdId}})
	}
	k := l2PortKey{ckt.Entry.BdId, ckt.Link.Ifindex}
	acs, err := headendL2ACs(c.maps, func(key bpf.HeadendL2Key, e *bpf.HeadendEntry) bool {
		return key.Ifindex == k.ifindex && e.BdId == k.bd
	})
	if err != nil {
		c.logger.Warn("bridge-domain setup check skipped", zap.Error(err))
		return
	}
	if port, ok := mixedSegmentPorts(acs)[k]; ok {
		c.warnMixedSegmentPort(k, port)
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
	acs, err := headendL2ACs(c.maps, nil)
	if err != nil {
		c.logger.Warn("bridge-domain setup check skipped", zap.Error(err))
		return
	}
	slices.SortFunc(acs, func(a, b l2AC) int {
		return cmp.Or(cmp.Compare(a.ifindex, b.ifindex), cmp.Compare(a.vlan, b.vlan))
	})
	c.checkBridgedVlanDevices(acs)
	mixed := mixedSegmentPorts(acs)
	keys := make([]l2PortKey, 0, len(mixed))
	for k := range mixed {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b l2PortKey) int {
		return cmp.Or(cmp.Compare(a.bd, b.bd), cmp.Compare(a.ifindex, b.ifindex))
	})
	for _, k := range keys {
		c.warnMixedSegmentPort(k, mixed[k])
	}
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
