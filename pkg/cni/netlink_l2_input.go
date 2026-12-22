package cni

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The sysctls of bridgeHardening leave two ways from a pod of a bridge
// domain into the node's IP stack:
//
//   - The kernel does not validate the source of a packet from 0.0.0.0 to
//     255.255.255.255 or to a link-local multicast group, so rp_filter lets
//     it through to every UDP socket of the node on its port.
//   - The bridge does not forward a frame to a reserved group address
//     (01:80:c2:00:00:0X: LLDP, LACP, 802.1X) but leaves it to the stack on
//     the port itself, where no setting of the bridge applies.
//
// So the bridge drops all it would hand to the stack (dropBridgeInput), and
// its pod ports forward the reserved groups like any other multicast
// (reservedGroups), which takes them to that drop too. A filter on the port
// would not do: vinberod's TCX program runs before it and ends the
// classification. Neither touches what the bridge forwards between its
// ports, learns, or sends for a decapsulated frame.

// inputDropName names the filter that drops a bridge's input.
const inputDropName = "vinbero_cni_drop"

// tcActShot is TC_ACT_SHOT (include/uapi/linux/pkt_cls.h).
const tcActShot = 2

// dropBridgeInput makes the bridge device drop every frame it receives for
// the node's stack, with a tc filter on its ingress, unless the filter is
// there.
func dropBridgeInput(br netlink.Link) error {
	if there, err := bridgeInputDropped(br); err != nil || there {
		return err
	}
	qdisc := &netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: br.Attrs().Index, Parent: netlink.HANDLE_CLSACT, Handle: netlink.MakeHandle(0xffff, 0),
	}}
	if err := netlink.QdiscAdd(qdisc); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("add clsact: %w", err)
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Name: inputDropName, Type: ebpf.SchedCLS,
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, tcActShot), asm.Return()},
	})
	if err != nil {
		return fmt.Errorf("load the drop program: %w", err)
	}
	defer func() { _ = prog.Close() }()
	// Add, not replace: the place may hold a filter of somebody else.
	err = netlink.FilterAdd(&netlink.BpfFilter{
		FilterAttrs: netlink.FilterAttrs{
			LinkIndex: br.Attrs().Index, Parent: netlink.HANDLE_MIN_INGRESS,
			Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL,
		},
		Fd: prog.FD(), Name: inputDropName, DirectAction: true,
	})
	if errors.Is(err, unix.EEXIST) {
		// Another ADD may have been first.
		if there, lerr := bridgeInputDropped(br); lerr != nil || there {
			return lerr
		}
	}
	if err != nil {
		return fmt.Errorf("add the drop filter at priority 1: %w", err)
	}
	return nil
}

// bridgeInputDropped reports whether the filter of dropBridgeInput is there.
func bridgeInputDropped(br netlink.Link) (bool, error) {
	filters, err := netlink.FilterList(br, netlink.HANDLE_MIN_INGRESS)
	if err != nil {
		return false, fmt.Errorf("list the filters of %s: %w", br.Attrs().Name, err)
	}
	for _, f := range filters {
		if b, ok := f.(*netlink.BpfFilter); ok && b.Name == inputDropName && b.DirectAction {
			return true, nil
		}
	}
	return false, nil
}

// reservedGroups is the group_fwd_mask of a pod port: the bridge forwards
// every reserved group address, one bit for each last byte 0x00 to 0x0f,
// but the one of MAC pause frames, which the kernel does not let be set and
// drops.
const reservedGroups uint16 = 0xffff &^ (1 << 1)

// ForwardReservedGroups makes the bridge forward the port's frames to
// reserved group addresses instead of leaving them to the node's stack. The
// port must be in its bridge; the setting goes when it leaves.
func (kernelNetops) ForwardReservedGroups(hostIf string) error {
	l, err := netlink.LinkByName(hostIf)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetBRSlaveGroupFwdMask(l, reservedGroups); err != nil {
		return fmt.Errorf("set group_fwd_mask of %s: %w", hostIf, err)
	}
	return nil
}

// groupFwdMask reads the group_fwd_mask of a bridge port.
func groupFwdMask(port netlink.Link) (uint16, error) {
	val, err := bridgePortAttr(port, nl.IFLA_BRPORT_GROUP_FWD_MASK)
	if err != nil {
		return 0, err
	}
	if len(val) != 2 {
		return 0, fmt.Errorf("%s reports no group_fwd_mask", port.Attrs().Name)
	}
	return nl.NativeEndian().Uint16(val), nil
}

// bridgePortAttr reads one IFLA_BRPORT_* attribute of a bridge port, for
// those the netlink package sets but does not read; nil if it is missing.
func bridgePortAttr(port netlink.Link, attr int) ([]byte, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(port.Attrs().Index)
	req.AddData(msg)
	replies, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err == nil && len(replies) != 1 {
		err = fmt.Errorf("%d replies", len(replies))
	}
	if err != nil {
		return nil, fmt.Errorf("read the port settings of %s: %w", port.Attrs().Name, err)
	}
	return nestedAttr(replies[0][unix.SizeofIfInfomsg:], unix.IFLA_LINKINFO, nl.IFLA_INFO_SLAVE_DATA, attr)
}

// nestedAttr follows a path of nested attributes; nil when one is missing.
func nestedAttr(b []byte, path ...int) ([]byte, error) {
	for _, want := range path {
		attrs, err := nl.ParseRouteAttr(b)
		if err != nil {
			return nil, err
		}
		b = nil
		for _, a := range attrs {
			if int(a.Attr.Type&^unix.NLA_F_NESTED) == want {
				b = a.Value
			}
		}
	}
	return b, nil
}
