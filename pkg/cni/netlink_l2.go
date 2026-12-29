package cni

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A bridge-domain bridge is an L2 device only: it floods and learns MACs, and
// End.DT2 redirects decapsulated frames into its transmit path. It has no L3
// role — no address, no gateway. But the bridge device still has an IP input
// path in the host's network stack, and a pod can reach it by sending to the
// bridge's MAC. With forwarding on (Vinbero needs it for the underlay), a
// frame a pod addresses to another PE's SID would be routed out and decapsulated
// into another tenant, and an IPv4/UDP packet could reach a node service or a
// MUP headend. bridgeHardening closes that path for both families, but for
// what the kernel accepts without a valid source: that, and everything else
// the bridge would hand to the stack, is dropped before it (dropBridgeInput).
// None of these settings touch the L2 data path: the host veth's XDP program
// runs before the stack, the decap redirect is L2 transmit (not IP input),
// and FDB learning is L2, so pod-to-pod forwarding is unaffected.
//
// Each setting is the interface-scoped value. For rp_filter and arp_ignore
// the kernel takes the maximum of conf/all and conf/<bridge>: conf/all
// rp_filter=2 (a common default) makes the check loose whatever is set here,
// and the drop is what holds.
type sysctlSetting struct {
	// path is the /proc/sys path with one %s for the bridge name.
	path string
	val  string
	// optional skips the setting when the file is absent (e.g. MPLS not
	// built into the kernel), rather than failing.
	optional bool
	why      string
}

func bridgeHardening() []sysctlSetting {
	return []sysctlSetting{
		{"/proc/sys/net/ipv6/conf/%s/disable_ipv6", "1", false,
			"no IPv6 stack on the bridge (no link-local, no ND replies, no IPv6 forwarding from it)"},
		{"/proc/sys/net/ipv4/conf/%s/forwarding", "0", false,
			"do not forward IPv4 packets received on the bridge"},
		{"/proc/sys/net/ipv4/conf/%s/rp_filter", "1", false,
			"strict reverse-path: the bridge has no route back to a pod source, so packets from a pod's address fail source validation"},
		{"/proc/sys/net/ipv4/conf/%s/arp_ignore", "8", false,
			"never answer ARP for a local address on the bridge"},
		{"/proc/sys/net/ipv4/conf/%s/accept_local", "0", false,
			"do not accept packets with a local source address from the bridge"},
		{"/proc/sys/net/ipv4/conf/%s/route_localnet", "0", false,
			"do not route 127/8 on the bridge"},
		{"/proc/sys/net/ipv4/conf/%s/proxy_arp", "0", false,
			"no proxy ARP on the bridge"},
		{"/proc/sys/net/mpls/conf/%s/input", "0", true,
			"do not accept MPLS on the bridge (when MPLS is built in)"},
	}
}

func readSysctl(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// bridgeDevice returns the bridge of the name. vinberod answers for it from
// its records, so another device may have taken the name: hardening that one
// would cut it off. A bridge made again under the name (another ifindex than
// vinberod's, unless that is 0) is refused too: vinberod's FDB watch and the
// End.DT2U/DT2M SIDs still point to the old one, so with tc BUM the pod's
// MAC may not be advertised and frames from other nodes may not reach it.
func bridgeDevice(name string, ifindex uint32) (netlink.Link, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("bridge %s: %w", name, err)
	}
	if _, ok := l.(*netlink.Bridge); !ok {
		return nil, fmt.Errorf("bridge %s: the device of that name is a %s, not a bridge", name, l.Type())
	}
	if ifindex != 0 && uint32(l.Attrs().Index) != ifindex {
		return nil, fmt.Errorf("bridge %s: it was made again outside Vinbero (ifindex %d, vinberod has %d); restart vinberod, which still watches and redirects to the old one", name, l.Attrs().Index, ifindex)
	}
	return l, nil
}

func (kernelNetops) HardenBridge(bridge string, ifindex uint32) error {
	br, err := bridgeDevice(bridge, ifindex)
	if err != nil {
		return err
	}
	if err := dropBridgeInput(br); err != nil {
		return fmt.Errorf("harden bridge %s (drop what it hands to the node's stack): %w", bridge, err)
	}
	for _, s := range bridgeHardening() {
		path := fmt.Sprintf(s.path, bridge)
		if s.optional {
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				continue
			}
		}
		if err := os.WriteFile(path, []byte(s.val+"\n"), 0o644); err != nil {
			return fmt.Errorf("harden bridge %s (%s): %w", bridge, s.why, err)
		}
	}
	return nil
}

func (kernelNetops) CheckBridgeHardening(bridge string, ifindex uint32) error {
	br, err := bridgeDevice(bridge, ifindex)
	if err != nil {
		return err
	}
	if dropped, err := bridgeInputDropped(br); err != nil {
		return err
	} else if !dropped {
		return fmt.Errorf("bridge %s is missing the tc filter %s that drops what it hands to the node's stack", bridge, inputDropName)
	}
	for _, s := range bridgeHardening() {
		path := fmt.Sprintf(s.path, bridge)
		got, err := readSysctl(path)
		if errors.Is(err, os.ErrNotExist) {
			if s.optional {
				continue
			}
			return fmt.Errorf("bridge %s is missing %s", bridge, path)
		}
		if err != nil {
			return err
		}
		if got != s.val {
			return fmt.Errorf("bridge %s has %s=%s, want %s (%s)", bridge, path, got, s.val, s.why)
		}
	}
	return nil
}

func (k kernelNetops) HostVeth(name string, ifindex int, mac string) (present, matches bool, err error) {
	l, err := k.hostLink(name)
	if linkGone(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("look up host veth %s: %w", name, err)
	}
	if _, ok := l.(*netlink.Veth); !ok {
		return true, false, nil
	}
	if ifindex != 0 {
		return true, l.Attrs().Index == ifindex, nil
	}
	return true, mac == "" || strings.EqualFold(l.Attrs().HardwareAddr.String(), mac), nil
}

func (kernelNetops) LinkUp(ifname string) error {
	l, err := netlink.LinkByName(ifname)
	if err != nil {
		return err
	}
	return netlink.LinkSetUp(l)
}

// LinkDown takes the host veth down, so nothing the pod sends is received
// any more. One that is gone is down, and a device that is no veth is not the
// one ADD created (DeleteVeth).
func (k kernelNetops) LinkDown(ifname string) error {
	l, err := k.hostLink(ifname)
	if err == nil {
		if _, ok := l.(*netlink.Veth); !ok {
			return nil
		}
		err = netlink.LinkSetDown(l)
	}
	if err != nil && !linkGone(err) {
		return fmt.Errorf("set %s down: %w", ifname, err)
	}
	return nil
}

func (kernelNetops) ConfigurePodL2(p PodL2Config) error {
	pod, closeNS, err := openNetns(p.Netns)
	if err != nil {
		return err
	}
	defer closeNS()
	link, err := pod.LinkByName(p.IfName)
	if err != nil {
		return err
	}
	if err := refuseRoutedPrefix(pod, link, p.Address.Masked()); err != nil {
		return err
	}
	// The whole prefix on-link: pods of the bridge domain reach each other
	// with ordinary ARP/ND, no gateway.
	if err := pod.AddrReplace(link, &netlink.Addr{IPNet: prefixToIPNet(p.Address)}); err != nil {
		return fmt.Errorf("address %s on %s: %w", p.Address, p.IfName, err)
	}
	return pod.LinkSetUp(link)
}

// refuseRoutedPrefix refuses an on-link prefix the pod already reaches over
// another interface. The kernel would add a second connected route behind
// the first, and the pod's traffic for this network would leave through the
// other one.
func refuseRoutedPrefix(pod *netlink.Handle, link netlink.Link, prefix netip.Prefix) error {
	routes, err := pod.RouteListFiltered(unix.AF_INET, &netlink.Route{Dst: prefixToIPNet(prefix)}, netlink.RT_FILTER_DST)
	if err != nil {
		return fmt.Errorf("list the pod's routes to %s: %w", prefix, err)
	}
	for _, r := range routes {
		// The connected route will have metric 0: it goes before a blackhole
		// or unreachable route with a higher one, but behind one with 0.
		fallback := r.Type != unix.RTN_UNICAST && r.Priority != 0
		if r.LinkIndex == link.Attrs().Index || fallback {
			continue
		}
		if r.Type != unix.RTN_UNICAST {
			return fmt.Errorf("the pod has a route with metric 0 that drops %s (%s); it would stay ahead of the network's own", prefix, r)
		}
		dev := fmt.Sprintf("ifindex %d", r.LinkIndex)
		if l, err := pod.LinkByIndex(r.LinkIndex); err == nil {
			dev = l.Attrs().Name
		}
		return fmt.Errorf("the pod already routes %s through %s; a pod cannot join two networks with the same subnet", prefix, dev)
	}
	return nil
}

func (kernelNetops) CheckPodL2(p PodL2Config) error {
	pod, closeNS, err := openNetns(p.Netns)
	if err != nil {
		return err
	}
	defer closeNS()
	link, err := pod.LinkByName(p.IfName)
	if err != nil {
		return fmt.Errorf("pod interface %s: %w", p.IfName, err)
	}
	addrs, err := pod.AddrList(link, unix.AF_INET)
	if err != nil {
		return err
	}
	if !hasOnLinkAddr(addrs, p.Address) {
		return fmt.Errorf("pod interface %s lacks on-link address %s", p.IfName, p.Address)
	}
	if p.TxChecksumOff {
		return checkPodTxChecksumOff(p.Netns, p.IfName)
	}
	return nil
}

func hasOnLinkAddr(addrs []netlink.Addr, want netip.Prefix) bool {
	for _, a := range addrs {
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || ip.Unmap() != want.Addr() {
			continue
		}
		if ones, _ := a.Mask.Size(); ones == want.Bits() {
			return true
		}
	}
	return false
}

func (kernelNetops) CheckL2Host(hostIf, bridge string) error {
	host, err := netlink.LinkByName(hostIf)
	if err != nil {
		return fmt.Errorf("host veth %s: %w", hostIf, err)
	}
	br, err := netlink.LinkByName(bridge)
	if err != nil {
		return fmt.Errorf("bridge %s: %w", bridge, err)
	}
	if host.Attrs().MasterIndex != br.Attrs().Index {
		return fmt.Errorf("host veth %s is not a member of bridge %s", hostIf, bridge)
	}
	if host.Attrs().Flags&net.FlagUp == 0 {
		return fmt.Errorf("host veth %s is down", hostIf)
	}
	mask, err := groupFwdMask(host)
	if err != nil {
		return err
	}
	if mask != reservedGroups {
		return fmt.Errorf("host veth %s has group_fwd_mask %#x, want %#x: the bridge leaves frames to reserved group addresses to the node's stack", hostIf, mask, reservedGroups)
	}
	return nil
}

func fdbNeigh(lookup func(string) (netlink.Link, error), hostIf string, mac net.HardwareAddr) (*netlink.Neigh, netlink.Link, error) {
	l, err := lookup(hostIf)
	if err != nil {
		return nil, nil, err
	}
	return &netlink.Neigh{
		LinkIndex: l.Attrs().Index,
		Family:    unix.AF_BRIDGE,
		// NUD_NOARP ("bridge fdb add ... master static"): non-aging forwarding
		// entry (is_static=1, is_local=0). NUD_PERMANENT would set is_local=1,
		// making the bridge deliver frames for podMAC to its own host stack
		// instead of forwarding them out hostIf.
		State:        netlink.NUD_NOARP,
		Flags:        netlink.NTF_MASTER,
		HardwareAddr: mac,
	}, l, nil
}

func (kernelNetops) AddStaticFDB(hostIf string, mac net.HardwareAddr) error {
	n, _, err := fdbNeigh(netlink.LinkByName, hostIf, mac)
	if err != nil {
		return err
	}
	// Sticky: a frame another port sends with the pod's MAC as its source
	// does not move the entry to that port. A moved entry would stay, and
	// stay advertised, after DEL removed the pod's port, which finds no
	// entry on it to remove.
	n.Flags |= netlink.NTF_STICKY
	// Replace, not append: a retried ADD must not leave two FDB entries for
	// the same MAC. A static entry on a bridge port (not the port's own
	// MAC) is synced to fdb_map and advertised as RT2 by the FDB watcher.
	if err := netlink.NeighSet(n); err != nil {
		return fmt.Errorf("static fdb %s dev %s: %w", mac, hostIf, err)
	}
	return nil
}

// DelStaticFDB removes the pod's static FDB entry. It goes with the port,
// so a host veth that is gone, before or during the call, leaves nothing to
// remove (linkGone). A host veth that is not a bridge port (an ADD that
// failed before it joined the bridge) has no entry either: the kernel
// answers EOPNOTSUPP there.
func (k kernelNetops) DelStaticFDB(hostIf string, mac net.HardwareAddr) error {
	n, _, err := fdbNeigh(k.hostLink, hostIf, mac)
	if linkGone(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := netlink.NeighDel(n); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.EOPNOTSUPP) && !linkGone(err) {
		return fmt.Errorf("delete static fdb %s dev %s: %w", mac, hostIf, err)
	}
	return nil
}
