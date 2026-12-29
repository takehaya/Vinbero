package cni

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// podGateway is the next hop the pod routes through. It is never assigned
// to an interface: the pod reaches it through a permanent neighbour entry
// for the host veth's MAC, so no ARP is needed in either direction.
var podGateway = netip.MustParseAddr("169.254.1.1")

// Veth is the pair ADD creates.
type Veth struct {
	HostIfindex int
	HostMAC     net.HardwareAddr
	PodMAC      net.HardwareAddr
}

// PodConfig is the pod side of an attachment.
type PodConfig struct {
	Netns   string
	IfName  string
	Address netip.Addr     // configured as a /32
	Routes  []netip.Prefix // routed via podGateway
	GwMAC   net.HardwareAddr
	// TxChecksumOff makes CheckPod also require TX checksum offload off.
	TxChecksumOff bool
}

// HostConfig is the host side of an attachment.
type HostConfig struct {
	Veth    string
	VRF     string
	TableID uint32
	PodIP   netip.Addr
	PodMAC  net.HardwareAddr
}

// Netops is the netlink work of an attachment.
type Netops interface {
	CreateVeth(netnsPath, podIf, hostIf, tmpIf string, mtu int) (Veth, error)
	// DisablePodTxChecksum turns TX checksum offload off on the pod
	// interface (NetConf.TxChecksumOffload).
	DisablePodTxChecksum(netnsPath, podIf string) error
	ConfigurePod(p PodConfig) error
	// EnslaveHost puts the host veth into the VRF and brings it up.
	EnslaveHost(hostIf, vrf string, tableID uint32) error
	// CheckVRF verifies the VRF's device is a VRF on the table, with the
	// ifindex vinberod has for it (0: not compared).
	CheckVRF(vrf string, tableID, ifindex uint32) error
	// HasPorts reports whether an interface is enslaved to the device.
	HasPorts(dev string) (bool, error)
	// AddHostRoute installs the pod's /32 into the VRF table as a static
	// route (what vinberod advertises) and its permanent neighbour entry.
	AddHostRoute(h HostConfig) error
	// DelHostRoute removes them; missing ones succeed.
	DelHostRoute(h HostConfig) error
	// DeleteVeth removes the pair through its host end, which ADD names
	// after the attachment; without that end there is no pair of ours. A
	// missing pair succeeds.
	DeleteVeth(hostIf string) error
	CheckPod(p PodConfig) error
	CheckHost(h HostConfig) error
	// HostLinks lists the names of the interfaces in the host network
	// namespace, in one dump.
	HostLinks() (map[string]struct{}, error)
	// HasHostLink reports whether the host network namespace has an
	// interface of the name, without a dump.
	HasHostLink(name string) (bool, error)

	// --- L2 mode ---
	// HostVeth reports whether the name exists and whether it is the
	// recorded veth. Without an ifindex, check the MAC if available.
	HostVeth(name string, ifindex int, mac string) (present, matches bool, err error)
	// LinkUp brings a host interface up; a missing one is an error.
	LinkUp(ifname string) error
	// LinkDown takes a host veth down; a missing one succeeds.
	LinkDown(ifname string) error
	// ForwardReservedGroups makes the bridge of a pod port forward its
	// frames to reserved group addresses instead of handing them to the
	// node's stack on the port.
	ForwardReservedGroups(hostIf string) error
	// ConfigurePodL2 puts the pod address on the pod interface on-link (the
	// whole prefix, no /32, no gateway) and brings it up. IPv6 and ARP ride
	// the bridge domain, so no neighbour entry is written.
	ConfigurePodL2(p PodL2Config) error
	// HardenBridge closes every path from a pod port into the host stack
	// through the bridge-domain bridge (see bridgeHardening). Idempotent.
	// ifindex is the bridge vinberod has (0: not known); a bridge of the
	// name with another ifindex is refused.
	HardenBridge(bridge string, ifindex uint32) error
	// CheckBridgeHardening verifies HardenBridge is in effect.
	CheckBridgeHardening(bridge string, ifindex uint32) error
	// AddStaticFDB adds a static (non-aging, forwarding) FDB entry for the pod MAC on the
	// host veth, so the pod's MAC is advertised as an EVPN RT2 even before
	// the pod sends a frame. Idempotent.
	AddStaticFDB(hostIf string, mac net.HardwareAddr) error
	// DelStaticFDB removes it; a missing entry or interface succeeds.
	DelStaticFDB(hostIf string, mac net.HardwareAddr) error
	CheckPodL2(p PodL2Config) error
	// CheckL2Host verifies the host veth is a member of the bridge domain's
	// bridge, up, and ForwardReservedGroups is in effect.
	CheckL2Host(hostIf, bridge string) error
}

// PodL2Config is the pod side of an L2 attachment.
type PodL2Config struct {
	Netns   string
	IfName  string
	Address netip.Prefix // configured on-link (the whole prefix)
	// TxChecksumOff makes CheckPodL2 also require TX checksum offload off.
	TxChecksumOff bool
}

// kernelNetops implements Netops with netlink handles, one per namespace,
// so the calling thread never switches namespaces.
type kernelNetops struct {
	// linkByName and linkByIndex look a host link up for a teardown step
	// or for ADD's own veth cleanup; nil is netlink.LinkByName and
	// netlink.LinkByIndex. Tests use them to remove the link right after
	// the lookup.
	linkByName  func(name string) (netlink.Link, error)
	linkByIndex func(ifindex int) (netlink.Link, error)
	// linkList dumps the host links; nil is netlink.LinkList.
	linkList func() ([]netlink.Link, error)
}

// hostLink looks up the host link name.
func (k kernelNetops) hostLink(name string) (netlink.Link, error) {
	if k.linkByName != nil {
		return k.linkByName(name)
	}
	return netlink.LinkByName(name)
}

// hostLinkByIndex looks up the host link ifindex.
func (k kernelNetops) hostLinkByIndex(ifindex int) (netlink.Link, error) {
	if k.linkByIndex != nil {
		return k.linkByIndex(ifindex)
	}
	return netlink.LinkByIndex(ifindex)
}

func openNetns(path string) (*netlink.Handle, func(), error) {
	ns, err := netns.GetFromPath(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open netns %s: %w", path, err)
	}
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if err != nil {
		_ = ns.Close()
		return nil, nil, fmt.Errorf("netlink in netns %s: %w", path, err)
	}
	return h, func() { h.Close(); _ = ns.Close() }, nil
}

func isNotFound(err error) bool {
	var lnf netlink.LinkNotFoundError
	return errors.As(err, &lnf)
}

// linkGone reports whether a teardown step found its host link gone: the
// lookup by name found none, or the link went after the lookup and the
// kernel answered the request naming its ifindex with ENODEV. Removing a
// pod's network namespace destroys its veth pair in the kernel's own time,
// so a DEL can find the host side and lose it a moment later. What the
// step removes (a route, a neighbour, an FDB entry, the link itself) goes
// with the link.
func linkGone(err error) bool {
	return isNotFound(err) || errors.Is(err, unix.ENODEV)
}

// vethNotCreatedError marks a CreateVeth failure where no new veth remains
// created by this ADD, so Plugin.Add rollback releases only IPAM and the
// attachment record without touching a potentially foreign host interface.
type vethNotCreatedError struct{ err error }

func (e vethNotCreatedError) Error() string { return e.err.Error() }
func (e vethNotCreatedError) Unwrap() error { return e.err }

// randomLocalUnicastMAC returns a random 6-byte locally-administered unicast
// Ethernet address (bit 0 = 0 unicast, bit 1 = 1 locally administered).
// Passing it via IFLA_ADDRESS on LinkAdd makes the kernel register the host
// veth with addr_assign_type = NET_ADDR_SET so systemd-udev's MACAddressPolicy
// leaves the MAC alone instead of overwriting it after the pod's permanent
// gateway neighbour has been installed.
func randomLocalUnicastMAC() (net.HardwareAddr, error) {
	var mac [6]byte
	if _, err := rand.Read(mac[:]); err != nil {
		return nil, fmt.Errorf("generate host veth MAC: %w", err)
	}
	mac[0] = (mac[0] & 0xfe) | 0x02
	return net.HardwareAddr(mac[:]), nil
}

// CreateVeth creates the veth pair with the peer directly inside netnsPath,
// with podIf and mtu set at creation so the kernel never moves or renames the
// peer across namespaces. tmpIf is only used on EEXIST to identify and clean
// up a leftover pair from an earlier binary version that crashed mid-create.
func (k kernelNetops) CreateVeth(netnsPath, podIf, hostIf, tmpIf string, mtu int) (Veth, error) {
	ns, err := netns.GetFromPath(netnsPath)
	if err != nil {
		return Veth{}, vethNotCreatedError{fmt.Errorf("open netns %s: %w", netnsPath, err)}
	}
	defer func() { _ = ns.Close() }()

	hostMAC, err := randomLocalUnicastMAC()
	if err != nil {
		return Veth{}, vethNotCreatedError{err}
	}
	veth := &netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: hostIf, MTU: mtu, HardwareAddr: hostMAC},
		PeerName:      podIf,
		PeerNamespace: netlink.NsFd(ns),
	}
	if mtu > 0 {
		veth.PeerMTU = uint32(mtu)
	}
	pod, err := k.addVethOrRecover(veth, ns, netnsPath, podIf, hostIf, tmpIf)
	if err != nil {
		return Veth{}, vethNotCreatedError{err}
	}
	if pod == nil {
		pod, err = netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
		if err != nil {
			return Veth{}, k.failAfterLinkAdd(fmt.Errorf("netlink in netns %s: %w", netnsPath, err), hostIf, veth.Index)
		}
	}
	defer pod.Close()

	podLink, err := pod.LinkByName(podIf)
	if err != nil {
		return Veth{}, k.failAfterLinkAdd(err, hostIf, veth.Index)
	}
	hostLink, err := k.hostLink(hostIf)
	if err != nil {
		return Veth{}, k.failAfterLinkAdd(err, hostIf, veth.Index)
	}
	return Veth{
		HostIfindex: hostLink.Attrs().Index,
		HostMAC:     hostLink.Attrs().HardwareAddr,
		PodMAC:      podLink.Attrs().HardwareAddr,
	}, nil
}

func (k kernelNetops) failAfterLinkAdd(err error, hostIf string, createdIndex int) error {
	if cerr := k.cleanupCreatedVeth(hostIf, createdIndex); cerr != nil {
		return errors.Join(err, cerr)
	}
	return vethNotCreatedError{err}
}

// addVethOrRecover runs LinkAdd for veth; on EEXIST it checks whether podIf
// already exists in the pod namespace (refusing to touch an existing pod
// interface) and otherwise removes a proven legacy (hostIf, tmpIf) stale pair
// and retries once. Unrelated host interfaces are preserved. If it opens a pod
// netlink handle to inspect podIf, it returns that open handle on success so
// the caller can reuse it.
func (k kernelNetops) addVethOrRecover(veth *netlink.Veth, ns netns.NsHandle, netnsPath, podIf, hostIf, tmpIf string) (*netlink.Handle, error) {
	err := netlink.LinkAdd(veth)
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return nil, fmt.Errorf("create veth %s: %w", hostIf, err)
	}
	pod, herr := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if herr != nil {
		return nil, fmt.Errorf("netlink in netns %s: %w", netnsPath, herr)
	}
	if _, lerr := pod.LinkByName(podIf); lerr == nil {
		pod.Close()
		return nil, fmt.Errorf("interface %s already exists in %s", podIf, netnsPath)
	} else if !isNotFound(lerr) {
		pod.Close()
		return nil, lerr
	}
	if err := k.removeStaleHostVeth(pod, ns, hostIf, tmpIf, err); err != nil {
		pod.Close()
		return nil, err
	}
	if retryErr := netlink.LinkAdd(veth); retryErr != nil {
		if errors.Is(retryErr, unix.EEXIST) {
			if _, lerr := pod.LinkByName(podIf); lerr == nil {
				pod.Close()
				return nil, fmt.Errorf("interface %s already exists in %s", podIf, netnsPath)
			}
		}
		pod.Close()
		return nil, fmt.Errorf("create veth %s: %w", hostIf, retryErr)
	}
	return pod, nil
}

// removeStaleHostVeth removes a proven legacy stale pair. A pair that goes
// after the checks counts as removed (linkGone): the retried LinkAdd then
// finds the name free.
func (k kernelNetops) removeStaleHostVeth(pod *netlink.Handle, ns netns.NsHandle, hostIf, tmpIf string, origErr error) error {
	l, err := k.hostLink(hostIf)
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("create veth %s: %w", hostIf, err)
	}
	hostVeth, ok := l.(*netlink.Veth)
	if !ok || !k.isLegacyStaleVeth(pod, ns, hostVeth, tmpIf) {
		return fmt.Errorf("create veth %s: %w", hostIf, origErr)
	}
	if err := netlink.LinkDel(hostVeth); err != nil && !linkGone(err) {
		return fmt.Errorf("remove stale %s: %w", hostIf, err)
	}
	return nil
}

// isLegacyStaleVeth reports whether hostVeth is a reciprocal veth pair with
// tmpIf either still in the host netns or already moved into ns (the two
// crash points of an older plugin that created tmpIf before moving/renaming).
func (k kernelNetops) isLegacyStaleVeth(pod *netlink.Handle, ns netns.NsHandle, hostVeth *netlink.Veth, tmpIf string) bool {
	if tmpIf == "" {
		return false
	}
	attrs := hostVeth.Attrs()
	if attrs.NetNsID < 0 {
		peer, err := k.hostLink(tmpIf)
		if err != nil {
			return false
		}
		if _, ok := peer.(*netlink.Veth); !ok {
			return false
		}
		pattrs := peer.Attrs()
		return pattrs.NetNsID < 0 &&
			attrs.ParentIndex == pattrs.Index &&
			pattrs.ParentIndex == attrs.Index
	}
	podNsID, err := netlink.GetNetNsIdByFd(int(ns))
	if err != nil || podNsID < 0 || attrs.NetNsID != podNsID {
		return false
	}
	peer, err := pod.LinkByName(tmpIf)
	if err != nil {
		return false
	}
	if _, ok := peer.(*netlink.Veth); !ok {
		return false
	}
	pattrs := peer.Attrs()
	return attrs.ParentIndex == pattrs.Index && pattrs.ParentIndex == attrs.Index
}

// cleanupCreatedVeth deletes the veth this ADD created. One that goes after
// the lookup counts as deleted (linkGone), so the failure is still one that
// left no veth behind.
func (k kernelNetops) cleanupCreatedVeth(hostIf string, createdIndex int) error {
	var (
		l   netlink.Link
		err error
	)
	if createdIndex > 0 {
		l, err = k.hostLinkByIndex(createdIndex)
	} else {
		l, err = k.hostLink(hostIf)
	}
	if isNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("lookup %s for cleanup: %w", hostIf, err)
	}
	if l.Attrs().Name != hostIf {
		return nil
	}
	if _, ok := l.(*netlink.Veth); !ok {
		return nil
	}
	if err := netlink.LinkDel(l); err != nil && !linkGone(err) {
		return fmt.Errorf("cleanup %s: %w", hostIf, err)
	}
	return nil
}

func (kernelNetops) ConfigurePod(p PodConfig) error {
	pod, closeNS, err := openNetns(p.Netns)
	if err != nil {
		return err
	}
	defer closeNS()
	link, err := pod.LinkByName(p.IfName)
	if err != nil {
		return err
	}
	addr := &netlink.Addr{IPNet: prefixToIPNet(netip.PrefixFrom(p.Address, 32))}
	if err := pod.AddrReplace(link, addr); err != nil {
		return fmt.Errorf("address %s on %s: %w", p.Address, p.IfName, err)
	}
	if err := pod.LinkSetUp(link); err != nil {
		return err
	}
	if err := pod.NeighSet(&netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		Family:       unix.AF_INET,
		State:        netlink.NUD_PERMANENT,
		IP:           net.IP(podGateway.AsSlice()),
		HardwareAddr: p.GwMAC,
	}); err != nil {
		return fmt.Errorf("gateway neighbour on %s: %w", p.IfName, err)
	}
	for _, dst := range p.Routes {
		// Add, not replace: a prefix the primary network already routes
		// must fail the ADD instead of moving that traffic into the VRF.
		if err := pod.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       prefixToIPNet(dst),
			Gw:        net.IP(podGateway.AsSlice()),
			Flags:     int(netlink.FLAG_ONLINK),
		}); err != nil {
			return fmt.Errorf("route %s on %s: %w", dst, p.IfName, err)
		}
	}
	return nil
}

// vrfDevice returns the device of a VRF vinberod has on the table. vinberod
// answers for the VRF from its records, so a device deleted, or made again
// on another table, behind its back is found here.
func vrfDevice(vrf string, tableID uint32) (netlink.Link, error) {
	dev, err := netlink.LinkByName(vrf)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil, fmt.Errorf("vrf %s: vinberod has it, but its device is gone (deleted outside Vinbero); restart vinberod to make it again: %w", vrf, err)
	}
	if err != nil {
		return nil, fmt.Errorf("vrf %s: %w", vrf, err)
	}
	switch v, ok := dev.(*netlink.Vrf); {
	case !ok:
		return nil, fmt.Errorf("vrf %s: the device of that name is a %s (made outside Vinbero); delete it and restart vinberod", vrf, dev.Type())
	case v.Table != tableID:
		return nil, fmt.Errorf("vrf %s: its device is on table %d, not %d (made again outside Vinbero); delete it and restart vinberod", vrf, v.Table, tableID)
	}
	return dev, nil
}

func (kernelNetops) CheckVRF(vrf string, tableID, ifindex uint32) error {
	dev, err := vrfDevice(vrf, tableID)
	if err != nil {
		return err
	}
	if ifindex != 0 && uint32(dev.Attrs().Index) != ifindex {
		return fmt.Errorf("vrf %s: its device was made again outside Vinbero (ifindex %d, vinberod has %d); restart vinberod, whose SIDs still point to the old one", vrf, dev.Attrs().Index, ifindex)
	}
	return nil
}

func (k kernelNetops) HasPorts(dev string) (bool, error) {
	l, err := netlink.LinkByName(dev)
	if err != nil {
		return false, fmt.Errorf("%s: %w", dev, err)
	}
	links, err := k.dumpLinks()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(links, func(p netlink.Link) bool { return p.Attrs().MasterIndex == l.Attrs().Index }), nil
}

func (kernelNetops) EnslaveHost(hostIf, vrf string, tableID uint32) error {
	host, err := netlink.LinkByName(hostIf)
	if err != nil {
		return err
	}
	dev, err := vrfDevice(vrf, tableID)
	if err != nil {
		return err
	}
	if host.Attrs().MasterIndex != dev.Attrs().Index {
		if err := netlink.LinkSetMaster(host, dev); err != nil {
			return fmt.Errorf("enslave %s to %s: %w", hostIf, vrf, err)
		}
	}
	return netlink.LinkSetUp(host)
}

func hostRoute(link netlink.Link, h HostConfig) *netlink.Route {
	return &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       prefixToIPNet(netip.PrefixFrom(h.PodIP, 32)),
		Table:     int(h.TableID),
		Protocol:  unix.RTPROT_STATIC,
		Scope:     netlink.SCOPE_LINK,
	}
}

func (kernelNetops) AddHostRoute(h HostConfig) error {
	link, err := netlink.LinkByName(h.Veth)
	if err != nil {
		return err
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		Family:       unix.AF_INET,
		State:        netlink.NUD_PERMANENT,
		IP:           net.IP(h.PodIP.AsSlice()),
		HardwareAddr: h.PodMAC,
	}); err != nil {
		return fmt.Errorf("neighbour %s on %s: %w", h.PodIP, h.Veth, err)
	}
	if err := netlink.RouteReplace(hostRoute(link, h)); err != nil {
		return fmt.Errorf("route %s/32 table %d: %w", h.PodIP, h.TableID, err)
	}
	return nil
}

// DelHostRoute removes the pod's host route and neighbour entry. Both go
// with the host veth, so a veth that is gone, before or during the call,
// leaves nothing to remove (linkGone).
func (k kernelNetops) DelHostRoute(h HostConfig) error {
	link, err := k.hostLink(h.Veth)
	if linkGone(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := netlink.RouteDel(hostRoute(link, h)); err != nil && !errors.Is(err, unix.ESRCH) && !linkGone(err) {
		return fmt.Errorf("delete route %s/32 table %d: %w", h.PodIP, h.TableID, err)
	}
	err = netlink.NeighDel(&netlink.Neigh{
		LinkIndex: link.Attrs().Index,
		Family:    unix.AF_INET,
		IP:        net.IP(h.PodIP.AsSlice()),
	})
	if err != nil && !errors.Is(err, unix.ENOENT) && !linkGone(err) {
		return fmt.Errorf("delete neighbour %s: %w", h.PodIP, err)
	}
	return nil
}

// DeleteVeth deletes the host veth; one that is gone, before or during the
// call, is deleted (linkGone).
func (k kernelNetops) DeleteVeth(hostIf string) error {
	l, err := k.hostLink(hostIf)
	if linkGone(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, ok := l.(*netlink.Veth); !ok {
		return nil // not the pair ADD created
	}
	if err := netlink.LinkDel(l); err != nil && !linkGone(err) {
		return fmt.Errorf("delete %s: %w", hostIf, err)
	}
	return nil
}

func (kernelNetops) CheckPod(p PodConfig) error {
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
	if !hasAddr(addrs, p.Address) {
		return fmt.Errorf("pod interface %s lacks address %s", p.IfName, p.Address)
	}
	if p.TxChecksumOff {
		return checkPodTxChecksumOff(p.Netns, p.IfName)
	}
	return nil
}

func hasAddr(addrs []netlink.Addr, want netip.Addr) bool {
	for _, a := range addrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.Unmap() == want {
			return true
		}
	}
	return false
}

func (kernelNetops) CheckHost(h HostConfig) error {
	link, err := netlink.LinkByName(h.Veth)
	if err != nil {
		return fmt.Errorf("host veth %s: %w", h.Veth, err)
	}
	dev, err := netlink.LinkByName(h.VRF)
	if err != nil {
		return fmt.Errorf("vrf %s: %w", h.VRF, err)
	}
	if link.Attrs().MasterIndex != dev.Attrs().Index {
		return fmt.Errorf("host veth %s is not in vrf %s", h.Veth, h.VRF)
	}
	routes, err := netlink.RouteListFiltered(unix.AF_INET, hostRoute(link, h),
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST|netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return err
	}
	if len(routes) == 0 {
		return fmt.Errorf("route %s/32 dev %s table %d proto static is missing", h.PodIP, h.Veth, h.TableID)
	}
	return nil
}

// linkDumpAttempts is how many times dumpLinks dumps the links while the
// kernel interrupts the dump (a link changed while it ran, as when pods
// come and go).
const linkDumpAttempts = 5

func (k kernelNetops) HasHostLink(name string) (bool, error) {
	_, err := k.hostLink(name)
	if linkGone(err) {
		return false, nil
	}
	return err == nil, err
}

// dumpLinks lists the interfaces, again while the kernel interrupts the
// dump (linkDumpAttempts).
func (k kernelNetops) dumpLinks() ([]netlink.Link, error) {
	list := netlink.LinkList
	if k.linkList != nil {
		list = k.linkList
	}
	var links []netlink.Link
	var err error
	for range linkDumpAttempts {
		if links, err = list(); !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	return links, nil
}

func (k kernelNetops) HostLinks() (map[string]struct{}, error) {
	links, err := k.dumpLinks()
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(links))
	for _, l := range links {
		out[l.Attrs().Name] = struct{}{}
	}
	return out, nil
}

func prefixToIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}
