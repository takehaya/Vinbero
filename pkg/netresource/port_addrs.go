package netresource

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// ipv6AddrUserFlags are the address flags an address add takes; the others
// (tentative, deprecated, permanent, ...) are the kernel's state of it.
const ipv6AddrUserFlags = unix.IFA_F_NODAD | unix.IFA_F_HOMEADDRESS | unix.IFA_F_MANAGETEMPADDR |
	unix.IFA_F_NOPREFIXROUTE | unix.IFA_F_OPTIMISTIC | unix.IFA_F_MCAUTOJOIN

// keepIPv6Addrs runs change, a change of port's master, and adds back the
// global IPv6 addresses configured on the port that the change took off.
// The VRF driver takes a port down and up when it enslaves or releases it,
// and with net.ipv6.conf.<port>.keep_addr_on_down at 0 (the default) the
// kernel removes every IPv6 address of a port that goes down; the IPv4 ones
// stay. Only permanent addresses are kept (an operator's or the host's
// network configuration, which the kernel does not add back): addresses
// from router advertisements, temporary ones and link-local ones are made
// again by the kernel. Each comes back with its prefix length, lifetimes and
// flags. A failure to add one back is a warning that names it; the master
// change stands either way. The addresses are listed for this one port
// (listLinkAddrs).
func (m *ResourceManager) keepIPv6Addrs(port netlink.Link, change func() error) error {
	return m.keepIPv6AddrsOf([]netlink.Link{port}, change)
}

// keepIPv6AddrsOf is keepIPv6Addrs for a change that releases several
// ports at once (the delete of their VRF device).
func (m *ResourceManager) keepIPv6AddrsOf(ports []netlink.Link, change func() error) error {
	keep := make([][]netlink.Addr, len(ports))
	for i, port := range ports {
		before, err := listLinkAddrs(port, netlink.FAMILY_V6)
		if err != nil {
			m.logger.Warn("cannot read the IPv6 addresses of a port before its master changes; they are not kept if the change removes them",
				zap.String("port", port.Attrs().Name), zap.Error(err))
			continue
		}
		keep[i] = configuredIPv6Addrs(before)
	}
	return m.addBackAfter(ports, keep, change)
}

// keepListedIPv6Addrs is keepIPv6Addrs with the port's addresses before
// the change listed already (a start's linkAddrIndex).
func (m *ResourceManager) keepListedIPv6Addrs(port netlink.Link, before []netlink.Addr, change func() error) error {
	return m.addBackAfter([]netlink.Link{port}, [][]netlink.Addr{configuredIPv6Addrs(before)}, change)
}

// addBackAfter runs change and adds back to each port the addresses of
// keep it lost.
func (m *ResourceManager) addBackAfter(ports []netlink.Link, keep [][]netlink.Addr, change func() error) error {
	err := change()
	// The kernel releases a port from its master before a new one can
	// refuse it, so a failed change can have removed them too.
	for i, port := range ports {
		if len(keep[i]) > 0 {
			m.addBackIPv6Addrs(port, keep[i])
		}
	}
	return err
}

// configuredIPv6Addrs returns the permanent global IPv6 addresses of list.
func configuredIPv6Addrs(list []netlink.Addr) []netlink.Addr {
	var out []netlink.Addr
	for _, a := range list {
		if len(a.IP) != net.IPv6len || a.Scope != unix.RT_SCOPE_UNIVERSE || a.Flags&unix.IFA_F_PERMANENT == 0 || a.Flags&unix.IFA_F_TEMPORARY != 0 {
			continue
		}
		a.Flags &= ipv6AddrUserFlags
		a.Label = ""
		a.LinkIndex = 0
		out = append(out, a)
	}
	return out
}

// addBackIPv6Addrs adds the addresses of keep that port does not have.
func (m *ResourceManager) addBackIPv6Addrs(port netlink.Link, keep []netlink.Addr) {
	name := port.Attrs().Name
	now, err := listLinkAddrs(port, netlink.FAMILY_V6)
	if err != nil {
		m.logger.Warn("cannot read the IPv6 addresses of a port after its master changed; adding back all it had",
			zap.String("port", name), zap.Error(err))
	}
	has := make(map[string]bool, len(now))
	for _, a := range now {
		has[a.IPNet.String()] = true
	}
	for i := range keep {
		a := keep[i]
		if has[a.IPNet.String()] {
			continue
		}
		if err := netlink.AddrAdd(port, &a); err != nil && !errors.Is(err, unix.EEXIST) {
			m.logger.Warn("cannot add back an IPv6 address a port lost when its master changed",
				zap.String("port", name), zap.String("address", a.IPNet.String()), zap.Error(err))
			continue
		}
		m.logger.Info("Added back an IPv6 address a port lost when its master changed",
			zap.String("port", name), zap.String("address", a.IPNet.String()))
	}
}

// linkAddrIndex is the addresses of every link of the namespace by
// ifindex, listed once for a start (listHostAddrs), so that a start's work
// per IRB does not grow with the addresses of the others. nil lists each
// link when it is asked for (listLinkAddrs).
type linkAddrIndex map[int][]netlink.Addr

// of returns the addresses of link, of both families.
func (x linkAddrIndex) of(link netlink.Link) ([]netlink.Addr, error) {
	if x == nil {
		return listLinkAddrs(link, netlink.FAMILY_ALL)
	}
	return x[link.Attrs().Index], nil
}

// listHostAddrs lists the addresses of every link in one dump.
func listHostAddrs() (linkAddrIndex, error) {
	list, err := addrListRetried(0, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	x := make(linkAddrIndex)
	for _, a := range list {
		x[a.LinkIndex] = append(x[a.LinkIndex], a)
	}
	return x, nil
}

// listLinkAddrs lists the addresses of link alone. The kernel dumps only
// that link's (see dumpLinkAddrs), so the cost does not grow with the
// addresses of other links.
func listLinkAddrs(link netlink.Link, family int) ([]netlink.Addr, error) {
	idx := link.Attrs().Index
	if idx == 0 {
		l, err := netlink.LinkByName(link.Attrs().Name)
		if err != nil {
			return nil, err
		}
		idx = l.Attrs().Index
	}
	return addrListRetried(idx, family)
}

// addrListRetried lists the addresses of the link ifindex, of every link
// when it is 0, tried again while the kernel interrupts the dump (an
// address changed while it ran).
func addrListRetried(ifindex, family int) ([]netlink.Addr, error) {
	var err error
	for range dumpAttempts {
		var list []netlink.Addr
		if list, err = addrDump(ifindex, family); !errors.Is(err, netlink.ErrDumpInterrupted) {
			return list, err
		}
	}
	return nil, err
}

// addrDump dumps the addresses of the link ifindex, or of every link when
// it is 0; tests count the dumps.
var addrDump = func(ifindex, family int) ([]netlink.Addr, error) {
	if ifindex == 0 {
		return netlink.AddrList(nil, family)
	}
	return dumpLinkAddrs(ifindex, family)
}

// dumpLinkAddrs dumps the addresses of the link ifindex. netlink.AddrList
// dumps every link's and drops the others; here the request names the
// link, which the kernel follows under strict checking
// (NETLINK_GET_STRICT_CHK): it then dumps that link's alone. A kernel that
// does not take the option dumps them all, and the filter here drops the
// others, and the messages of another family. Each family is asked on its own: strict checking is defined per
// family.
func dumpLinkAddrs(ifindex, family int) ([]netlink.Addr, error) {
	sock, err := strictRouteSocket()
	if err != nil {
		return nil, err
	}
	defer sock.Close()
	families := []int{family}
	if family == netlink.FAMILY_ALL {
		families = []int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	}
	var out []netlink.Addr
	for _, fam := range families {
		msgs, err := linkAddrMsgs(sock, ifindex, fam)
		if err != nil {
			return nil, err
		}
		for _, b := range msgs {
			// A kernel without IPv6 answers an AF_INET6 dump with
			// every family's, as netlink.AddrList drops too.
			if int(nl.DeserializeIfAddrmsg(b).Family) != fam {
				continue
			}
			a, err := parseAddrMsg(b)
			if err != nil {
				return nil, err
			}
			if a.LinkIndex == ifindex {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

// strictRouteSocket opens a route socket in the thread's network namespace
// with strict checking, and the timeouts netlink.AddrList's socket has.
func strictRouteSocket() (*nl.NetlinkSocket, error) {
	sock, err := nl.GetNetlinkSocketAt(netns.None(), netns.None(), unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	_ = unix.SetsockoptInt(sock.GetFd(), unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	if err := sock.SetSendTimeout(&nl.SocketTimeoutTv); err != nil {
		sock.Close()
		return nil, err
	}
	if err := sock.SetReceiveTimeout(&nl.SocketTimeoutTv); err != nil {
		sock.Close()
		return nil, err
	}
	return sock, nil
}

// linkAddrMsgs sends one RTM_GETADDR dump of family that names ifindex and
// returns the replies.
func linkAddrMsgs(sock *nl.NetlinkSocket, ifindex, family int) ([][]byte, error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETADDR, unix.NLM_F_DUMP)
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: sock}}
	msg := nl.NewIfAddrmsg(family)
	msg.Index = uint32(ifindex)
	req.AddData(msg)
	return req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWADDR)
}

// parseAddrMsg reads an RTM_NEWADDR message as netlink.AddrList does,
// except that a message without an address is an error.
func parseAddrMsg(b []byte) (netlink.Addr, error) {
	msg := nl.DeserializeIfAddrmsg(b)
	attrs, err := nl.ParseRouteAttr(b[msg.Len():])
	if err != nil {
		return netlink.Addr{}, err
	}
	a := netlink.Addr{LinkIndex: int(msg.Index), Scope: int(msg.Scope), Flags: int(msg.Flags)}
	var local, dst *net.IPNet
	for _, attr := range attrs {
		switch attr.Attr.Type {
		case unix.IFA_ADDRESS:
			dst = &net.IPNet{IP: attr.Value, Mask: net.CIDRMask(int(msg.Prefixlen), 8*len(attr.Value))}
		case unix.IFA_LOCAL:
			n := 8 * len(attr.Value)
			local = &net.IPNet{IP: attr.Value, Mask: net.CIDRMask(n, n)}
		case unix.IFA_BROADCAST:
			a.Broadcast = attr.Value
		case unix.IFA_LABEL:
			a.Label = string(attr.Value[:len(attr.Value)-1])
		case unix.IFA_FLAGS:
			a.Flags = int(binary.NativeEndian.Uint32(attr.Value[:4]))
		case unix.IFA_CACHEINFO:
			ci := nl.DeserializeIfaCacheInfo(attr.Value)
			a.PreferedLft, a.ValidLft = int(ci.Prefered), int(ci.Valid)
		}
	}
	// IPv4 sends the address as IFA_LOCAL and IFA_ADDRESS, the latter the
	// peer when they differ; IPv6 sends IFA_ADDRESS alone, unless a peer.
	switch {
	case local != nil && msg.Family == unix.AF_INET && dst != nil && local.IP.Equal(dst.IP):
		a.IPNet = dst
	case local != nil:
		a.IPNet, a.Peer = local, dst
	default:
		a.IPNet = dst
	}
	if a.IPNet == nil {
		return netlink.Addr{}, fmt.Errorf("address message of ifindex %d without an address", msg.Index)
	}
	return a, nil
}
