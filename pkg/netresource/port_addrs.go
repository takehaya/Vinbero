package netresource

import (
	"errors"

	"github.com/vishvananda/netlink"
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
// change stands either way. The addresses are read and compared for this
// one port.
func (m *ResourceManager) keepIPv6Addrs(port netlink.Link, change func() error) error {
	return m.keepIPv6AddrsOf([]netlink.Link{port}, change)
}

// keepIPv6AddrsOf is keepIPv6Addrs for a change that releases several
// ports at once (the delete of their VRF device).
func (m *ResourceManager) keepIPv6AddrsOf(ports []netlink.Link, change func() error) error {
	keep := make([][]netlink.Addr, len(ports))
	for i, port := range ports {
		before, err := addrListRetried(port, netlink.FAMILY_V6)
		if err != nil {
			m.logger.Warn("cannot read the IPv6 addresses of a port before its master changes; they are not kept if the change removes them",
				zap.String("port", port.Attrs().Name), zap.Error(err))
			continue
		}
		keep[i] = configuredIPv6Addrs(before)
	}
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
		if a.Scope != unix.RT_SCOPE_UNIVERSE || a.Flags&unix.IFA_F_PERMANENT == 0 || a.Flags&unix.IFA_F_TEMPORARY != 0 {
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
	now, err := addrListRetried(port, netlink.FAMILY_V6)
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

// addrListRetried lists the addresses of link, tried again while the kernel
// interrupts the dump (an address changed while it ran).
func addrListRetried(link netlink.Link, family int) ([]netlink.Addr, error) {
	var err error
	for range dumpAttempts {
		var list []netlink.Addr
		if list, err = netlink.AddrList(link, family); !errors.Is(err, netlink.ErrDumpInterrupted) {
			return list, err
		}
	}
	return nil, err
}
