package netlinksub

import (
	"sync"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// ForceReceiveBuffer reports whether this process may set a socket's
// receive buffer above net.core.rmem_max (SO_RCVBUFFORCE, which needs
// CAP_NET_ADMIN). SO_RCVBUF caps the size at rmem_max, 212992 bytes on many
// distributions, so a subscription that asks for 1 MiB with it gets a fifth
// of that, and a burst of events overflows it sooner. Every subscription
// asks with the force when this is true (Subscribe, SetReceiveBuffer) and
// without it otherwise, which works as before. It is probed once, on a
// netlink socket of its own.
var ForceReceiveBuffer = sync.OnceValue(probeForceReceiveBuffer)

func probeForceReceiveBuffer() bool {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 1<<20) == nil
}

// SetReceiveBuffer sets the receive buffer of s, a socket its caller
// subscribed, to size: with SO_RCVBUFFORCE when ForceReceiveBuffer allows
// it, and with SO_RCVBUF when that is refused.
func SetReceiveBuffer(s *nl.NetlinkSocket, size int) error {
	if ForceReceiveBuffer() && s.SetReceiveBufferSize(size, true) == nil {
		return nil
	}
	return s.SetReceiveBufferSize(size, false)
}

// Subscribe calls subscribe, which subscribes with the library's options and
// sets their ReceiveBufferForceSize to force: with force true when
// ForceReceiveBuffer allows it, and again with force false when that is not
// allowed or the subscription is refused, as SetReceiveBuffer does for a
// socket subscribed by hand. The force can be refused after the probe
// allowed it, for a subscription in another network namespace or once the
// process has dropped CAP_NET_ADMIN.
func Subscribe(subscribe func(force bool) error) error {
	if ForceReceiveBuffer() && subscribe(true) == nil {
		return nil
	}
	return subscribe(false)
}
