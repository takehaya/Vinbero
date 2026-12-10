package cni

import (
	"fmt"
	"runtime"
	"unsafe"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// A pod's veth offers checksum offload by default, so the pod's stack
// leaves the UDP, TCP and SCTP checksums of what it sends for the device
// to finish (CHECKSUM_PARTIAL). The XDP headend on the host veth then
// encapsulates the packet and redirects it. Neither attach mode keeps that
// request usable: native XDP turns the packet into a frame without
// checksum state, and a generic-XDP redirect hands the skb straight to the
// driver, past the kernel's software fallback. A NIC asked to finish an
// outer checksum does not find the inner transport header behind the SRv6
// encapsulation, so the packet goes out with its checksum unfinished and the
// receiving pod drops it. Turning TX checksum offload off on the pod end
// makes the pod's stack finish every checksum before the packet leaves.

// ethtoolValue is struct ethtool_value.
type ethtoolValue struct {
	cmd  uint32
	data uint32
}

// ifreqData is struct ifreq with ifr_data set; the padding covers the
// rest of the union on every architecture.
type ifreqData struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [24]byte
}

// socketInNetns opens a datagram socket in the namespace at path. A socket
// stays in the namespace it was created in, so ioctls on it reach that
// namespace's interfaces without the caller's thread switching namespaces.
// The socket is made on a thread of its own that is never unlocked: it ends
// with its goroutine, and the namespace it entered with it.
func socketInNetns(path string) (int, error) {
	ns, err := netns.GetFromPath(path)
	if err != nil {
		return -1, fmt.Errorf("open netns %s: %w", path, err)
	}
	defer func() { _ = ns.Close() }()
	type result struct {
		fd  int
		err error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			done <- result{-1, fmt.Errorf("enter netns %s: %w", path, err)}
			return
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		done <- result{fd, err}
	}()
	r := <-done
	return r.fd, r.err
}

// ethtoolTxCsum runs ETHTOOL_GTXCSUM or ETHTOOL_STXCSUM on ifname.
func ethtoolTxCsum(fd int, ifname string, cmd, data uint32) (uint32, error) {
	if len(ifname) >= unix.IFNAMSIZ {
		return 0, fmt.Errorf("interface name %q too long", ifname)
	}
	v := ethtoolValue{cmd: cmd, data: data}
	ifr := ifreqData{data: unsafe.Pointer(&v)}
	copy(ifr.name[:], ifname)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(&v)
	if errno != 0 {
		return 0, errno
	}
	return v.data, nil
}

// podTxChecksum reports whether TX checksum offload is on for ifname in the
// namespace at netnsPath.
func podTxChecksum(netnsPath, ifname string) (bool, error) {
	fd, err := socketInNetns(netnsPath)
	if err != nil {
		return false, err
	}
	defer func() { _ = unix.Close(fd) }()
	on, err := ethtoolTxCsum(fd, ifname, unix.ETHTOOL_GTXCSUM, 0)
	if err != nil {
		return false, fmt.Errorf("read tx checksum offload of %s: %w", ifname, err)
	}
	return on != 0, nil
}

// DisablePodTxChecksum turns TX checksum offload off on the pod interface
// (ETHTOOL_STXCSUM: IP, IPv6, generic, SCTP and FCoE checksums). The kernel
// turns TSO off with it, since TSO needs checksum offload; software GSO
// stays on.
func (kernelNetops) DisablePodTxChecksum(netnsPath, podIf string) error {
	fd, err := socketInNetns(netnsPath)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	if _, err := ethtoolTxCsum(fd, podIf, unix.ETHTOOL_STXCSUM, 0); err != nil {
		return fmt.Errorf("turn tx checksum offload off on %s: %w", podIf, err)
	}
	return nil
}

// checkPodTxChecksumOff fails when TX checksum offload is on for the pod
// interface.
func checkPodTxChecksumOff(netnsPath, podIf string) error {
	on, err := podTxChecksum(netnsPath, podIf)
	if err != nil {
		return err
	}
	if on {
		return fmt.Errorf("pod interface %s has tx checksum offload on (txChecksumOffload is false)", podIf)
	}
	return nil
}
