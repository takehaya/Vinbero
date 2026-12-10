package vrf

import "golang.org/x/sys/unix"

// IfindexNamed reports whether interface ifindex of the calling thread's
// network namespace is named name now. It asks with SIOCGIFNAME, which the
// kernel answers from its RCU-protected device table: it takes no
// rtnl_lock, unlike an RTM_GETLINK request, and loads no module, unlike
// SIOCGIFINDEX, which tries to autoload a module for a missing name. Any
// failure reports false, so the caller asks the resolver.
func IfindexNamed(ifindex uint32, name string) bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return false
	}
	ifr.SetUint32(ifindex)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFNAME, ifr); err != nil {
		return false
	}
	return ifr.Name() == name
}
