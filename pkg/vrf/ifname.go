package vrf

import (
	"errors"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// IfindexNamed reports whether interface ifindex of the calling thread's
// network namespace is named name now. It asks with SIOCGIFNAME, which the
// kernel answers from its RCU-protected device table: it takes no
// rtnl_lock, unlike an RTM_GETLINK request, and loads no module, unlike
// SIOCGIFINDEX, which tries to autoload a module for a missing name. Any
// failure reports false, so the caller asks the resolver.
func IfindexNamed(ifindex uint32, name string) bool {
	got, err := IfindexName(ifindex)
	return err == nil && got == name
}

// IfindexExists reports whether the calling thread's network namespace has an
// interface ifindex now, whatever its name. Like IfindexNamed it takes no
// rtnl_lock.
func IfindexExists(ifindex uint32) (bool, error) {
	_, err := IfindexName(ifindex)
	if errors.Is(err, unix.ENODEV) {
		return false, nil
	}
	return err == nil, err
}

// IfindexName asks for the name of interface ifindex of the calling
// thread's network namespace with SIOCGIFNAME, which fails with ENODEV when
// there is none. Like IfindexNamed it takes no rtnl_lock.
func IfindexName(ifindex uint32) (string, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("")
	if err != nil {
		return "", err
	}
	ifr.SetUint32(ifindex)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFNAME, ifr); err != nil {
		return "", err
	}
	return ifr.Name(), nil
}

// ResolveIfindexByName resolves a primary interface name to its ifindex
// without taking rtnl_lock or autoloading kernel modules. It reads the
// candidate ifindex from /sys/class/net/<name>/ifindex and confirms with
// SIOCGIFNAME (IfindexNamed) that the interface in the calling thread's
// network namespace currently carries that name. Returns (0, false) for
// altnames, missing interfaces, or when sysfs belongs to a different network
// namespace, so callers fall back to netlink.LinkByName.
func ResolveIfindexByName(name string) (uint32, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return 0, false
	}
	raw, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32)
	if err != nil || n == 0 || n > math.MaxInt32 {
		return 0, false
	}
	idx := uint32(n)
	if !IfindexNamed(idx, name) {
		return 0, false
	}
	return idx, true
}
