package vinbero

import (
	"errors"
	"fmt"
	"sync"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// rxVlanReading is the RX VLAN offload of a device.
type rxVlanReading struct {
	// software: the device has a link kind (veth, bond, vlan, ...); no NIC
	// takes the tag out on it, and on and fixed are not read.
	software bool
	// id tells the device from another that takes its ifindex later: the
	// daemon's network namespace and the NIC's permanent MAC address, when
	// the driver gives one.
	id string
	// on are the rxVlanFeatures in effect; fixed are those of them the
	// device does not let change.
	on, fixed []string
}

// rxVlanLink is what holds an ifindex now, for a restore.
type rxVlanLink struct {
	gone   bool // no interface has the ifindex
	driver bool // a device a driver registered (driverDevice)
	xdp    bool // an XDP program is attached to it
	id     string
}

// rxVlanOps is the kernel surface of the RX VLAN offload handling. Tests
// replace it.
type rxVlanOps interface {
	read(ifindex int) (rxVlanReading, error)
	set(ifindex int, names []string, on bool) error
	link(ifindex int) (rxVlanLink, error)
}

// driverDevice reports whether the kernel's offload applies to the link: a
// device a driver registered without a link kind (a NIC, or a virtual NIC
// such as virtio_net). Tests widen it to a veth.
var driverDevice = func(l netlink.Link) bool { return l.Type() == "device" }

// kernelRxVlanOps reads and changes the features in the network namespace
// the daemon was made in (NewVinbero), also from the device watch's
// goroutine, whose thread may be in another one. Its sockets open on first
// use: the route one to tell a NIC from a software device, the generic one
// only for a NIC.
type kernelRxVlanOps struct {
	ns   netns.NsHandle
	nsID string // the namespace's device and inode
	mu   sync.Mutex
	h    *netlink.Handle // NETLINK_ROUTE
	c    *ethtoolConn
}

// openRxVlanOps binds the kernel surface to the network namespace of the
// calling thread: NewVinbero's, the daemon's. When that cannot be read,
// every read fails, and each attach warns that the offload is unknown.
func openRxVlanOps() rxVlanOps {
	ns, err := netns.Get()
	if err != nil {
		return failedRxVlanOps{fmt.Errorf("read the daemon's network namespace: %w", err)}
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(ns), &st); err != nil {
		_ = ns.Close()
		return failedRxVlanOps{fmt.Errorf("read the daemon's network namespace: %w", err)}
	}
	return &kernelRxVlanOps{ns: ns, nsID: fmt.Sprintf("netns %d:%d", st.Dev, st.Ino)}
}

// id is rxVlanReading.id of l.
func (k *kernelRxVlanOps) id(l netlink.Link) string {
	return k.nsID + " " + l.Attrs().PermHWAddr.String()
}

func (k *kernelRxVlanOps) handle() (*netlink.Handle, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.h == nil {
		h, err := netlink.NewHandleAt(k.ns, unix.NETLINK_ROUTE)
		if err != nil {
			return nil, fmt.Errorf("open netlink in the daemon's network namespace: %w", err)
		}
		k.h = h
	}
	return k.h, nil
}

func (k *kernelRxVlanOps) conn() (*ethtoolConn, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.c == nil {
		c, err := openEthtoolConn(k.ns)
		if err != nil {
			return nil, err
		}
		k.c = c
	}
	return k.c, nil
}

func (k *kernelRxVlanOps) close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.h != nil {
		k.h.Close()
		k.h = nil
	}
	if k.c != nil {
		k.c.close()
		k.c = nil
	}
	_ = k.ns.Close()
}

func (k *kernelRxVlanOps) lookup(ifindex int) (netlink.Link, error) {
	h, err := k.handle()
	if err != nil {
		return nil, err
	}
	return h.LinkByIndex(ifindex)
}

func (k *kernelRxVlanOps) read(ifindex int) (rxVlanReading, error) {
	l, err := k.lookup(ifindex)
	if err != nil {
		return rxVlanReading{}, fmt.Errorf("look up ifindex %d: %w", ifindex, err)
	}
	if !driverDevice(l) {
		return rxVlanReading{software: true}, nil
	}
	c, err := k.conn()
	if err != nil {
		return rxVlanReading{}, err
	}
	f, err := c.readFeatures(ifindex)
	if err != nil {
		return rxVlanReading{}, err
	}
	r := rxVlanReading{id: k.id(l)}
	for _, name := range rxVlanFeatures {
		if !f.active[name] {
			continue
		}
		r.on = append(r.on, name)
		if !f.changeable(name) {
			r.fixed = append(r.fixed, name)
		}
	}
	return r, nil
}

func (k *kernelRxVlanOps) set(ifindex int, names []string, on bool) error {
	c, err := k.conn()
	if err != nil {
		return err
	}
	return c.setFeatures(ifindex, names, on)
}

func (k *kernelRxVlanOps) link(ifindex int) (rxVlanLink, error) {
	l, err := k.lookup(ifindex)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return rxVlanLink{gone: true}, nil
	}
	if err != nil {
		return rxVlanLink{}, fmt.Errorf("look up ifindex %d: %w", ifindex, err)
	}
	x := l.Attrs().Xdp
	return rxVlanLink{driver: driverDevice(l), xdp: x != nil && x.Attached, id: k.id(l)}, nil
}

// failedRxVlanOps fails every call with err.
type failedRxVlanOps struct{ err error }

func (f failedRxVlanOps) read(int) (rxVlanReading, error) { return rxVlanReading{}, f.err }
func (f failedRxVlanOps) set(int, []string, bool) error   { return f.err }
func (f failedRxVlanOps) link(int) (rxVlanLink, error)    { return rxVlanLink{}, f.err }

// noRxVlanOps reads every device as a software one and changes nothing.
type noRxVlanOps struct{}

func (noRxVlanOps) read(int) (rxVlanReading, error) { return rxVlanReading{software: true}, nil }
func (noRxVlanOps) set(int, []string, bool) error   { return errors.New("no RX VLAN offload surface") }
func (noRxVlanOps) link(int) (rxVlanLink, error)    { return rxVlanLink{}, nil }

// rxVlanOps returns the kernel surface NewVinbero set, or the tests'
// replacement. A Vinbero made without either (a test that replaces only the
// link layer, whose ifindexes are made up and may name a real NIC of the
// host) gets none.
func (v *Vinbero) rxVlanOps() rxVlanOps {
	if v.rxOps != nil {
		return v.rxOps
	}
	return noRxVlanOps{}
}

// closeRxVlanOps releases the kernel surface, if NewVinbero opened one.
func (v *Vinbero) closeRxVlanOps() {
	if k, ok := v.rxOps.(*kernelRxVlanOps); ok {
		k.close()
	}
}
