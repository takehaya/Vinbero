package vinbero

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// The devices native XDP cannot redirect to (src/core/xdp_redirect.h,
// redirect_tc_dev_map): those whose xdp_features lack NETDEV_XDP_ACT_NDO_XMIT,
// such as a bridge, a VLAN device, or a veth whose peer has no XDP program
// and no GRO. The kernel drops a frame native XDP redirects to one of them,
// so vinbero_main hands such a redirect to vinbero_tc_ingress, which sends
// it from tc. The set follows the netdev generic netlink family: a dump of
// every device, then its notifications, as a veth's features change with
// its peer's XDP program.

// From include/uapi/linux/netdev.h.
const (
	netdevFamily          = "netdev"
	netdevGroupMgmt       = "mgmt"
	netdevCmdDevGet       = 1
	netdevCmdDevAddNtf    = 2
	netdevCmdDevDelNtf    = 3
	netdevCmdDevChangeNtf = 4
	netdevADevIfindex     = 1
	netdevADevXDPFeatures = 3
	netdevXDPActNDOXmit   = 1 << 2
)

// redirectTCSweepInterval is how often the full set is read again, which
// catches a notification the socket lost. Tests shorten it.
var redirectTCSweepInterval = time.Minute

// redirectTargets keeps redirect_tc_dev_map: words mirrors the map, and only
// a word that changes is written. nil words is a map not written yet, which
// the first full set writes whole. The map is not pinned: every start
// begins with it empty.
type redirectTargets struct {
	logger *zap.Logger
	set    func(word uint32, bits uint64) error
	words  []uint64
	warned bool // an ifindex beyond the map was warned about
}

func newRedirectTargets(logger *zap.Logger, set func(word uint32, bits uint64) error) *redirectTargets {
	return &redirectTargets{logger: logger, set: set}
}

// needsTC reports whether native XDP cannot redirect to a device with the
// xdp_features features.
func needsTC(features uint64) bool {
	return features&netdevXDPActNDOXmit == 0
}

// replace makes the set the devices of needTC (ifindex to whether it needs
// tc), as a full dump reads them.
func (r *redirectTargets) replace(needTC map[int]bool) error {
	words := make([]uint64, bpf.RedirectTCWords)
	for ifindex, tc := range needTC {
		if tc && r.inRange(ifindex) {
			words[ifindex/64] |= 1 << (ifindex % 64)
		}
	}
	var errs []error
	for w := range words {
		if r.words != nil && r.words[w] == words[w] {
			continue
		}
		if err := r.set(uint32(w), words[w]); err != nil {
			errs = append(errs, err)
			continue
		}
		if r.words != nil {
			r.words[w] = words[w]
		}
	}
	if r.words == nil && len(errs) == 0 {
		r.words = words
	}
	return errors.Join(errs...)
}

// update sets whether ifindex needs tc, as a notification reports it.
func (r *redirectTargets) update(ifindex int, tc bool) error {
	if r.words == nil || !r.inRange(ifindex) {
		return nil // the next full set has it
	}
	w := ifindex / 64
	bits := r.words[w] &^ (1 << (ifindex % 64))
	if tc {
		bits |= 1 << (ifindex % 64)
	}
	if bits == r.words[w] {
		return nil
	}
	if err := r.set(uint32(w), bits); err != nil {
		return err
	}
	r.words[w] = bits
	return nil
}

func (r *redirectTargets) inRange(ifindex int) bool {
	if ifindex > 0 && ifindex < bpf.RedirectTCMaxIfindex {
		return true
	}
	if !r.warned && ifindex > 0 {
		r.warned = true
		r.logger.Warn("redirects to a device beyond the ifindexes the data plane keeps go through native XDP, "+
			"which drops them on a device that takes no XDP redirect (logged for the first such device only)",
			zap.Int("ifindex", ifindex), zap.Int("max", bpf.RedirectTCMaxIfindex-1))
	}
	return false
}

// netdevMsg is one message of the netdev family: its command and the
// device it is about.
type netdevMsg struct {
	cmd      uint8
	ifindex  int
	features uint64
}

func parseNetdevMsg(data []byte) (netdevMsg, error) {
	if len(data) < nl.SizeofGenlmsg {
		return netdevMsg{}, errors.New("short netdev message")
	}
	m := netdevMsg{cmd: data[0]}
	attrs, err := nl.ParseRouteAttr(data[nl.SizeofGenlmsg:])
	if err != nil {
		return netdevMsg{}, err
	}
	for _, a := range attrs {
		switch a.Attr.Type {
		case netdevADevIfindex:
			if len(a.Value) >= 4 {
				m.ifindex = int(binary.NativeEndian.Uint32(a.Value))
			}
		case netdevADevXDPFeatures:
			if len(a.Value) >= 8 {
				m.features = binary.NativeEndian.Uint64(a.Value)
			}
		}
	}
	return m, nil
}

// WatchRedirectTargets keeps the devices native XDP cannot redirect to in
// the data plane (see redirectTargets), in the network namespace of the
// calling thread. The set is written once before it returns. Without the netdev family (a kernel before 6.3) the set
// stays empty, and native XDP drops redirects to those devices, with a
// warning. Close stops it.
func (v *Vinbero) WatchRedirectTargets() error {
	if v.mapOps == nil {
		return nil
	}
	ns, err := netns.Get()
	if err != nil {
		return fmt.Errorf("watch redirect targets: %w", err)
	}
	w := &redirectWatch{
		v: v, ns: ns,
		targets: newRedirectTargets(v.logger, v.mapOps.SetRedirectTCWord),
		st:      netlinksub.New(v.logger, "redirect targets: netdev"),
		done:    make(chan struct{}),
	}
	switch err := w.resolveFamily(); {
	case errors.Is(err, unix.ENOENT):
		_ = ns.Close()
		v.logger.Warn("the netdev generic netlink family is missing: native XDP drops redirects to bridges, "+
			"VLAN devices and other devices that take no XDP redirect", zap.Error(err))
		return nil
	case err != nil:
		// The loop looks the family up again.
		v.logger.Warn("redirect targets: look up the netdev family", zap.Error(err))
	default:
		// The set is there when WatchRedirectTargets returns; the loop
		// reads it again once subscribed. vinberod starts the watch
		// after it attached the devices, so until then the set is empty
		// and redirects go through XDP as without it: generic XDP sends
		// them, native XDP drops those to devices that take no XDP
		// redirect.
		if err := w.sweep(); err != nil {
			v.logger.Warn("redirect targets: read the devices", zap.Error(err))
		}
	}
	stopped := make(chan struct{})
	v.devMu.Lock()
	v.stopRedirectWatch = func() { w.stop(); <-stopped }
	v.devMu.Unlock()
	go func() {
		defer close(stopped)
		defer func() { _ = ns.Close() }()
		w.run()
	}()
	return nil
}

// redirectWatch is one WatchRedirectTargets loop.
type redirectWatch struct {
	v  *Vinbero
	ns netns.NsHandle
	// family and group are the netdev family's ids; 0 until a lookup
	// succeeds.
	family  uint16
	group   uint32
	targets *redirectTargets
	st      *netlinksub.State
	done    chan struct{}

	mu   sync.Mutex
	sock *nl.NetlinkSocket // the subscription; stop closes it
}

// resolveFamily looks up the netdev family and its mgmt group. ENOENT: the
// kernel has no such family.
func (w *redirectWatch) resolveFamily() error {
	fam, err := netlink.GenlFamilyGet(netdevFamily)
	if err != nil {
		return err
	}
	for _, g := range fam.Groups {
		if g.Name == netdevGroupMgmt {
			w.family, w.group = fam.ID, g.ID
			return nil
		}
	}
	return fmt.Errorf("the netdev family has no %q group", netdevGroupMgmt)
}

func (w *redirectWatch) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	close(w.done)
	if w.sock != nil {
		w.sock.Close()
	}
}

func (w *redirectWatch) stopped() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

func (w *redirectWatch) run() {
	for {
		err := w.connect()
		if err == nil {
			err = w.listen()
		}
		if w.stopped() {
			return
		}
		if !netlinksub.Wait(w.done, w.st.Failed(err)) {
			return
		}
	}
}

// connect looks the family up when that has not succeeded yet, and
// subscribes. When the subscription fails, it still reads the full set, so
// the set does not depend on the notifications to be kept.
func (w *redirectWatch) connect() error {
	if w.family == 0 {
		if err := w.resolveFamily(); err != nil {
			return fmt.Errorf("look up the netdev family: %w", err)
		}
	}
	err := w.subscribe()
	if err != nil {
		if serr := w.sweep(); serr != nil {
			err = errors.Join(err, serr)
		}
	}
	return err
}

// subscribe opens the subscription to the netdev family's notifications.
func (w *redirectWatch) subscribe() error {
	s, err := nl.SubscribeAt(w.ns, netns.None(), unix.NETLINK_GENERIC)
	if err != nil {
		return fmt.Errorf("subscribe to netdev notifications: %w", err)
	}
	if err := unix.SetsockoptInt(s.GetFd(), unix.SOL_NETLINK, unix.NETLINK_ADD_MEMBERSHIP, int(w.group)); err != nil {
		s.Close()
		return fmt.Errorf("join the netdev %s group: %w", netdevGroupMgmt, err)
	}
	if err := netlinksub.SetReceiveBuffer(s, 1<<20); err != nil {
		s.Close()
		return fmt.Errorf("netdev subscription buffer: %w", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped() {
		s.Close()
		return errors.New("stopped")
	}
	w.sock = s
	return nil
}

// listen reads the full set, then the notifications, reading the full set
// again every sweep interval, however many notifications come. It returns
// when the subscription ends.
func (w *redirectWatch) listen() error {
	defer func() {
		w.mu.Lock()
		w.sock.Close()
		w.sock = nil
		w.mu.Unlock()
	}()
	s := w.sock
	return w.loop(s.Receive, func(d time.Duration) error {
		tv := unix.NsecToTimeval(d.Nanoseconds())
		return s.SetReceiveTimeout(&tv)
	}, w.sweep)
}

// redirectTCMinWait keeps a receive timeout above zero, which would be none.
const redirectTCMinWait = time.Millisecond

// loop runs listen with the socket's receive, its receive timeout and the
// sweep. The sweep runs when its deadline is up, which a notification does
// not move.
func (w *redirectWatch) loop(
	receive func() ([]syscall.NetlinkMessage, *unix.SockaddrNetlink, error),
	setTimeout func(time.Duration) error,
	sweep func() error,
) error {
	if err := sweep(); err != nil {
		return err
	}
	w.st.Restored()
	next := time.Now().Add(redirectTCSweepInterval)
	for {
		if err := setTimeout(max(time.Until(next), redirectTCMinWait)); err != nil {
			return fmt.Errorf("netdev subscription timeout: %w", err)
		}
		msgs, from, err := receive()
		switch {
		case err == nil && from.Pid == 0:
			w.apply(msgs)
		case err == nil:
			// sent by a process, not the kernel
		case !errors.Is(err, unix.EAGAIN):
			return fmt.Errorf("receive netdev notifications: %w", err)
		}
		if time.Now().Before(next) {
			continue
		}
		if err := sweep(); err != nil {
			return err
		}
		next = time.Now().Add(redirectTCSweepInterval)
	}
}

func (w *redirectWatch) apply(msgs []syscall.NetlinkMessage) {
	for _, m := range msgs {
		if m.Header.Type != w.family {
			continue
		}
		d, err := parseNetdevMsg(m.Data)
		if err != nil {
			w.v.logger.Debug("redirect targets: netdev message", zap.Error(err))
			continue
		}
		var uerr error
		switch d.cmd {
		case netdevCmdDevAddNtf, netdevCmdDevChangeNtf:
			uerr = w.targets.update(d.ifindex, needsTC(d.features))
		case netdevCmdDevDelNtf:
			uerr = w.targets.update(d.ifindex, false)
		}
		if uerr != nil {
			w.v.logger.Warn("redirect targets: update", zap.Int("ifindex", d.ifindex), zap.Error(uerr))
		}
	}
}

// sweep reads every device's xdp_features and makes them the set. A failed
// write is an error, so the watch tries again after its wait.
func (w *redirectWatch) sweep() error {
	devs, err := w.dump()
	if err != nil {
		return err
	}
	if err := w.targets.replace(devs); err != nil {
		return fmt.Errorf("write the redirect targets: %w", err)
	}
	return nil
}

func (w *redirectWatch) dump() (map[int]bool, error) {
	s, err := nl.GetNetlinkSocketAt(w.ns, netns.None(), unix.NETLINK_GENERIC)
	if err != nil {
		return nil, fmt.Errorf("netdev dump socket: %w", err)
	}
	defer s.Close()
	req := netdevDumpRequest(w.family)
	if err := s.Send(req); err != nil {
		return nil, fmt.Errorf("netdev dump: %w", err)
	}
	pid, err := s.GetPid()
	if err != nil {
		return nil, err
	}
	devs := map[int]bool{}
	for {
		msgs, from, err := s.Receive()
		if err != nil {
			return nil, fmt.Errorf("netdev dump: %w", err)
		}
		if from.Pid != 0 {
			continue
		}
		done, err := parseNetdevDump(msgs, req.Seq, pid, devs)
		if err != nil {
			return nil, fmt.Errorf("netdev dump: %w", err)
		}
		if done {
			return devs, nil
		}
	}
}

// netdevDumpRequest is the dump of every device of the netdev family. The
// genl header is written out: nl.Genlmsg.Serialize returns 4 bytes from a
// 2-byte struct, so its reserved field would be whatever lies next in
// memory, and the family's strict validation refuses such a request
// (EINVAL, "genlmsghdr.reserved field is not 0").
func netdevDumpRequest(family uint16) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(int(family), unix.NLM_F_DUMP)
	req.AddRawData([]byte{netdevCmdDevGet, 1, 0, 0})
	return req
}

// parseNetdevDump adds the devices of one read of a dump (seq, pid) to devs,
// and reports whether the dump ended. A dump that ends with an error, or
// that the kernel marks as interrupted (a device changed while it ran, so
// it may miss some), is an error: a partial set would clear the bits of the
// devices it misses.
func parseNetdevDump(msgs []syscall.NetlinkMessage, seq, pid uint32, devs map[int]bool) (bool, error) {
	for _, m := range msgs {
		if m.Header.Seq != seq || m.Header.Pid != pid {
			continue
		}
		if m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return false, errors.New("interrupted")
		}
		switch m.Header.Type {
		case unix.NLMSG_DONE, unix.NLMSG_ERROR:
			if len(m.Data) >= 4 {
				if errno := int32(binary.NativeEndian.Uint32(m.Data)); errno != 0 {
					return false, syscall.Errno(-errno)
				}
			}
			return true, nil
		}
		d, err := parseNetdevMsg(m.Data)
		if err != nil {
			return false, err
		}
		devs[d.ifindex] = needsTC(d.features)
	}
	return false, nil
}
