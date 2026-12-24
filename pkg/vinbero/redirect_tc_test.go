package vinbero

import (
	"bytes"
	"encoding/binary"
	"errors"
	"syscall"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// The set writes only the words that change, and its first full set writes
// every word, clearing what an earlier process left in a pinned map.
func TestRedirectTargets_WritesChangedWords(t *testing.T) {
	writes := map[uint32]uint64{}
	n := 0
	r := newRedirectTargets(zap.NewNop(), func(w uint32, bits uint64) error {
		writes[w] = bits
		n++
		return nil
	})
	if err := r.update(5, true); err != nil || n != 0 {
		t.Fatalf("update before the first full set: %v, %d writes", err, n)
	}
	if err := r.replace(map[int]bool{3: true, 4: false, 70: true}); err != nil {
		t.Fatal(err)
	}
	if n != bpf.RedirectTCWords || writes[0] != 1<<3 || writes[1] != 1<<6 {
		t.Fatalf("first full set: %d writes, word 0 %#x, word 1 %#x", n, writes[0], writes[1])
	}
	n = 0
	if err := r.update(4, true); err != nil || n != 1 || writes[0] != 1<<3|1<<4 {
		t.Fatalf("update: %v, %d writes, word 0 %#x", err, n, writes[0])
	}
	if err := r.update(4, true); err != nil || n != 1 {
		t.Fatalf("unchanged update wrote: %v, %d writes", err, n)
	}
	if err := r.replace(map[int]bool{3: true, 4: true}); err != nil || n != 2 || writes[1] != 0 {
		t.Fatalf("full set without 70: %v, %d writes, word 1 %#x", err, n, writes[1])
	}
	if err := r.update(bpf.RedirectTCMaxIfindex, true); err != nil || n != 2 {
		t.Fatalf("ifindex beyond the map: %v, %d writes", err, n)
	}
}

func TestParseNetdevMsg(t *testing.T) {
	b := []byte{netdevCmdDevChangeNtf, 1, 0, 0}
	idx := make([]byte, 4)
	binary.NativeEndian.PutUint32(idx, 42)
	feat := make([]byte, 8)
	binary.NativeEndian.PutUint64(feat, 0x3)
	b = append(b, nl.NewRtAttr(netdevADevIfindex, idx).Serialize()...)
	b = append(b, nl.NewRtAttr(netdevADevXDPFeatures, feat).Serialize()...)
	m, err := parseNetdevMsg(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.cmd != netdevCmdDevChangeNtf || m.ifindex != 42 || m.features != 3 || !needsTC(m.features) {
		t.Fatalf("parsed %+v", m)
	}
	if needsTC(netdevXDPActNDOXmit) {
		t.Fatal("a device with ndo_xdp_xmit needs tc")
	}
}

// The sweep runs every interval also while notifications keep coming: a
// notification does not move its deadline.
func TestRedirectWatch_SweepsDespiteNotifications(t *testing.T) {
	old := redirectTCSweepInterval
	redirectTCSweepInterval = 30 * time.Millisecond
	t.Cleanup(func() { redirectTCSweepInterval = old })
	w := &redirectWatch{
		v:  &Vinbero{logger: zap.NewNop()},
		st: netlinksub.New(zap.NewNop(), "test"), done: make(chan struct{}),
	}
	end := time.Now().Add(300 * time.Millisecond)
	receive := func() ([]syscall.NetlinkMessage, *unix.SockaddrNetlink, error) {
		time.Sleep(5 * time.Millisecond)
		if time.Now().After(end) {
			return nil, nil, errors.New("done")
		}
		// Another family's message, which apply skips.
		return []syscall.NetlinkMessage{{Header: syscall.NlMsghdr{Type: 99}}}, &unix.SockaddrNetlink{}, nil
	}
	var timeouts []time.Duration
	setTimeout := func(d time.Duration) error {
		timeouts = append(timeouts, d)
		return nil
	}
	sweeps := 0
	_ = w.loop(receive, setTimeout, func() error { sweeps++; return nil })
	if sweeps < 4 {
		t.Fatalf("%d sweeps in 300ms of notifications with a 30ms interval", sweeps)
	}
	for _, d := range timeouts {
		if d <= 0 || d > redirectTCSweepInterval {
			t.Fatalf("receive timeout %v, want in (0, %v]", d, redirectTCSweepInterval)
		}
	}
}

// A dump the kernel marks as interrupted, or that ends with an error, is not
// taken as the set.
func TestParseNetdevDump(t *testing.T) {
	dev := func(ifindex int, flags uint16) syscall.NetlinkMessage {
		b := []byte{netdevCmdDevGet, 1, 0, 0}
		idx := make([]byte, 4)
		binary.NativeEndian.PutUint32(idx, uint32(ifindex))
		b = append(b, nl.NewRtAttr(netdevADevIfindex, idx).Serialize()...)
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: 30, Flags: flags, Seq: 7, Pid: 9}, Data: b}
	}
	done := func(errno int32) syscall.NetlinkMessage {
		b := make([]byte, 4)
		binary.NativeEndian.PutUint32(b, uint32(errno))
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.NLMSG_DONE, Flags: unix.NLM_F_MULTI, Seq: 7, Pid: 9}, Data: b}
	}
	devs := map[int]bool{}
	if ok, err := parseNetdevDump([]syscall.NetlinkMessage{dev(3, unix.NLM_F_MULTI), done(0)}, 7, 9, devs); !ok || err != nil || !devs[3] {
		t.Fatalf("whole dump: done %v, %v, %v", ok, err, devs)
	}
	if _, err := parseNetdevDump([]syscall.NetlinkMessage{dev(4, unix.NLM_F_MULTI|unix.NLM_F_DUMP_INTR)}, 7, 9, map[int]bool{}); err == nil {
		t.Fatal("an interrupted dump taken as the set")
	}
	if _, err := parseNetdevDump([]syscall.NetlinkMessage{dev(4, unix.NLM_F_MULTI), done(-int32(unix.EBUSY))}, 7, 9, map[int]bool{}); !errors.Is(err, unix.EBUSY) {
		t.Fatalf("a dump that ended with EBUSY: %v", err)
	}
	if ok, err := parseNetdevDump([]syscall.NetlinkMessage{dev(5, unix.NLM_F_MULTI)}, 8, 9, map[int]bool{}); ok || err != nil {
		t.Fatalf("another request's message: done %v, %v", ok, err)
	}
}

// A set the map write failed for is an error of the sweep, which the watch
// retries; the next full set writes every word again.
func TestRedirectTargets_FailedFirstSetIsRetried(t *testing.T) {
	fail := true
	n := 0
	r := newRedirectTargets(zap.NewNop(), func(uint32, uint64) error {
		if fail {
			return errors.New("map write")
		}
		n++
		return nil
	})
	if err := r.replace(map[int]bool{3: true}); err == nil {
		t.Fatal("a failed first set reported no error")
	}
	fail = false
	if err := r.replace(map[int]bool{3: true}); err != nil || n != bpf.RedirectTCWords {
		t.Fatalf("retry: %v, %d writes, want %d", err, n, bpf.RedirectTCWords)
	}
}

// The dump request's genl header is the command, version 1 and a zero
// reserved field, which the netdev family checks.
func TestNetdevDumpRequestHeader(t *testing.T) {
	for range 100 {
		b := netdevDumpRequest(30).Serialize()
		if len(b) != unix.SizeofNlMsghdr+4 || !bytes.Equal(b[unix.SizeofNlMsghdr:], []byte{netdevCmdDevGet, 1, 0, 0}) {
			t.Fatalf("dump request % x", b)
		}
	}
}

// An ifindex beyond the map is warned about once, whatever the number of
// such devices, and nothing is kept per device.
func TestRedirectTargets_WarnsOnceBeyondTheMap(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	r := newRedirectTargets(zap.New(core), func(uint32, uint64) error { return nil })
	for i := range 100 {
		if r.inRange(bpf.RedirectTCMaxIfindex + i) {
			t.Fatal("an ifindex beyond the map in range")
		}
	}
	if n := logs.Len(); n != 1 {
		t.Fatalf("%d warnings, want 1", n)
	}
}
