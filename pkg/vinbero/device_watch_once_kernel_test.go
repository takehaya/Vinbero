package vinbero

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

func linkUpdate(family uint8, typ uint16, name string, index int) netlink.LinkUpdate {
	return netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: family}},
		Header:    unix.NlMsghdr{Type: typ},
		Link:      &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: index}},
	}
}

// watchOnceKernelFixture is a Vinbero with kwo0 and kwo1 attached, its log
// observed, and a route handle in the test's network namespace.
func watchOnceKernelFixture(t *testing.T) (*Vinbero, *netlink.Handle, *observer.ObservedLogs, int, int) {
	t.Helper()
	withKernelNetns(t)
	addVeth(t, "kwo0", "kwo0p")
	addVeth(t, "kwo1", "kwo1p")
	v := newKernelVinbero(t, filepath.Join(t.TempDir(), "state.json"))
	t.Cleanup(func() { _ = v.Close() })
	for _, n := range []string{"kwo0", "kwo1"} {
		if _, err := v.AttachDevice(n, ""); err != nil {
			t.Fatalf("AttachDevice(%s): %v", n, err)
		}
	}
	core, logs := observer.New(zap.DebugLevel)
	v.logger = zap.New(core)
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	l0, err := h.LinkByName("kwo0")
	if err != nil {
		t.Fatal(err)
	}
	l1, err := h.LinkByName("kwo1")
	if err != nil {
		t.Fatal(err)
	}
	return v, h, logs, l0.Attrs().Index, l1.Attrs().Index
}

func headendL2Ifindexes(t *testing.T, ops *bpf.MapOperations) map[uint32]bool {
	t.Helper()
	entries, err := ops.ListHeadendL2()
	if err != nil {
		t.Fatalf("ListHeadendL2: %v", err)
	}
	out := map[uint32]bool{}
	for key := range entries {
		out[key.Ifindex] = true
	}
	return out
}

// watchOnce acts on a confirmed deletion only: an update of the bridge
// family, a NEWLINK and any other message type change nothing; a DELLINK
// whose name still resolves to its ifindex is not a deletion. A confirmed one forgets the attachment of that name
// and ifindex, and removes the headend_l2 entries of the ifindex unless a
// new interface holds it. The subscription ending returns true, done
// returns false; either way sub is closed and later updates are drained.
func TestWatchOnceUpdates_Kernel(t *testing.T) {
	v, h, logs, idx0, idx1 := watchOnceKernelFixture(t)
	defer func(d time.Duration) { linkSweepInterval = d }(linkSweepInterval)
	linkSweepInterval = time.Hour
	ops := v.GetMapOperations()
	const gone1, gone2, gone3 = 0x7ffffff1, 0x7ffffff2, 0x7ffffff3

	updates := make(chan netlink.LinkUpdate)
	sub := make(chan struct{})
	done := make(chan struct{})
	ret := make(chan bool, 1)
	go func() { ret <- v.watchOnce(h, updates, sub, done) }()
	// Received once the first sweep is over, so the entries below are not
	// swept as belonging to missing interfaces.
	updates <- linkUpdate(unix.AF_UNSPEC, unix.RTM_GETLINK, "kwo1", idx1)
	for _, ifindex := range []uint32{gone1, gone2, gone3, uint32(idx0)} {
		entry := &bpf.HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, BdId: 100}
		if err := ops.CreateHeadendL2(ifindex, 0, entry, [bpf.ESILen]byte{}); err != nil {
			t.Fatalf("CreateHeadendL2(%d): %v", ifindex, err)
		}
	}
	for _, u := range []netlink.LinkUpdate{
		linkUpdate(unix.AF_BRIDGE, unix.RTM_DELLINK, "ghost", gone3),
		linkUpdate(unix.AF_UNSPEC, unix.RTM_NEWLINK, "ghost", gone3),
		linkUpdate(unix.AF_UNSPEC, unix.RTM_GETLINK, "ghost", gone2),
		linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "kwo0", idx0),
		linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "kwo1", gone1),
		linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ghost", idx0),
	} {
		updates <- u
	}
	close(updates)
	select {
	case r := <-ret:
		if !r {
			t.Error("watchOnce = false after the subscription ended, want true")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("watchOnce did not return after the subscription ended")
	}
	select {
	case <-sub:
	default:
		t.Error("sub not closed")
	}

	got := headendL2Ifindexes(t, ops)
	for ifindex, want := range map[uint32]bool{gone1: false, gone2: true, gone3: true, uint32(idx0): true} {
		if got[ifindex] != want {
			t.Errorf("headend_l2 entries of %#x present = %v, want %v", ifindex, got[ifindex], want)
		}
	}
	if devs := v.ListDevices(); len(devs) != 2 {
		t.Errorf("attachments %+v, want kwo0 and kwo1 kept", devs)
	}
	if n := logs.FilterMessage("device watch: confirm deletion").Len(); n != 0 {
		t.Errorf("confirm-deletion warnings = %d, want 0", n)
	}
	if removed := logs.FilterMessage("Removed headend_l2 entries of a deleted interface").All(); len(removed) != 1 || removed[0].ContextMap()["count"] != int64(1) {
		t.Errorf("removal logs %v, want one of count 1", removed)
	}
	if dropped := logs.FilterMessage("Dropped stale device").All(); len(dropped) != 0 {
		t.Errorf("dropped %v, want none", dropped)
	}

	// done: false, sub closed, and updates sent afterwards do not block.
	updates = make(chan netlink.LinkUpdate)
	sub = make(chan struct{})
	close(done)
	if v.watchOnce(h, updates, sub, done) {
		t.Error("watchOnce = true with done closed, want false")
	}
	select {
	case <-sub:
	default:
		t.Error("sub not closed")
	}
	sent := make(chan struct{})
	go func() {
		for range 3 {
			updates <- linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "kwo0", idx0)
		}
		close(updates)
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(10 * time.Second):
		t.Fatal("updates after the return were not drained")
	}
}

// A confirmed deletion with a matching attachment forgets it; the periodic
// sweep removes headend_l2 entries of missing interfaces. With a handle
// whose requests fail, the sweep and the lookup that confirms a deletion
// are logged and change nothing.
func TestWatchOnceDeletionAndSweep_Kernel(t *testing.T) {
	v, h, logs, idx0, idx1 := watchOnceKernelFixture(t)
	defer func(d time.Duration) { linkSweepInterval = d }(linkSweepInterval)
	linkSweepInterval = 50 * time.Millisecond
	ops := v.GetMapOperations()
	l0, err := h.LinkByName("kwo0")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.LinkDel(l0); err != nil {
		t.Fatal(err)
	}

	updates := make(chan netlink.LinkUpdate)
	sub := make(chan struct{})
	done := make(chan struct{})
	ret := make(chan bool, 1)
	go func() { ret <- v.watchOnce(h, updates, sub, done) }()
	updates <- linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "kwo0", idx0)
	updates <- linkUpdate(unix.AF_UNSPEC, unix.RTM_GETLINK, "kwo1", 0) // the deletion above is handled
	if devs := v.ListDevices(); len(devs) != 1 || devs[0].Name != "kwo1" {
		t.Errorf("attachments %+v, want only kwo1", devs)
	}
	entry := &bpf.HeadendEntry{Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: 1, BdId: 100}
	if err := ops.CreateHeadendL2(0x7ffffff4, 0, entry, [bpf.ESILen]byte{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for headendL2Ifindexes(t, ops)[0x7ffffff4] && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if headendL2Ifindexes(t, ops)[0x7ffffff4] {
		t.Error("the periodic sweep did not remove the entries of a missing interface")
	}
	close(done)
	if r := <-ret; r {
		t.Error("watchOnce = true with done closed")
	}

	broken := brokenRouteHandle(t)
	failing := make(chan netlink.LinkUpdate)
	ret = make(chan bool, 1)
	go func() { ret <- v.watchOnce(broken, failing, make(chan struct{}), make(chan struct{})) }()
	failing <- linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "kwo1", idx1)
	close(failing)
	if r := <-ret; !r {
		t.Error("watchOnce = false after the subscription ended")
	}
	if devs := v.ListDevices(); len(devs) != 1 || devs[0].Name != "kwo1" {
		t.Errorf("attachments %+v after a failed lookup, want kwo1 kept", devs)
	}
	warns := logs.FilterMessage("device watch: confirm deletion").All()
	if len(warns) != 1 || warns[0].ContextMap()["device"] != "kwo1" {
		t.Errorf("confirm-deletion warnings %v, want one for kwo1", warns)
	}
	if n := logs.FilterMessage("device watch: sweep").Len(); n != 1 {
		t.Errorf("sweep warnings = %d, want 1", n)
	}
}

// brokenRouteHandle returns a route handle whose socket descriptor now
// refers to /dev/null, so every request on it fails (ENOTSOCK). A handle
// without a socket would open a fresh one instead.
func brokenRouteHandle(t *testing.T) *netlink.Handle {
	t.Helper()
	fds := func() map[int]string {
		ents, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		out := map[int]string{}
		for _, e := range ents {
			if n, err := strconv.Atoi(e.Name()); err == nil {
				out[n], _ = os.Readlink("/proc/self/fd/" + e.Name())
			}
		}
		return out
	}
	before := fds()
	h, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	sock := -1
	for fd, target := range fds() {
		if before[fd] == target {
			continue
		}
		dom, derr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_DOMAIN)
		proto, perr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PROTOCOL)
		if derr == nil && perr == nil && dom == unix.AF_NETLINK && proto == unix.NETLINK_ROUTE {
			sock = fd
		}
	}
	if sock < 0 {
		t.Fatal("cannot find the handle's route socket")
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if err := unix.Dup2(int(null.Fd()), sock); err != nil {
		t.Fatal(err)
	}
	if _, err := h.LinkList(); err == nil {
		t.Fatal("requests on the broken handle still succeed")
	}
	return h
}
