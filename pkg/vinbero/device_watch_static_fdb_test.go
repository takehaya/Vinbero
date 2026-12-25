package vinbero

import (
	"net"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// The link watcher removes the static FDB entries of a deleted interface,
// on its RTM_DELLINK and in the sweep, and logs each one: learning never
// replaces a static entry, so the MAC would otherwise stay on a port that
// does not exist. An entry on an interface that exists stays.
func TestLinkWatcherRemovesStaticFdbOfDeletedInterface(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	core, logs := observer.New(zap.InfoLevel)
	v := newWatchTestVinbero(nil, nil)
	v.logger = zap.New(core)
	v.mapOps = ops

	const bd = 62
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{0x02, 0, 0, 0, 0x62, b} }
	static := func(b byte, oif uint32) {
		t.Helper()
		if err := ops.CreateFdb(bd, mac(b), &bpf.FdbEntry{Oif: oif, IsStatic: 1}); err != nil {
			t.Fatal(err)
		}
	}
	present := func(b byte) bool {
		_, err := ops.GetFdb(bd, mac(b))
		return err == nil
	}
	live := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "live0", Index: 9003}}
	h := &countingLinkLookup{
		byName:  map[string]netlink.Link{"live0": live},
		byIndex: map[int]netlink.Link{9003: live},
	}
	static(1, 9001)
	static(3, 9003)

	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "gone0", 9001))
	if present(1) {
		t.Error("RTM_DELLINK left the static entry of the deleted interface")
	}
	// A deletion whose ifindex a new interface already holds is no deletion.
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "old0", 9003))
	if !present(3) {
		t.Error("RTM_DELLINK of a reused ifindex removed the entry of the live interface")
	}

	// The sweep catches a deletion the subscription missed.
	static(2, 9002)
	v.sweepLinks(h)
	if present(2) {
		t.Error("the sweep left the static entry of a missing interface")
	}
	if !present(3) {
		t.Error("the sweep removed the entry of a live interface")
	}
	if n := logs.FilterMessage("Removed a static FDB entry of a deleted interface").Len(); n != 2 {
		t.Errorf("removal log lines = %d, want 2", n)
	}
	// With nothing on an ifindex, its deletion does not look it up.
	calls := h.indexCalls
	v.handleLinkUpdate(h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "other0", 9009))
	if h.indexCalls != calls {
		t.Errorf("RTM_DELLINK of an interface no static entry names made %d lookups", h.indexCalls-calls)
	}
}
