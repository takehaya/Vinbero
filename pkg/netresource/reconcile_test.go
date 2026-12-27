package netresource

import (
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
)

// Reconcile recreates a state entry whose device vanished (the reboot case)
// and refreshes its ifindex on disk.
func TestReconcile_RecreatesMissingBridge(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-rec", 100, nil, "evi-rec"); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	link, err := netlink.LinkByName("br-rec")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	if err := netlink.LinkDel(link); err != nil {
		t.Fatalf("LinkDel: %v", err)
	}

	// Fresh manager over the same state file = the post-reboot load.
	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	relink, err := netlink.LinkByName("br-rec")
	if err != nil {
		t.Fatalf("bridge not recreated: %v", err)
	}
	got, ok := m2.GetBridgeByName("br-rec")
	if !ok || got.Ifindex != uint32(relink.Attrs().Index) {
		t.Errorf("state ifindex = %+v, want the recreated device's %d", got, relink.Attrs().Index)
	}
}

// Reconcile is fail-closed: an entry whose name was stolen by a different
// link type, or whose recreation fails, aborts with a repair hint and does
// NOT write a stale ifindex back to disk.
//
// withTestNetns runs INSIDE each subtest: t.Run subtests execute on their
// own goroutines, so a parent-scope netns (which pins only the parent's OS
// thread) would leave them in the host namespace and leak devices there.
func TestReconcile_FailsClosed(t *testing.T) {
	t.Run("name stolen by a non-bridge link", func(t *testing.T) {
		withTestNetns(t)
		m := newTestManager(t)
		if _, err := m.CreateBridge("br-stolen", 100, nil, ""); err != nil {
			t.Fatalf("CreateBridge: %v", err)
		}
		link, err := netlink.LinkByName("br-stolen")
		if err != nil {
			t.Fatalf("LinkByName: %v", err)
		}
		if err := netlink.LinkDel(link); err != nil {
			t.Fatalf("LinkDel: %v", err)
		}
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "br-stolen"}}); err != nil {
			t.Fatalf("dummy add: %v", err)
		}

		before, err := os.ReadFile(m.statePath)
		if err != nil {
			t.Fatalf("read state: %v", err)
		}
		m2, err := NewResourceManager(m.statePath, zap.NewNop())
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		err = m2.Reconcile()
		if err == nil {
			t.Fatal("Reconcile must refuse a name stolen by a non-bridge link")
		}
		if !strings.Contains(err.Error(), "br-stolen") || !strings.Contains(err.Error(), "remove the entry") {
			t.Errorf("error should name the entry and the repair hint, got: %v", err)
		}
		after, err := os.ReadFile(m.statePath)
		if err != nil {
			t.Fatalf("re-read state: %v", err)
		}
		if string(before) != string(after) {
			t.Error("a failed Reconcile must not rewrite the state file")
		}
	})

	t.Run("recreation fails on a missing member", func(t *testing.T) {
		withTestNetns(t)
		m := newTestManager(t)
		// Seed a state entry whose recreation cannot succeed: the member NIC
		// does not exist in this netns (a renamed/removed NIC after reboot).
		m.ensureBridgeInState("br-lost", 200, memberPlan{requested: []string{"ghost0"}}, 7, "evi-lost")
		if err := m.persist(); err != nil {
			t.Fatalf("persist: %v", err)
		}
		before, err := os.ReadFile(m.statePath)
		if err != nil {
			t.Fatalf("read state: %v", err)
		}

		m2, err := NewResourceManager(m.statePath, zap.NewNop())
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		err = m2.Reconcile()
		if err == nil {
			t.Fatal("Reconcile must fail when a state entry cannot be recreated")
		}
		if !strings.Contains(err.Error(), "br-lost") || !strings.Contains(err.Error(), m.statePath) {
			t.Errorf("error should carry the entry and the state path, got: %v", err)
		}
		after, err := os.ReadFile(m.statePath)
		if err != nil {
			t.Fatalf("re-read state: %v", err)
		}
		if string(before) != string(after) {
			t.Error("a failed Reconcile must not persist the stale ifindex")
		}
	})
}

// Reconcile adopt converges like Create: an existing device is brought up
// and its missing members enslaved, not just its ifindex read back.
func TestReconcile_AdoptConverges(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mem-rec0"}}); err != nil {
		t.Fatalf("dummy add: %v", err)
	}
	if _, err := m.CreateBridge("br-adopt", 300, []string{"mem-rec0"}, ""); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	// Un-enslave and down the bridge out-of-band; Reconcile must converge both.
	mem, err := netlink.LinkByName("mem-rec0")
	if err != nil {
		t.Fatalf("member lookup: %v", err)
	}
	if err := netlink.LinkSetNoMaster(mem); err != nil {
		t.Fatalf("unenslave: %v", err)
	}
	br, err := netlink.LinkByName("br-adopt")
	if err != nil {
		t.Fatalf("bridge lookup: %v", err)
	}
	if err := netlink.LinkSetDown(br); err != nil {
		t.Fatalf("set down: %v", err)
	}

	m2, err := NewResourceManager(m.statePath, zap.NewNop())
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := m2.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	br, err = netlink.LinkByName("br-adopt")
	if err != nil {
		t.Fatalf("bridge lookup: %v", err)
	}
	if br.Attrs().Flags&net.FlagUp == 0 {
		t.Error("Reconcile adopt did not bring the bridge up")
	}
	mem, err = netlink.LinkByName("mem-rec0")
	if err != nil {
		t.Fatalf("member lookup: %v", err)
	}
	if mem.Attrs().MasterIndex != br.Attrs().Index {
		t.Error("Reconcile adopt did not re-enslave the missing member")
	}
}

// A persist failure surfaces to the CreateBridge caller instead of being
// demoted to a warning behind a success return.
func TestCreateBridge_PersistFailurePropagates(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	created, err := m.CreateBridge("br-pf", 400, nil, "")
	if err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	// Make the rename step unable to win: the state path becomes a directory.
	if err := os.Remove(m.statePath); err != nil {
		t.Fatalf("remove state: %v", err)
	}
	if err := os.Mkdir(m.statePath, 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// The bridge is in place and recorded: its ifindex comes with the error,
	// so the caller can attach the facet the record names.
	if ifindex, err := m.CreateBridge("br-pf", 400, nil, ""); err == nil || ifindex != created {
		t.Fatalf("CreateBridge with a failing persist = %d, %v; want %d and the error", ifindex, err, created)
	}
	if err := m.DeleteBridge("br-pf"); err == nil {
		t.Fatal("DeleteBridge with a failing persist must return the error")
	}
}

// The manager's own locking keeps concurrent mutation and reads race-free
// (run with -race); the RPC layer serializes mutations today, but the
// invariant must hold inside the package that owns the data. Each spawned
// goroutine pins its OS thread into the test netns -- netns membership is
// per-thread, so without the pin the workers would touch the host namespace.
func TestConcurrentBridgeAccess(t *testing.T) {
	withTestNetns(t)
	testNs, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer func() { _ = testNs.Close() }()
	m := newTestManager(t)
	if _, err := m.CreateBridge("br-race", 500, nil, ""); err != nil {
		t.Fatalf("CreateBridge: %v", err)
	}
	inNs := func(work func()) {
		// Deliberately NO UnlockOSThread: the goroutine exits still locked,
		// which destroys the thread instead of returning a netns-pinned
		// (poisoned) thread to the scheduler pool where a later goroutine
		// could silently run in this dead namespace.
		runtime.LockOSThread()
		if err := netns.Set(testNs); err != nil {
			t.Errorf("netns.Set: %v", err)
			return
		}
		work()
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			inNs(func() {
				for j := 0; j < 25; j++ {
					_, _ = m.CreateBridge("br-race", 500, nil, "") // idempotent adopt
				}
			})
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = m.ListBridges()
				_, _ = m.GetBridgeByName("br-race")
			}
		}()
	}
	wg.Wait()
}

// A bridge adopted under an altname that is a format template to the kernel
// ('%') cannot be made again under that name: the attach and the reconcile
// of a recorded one whose device is gone refuse instead of leaving a device
// the kernel named rb0.
func TestCreateBridge_RecordedTemplateNameIsNotMadeAgain(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	live := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "live-tpl"}}
	if err := netlink.LinkAdd(live); err != nil {
		t.Fatalf("LinkAdd: %v", err)
	}
	if err := netlink.LinkAddAltName(live, "rb%d"); err != nil {
		t.Skipf("altname: %v", err)
	}
	if _, err := m.CreateBridge("rb%d", 77, nil, "red"); err != nil {
		t.Fatalf("adopt by altname: %v", err)
	}
	if err := netlink.LinkDel(live); err != nil {
		t.Fatalf("LinkDel: %v", err)
	}
	if _, err := m.CreateBridge("rb%d", 77, nil, "red"); err == nil || !strings.Contains(err.Error(), "altname") {
		t.Errorf("CreateBridge of the recorded template name: %v, want a refusal that names the altname", err)
	}
	if err := m.Reconcile(); err == nil {
		t.Error("Reconcile made the bridge of the recorded template name")
	}
	if l, err := netlink.LinkByName("rb0"); err == nil {
		t.Errorf("left the device %s (ifindex %d)", l.Attrs().Name, l.Attrs().Index)
	}
}
