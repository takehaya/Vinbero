package cni

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"golang.org/x/sys/unix"
)

// runAll runs fns at once and waits for them.
func runAll(fns ...func()) {
	var wg sync.WaitGroup
	for _, fn := range fns {
		wg.Go(fn)
	}
	wg.Wait()
}

// inside counts the callers inside a section and remembers the most at once.
type inside struct {
	now, most atomic.Int32
}

func (c *inside) enter() {
	n := c.now.Add(1)
	for {
		m := c.most.Load()
		if n <= m || c.most.CompareAndSwap(m, n) {
			return
		}
	}
}

func (c *inside) leave() { c.now.Add(-1) }

// Pods on one node do not wait for each other's IPAM and vinberod calls:
// N ADDs whose per-pod RPCs take 100 ms each end in far less than N times
// that, and so do their DELs.
func TestIndependentPodsRunAtOnce(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	const n = 8
	r.slow = map[string]time.Duration{"rpc ac-add": 100 * time.Millisecond, "rpc ac-remove": 100 * time.Millisecond}
	args := make([]*skel.CmdArgs, n)
	for i := range args {
		args[i] = testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, "")
	}
	for _, cmd := range []string{"ADD", "DEL"} {
		start := time.Now()
		var failed atomic.Int32
		fns := make([]func(), n)
		for i := range fns {
			a := args[i]
			fns[i] = func() {
				var err error
				if cmd == "ADD" {
					_, err = p.Add(a)
				} else {
					err = p.Del(a)
				}
				if err != nil {
					failed.Add(1)
				}
			}
		}
		runAll(fns...)
		if took := time.Since(start); took > n*100*time.Millisecond/2 {
			t.Errorf("%d %ss took %v; one at a time would take %v", n, cmd, took, n*100*time.Millisecond)
		}
		if failed.Load() != 0 {
			t.Errorf("%d %ss failed", failed.Load(), cmd)
		}
	}
}

// bindingDaemon checks for a binding and makes one in two steps, as
// rpcDaemon does with VrfBgpList and VrfBgpBind, and counts the binds and the
// callers inside at once.
type bindingDaemon struct {
	*fakeDaemon
	mu     sync.Mutex
	bound  map[string]bool
	binds  atomic.Int32
	inside inside
}

func (d *bindingDaemon) EnsureBinding(ctx context.Context, b Binding) error {
	d.inside.enter()
	defer d.inside.leave()
	d.mu.Lock()
	done := d.bound[b.VRF]
	d.mu.Unlock()
	if done {
		return d.r.do("rpc vrf-bgp-check %s", b.VRF)
	}
	time.Sleep(50 * time.Millisecond) // between VrfBgpList and VrfBgpBind
	d.mu.Lock()
	d.bound[b.VRF] = true
	d.mu.Unlock()
	d.binds.Add(1)
	return d.fakeDaemon.EnsureBinding(ctx, b)
}

// The first pods of a VRF, added at once, bind it once: the others check
// the binding the first made instead of replacing it.
func TestFirstPodsOfAVRFBindOnce(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	d := &bindingDaemon{fakeDaemon: p.Daemon("").(*fakeDaemon), bound: map[string]bool{}}
	p.Daemon = func(string) Daemon { return d }
	_ = r
	binding := `,"rd":"65000:100","rts":[{"family":"vpnv4","rt":"65000:100"}],"locator":"LOC1"`
	fns := make([]func(), 6)
	for i := range fns {
		a := testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, binding)
		fns[i] = func() {
			if _, err := p.Add(a); err != nil {
				t.Errorf("ADD %s: %v", a.ContainerID, err)
			}
		}
	}
	runAll(fns...)
	if d.binds.Load() != 1 || d.inside.most.Load() != 1 {
		t.Errorf("binds %d, callers inside at once %d; want 1 and 1", d.binds.Load(), d.inside.most.Load())
	}
}

// bridgeNet counts the callers inside HardenBridge at once.
type bridgeNet struct {
	fakeNet
	inside *inside
}

func (n bridgeNet) HardenBridge(bridge string) error {
	n.inside.enter()
	defer n.inside.leave()
	time.Sleep(20 * time.Millisecond)
	return n.fakeNet.HardenBridge(bridge)
}

// The bridge of an L2 bridge domain is hardened by one ADD at a time.
func TestL2BridgeHardenedOneAtATime(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.200.1.5/24")
	in := &inside{}
	p.Net = bridgeNet{fakeNet: fakeNet{r: r}, inside: in}
	fns := make([]func(), 6)
	for i := range fns {
		a := testArgsL2(fmt.Sprintf("c%d", i), "")
		fns[i] = func() {
			if _, err := p.Add(a); err != nil {
				t.Errorf("ADD %s: %v", a.ContainerID, err)
			}
		}
	}
	runAll(fns...)
	if in.most.Load() != 1 {
		t.Errorf("%d ADDs hardened the bridge at once", in.most.Load())
	}
}

// ADD and DEL of one attachment racing never interleave: whichever runs
// last decides, and the record, the veth, the address and the AC agree.
func TestSameAttachmentAddDelRace(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	r.slow = map[string]time.Duration{"veth": 2 * time.Millisecond, "rpc ": time.Millisecond, "ipam-": time.Millisecond, "route-": time.Millisecond}
	args := testArgs("c1", "tenant-a", 100, "")
	host, _ := vethNames("c1", "net1")
	for i := range 40 {
		runAll(
			func() { _, _ = p.Add(args) },
			func() { _ = p.Del(args) },
		)
		_, recorded, err := (&Store{Dir: dir}).Get("c1", "net1")
		if err != nil {
			t.Fatal(err)
		}
		var veth, attached bool
		r.locked(func() {
			veth = r.links[host]
			attached = p.Daemon("").(*fakeDaemon).attached[host]
		})
		if recorded != veth || recorded != attached {
			t.Fatalf("round %d: record %v, veth %v, attached %v; want all the same", i, recorded, veth, attached)
		}
	}
}

// An attachment whose command holds its lock (here an ADD between writing
// its record and creating its veth) is not swept by another command; once
// the lock is free the next sweep undoes it.
func TestSweepLeavesAnAttachmentInProgress(t *testing.T) {
	sweepEvery(t, 0)
	p, _, dir := newTestPlugin(t, "10.100.1.5/24")
	s := &Store{Dir: dir}
	args := testArgs("busy", "tenant-a", 100, "")
	host, _ := vethNames("busy", "net1")
	lock, err := s.LockAttachment("busy", "net1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(Attachment{ContainerID: "busy", IfName: "net1", VRF: "tenant-a", TableID: 100, HostVeth: host, Conf: args.StdinData}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Add(testArgs("other", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("busy", "net1"); !ok {
		t.Fatal("swept an attachment whose command holds its lock")
	}
	s.releaseAttachment(lock, "busy", "net1")
	if _, err := p.Add(testArgs("third", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("busy", "net1"); ok {
		t.Error("the sweep left the attachment once its lock was free")
	}
}

// DELs vinberod does not answer for, run at once, share the outage's
// deadline, and another pod's command does not wait behind them.
func TestConcurrentDelsShareTheOutage(t *testing.T) {
	shortWait(t, 600*time.Millisecond)
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	const n = 6
	args := make([]*skel.CmdArgs, n)
	for i := range args {
		args[i] = testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, "")
		if _, err := p.Add(args[i]); err != nil {
			t.Fatal(err)
		}
	}
	r.locked(func() { r.down = true })
	start := time.Now()
	var addTook time.Duration
	fns := make([]func(), 0, n+1)
	for _, a := range args {
		fns = append(fns, func() {
			if err := p.Del(a); err != nil {
				t.Errorf("DEL %s: %v", a.ContainerID, err)
			}
		})
	}
	fns = append(fns, func() {
		time.Sleep(100 * time.Millisecond) // while the DELs wait
		t0 := time.Now()
		_, _ = p.Add(testArgs("new", "tenant-a", 100, ""))
		addTook = time.Since(t0)
	})
	runAll(fns...)
	if took := time.Since(start); took > 2*daemonWait {
		t.Errorf("%d DELs took %v; they share one deadline of %v", n, took, daemonWait)
	}
	if addTook > 300*time.Millisecond {
		t.Errorf("another pod's ADD took %v while the DELs waited", addTook)
	}
}

// Commands that keep taking and ending one attachment, each removing its
// lock file at the end as a finished DEL does, never hold it two at once:
// one that waited on the removed file locks the path again.
func TestAttachmentLockAcrossItsRemoval(t *testing.T) {
	dir := t.TempDir()
	var holders, most atomic.Int32
	worker := func() {
		s := &Store{Dir: dir}
		for range 40 {
			l, err := s.LockAttachment("c1", "net1")
			if err != nil {
				t.Error(err)
				return
			}
			if h := holders.Add(1); h > most.Load() {
				most.Store(h)
			}
			time.Sleep(500 * time.Microsecond)
			holders.Add(-1)
			s.releaseAttachment(l, "c1", "net1") // no record: removes the file
			time.Sleep(200 * time.Microsecond)
		}
	}
	runAll(worker, worker, worker, worker)
	if most.Load() != 1 {
		t.Errorf("%d commands held one attachment at once", most.Load())
	}
	if _, err := os.Stat((&Store{Dir: dir}).lockPath("c1", "net1")); !os.IsNotExist(err) {
		t.Errorf("lock file of an attachment without a record stayed: %v", err)
	}
}

// A DEL of an attachment whose command holds the lock waits for it, and
// touches nothing of the attachment meanwhile.
func TestSameAttachmentWaits(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	s := &Store{Dir: dir}
	lock, err := s.LockAttachment("c1", "net1")
	if err != nil {
		t.Fatal(err)
	}
	r.locked(func() { r.calls = nil })
	done := make(chan error, 1)
	go func() { done <- p.Del(args) }()
	time.Sleep(100 * time.Millisecond)
	var calls int
	r.locked(func() { calls = len(r.calls) })
	select {
	case err := <-done:
		t.Fatalf("DEL ran while another command held the lock: %v", err)
	default:
	}
	if calls != 0 {
		t.Errorf("DEL made %d calls while it waited for the lock", calls)
	}
	s.releaseAttachment(lock, "c1", "net1")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if callIndex(r.calls, "veth-del "+host) < 0 {
		t.Errorf("DEL did not run after the lock was free: %v", r.calls)
	}
}

// The locks directory keeps a file only for attachments that are recorded.
func TestLockFilesGoWithTheirAttachment(t *testing.T) {
	p, _, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	lockFile := filepath.Join(dir, "locks", "c1_net1.lock")
	if _, err := os.Stat(lockFile); err != nil {
		t.Fatalf("lock file of a recorded attachment: %v", err)
	}
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lockFile); !os.IsNotExist(err) {
		t.Errorf("lock file stayed after the DEL: %v", err)
	}
}

// A command of an older plugin holds .lock exclusively for its whole
// command: a command of this plugin waits for it, and the other way round.
func TestOlderPluginCommandExcludesNewOnes(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: dir}
	old, err := s.flockFile(compatLockFile, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	r.locked(func() { r.calls = nil })
	done := make(chan error, 1)
	go func() { done <- p.Del(args) }()
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("DEL ran while an older plugin's command held .lock: %v", err)
	default:
	}
	_ = old.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// The other way: while a command of this plugin runs, an older one's
	// exclusive .lock waits.
	lock, err := s.LockAttachment("c2", "net1")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, compatLockFile), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
		t.Error("an older plugin's command could take .lock while a command of this plugin runs")
	}
	s.releaseAttachment(lock, "c2", "net1")
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Errorf("older plugin's .lock after the command ended: %v", err)
	}
}

// An answer from vinberod ends the outage only if no command found vinberod
// unreachable after the answered calls began: a CHECK that was answered
// just before vinberod went down, but reports late, keeps the outage a
// concurrent DEL has recorded meanwhile.
func TestLateAnswerKeepsANewerOutage(t *testing.T) {
	s := &Store{Dir: t.TempDir()}
	asked := time.Now()
	failed := asked.Add(100 * time.Millisecond)
	if err := s.withNodeLock(func() error { s.writeOutage(failed, failed); return nil }); err != nil {
		t.Fatal(err)
	}
	s.reachable(asked)
	if !hasMarker(s.Dir) {
		t.Fatal("an answer older than the last finding ended the outage")
	}
	s.reachable(failed.Add(time.Millisecond))
	if hasMarker(s.Dir) {
		t.Error("an answer newer than the last finding kept the outage")
	}
}
