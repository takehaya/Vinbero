package cni

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// holdCalls runs n commands and keeps each inside its first matching
// call until all have arrived and meanwhile has finished. The timeout
// breaks a deadlock if the commands serialize.
func holdCalls(t *testing.T, r *recorder, prefix string, reply error, n int, command func(int), meanwhile func()) {
	t.Helper()
	entered := make(chan struct{}, n)
	release := make(chan struct{})
	r.before = func(call string) error {
		if !strings.HasPrefix(call, prefix) {
			return nil
		}
		select {
		case entered <- struct{}{}:
			<-release
		case <-release:
		}
		return reply
	}
	var wg sync.WaitGroup
	defer func() {
		close(release)
		wg.Wait()
		r.before = nil
	}()
	timeout := time.After(10 * time.Second)
	for i := range n {
		// Start each command while the previous ones are blocked. For
		// concurrent DELs this puts later commands in the first outage.
		wg.Go(func() { command(i) })
		select {
		case <-entered:
		case <-timeout:
			t.Fatalf("%d of %d commands reached %q together", i, n, prefix)
		}
	}
	if meanwhile != nil {
		done := make(chan struct{})
		wg.Go(func() { defer close(done); meanwhile() })
		select {
		case <-done:
		case <-timeout:
			t.Errorf("another command blocked behind %q", prefix)
		}
	}
}

// Independent pods can all be in their per-pod RPCs at once.
func TestIndependentPodsRunAtOnce(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	const n = 8
	args := make([]*skel.CmdArgs, n)
	for i := range args {
		args[i] = testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, "")
	}
	holdCalls(t, r, "rpc ac-add ", nil, n, func(i int) {
		if _, err := p.Add(args[i]); err != nil {
			t.Errorf("ADD %d: %v", i, err)
		}
	}, nil)
	holdCalls(t, r, "rpc ac-remove ", nil, n, func(i int) {
		if err := p.Del(args[i]); err != nil {
			t.Errorf("DEL %d: %v", i, err)
		}
	}, nil)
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

func (d *bindingDaemon) BindingReady(context.Context, Binding) (bool, error) { return false, nil }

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

// A vinberod that accepts connections and answers nothing holds each ADD for
// its own RPC timeout, not one after the other, and another pod's DEL and
// the outage marker wait for none of them.
func TestHungDaemonHoldsADDsAtOnce(t *testing.T) {
	for _, mode := range []string{ModeL3, ModeL2} {
		t.Run(mode, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			gone := testArgs("gone", "tenant-a", 100, "")
			if _, err := p.Add(gone); err != nil {
				t.Fatal(err)
			}
			const n = 8
			rpc := "rpc vrf-show "
			if mode == ModeL2 {
				rpc = "rpc bd-verify "
			}
			holdCalls(t, r, rpc, context.DeadlineExceeded, n, func(i int) {
				a := testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, "")
				if mode == ModeL2 {
					a = testArgsL2(a.ContainerID, "")
				}
				if _, err := p.Add(a); !daemonUnreachable(err) {
					t.Errorf("ADD against a hung vinberod = %v", err)
				}
			}, func() {
				if err := p.Del(gone); err != nil {
					t.Errorf("DEL: %v", err)
				}
				store := &Store{Dir: dir}
				now := time.Now()
				store.unreachableSince(now, now)
				if _, last, ok := store.readOutage(); !ok || !last.Equal(now) {
					t.Error("outage marker not written while ADDs waited")
				}
			})
		})
	}
}

// A command that cannot get a lock fails after lockWait and says which lock
// it waited for.
func TestLockWaitEnds(t *testing.T) {
	old := lockWait
	lockWait = 50 * time.Millisecond
	t.Cleanup(func() { lockWait = old })
	p, _, dir := newTestPlugin(t, "10.100.1.5/24")
	s := &Store{Dir: dir}
	args := testArgs("c1", "tenant-a", 100, "")

	lock, err := s.LockAttachment("c1", "net1")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Del(args); !errors.Is(err, errLockBusy) || !strings.Contains(err.Error(), s.lockPath("c1", "net1")) {
		t.Errorf("DEL of a locked attachment = %v", err)
	}
	s.releaseAttachment(lock, "c1", "net1")

	// The wait covers both locks of a command together.
	lockWait = 400 * time.Millisecond
	compat, err := s.flockFile(context.Background(), compatLockFile, unix.LOCK_EX)
	if err != nil {
		t.Fatal(err)
	}
	held, err := s.tryLockAttachment("c1", "net1")
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(300*time.Millisecond, func() { _ = compat.Close() })
	start := time.Now()
	if err := p.Del(args); !errors.Is(err, errLockBusy) {
		t.Errorf("DEL of a locked attachment = %v", err)
	}
	if took := time.Since(start); took > 600*time.Millisecond {
		t.Errorf("DEL waited %v, want one wait of %v for both locks", took, lockWait)
	}
	s.releaseAttachment(held, "c1", "net1")
	lockWait = 50 * time.Millisecond

	err = s.withNodeLock(context.Background(), func() error {
		_, err := p.Add(args)
		return err
	})
	if !errors.Is(err, errLockBusy) || !strings.Contains(err.Error(), nodeLockFile) {
		t.Errorf("ADD of a missing VRF while the node lock is held = %v", err)
	}
	// A VRF that is there takes no node lock.
	p.Daemon("").(*fakeDaemon).ready = true
	err = s.withNodeLock(context.Background(), func() error {
		_, err := p.Add(args)
		return err
	})
	if err != nil {
		t.Errorf("ADD of an existing VRF while the node lock is held: %v", err)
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

// On the first retry of each DEL, record the deadline waitForDaemon
// passed to the RPC. Keep the retry open until every DEL has reached it.
type retryDaemon struct {
	*fakeDaemon
	mu        sync.Mutex
	seen      map[string]bool
	deadlines map[string]time.Time
}

func (d *retryDaemon) DetachDevice(ctx context.Context, ifname string) error {
	d.mu.Lock()
	retry := d.seen[ifname]
	d.seen[ifname] = true
	if retry {
		d.deadlines[ifname], _ = ctx.Deadline()
	}
	d.mu.Unlock()
	if retry {
		if err := d.r.do("retry detach %s", ifname); err != nil {
			return err
		}
	}
	return d.fakeDaemon.DetachDevice(ctx, ifname)
}

// DELs vinberod does not answer for, run at once, share the outage's
// deadline, and another pod's command does not wait behind them.
func TestConcurrentDelsShareTheOutage(t *testing.T) {
	shortGap(t, 30*time.Second) // Keep one outage throughout the holdCalls watchdog.
	shortWait(t, 30*time.Second)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	const n = 6
	args := make([]*skel.CmdArgs, n)
	for i := range args {
		args[i] = testArgs(fmt.Sprintf("c%d", i), "tenant-a", 100, "")
		if _, err := p.Add(args[i]); err != nil {
			t.Fatal(err)
		}
	}
	d := &retryDaemon{fakeDaemon: p.Daemon("").(*fakeDaemon), seen: map[string]bool{}, deadlines: map[string]time.Time{}}
	p.Daemon = func(string) Daemon { return d }
	r.down = true
	holdCalls(t, r, "retry detach ", nil, n, func(i int) {
		if err := p.Del(args[i]); err != nil {
			t.Errorf("DEL %s: %v", args[i].ContainerID, err)
		}
	}, func() {
		start, _, ok := (&Store{Dir: dir}).readOutage()
		if !ok {
			t.Error("no outage recorded")
		}
		d.mu.Lock()
		for host, deadline := range d.deadlines {
			if !deadline.Equal(start.Add(daemonWait)) {
				t.Errorf("%s retry deadline %v, want %v", host, deadline, start.Add(daemonWait))
			}
		}
		d.mu.Unlock()
		if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); !daemonUnreachable(err) {
			t.Errorf("ADD during outage: %v", err)
		}
		r.locked(func() { r.down = false })
	})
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
	old, err := s.flockFile(context.Background(), compatLockFile, unix.LOCK_EX)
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
	if err := s.withMarkerLock(func() error { s.writeOutage(failed, failed); return nil }); err != nil {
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
