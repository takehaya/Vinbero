package bpf

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// probeOnMainThreadEnv makes the test binary, in TestMain, call the probe
// from the main thread and exit with the result of the checks
// (probeFromMainThread). It is set only in the child the "main thread" case
// starts.
const probeOnMainThreadEnv = "VINBERO_PROBE_ON_MAIN_THREAD"

// probeSkipExit is the child's exit status when the probe cannot run.
const probeSkipExit = 3

func init() {
	// Locked in init, the main goroutine runs on the main thread from the
	// start of main (runtime.LockOSThread), so the child knows where it is.
	if os.Getenv(probeOnMainThreadEnv) != "" {
		runtime.LockOSThread()
	}
}

// ProbeGenericBroadcastCopies works in a network namespace of its own (the
// multi-kernel CI runs every TestBpfLoad* test). Run from any thread, the
// main one included, it leaves nothing behind: every thread of the process
// is in the namespace it was in before, the calling thread too, and no probe
// veth or probe program is left.
func TestBpfLoadGenericCopyProbeLeavesNothing(t *testing.T) {
	requireScratchNetns(t)
	t.Run("another thread", func(t *testing.T) {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		self := threadNetns(t)
		if _, err := ProbeGenericBroadcastCopies(time.Second); err != nil {
			if errors.Is(err, unix.EOPNOTSUPP) {
				t.Skipf("probe cannot run on this kernel: %v", err)
			}
			t.Fatalf("probe: %v", err)
		}
		if got := threadNetns(t); got != self {
			t.Errorf("the calling thread is in %s after the probe, was in %s", got, self)
		}
		for _, p := range probeLeftovers(self) {
			t.Error(p)
		}
	})
	t.Run("main thread", func(t *testing.T) {
		// The child stays in this namespace (TestMain does not isolate it
		// again) and runs with one P, so the goroutines the probe starts
		// run next on the thread the caller waits on, the main one.
		cmd := exec.Command(os.Args[0], "-test.run", "^$")
		cmd.Env = append(os.Environ(), probeOnMainThreadEnv+"=1", isolatedNetnsEnv+"=1", "GOMAXPROCS=1")
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == probeSkipExit {
			t.Skipf("%s", out)
		}
		if err != nil {
			t.Fatalf("the probe called from the main thread: %v\n%s", err, out)
		}
	})
}

// probeFromMainThread is the child of the "main thread" case. It runs on
// the main thread (locked in init), unlocks it, so that the thread is free
// for the probe's goroutines while it waits, calls the probe, and returns
// the exit status: 0 when the probe left nothing behind.
func probeFromMainThread() int {
	if unix.Gettid() != unix.Getpid() {
		fmt.Fprintln(os.Stderr, "not on the main thread")
		return 1
	}
	self, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if init1, err := os.Readlink("/proc/1/ns/net"); err != nil || init1 == self {
		fmt.Fprintln(os.Stderr, "not in a scratch network namespace:", self, err)
		return 1
	}
	runtime.UnlockOSThread()
	_, err = ProbeGenericBroadcastCopies(time.Second)
	if errors.Is(err, unix.EOPNOTSUPP) {
		fmt.Fprintln(os.Stderr, "probe cannot run on this kernel:", err)
		return probeSkipExit
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		return 1
	}
	problems := probeLeftovers(self)
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	if len(problems) > 0 {
		return 1
	}
	return 0
}

// threadNetns is the network namespace of the calling thread.
func threadNetns(t *testing.T) string {
	t.Helper()
	ns, err := os.Readlink("/proc/thread-self/ns/net")
	must(t, "read this thread's network namespace", err)
	return ns
}

// probeLeftovers lists what the probe left behind: a thread of the process
// not in ns (a thread left in the probe's namespace keeps it, and its veth
// pair, alive), a probe link in ns, a probe program still loaded.
func probeLeftovers(ns string) []string {
	var problems []string
	tasks, err := filepath.Glob("/proc/self/task/*/ns/net")
	if err != nil {
		return []string{fmt.Sprintf("list the threads: %v", err)}
	}
	for _, p := range tasks {
		got, err := os.Readlink(p)
		if errors.Is(err, os.ErrNotExist) {
			continue // the thread has exited since
		}
		if err != nil {
			problems = append(problems, fmt.Sprintf("read %s: %v", p, err))
			continue
		}
		if got != ns {
			problems = append(problems, fmt.Sprintf("thread %s is in %s, not %s: the probe's namespace outlived the call",
				filepath.Base(filepath.Dir(filepath.Dir(p))), got, ns))
		}
	}
	for _, name := range []string{"vbprobe0", "vbprobe1"} {
		if _, err := netlink.LinkByName(name); err == nil {
			problems = append(problems, fmt.Sprintf("the probe's link %s is in the namespace %s", name, ns))
		}
	}
	// A closed program is freed after an RCU grace period.
	deadline := time.Now().Add(2 * time.Second)
	for {
		left, err := probePrograms()
		if err != nil {
			return append(problems, err.Error())
		}
		if len(left) == 0 {
			return problems
		}
		if time.Now().After(deadline) {
			return append(problems, fmt.Sprintf("probe programs still loaded: %v", left))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// probePrograms lists the loaded programs with a probe program's name.
func probePrograms() ([]string, error) {
	var names []string
	id := ebpf.ProgramID(0)
	for {
		next, err := ebpf.ProgramGetNextID(id)
		if errors.Is(err, os.ErrNotExist) {
			return names, nil
		}
		if err != nil {
			return nil, fmt.Errorf("list programs: %w", err)
		}
		id = next
		p, err := ebpf.NewProgramFromID(id)
		if err != nil {
			continue // freed since
		}
		info, err := p.Info()
		_ = p.Close()
		if err == nil && strings.HasPrefix(info.Name, "vb_probe") {
			names = append(names, info.Name)
		}
	}
}
