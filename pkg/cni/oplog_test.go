package cni

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"golang.org/x/sys/unix"
)

func readOpLog(t *testing.T, path string) []OpEntry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var out []OpEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e OpEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("line %d %q: %v", len(out)+1, sc.Text(), err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// opLogArgs is testArgs with an opLog and the CNI_ARGS a Kubernetes runtime
// passes.
func opLogArgs(t *testing.T, containerID string) (*skel.CmdArgs, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log", "ops.jsonl")
	args := testArgs(containerID, "tenant-a", 100, fmt.Sprintf(`,"opLog":%q`, path))
	args.Args = "IgnoreUnknown=true;K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-" + containerID + ";K8S_POD_UID=u1"
	return args, path
}

// checkOrdered requires start <= locked <= end on both clocks, with locked
// present only when wantLocked.
func checkOrdered(t *testing.T, e OpEntry, wantLocked bool) {
	t.Helper()
	if e.Start.IsZero() || e.End.IsZero() {
		t.Fatalf("%s: missing start or end: %+v", e.Command, e)
	}
	if e.Start.MonoNs == 0 || e.End.MonoNs == 0 {
		t.Errorf("%s: monotonic clock not recorded: %+v", e.Command, e)
	}
	if e.Locked.IsZero() == wantLocked {
		t.Errorf("%s: locked = %+v, want present=%v", e.Command, e.Locked, wantLocked)
	}
	last := e.Start
	for _, s := range []Stamp{e.Locked, e.End} {
		if s.IsZero() {
			continue
		}
		if s.MonoNs < last.MonoNs || s.Wall.Before(last.Wall) {
			t.Errorf("%s: stamps out of order: %+v", e.Command, e)
		}
		last = s
	}
}

func TestOpLogRecordsEachCommand(t *testing.T) {
	p, _, _ := newTestPlugin(t, "10.100.1.5/16")
	args, path := opLogArgs(t, "c1")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	if err := p.Check(args); err != nil {
		t.Fatal(err)
	}
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	got := readOpLog(t, path)
	if len(got) != 3 {
		t.Fatalf("got %d lines, want 3: %+v", len(got), got)
	}
	for i, cmd := range []string{"ADD", "CHECK", "DEL"} {
		e := got[i]
		if e.Command != cmd || e.ContainerID != "c1" || e.IfName != "net1" || e.Network != "net-tenant-a" ||
			e.PodNamespace != "ns1" || e.PodName != "pod-c1" || e.Error != "" {
			t.Errorf("line %d = %+v", i, e)
		}
		checkOrdered(t, e, true)
	}
	if got[0].Address != "10.100.1.5" {
		t.Errorf("ADD address = %q, want the pod address", got[0].Address)
	}
	if got[1].Address != "" || got[2].Address != "" {
		t.Errorf("CHECK/DEL carry an address: %+v", got[1:])
	}
	// The lines of consecutive commands do not overlap.
	if got[1].Start.MonoNs < got[0].End.MonoNs || got[2].Start.MonoNs < got[1].End.MonoNs {
		t.Errorf("commands overlap: %+v", got)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("opLog mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestOpLogRecordsFailures(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	args, path := opLogArgs(t, "c1")
	r.fail = "rpc device-attach"
	if _, err := p.Add(args); err == nil {
		t.Fatal("Add succeeded with a failing DeviceAttach")
	}
	r.fail = ""
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	// Multus thick does not hand a failed DEL back to the runtime; the
	// opLog line is where it stays visible.
	r.fail = "rpc ac-remove"
	if err := p.Del(args); err == nil {
		t.Fatal("Del succeeded with a failing VrfAcRemove")
	}
	got := readOpLog(t, path)
	if len(got) != 3 {
		t.Fatalf("got %d lines, want 3: %+v", len(got), got)
	}
	if got[0].Command != "ADD" || !strings.Contains(got[0].Error, "injected failure: rpc device-attach") || got[0].Address != "" {
		t.Errorf("failed ADD = %+v", got[0])
	}
	if got[1].Command != "ADD" || got[1].Error != "" || got[1].Address != "10.100.1.5" {
		t.Errorf("ADD = %+v", got[1])
	}
	if got[2].Command != "DEL" || !strings.Contains(got[2].Error, "injected failure: rpc ac-remove") {
		t.Errorf("failed DEL = %+v", got[2])
	}
	for _, e := range got {
		checkOrdered(t, e, true)
	}
}

// A command that fails before it holds the lock has no locked stamp.
func TestOpLogFailureBeforeLock(t *testing.T) {
	p, _, _ := newTestPlugin(t, "10.100.1.5/24")
	args, path := opLogArgs(t, "c1")
	args.IfName = "bad/name"
	if _, err := p.Add(args); err == nil {
		t.Fatal("Add accepted an invalid CNI_IFNAME")
	}
	got := readOpLog(t, path)
	if len(got) != 1 || !strings.Contains(got[0].Error, "CNI_IFNAME") {
		t.Fatalf("got %+v", got)
	}
	checkOrdered(t, got[0], false)
}

func TestOpLogOff(t *testing.T) {
	p, _, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != compatLockFile && e.Name() != nodeLockFile && e.Name() != markerLockFile && e.Name() != sweptMarker && e.Name() != "locks" {
			t.Errorf("unexpected file %s without opLog", e.Name())
		}
	}
}

// A configuration that does not parse names no opLog, so nothing is written
// and the parse error is returned unchanged.
func TestOpLogUnparsableConf(t *testing.T) {
	p, _, _ := newTestPlugin(t, "10.100.1.5/24")
	path := filepath.Join(t.TempDir(), "ops.jsonl")
	args := testArgs("c1", "tenant-a", 0, fmt.Sprintf(`,"opLog":%q`, path))
	if _, err := p.Add(args); err == nil || !strings.Contains(err.Error(), "tableId") {
		t.Fatalf("Add = %v, want the tableId error", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("opLog written for an invalid configuration: %v", err)
	}
}

// The log never changes the result: an opLog that cannot be written leaves
// ADD and DEL succeeding.
func TestOpLogWriteFailureKeepsResult(t *testing.T) {
	p, _, _ := newTestPlugin(t, "10.100.1.5/24")
	dirAsFile := t.TempDir()
	args := testArgs("c1", "tenant-a", 100, fmt.Sprintf(`,"opLog":%q`, dirAsFile))
	if _, err := p.Add(args); err != nil {
		t.Fatalf("Add with an unwritable opLog: %v", err)
	}
	if err := p.Del(args); err != nil {
		t.Fatalf("Del with an unwritable opLog: %v", err)
	}
}

// The log refuses anything but a regular file at its path: a symlink is not
// followed (its target stays untouched) and a FIFO without a reader fails
// at once instead of blocking the command.
func TestAppendOpEntryRegularFileOnly(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	e := OpEntry{Command: "ADD", ContainerID: "c1", IfName: "net1", Start: now(), End: now()}
	if err := appendOpEntry(link, e); err == nil {
		t.Error("appended through a symlink")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep\n" {
		t.Errorf("symlink target changed: %q", b)
	}
	fifo := filepath.Join(dir, "fifo.jsonl")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- appendOpEntry(fifo, e) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("appended to a FIFO")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("appendOpEntry blocked on a FIFO")
	}
}

// Lines appended by concurrent writers stay whole.
func TestAppendOpEntryConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ops.jsonl")
	const writers, each = 8, 50
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range each {
				e := OpEntry{
					Command: "ADD", ContainerID: fmt.Sprintf("c%d-%d", w, i), IfName: "net1",
					Error: strings.Repeat("x", 512), Start: now(), End: now(),
				}
				if err := appendOpEntry(path, e); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	got := readOpLog(t, path)
	if len(got) != writers*each {
		t.Fatalf("got %d lines, want %d", len(got), writers*each)
	}
	seen := map[string]bool{}
	for _, e := range got {
		seen[e.ContainerID] = true
	}
	if len(seen) != writers*each {
		t.Errorf("got %d distinct entries, want %d", len(seen), writers*each)
	}
}

func TestPodFromArgs(t *testing.T) {
	for _, tc := range []struct{ in, ns, name string }{
		{"IgnoreUnknown=true;K8S_POD_NAMESPACE=default;K8S_POD_NAME=web-1;K8S_POD_INFRA_CONTAINER_ID=abc", "default", "web-1"},
		{"", "", ""},
		{"K8S_POD_NAME=only", "", "only"},
		{"K8S_POD_NAMESPACE", "", ""},
	} {
		ns, name := podFromArgs(tc.in)
		if ns != tc.ns || name != tc.name {
			t.Errorf("podFromArgs(%q) = %q, %q; want %q, %q", tc.in, ns, name, tc.ns, tc.name)
		}
	}
}
