package cni

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/containernetworking/cni/pkg/skel"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// shortWait sets daemonWait for one test.
func shortWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := daemonWait
	daemonWait = d
	t.Cleanup(func() { daemonWait = old })
}

// sweepEvery sets sweepInterval for one test.
func sweepEvery(t *testing.T, d time.Duration) {
	t.Helper()
	old := sweepInterval
	sweepInterval = d
	t.Cleanup(func() { sweepInterval = old })
}

// logArgs is testArgs with an opLog at path and the CNI_ARGS of a Kubernetes
// runtime.
func logArgs(containerID, path string) *skel.CmdArgs {
	args := testArgs(containerID, "tenant-a", 100, fmt.Sprintf(`,"opLog":%q`, path))
	args.Args = "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-" + containerID
	return args
}

func callIndex(calls []string, prefix string) int {
	return slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
}

func hasMarker(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, unreachableMarker))
	return err == nil
}

// A DEL vinberod does not answer for removes the veth and the address at
// once, waits for vinberod until daemonWait after the outage began, then
// drops the record and succeeds.
func TestDelWithoutDaemon(t *testing.T) {
	shortWait(t, 300*time.Millisecond)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	logPath := filepath.Join(t.TempDir(), "ops.jsonl")
	args := logArgs("c1", logPath)
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	r.calls, r.down = nil, true
	start := time.Now()
	if err := p.Del(args); err != nil {
		t.Fatalf("DEL without vinberod: %v", err)
	}
	took := time.Since(start)
	if took < 250*time.Millisecond || took > 3*time.Second {
		t.Errorf("DEL took %v, want about daemonWait", took)
	}
	want := []string{
		"route-del " + host + " table=100 10.100.1.5",
		"rpc device-detach " + host,
		"rpc ac-remove tenant-a " + host,
		"veth-del " + host,
		"ipam-del host-local",
		"rpc device-detach " + host,
	}
	if len(r.calls) < len(want) || !slices.Equal(r.calls[:len(want)], want) {
		t.Errorf("calls:\n%s\nwant first:\n%s", strings.Join(r.calls, "\n"), strings.Join(want, "\n"))
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record left after a DEL without vinberod")
	}
	if len(r.ipamDels) != 1 || r.ipamDels[0].ContainerID != "c1" || r.ipamDels[0].Args != args.Args {
		t.Errorf("IPAM DEL owners = %+v", r.ipamDels)
	}
	if !hasMarker(dir) {
		t.Error("the outage is not recorded")
	}
	ops := readOpLog(t, logPath)
	if last := ops[len(ops)-1]; last.Command != "DEL" || !last.DaemonUnreachable || last.Error != "" {
		t.Errorf("op log DEL = %+v, want daemonUnreachable and no error", last)
	}
}

// vinberod back within the wait: the DEL ends as one vinberod answered at
// once, and the outage is over.
func TestDelWaitsForDaemon(t *testing.T) {
	shortWait(t, 5*time.Second)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	logPath := filepath.Join(t.TempDir(), "ops.jsonl")
	args := logArgs("c1", logPath)
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	r.calls, r.down, r.upAfter = nil, true, 4 // the first try and one retry fail
	if err := p.Del(args); err != nil {
		t.Fatalf("DEL: %v", err)
	}
	tail := r.calls[len(r.calls)-2:]
	if !slices.Equal(tail, []string{"rpc device-detach " + host, "rpc ac-remove tenant-a " + host}) || r.down {
		t.Errorf("calls %v, want the RPCs to succeed in the end", r.calls)
	}
	if hasMarker(dir) {
		t.Error("the outage marker stayed after vinberod answered")
	}
	ops := readOpLog(t, logPath)
	if last := ops[len(ops)-1]; last.DaemonUnreachable || last.Error != "" {
		t.Errorf("op log DEL = %+v, want a plain success", last)
	}
}

// The DELs of one outage share its deadline: past daemonWait after the
// outage began a DEL does not wait, and shortly before it waits only for
// what is left. When no command found vinberod unreachable for outageGap,
// the next DEL is in a new outage and waits again.
func TestDelWaitSharesTheOutageDeadline(t *testing.T) {
	shortWait(t, time.Second)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	for _, tc := range []struct {
		name        string
		began, seen time.Duration // before now
		min, max    time.Duration
	}{
		{"past the deadline", 10 * time.Second, 100 * time.Millisecond, 0, 300 * time.Millisecond},
		{"near the deadline", 800 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 700 * time.Millisecond},
		{"a new outage", time.Minute, 3 * time.Second, 900 * time.Millisecond, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.down = false
			args := testArgs("c-"+strings.ReplaceAll(tc.name, " ", "-"), "tenant-a", 100, "")
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			(&Store{Dir: dir}).writeOutage(now.Add(-tc.began), now.Add(-tc.seen))
			r.down = true
			start := time.Now()
			if err := p.Del(args); err != nil {
				t.Fatalf("DEL: %v", err)
			}
			if took := time.Since(start); took < tc.min || took > tc.max {
				t.Errorf("DEL took %v, want %v..%v", took, tc.min, tc.max)
			}
		})
	}
}

// A CHECK that reaches vinberod ends the outage, so a DEL of a later stop
// waits again even right after the last DEL gave up.
func TestCheckEndsTheOutage(t *testing.T) {
	shortWait(t, 400*time.Millisecond)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	a, b := testArgs("c1", "tenant-a", 100, ""), testArgs("c2", "tenant-a", 100, "")
	for _, args := range []*skel.CmdArgs{a, b} {
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
	}
	r.down = true
	if err := p.Del(a); err != nil {
		t.Fatal(err)
	}
	r.down = false
	if err := p.Check(b); err != nil {
		t.Fatalf("CHECK: %v", err)
	}
	if hasMarker(dir) {
		t.Fatal("CHECK reached vinberod and the outage marker stayed")
	}
	r.down = true
	start := time.Now()
	if err := p.Del(b); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("DEL of the new stop took %v, want the wait", took)
	}
}

// A hung vinberod: the first DEL of the outage spends vinberod's RPC
// timeouts, a DEL queued behind it only outageProbe.
func TestQueuedDelsAgainstAHungDaemon(t *testing.T) {
	shortWait(t, 200*time.Millisecond)
	old := outageProbe
	outageProbe = 50 * time.Millisecond
	t.Cleanup(func() { outageProbe = old })
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	a, b := testArgs("c1", "tenant-a", 100, ""), testArgs("c2", "tenant-a", 100, "")
	for _, args := range []*skel.CmdArgs{a, b} {
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
	}
	r.hangFor = time.Second
	start := time.Now()
	if err := p.Del(a); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 2*time.Second {
		t.Errorf("first DEL took %v, want the two RPC timeouts", took)
	}
	start = time.Now()
	if err := p.Del(b); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("queued DEL took %v, want about outageProbe", took)
	}
}

// An ADD in an outage whose deadline has passed gives its wiring RPCs only
// outageProbe: a hung vinberod does not hold the lock for an RPC timeout.
func TestAddInAnOutageIsBounded(t *testing.T) {
	shortWait(t, 200*time.Millisecond)
	old := outageProbe
	outageProbe = 50 * time.Millisecond
	t.Cleanup(func() { outageProbe = old })
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	now := time.Now()
	(&Store{Dir: dir}).writeOutage(now.Add(-time.Minute), now.Add(-100*time.Millisecond))
	r.hangFor = 2 * time.Second
	start := time.Now()
	if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded against a hung vinberod")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("ADD took %v, want about two probes", took)
	}
}

// A hung first try whose teardown then fails, after a slow IPAM DEL, still
// records when vinberod was last found unreachable, so the next command
// stays in the outage.
func TestFailedTeardownStillRecordsTheOutage(t *testing.T) {
	shortWait(t, 100*time.Millisecond)
	shortGap(t, 200*time.Millisecond)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	// A slow IPAM DEL that fails after the hung try.
	p.IPAM = fakeIPAM{r: r, ip: "10.100.1.5/24", delDelay: 300 * time.Millisecond}
	var failedAt time.Time
	r.before = func(call string) error {
		if strings.HasPrefix(call, "ipam-del ") {
			failedAt = time.Now()
			return errors.New("IPAM DEL failed")
		}
		return nil
	}
	r.hangFor = 300 * time.Millisecond
	if err := p.Del(args); err == nil {
		t.Fatal("DEL hid the failed IPAM DEL")
	}
	_, last, ok := (&Store{Dir: dir}).readOutage()
	if !ok || failedAt.IsZero() || last.Before(failedAt) {
		t.Errorf("last finding %v, want at or after IPAM DEL failure at %v", last, failedAt)
	}
}

// shortGap sets outageGap for one test.
func shortGap(t *testing.T, d time.Duration) {
	t.Helper()
	old := outageGap
	outageGap = d
	t.Cleanup(func() { outageGap = old })
}

// The outage ends outageGap after the last finding, which is shorter than
// daemonWait: vinberod back for longer than the gap and down again is a new
// outage whose DELs wait.
func TestOutageEndsAfterTheGap(t *testing.T) {
	shortWait(t, time.Second)
	shortGap(t, 200*time.Millisecond)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	(&Store{Dir: dir}).writeOutage(now.Add(-time.Minute), now.Add(-500*time.Millisecond))
	r.down = true
	start := time.Now()
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 800*time.Millisecond {
		t.Errorf("DEL took %v; 500 ms after the last finding it is a new outage and waits daemonWait", took)
	}
}

// What a command does before it finds vinberod unreachable (here a slow
// IPAM ADD) does not end the outage: the DEL after it does not wait again.
func TestSlowCommandKeepsTheOutage(t *testing.T) {
	shortWait(t, 600*time.Millisecond)
	shortGap(t, 200*time.Millisecond)
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	a, b := testArgs("c1", "tenant-a", 100, ""), testArgs("c2", "tenant-a", 100, "")
	for _, args := range []*skel.CmdArgs{a, b} {
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
	}
	r.down = true
	if err := p.Del(a); err != nil {
		t.Fatal(err)
	}
	p.IPAM = fakeIPAM{r: r, ip: "10.100.1.6/24", delay: 400 * time.Millisecond}
	if _, err := p.Add(testArgs("c3", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded without vinberod")
	}
	start := time.Now()
	if err := p.Del(b); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 250*time.Millisecond {
		t.Errorf("DEL after the slow ADD took %v; the outage's deadline has passed, so it must not wait", took)
	}
}

// DELs queued behind one that waited out the deadline do not wait again.
func TestQueuedDelsWaitOnce(t *testing.T) {
	shortWait(t, 500*time.Millisecond)
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	a, b := testArgs("c1", "tenant-a", 100, ""), testArgs("c2", "tenant-a", 100, "")
	for _, args := range []*skel.CmdArgs{a, b} {
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
	}
	r.down = true
	start := time.Now()
	if err := p.Del(a); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 400*time.Millisecond {
		t.Errorf("first DEL took %v, want the wait", took)
	}
	start = time.Now()
	if err := p.Del(b); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 300*time.Millisecond {
		t.Errorf("second DEL took %v, want no second wait", took)
	}
}

// Without remove_with_interface vinberod keeps the AC after the veth is
// gone, and a record of an older plugin cannot tell: both keep the veth and
// the lease, and the record, until vinberod has removed the AC.
func TestDelWithoutDaemonKeepsVethForAKeptAC(t *testing.T) {
	shortWait(t, 100*time.Millisecond)
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, p *Plugin, d *fakeDaemon, dir string, args *skel.CmdArgs)
	}{
		{"vinberod keeps the AC", func(t *testing.T, p *Plugin, d *fakeDaemon, dir string, args *skel.CmdArgs) {
			d.keepsAC = true
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			if a, _, _ := (&Store{Dir: dir}).Get("c1", "net1"); !a.DaemonKeepsAC {
				t.Fatalf("record %+v does not say vinberod keeps the AC", a)
			}
		}},
		{"record of an older plugin", func(t *testing.T, p *Plugin, _ *fakeDaemon, dir string, args *skel.CmdArgs) {
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			s := &Store{Dir: dir}
			a, _, _ := s.Get("c1", "net1")
			a.Conf, a.CNIArgs = nil, ""
			if err := s.Put(a); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			d := p.Daemon("").(*fakeDaemon)
			args := testArgs("c1", "tenant-a", 100, "")
			tc.setup(t, p, d, dir, args)
			r.calls, r.down = nil, true
			if err := p.Del(args); err == nil {
				t.Fatal("DEL succeeded without removing an AC vinberod keeps")
			}
			if i := callIndex(r.calls, "veth-del"); i >= 0 {
				t.Errorf("veth deleted before the AC: %v", r.calls)
			}
			if i := callIndex(r.calls, "ipam-del"); i >= 0 {
				t.Errorf("address released before the AC: %v", r.calls)
			}
			if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
				t.Error("record dropped")
			}
			r.down = false
			if err := p.Del(args); err != nil {
				t.Fatalf("DEL with vinberod back: %v", err)
			}
		})
	}
}

// vinberod comes back during the wait but refuses the removal: the veth and
// the address are already gone, the record stays, and the next DEL
// finishes.
func TestDelWithoutDaemonThenRefused(t *testing.T) {
	shortWait(t, 5*time.Second)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	r.calls, r.down, r.upAfter, r.fail = nil, true, 2, "rpc ac-remove"
	if err := p.Del(args); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("DEL = %v, want vinberod's refusal", err)
	}
	if callIndex(r.calls, "veth-del") < 0 || callIndex(r.calls, "ipam-del") < 0 {
		t.Errorf("veth and address not released before the wait: %v", r.calls)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
		t.Fatal("record dropped although vinberod refused")
	}
	if hasMarker(dir) {
		t.Error("vinberod answered, but the outage marker stayed")
	}
	r.fail = ""
	if err := p.Del(args); err != nil {
		t.Fatalf("retried DEL: %v", err)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record left after the retried DEL")
	}
}

// An ADD vinberod does not answer for fails without waiting, and leaves
// neither the record, nor the veth, nor the address behind.
func TestAddWithoutDaemonCleansUp(t *testing.T) {
	shortWait(t, 5*time.Second)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	r.down = true
	start := time.Now()
	if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded without vinberod")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("ADD took %v; it must not wait", took)
	}
	host, _ := vethNames("c1", "net1")
	if callIndex(r.calls, "veth-del "+host) < 0 || callIndex(r.calls, "ipam-del") < 0 {
		t.Errorf("calls %v, want the veth and the address released", r.calls)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record left after a failed ADD without vinberod")
	}
}

// DEL of an attachment whose record is gone (a repeated DEL) succeeds
// without vinberod.
func TestDelWithoutRecordOrDaemon(t *testing.T) {
	shortWait(t, 100*time.Millisecond)
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	r.down = true
	if err := p.Del(testArgs("c1", "tenant-a", 100, "")); err != nil {
		t.Fatalf("DEL without a record or vinberod: %v", err)
	}
	if callIndex(r.calls, "ipam-del") < 0 {
		t.Errorf("calls %v, want the address released", r.calls)
	}
}

// The sweep undoes the attachments whose host veth is gone, with what their
// ADD recorded, and leaves the others, the command's own, and records of an
// older plugin alone.
func TestSweepUndoesAttachmentsOfGonePods(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	logPath := filepath.Join(t.TempDir(), "ops.jsonl")
	for _, id := range []string{"gone", "alive", "old"} {
		if _, err := p.Add(logArgs(id, logPath)); err != nil {
			t.Fatal(err)
		}
	}
	s := &Store{Dir: dir}
	old, _, _ := s.Get("old", "net1")
	old.Conf = nil
	if err := s.Put(old); err != nil {
		t.Fatal(err)
	}
	goneVeth, _ := vethNames("gone", "net1")
	oldVeth, _ := vethNames("old", "net1")
	delete(r.links, goneVeth) // their pods' network namespaces went away
	delete(r.links, oldVeth)
	r.calls, r.ipamDels = nil, nil

	if _, err := p.Add(logArgs("new", logPath)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("gone", "net1"); ok {
		t.Error("the gone pod's record stayed")
	}
	for _, id := range []string{"alive", "old", "new"} {
		if _, ok, _ := s.Get(id, "net1"); !ok {
			t.Errorf("record of %s removed", id)
		}
	}
	if callIndex(r.calls, "rpc ac-remove tenant-a "+goneVeth) < 0 || callIndex(r.calls, "rpc device-detach "+goneVeth) < 0 {
		t.Errorf("calls %v, want the gone pod's AC and attachment removed", r.calls)
	}
	want := Owner{ContainerID: "gone", IfName: "net1", Args: "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-gone"}
	if len(r.ipamDels) != 1 || r.ipamDels[0] != want {
		t.Errorf("IPAM DEL owners = %+v, want only %+v", r.ipamDels, want)
	}
	ops := readOpLog(t, logPath)
	if last := ops[len(ops)-1]; last.Command != "ADD" || last.Swept != 1 {
		t.Errorf("op log = %+v, want the ADD with swept 1", last)
	}
}

// vinberod down: the sweep still releases the gone pod's address and drops
// its record (vinberod removes the AC itself), and runs after a failed ADD.
func TestSweepWithoutDaemon(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("gone", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	goneVeth, _ := vethNames("gone", "net1")
	delete(r.links, goneVeth)
	r.down, r.ipamDels = true, nil
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded without vinberod")
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("gone", "net1"); ok {
		t.Error("the gone pod's record stayed")
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return o.ContainerID == "gone" }) {
		t.Errorf("IPAM DEL owners = %+v, want the gone pod's", r.ipamDels)
	}
}

// The sweep asks the command's vinberod, not the one at the server its
// record names: after the operator moves vinberod's address, the old one
// never answers, and an L2 record (which needs vinberod's answer) would keep
// its lease for good.
func TestSweepAsksTheCommandsDaemon(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.200.1.5/24")
	moved := &fakeDaemon{r: &recorder{down: true}, attached: map[string]bool{}}
	current := p.Daemon("")
	var asked []string
	p.Daemon = func(server string) Daemon {
		asked = append(asked, server)
		if server == "http://10.0.0.1:8080" {
			return moved
		}
		return current
	}
	if _, err := p.Add(testArgsL2("gone", "")); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: dir}
	a, _, _ := s.Get("gone", "net1")
	a.Conf = []byte(strings.Replace(string(a.Conf), `"type":"vinbero"`, `"type":"vinbero","server":"10.0.0.1:8080"`, 1))
	if err := s.Put(a); err != nil {
		t.Fatal(err)
	}
	delete(r.links, a.HostVeth)
	r.calls, r.ipamDels, asked = nil, nil, nil

	if err := p.Del(testArgsL2("other", "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("gone", "net1"); ok {
		t.Errorf("the gone pod's record stayed; vinberod asked at %v, calls %v", asked, r.calls)
	}
	if callIndex(r.calls, "rpc ac-remove tenant-l2 "+a.HostVeth) < 0 {
		t.Errorf("calls %v, want the gone pod's AC removed by the command's vinberod", r.calls)
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return o.ContainerID == "gone" }) {
		t.Errorf("IPAM DEL owners = %+v, want the gone pod's", r.ipamDels)
	}
	if slices.Contains(asked, "http://10.0.0.1:8080") {
		t.Errorf("vinberod asked at %v, want only the command's server", asked)
	}
}

// Between sweeps a command does not look.
func TestSweepInterval(t *testing.T) {
	sweepEvery(t, time.Hour)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("gone", "tenant-a", 100, "")); err != nil { // sweeps, finds nothing
		t.Fatal(err)
	}
	goneVeth, _ := vethNames("gone", "net1")
	delete(r.links, goneVeth)
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("gone", "net1"); !ok {
		t.Error("swept again within the interval")
	}
}

// The real client reports a closed port and a timeout as an unreachable
// vinberod, and vinberod's own errors as answers.
func TestDaemonUnreachable(t *testing.T) {
	// Binding TCP port zero assigns a different port, so no listener
	// can take this destination before the client dials it.
	const closed = "http://127.0.0.1:0"
	if err := NewDaemon(closed).DetachDevice(context.Background(), "vb0"); !daemonUnreachable(err) {
		t.Errorf("closed port: %v, want unreachable", err)
	}

	mux := http.NewServeMux()
	mux.Handle(vinberov1connect.NewDeviceServiceHandler(refusingDevices{}))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if err := NewDaemon(srv.URL).DetachDevice(context.Background(), "vb0"); err == nil || daemonUnreachable(err) {
		t.Errorf("vinberod's error: %v, want an answer", err)
	}
	d := &rpcDaemon{device: hungDeviceClient{}, timeout: 10 * time.Millisecond}
	if err := d.DetachDevice(context.Background(), "vb0"); !daemonUnreachable(err) {
		t.Errorf("timeout: %v, want unreachable", err)
	}
	if daemonUnreachable(errors.New("injected")) || daemonUnreachable(nil) {
		t.Error("a plain error or nil counted as unreachable")
	}
	// An answer joined with a call that got none.
	mixed := errors.Join(connect.NewError(connect.CodeInternal, errors.New("no")), connect.NewError(connect.CodeUnavailable, errors.New("gone")))
	if !daemonUnreachable(mixed) || !daemonUnreachable(fmt.Errorf("a: %w, b: %w", errors.New("x"), mixed)) {
		t.Error("an unreachable vinberod joined with another error was missed")
	}
}

type refusingDevices struct {
	vinberov1connect.UnimplementedDeviceServiceHandler
}

func (refusingDevices) DeviceDetach(context.Context, *connect.Request[v1.DeviceDetachRequest]) (*connect.Response[v1.DeviceDetachResponse], error) {
	return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("declared in internal.devices"))
}

// The real client asks for remove_with_interface and reads vinberod's
// answer.
func TestAddACAsksToRemoveWithVeth(t *testing.T) {
	for _, keeps := range []bool{false, true} {
		vrf := &acVrfClient{keeps: keeps}
		d := &rpcDaemon{vrf: vrf, timeout: time.Second}
		withVeth, err := d.AddAC(context.Background(), "tenant-a", "vb0")
		if err != nil {
			t.Fatal(err)
		}
		if !vrf.asked || withVeth == keeps {
			t.Errorf("keeps=%v: asked %v, removed with veth %v", keeps, vrf.asked, withVeth)
		}
	}
}

type acVrfClient struct {
	vinberov1connect.VrfServiceClient
	keeps bool
	asked bool
}

func (f *acVrfClient) VrfAcAdd(_ context.Context, req *connect.Request[v1.VrfAcAddRequest]) (*connect.Response[v1.VrfAcAddResponse], error) {
	f.asked = req.Msg.GetAc().GetRemoveWithInterface()
	ac := &v1.VrfAc{InterfaceName: req.Msg.GetAc().GetInterfaceName(), RemoveWithInterface: !f.keeps}
	return connect.NewResponse(&v1.VrfAcAddResponse{Vrf: &v1.Vrf{Name: req.Msg.GetName(), Acs: []*v1.VrfAc{ac}}}), nil
}

// An L2 attachment keeps its order without vinberod: the veth and the
// lease stay until the AC and the bridge membership are gone, and the DEL
// fails without waiting. Once the pod's namespace is gone, the sweep
// finishes it when vinberod answers again.
func TestL2WithoutDaemonKeepsItsOrderAndIsSwept(t *testing.T) {
	shortWait(t, 5*time.Second)
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.200.1.5/24")
	args := testArgsL2("c1", "")
	if _, err := p.Add(args); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	r.calls, r.down = nil, true
	start := time.Now()
	if err := p.Del(args); err == nil {
		t.Fatal("L2 DEL succeeded without removing the AC and the membership")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("L2 DEL took %v; it does not wait", took)
	}
	if callIndex(r.calls, "veth-del") >= 0 || callIndex(r.calls, "ipam-del") >= 0 {
		t.Errorf("veth or lease released before the AC and the membership: %v", r.calls)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
		t.Fatal("record dropped")
	}

	// While vinberod is down the sweep keeps the L2 record too.
	delete(r.links, host) // the pod's namespace went with its veth
	if _, err := p.Add(testArgs("c2", "tenant-a", 100, "")); err == nil {
		t.Fatal("ADD succeeded without vinberod")
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
		t.Fatal("the sweep dropped the L2 record while vinberod is down")
	}

	r.calls, r.down, r.ipamDels = nil, false, nil
	if _, err := p.Add(testArgs("c3", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("the sweep left the L2 record")
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return o.ContainerID == "c1" }) {
		t.Errorf("IPAM DEL owners = %+v, want c1's lease released", r.ipamDels)
	}
	// The watcher removes the vanished veth's circuit by ifindex.
	hl2 := callIndex(r.calls, "rpc hl2-delete "+host)
	member := callIndex(r.calls, "rpc bridge-member-remove tenant-l2 "+host)
	lease := callIndex(r.calls, "ipam-del ")
	if hl2 >= 0 || member < 0 || lease < member || callIndex(r.calls, "veth-del "+host) >= 0 {
		t.Errorf("sweep calls %v, want membership removed before the lease and no circuit or veth delete", r.calls)
	}
}

// A DEL without a record of an L2 network whose derived veth is there
// undoes the L2 wiring: the circuit and the membership, and without
// vinberod it keeps the L2 order.
func TestDelL2WithoutRecord(t *testing.T) {
	shortWait(t, 5*time.Second)
	p, r, _ := newTestPlugin(t, "10.200.1.5/24")
	args := testArgsL2("c1", "")
	host, _ := vethNames("c1", "net1")
	r.links = map[string]bool{host: true}
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	if callIndex(r.calls, "rpc hl2-delete "+host) < 0 || callIndex(r.calls, "rpc bridge-member-remove tenant-l2 "+host) < 0 {
		t.Errorf("calls %v, want the L2 teardown", r.calls)
	}
	r.links = map[string]bool{host: true}
	r.calls, r.down = nil, true
	start := time.Now()
	if err := p.Del(args); err == nil {
		t.Error("an L2 DEL without vinberod took the L3 path and succeeded")
	}
	if took := time.Since(start); took > time.Second || callIndex(r.calls, "veth-del") >= 0 {
		t.Errorf("L2 DEL without vinberod took %v, calls %v; want no wait and the veth kept", took, r.calls)
	}
}

// An L2 ADD in an outage bounds its wiring as an L3 ADD does. (Its
// teardown is not bounded, so only the wiring's RPC hangs here.)
func TestAddL2InAnOutageIsBounded(t *testing.T) {
	shortWait(t, 200*time.Millisecond)
	old := outageProbe
	outageProbe = 50 * time.Millisecond
	t.Cleanup(func() { outageProbe = old })
	p, r, dir := newTestPlugin(t, "10.200.1.5/24")
	now := time.Now()
	(&Store{Dir: dir}).writeOutage(now.Add(-time.Minute), now.Add(-100*time.Millisecond))
	r.hangFor, r.hangOnly = 2*time.Second, map[string]bool{"bd-verify": true}
	start := time.Now()
	if _, err := p.Add(testArgsL2("c1", "")); err == nil {
		t.Fatal("L2 ADD succeeded against a hung vinberod")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("L2 ADD took %v, want its wiring cut at outageProbe", took)
	}
}

// A veth that could not be deleted keeps its address, with vinberod (L3
// and L2) and without it: the pod may still use the address, and the
// record stays for a retry.
func TestFailedVethDeletionKeepsTheAddress(t *testing.T) {
	shortWait(t, 100*time.Millisecond)
	for _, tc := range []struct {
		name string
		args func(id string) *skel.CmdArgs
		ip   string
		down bool
	}{
		{"L3", func(id string) *skel.CmdArgs { return testArgs(id, "tenant-a", 100, "") }, "10.100.1.5/24", false},
		{"L3 without vinberod", func(id string) *skel.CmdArgs { return testArgs(id, "tenant-a", 100, "") }, "10.100.1.5/24", true},
		{"L2", func(id string) *skel.CmdArgs { return testArgsL2(id, "") }, "10.200.1.5/24", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, tc.ip)
			args := tc.args("c1")
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			r.calls, r.ipamDels, r.down, r.fail = nil, nil, tc.down, "veth-del"
			if err := p.Del(args); err == nil {
				t.Fatal("DEL hid the failed veth deletion")
			}
			if len(r.ipamDels) != 0 {
				t.Errorf("address released although the veth is still there: %v", r.calls)
			}
			if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); !ok {
				t.Error("record dropped")
			}
			r.fail, r.down = "", false
			if err := p.Del(args); err != nil {
				t.Fatalf("retried DEL: %v", err)
			}
			if len(r.ipamDels) != 1 {
				t.Errorf("retried DEL released %d addresses, want 1", len(r.ipamDels))
			}
		})
	}
}
