package cni

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	current "github.com/containernetworking/cni/pkg/types/100"
)

// installIPAM puts a shell script into a CNI_PATH of its own as the
// host-local plugin and returns the directory.
func installIPAM(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "host-local"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CNI_PATH", dir)
	return dir
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	for range 500 {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
}

// TestIPAMHelperProcess is the plugin process TestKilledPluginKillsItsIPAM
// kills: it takes the attachment lock and runs IPAM ADD.
func TestIPAMHelperProcess(t *testing.T) {
	dir := os.Getenv("VINBERO_CNI_TEST_STORE")
	if dir == "" {
		t.Skip("run by TestKilledPluginKillsItsIPAM")
	}
	lock, err := (&Store{Dir: dir}).LockAttachment("c1", "net1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = execIPAM{}.Add(withHeldLock(context.Background(), lock), "host-local", []byte(`{}`))
}

// When the runtime kills the plugin during IPAM ADD, the IPAM plugin goes
// with it: once the attachment lock is free again, no lease is written any
// more.
func TestKilledPluginKillsItsIPAM(t *testing.T) {
	dir := installIPAM(t, `cd "${0%/*}"
readlink /proc/$$/fd/3 /proc/$$/fd/4 > lockfile
: > started
while [ ! -e go ]; do read -r _ < /proc/uptime; done
: > lease
`)
	store := t.TempDir()
	helper := exec.Command(os.Args[0], "-test.run=^TestIPAMHelperProcess$")
	helper.Env = append(os.Environ(), "VINBERO_CNI_TEST_STORE="+store)
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	waitForFile(t, filepath.Join(dir, "started"))
	if err := helper.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = helper.Wait()

	s := &Store{Dir: store}
	want := s.lockPath("c1", "net1") + "\n" + filepath.Join(store, compatLockFile) + "\n"
	if got, _ := os.ReadFile(filepath.Join(dir, "lockfile")); string(got) != want {
		t.Errorf("the IPAM plugin holds %q, want the attachment lock and the one under it", got)
	}
	locked := make(chan error, 1)
	go func() {
		l, err := s.LockAttachment("c1", "net1")
		if err == nil {
			s.releaseAttachment(l, "c1", "net1")
		}
		locked <- err
	}()
	select {
	case err := <-locked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the IPAM plugin of a killed plugin runs on")
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(dir, "lease")); err == nil {
		t.Error("the IPAM plugin wrote its lease after the plugin was killed")
	}
}

// A hung IPAM ADD ends at its deadline. It may have written a lease, so the
// record stays and the DEL that follows releases it.
func TestHungIPAMAddEndsAndKeepsTheRecord(t *testing.T) {
	old := ipamTimeout
	ipamTimeout = 100 * time.Millisecond
	t.Cleanup(func() { ipamTimeout = old })
	dir := installIPAM(t, `cd "${0%/*}"
[ "$CNI_COMMAND" = ADD ] && exec sleep 30
echo "$CNI_COMMAND $CNI_CONTAINERID" >> log
`)
	p, _, storeDir := newTestPlugin(t, "")
	p.IPAM = execIPAM{}
	args := testArgs("c1", "tenant-a", 100, "")
	start := time.Now()
	_, err := p.Add(args)
	if !errors.Is(err, errIPAMKilled) || daemonUnreachable(err) {
		t.Errorf("ADD with a hung IPAM plugin = %v, want %v", err, errIPAMKilled)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("ADD took %v", took)
	}
	if _, ok, _ := (&Store{Dir: storeDir}).Get("c1", "net1"); !ok {
		t.Fatal("no record left to release the lease with")
	}
	ipamTimeout = old
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "log")); string(got) != "DEL c1\n" {
		t.Errorf("IPAM calls after the DEL = %q, want one DEL", got)
	}
}

// The error an IPAM plugin prints reaches the caller, as does its result.
func TestIPAMExecResultAndErrors(t *testing.T) {
	for _, tc := range []struct{ name, script, wantErr string }{
		{"cni error", `echo '{"code":11,"msg":"range is full"}'; exit 1`, "range is full"},
		{"stderr", `echo boom >&2; exit 2`, "boom"},
		{"garbage", `echo boom; exit 2`, "error parsing its diagnostic message"},
		{"silent", `exit 3`, "exit status 3"},
		{"success", `echo '{"cniVersion":"1.0.0","ips":[{"address":"10.1.0.5/24"}]}'`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installIPAM(t, tc.script)
			res, err := execIPAM{}.Add(context.Background(), "host-local", []byte(`{"cniVersion":"1.0.0"}`))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errors.Is(err, errIPAMKilled) {
					t.Errorf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(res.IPs) != 1 || fmt.Sprint(res.IPs[0].Address.IP) != "10.1.0.5" {
				t.Errorf("result = %+v, %v", res, err)
			}
		})
	}
}

// An IPAM plugin that fails may have written its lease, and one whose result
// does not decode has: ADD runs IPAM DEL, and keeps its record when that
// leaves a doubt.
func TestFailedIPAMAddReleasesTheLease(t *testing.T) {
	const (
		fail  = `{"code":7,"msg":"bad range"}`
		retry = `{"code":11,"msg":"try again"}`
	)
	for _, tc := range []struct {
		name, add, del string
		dels           int
		record         bool
	}{
		{"result does not decode", `echo '{"cniVersion":"1.0.0","ips":['`, ``, 1, false},
		{"result does not decode, DEL fails", `echo '{"cniVersion":"1.0.0","ips":['`, `echo '` + fail + `'; exit 1`, 1, true},
		{"error after the lease", `echo '` + fail + `'; exit 1`, ``, 1, false},
		{"error from both", `echo '` + fail + `'; exit 1`, `echo '` + fail + `'; exit 1`, 1, false},
		{"error, then DEL to be retried", `echo '` + retry + `'; exit 1`, `echo '` + retry + `'; exit 1`, 1, true},
		{"error, then DEL killed", `echo '` + fail + `'; exit 1`, `kill -9 $$`, 1, true},
		{"killed", `kill -9 $$`, ``, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := installIPAM(t, `cd "${0%/*}"
if [ "$CNI_COMMAND" = ADD ]; then
`+tc.add+`
else
echo DEL >> log
`+tc.del+`
fi
`)
			p, _, storeDir := newTestPlugin(t, "")
			p.IPAM = execIPAM{}
			_ = captureStderr(t, func() {
				if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err == nil {
					t.Error("ADD succeeded")
				}
			})
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			if got := strings.Count(string(log), "DEL"); got != tc.dels {
				t.Errorf("%d IPAM DELs, want %d", got, tc.dels)
			}
			if _, ok, _ := (&Store{Dir: storeDir}).Get("c1", "net1"); ok != tc.record {
				t.Errorf("record kept = %v, want %v", ok, tc.record)
			}
		})
	}
	t.Run("not installed", func(t *testing.T) {
		t.Setenv("CNI_PATH", t.TempDir())
		p, _, storeDir := newTestPlugin(t, "")
		p.IPAM = execIPAM{}
		if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); !errors.Is(err, errIPAMNotRun) {
			t.Errorf("ADD = %v, want %v", err, errIPAMNotRun)
		}
		if _, ok, _ := (&Store{Dir: storeDir}).Get("c1", "net1"); ok {
			t.Error("a plugin that is not there left a record")
		}
	})
}

// lockIPAM reports the calls whose context does not carry the lock of the
// attachment they are for, for the IPAM plugin to inherit.
type lockIPAM struct {
	fakeIPAM
	t *testing.T
}

func (f lockIPAM) held(ctx context.Context, call, containerID string) {
	if !slices.ContainsFunc(heldLocks(ctx), func(l *os.File) bool {
		return strings.HasPrefix(filepath.Base(l.Name()), containerID)
	}) {
		f.t.Errorf("IPAM %s runs without the lock of %s", call, containerID)
	}
}

func (f lockIPAM) Add(ctx context.Context, typ string, conf []byte) (*current.Result, error) {
	f.held(ctx, "ADD", "c")
	return f.fakeIPAM.Add(ctx, typ, conf)
}

func (f lockIPAM) Del(ctx context.Context, typ string, conf []byte, o Owner) error {
	f.held(ctx, "DEL", o.ContainerID)
	return f.fakeIPAM.Del(ctx, typ, conf, o)
}

func (f lockIPAM) Check(ctx context.Context, typ string, conf []byte) error {
	f.held(ctx, "CHECK", "c")
	return f.fakeIPAM.Check(ctx, typ, conf)
}

// Every command, and the sweep, passes its attachment lock on to the IPAM
// plugin.
func TestIPAMRunsUnderTheAttachmentLock(t *testing.T) {
	sweepEvery(t, 0)
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	p.IPAM = lockIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}, t}
	gone := testArgs("c0", "tenant-a", 100, "")
	if _, err := p.Add(gone); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c0", "net1")
	delete(r.links, host)
	for _, args := range []*skel.CmdArgs{testArgs("c1", "tenant-a", 100, ""), testArgsL2("c2", "")} {
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
		if err := p.Check(args); err != nil {
			t.Fatal(err)
		}
		if err := p.Del(args); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return o.ContainerID == "c0" }) {
		t.Error("the sweep did not run")
	}
}
