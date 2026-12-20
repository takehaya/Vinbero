package cni

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
readlink /proc/$$/fd/3 > lockfile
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
	if got, _ := os.ReadFile(filepath.Join(dir, "lockfile")); strings.TrimSpace(string(got)) != s.lockPath("c1", "net1") {
		t.Errorf("the IPAM plugin holds %q, want the attachment lock", got)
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
