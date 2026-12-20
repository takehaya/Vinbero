package cni

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
)

// HostLinks dumps the links again while the kernel interrupts the dump, as
// it does when links come and go meanwhile.
func TestHostLinksRetriesInterruptedDump(t *testing.T) {
	calls := 0
	k := kernelNetops{linkList: func() ([]netlink.Link, error) {
		calls++
		if calls < 3 {
			return nil, netlink.ErrDumpInterrupted
		}
		return []netlink.Link{&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "vbx"}}}, nil
	}}
	links, err := k.HostLinks()
	if _, ok := links["vbx"]; err != nil || !ok || calls != 3 {
		t.Errorf("HostLinks = %v, %v after %d dumps", links, err, calls)
	}
	k.linkList = func() ([]netlink.Link, error) { return nil, netlink.ErrDumpInterrupted }
	if _, err := k.HostLinks(); !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("HostLinks with every dump interrupted = %v", err)
	}
}

// A DEL without a usable record that fails (an L2 one whose veth is there
// while vinberod is down) records the derived attachment, so the sweep
// releases the lease once the veth is gone and vinberod is back, also when
// the runtime never retries the DEL. A record that did not decode is
// replaced by it.
func TestFailedUnrecordedDelLeavesRecordForSweep(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		name := "none"
		if corrupt {
			name = "corrupt"
		}
		t.Run(name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.200.1.5/24")
			args := testArgsL2("gone", "")
			args.Args = "K8S_POD_NAME=gone"
			if _, err := p.Add(args); err != nil {
				t.Fatal(err)
			}
			s := &Store{Dir: dir}
			if corrupt {
				writeRecordFile(t, dir, "gone", "")
			} else if err := s.Delete("gone", "net1"); err != nil {
				t.Fatal(err)
			}
			r.down = true
			_ = captureStderr(t, func() {
				if err := p.Del(args); err == nil {
					t.Fatal("L2 DEL with its veth and without vinberod succeeded")
				}
			})
			a, ok, err := s.Get("gone", "net1")
			if err != nil || !ok || string(a.Conf) != string(args.StdinData) || a.CNIArgs != args.Args {
				t.Fatalf("record after the failed DEL = %+v, %v, %v", a, ok, err)
			}
			host, _ := vethNames("gone", "net1")
			delete(r.links, host)
			r.down, r.ipamDels = false, nil
			sweepEvery(t, 0)
			if _, err := p.Add(testArgs("other", "tenant-a", 100, "")); err != nil {
				t.Fatal(err)
			}
			if len(r.ipamDels) == 0 || r.ipamDels[0].ContainerID != "gone" {
				t.Errorf("IPAM DEL owners after the sweep = %+v, want the gone pod's", r.ipamDels)
			}
		})
	}
}

// An L3 DEL without a record or a veth records the outage when vinberod
// does not answer and ends it when it does, as an L3 teardown does.
func TestUnrecordedDelKeepsOutageMarker(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("unrecorded", "tenant-a", 100, "")
	marker := filepath.Join(dir, unreachableMarker)
	r.down = true
	_ = captureStderr(t, func() {
		if err := p.Del(args); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("no outage marker after vinberod did not answer: %v", err)
	}
	r.down = false
	if err := p.Del(args); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("outage marker left after vinberod answered: %v", err)
	}
}
