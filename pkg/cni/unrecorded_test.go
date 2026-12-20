package cni

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/containernetworking/cni/pkg/skel"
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
	if _, err := k.HasPorts("lo"); !errors.Is(err, netlink.ErrDumpInterrupted) {
		t.Errorf("HasPorts with every dump interrupted = %v", err)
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

// What a failed DEL recorded is only its command's word: the DEL or ADD that
// follows with a corrected configuration releases the address with that
// one, without waiting for vinberod to undo what was never wired.
func TestCorrectedCommandReplacesADerivedRecord(t *testing.T) {
	for _, cmd := range []string{"DEL", "ADD"} {
		t.Run(cmd, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.200.1.5/24")
			s := &Store{Dir: dir}
			wrong := testArgsL2("c1", "")
			wrong.StdinData = bytes.ReplaceAll(wrong.StdinData, []byte("host-local"), []byte("host-loacl"))
			r.fail = "ipam-del host-loacl"
			if err := p.Del(wrong); err == nil {
				t.Fatal("DEL with a missing IPAM plugin succeeded")
			}
			if a, ok, _ := s.Get("c1", "net1"); !ok || !a.Derived {
				t.Fatalf("record after the failed DEL = %+v, %v", a, ok)
			}
			args := testArgsL2("c1", "")
			if cmd == "ADD" {
				if _, err := p.Add(args); err != nil {
					t.Fatal(err)
				}
				if a, ok, _ := s.Get("c1", "net1"); !ok || a.Derived {
					t.Errorf("record after the ADD = %+v, %v", a, ok)
				}
			} else {
				r.down = true
				_ = captureStderr(t, func() {
					if err := p.Del(args); err != nil {
						t.Fatal(err)
					}
				})
				if _, ok, _ := s.Get("c1", "net1"); ok {
					t.Error("record stayed")
				}
			}
			if !slices.Equal(r.ipamDelConfs, []string{string(args.StdinData)}) {
				t.Errorf("IPAM DEL read %v, want the corrected configuration", r.ipamDelConfs)
			}
		})
	}
}

// A record that reached the directory but, as far as Put can tell, not the
// disk fails the ADD, which takes the record, and a lease it has, back.
func TestAddUndoesARecordItCouldNotSync(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := (&Store{Dir: dir}).LockAttachment("c1", "net1"); err != nil { // makes the lock files
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_ = captureStderr(t, func() {
		if _, err := p.Add(testArgs("c2", "tenant-a", 100, "")); err == nil {
			t.Error("ADD succeeded without its record on the disk")
		}
	})
	if _, ok, err := (&Store{Dir: dir}).Get("c2", "net1"); ok || err != nil {
		t.Errorf("record of the failed ADD stayed: %v, %v", ok, err)
	}
	if len(r.calls) != 0 {
		t.Errorf("ADD went on without its first record: %v", r.calls)
	}

	// The same for the second record, once there is a lease.
	_ = os.Chmod(dir, 0o700)
	p.IPAM = probeIPAM{fakeIPAM{r: r, ip: "10.100.1.5/24"}, func() { _ = os.Chmod(dir, 0o300) }}
	_ = captureStderr(t, func() {
		if _, err := p.Add(testArgs("c3", "tenant-a", 100, "")); err == nil {
			t.Error("ADD succeeded without its second record on the disk")
		}
	})
	if _, ok, err := (&Store{Dir: dir}).Get("c3", "net1"); ok || err != nil {
		t.Errorf("record of the failed ADD stayed: %v, %v", ok, err)
	}
	if len(r.ipamDels) != 1 || r.ipamDels[0].ContainerID != "c3" {
		t.Errorf("IPAM DEL owners = %+v, want c3's", r.ipamDels)
	}
}

func TestHasHostLink(t *testing.T) {
	k := kernelNetops{linkList: func() ([]netlink.Link, error) { return nil, netlink.ErrDumpInterrupted }}
	if there, err := k.HasHostLink("lo"); err != nil || !there {
		t.Errorf("HasHostLink(lo) = %v, %v", there, err)
	}
	if there, err := k.HasHostLink("vbnosuchlink"); err != nil || there {
		t.Errorf("HasHostLink of a missing link = %v, %v", there, err)
	}
}

// CHECK does not take what a failed DEL recorded for an attachment.
func TestCheckIgnoresADerivedRecord(t *testing.T) {
	p, r, _ := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	r.fail = "ipam-del"
	if err := p.Del(args); err == nil {
		t.Fatal("DEL with IPAM DEL failing succeeded")
	}
	r.fail, r.calls = "", nil
	if err := p.Check(args); err == nil || !strings.Contains(err.Error(), "no attachment recorded") || len(r.calls) != 0 {
		t.Errorf("CHECK = %v after %v", err, r.calls)
	}
}

// A record whose veth is not the attachment's own is undone as one without
// a record: from the derived name, where the veth may still be.
func TestDelIgnoresARecordWithAnotherVeth(t *testing.T) {
	for _, veth := range []string{"", "vb00000000000"} {
		p, r, dir := newTestPlugin(t, "10.100.1.5/24")
		args := testArgs("c1", "tenant-a", 100, "")
		if _, err := p.Add(args); err != nil {
			t.Fatal(err)
		}
		s := &Store{Dir: dir}
		a, _, _ := s.Get("c1", "net1")
		host := a.HostVeth
		a.HostVeth, a.HostMAC, a.PodMAC = veth, "", ""
		if err := s.Put(a); err != nil {
			t.Fatal(err)
		}
		r.calls = nil
		_ = captureStderr(t, func() {
			if err := p.Del(args); err != nil {
				t.Fatal(err)
			}
		})
		del, release := callIndex(r.calls, "veth-del "+host), callIndex(r.calls, "ipam-del")
		if del < 0 || release < del {
			t.Errorf("record with veth %q: calls %v, want the veth deleted before the lease", veth, r.calls)
		}
	}
}

// A record an older plugin wrote before it created the veth says nothing of
// the node either: its lease goes without vinberod.
func TestDelReleasesAnOlderUnwiredRecord(t *testing.T) {
	for _, args := range []*skel.CmdArgs{testArgs("c1", "tenant-a", 100, ""), testArgsL2("c1", "")} {
		p, r, dir := newTestPlugin(t, "10.100.1.5/24")
		host, _ := vethNames("c1", "net1")
		a := Attachment{ContainerID: "c1", IfName: "net1", VRF: "tenant-a", TableID: 100, HostVeth: host, Address: netip.MustParsePrefix("10.100.1.5/24")}
		if strings.Contains(string(args.StdinData), `"l2"`) {
			a.Mode, a.VRF, a.TableID = ModeL2, "tenant-l2", 0
		}
		s := &Store{Dir: dir}
		if err := s.Put(a); err != nil {
			t.Fatal(err)
		}
		r.down = true
		_ = captureStderr(t, func() {
			if err := p.Del(args); err != nil {
				t.Errorf("DEL of an older record in mode %q: %v", a.Mode, err)
			}
		})
		if _, ok, _ := s.Get("c1", "net1"); ok || len(r.ipamDels) != 1 {
			t.Errorf("mode %q: record left %v, IPAM DELs %v", a.Mode, ok, r.ipamDels)
		}
	}
}
