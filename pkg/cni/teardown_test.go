package cni

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
)

// writeRecordFile replaces the record of {containerID, net1} with data, as a
// crash during a write can leave it.
func writeRecordFile(t *testing.T, dir, containerID string, data string) string {
	t.Helper()
	path := (&Store{Dir: dir}).path(containerID, "net1")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A record a crash left empty does not block the pod's DEL: DEL undoes the
// attachment as one without a record, with the derived veth name and the
// network configuration on stdin, and removes the file.
func TestDelUndoesCorruptRecord(t *testing.T) {
	for _, mode := range []struct {
		name string
		args func() []byte
	}{
		{"l3", func() []byte { return testArgs("c1", "tenant-a", 100, "").StdinData }},
		{"l2", func() []byte { return testArgsL2("c1", "").StdinData }},
	} {
		t.Run(mode.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.100.1.5/24")
			args := testArgs("c1", "tenant-a", 100, "")
			args.StdinData = mode.args()
			host, _ := vethNames("c1", "net1")
			r.links = map[string]bool{host: true}
			path := writeRecordFile(t, dir, "c1", "")
			var err error
			out := captureStderr(t, func() { err = p.Del(args) })
			if err != nil {
				t.Fatalf("Del with an empty record: %v", err)
			}
			if !slices.Contains(r.calls, "veth-del "+host) || !slices.Contains(r.calls, "ipam-del host-local") {
				t.Errorf("Del did not undo the veth and the lease:\n%s", strings.Join(r.calls, "\n"))
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("the empty record is still there: %v", err)
			}
			if !strings.Contains(out, path) {
				t.Errorf("Del did not warn about %s; stderr:\n%s", path, out)
			}
		})
	}
}

// An ADD that finds a record it cannot decode undoes the derived attachment
// first, as for an ADD without DEL, and then wires the pod.
func TestAddReplacesCorruptRecord(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	args := testArgs("c1", "tenant-a", 100, "")
	host, _ := vethNames("c1", "net1")
	r.links = map[string]bool{host: true}
	writeRecordFile(t, dir, "c1", `{"containerId":"c1","ifN`)
	var err error
	_ = captureStderr(t, func() { _, err = p.Add(args) })
	if err != nil {
		t.Fatalf("Add over a corrupt record: %v", err)
	}
	del, add := slices.Index(r.calls, "veth-del "+host), slices.Index(r.calls, "ipam-add host-local")
	if del < 0 || add < 0 || del > add {
		t.Errorf("Add did not undo the old veth before IPAM ADD:\n%s", strings.Join(r.calls, "\n"))
	}
	a, ok, err := (&Store{Dir: dir}).Get("c1", "net1")
	if err != nil || !ok || a.HostVeth != host {
		t.Errorf("record after Add = %+v, %v, %v", a, ok, err)
	}
}

// DEL checks only what undoing reads. A network configuration ADD refused
// (an mtu below the minimum) does not fail the DEL that follows, and one
// that became invalid after ADD (here an mtu and a reserved table) still
// lets DEL undo the pod's attachment from its record.
func TestDelWithConfigurationADDWouldRefuse(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	refused := testArgs("c0", "tenant-a", 100, `,"mtu":40`)
	if _, err := p.Add(refused); err == nil {
		t.Fatal("ADD accepted mtu 40")
	}
	if err := p.Del(refused); err != nil {
		t.Errorf("DEL after a refused ADD: %v", err)
	}

	if _, err := p.Add(testArgs("c1", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("c1", "net1")
	r.calls = nil
	invalid := testArgs("c1", "tenant-a", 254, `,"mtu":40,"deviceMode":"bogus"`)
	if err := p.Del(invalid); err != nil {
		t.Fatalf("DEL with a configuration that became invalid after ADD: %v", err)
	}
	for _, call := range []string{"route-del " + host + " table=100 10.100.1.5", "veth-del " + host, "ipam-del host-local"} {
		if !slices.Contains(r.calls, call) {
			t.Errorf("DEL did not run %q:\n%s", call, strings.Join(r.calls, "\n"))
		}
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("c1", "net1"); ok {
		t.Error("record stayed")
	}

	// Without the IPAM plugin's name nothing can release the address: DEL
	// fails before it undoes anything.
	r.calls = nil
	noIPAM := testArgs("c2", "tenant-a", 100, "")
	noIPAM.StdinData = []byte(strings.Replace(string(noIPAM.StdinData), `"ipam":{"type":"host-local"}`, `"ipam":{}`, 1))
	if err := p.Del(noIPAM); err == nil || !strings.Contains(err.Error(), "ipam.type") {
		t.Errorf("DEL without ipam.type = %v, want an error naming it", err)
	}
	if len(r.calls) != 0 {
		t.Errorf("DEL without ipam.type undid %v", r.calls)
	}
}

// The sweep undoes a gone pod whose recorded configuration the current
// plugin would refuse in an ADD.
func TestSweepUndoesRecordInvalidNow(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("gone", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: dir}
	a, _, _ := s.Get("gone", "net1")
	a.Conf = testArgs("gone", "tenant-a", 100, `,"mtu":40`).StdinData
	if err := s.Put(a); err != nil {
		t.Fatal(err)
	}
	goneVeth, _ := vethNames("gone", "net1")
	delete(r.links, goneVeth)
	r.ipamDels = nil
	if _, err := p.Add(testArgs("new", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Get("gone", "net1"); ok {
		t.Error("the sweep left the record of the gone pod")
	}
	if !slices.ContainsFunc(r.ipamDels, func(o Owner) bool { return o.ContainerID == "gone" }) {
		t.Errorf("IPAM DEL owners = %+v, want the gone pod's", r.ipamDels)
	}
}

// DEL, and an ADD that finds a previous attachment, release the address
// with the network configuration and CNI_ARGS ADD recorded: the lease is in
// the pool and store ADD's ipam section named, whatever the runtime passes
// now.
func TestUndoReleasesWithRecordedIPAM(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	added := testArgs("c1", "tenant-a", 100, "")
	added.StdinData = []byte(strings.Replace(string(added.StdinData), `"ipam":{"type":"host-local"}`, `"ipam":{"type":"host-local","ranges":[[{"subnet":"10.100.1.0/24"}]]}`, 1))
	added.Args = "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-a"
	if _, err := p.Add(added); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"DEL", "ADD"} {
		t.Run(cmd, func(t *testing.T) {
			changed := testArgs("c1", "tenant-a", 100, "")
			changed.StdinData = []byte(strings.Replace(string(changed.StdinData), `"ipam":{"type":"host-local"}`, `"ipam":{"type":"whereabouts","range":"10.200.0.0/16"}`, 1))
			changed.Args = "K8S_POD_NAMESPACE=ns1;K8S_POD_NAME=pod-a;IgnoreUnknown=1"
			r.calls, r.ipamDels, r.ipamDelConfs = nil, nil, nil
			var err error
			if cmd == "DEL" {
				err = p.Del(changed)
			} else {
				p.IPAM = fakeIPAM{r: r, ip: "10.200.1.5/16"}
				_, err = p.Add(changed)
			}
			if err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
			if len(r.ipamDelConfs) != 1 || r.ipamDelConfs[0] != string(added.StdinData) || r.ipamDels[0].Args != added.Args {
				t.Errorf("IPAM DEL read %q with CNI_ARGS %+v, want ADD's %q with %q", r.ipamDelConfs, r.ipamDels, added.StdinData, added.Args)
			}
			if !slices.Contains(r.calls, "ipam-del host-local") {
				t.Errorf("IPAM DEL did not run the recorded plugin:\n%s", strings.Join(r.calls, "\n"))
			}
			if cmd == "DEL" {
				if _, err := p.Add(added); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	// The recorded IPAM plugin releases the address even when the
	// configuration DEL gets names none. (The record is the one the last
	// subtest left; -run may have selected only one of them.)
	rec, _, _ := (&Store{Dir: dir}).Get("c1", "net1")
	recConf, _ := ParseTeardownConf(rec.Conf)
	noIPAM := testArgs("c1", "tenant-a", 100, "")
	noIPAM.StdinData = []byte(strings.Replace(string(noIPAM.StdinData), `"ipam":{"type":"host-local"}`, `"ipam":{}`, 1))
	r.calls = nil
	if err := p.Del(noIPAM); err != nil {
		t.Fatalf("DEL without ipam.type of a recorded attachment: %v", err)
	}
	if !slices.Contains(r.calls, "ipam-del "+recConf.IPAM.Type) {
		t.Errorf("DEL did not release with the recorded plugin:\n%s", strings.Join(r.calls, "\n"))
	}
}

// A DEL with neither a record nor the derived veth (an ADD killed after
// IPAM ADD and before its record, or one that undid itself) has nothing
// on the node to undo but the lease. It releases it, asks vinberod once,
// and succeeds without waiting, whether vinberod answers or not, in both
// modes.
func TestDelWithoutRecordOrVeth(t *testing.T) {
	shortWait(t, 5*time.Second)
	for _, tc := range []struct {
		name string
		args *skel.CmdArgs
		rpcs int
	}{
		{"l3", testArgs("c1", "tenant-a", 100, ""), 2},
		{"l2", testArgsL2("c1", ""), 3}, // detach, remove AC and bridge member, no circuit delete
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, r, dir := newTestPlugin(t, "10.200.1.5/24")
			if err := p.Del(tc.args); err != nil {
				t.Fatalf("DEL with vinberod up: %v", err)
			}
			if !slices.Contains(r.calls, "ipam-del host-local") || countPrefix(r.calls, "rpc ") != tc.rpcs {
				t.Errorf("DEL calls = %v, want IPAM DEL and %d RPCs", r.calls, tc.rpcs)
			}
			r.calls, r.down = nil, true
			start := time.Now()
			if err := p.Del(tc.args); err != nil {
				t.Fatalf("DEL without vinberod: %v", err)
			}
			if took := time.Since(start); took > time.Second {
				t.Errorf("DEL without vinberod took %v; want no wait", took)
			}
			if !slices.Contains(r.calls, "ipam-del host-local") || countPrefix(r.calls, "rpc ") != 1 {
				t.Errorf("DEL calls without vinberod = %v, want IPAM DEL and one RPC", r.calls)
			}
			if entries, _ := os.ReadDir(dir); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasSuffix(e.Name(), ".json") }) {
				t.Errorf("DEL left a record: %v", entries)
			}
			// IPAM DEL failing still fails the DEL: the runtime retries.
			r.down, r.fail = false, "ipam-del"
			if err := p.Del(tc.args); err == nil {
				t.Error("DEL succeeded with IPAM DEL failing")
			}
		})
	}
}

func countPrefix(calls []string, prefix string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}
