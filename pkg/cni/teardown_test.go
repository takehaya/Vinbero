package cni

import (
	"os"
	"slices"
	"strings"
	"testing"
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
