package cni

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// A record file that holds another attachment's record is not trusted: DEL
// undoes its own attachment from the derived names and leaves the other
// attachment's veth, lease and record alone.
func TestDelIgnoresRecordOfAnotherAttachment(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("b", "tenant-b", 101, "")); err != nil {
		t.Fatal(err)
	}
	s := &Store{Dir: dir}
	data, err := os.ReadFile(s.path("b", "net1"))
	if err != nil {
		t.Fatal(err)
	}
	writeRecordFile(t, dir, "a", string(data))
	hb, _ := vethNames("b", "net1")
	r.calls, r.ipamDels = nil, nil
	_ = captureStderr(t, func() { err = p.Del(testArgs("a", "tenant-a", 100, "")) })
	if err != nil {
		t.Fatalf("DEL: %v", err)
	}
	if !r.links[hb] || slices.ContainsFunc(r.calls, func(c string) bool { return strings.Contains(c, hb) }) {
		t.Errorf("DEL of a touched b's veth %s:\n%s", hb, strings.Join(r.calls, "\n"))
	}
	if len(r.ipamDels) != 1 || r.ipamDels[0].ContainerID != "a" {
		t.Errorf("IPAM DEL owners = %+v, want only a's", r.ipamDels)
	}
	if _, ok, _ := s.Get("b", "net1"); !ok {
		t.Error("DEL of a removed b's record")
	}
	if _, err := os.Stat(s.path("a", "net1")); !os.IsNotExist(err) {
		t.Errorf("the copied record under a's name stayed: %v", err)
	}
}
