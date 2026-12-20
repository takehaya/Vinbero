package cni

import (
	"slices"
	"strings"
	"testing"
)

// A field undoing does not read, of the wrong type, does not fail DEL: ADD
// refused that configuration, or it was edited after ADD.
func TestDelWithMistypedFieldItDoesNotRead(t *testing.T) {
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	if _, err := p.Add(testArgs("pod", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	host, _ := vethNames("pod", "net1")
	r.calls = nil
	if err := p.Del(testArgs("pod", "tenant-a", 100, `,"mtu":"40","rts":"x"`)); err != nil {
		t.Fatalf("DEL with a mistyped mtu and rts: %v", err)
	}
	if !strings.Contains(strings.Join(r.calls, "\n"), "veth-del "+host) {
		t.Errorf("DEL did not undo the veth: %v", r.calls)
	}
	if _, ok, _ := (&Store{Dir: dir}).Get("pod", "net1"); ok {
		t.Error("record stayed")
	}
	// Without the directory of the records there is nothing to go by.
	if _, err := ParseTeardownConf([]byte(`{"name":"n","dataDir":7,"ipam":{"type":"host-local"}}`)); err == nil {
		t.Error("ParseTeardownConf accepted a numeric dataDir")
	}
}

// A field undoing reads, of the wrong type, is left out: with a record the
// address still goes back to the IPAM store ADD took it from, for DEL and,
// when the recorded configuration has it, for the sweep.
func TestUndoWithMistypedField(t *testing.T) {
	sweepEvery(t, 0)
	p, r, dir := newTestPlugin(t, "10.100.1.5/24")
	s := &Store{Dir: dir}
	added := testArgs("pod", "tenant-a", 100, "")
	if _, err := p.Add(added); err != nil {
		t.Fatal(err)
	}
	edited := testArgs("pod", "tenant-a", 100, "")
	edited.StdinData = []byte(`{"name":"net-tenant-a","vrf":"tenant-a","tableId":"100","ipam":{"type":"other-ipam"}}`)
	_ = captureStderr(t, func() {
		if err := p.Del(edited); err != nil {
			t.Fatalf("DEL with a string tableId: %v", err)
		}
	})
	if !slices.Equal(r.ipamDelConfs, []string{string(added.StdinData)}) || !slices.Contains(r.calls, "ipam-del host-local") {
		t.Errorf("IPAM DEL read %v, want ADD's configuration", r.ipamDelConfs)
	}

	if _, err := p.Add(testArgs("gone", "tenant-a", 100, "")); err != nil {
		t.Fatal(err)
	}
	a, _, _ := s.Get("gone", "net1")
	a.Conf = []byte(`{"name":"net-tenant-a","tableId":"100","ipam":{"type":"host-local"}}`)
	if err := s.Put(a); err != nil {
		t.Fatal(err)
	}
	delete(r.links, a.HostVeth)
	_ = captureStderr(t, func() { _ = p.Del(testArgs("none", "tenant-a", 100, "")) })
	if _, ok, _ := s.Get("gone", "net1"); ok {
		t.Error("the sweep left a record whose configuration has a string tableId")
	}
}
