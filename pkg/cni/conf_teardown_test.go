package cni

import (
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
	// A field it reads, of the wrong type, still fails it.
	if _, err := ParseTeardownConf([]byte(`{"name":"n","dataDir":7,"ipam":{"type":"host-local"}}`)); err == nil {
		t.Error("ParseTeardownConf accepted a numeric dataDir")
	}
}
