package vrf

import (
	"net"
	"testing"
)

func TestResolveIfindexByName(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("InterfaceByName(lo): %v", err)
	}
	idx, ok := ResolveIfindexByName("lo")
	if !ok || idx != uint32(lo.Index) {
		t.Fatalf("ResolveIfindexByName(lo) = (%d, %v), want (%d, true)", idx, ok, lo.Index)
	}
	for _, bad := range []string{"", ".", "..", "../lo", "a/b", "lo\x00", "no-such-if-vinbero0"} {
		if got, ok := ResolveIfindexByName(bad); ok || got != 0 {
			t.Errorf("ResolveIfindexByName(%q) = (%d, %v), want (0, false)", bad, got, ok)
		}
	}
}
