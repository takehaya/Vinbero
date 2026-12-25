package bpf

import (
	"testing"
	"unsafe"
)

// The Go view of an End.X-family adjacency's egress ifindex sits where the
// data plane reads it (SID_AUX_ADJ_OIF_OFF), and the usid builders, which
// write raw bytes, leave it alone.
func TestSidAuxAdjacencyOifOffset(t *testing.T) {
	if off := unsafe.Offsetof(SidAuxEntry{}.Nexthop.Oif); off != SidAuxAdjOifOffset {
		t.Fatalf("Nexthop.Oif at offset %d, want %d", off, SidAuxAdjOifOffset)
	}
	var nh, tgt [IPv6AddrLen]uint8
	for i := range tgt {
		nh[i], tgt[i] = 0xaa, 0xbb
	}
	aux := SidAuxSetAdjacencyOif(NewSidAuxUsidWithCSID(nh, 4, 2), 7)
	NewSidAuxUsidTarget(aux, tgt, 16)
	if got := SidAuxAdjacencyOif(aux); got != 7 {
		t.Errorf("oif %d after the target block, want 7", got)
	}
	if got, _, _ := SidAuxUsidData(aux); got != nh {
		t.Errorf("nexthop %x, want %x", got, nh)
	}
}
