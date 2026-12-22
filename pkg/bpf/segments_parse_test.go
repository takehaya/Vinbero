package bpf

import (
	"strings"
	"testing"
)

// An empty element of a segment list ("fc00::1," or "") is refused instead
// of becoming the zero address.
func TestParseSegmentsRefusesEmptyElement(t *testing.T) {
	for _, segs := range [][]string{{""}, {"fc00::1", ""}, {"", "fc00::1"}} {
		if _, _, err := ParseSegments(segs); err == nil || !strings.Contains(err.Error(), "empty") {
			t.Errorf("ParseSegments(%q) = %v, want an empty-segment error", segs, err)
		}
	}
	// A stored record writes the zero address as "::"; it still reads.
	if _, n, err := ParseSegments([]string{"::", "fc00::1"}); err != nil || n != 2 {
		t.Errorf("ParseSegments(::, fc00::1) = %d, %v", n, err)
	}
}
