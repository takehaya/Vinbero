package bpf

import "testing"

// A policy count beyond MaxSegments in map data lists the segments the
// array holds instead of indexing past it.
func TestFormatSegmentsBoundsTheCount(t *testing.T) {
	var segs [MaxSegments][IPv6AddrLen]uint8
	if got := FormatSegments(segs, 200); len(got) != MaxSegments {
		t.Fatalf("FormatSegments(200) listed %d segments, want %d", len(got), MaxSegments)
	}
}
