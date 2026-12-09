package gobgp

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The locator length is LocatorBlockLen + LocatorNodeLen in bits. It is
// usable in (0,128]; zero (no locator) and anything past a 128-bit SID
// collapse to 0 rather than producing an out-of-range prefix length.
func TestSRv6SIDLocatorLen(t *testing.T) {
	tests := []struct {
		name  string
		block uint8
		node  uint8
		want  uint8
	}{
		{"no structure", 0, 0, 0},
		{"one bit", 1, 0, 1},
		{"block and node", 32, 16, 48},
		{"full block", 128, 0, 128},
		{"two halves", 64, 64, 128},
		{"one past 128", 128, 1, 0},
		{"129 alone", 129, 0, 0},
		{"sum past 128", 100, 29, 0},
		{"sum past a byte", 200, 100, 0},
		{"both fields max", 255, 255, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := srv6SIDLocatorLen(bgp.SIDStructure{LocatorBlockLen: tc.block, LocatorNodeLen: tc.node})
			if got != tc.want {
				t.Fatalf("srv6SIDLocatorLen(block=%d,node=%d) = %d, want %d", tc.block, tc.node, got, tc.want)
			}
		})
	}
}
