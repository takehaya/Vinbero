package prober

import (
	"net/netip"
	"strings"
	"testing"
)

// The probe body is always 16 bytes, so the odd-length case of the
// checksum has no public path; it is pinned here directly. RFC 1071 pads
// the final odd octet on the right with zero, and the pseudo-header
// carries the unpadded length, so the expected values are computed by
// hand from {fd00::1, fd00::2, length, next header 58}.
func TestICMPv6ChecksumOddLength(t *testing.T) {
	src := netip.MustParseAddr("fd00::1")
	dst := netip.MustParseAddr("fd00::2")
	cases := []struct {
		name string
		msg  []byte
		want uint16
	}{
		{"one octet", []byte{0x01}, 0x04c0},
		{"three octets", []byte{0x01, 0x02, 0x03}, 0x01bc},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := icmpv6Checksum(src, dst, tc.msg); got != tc.want {
				t.Fatalf("checksum = %#04x, want %#04x", got, tc.want)
			}
		})
	}
}

// Shutdown relies on close() making send and recv return before any
// syscall: a descriptor closed under an in-flight syscall could be reused
// by another thread. The zero-value wire below owns no sockets, so reaching
// a syscall here would be a defect rather than just an error.
func TestRawWire_ClosedRefusesWork(t *testing.T) {
	w := &rawWire{}
	w.close()
	err := w.send(target(0, "fd00::2"), 1, 1, 1)
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("send on a closed wire = %v, want the closed-wire refusal", err)
	}
	if _, _, _, _, ok := w.recv(); ok {
		t.Fatal("recv on a closed wire reported a packet")
	}
}
