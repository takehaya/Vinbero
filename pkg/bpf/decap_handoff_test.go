package bpf

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// The hand-over of a decapsulated packet to tc (src/core/decap_meta.h).
const (
	decapMetaLen    = 32
	decapMetaMarker = 0x564E4448 // "VNDH"
)

// decapHandOver is struct decap_meta: the egress device and next hop the VRF
// lookup chose.
type decapHandOver struct {
	ifindex uint32
	family  uint32
	nexthop net.IP
}

// splitDecapMeta reads the hand-over BPF_PROG_TEST_RUN returns in front of
// the frame (the run's output starts at data_meta) and returns it with the
// frame.
func splitDecapMeta(t *testing.T, out []byte) (decapHandOver, []byte) {
	t.Helper()
	if len(out) < decapMetaLen || binary.NativeEndian.Uint32(out[4:8]) != decapMetaMarker {
		t.Fatalf("no decap hand-over metadata in front of the frame: % x", out[:min(len(out), decapMetaLen)])
	}
	h := decapHandOver{
		ifindex: binary.NativeEndian.Uint32(out[0:4]),
		family:  binary.NativeEndian.Uint32(out[8:12]),
	}
	if h.family == unix.AF_INET6 {
		h.nexthop = net.IP(append([]byte(nil), out[12:28]...))
	} else {
		h.nexthop = net.IP(append([]byte(nil), out[12:16]...))
	}
	return h, out[decapMetaLen:]
}
