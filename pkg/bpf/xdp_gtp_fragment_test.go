package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// setIPv4Fragment sets the flags and fragment offset (in 8-byte units) of
// the IPv4 header at l3 and recomputes its checksum.
func setIPv4Fragment(pkt []byte, l3 int, df, mf bool, offset uint16) {
	v := offset & 0x1FFF
	if df {
		v |= 0x4000
	}
	if mf {
		v |= 0x2000
	}
	binary.BigEndian.PutUint16(pkt[l3+6:], v)
	binary.BigEndian.PutUint16(pkt[l3+10:], 0)
	ihl := int(pkt[l3]&0x0F) * 4
	var sum uint32
	for i := 0; i < ihl; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[l3+i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(pkt[l3+10:], ^uint16(sum))
}

// H.M.GTP4.D leaves an IPv4 fragment to the kernel as it is: the first
// fragment holds only part of the inner packet, and a later one starts
// with bytes of the inner packet, which the UE chooses. Here they look like
// UDP to port 2152 and a G-PDU, as a UE can make them, so a parse would
// convert the fragment under a TEID of the UE's choosing. Both headend
// variants share the check; a packet that is not fragmented, DF set or not,
// is still converted.
func TestXDPProgHMGtp4DFragmentsGoToTheKernel(t *testing.T) {
	h := newXDPTestHelper(t)
	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, err := ParseSegments([]string{"fc00:2::100", "fc00:3::200"})
	if err != nil {
		t.Fatal(err)
	}
	h.createHeadendEntryGTP("192.0.2.0/24", srcAddr, segments, numSegments, 7)

	for _, c := range []struct {
		name    string
		df      bool
		mf      bool
		offset  uint16
		convert bool
	}{
		{"not fragmented", false, false, 0, true},
		{"not fragmented, DF", true, false, 0, true},
		{"first fragment", false, true, 0, false},
		{"middle fragment", false, true, 185, false},
		{"last fragment", false, false, 185, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt, err := buildGTPUv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(),
				0x12345678, 9, net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatal(err)
			}
			setIPv4Fragment(pkt, ethHeaderLen, c.df, c.mf, c.offset)
			in := append([]byte(nil), pkt...)
			ret, out := h.run(pkt)
			if c.convert {
				if et := etherTypeOf(out); et != 0x86DD {
					t.Fatalf("EtherType = %#04x, want 0x86dd (converted to SRv6), action %d", et, ret)
				}
				return
			}
			if ret != XDP_PASS {
				t.Fatalf("got %d, want XDP_PASS", ret)
			}
			if !bytes.Equal(out, in) {
				t.Errorf("the fragment was changed:\n got % x\nwant % x", out, in)
			}
		})
	}
}
