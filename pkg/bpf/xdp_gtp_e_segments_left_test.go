package bpf

import (
	"encoding/binary"
	"net"
	"testing"
)

// End.M.GTP6.E takes the form RFC 9433 §6.5 gives it, as the penultimate
// SID: Segments Left 1 with the gNB in SRH[0], which then is the GTP-U
// destination, not the SID's aux address. Segments Left 0 keeps the aux
// address, Vinbero's own form. Any other Segments Left, or an SRH without
// this SID behind SRH[0], is dropped (S02-S03).
func TestXDPProgEndMGtp6ESegmentsLeft(t *testing.T) {
	auxDst := net.ParseIP("2001:db8::2")
	gnb := net.ParseIP("2001:db8:9::9")
	for _, c := range []struct {
		name     string
		before   []string // SRH[0].. before the SID, the last segment first
		sl       uint8
		lastOne  bool // set Last Entry to 0, so the SRH holds no SRH[1]
		wantDrop bool
		wantDst  net.IP
	}{
		{"Segments Left 0, the gNB from aux", nil, 0, false, false, auxDst},
		{"Segments Left 1, the gNB from SRH[0]", []string{gnb.String()}, 1, false, false, gnb},
		{"Segments Left 1 without SRH[1]", []string{gnb.String()}, 1, true, true, nil},
		{"Segments Left 2", []string{gnb.String(), "fc00:5::5"}, 2, false, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			src, _ := ParseIPv6("2001:db8::1")
			var dst [16]byte
			copy(dst[:], auxDst.To16())
			h.createSidFunctionGTP6E("fc00:2::/64", 8, src, dst)
			da := net.ParseIP("fc00:2::").To16()
			da[8] = 9 << 2
			binary.BigEndian.PutUint32(da[9:], gtpETEID)

			var segs []net.IP
			for _, s := range c.before {
				segs = append(segs, net.ParseIP(s))
			}
			segs = append(segs, da)
			pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), da, segs, c.sl,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			must(t, "build", err)
			if c.lastOne {
				pkt[ethHeaderLen+ipv6HeaderLen+4] = 0
			}
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if c.wantDrop {
				if ret != XDP_DROP {
					t.Fatalf("got %d, want XDP_DROP", ret)
				}
				if got := delta("SRH_INVALID_DROP"); got != 1 {
					t.Errorf("SRH_INVALID_DROP +%d, want +1", got)
				}
				return
			}
			if ret == XDP_DROP {
				t.Fatalf("dropped")
			}
			if et := etherTypeOf(out); et != 0x86DD || out[ethHeaderLen+6] != 17 {
				t.Fatalf("EtherType %#04x, Next Header %d: want GTP-U over IPv6", et, out[ethHeaderLen+6])
			}
			if got := net.IP(out[ethHeaderLen+24 : ethHeaderLen+40]); !got.Equal(c.wantDst) {
				t.Errorf("outer destination %v, want %v", got, c.wantDst)
			}
			if teid := binary.BigEndian.Uint32(out[ethHeaderLen+40+8+4:]); teid != gtpETEID {
				t.Errorf("TEID %#x, want %#x", teid, gtpETEID)
			}
		})
	}
}

// End.M.GTP4.E is the last SID (RFC 9433 §6.6 S02-S03): a packet with
// Segments Left 1 is dropped, not passed to the kernel.
func TestXDPProgEndMGtp4ESegmentsLeftDrops(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP4E("fc00:1::/56", [4]byte{10, 0, 0, 1}, 7)
	da := net.ParseIP("fc00:1::").To16()
	copy(da[7:11], net.ParseIP("192.0.2.9").To4())
	da[11] = 9 << 2
	binary.BigEndian.PutUint32(da[12:], gtpETEID)
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), da, []net.IP{net.ParseIP("fc00:5::5"), da}, 1,
		net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
	must(t, "build", err)
	delta := statDelta(t, h)
	if ret, _ := h.run(pkt); ret != XDP_DROP {
		t.Fatalf("got %d, want XDP_DROP", ret)
	}
	if got := delta("SRH_INVALID_DROP"); got != 1 {
		t.Errorf("SRH_INVALID_DROP +%d, want +1", got)
	}
}
