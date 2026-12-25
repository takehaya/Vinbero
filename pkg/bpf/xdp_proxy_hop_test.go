package bpf

import (
	"net"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// End.B6.Insert, End.B6.Encaps, End.AD and End.AM advance the segment list,
// so they check and spend the outer Hop Limit as End does (RFC 8986 S05-S11);
// the End.AS and End.AD return paths encapsulate the packet the service hands
// back, so it spends one hop of its own lifetime there, as at a headend.

// b6HopPacket is an SRv6 packet to sid with one segment left, carrying IPv4.
func b6HopPacket(t *testing.T, sid net.IP, hopLimit uint8) []byte {
	t.Helper()
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), sid,
		[]net.IP{net.ParseIP("2001:db8:b6::1"), sid}, 1, net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	must(t, "build", err)
	setPktHopLimit(t, pkt, hopLimit)
	return pkt
}

// End.B6: the packet that advanced (the inner packet of End.B6.Encaps, the
// packet itself for End.B6.Insert) leaves by a redirect with one hop spent;
// an exhausted hop limit drops it before the segment list moves.
func TestXDPProgEndB6SpendsAHop(t *testing.T) {
	newVrfSelectEnv(t)
	var src [16]byte
	copy(src[:], net.ParseIP("fd00:1:1::1").To16())
	for i, c := range []struct {
		name   string
		action uint8
		mode   uint8
		insert bool
	}{
		{"End.B6.Encaps", actionEndB6Encaps, modeHEncaps, false},
		{"End.B6.Insert", actionEndB6, uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			sid := net.ParseIP("fc00:b6::1")
			h.createSidFunctionB6(sid.String()+"/128", c.action, c.mode, src, hopHeadendSegments(vrfSelSID(400+i)), 1)

			ret, out := h.run(b6HopPacket(t, sid, 64))
			if ret != XDP_REDIRECT {
				t.Fatalf("ret %d, want XDP_REDIRECT", ret)
			}
			off := ethHeaderLen
			if !c.insert {
				off = innerOffset(t, out)
			}
			if got := ipLifetime(out, off); got != 63 {
				t.Errorf("hop limit of the advanced packet = %d, want 63", got)
			}

			delta := statDelta(t, h)
			ret, out = h.run(b6HopPacket(t, sid, 1))
			if ret != XDP_DROP {
				t.Fatalf("hop limit 1: ret %d, want XDP_DROP", ret)
			}
			if got := delta("HOP_LIMIT_DROP"); got != 1 {
				t.Errorf("HOP_LIMIT_DROP +%d, want +1", got)
			}
			if got := outPktDA(t, out); !got.Equal(sid) {
				t.Errorf("DA = %v, want %v (the segment list must not move)", got, sid)
			}
		})
	}
}

// End.AD caches the outer header with the hop it spent, so the return path
// replays a decremented hop limit; End.AM sends the decremented packet to the
// service. Both drop an exhausted hop limit.
func TestXDPProgEndADAndAMSpendAnOuterHop(t *testing.T) {
	dmac := [6]byte{0x02, 0, 0, 0, 0, 0x31}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x32}
	svc := func(inner uint8) *SidAuxService {
		return &SidAuxService{
			IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: inner,
			Flags: SvcAuxFStaticMac, Dmac: dmac, Smac: smac,
		}
	}
	sid := net.ParseIP("fc00:adad::1")
	segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:4::4"), sid}
	build := func(t *testing.T, hopLimit uint8) []byte {
		pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), sid, segments, 2,
			net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
		must(t, "build", err)
		setPktHopLimit(t, pkt, hopLimit)
		return pkt
	}

	t.Run("End.AD", func(t *testing.T) {
		h := newXDPTestHelperWithStats(t)
		h.createSidFunctionEndAD(sid.String()+"/128", svc(SvcInnerIPv4))
		if ret, _ := h.run(build(t, 64)); ret != XDP_REDIRECT {
			t.Fatalf("ret %d, want XDP_REDIRECT", ret)
		}
		var val AdCacheVal
		must(t, "read the cache row", h.objs.AdCacheMap.Lookup(&ServiceIngressKey{Ifindex: 1, VlanId: 7}, &val))
		if val.Hdr[7] != 63 || val.HopLimit != 63 {
			t.Errorf("cached hop limit = %d (row %d), want 63", val.Hdr[7], val.HopLimit)
		}
		delta := statDelta(t, h)
		if ret, _ := h.run(build(t, 1)); ret != XDP_DROP {
			t.Fatalf("hop limit 1: ret %d, want XDP_DROP", ret)
		}
		if got := delta("HOP_LIMIT_DROP"); got != 1 {
			t.Errorf("HOP_LIMIT_DROP +%d, want +1", got)
		}
	})

	t.Run("End.AM", func(t *testing.T) {
		h := newXDPTestHelperWithStats(t)
		entry := &SidFunctionEntry{Action: actionEndAM}
		must(t, "create End.AM", h.mapOps.CreateSidFunction(sid.String()+"/128", entry, NewSidAuxService(svc(SvcInnerIPv6)), OwnerRPC))
		ret, out := h.run(build(t, 64))
		if ret != XDP_REDIRECT {
			t.Fatalf("ret %d, want XDP_REDIRECT", ret)
		}
		if got := pktHopLimit(t, out); got != 63 {
			t.Errorf("hop limit towards the service = %d, want 63", got)
		}
		delta := statDelta(t, h)
		if ret, _ := h.run(build(t, 1)); ret != XDP_DROP {
			t.Fatalf("hop limit 1: ret %d, want XDP_DROP", ret)
		}
		if got := delta("HOP_LIMIT_DROP"); got != 1 {
			t.Errorf("HOP_LIMIT_DROP +%d, want +1", got)
		}
	})
}

// The End.AS return path encapsulates the service's packet with one hop of
// its lifetime spent, and drops one that would expire. The test namespace
// cannot forward, so the verdict is the fail-closed drop and the encapsulated
// packet is read from the output buffer.
func TestXDPProgEndASReturnSpendsAnInnerHop(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00:2::100")
	segments, numSegments, _ := ParseSegments([]string{"fc00:3::3"})
	entry := &ServiceIngressEntry{
		Behavior: SvcRetAS, InnerTypeMask: SvcInnerIPv4 | SvcInnerIPv6,
		Encap: HeadendEntry{Mode: modeHEncaps, NumSegments: numSegments, SrcAddr: srcAddr, Segments: segments},
	}
	for _, c := range []struct {
		name   string
		inner4 bool
	}{{"IPv4", true}, {"IPv6", false}} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			if _, err := h.mapOps.CreateServiceIngress(1, 0, entry); err != nil {
				t.Fatalf("create service ingress: %v", err)
			}
			build := func() []byte {
				if c.inner4 {
					pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.9").To4(), net.ParseIP("172.0.2.1").To4())
					must(t, "build", err)
					return pkt
				}
				return buildPlainIPv6To(t, "2001:db8:a5::1")
			}

			_, out := h.runOnIfindex(build(), 1)
			if out[ethHeaderLen-2] != 0x86 || out[ethHeaderLen-1] != 0xdd {
				t.Fatalf("not encapsulated: ethertype % x", out[ethHeaderLen-2:ethHeaderLen])
			}
			off := innerOffset(t, out)
			if got := ipLifetime(out, off); got != 63 {
				t.Errorf("inner lifetime = %d, want 63", got)
			}
			if c.inner4 && ipv4HeaderSum(out[off:off+ipv4HeaderLen]) != 0xffff {
				t.Errorf("IPv4 header checksum does not verify after the TTL change")
			}

			pkt := build()
			setIPLifetime(pkt, ethHeaderLen, 1)
			delta := statDelta(t, h)
			ret, out := h.runOnIfindex(pkt, 1)
			if ret != XDP_DROP {
				t.Fatalf("lifetime 1: ret %d, want XDP_DROP", ret)
			}
			if got := delta("HOP_LIMIT_DROP"); got != 1 {
				t.Errorf("HOP_LIMIT_DROP +%d, want +1", got)
			}
			if out[ethHeaderLen-2] == 0x86 && out[ethHeaderLen-1] == 0xdd && c.inner4 {
				t.Errorf("an expiring packet was encapsulated")
			}
		})
	}
}

// The End.AD return path replays the cached outer header in front of the
// service's packet with one hop of the packet's lifetime spent.
func TestXDPProgEndADReturnSpendsAnInnerHop(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: [6]byte{0x02, 0, 0, 0, 0, 0x41}, Smac: [6]byte{0x02, 0, 0, 0, 0, 0x42},
	}
	sid := net.ParseIP("fc00:adad::1")
	h.createSidFunctionEndAD(sid.String()+"/128", svc)
	if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4}); err != nil {
		t.Fatalf("create service ingress: %v", err)
	}
	fwd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), sid,
		[]net.IP{net.ParseIP("fc00:3::3"), sid}, 1, net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	must(t, "build", err)
	if ret, _ := h.run(fwd); ret != XDP_REDIRECT {
		t.Fatalf("forward: ret %d, want XDP_REDIRECT", ret)
	}

	back, err := buildVlanTaggedIPv4Packet(7, net.ParseIP("172.0.2.1").To4(), net.ParseIP("10.0.0.1").To4())
	must(t, "build return packet", err)
	_, out := h.runOnIfindex(back, 1)
	off := innerOffset(t, out)
	if got := ipLifetime(out, off); got != 63 {
		t.Errorf("inner TTL = %d, want 63", got)
	}
	if ipv4HeaderSum(out[off:off+ipv4HeaderLen]) != 0xffff {
		t.Errorf("IPv4 header checksum does not verify after the TTL change")
	}

	setIPLifetime(back, 18, 1)
	delta := statDelta(t, h)
	if ret, _ := h.runOnIfindex(back, 1); ret != XDP_DROP {
		t.Fatalf("TTL 1: ret %d, want XDP_DROP", ret)
	}
	if got := delta("HOP_LIMIT_DROP"); got != 1 {
		t.Errorf("HOP_LIMIT_DROP +%d, want +1", got)
	}
}
