package bpf

import (
	"bytes"
	"net"
	"testing"
)

// End.AD checks the SRH's Next Header against the payload type it serves
// before it writes the return cache (src/endpoint/srv6_endpoint_proxy.h,
// svc_inner_nexthdr_ok). A packet the decapsulation then drops must leave
// the cache as it was: otherwise the return path holds its header, and the
// service's packets, which do not match its Next Header, are dropped until
// a good forward packet seeds the row again.
func TestXDPProgEndADMismatchedPayloadLeavesTheCache(t *testing.T) {
	sid := net.ParseIP("fc00:adad::1")
	for _, c := range []struct {
		name  string
		inner uint8
	}{
		{"IPv4 SID", SvcInnerIPv4},
		{"IPv6 SID", SvcInnerIPv6},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			h.createSidFunctionEndAD(sid.String()+"/128", &SidAuxService{
				IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: c.inner,
				Flags: SvcAuxFStaticMac, Dmac: [6]byte{0x02, 0, 0, 0, 0, 0x51}, Smac: [6]byte{0x02, 0, 0, 0, 0, 0x52},
			})
			build := func(next string) []byte {
				segs := []net.IP{net.ParseIP(next), sid}
				var pkt []byte
				var err error
				if c.inner == SvcInnerIPv4 {
					pkt, err = buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), sid, segs, 1,
						net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
				} else {
					pkt, err = buildEncapsulatedPacket(net.ParseIP("fc00::1"), sid, segs, 1,
						net.ParseIP("2001:db8:41::1"), net.ParseIP("2001:db8:42::1"), innerTypeIPv6)
				}
				must(t, "build", err)
				return pkt
			}
			if ret, _ := h.run(build("fc00:3::3")); ret != XDP_REDIRECT {
				t.Fatalf("seed: ret %d, want XDP_REDIRECT", ret)
			}
			key := ServiceIngressKey{Ifindex: 1, VlanId: 7}
			var seeded AdCacheVal
			must(t, "read the cache row", h.objs.AdCacheMap.Lookup(&key, &seeded))

			// Another chain, and ICMPv6 straight behind the SRH.
			bad := build("fc00:9::9")
			bad[ethHeaderLen+ipv6HeaderLen] = 58
			delta := statDelta(t, h)
			if ret, _ := h.run(bad); ret != XDP_DROP {
				t.Fatalf("Next Header 58: ret %d, want XDP_DROP", ret)
			}
			if got := delta("SERVICE_PROXY_DROP"); got != 1 {
				t.Errorf("SERVICE_PROXY_DROP +%d, want +1", got)
			}
			var after AdCacheVal
			must(t, "read the cache row", h.objs.AdCacheMap.Lookup(&key, &after))
			if after.HdrLen != seeded.HdrLen || !bytes.Equal(after.Hdr[:], seeded.Hdr[:]) {
				t.Errorf("the dropped packet rewrote the cache:\n got % x\nwant % x",
					after.Hdr[:after.HdrLen], seeded.Hdr[:seeded.HdrLen])
			}
		})
	}
}

// The End.AD return path replays the cached header only over a payload of
// the type its SRH's Next Header names (src/dispatch/service_return.c,
// svc_ad_payload_matches). The front door checks only the EtherType, so an
// IPv6 packet behind EtherType 0x0800 on an IPv4 circuit is dropped instead
// of leaving under Next Header 4.
func TestXDPProgEndADReturnRefusesAMismatchedPayload(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	sid := net.ParseIP("fc00:adad::1")
	h.createSidFunctionEndAD(sid.String()+"/128", &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: [6]byte{0x02, 0, 0, 0, 0, 0x61}, Smac: [6]byte{0x02, 0, 0, 0, 0, 0x62},
	})
	_, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4})
	must(t, "create service ingress", err)
	fwd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), sid,
		[]net.IP{net.ParseIP("fc00:3::3"), sid}, 1, net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	must(t, "build", err)
	if ret, _ := h.run(fwd); ret != XDP_REDIRECT {
		t.Fatalf("forward: ret %d, want XDP_REDIRECT", ret)
	}

	back, err := buildVlanTaggedIPv6Packet(7, net.ParseIP("2001:db8:42::1"), net.ParseIP("2001:db8:41::1"))
	must(t, "build return packet", err)
	back[16], back[17] = 0x08, 0x00 // an IPv6 packet behind EtherType 0x0800
	want := append([]byte(nil), back...)
	delta := statDelta(t, h)
	ret, out := h.runOnIfindex(back, 1)
	if ret != XDP_DROP {
		t.Fatalf("ret %d, want XDP_DROP", ret)
	}
	if got := delta("SERVICE_PROXY_DROP"); got != 1 {
		t.Errorf("SERVICE_PROXY_DROP +%d, want +1", got)
	}
	if !bytes.Equal(out[:len(want)], want) {
		t.Errorf("the cached header was replayed:\n got % x\nwant % x", out[:len(want)], want)
	}
}
