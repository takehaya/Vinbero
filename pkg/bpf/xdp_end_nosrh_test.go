package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// The no-SRH dispatcher hands a tunnel payload (IPv4 or IPv6 behind the
// outer IPv6 header, no SRH) to whatever behavior the SID has. End, End.AN,
// End.T, End.B6 and the other Pattern A targets used to parse the inner
// header as an SRH. End, End.AN and End.T now decapsulate for the USD
// flavor; every other packet goes to the kernel, here always, as the test's
// namespace has no route the kernel would forward it by
// (TestXDPProgEndNoSRHTunnelNotDecapsulated).
func TestXDPProgEndNoSRH(t *testing.T) {
	outerSrc := net.ParseIP("fd00:1::1")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")
	in6s, in6d := net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")

	build := func(t *testing.T, sid string, inner innerPacketType) []byte {
		t.Helper()
		s, d := in4s, in4d
		if inner == innerTypeIPv6 {
			s, d = in6s, in6d
		}
		pkt, err := buildEncapsulatedPacketNoSRH(outerSrc, net.ParseIP(sid), s, d, inner)
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	expectUntouchedPass := func(t *testing.T, h *xdpTestHelper, pkt []byte) {
		t.Helper()
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS, got %d", ret)
		}
		if !bytes.Equal(out[:len(pkt)], pkt) {
			t.Fatalf("the packet was modified: DA %v", outPktDA(t, out))
		}
	}

	t.Run("End USD decapsulates an IPv4 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:e::1/128", actionEnd, flavorUSD)
		ret, out := h.run(build(t, "fc00:e::1", innerTypeIPv4))
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_PASS or XDP_REDIRECT (lookup on the ingress device), got %d", ret)
		}
		verifyDecapsulated(t, out, in4s, in4d, true)
	})

	t.Run("End USD decapsulates an IPv6 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:e::1/128", actionEnd, flavorUSD)
		ret, out := h.run(build(t, "fc00:e::1", innerTypeIPv6))
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_PASS or XDP_REDIRECT (lookup on the ingress device), got %d", ret)
		}
		verifyDecapsulated(t, out, in6s, in6d, false)
	})

	t.Run("End.AN USD decapsulates an IPv4 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithFlavor("fc00:e::a/128", uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN), flavorUSD)
		ret, out := h.run(build(t, "fc00:e::a", innerTypeIPv4))
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_PASS or XDP_REDIRECT (lookup on the ingress device), got %d", ret)
		}
		verifyDecapsulated(t, out, in4s, in4d, true)
	})

	t.Run("End without USD passes an IPv4 payload to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction("fc00:e::1/128", actionEnd)
		// The inner 45 00 00 xx was read as an SRH with Segments Left xx.
		expectUntouchedPass(t, h, build(t, "fc00:e::1", innerTypeIPv4))
	})

	t.Run("End without USD does not take a segment from an IPv6 payload", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunction("fc00:e::1/128", actionEnd)
		pkt := build(t, "fc00:e::1", innerTypeIPv6)
		// Inner IPv6 header 60 00 00 04 03 00 ..: read as an SRH, that is
		// Segments Left 4 and Last Entry 3, which took bytes 56-71 of the
		// inner packet as the next segment.
		inner := ethHeaderLen + ipv6HeaderLen
		pkt[inner+3] = 0x04
		pkt[inner+4] = 0x03
		expectUntouchedPass(t, h, pkt)
	})

	t.Run("End.T without USD passes to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionWithVRF("fc00:e::7/128", actionEndT, 0)
		expectUntouchedPass(t, h, build(t, "fc00:e::7", innerTypeIPv4))
	})

	t.Run("End.B6.Encaps passes to the kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		src, _ := ParseIPv6("fc00::1")
		segs, n, _ := ParseSegments([]string{"fc00:9::1"})
		h.createSidFunctionB6("fc00:e::b6/128", actionEndB6Encaps, modeHEncaps, src, segs, n)
		// An IPv4 payload: read as an SRH, 45 00 00 xx is Segments Left xx.
		expectUntouchedPass(t, h, build(t, "fc00:e::b6", innerTypeIPv4))
	})
}

// A REPLACE-CSID SID whose PSP removed the SRH re-dispatches the bare packet
// to the local SID its new DA names. A classic End SID there must treat the
// ICMPv6 behind the IPv6 header as the upper-layer header it is.
func TestXDPProgEndReplacePSPThenClassicEnd(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)
	h.createSidFunction(replDA(0x33334444, 0).String()+"/128", actionEnd)

	segs := []net.IP{mkContainer32(0x33334444, 0, 0, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 1), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Make the ICMPv6 header, read as an SRH, claim Segments Left 1 and
	// Last Entry 0, which the old End followed to a segment of payload.
	icmp := ethHeaderLen + ipv6HeaderLen + srhBaseLen + len(segs)*ipv6AddrLen
	pkt[icmp+3] = 0x01
	pkt[icmp+4] = 0x00
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("expected XDP_PASS (End without an SRH delivers locally), got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x33334444, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
	if nh := out[ethHeaderLen+6]; nh != 58 {
		t.Errorf("next header = %d, want 58 (ICMPv6 after the pop)", nh)
	}
}

// nestRoutingHeader returns a packet to the REPLACE-CSID SID 0x11112222
// whose SRH names nextDA as the last segment, with the Routing header rh
// (its Next Header ICMPv6) between that SRH and the ICMPv6 message: what a
// PSP pop exposes.
func nestRoutingHeader(t *testing.T, next uint32, rh []byte) []byte {
	t.Helper()
	segs := []net.IP{mkContainer32(next, 0, 0, 0)}
	outer, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 1), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	srh := ethHeaderLen + ipv6HeaderLen
	end := srh + srhBaseLen + len(segs)*ipv6AddrLen
	pkt := append([]byte{}, outer[:end]...)
	pkt = append(pkt, rh...)
	pkt = append(pkt, outer[end:]...)
	pkt[srh] = 43 // the SRH is followed by rh
	plen := binary.BigEndian.Uint16(pkt[ethHeaderLen+4:])
	binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], plen+uint16(len(rh)))
	return pkt
}

// End.B6.Insert can put a second SRH in front of the one a packet carries.
// When a REPLACE-CSID PSP later pops the outer SRH, the packet it
// re-dispatches to the next local SID still has an SRH, and that SID must
// process it as one. A Routing header of another type is not an SRH.
func TestXDPProgEndReplacePSPExposesRoutingHeader(t *testing.T) {
	const next = 0x33334444
	last := net.ParseIP("fd00:1:200::9")
	nextDA := replDA(next, 0)
	setup := func(t *testing.T) *xdpTestHelper {
		h := newXDPTestHelper(t)
		h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)
		return h
	}
	t.Run("SRH", func(t *testing.T) {
		h := setup(t)
		h.createSidFunction(nextDA.String()+"/128", actionEnd)
		// [last, nextDA], Segments Left 1.
		rh := append([]byte{58, 4, 4, 1, 1, 0, 0, 0}, last.To16()...)
		rh = append(rh, nextDA.To16()...)
		ret, out := h.run(nestRoutingHeader(t, next, rh))
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS (no route to the last segment on lo), got %d", ret)
		}
		if got := outPktDA(t, out); !got.Equal(last) {
			t.Fatalf("DA = %v, want %v (End advanced the inner SRH)", got, last)
		}
		if nh := out[ethHeaderLen+6]; nh != 43 {
			t.Fatalf("next header = %d, want 43 (the inner SRH)", nh)
		}
		if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
			t.Errorf("inner SRH segments left = %d, want 0", sl)
		}
	})
	t.Run("type 2 Routing header to another REPLACE SID", func(t *testing.T) {
		h := setup(t)
		h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, 0, [16]byte{}, 4)
		// RFC 6275: one home address. Read as an SRH it names a segment.
		rh := append([]byte{58, 2, 2, 1, 0, 0, 0, 0}, net.ParseIP("2001:db8::5555:6666").To16()...)
		ret, out := h.run(nestRoutingHeader(t, next, rh))
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS, got %d", ret)
		}
		if got := outPktDA(t, out); !got.Equal(nextDA) {
			t.Fatalf("DA = %v, want %v (no segment taken from a type 2 header)", got, nextDA)
		}
	})
}

// An SRH whose Last Entry declares more segments than Hdr Ext Len holds is
// dropped: the missing segments would be read from the payload.
func TestXDPProgEndRefusesSegmentsPastSRH(t *testing.T) {
	src, sid, inPayload := net.ParseIP("fd00:1:1::1"), net.ParseIP("fc00:e::1"), net.ParseIP("fd00:1:200::9")
	one, two := []net.IP{inPayload}, []net.IP{inPayload, sid}
	for _, c := range []struct {
		name   string
		segs   []net.IP
		hdrlen uint8
		want   uint32
	}{
		{"list inside the SRH", one, 2, XDP_PASS},
		{"next segment past the SRH", one, 0, XDP_DROP},
		{"next segment inside, the last one past the SRH", two, 2, XDP_DROP},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunction(sid.String()+"/128", actionEnd)
			pkt, err := buildSRv6Packet(src, sid, c.segs, 1)
			if err != nil {
				t.Fatal(err)
			}
			pkt[ethHeaderLen+ipv6HeaderLen+1] = c.hdrlen
			if ret, _ := h.run(pkt); ret != c.want {
				t.Fatalf("ret = %d, want %d", ret, c.want)
			}
		})
	}
}

// A plugin SID that hands a packet without an SRH to the built-in End.T
// with the USD flavor decapsulates into the VRF of its grant, never into
// the VRF its raw aux bytes name nor the ingress context; without a grant
// the packet drops.
func TestXDPProgPluginEndTNoSRHUSD(t *testing.T) {
	const pluginSlot = uint32(32) // an endpoint plugin slot (>= ENDPOINT_PLUGIN_BASE)
	h := newXDPTestHelper(t)
	e := newVrfSelectEnv(t)
	if err := h.objs.SidEndpointProgs.Update(pluginSlot, h.objs.TailcallEndpointEndT, ebpf.UpdateAny); err != nil {
		t.Fatalf("load End.T into the plugin slot: %v", err)
	}
	t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(pluginSlot) })
	install := func(t *testing.T, n int, grant uint32) net.IP {
		t.Helper()
		sid := vrfSelSID(n)
		entry := &SidFunctionEntry{Action: uint8(pluginSlot), Flavor: flavorUSD}
		if err := h.mapOps.CreateSidFunction(sid.String()+"/128", entry, NewSidAuxL3Vrf(e.vrfB), OwnerRPC); err != nil {
			t.Fatalf("create plugin SID: %v", err)
		}
		if grant != 0 {
			h.grantPluginEndtVrf(uint32(entry.AuxIndex), grant)
		}
		return sid
	}
	t.Run("granted VRF A", func(t *testing.T) {
		for i, inner4 := range []bool{true, false} {
			pkt, innerSrc, innerDst := decapPacket(t, install(t, 1+i, e.vrfA), inner4, true)
			ret, out := h.run(pkt)
			if got := e.table(ret, out); got != "VRF A" {
				t.Errorf("inner IPv4 %v: ret %d, next hop from %s, want XDP_REDIRECT to the VRF A next hop", inner4, ret, got)
			}
			verifyDecapsulated(t, out, innerSrc, innerDst, inner4)
		}
	})
	t.Run("no grant", func(t *testing.T) {
		pkt, _, _ := decapPacket(t, install(t, 3, 0), true, true)
		if ret, _ := h.run(pkt); ret != XDP_DROP {
			t.Errorf("ret %d, want XDP_DROP", ret)
		}
	})
}

// A tunnel payload without an SRH or with a spent SRH that an End, End.X, End.T or End.B6
// family SID, End.M.GTP6.D or End.M.GTP6.D.Di does not decapsulate (no USD,
// or an Ethernet frame) goes to the kernel only when the kernel would not
// forward it: as it arrived, it would go back towards the route covering the
// SID. Any other upper-layer header still goes to the kernel.
func TestXDPProgEndNoSRHTunnelNotDecapsulated(t *testing.T) {
	port := slotEmptyEnv(t) // routes fd00:5e:5e::/48, owns fd00:5e::1
	h := newXDPTestHelperWithStats(t)
	tunnel := func(dst string, nh byte) []byte {
		pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("2001:db8:1::1"), net.ParseIP(dst),
			net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), innerTypeIPv4)
		must(t, "build "+dst, err)
		pkt[ethHeaderLen+6] = nh
		return pkt
	}
	icmp := func(dst string) []byte {
		pkt, err := buildUsidIPv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP(dst), 64)
		must(t, "build "+dst, err)
		return pkt
	}
	var adj [16]byte
	copy(adj[:], net.ParseIP("fd00:5e::2").To16())
	b6Src, _ := ParseIPv6(bindingSrc)
	b6Segs, b6N, _ := ParseSegments([]string{bindingFirst})
	b6Classic := func(action, mode uint8) func(string) {
		return func(s string) { h.createSidFunctionB6(s, action, mode, b6Src, b6Segs, b6N) }
	}
	hInsert := uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT)
	uB6 := func(kind uint8) func(string) {
		return func(s string) { installBinding(t, h, s, B6CSID{kind, 4, 2}, modeHEncaps, 1) }
	}
	gtp6dSrc, _ := ParseIPv6("fd00:200::1")
	gtp6dSegs, gtp6dN, _ := ParseSegments([]string{"fd00:d1::100"})
	gtp6d := func(s string) {
		aux := NewSidAuxGtp6dPolicy(8, gtp6dSrc, gtp6dSegs, gtp6dN)
		must(t, "create "+s, h.mapOps.CreateSidFunction(s, &SidFunctionEntry{Action: actionEndMGTP6D}, aux, OwnerRPC))
	}
	gtp6dUnbound := func(s string) {
		must(t, "create "+s, h.mapOps.CreateSidFunction(s, &SidFunctionEntry{Action: actionEndMGTP6D}, NewSidAuxGtp6d(8), OwnerRPC))
	}
	const ipip, ipv6, ethernet = 4, 41, 143
	check := func(name string, pkt []byte, want uint32) {
		t.Helper()
		delta := statDelta(t, h)
		ret, out := h.runOnIfindex(pkt, port)
		var drops uint64
		if want == XDP_DROP {
			drops = 1
		}
		if ret != want || delta("DECAP_PROTO_DROP") != drops || delta("DROP") != drops {
			t.Errorf("%s: action %d, DECAP_PROTO_DROP +%d, DROP +%d, want %d, +%d, +%d",
				name, ret, delta("DECAP_PROTO_DROP"), delta("DROP"), want, drops, drops)
		}
		if !bytes.Equal(out, pkt) {
			t.Errorf("%s: the packet was modified", name)
		}
	}
	for _, c := range []struct {
		name   string
		sid    string
		create func(sid string)
		pkt    []byte
		want   uint32
	}{
		{"End, routed", "fd00:5e:5e::7/128",
			func(s string) { h.createSidFunction(s, actionEnd) }, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End, the kernel's own address", "fd00:5e::1/128",
			func(s string) { h.createSidFunction(s, actionEnd) }, tunnel("fd00:5e::1", ipip), XDP_PASS},
		{"End, no route", "fd00:7f::7/128",
			func(s string) { h.createSidFunction(s, actionEnd) }, tunnel("fd00:7f::7", ipip), XDP_PASS},
		{"End USD, Ethernet", "fd00:5e:5e::7/128",
			func(s string) { h.createSidFunctionWithFlavor(s, actionEnd, flavorUSD) }, tunnel("fd00:5e:5e::7", ethernet), XDP_DROP},
		{"End.T", "fd00:5e:5e::7/128",
			func(s string) { h.createSidFunctionWithVRF(s, actionEndT, 0) }, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End.X", "fd00:5e:5e::7/128",
			func(s string) { h.createSidFunctionWithNexthop(s, actionEndX, adj) }, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"uN", "fd00:5e:5e::/48",
			func(s string) { h.createSidFunctionUsid(s, actionEndUn, 0, [16]byte{}, usidBlockLenBytes) }, tunnel("fd00:5e:5e::", ipip), XDP_DROP},
		{"uN, ICMPv6", "fd00:5e:5e::/48",
			func(s string) { h.createSidFunctionUsid(s, actionEndUn, 0, [16]byte{}, usidBlockLenBytes) }, icmp("fd00:5e:5e::"), XDP_PASS},
		{"uT", "fd00:5e:5e::/48",
			func(s string) { h.createSidFunctionUsidVrf(s, 0, 0, usidBlockLenBytes) }, tunnel("fd00:5e:5e::", ipip), XDP_DROP},
		{"uA", "fd00:5e:5e::/48",
			func(s string) { h.createSidFunctionUsid(s, actionEndUa, 0, adj, usidBlockLenBytes) }, tunnel("fd00:5e:5e::", ipip), XDP_DROP},
		{"End(REPLACE)", "fd00:5e:5e:1:2::/80",
			func(s string) { h.createSidFunctionReplace(s, actionEndReplace, 0, [16]byte{}, 4) }, tunnel("fd00:5e:5e:1:2::", ipip), XDP_DROP},
		{"End.X(REPLACE)", "fd00:5e:5e:1:2::/80",
			func(s string) { h.createSidFunctionReplace(s, actionEndXReplace, 0, adj, 4) }, tunnel("fd00:5e:5e:1:2::", ipip), XDP_DROP},
		{"End.B6", "fd00:5e:5e::7/128",
			b6Classic(actionEndB6, hInsert), tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End.B6.Encaps", "fd00:5e:5e::7/128",
			b6Classic(actionEndB6Encaps, modeHEncaps), tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End.B6.Encaps, the kernel's own address", "fd00:5e::1/128",
			b6Classic(actionEndB6Encaps, modeHEncaps), tunnel("fd00:5e::1", ipip), XDP_PASS},
		{"uB6 NEXT, Argument 0", "fd00:5e:5e:b::/64", uB6(B6Next), tunnel("fd00:5e:5e:b::", ipip), XDP_DROP},
		{"uB6 NEXT, Argument 0, ICMPv6", "fd00:5e:5e:b::/64", uB6(B6Next), icmp("fd00:5e:5e:b::"), XDP_PASS},
		{"uB6 REPLACE", "fd00:5e:5e:b::/64", uB6(B6Replace), tunnel("fd00:5e:5e:b::", ethernet), XDP_DROP},
		{"uB6 REPLACE, ICMPv6", "fd00:5e:5e:b::/64", uB6(B6Replace), icmp("fd00:5e:5e:b::"), XDP_PASS},
		{"End.M.GTP6.D", "fd00:5e:5e::7/128", gtp6d, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End.M.GTP6.D, IPv6", "fd00:5e:5e::7/128", gtp6d, tunnel("fd00:5e:5e::7", ipv6), XDP_DROP},
		{"End.M.GTP6.D, Ethernet", "fd00:5e:5e::7/128", gtp6d, tunnel("fd00:5e:5e::7", ethernet), XDP_DROP},
		{"End.M.GTP6.D, no policy", "fd00:5e:5e::7/128", gtp6dUnbound, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
		{"End.M.GTP6.D, ICMPv6", "fd00:5e:5e::7/128", gtp6d, icmp("fd00:5e:5e::7"), XDP_PASS},
		{"End.M.GTP6.D, the kernel's own address", "fd00:5e::1/128", gtp6d, tunnel("fd00:5e::1", ipip), XDP_PASS},
		{"End.M.GTP6.D.Di", "fd00:5e:5e::7/128",
			func(s string) {
				must(t, "create "+s, h.mapOps.CreateSidFunction(s, &SidFunctionEntry{Action: actionEndMGTP6DDI}, nil, OwnerRPC))
			}, tunnel("fd00:5e:5e::7", ipip), XDP_DROP},
	} {
		// Not a subtest: the namespace belongs to this goroutine's thread.
		c.create(c.sid)
		check(c.name, c.pkt, c.want)

		// With the last segment consumed, an IP tunnel at a non-USD
		// SID has the same verdict for all three tunnel protocols.
		dst := net.IP(c.pkt[ethHeaderLen+24 : ethHeaderLen+ipv6HeaderLen])
		src := net.ParseIP("2001:db8:1::1")
		switch c.pkt[ethHeaderLen+6] {
		case ipip:
			v4, _, _ := decapPacket(t, dst, true, false)
			v6, _, _ := decapPacket(t, dst, false, false)
			check(c.name+" SL=0 IPv4", v4, c.want)
			check(c.name+" SL=0 IPv6", v6, c.want)
			fallthrough
		case ethernet:
			frame, err := buildL2EncapsulatedPacket(src, dst, []net.IP{dst}, 0, 100,
				net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), true)
			must(t, "build inner Ethernet", err)
			check(c.name+" SL=0 Ethernet", frame, c.want)
		case 58:
			echo, err := buildSRv6Packet(src, dst, []net.IP{dst}, 0)
			must(t, "build ICMPv6", err)
			check(c.name+" SL=0 ICMPv6", echo, c.want)
		}
		must(t, "delete "+c.sid, h.mapOps.DeleteSidFunction(c.sid, OwnerRPC))
	}

	// Valid GTP-U without an SRH to the same bound End.M.GTP6.D SID is still translated.
	gtp6d("fd00:5e:5e::7/128")
	defer func() { _ = h.mapOps.DeleteSidFunction("fd00:5e:5e::7/128", OwnerRPC) }()
	gtpPkt, err := buildGTPUv6Packet(net.ParseIP("2001:db8:1::1"), net.ParseIP("fd00:5e:5e::7"), 0x12345678, 9,
		net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
	must(t, "build GTP-U", err)
	gtpIn := append([]byte(nil), gtpPkt...)
	before := readStatPackets(t, h)["DECAP_PROTO_DROP"]
	ret, out := h.runOnIfindex(gtpPkt, port)
	verifyGTPHeadendOutput(t, ret, gtpIn, out, 1)
	if got := readStatPackets(t, h)["DECAP_PROTO_DROP"]; got != before {
		t.Errorf("valid GTP-U: DECAP_PROTO_DROP = %d, want %d", got, before)
	}
}
