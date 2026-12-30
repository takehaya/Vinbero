package bpf

import (
	"encoding/binary"
	"net"
	"testing"
)

// A decapsulating SID forwards the inner packet, so the inner packet spends
// one hop of its lifetime (TTL, Hop Limit) when it leaves by the XDP redirect
// or the tc hand-over, which do not pass the kernel's forwarding, and not when
// it is handed to the kernel, which spends the hop itself
// (src/core/decap_fib.h, src/core/ip_hop.h). The routes are vrfSelectEnv's.

// innerOffset is the offset of the inner IP header of an encapsulated test
// packet: behind the outer IPv6 header and its SRH, if any.
func innerOffset(t *testing.T, pkt []byte) int {
	t.Helper()
	off := ethHeaderLen + ipv6HeaderLen
	if pkt[ethHeaderLen+6] == 43 {
		off += (int(pkt[off+1]) + 1) * 8
	}
	if len(pkt) < off+ipv4HeaderLen {
		t.Fatalf("packet too short for its inner header: %d", len(pkt))
	}
	return off
}

// ipLifetime returns the TTL or Hop Limit of the IP header at off.
func ipLifetime(pkt []byte, off int) uint8 {
	if pkt[off]>>4 == 4 {
		return pkt[off+8]
	}
	return pkt[off+7]
}

// setIPLifetime sets the TTL (with a recomputed header checksum) or the Hop
// Limit of the IP header at off.
func setIPLifetime(pkt []byte, off int, v uint8) {
	if pkt[off]>>4 != 4 {
		pkt[off+7] = v
		return
	}
	pkt[off+8] = v
	pkt[off+10], pkt[off+11] = 0, 0
	binary.BigEndian.PutUint16(pkt[off+10:], ^ipv4HeaderSum(pkt[off:off+ipv4HeaderLen]))
}

// ipv4HeaderSum is the ones' complement sum of an IPv4 header: 0xffff when
// its checksum verifies.
func ipv4HeaderSum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

type decapHopRow struct {
	name   string
	action uint8
	inner4 bool
	noSRH  bool
}

func decapHopRows() []decapHopRow {
	return []decapHopRow{
		{"End.DT4", actionEndDT4, true, false},
		{"End.DT6", actionEndDT6, false, false},
		{"End.DT46 IPv4 inner", actionEndDT46, true, false},
		{"End.DT4 no SRH", actionEndDT4, true, true},
		{"End.DT6 no SRH", actionEndDT6, false, true},
	}
}

// checkLeavingLifetime checks the decapsulated packet in out: its lifetime is
// want and, for IPv4, its header checksum still verifies.
func checkLeavingLifetime(t *testing.T, out []byte, inner4 bool, want uint8) {
	t.Helper()
	if got := ipLifetime(out, ethHeaderLen); got != want {
		t.Errorf("inner lifetime = %d, want %d", got, want)
	}
	if inner4 && ipv4HeaderSum(out[ethHeaderLen:ethHeaderLen+ipv4HeaderLen]) != 0xffff {
		t.Errorf("IPv4 header checksum does not verify after the TTL change")
	}
}

// A redirect after the decap spends one hop of the inner packet, after a
// lookup on the ingress port as after one in a VRF.
func TestXDPProgDecapRedirectSpendsAnInnerHop(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newVrfSelectEnv(t)
	n := 0
	for _, r := range decapHopRows() {
		for _, b := range []struct {
			name string
			vrf  uint32
			want string
		}{{"VRF A", e.vrfA, "VRF A"}, {"no VRF", 0, "main"}} {
			n++
			sid := vrfSelSID(n)
			t.Run(r.name+" bound to "+b.name, func(t *testing.T) {
				h.createSidFunctionWithVRF(sid.String()+"/128", r.action, b.vrf)
				pkt, _, _ := decapPacket(t, sid, r.inner4, r.noSRH)
				ret, out := h.run(pkt)
				if got := e.table(ret, out); got != b.want {
					t.Fatalf("ret %d, next hop from %s, want XDP_REDIRECT to the %s next hop", ret, got, b.want)
				}
				checkLeavingLifetime(t, out, r.inner4, 63)
			})
		}
	}
}

// An inner packet that would expire here is not forwarded. After a lookup on
// the ingress port it goes to the kernel as it arrived (decapsulated), and
// the kernel answers with the Time Exceeded; after a lookup in a VRF, which
// the kernel cannot repeat, it is dropped and counted.
func TestXDPProgDecapExpiringInnerPacket(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	e := newVrfSelectEnv(t)
	n := 100
	for _, r := range decapHopRows() {
		for _, b := range []struct {
			name    string
			vrf     uint32
			wantRet uint32
			counter string
		}{{"VRF A", e.vrfA, XDP_DROP, "HOP_LIMIT_DROP"}, {"no VRF", 0, XDP_PASS, "DECAP_KERNEL"}} {
			n++
			sid := vrfSelSID(n)
			t.Run(r.name+" bound to "+b.name, func(t *testing.T) {
				h.createSidFunctionWithVRF(sid.String()+"/128", r.action, b.vrf)
				pkt, _, _ := decapPacket(t, sid, r.inner4, r.noSRH)
				setIPLifetime(pkt, innerOffset(t, pkt), 1)
				delta := statDelta(t, h)
				ret, out := h.run(pkt)
				if ret != b.wantRet {
					t.Fatalf("ret %d, want %d", ret, b.wantRet)
				}
				if got := delta(b.counter); got != 1 {
					t.Errorf("%s +%d, want +1", b.counter, got)
				}
				if ret == XDP_PASS {
					checkLeavingLifetime(t, out, r.inner4, 1)
				}
			})
		}
	}
}

// An unresolved neighbour: after a lookup in a VRF the packet leaves through
// tc (bpf_redirect_neigh), not the kernel's forwarding, so it spends the hop
// as a redirect does; after a lookup on the ingress port it is handed to the
// kernel, which spends the hop itself, and is left as it arrived.
func TestXDPProgDecapUnresolvedNeighbourInnerHop(t *testing.T) {
	h := newXDPTestHelper(t)
	e := newVrfSelectEnv(t)
	for _, c := range []struct {
		name   string
		vrf    uint32
		dst    string // on the link of the table's port, no neighbour entry
		handed bool
		want   uint8
	}{
		{"VRF A, handed to tc", e.vrfA, "10.250.10.99", true, 63},
		{"no VRF, passed to the kernel", 0, "10.250.15.99", false, 64},
	} {
		t.Run(c.name, func(t *testing.T) {
			sid := vrfSelSID(200)
			if c.vrf == 0 {
				sid = vrfSelSID(201)
			}
			h.createSidFunctionWithVRF(sid.String()+"/128", actionEndDT4, c.vrf)
			pkt, err := buildEncapsulatedPacket(net.ParseIP("fd00:1:1::1"), sid, []net.IP{sid}, 0,
				net.ParseIP("10.0.0.1"), net.ParseIP(c.dst), innerTypeIPv4)
			must(t, "build", err)
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("ret %d, want XDP_PASS", ret)
			}
			frame := out
			if c.handed {
				_, frame = splitDecapMeta(t, out, decapKindDecap)
			} else if binary.NativeEndian.Uint32(out[4:8]) == decapMetaMarker {
				t.Fatalf("an ingress lookup wrote a hand-over: % x", out[:decapMetaLen])
			}
			checkLeavingLifetime(t, frame, true, c.want)
		})
	}
}

// Even with a resolved default gateway, a multicast or limited broadcast
// destination must not leave as unicast. Keep the hop for the kernel on
// ingress and never pass a VRF's packet into the ingress table.
func TestXDPProgDecapSpecialDestinations(t *testing.T) {
	for _, tc := range []struct {
		name  string
		table uint32
		want  uint32
		stat  string
	}{
		{"ingress", 0, XDP_PASS, "DECAP_KERNEL"},
		{"VRF", 121, XDP_DROP, "DECAP_NOT_HANDED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inNewNetns(t)
			enableIPForwarding(t)
			mac, _ := net.ParseMAC("02:5e:00:00:00:21")
			vrf, err := vrfSelectTable(t, "special", tc.table, 0x21, mac)
			must(t, "create table", err)
			table := "main"
			if vrf != 0 {
				table = "121"
			}
			ipCmd(t, "-4", "route", "add", "default", "via", "10.250.33.2", "dev", "special-p", "table", table)
			ipCmd(t, "-6", "route", "add", "default", "via", "fd00:5e:21::2", "dev", "special-p", "table", table)
			h := newXDPTestHelperWithStats(t)
			sid := vrfSelSID(1)
			h.createSidFunctionWithVRF(sid.String()+"/128", actionEndDT46, vrf)
			for _, address := range []string{"224.0.0.5", "239.1.2.3", "255.255.255.255", "0.0.0.0", "127.0.0.1",
				"::", "::1", "ff02::1", "192.0.2.1", "2001:db8:77::1"} {
				dst := net.ParseIP(address)
				src, kind := net.ParseIP("2001:db8::1"), innerTypeIPv6
				if dst.To4() != nil {
					src, kind = net.ParseIP("10.0.0.1"), innerTypeIPv4
				}
				want, stat, hop := tc.want, tc.stat, uint8(64)
				if dst.IsGlobalUnicast() {
					want, stat, hop = XDP_REDIRECT, "DECAP_REDIRECT", 63
				}
				for _, noSRH := range []bool{true, false} {
					outer := net.ParseIP("fd00:1::1")
					var pkt []byte
					if noSRH {
						pkt, err = buildEncapsulatedPacketNoSRH(outer, sid, src, dst, kind)
					} else {
						pkt, err = buildEncapsulatedPacket(outer, sid, []net.IP{sid}, 0, src, dst, kind)
					}
					must(t, "build "+address, err)
					delta := statDelta(t, h)
					ret, out := h.run(pkt)
					if ret != want || delta(stat) != 1 || ipLifetime(out, ethHeaderLen) != hop {
						t.Errorf("%s noSRH=%v: action %d, %s +%d, hop %d, want %d, +1, %d",
							address, noSRH, ret, stat, delta(stat), ipLifetime(out, ethHeaderLen), want, hop)
					}
				}
			}

			// With no neighbour entry, a VRF would normally hand the
			// packet to tc. A multicast packet must not take that path.
			ipCmd(t, "neigh", "del", "10.250.33.2", "dev", "special-p")
			usd := vrfSelSID(2)
			if vrf == 0 {
				h.createSidFunctionWithFlavor(usd.String()+"/128", actionEnd, flavorUSD)
			} else {
				entry := &SidFunctionEntry{Action: actionEndT, Flavor: flavorUSD}
				aux := SidAuxMarkVrfDevice(NewSidAuxL3Vrf(vrf))
				must(t, "install End.T USD", h.mapOps.CreateSidFunction(usd.String()+"/128", entry, aux, OwnerRPC))
			}
			pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fd00:1::1"), usd,
				net.ParseIP("10.0.0.1"), net.ParseIP("239.1.2.3"), innerTypeIPv4)
			must(t, "build multicast USD", err)
			delta := statDelta(t, h)
			ret, out := h.run(pkt)
			if ret != tc.want || delta(tc.stat) != 1 || ipLifetime(out, ethHeaderLen) != 64 {
				t.Errorf("USD with unresolved gateway: action %d, want %d and %s without spending a hop", ret, tc.want, tc.stat)
			}
		})
	}
}
