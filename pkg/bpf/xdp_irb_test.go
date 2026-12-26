package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildIRBEthIPv4(t *testing.T, srcMAC, dstMAC net.HardwareAddr, vlanID uint16, srcIP, dstIP net.IP, ttl uint8, id uint16) []byte {
	t.Helper()
	ip4 := &layers.IPv4{
		Version: 4, IHL: 5, Id: id, TTL: ttl,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    srcIP.To4(),
		DstIP:    dstIP.To4(),
	}
	icmp := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
		Id:       42, Seq: 1,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if vlanID != 0 {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeDot1Q}
		vlan := &layers.Dot1Q{VLANIdentifier: vlanID, Type: layers.EthernetTypeIPv4}
		err = gopacket.SerializeLayers(buf, opts, eth, vlan, ip4, icmp, gopacket.Payload(newTestPayload(32)))
	} else {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
		err = gopacket.SerializeLayers(buf, opts, eth, ip4, icmp, gopacket.Payload(newTestPayload(32)))
	}
	if err != nil {
		t.Fatalf("serialize IPv4: %v", err)
	}
	return buf.Bytes()
}

func buildIRBEthIPv6(t *testing.T, srcMAC, dstMAC net.HardwareAddr, vlanID uint16, srcIP, dstIP net.IP, hopLimit uint8) []byte {
	t.Helper()
	ip6 := &layers.IPv6{
		Version: 6, HopLimit: hopLimit,
		NextHeader: layers.IPProtocolICMPv6,
		SrcIP:      srcIP,
		DstIP:      dstIP,
	}
	icmp, icmpEcho := newTestICMPv6Echo()
	_ = icmp.SetNetworkLayerForChecksum(ip6)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if vlanID != 0 {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeDot1Q}
		vlan := &layers.Dot1Q{VLANIdentifier: vlanID, Type: layers.EthernetTypeIPv6}
		err = gopacket.SerializeLayers(buf, opts, eth, vlan, ip6, icmp, icmpEcho, gopacket.Payload(newTestPayload(32)))
	} else {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv6}
		err = gopacket.SerializeLayers(buf, opts, eth, ip6, icmp, icmpEcho, gopacket.Payload(newTestPayload(32)))
	}
	if err != nil {
		t.Fatalf("serialize IPv6: %v", err)
	}
	return buf.Bytes()
}

func buildIRBArp(t *testing.T, srcMAC, dstMAC net.HardwareAddr, vlanID uint16) []byte {
	t.Helper()
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   srcMAC,
		SourceProtAddress: net.ParseIP("10.10.0.10").To4(),
		DstHwAddress:      net.HardwareAddr{0, 0, 0, 0, 0, 0},
		DstProtAddress:    net.ParseIP("10.10.0.1").To4(),
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}
	var err error
	if vlanID != 0 {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeDot1Q}
		vlan := &layers.Dot1Q{VLANIdentifier: vlanID, Type: layers.EthernetTypeARP}
		err = gopacket.SerializeLayers(buf, opts, eth, vlan, arp)
	} else {
		eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeARP}
		err = gopacket.SerializeLayers(buf, opts, eth, arp)
	}
	if err != nil {
		t.Fatalf("serialize ARP: %v", err)
	}
	return buf.Bytes()
}

func findIPv4IDForChecksum(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, ttl uint8, wantCheck uint16) []byte {
	t.Helper()
	base := buildIRBEthIPv4(t, srcMAC, dstMAC, 0, srcIP, dstIP, ttl, 0)
	cur := binary.BigEndian.Uint16(base[ethHeaderLen+10 : ethHeaderLen+12])
	// Adjusting Id by delta changes 1's complement checksum by -delta.
	// Sum of words excluding Id = ~cur (mod 0xffff); we want ~( (~cur) + newID ) == wantCheck.
	// So newID = (~wantCheck) - (~cur) in 1's complement.
	targetSum := uint32(^wantCheck)
	curSum := uint32(^cur)
	var id uint32
	if targetSum >= curSum {
		id = targetSum - curSum
	} else {
		id = 0xffff - (curSum - targetSum)
	}
	pkt := buildIRBEthIPv4(t, srcMAC, dstMAC, 0, srcIP, dstIP, ttl, uint16(id))
	got := binary.BigEndian.Uint16(pkt[ethHeaderLen+10 : ethHeaderLen+12])
	if got != wantCheck {
		t.Fatalf("tuned IPv4 checksum = 0x%04x, want 0x%04x", got, wantCheck)
	}
	return pkt
}

func verifyBUMPass(t *testing.T, label string, pkt []byte, ret uint32, out []byte, wantVlan uint16) {
	t.Helper()
	if ret != XDP_PASS {
		t.Fatalf("%s: ret=%d, want XDP_PASS", label, ret)
	}
	// XDP writes an 8-byte BUM metadata prefix ("VNBU", sequence, VLAN) before XDP_PASS.
	if len(out) < 8+len(pkt) {
		t.Fatalf("%s: output len=%d too short for BUM meta + frame (%d)", label, len(out), 8+len(pkt))
	}
	meta := binary.NativeEndian.Uint64(out[:8])
	if marker := uint32(meta >> 32); marker != 0x564E4255 {
		t.Fatalf("%s: BUM meta marker=0x%08x, want 0x564E4255", label, marker)
	}
	if vlan := uint16(meta & 0xFFFF); vlan != wantVlan {
		t.Fatalf("%s: BUM meta vlan=%d, want %d", label, vlan, wantVlan)
	}
	if !bytes.Equal(out[8:8+len(pkt)], pkt) {
		t.Fatalf("%s: frame bytes after BUM meta were modified", label)
	}
}

func setupIRBEnv(t *testing.T, h *xdpTestHelper, bdID uint16, vlanID uint16, l3VRFID uint32, gwMAC net.HardwareAddr) (srcAddr [16]byte, segs [10][16]byte) {
	t.Helper()
	srcAddr, _ = ParseIPv6("fc00::1")
	var numSeg uint8
	segs, numSeg, _ = ParseSegments([]string{"fc00:2::100"})
	l2Segs, l2Num, _ := ParseSegments([]string{"fc00:9::1"})
	h.createHeadendL2Entry(1, vlanID, srcAddr, l2Segs, l2Num, bdID)
	var gwKey BdIrbGwKey
	gwKey.BdId = bdID
	copy(gwKey.Mac[:], gwMAC)
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		gwKey: {L3VrfId: l3VRFID, SviIfindex: 42},
	}); err != nil {
		t.Fatalf("SetIrbGateways: %v", err)
	}
	if err := h.mapOps.SetIrbPolicy(true); err != nil {
		t.Fatalf("SetIrbPolicy: %v", err)
	}
	h.headendVRFs = []uint32{l3VRFID}
	h.createHeadendEntry("10.20.0.0/24", srcAddr, [16]byte{}, segs, numSeg, true)
	h.createHeadendEntry("2001:db8:20::/64", srcAddr, [16]byte{}, segs, numSeg, false)
	return srcAddr, segs
}

func TestXDPProgIRB_UntaggedAndVLANEncap(t *testing.T) {
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}

	for _, tc := range []struct {
		name        string
		vlanID      uint16
		circuitOnly bool
		reduced     bool
	}{
		{name: "untagged H.Encaps", vlanID: 0},
		{name: "untagged H.Encaps.Red", vlanID: 0, reduced: true},
		{name: "802.1Q VLAN H.Encaps", vlanID: 100},
		{name: "802.1Q VLAN on INGRESS_VRF_CIRCUIT_ONLY port", vlanID: 100, circuitOnly: true},
		{name: "802.1Q VLAN H.Encaps.Red", vlanID: 100, reduced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			const bdID uint16 = 100
			const l3VRFID uint32 = 7
			srcAddr, segs := setupIRBEnv(t, h, bdID, tc.vlanID, l3VRFID, gwMAC)
			if tc.reduced {
				h.headendVRFs = []uint32{l3VRFID}
				h.createHeadendEntryWithMode("10.20.0.0/24", srcAddr, [16]byte{}, segs, 1, true,
					vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED)
				h.createHeadendEntryWithMode("2001:db8:20::/64", srcAddr, [16]byte{}, segs, 1, false,
					vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED)
			}
			if tc.circuitOnly {
				if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
					t.Fatalf("SetIngressPolicy: %v", err)
				}
				if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 0}: 99}); err != nil {
					t.Fatalf("SetIngressVrf: %v", err)
				}
			}

			// IPv4 IRB
			pkt4 := buildIRBEthIPv4(t, hostMAC, gwMAC, tc.vlanID, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x1234)
			ret, out := h.runOnIfindex(pkt4, 1)
			if ret != XDP_PASS {
				t.Fatalf("IPv4 IRB: ret=%d, want XDP_PASS (no outer neigh in test ns)", ret)
			}
			verifyEtherType(t, out, 0x86DD)
			innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
			if tc.reduced {
				verifyOuterIPv6HeaderWithNextHdr(t, out, srcAddr, segs[0], 4)
				innerOff = ethHeaderLen + ipv6HeaderLen
			} else {
				verifyOuterIPv6Header(t, out, srcAddr, segs[0])
				verifySRHStructure(t, out, 1, [][16]byte{segs[0]})
			}
			if out[innerOff]>>4 != 4 {
				t.Fatalf("expected inner IPv4 at offset %d (VLAN stripped), got version %d", innerOff, out[innerOff]>>4)
			}
			if gotTTL := out[innerOff+8]; gotTTL != 63 {
				t.Errorf("inner IPv4 TTL = %d, want 63", gotTTL)
			}
			if csum := ipv4HeaderChecksum(out[innerOff : innerOff+ipv4HeaderLen]); csum != 0 {
				t.Errorf("inner IPv4 header checksum residual = 0x%04x, want 0", csum)
			}

			// Verify source MAC was learned in fdb_map.
			fdbEntry, err := h.mapOps.GetFdb(bdID, hostMAC)
			if err != nil {
				t.Fatalf("source MAC not learned in fdb_map: %v", err)
			}
			if fdbEntry.Oif != 1 || fdbEntry.IsRemote != 0 {
				t.Errorf("learned FDB entry = %+v, want local Oif=1", fdbEntry)
			}

			// IPv6 IRB
			pkt6 := buildIRBEthIPv6(t, hostMAC, gwMAC, tc.vlanID, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), 64)
			ret, out = h.runOnIfindex(pkt6, 1)
			if ret != XDP_PASS {
				t.Fatalf("IPv6 IRB: ret=%d, want XDP_PASS", ret)
			}
			verifyEtherType(t, out, 0x86DD)
			innerOff6 := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
			if tc.reduced {
				verifyOuterIPv6HeaderWithNextHdr(t, out, srcAddr, segs[0], 41)
				innerOff6 = ethHeaderLen + ipv6HeaderLen
			} else {
				verifyOuterIPv6Header(t, out, srcAddr, segs[0])
			}
			if out[innerOff6]>>4 != 6 {
				t.Fatalf("expected inner IPv6 at offset %d (VLAN stripped), got version %d", innerOff6, out[innerOff6]>>4)
			}
			if gotHL := out[innerOff6+7]; gotHL != 63 {
				t.Errorf("inner IPv6 HopLimit = %d, want 63", gotHL)
			}

			// On INGRESS_VRF_CIRCUIT_ONLY port, an unmapped VLAN still drops with STATS_VLAN_UNMAPPED_DROP.
			if tc.circuitOnly {
				before := readStatPackets(t, h)["VLAN_UNMAPPED_DROP"]
				unmapped := buildIRBEthIPv4(t, hostMAC, gwMAC, 200, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 1)
				ret, _ := h.runOnIfindex(unmapped, 1)
				if ret != XDP_DROP {
					t.Fatalf("unmapped VLAN on CIRCUIT_ONLY port: ret=%d, want XDP_DROP", ret)
				}
				if after := readStatPackets(t, h)["VLAN_UNMAPPED_DROP"]; after != before+1 {
					t.Errorf("VLAN_UNMAPPED_DROP = %d, want %d", after, before+1)
				}
			}
		})
	}
}

func TestXDPProgIRB_IPv4ChecksumBoundaries(t *testing.T) {
	h := newXDPTestHelper(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02}
	setupIRBEnv(t, h, 100, 0, 7, gwMAC)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen

	for _, initCheck := range []uint16{0xfeff, 0xff00, 0xfffe, 0x0000} {
		pkt := findIPv4IDForChecksum(t, hostMAC, gwMAC, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, initCheck)
		_, out := h.runOnIfindex(pkt, 1)
		if gotTTL := out[innerOff+8]; gotTTL != 63 {
			t.Fatalf("initCheck=0x%04x: TTL=%d, want 63", initCheck, gotTTL)
		}
		gotCheck := binary.BigEndian.Uint16(out[innerOff+10 : innerOff+12])
		if gotCheck == 0xffff {
			t.Errorf("initCheck=0x%04x: produced forbidden -0 checksum 0xffff", initCheck)
		}
		if res := ipv4HeaderChecksum(out[innerOff : innerOff+ipv4HeaderLen]); res != 0 {
			t.Errorf("initCheck=0x%04x: checksum invalid (got=0x%04x, residual=0x%04x)", initCheck, gotCheck, res)
		}
	}

	// Explicit 0xffff (-0) input checksum must also update cleanly to 0x0100.
	pktFFFF := findIPv4IDForChecksum(t, hostMAC, gwMAC, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x0000)
	binary.BigEndian.PutUint16(pktFFFF[ethHeaderLen+10:ethHeaderLen+12], 0xffff)
	_, out := h.runOnIfindex(pktFFFF, 1)
	if gotCheck := binary.BigEndian.Uint16(out[innerOff+10 : innerOff+12]); gotCheck != 0x0100 {
		t.Errorf("initCheck=0xffff: got checksum 0x%04x, want 0x0100", gotCheck)
	}
	if res := ipv4HeaderChecksum(out[innerOff : innerOff+ipv4HeaderLen]); res != 0 {
		t.Errorf("initCheck=0xffff: residual=0x%04x, want 0", res)
	}
}

func TestXDPProgIRB_TTLExpiredDrops(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x03}
	setupIRBEnv(t, h, 100, 0, 7, gwMAC)

	for _, ttl := range []uint8{0, 1} {
		before := readStatPackets(t, h)["HOP_LIMIT_DROP"]
		pkt4 := buildIRBEthIPv4(t, hostMAC, gwMAC, 0, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), ttl, 1)
		if ret, _ := h.runOnIfindex(pkt4, 1); ret != XDP_DROP {
			t.Fatalf("IPv4 TTL=%d on IRB hit: ret=%d, want XDP_DROP", ttl, ret)
		}
		if after := readStatPackets(t, h)["HOP_LIMIT_DROP"]; after != before+1 {
			t.Errorf("IPv4 TTL=%d: HOP_LIMIT_DROP=%d, want %d", ttl, after, before+1)
		}

		before = readStatPackets(t, h)["HOP_LIMIT_DROP"]
		pkt6 := buildIRBEthIPv6(t, hostMAC, gwMAC, 0, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), ttl)
		if ret, _ := h.runOnIfindex(pkt6, 1); ret != XDP_DROP {
			t.Fatalf("IPv6 HopLimit=%d on IRB hit: ret=%d, want XDP_DROP", ttl, ret)
		}
		if after := readStatPackets(t, h)["HOP_LIMIT_DROP"]; after != before+1 {
			t.Errorf("IPv6 HopLimit=%d: HOP_LIMIT_DROP=%d, want %d", ttl, after, before+1)
		}
	}
}

func TestXDPProgIRB_ControlAndMissPassUntouched(t *testing.T) {
	h := newXDPTestHelper(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x04}
	srcAddr, segs := setupIRBEnv(t, h, 100, 100, 7, gwMAC)
	// Also install ::/0 in l3_vrf to prove unicast ND still passes untouched.
	h.headendVRFs = []uint32{7}
	h.createHeadendEntry("::/0", srcAddr, [16]byte{}, segs, 1, false)

	// 1. Headend miss (e.g. Anycast GW own IP 10.10.0.1), even with TTL=1 and VLAN 100 -> untouched XDP_PASS.
	gwOwnIP := buildIRBEthIPv4(t, hostMAC, gwMAC, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.10.0.1"), 1, 7)
	ret, out := h.runOnIfindex(gwOwnIP, 1)
	if ret != XDP_PASS || !bytes.Equal(out[:len(gwOwnIP)], gwOwnIP) {
		t.Fatalf("GW own IPv4 miss: ret=%d modified=%v, want untouched XDP_PASS", ret, !bytes.Equal(out[:len(gwOwnIP)], gwOwnIP))
	}

	// 2. Unicast ARP to GW MAC -> untouched XDP_PASS.
	uniARP := buildIRBArp(t, hostMAC, gwMAC, 100)
	ret, out = h.runOnIfindex(uniARP, 1)
	if ret != XDP_PASS || !bytes.Equal(out[:len(uniARP)], uniARP) {
		t.Fatalf("unicast ARP to GW MAC: ret=%d modified=%v, want untouched XDP_PASS", ret, !bytes.Equal(out[:len(uniARP)], uniARP))
	}

	// 3. Broadcast ARP -> stays on BUM flood path (VNBU meta + untouched frame -> TC flood + local bridge/SVI).
	bcastARP := buildIRBArp(t, hostMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 100)
	ret, out = h.runOnIfindex(bcastARP, 1)
	verifyBUMPass(t, "broadcast ARP", bcastARP, ret, out, 100)

	// 4. Unicast IPv6 ND (NS type 135) to GW MAC even with ::/0 installed -> untouched XDP_PASS.
	ndPkt := buildIRBEthIPv6(t, hostMAC, gwMAC, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:10::1"), 255)
	ndPkt[ethHeaderLen+4+ipv6HeaderLen] = 135 // ICMPv6 Neighbor Solicitation
	ret, out = h.runOnIfindex(ndPkt, 1)
	if ret != XDP_PASS || !bytes.Equal(out[:len(ndPkt)], ndPkt) {
		t.Fatalf("unicast IPv6 ND to GW MAC: ret=%d modified=%v, want untouched XDP_PASS", ret, !bytes.Equal(out[:len(ndPkt)], ndPkt))
	}

	// 5. Multicast IPv6 ND -> stays on BUM flood path (VNBU meta + untouched frame).
	mcastND := buildIRBEthIPv6(t, hostMAC, net.HardwareAddr{0x33, 0x33, 0xff, 0x00, 0x00, 0x01}, 100,
		net.ParseIP("2001:db8:10::10"), net.ParseIP("ff02::1:ff00:1"), 255)
	mcastND[ethHeaderLen+4+ipv6HeaderLen] = 135
	ret, out = h.runOnIfindex(mcastND, 1)
	verifyBUMPass(t, "multicast IPv6 ND", mcastND, ret, out, 100)
}

func TestXDPProgIRB_LocalSIDNotReachable(t *testing.T) {
	h := newXDPTestHelper(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x05}
	setupIRBEnv(t, h, 100, 0, 7, gwMAC)

	// Install a local End SID at fc00:dead::1/128 (with SRH it would advance DA).
	const localSID = "fc00:dead::1"
	const nextSID = "fc00:dead::2"
	h.createSidFunction(localSID+"/128", actionEnd)

	pkt, err := buildSRv6Packet(net.ParseIP("2001:db8:10::10"), net.ParseIP(localSID),
		[]net.IP{net.ParseIP(nextSID), net.ParseIP(localSID)}, 1)
	if err != nil {
		t.Fatalf("buildSRv6Packet: %v", err)
	}
	copy(pkt[0:6], gwMAC)
	copy(pkt[6:12], hostMAC)

	ret, out := h.runOnIfindex(pkt, 1)
	if ret != XDP_PASS {
		t.Fatalf("IRB packet targeting local SID: ret=%d, want XDP_PASS (headend miss, not SID)", ret)
	}
	if !bytes.Equal(out[:len(pkt)], pkt) {
		t.Fatalf("IRB packet was processed by sid_function_map (DA/SRH modified)")
	}
}

func TestXDPProgIRB_NoPerCPUFlagLeak(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	h := newXDPTestHelper(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x06}
	otherMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	srcAddr, segs := setupIRBEnv(t, h, 100, 100, 7, gwMAC)

	// Install global-VRF (vrf_id=0) headend entries for untagged traffic on
	// ifindex 1 whose mode is an empty plugin slot: the tail call fails, and
	// the dispatcher hands a normal packet to the kernel unchanged but drops
	// an IRB-routed one, so the verdict tells whether irb_routed leaked. (A
	// built-in L3 encapsulation spends the hop either way.)
	h.headendVRFs = nil
	emptySlot := vinberov1.Srv6HeadendBehavior(20)
	h.createHeadendEntryWithMode("198.51.100.0/24", srcAddr, [16]byte{}, segs, 1, true, emptySlot)
	h.createHeadendEntryWithMode("2001:db8:99::/64", srcAddr, [16]byte{}, segs, 1, false, emptySlot)

	// First packet: VLAN-100 IRB-routed (sets per-CPU tctx->irb_routed = 1).
	irbPkt := buildIRBEthIPv4(t, hostMAC, gwMAC, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 1)
	_, out1 := h.runOnIfindex(irbPkt, 1)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
	if got := out1[innerOff+8]; got != 63 {
		t.Fatalf("first (IRB) packet TTL = %d, want 63", got)
	}

	// Second packet immediately on the SAME OS thread/CPU: normal non-IRB L3 headend.
	// Must go to the kernel unchanged (tctx->irb_routed must have been reset to 0).
	normal4 := buildIRBEthIPv4(t, hostMAC, otherMAC, 0, net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), 64, 2)
	ret2, out2 := h.runOnIfindex(normal4, 1)
	if ret2 != XDP_PASS || !bytes.Equal(out2[:len(normal4)], normal4) {
		t.Fatalf("second (non-IRB IPv4) packet: ret=%d, TTL %d, want XDP_PASS unchanged (stale irb_routed leaked!)", ret2, out2[ethHeaderLen+8])
	}

	// Repeat with IPv6: IRB then normal L3 headend.
	irbPkt6 := buildIRBEthIPv6(t, hostMAC, gwMAC, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), 64)
	_, out3 := h.runOnIfindex(irbPkt6, 1)
	if got := out3[innerOff+7]; got != 63 {
		t.Fatalf("third (IRB IPv6) packet HopLimit = %d, want 63", got)
	}
	normal6 := buildIRBEthIPv6(t, hostMAC, otherMAC, 0, net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:99::1"), 64)
	ret4, out4 := h.runOnIfindex(normal6, 1)
	if ret4 != XDP_PASS || !bytes.Equal(out4[:len(normal6)], normal6) {
		t.Fatalf("fourth (non-IRB IPv6) packet: ret=%d, HopLimit %d, want XDP_PASS unchanged (stale irb_routed leaked!)", ret4, out4[ethHeaderLen+7])
	}
}

func TestXDPProgIRB_EmptyTailcallSlotDrops(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x07}
	srcAddr, segs := setupIRBEnv(t, h, 100, 0, 7, gwMAC)

	// Mode 20 is an unregistered headend plugin slot -> bpf_tail_call returns.
	entry := &HeadendEntry{Mode: 20, NumSegments: 1, SrcAddr: srcAddr, Segments: segs}
	if err := h.mapOps.CreateHeadendV4In(7, "10.30.0.0/24", entry, OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4In: %v", err)
	}
	before := readStatPackets(t, h)["PKT_PARSE_DROP"]
	pkt := buildIRBEthIPv4(t, hostMAC, gwMAC, 0, net.ParseIP("10.10.0.10"), net.ParseIP("10.30.0.1"), 64, 1)
	if ret, _ := h.runOnIfindex(pkt, 1); ret != XDP_DROP {
		t.Fatalf("IRB empty tailcall slot: ret=%d, want XDP_DROP", ret)
	}
	if after := readStatPackets(t, h)["PKT_PARSE_DROP"]; after != before+1 {
		t.Errorf("PKT_PARSE_DROP = %d, want %d", after, before+1)
	}
}

func TestSetIrbGatewaysAndReadMapUsage(t *testing.T) {
	h := newXDPTestHelper(t)
	k1 := BdIrbGwKey{BdId: 100, Mac: [6]uint8{0x02, 0, 0, 0, 1, 0}}
	k2 := BdIrbGwKey{BdId: 200, Mac: [6]uint8{0x02, 0, 0, 0, 2, 0}}
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		k1: {L3VrfId: 1, SviIfindex: 10, L3VrfIfindex: 99, Asymmetric: 1},
		k2: {L3VrfId: 1, SviIfindex: 20, L3VrfIfindex: 99, Asymmetric: 0},
	}); err != nil {
		t.Fatalf("SetIrbGateways initial: %v", err)
	}
	usages, err := h.mapOps.ReadMapUsage()
	if err != nil {
		t.Fatalf("ReadMapUsage: %v", err)
	}
	foundGw, foundSvi := false, false
	for _, u := range usages {
		switch u.Name {
		case "bd_irb_gw_map":
			foundGw = true
			if u.Entries != 2 {
				t.Errorf("bd_irb_gw_map entries = %d, want 2", u.Entries)
			}
		case "svi_to_bd_map":
			foundSvi = true
			if u.Entries != 2 {
				t.Errorf("svi_to_bd_map entries = %d, want 2", u.Entries)
			}
		}
	}
	if !foundGw || !foundSvi {
		t.Fatalf("ReadMapUsage missing IRB maps: bd_irb_gw_map=%v svi_to_bd_map=%v", foundGw, foundSvi)
	}
	svis, err := h.mapOps.ListSviToBd()
	if err != nil {
		t.Fatalf("ListSviToBd initial: %v", err)
	}
	if svis[10].BdId != 100 || svis[20].BdId != 200 {
		t.Fatalf("svi_to_bd_map initial = %+v, want {10:100, 20:200}", svis)
	}

	// Replace with only k2 updated (new SviIfindex=25); k1 and stale SVI keys 10, 20 must be removed.
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		k2: {L3VrfId: 2, SviIfindex: 25, L3VrfIfindex: 101, Asymmetric: 1},
	}); err != nil {
		t.Fatalf("SetIrbGateways replace: %v", err)
	}
	var val BdIrbGwVal
	if err := h.objs.BdIrbGwMap.Lookup(&k1, &val); err == nil {
		t.Errorf("removed key k1 still present: %+v", val)
	}
	wantK2 := BdIrbGwVal{L3VrfId: 2, SviIfindex: 25, L3VrfIfindex: 101, Asymmetric: 1}
	if err := h.objs.BdIrbGwMap.Lookup(&k2, &val); err != nil || val != wantK2 {
		t.Errorf("updated key k2 = %+v (err=%v), want %+v", val, err, wantK2)
	}
	svis, err = h.mapOps.ListSviToBd()
	if err != nil {
		t.Fatalf("ListSviToBd replace: %v", err)
	}
	if len(svis) != 1 || svis[25].BdId != 200 {
		t.Errorf("svi_to_bd_map after replace = %+v, want {25:200}", svis)
	}
}

// TestSetIrbGatewaysTagsSviWithBdVlan checks that an svi_to_bd entry carries
// the VLAN ID that its BD's circuits share, whether the circuits come before
// or after the gateways, and 0 when they differ or the BD has none.
func TestSetIrbGatewaysTagsSviWithBdVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	srcAddr, _ := ParseIPv6("fc00:1::1")
	segs, num, _ := ParseSegments([]string{"fc00:2::100"})
	h.createHeadendL2Entry(1, 200, srcAddr, segs, num, 200)
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		{BdId: 100, Mac: [6]uint8{0x02, 0, 0, 0, 1, 0}}: {L3VrfId: 1, SviIfindex: 10, L3VrfIfindex: 99, Asymmetric: 1},
		{BdId: 200, Mac: [6]uint8{0x02, 0, 0, 0, 2, 0}}: {L3VrfId: 1, SviIfindex: 20, L3VrfIfindex: 99, Asymmetric: 1},
	}); err != nil {
		t.Fatalf("SetIrbGateways: %v", err)
	}
	want := func(step string, want map[uint32]SviToBdVal) {
		t.Helper()
		got, err := h.mapOps.ListSviToBd()
		if err != nil {
			t.Fatalf("%s: ListSviToBd: %v", step, err)
		}
		if !maps.Equal(got, want) {
			t.Fatalf("%s: svi_to_bd_map = %+v, want %+v", step, got, want)
		}
	}
	move := func(ifindex uint32, vlan, bd uint16) {
		t.Helper()
		if err := h.mapOps.CreateHeadendL2(ifindex, vlan, &HeadendEntry{
			Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
			NumSegments: num, SrcAddr: srcAddr, Segments: segs, BdId: bd,
		}, [ESILen]byte{}); err != nil {
			t.Fatalf("CreateHeadendL2(%d, %d, bd %d): %v", ifindex, vlan, bd, err)
		}
	}
	want("circuit before the gateways", map[uint32]SviToBdVal{10: {BdId: 100}, 20: {BdId: 200, VlanId: 200}})

	h.createHeadendL2Entry(2, 200, srcAddr, segs, num, 200)
	want("second circuit of the same VLAN", map[uint32]SviToBdVal{10: {BdId: 100}, 20: {BdId: 200, VlanId: 200}})
	h.createHeadendL2Entry(3, 300, srcAddr, segs, num, 200)
	want("circuit of another VLAN", map[uint32]SviToBdVal{10: {BdId: 100}, 20: {BdId: 200}})
	if err := h.mapOps.DeleteHeadendL2(3, 300); err != nil {
		t.Fatalf("DeleteHeadendL2: %v", err)
	}
	want("circuit of another VLAN removed", map[uint32]SviToBdVal{10: {BdId: 100}, 20: {BdId: 200, VlanId: 200}})

	h.createHeadendL2Entry(5, 100, srcAddr, segs, num, 100)
	want("circuit after the gateways", map[uint32]SviToBdVal{10: {BdId: 100, VlanId: 100}, 20: {BdId: 200, VlanId: 200}})
	if _, err := h.mapOps.DeleteHeadendL2Where(func(ifindex uint32) bool { return ifindex == 5 }); err != nil {
		t.Fatalf("DeleteHeadendL2Where: %v", err)
	}
	want("last circuit removed", map[uint32]SviToBdVal{10: {BdId: 100}, 20: {BdId: 200, VlanId: 200}})

	move(2, 200, 100)
	want("circuit moved to the other BD", map[uint32]SviToBdVal{10: {BdId: 100, VlanId: 200}, 20: {BdId: 200, VlanId: 200}})
	move(1, 200, 100)
	want("BD left without circuits", map[uint32]SviToBdVal{10: {BdId: 100, VlanId: 200}, 20: {BdId: 200}})
}

// TestXDPAsymmetricIRB_RemoteEncapCarriesDestinationTag checks that a frame
// routed into a bridge domain whose circuits are {port, VLAN} leaves with
// that VLAN's 802.1Q tag, as a frame switched into it would, whether it came
// in untagged (a tag pushed) or tagged (the tag replaced).
func TestXDPAsymmetricIRB_RemoteEncapCarriesDestinationTag(t *testing.T) {
	for _, srcVlan := range []uint16{0, 100} {
		t.Run(fmt.Sprintf("ingress vlan %d", srcVlan), func(t *testing.T) {
			env := setupAsymmetricIRBEnv(t, srcVlan, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
			l2Segs, l2Num, _ := ParseSegments([]string{"fc00:2::100"})
			env.h.createHeadendL2Entry(env.ingressIdx, 200, env.srcAddr, l2Segs, l2Num, 200)
			innerEthOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen

			for _, tc := range []struct {
				name    string
				pkt     []byte
				etype   uint16
				ttlOff  int
				checkV4 bool
			}{
				{"IPv4", buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, srcVlan, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x1234), 0x0800, 8, true},
				{"IPv6", buildIRBEthIPv6(t, env.hostAMAC, env.bd100GW, srcVlan, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), 64), 0x86DD, 7, false},
			} {
				ret, out := env.h.runOnIfindex(tc.pkt, env.ingressIdx)
				if ret != XDP_REDIRECT {
					t.Fatalf("%s: ret=%d, want XDP_REDIRECT", tc.name, ret)
				}
				verifyOuterIPv6Header(t, out, env.srcAddr, env.pe2Segs[0])
				if gotDMAC := net.HardwareAddr(out[innerEthOff : innerEthOff+6]); !bytes.Equal(gotDMAC, env.hostBMAC) {
					t.Errorf("%s: inner DMAC = %s, want HostB %s", tc.name, gotDMAC, env.hostBMAC)
				}
				if gotSMAC := net.HardwareAddr(out[innerEthOff+6 : innerEthOff+12]); !bytes.Equal(gotSMAC, env.bd200GW) {
					t.Errorf("%s: inner SMAC = %s, want BD200 GW %s", tc.name, gotSMAC, env.bd200GW)
				}
				if tpid := binary.BigEndian.Uint16(out[innerEthOff+12:]); tpid != 0x8100 {
					t.Fatalf("%s: inner EtherType = 0x%04x, want 0x8100 (the tag of BD200)", tc.name, tpid)
				}
				if tci := binary.BigEndian.Uint16(out[innerEthOff+14:]); tci != 200 {
					t.Errorf("%s: inner TCI = 0x%04x, want VLAN 200 with priority 0", tc.name, tci)
				}
				if et := binary.BigEndian.Uint16(out[innerEthOff+16:]); et != tc.etype {
					t.Fatalf("%s: encapsulated EtherType = 0x%04x, want 0x%04x", tc.name, et, tc.etype)
				}
				l3Off := innerEthOff + ethHeaderLen + 4
				if got := out[l3Off+tc.ttlOff]; got != 63 {
					t.Errorf("%s: inner TTL/HopLimit = %d, want 63", tc.name, got)
				}
				if tc.checkV4 {
					if res := ipv4HeaderChecksum(out[l3Off : l3Off+ipv4HeaderLen]); res != 0 {
						t.Errorf("%s: inner IPv4 checksum residual = 0x%04x, want 0", tc.name, res)
					}
				}
			}
		})
	}
}

// TestXDPProgIRB_BumXDPFallback verifies that an xdp-mode bridge domain with an
// active IRB gateway drops its BUM devmap and falls back to the tc/bridge path
// so ARP/ND reaches the kernel SVI, while unrelated xdp-mode BDs keep their
// devmaps, and detaching IRB restores xdp BUM mode.
func TestXDPProgIRB_BumXDPFallback(t *testing.T) {
	h := newXDPBumHelper(t)
	sync := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		return BumUplink{Ifindex: 1}, nil
	}, nil)
	h.mapOps.SetBumDevmapSync(sync)
	t.Cleanup(func() { h.mapOps.SetBumDevmapSync(nil) })

	const (
		bdIRB   = uint16(100)
		bdOther = uint16(200)
	)
	srcAddr, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	addAC := func(vlan, bd uint16) {
		t.Helper()
		if err := h.mapOps.CreateHeadendL2(1, vlan, &HeadendEntry{
			Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n,
			SrcAddr: srcAddr, Segments: segs, BdId: bd,
		}, [ESILen]byte{}); err != nil {
			t.Fatalf("CreateHeadendL2(vlan=%d, bd=%d): %v", vlan, bd, err)
		}
	}
	addAC(100, bdIRB)
	addAC(200, bdOther)

	// Before IRB: both BDs are served in XDP BUM mode; broadcast ARP on bdIRB
	// is redirected through the devmap (bypassing the kernel bridge).
	if devmapEntries(t, h.objs.BumFloodMap, bdIRB) == nil {
		t.Fatal("bdIRB missing flood devmap before IRB attach")
	}
	if devmapEntries(t, h.objs.BumFloodMap, bdOther) == nil {
		t.Fatal("bdOther missing flood devmap before IRB attach")
	}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x09}
	arpReq := buildIRBArp(t, hostMAC, bcast, 100)
	if ret, _ := h.runOnIfindex(arpReq, 1); ret != XDP_REDIRECT {
		t.Fatalf("broadcast ARP before IRB: ret=%d, want XDP_REDIRECT (xdp BUM)", ret)
	}

	// Attach IRB gateway on bdIRB (vrf_id=7) + install remote L3 route.
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	var gwKey BdIrbGwKey
	gwKey.BdId = bdIRB
	copy(gwKey.Mac[:], gwMAC)
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		gwKey: {L3VrfId: 7, SviIfindex: 42},
	}); err != nil {
		t.Fatalf("SetIrbGateways: %v", err)
	}
	if err := h.mapOps.SetIrbPolicy(true); err != nil {
		t.Fatalf("SetIrbPolicy(true): %v", err)
	}
	if err := h.mapOps.CreateHeadendV4In(7, "10.20.0.0/24", &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), NumSegments: n,
		SrcAddr: srcAddr, Segments: segs,
	}, OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4In: %v", err)
	}

	// bdIRB must lose its devmap (unservable -> tc fallback), while bdOther keeps its devmap.
	if devmapEntries(t, h.objs.BumFloodMap, bdIRB) != nil || devmapEntries(t, h.objs.BumLocalMap, bdIRB) != nil {
		t.Fatal("bdIRB kept a BUM devmap after IRB attach")
	}
	if reason, ok := sync.unserved[bdIRB]; !ok || reason != irbGatewayReason {
		t.Errorf("bdIRB unserved = (%q, %v), want (%q, true)", reason, ok, irbGatewayReason)
	}
	if devmapEntries(t, h.objs.BumFloodMap, bdOther) == nil {
		t.Fatal("unrelated bdOther lost its BUM devmap when bdIRB attached IRB")
	}

	// Broadcast ARP on bdIRB now passes to TC/kernel bridge (with VNBU meta) so SVI sees it.
	ret, out := h.runOnIfindex(arpReq, 1)
	verifyBUMPass(t, "broadcast ARP with IRB on xdp-mode BD", arpReq, ret, out, 100)

	// Unicast routed traffic to gwMAC still takes the XDP Symmetric IRB fast path.
	routedPkt := buildIRBEthIPv4(t, hostMAC, gwMAC, 100,
		net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 1)
	if _, routedOut := h.runOnIfindex(routedPkt, 1); len(routedOut) <= len(routedPkt) {
		t.Fatalf("IRB unicast packet was not encapsulated (out len %d, in len %d)", len(routedOut), len(routedPkt))
	}

	// Detaching IRB restores bdIRB's xdp BUM devmap.
	if err := h.mapOps.SetIrbGateways(nil); err != nil {
		t.Fatalf("SetIrbGateways(nil): %v", err)
	}
	if err := h.mapOps.SetIrbPolicy(false); err != nil {
		t.Fatalf("SetIrbPolicy(false): %v", err)
	}
	if devmapEntries(t, h.objs.BumFloodMap, bdIRB) == nil || devmapEntries(t, h.objs.BumLocalMap, bdIRB) == nil {
		t.Fatal("bdIRB did not restore its BUM devmaps after IRB detach")
	}
	if _, ok := sync.unserved[bdIRB]; ok {
		t.Error("bdIRB still marked unserved after IRB detach")
	}
	if ret, _ := h.runOnIfindex(arpReq, 1); ret != XDP_REDIRECT {
		t.Fatalf("broadcast ARP after IRB detach: ret=%d, want XDP_REDIRECT", ret)
	}
}

func BenchmarkXDPIRB_L2Paths(b *testing.B) {
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x10}
	peerMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x20}

	runBench := func(b *testing.B, irbEnabled bool) {
		h := newXDPTestHelper(b)
		srcAddr, _ := ParseIPv6("fc00::1")
		l2Segs, l2Num, _ := ParseSegments([]string{"fc00:9::1"})
		h.createHeadendL2Entry(1, 0, srcAddr, l2Segs, l2Num, 100)
		// Local known-unicast FDB entry for peerMAC so every iteration runs
		// the full non-mutating L2 lookup path without adjust_head skew across repeats.
		h.createFdbEntry(100, peerMAC, 2)
		if irbEnabled {
			var gwKey BdIrbGwKey
			gwKey.BdId = 100
			copy(gwKey.Mac[:], gwMAC)
			if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
				gwKey: {L3VrfId: 7, SviIfindex: 42},
			}); err != nil {
				b.Fatalf("SetIrbGateways: %v", err)
			}
			if err := h.mapOps.SetIrbPolicy(true); err != nil {
				b.Fatalf("SetIrbPolicy: %v", err)
			}
		}

		eth := &layers.Ethernet{SrcMAC: hostMAC, DstMAC: peerMAC, EthernetType: layers.EthernetTypeIPv4}
		ip4 := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: net.ParseIP("10.10.0.10").To4(), DstIP: net.ParseIP("10.10.0.20").To4()}
		icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 1, Seq: 1}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip4, icmp, gopacket.Payload(newTestPayload(32))); err != nil {
			b.Fatal(err)
		}
		pkt := buf.Bytes()

		ret, _ := h.run(pkt)
		if ret != XDP_PASS {
			b.Fatalf("warmup ret=%d, want XDP_PASS", ret)
		}
		if _, err := h.mapOps.GetFdb(100, hostMAC); err != nil {
			b.Fatalf("warmup did not learn source MAC in fdb_map: %v", err)
		}

		const repeat = 100000
		var totalPerPkt float64
		b.ResetTimer()
		for range b.N {
			gotRet, perPkt, err := h.objs.VinberoMain.Benchmark(pkt, repeat, nil)
			if err != nil {
				b.Fatalf("VinberoMain.Benchmark: %v", err)
			}
			if gotRet != XDP_PASS {
				b.Fatalf("Benchmark ret=%d, want XDP_PASS", gotRet)
			}
			totalPerPkt += float64(perPkt.Nanoseconds())
		}
		b.StopTimer()
		b.ReportMetric(totalPerPkt/float64(b.N), "ns/pkt")
	}

	b.Run("NonIRB_PolicyOff", func(b *testing.B) { runBench(b, false) })
	b.Run("IRBEnabled_NonGWMAC", func(b *testing.B) { runBench(b, true) })
}

type asymIRBTestEnv struct {
	h          *xdpTestHelper
	vrfIdx     uint32
	br100Idx   uint32
	br200Idx   uint32
	ingressIdx uint32
	bd100GW    net.HardwareAddr
	bd200GW    net.HardwareAddr
	hostAMAC   net.HardwareAddr
	hostBMAC   net.HardwareAddr
	hostCMAC   net.HardwareAddr
	hostDMAC   net.HardwareAddr
	srcAddr    [16]byte
	pe2Segs    [10][16]byte
	rt5Segs    [10][16]byte
}

func setupAsymmetricIRBEnv(t *testing.T, vlanID uint16, l2Mode vinberov1.Srv6HeadendBehavior) *asymIRBTestEnv {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root for netns and BPF")
	}
	runtime.LockOSThread()
	origNS, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	testNS, err := netns.New()
	if err != nil {
		_ = origNS.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(origNS)
		_ = origNS.Close()
		_ = testNS.Close()
		runtime.UnlockOSThread()
	})

	enableIPForwarding(t)

	const vrfTable = 1200
	vrfDev := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-asym"}, Table: vrfTable}
	if err := netlink.LinkAdd(vrfDev); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("kernel lacks vrf module: %v", err)
		}
		t.Fatalf("LinkAdd vrf-asym: %v", err)
	}
	if err := netlink.LinkSetUp(vrfDev); err != nil {
		t.Fatalf("LinkSetUp vrf-asym: %v", err)
	}
	vrfLink, err := netlink.LinkByName("vrf-asym")
	if err != nil {
		t.Fatalf("LinkByName vrf-asym: %v", err)
	}
	// Close the VRF table with unreachable defaults just like netresource does
	// so off-subnet EVPN RT5 prefixes return BPF_FIB_LKUP_RET_UNREACHABLE.
	for _, r := range []*netlink.Route{
		{
			Table:  vrfTable,
			Type:   unix.RTN_UNREACHABLE,
			Family: netlink.FAMILY_V4,
			Dst:    &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
		},
		{
			Table:  vrfTable,
			Type:   unix.RTN_UNREACHABLE,
			Family: netlink.FAMILY_V6,
			Dst:    &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	} {
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatalf("RouteAdd unreachable default (family=%d): %v", r.Family, err)
		}
	}

	bd100GW := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	bd200GW := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x02, 0x00}
	hostAMAC := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x10}
	hostBMAC := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x20}
	hostCMAC := net.HardwareAddr{0x02, 0xcc, 0x00, 0x00, 0x00, 0x30}
	hostDMAC := net.HardwareAddr{0x02, 0xdd, 0x00, 0x00, 0x00, 0x40}

	makeSVI := func(name string, mac net.HardwareAddr, v4, v6 string) netlink.Link {
		t.Helper()
		br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(br); err != nil {
			t.Fatalf("LinkAdd %s: %v", name, err)
		}
		if err := netlink.LinkSetHardwareAddr(br, mac); err != nil {
			t.Fatalf("LinkSetHardwareAddr %s: %v", name, err)
		}
		if err := netlink.LinkSetMaster(br, vrfLink); err != nil {
			t.Fatalf("LinkSetMaster %s: %v", name, err)
		}
		if err := netlink.LinkSetUp(br); err != nil {
			t.Fatalf("LinkSetUp %s: %v", name, err)
		}
		for _, cidr := range []string{v4, v6} {
			a, err := netlink.ParseAddr(cidr)
			if err != nil {
				t.Fatalf("ParseAddr(%s): %v", cidr, err)
			}
			if a.IP.To4() == nil {
				a.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(br, a); err != nil {
				t.Fatalf("AddrAdd(%s, %s): %v", name, cidr, err)
			}
		}
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName %s: %v", name, err)
		}
		return l
	}
	br100 := makeSVI("br100", bd100GW, "10.10.0.1/24", "2001:db8:10::1/64")
	br200 := makeSVI("br200", bd200GW, "10.20.0.1/24", "2001:db8:20::1/64")

	// Non-SVI L3 WAN interface enslaved to vrf-asym (absent from svi_to_bd_map).
	wan := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan0", HardwareAddr: net.HardwareAddr{0x02, 0x30, 0, 0, 0, 1}}}
	if err := netlink.LinkAdd(wan); err != nil {
		t.Fatalf("LinkAdd wan0: %v", err)
	}
	if err := netlink.LinkSetMaster(wan, vrfLink); err != nil {
		t.Fatalf("LinkSetMaster wan0: %v", err)
	}
	if err := netlink.LinkSetUp(wan); err != nil {
		t.Fatalf("LinkSetUp wan0: %v", err)
	}
	wanAddr, _ := netlink.ParseAddr("10.30.0.1/24")
	if err := netlink.AddrAdd(wan, wanAddr); err != nil {
		t.Fatalf("AddrAdd wan0: %v", err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: wan.Attrs().Index, Family: unix.AF_INET, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP("10.30.0.10").To4(), HardwareAddr: net.HardwareAddr{0x02, 0x30, 0, 0, 0, 0x10},
	}); err != nil {
		t.Fatalf("NeighSet wan0: %v", err)
	}

	// Remote/local/unknown-FDB neighbors on br200. (10.20.0.55 deliberately absent -> NO_NEIGH.)
	for _, nb := range []struct {
		ip  string
		mac net.HardwareAddr
	}{
		{"10.20.0.20", hostBMAC},
		{"2001:db8:20::20", hostBMAC},
		{"10.20.0.30", hostCMAC},
		{"10.20.0.40", hostDMAC},
	} {
		parsed := net.ParseIP(nb.ip)
		af := unix.AF_INET6
		if v4 := parsed.To4(); v4 != nil {
			parsed = v4
			af = unix.AF_INET
		}
		if err := netlink.NeighSet(&netlink.Neigh{
			LinkIndex: br200.Attrs().Index, Family: af,
			State: netlink.NUD_PERMANENT, Flags: netlink.NTF_EXT_LEARNED,
			IP: parsed, HardwareAddr: nb.mac,
		}); err != nil {
			t.Fatalf("NeighSet br200 %s: %v", nb.ip, err)
		}
	}

	// Underlay interface in main table so H.Encaps.L2 / H.Encaps.L2.Red / H.Encaps redirect cleanly.
	ul := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ul0", HardwareAddr: net.HardwareAddr{0x02, 0xee, 0, 0, 0, 1}}}
	if err := netlink.LinkAdd(ul); err != nil {
		t.Fatalf("LinkAdd ul0: %v", err)
	}
	if err := netlink.LinkSetUp(ul); err != nil {
		t.Fatalf("LinkSetUp ul0: %v", err)
	}
	ulAddr, _ := netlink.ParseAddr("fc00:1::1/64")
	ulAddr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(ul, ulAddr); err != nil {
		t.Fatalf("AddrAdd ul0: %v", err)
	}
	if err := netlink.NeighSet(&netlink.Neigh{
		LinkIndex: ul.Attrs().Index, Family: unix.AF_INET6, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP("fc00:1::2"), HardwareAddr: net.HardwareAddr{0x02, 0xee, 0, 0, 0, 2},
	}); err != nil {
		t.Fatalf("NeighSet ul0: %v", err)
	}
	_, ulDst, _ := net.ParseCIDR("fc00:2::/48")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: ul.Attrs().Index, Dst: ulDst, Gw: net.ParseIP("fc00:1::2")}); err != nil {
		t.Fatalf("RouteAdd ul0: %v", err)
	}

	ing := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ing0", HardwareAddr: net.HardwareAddr{0x02, 0x11, 0, 0, 0, 1}}}
	if err := netlink.LinkAdd(ing); err != nil {
		t.Fatalf("LinkAdd ing0: %v", err)
	}
	if err := netlink.LinkSetUp(ing); err != nil {
		t.Fatalf("LinkSetUp ing0: %v", err)
	}
	ingLink, err := netlink.LinkByName("ing0")
	if err != nil {
		t.Fatalf("LinkByName ing0: %v", err)
	}

	h := newXDPTestHelperWithStats(t)
	srcAddr, _ := ParseIPv6("fc00:1::1")
	pe2Segs, pe2Num, _ := ParseSegments([]string{"fc00:2::200"})
	rt5Segs, rt5Num, _ := ParseSegments([]string{"fc00:2::300"})
	l2Segs, l2Num, _ := ParseSegments([]string{"fc00:2::100"})

	const (
		bd100   = uint16(100)
		bd200   = uint16(200)
		l3VRFID = uint32(7)
		peerIdx = uint16(64)
	)
	ingIdx := uint32(ingLink.Attrs().Index)
	h.createHeadendL2Entry(ingIdx, vlanID, srcAddr, l2Segs, l2Num, bd100)

	var gw100Key, gw200Key BdIrbGwKey
	gw100Key.BdId = bd100
	copy(gw100Key.Mac[:], bd100GW)
	gw200Key.BdId = bd200
	copy(gw200Key.Mac[:], bd200GW)
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		gw100Key: {L3VrfId: l3VRFID, SviIfindex: uint32(br100.Attrs().Index), L3VrfIfindex: uint32(vrfLink.Attrs().Index), Asymmetric: 1},
		gw200Key: {L3VrfId: l3VRFID, SviIfindex: uint32(br200.Attrs().Index), L3VrfIfindex: uint32(vrfLink.Attrs().Index), Asymmetric: 1},
	}); err != nil {
		t.Fatalf("SetIrbGateways: %v", err)
	}
	if err := h.mapOps.SetIrbPolicy(true); err != nil {
		t.Fatalf("SetIrbPolicy: %v", err)
	}

	if err := h.mapOps.CreateBdPeer(bd200, peerIdx, &HeadendEntry{
		Mode: uint8(l2Mode), NumSegments: pe2Num,
		SrcAddr: srcAddr, Segments: pe2Segs, BdId: bd200, Flags: HeadendFlagFloodExclude,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatalf("CreateBdPeer(bd200): %v", err)
	}
	if err := h.mapOps.CreateFdb(bd200, hostBMAC, &FdbEntry{IsRemote: 1, PeerIndex: peerIdx, BdId: bd200}); err != nil {
		t.Fatalf("CreateFdb(hostB remote): %v", err)
	}
	if err := h.mapOps.CreateFdb(bd200, hostCMAC, &FdbEntry{IsRemote: 0, Oif: ingIdx, BdId: bd200}); err != nil {
		t.Fatalf("CreateFdb(hostC local): %v", err)
	}

	h.headendVRFs = []uint32{l3VRFID}
	h.createHeadendEntry("10.99.0.0/24", srcAddr, [16]byte{}, rt5Segs, rt5Num, true)
	h.createHeadendEntry("2001:db8:99::/64", srcAddr, [16]byte{}, rt5Segs, rt5Num, false)

	return &asymIRBTestEnv{
		h:          h,
		vrfIdx:     uint32(vrfLink.Attrs().Index),
		br100Idx:   uint32(br100.Attrs().Index),
		br200Idx:   uint32(br200.Attrs().Index),
		ingressIdx: ingIdx,
		bd100GW:    bd100GW,
		bd200GW:    bd200GW,
		hostAMAC:   hostAMAC,
		hostBMAC:   hostBMAC,
		hostCMAC:   hostCMAC,
		hostDMAC:   hostDMAC,
		srcAddr:    srcAddr,
		pe2Segs:    pe2Segs,
		rt5Segs:    rt5Segs,
	}
}

func TestXDPAsymmetricIRB_RemoteEncapUntaggedAndVLAN(t *testing.T) {
	for _, tc := range []struct {
		name    string
		vlanID  uint16
		l2Mode  vinberov1.Srv6HeadendBehavior
		reduced bool
	}{
		{name: "untagged H.Encaps.L2", vlanID: 0, l2Mode: vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
		{name: "untagged H.Encaps.L2.Red", vlanID: 0, l2Mode: vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, reduced: true},
		{name: "802.1Q VLAN H.Encaps.L2", vlanID: 100, l2Mode: vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2},
		{name: "802.1Q VLAN H.Encaps.L2.Red", vlanID: 100, l2Mode: vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED, reduced: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := setupAsymmetricIRBEnv(t, tc.vlanID, tc.l2Mode)
			innerEthOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
			if tc.reduced {
				innerEthOff = ethHeaderLen + ipv6HeaderLen
			}

			// IPv4: HostA (BD100) -> BD100_GW -> VRF FIB -> br200 (BD200) -> remote HostB on PE2.
			pkt4 := buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, tc.vlanID, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x1234)
			ret, out := env.h.runOnIfindex(pkt4, env.ingressIdx)
			if ret != XDP_REDIRECT {
				t.Fatalf("IPv4 Asymmetric IRB: ret=%d, want XDP_REDIRECT", ret)
			}
			verifyEtherType(t, out, 0x86DD)
			if tc.reduced {
				verifyOuterIPv6HeaderWithNextHdr(t, out, env.srcAddr, env.pe2Segs[0], 143)
			} else {
				verifyOuterIPv6Header(t, out, env.srcAddr, env.pe2Segs[0])
				verifySRHStructure(t, out, 1, [][16]byte{env.pe2Segs[0]})
			}
			if gotDMAC := net.HardwareAddr(out[innerEthOff : innerEthOff+6]); !bytes.Equal(gotDMAC, env.hostBMAC) {
				t.Errorf("inner DMAC = %s, want HostB %s", gotDMAC, env.hostBMAC)
			}
			if gotSMAC := net.HardwareAddr(out[innerEthOff+6 : innerEthOff+12]); !bytes.Equal(gotSMAC, env.bd200GW) {
				t.Errorf("inner SMAC = %s, want BD200 GW %s", gotSMAC, env.bd200GW)
			}
			if et := binary.BigEndian.Uint16(out[innerEthOff+12 : innerEthOff+14]); et != 0x0800 {
				t.Fatalf("inner EtherType = 0x%04x, want 0x0800 (802.1Q stripped)", et)
			}
			ip4Off := innerEthOff + ethHeaderLen
			if out[ip4Off]>>4 != 4 {
				t.Fatalf("inner IPv4 version = %d, want 4", out[ip4Off]>>4)
			}
			if gotTTL := out[ip4Off+8]; gotTTL != 63 {
				t.Errorf("inner IPv4 TTL = %d, want 63", gotTTL)
			}
			if res := ipv4HeaderChecksum(out[ip4Off : ip4Off+ipv4HeaderLen]); res != 0 {
				t.Errorf("inner IPv4 checksum residual = 0x%04x, want 0", res)
			}

			// Source MAC must have been learned in BD100 fdb_map.
			if fdb, err := env.h.mapOps.GetFdb(100, env.hostAMAC); err != nil || fdb.IsRemote != 0 || fdb.Oif != env.ingressIdx {
				t.Errorf("BD100 source MAC learn mismatch: err=%v fdb=%+v", err, fdb)
			}

			// IPv6: HostA (BD100) -> BD100_GW -> VRF FIB -> br200 (BD200) -> remote HostB on PE2.
			pkt6 := buildIRBEthIPv6(t, env.hostAMAC, env.bd100GW, tc.vlanID, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), 64)
			ret, out = env.h.runOnIfindex(pkt6, env.ingressIdx)
			if ret != XDP_REDIRECT {
				t.Fatalf("IPv6 Asymmetric IRB: ret=%d, want XDP_REDIRECT", ret)
			}
			if tc.reduced {
				verifyOuterIPv6HeaderWithNextHdr(t, out, env.srcAddr, env.pe2Segs[0], 143)
			} else {
				verifyOuterIPv6Header(t, out, env.srcAddr, env.pe2Segs[0])
			}
			if gotDMAC := net.HardwareAddr(out[innerEthOff : innerEthOff+6]); !bytes.Equal(gotDMAC, env.hostBMAC) {
				t.Errorf("IPv6 inner DMAC = %s, want %s", gotDMAC, env.hostBMAC)
			}
			if gotSMAC := net.HardwareAddr(out[innerEthOff+6 : innerEthOff+12]); !bytes.Equal(gotSMAC, env.bd200GW) {
				t.Errorf("IPv6 inner SMAC = %s, want %s", gotSMAC, env.bd200GW)
			}
			if et := binary.BigEndian.Uint16(out[innerEthOff+12 : innerEthOff+14]); et != 0x86DD {
				t.Fatalf("IPv6 inner EtherType = 0x%04x, want 0x86DD (802.1Q stripped)", et)
			}
			ip6Off := innerEthOff + ethHeaderLen
			if out[ip6Off]>>4 != 6 {
				t.Fatalf("inner IPv6 version = %d, want 6", out[ip6Off]>>4)
			}
			if gotHL := out[ip6Off+7]; gotHL != 63 {
				t.Errorf("inner IPv6 HopLimit = %d, want 63", gotHL)
			}
		})
	}
}

func TestXDPAsymmetricIRB_TTLExpiredDrops(t *testing.T) {
	env := setupAsymmetricIRBEnv(t, 100, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)

	for _, ttl := range []uint8{0, 1} {
		before := readStatPackets(t, env.h)["HOP_LIMIT_DROP"]
		pkt4 := buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), ttl, 1)
		if ret, _ := env.h.runOnIfindex(pkt4, env.ingressIdx); ret != XDP_DROP {
			t.Fatalf("IPv4 TTL=%d Asymmetric IRB: ret=%d, want XDP_DROP", ttl, ret)
		}
		if after := readStatPackets(t, env.h)["HOP_LIMIT_DROP"]; after != before+1 {
			t.Errorf("IPv4 TTL=%d: HOP_LIMIT_DROP=%d, want %d", ttl, after, before+1)
		}

		before = readStatPackets(t, env.h)["HOP_LIMIT_DROP"]
		pkt6 := buildIRBEthIPv6(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), ttl)
		if ret, _ := env.h.runOnIfindex(pkt6, env.ingressIdx); ret != XDP_DROP {
			t.Fatalf("IPv6 HopLimit=%d Asymmetric IRB: ret=%d, want XDP_DROP", ttl, ret)
		}
		if after := readStatPackets(t, env.h)["HOP_LIMIT_DROP"]; after != before+1 {
			t.Errorf("IPv6 HopLimit=%d: HOP_LIMIT_DROP=%d, want %d", ttl, after, before+1)
		}
	}
}

func TestXDPAsymmetricIRB_PassUnmodified(t *testing.T) {
	env := setupAsymmetricIRBEnv(t, 100, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)

	cases := []struct {
		name string
		pkt  []byte
	}{
		{
			name: "NO_NEIGH on BD200",
			pkt:  buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.55"), 64, 1),
		},
		{
			name: "Anycast GW own IPv4 (NOT_FWDED)",
			pkt:  buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.10.0.1"), 1, 2),
		},
		{
			name: "Anycast GW own IPv6 (NOT_FWDED)",
			pkt:  buildIRBEthIPv6(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:10::1"), 1),
		},
		{
			name: "Local host on BD200 (!is_remote)",
			pkt:  buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.30"), 64, 3),
		},
		{
			name: "Unknown FDB on BD200",
			pkt:  buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.40"), 64, 4),
		},
		{
			name: "Non-IP unicast ARP to GW MAC",
			pkt:  buildIRBArp(t, env.hostAMAC, env.bd100GW, 100),
		},
		{
			name: "Non-SVI L3 interface miss in headend_v4_map",
			pkt:  buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.30.0.10"), 64, 5),
		},
	}
	for _, tc := range cases {
		ret, out := env.h.runOnIfindex(tc.pkt, env.ingressIdx)
		if ret != XDP_PASS {
			t.Fatalf("%s: ret=%d, want XDP_PASS", tc.name, ret)
		}
		if !bytes.Equal(out[:len(tc.pkt)], tc.pkt) {
			t.Fatalf("%s: frame was modified on XDP_PASS (802.1Q/MAC/TTL must stay untouched)", tc.name)
		}
	}
}

func TestXDPAsymmetricIRB_OffSubnetRT5Fallthrough(t *testing.T) {
	env := setupAsymmetricIRBEnv(t, 100, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen

	// Off-subnet IPv4 EVPN RT5 prefix: kernel VRF FIB returns UNREACHABLE ->
	// Asymmetric IRB falls through to L2_RESULT_IRB_ROUTE -> process_l3 -> H.Encaps!
	pkt4 := buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.99.0.5"), 64, 9)
	ret, out := env.h.runOnIfindex(pkt4, env.ingressIdx)
	if ret != XDP_REDIRECT {
		t.Fatalf("IPv4 RT5 fallthrough: ret=%d, want XDP_REDIRECT", ret)
	}
	verifyEtherType(t, out, 0x86DD)
	verifyOuterIPv6Header(t, out, env.srcAddr, env.rt5Segs[0])
	verifySRHStructure(t, out, 1, [][16]byte{env.rt5Segs[0]})
	if out[innerOff]>>4 != 4 || out[innerOff+8] != 63 {
		t.Errorf("IPv4 RT5 inner header version=%d ttl=%d, want v4 ttl=63", out[innerOff]>>4, out[innerOff+8])
	}
	if res := ipv4HeaderChecksum(out[innerOff : innerOff+ipv4HeaderLen]); res != 0 {
		t.Errorf("IPv4 RT5 inner checksum residual = 0x%04x, want 0", res)
	}

	// Off-subnet IPv6 EVPN RT5 prefix.
	pkt6 := buildIRBEthIPv6(t, env.hostAMAC, env.bd100GW, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:99::5"), 64)
	ret, out = env.h.runOnIfindex(pkt6, env.ingressIdx)
	if ret != XDP_REDIRECT {
		t.Fatalf("IPv6 RT5 fallthrough: ret=%d, want XDP_REDIRECT", ret)
	}
	verifyOuterIPv6Header(t, out, env.srcAddr, env.rt5Segs[0])
	if out[innerOff]>>4 != 6 || out[innerOff+7] != 63 {
		t.Errorf("IPv6 RT5 inner header version=%d hl=%d, want v6 hl=63", out[innerOff]>>4, out[innerOff+7])
	}
}
