package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"runtime"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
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
	// XDP writes an 8-byte BUM metadata prefix ("VNBU" << 32 | vlan_id) before XDP_PASS.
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

	// Install a global-VRF (vrf_id=0) L3 headend entry for untagged traffic on ifindex 1.
	h.headendVRFs = nil
	h.createHeadendEntry("198.51.100.0/24", srcAddr, [16]byte{}, segs, 1, true)
	h.createHeadendEntry("2001:db8:99::/64", srcAddr, [16]byte{}, segs, 1, false)

	// First packet: VLAN-100 IRB-routed (sets per-CPU tctx->irb_routed = 1).
	irbPkt := buildIRBEthIPv4(t, hostMAC, gwMAC, 100, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 1)
	_, out1 := h.runOnIfindex(irbPkt, 1)
	innerOff := ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
	if got := out1[innerOff+8]; got != 63 {
		t.Fatalf("first (IRB) packet TTL = %d, want 63", got)
	}

	// Second packet immediately on the SAME OS thread/CPU: normal non-IRB L3 headend.
	// Must NOT decrement TTL (tctx->irb_routed must have been reset to 0).
	normal4 := buildIRBEthIPv4(t, hostMAC, otherMAC, 0, net.ParseIP("192.0.2.1"), net.ParseIP("198.51.100.1"), 64, 2)
	_, out2 := h.runOnIfindex(normal4, 1)
	if got := out2[innerOff+8]; got != 64 {
		t.Fatalf("second (non-IRB IPv4) packet TTL = %d, want 64 (stale irb_routed leaked!)", got)
	}

	// Repeat with IPv6: IRB then normal L3 headend.
	irbPkt6 := buildIRBEthIPv6(t, hostMAC, gwMAC, 100, net.ParseIP("2001:db8:10::10"), net.ParseIP("2001:db8:20::20"), 64)
	_, out3 := h.runOnIfindex(irbPkt6, 1)
	if got := out3[innerOff+7]; got != 63 {
		t.Fatalf("third (IRB IPv6) packet HopLimit = %d, want 63", got)
	}
	normal6 := buildIRBEthIPv6(t, hostMAC, otherMAC, 0, net.ParseIP("2001:db8:1::1"), net.ParseIP("2001:db8:99::1"), 64)
	_, out4 := h.runOnIfindex(normal6, 1)
	if got := out4[innerOff+7]; got != 64 {
		t.Fatalf("fourth (non-IRB IPv6) packet HopLimit = %d, want 64 (stale irb_routed leaked!)", got)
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
		k1: {L3VrfId: 1, SviIfindex: 10},
		k2: {L3VrfId: 1, SviIfindex: 20},
	}); err != nil {
		t.Fatalf("SetIrbGateways initial: %v", err)
	}
	usages, err := h.mapOps.ReadMapUsage()
	if err != nil {
		t.Fatalf("ReadMapUsage: %v", err)
	}
	found := false
	for _, u := range usages {
		if u.Name == "bd_irb_gw_map" {
			found = true
			if u.Entries != 2 {
				t.Errorf("bd_irb_gw_map entries = %d, want 2", u.Entries)
			}
		}
	}
	if !found {
		t.Fatal("bd_irb_gw_map missing from ReadMapUsage")
	}

	// Replace with only k2 updated; k1 must be removed.
	if err := h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
		k2: {L3VrfId: 2, SviIfindex: 25},
	}); err != nil {
		t.Fatalf("SetIrbGateways replace: %v", err)
	}
	var val BdIrbGwVal
	if err := h.objs.BdIrbGwMap.Lookup(&k1, &val); err == nil {
		t.Errorf("removed key k1 still present: %+v", val)
	}
	if err := h.objs.BdIrbGwMap.Lookup(&k2, &val); err != nil || val.L3VrfId != 2 || val.SviIfindex != 25 {
		t.Errorf("updated key k2 = %+v (err=%v), want {L3VrfId:2 SviIfindex:25}", val, err)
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
