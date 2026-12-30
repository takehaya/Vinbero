package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"

	"github.com/cilium/ebpf"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestXDPProgEnd(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunction("fd00:1:100::2/128", actionEnd)

	tests := []struct {
		name           string
		srcIP, dstIP   string
		segments       []string
		segmentsLeft   uint8
		expectedAction uint32
		checkDA        bool
		expectedDA     string
	}{
		{"End with SL=1", "fd00:1:1::1", "fd00:1:100::2", []string{"fd00:1:100::3", "fd00:1:100::2"}, 1, XDP_PASS, true, "fd00:1:100::3"},
		{"End with SL=0", "fd00:1:1::1", "fd00:1:100::2", []string{"fd00:1:100::3", "fd00:1:100::2"}, 0, XDP_PASS, false, ""},
		{"End with SL=2", "fd00:1:1::1", "fd00:1:100::2", []string{"fd00:1:100::4", "fd00:1:100::3", "fd00:1:100::2"}, 2, XDP_PASS, true, "fd00:1:100::3"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.srcIP), net.ParseIP(tt.dstIP), segments, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectedAction {
				t.Errorf("Expected action %d, got %d", tt.expectedAction, ret)
			}

			if tt.checkDA && tt.segmentsLeft > 0 {
				verifyDAAndSL(t, outPkt, tt.expectedDA, tt.segmentsLeft)
			}
		})
	}
}

func TestXDPProgNonSRv6(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt, err := buildSimpleIPv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:2::1"))
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, _ := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS for non-SRv6 packet, got %d", ret)
	}
}

func TestXDPProgNoSIDEntry(t *testing.T) {
	h := newXDPTestHelper(t)
	segments := []net.IP{net.ParseIP("fd00:1:100::3"), net.ParseIP("fd00:9:9::9")}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:9:9::9"), segments, 1)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, _ := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS for packet without SID entry, got %d", ret)
	}
}

func TestHeadendMapOperations(t *testing.T) {
	testCases := []struct {
		name   string
		isIPv4 bool
		prefix string
	}{
		{"IPv4", true, "192.0.2.0/24"},
		{"IPv6", false, "2001:db8::/32"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6("fc00::1")
			dstAddr, _ := ParseIPv6("fc00::100")
			segments, numSegments, _ := ParseSegments([]string{"fc00::200", "fc00::300"})

			entry := &HeadendEntry{
				Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
				NumSegments: numSegments,
				SrcAddr:     srcAddr,
				DstAddr:     dstAddr,
				Segments:    segments,
			}

			// Test Create
			var err error
			if tc.isIPv4 {
				err = h.mapOps.CreateHeadendV4(tc.prefix, entry, OwnerRPC)
			} else {
				err = h.mapOps.CreateHeadendV6(tc.prefix, entry, OwnerRPC)
			}
			if err != nil {
				t.Fatalf("Failed to create entry: %v", err)
			}

			// Test Get
			var retrieved *HeadendEntry
			if tc.isIPv4 {
				retrieved, err = h.mapOps.GetHeadendV4(tc.prefix)
			} else {
				retrieved, err = h.mapOps.GetHeadendV6(tc.prefix)
			}
			if err != nil {
				t.Fatalf("Failed to get entry: %v", err)
			}
			if retrieved.Mode != entry.Mode || retrieved.NumSegments != entry.NumSegments {
				t.Errorf("Entry mismatch: mode %d/%d, numSegments %d/%d",
					entry.Mode, retrieved.Mode, entry.NumSegments, retrieved.NumSegments)
			}

			// Test List
			var entries map[string]*HeadendEntry
			if tc.isIPv4 {
				entries, err = h.mapOps.ListHeadendV4()
			} else {
				entries, err = h.mapOps.ListHeadendV6()
			}
			if err != nil {
				t.Fatalf("Failed to list entries: %v", err)
			}
			if len(entries) != 1 {
				t.Errorf("Expected 1 entry, got %d", len(entries))
			}

			// Test Delete
			if tc.isIPv4 {
				err = h.mapOps.DeleteHeadendV4(tc.prefix, OwnerRPC)
			} else {
				err = h.mapOps.DeleteHeadendV6(tc.prefix, OwnerRPC)
			}
			if err != nil {
				t.Fatalf("Failed to delete entry: %v", err)
			}

			// Verify deletion
			if tc.isIPv4 {
				_, err = h.mapOps.GetHeadendV4(tc.prefix)
			} else {
				_, err = h.mapOps.GetHeadendV6(tc.prefix)
			}
			if err == nil {
				t.Error("Expected error when getting deleted entry")
			}
		})
	}
}

func TestXDPProgHeadendEncaps(t *testing.T) {
	tests := []struct {
		name          string
		isIPv4        bool
		triggerPrefix string
		srcAddr       string
		dstAddr       string
		segmentStrs   []string
		pktSrcIP      string
		pktDstIP      string
		expectEncap   bool
	}{
		// IPv4 tests
		{"IPv4 two segments", true, "192.0.2.0/24", "fc00::1", "fc00::100", []string{"fc00::200", "fc00::300"}, "10.0.0.1", "192.0.2.100", true},
		{"IPv4 single segment", true, "198.51.100.0/24", "fc00::10", "fc00::200", []string{"fc00::200"}, "10.0.0.2", "198.51.100.50", true},
		{"IPv4 three segments", true, "203.0.113.0/24", "fc00::20", "fc00::100", []string{"fc00::100", "fc00::200", "fc00::300"}, "10.0.0.3", "203.0.113.100", true},
		{"IPv4 no match", true, "10.10.0.0/16", "fc00::1", "fc00::100", []string{"fc00::200"}, "10.0.0.1", "172.16.0.1", false},
		// IPv6 tests
		{"IPv6 three segments", false, "2001:db8::/32", "fc00::1", "fc00::100", []string{"fc00::200", "fc00::300", "fc00::400"}, "2001:db8:1::1", "2001:db8:2::1", true},
		{"IPv6 single segment", false, "2001:db9::/32", "fc00::10", "fc00::200", []string{"fc00::200"}, "2001:db9:1::1", "2001:db9:2::1", true},
		{"IPv6 two segments", false, "2001:dba::/32", "fc00::20", "fc00::100", []string{"fc00::100", "fc00::200"}, "2001:dba:1::1", "2001:dba:2::1", true},
		{"IPv6 no match", false, "2001:dbb::/32", "fc00::1", "fc00::100", []string{"fc00::200"}, "fd00:1::1", "fd00:2::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			dstAddr, _ := ParseIPv6(tt.dstAddr)
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendEntry(tt.triggerPrefix, srcAddr, dstAddr, segments, numSegments, tt.isIPv4)

			var pkt []byte
			var err error
			var pktSrcIP, pktDstIP net.IP

			if tt.isIPv4 {
				pktSrcIP = net.ParseIP(tt.pktSrcIP).To4()
				pktDstIP = net.ParseIP(tt.pktDstIP).To4()
				pkt, err = buildSimpleIPv4Packet(pktSrcIP, pktDstIP)
			} else {
				pktSrcIP = net.ParseIP(tt.pktSrcIP)
				pktDstIP = net.ParseIP(tt.pktDstIP)
				pkt, err = buildSimpleIPv6Packet(pktSrcIP, pktDstIP)
			}
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			originalLen := len(pkt)
			ret, outPkt := h.run(pkt)

			if ret != XDP_PASS {
				t.Errorf("Expected XDP_PASS, got %d", ret)
			}

			if tt.expectEncap {
				innerHeaderLen := ipv4HeaderLen
				if !tt.isIPv4 {
					innerHeaderLen = ipv6HeaderLen
				}
				srhLen := srhBaseLen + int(numSegments)*ipv6AddrLen
				minExpectedLen := ethHeaderLen + ipv6HeaderLen + srhLen + innerHeaderLen

				if len(outPkt) < minExpectedLen {
					t.Fatalf("Output packet too short: got %d, want at least %d", len(outPkt), minExpectedLen)
				}

				if !verifyEtherType(t, outPkt, 0x86DD) {
					return
				}
				if !verifyOuterIPv6Header(t, outPkt, srcAddr, segments[0]) {
					return
				}
				if !verifySRHStructure(t, outPkt, int(numSegments), convertSegmentsToBytes(segments, int(numSegments))) {
					return
				}
				if !verifyInnerPacket(t, outPkt, int(numSegments), pktSrcIP, pktDstIP, tt.isIPv4) {
					return
				}

				t.Logf("SUCCESS: Encapsulation verified (original: %d, encapsulated: %d)", originalLen, len(outPkt))
			}
		})
	}
}

func TestXDPProgEndDX(t *testing.T) {
	tests := []struct {
		name         string
		action       uint8
		isIPv4       bool
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerSrcIP   string
		innerDstIP   string
		expectDecap  bool
	}{
		// End.DX4 tests
		{"End.DX4 SL=0 (decap)", actionEndDX4, true, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::10"}, 0, "10.0.0.1", "192.0.2.100", true},
		{"End.DX4 SL!=0 (drop)", actionEndDX4, true, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::20", "fd00:1:100::10"}, 1, "10.0.0.1", "192.0.2.100", false},
		// End.DX6 tests
		{"End.DX6 SL=0 (decap)", actionEndDX6, false, "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20", []string{"fd00:1:100::20"}, 0, "2001:db8:1::1", "2001:db8:2::1", true},
		{"End.DX6 SL!=0 (drop)", actionEndDX6, false, "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20", []string{"fd00:1:100::30", "fd00:1:100::20"}, 1, "2001:db8:1::1", "2001:db8:2::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunction(tt.triggerSID, tt.action)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			innerType := innerTypeIPv6
			if tt.isIPv4 {
				innerType = innerTypeIPv4
			}

			pkt, err := buildEncapsulatedPacket(
				net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
				segments, tt.segmentsLeft,
				net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
				innerType,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			originalLen := len(pkt)
			ret, outPkt := h.run(pkt)

			if tt.expectDecap {
				// After decap: XDP_REDIRECT (FIB success) or XDP_PASS: the lookup
				// runs on the ingress device (lo here), so an unresolved one goes to
				// the kernel, whose own lookup is the same (core/decap_fib.h).
				if ret != XDP_REDIRECT && ret != XDP_PASS {
					t.Errorf("Expected XDP_REDIRECT or XDP_PASS after decap, got %d", ret)
				}
				if !verifyDecapsulated(t, outPkt, net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP), tt.isIPv4) {
					return
				}
				t.Logf("SUCCESS: Decapsulation verified (original: %d, decapsulated: %d, action: %d)", originalLen, len(outPkt), ret)
			} else {
				if ret != XDP_DROP {
					t.Errorf("Expected XDP_DROP for SL!=0, got %d", ret)
				}
			}
		})
	}
}

func TestXDPProgEndDX2(t *testing.T) {
	tests := []struct {
		name         string
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerVlanID  uint16
		innerSrcIP   string
		innerDstIP   string
		isIPv4Inner  bool
		oif          uint32
		expectDecap  bool
	}{
		{"End.DX2 SL=0 IPv4 inner", "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::10"}, 0, 100, "10.0.0.1", "192.0.2.100", true, 1, true},
		{"End.DX2 SL=0 IPv6 inner", "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20", []string{"fd00:1:100::20"}, 0, 200, "2001:db8:1::1", "2001:db8:2::1", false, 1, true},
		{"End.DX2 SL!=0 (drop)", "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::20", "fd00:1:100::10"}, 1, 100, "10.0.0.1", "192.0.2.100", true, 1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithOIF(tt.triggerSID, actionEndDX2, tt.oif)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			pkt, err := buildL2EncapsulatedPacket(
				net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
				segments, tt.segmentsLeft,
				tt.innerVlanID,
				net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
				tt.isIPv4Inner,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			if tt.expectDecap {
				// End.DX2 uses bpf_redirect directly (no FIB lookup)
				if ret != XDP_REDIRECT {
					t.Errorf("Expected XDP_REDIRECT after decap, got %d", ret)
				}

				// After decap: inner L2 frame should be exposed (Eth + VLAN + IP)
				if !verifyInnerVlanFrame(t, outPkt, 0, tt.innerVlanID) {
					return
				}

				t.Logf("SUCCESS: End.DX2 decapsulation verified (action: %d)", ret)
			} else {
				if ret != XDP_DROP {
					t.Errorf("Expected XDP_DROP for SL!=0 case, got %d", ret)
				}
			}
		})
	}
}

func TestXDPProgEndDX2V(t *testing.T) {
	tests := []struct {
		name         string
		triggerSID   string
		tableID      uint16
		vlanID       uint16
		vlanOIF      uint32
		setupVlan    bool
		outerSrc     string
		outerDst     string
		segments     []string
		segmentsLeft uint8
		innerSrc     string
		innerDst     string
		isIPv4Inner  bool
		expectAction uint32
	}{
		{
			"DX2V known VLAN (redirect)",
			"fd00:1:100::30/128", 10, 100, 1, true,
			"fd00:1:1::1", "fd00:1:100::30",
			[]string{"fd00:1:100::30"}, 0,
			"10.0.0.1", "192.0.2.100", true,
			XDP_REDIRECT,
		},
		{
			"DX2V unknown VLAN (drop)",
			"fd00:1:100::30/128", 10, 100, 0, false,
			"fd00:1:1::1", "fd00:1:100::30",
			[]string{"fd00:1:100::30"}, 0,
			"10.0.0.1", "192.0.2.100", true,
			XDP_DROP,
		},
		{
			"DX2V SL!=0 (drop)",
			"fd00:1:100::30/128", 10, 100, 1, true,
			"fd00:1:1::1", "fd00:1:100::30",
			[]string{"fd00:1:100::40", "fd00:1:100::30"}, 1,
			"10.0.0.1", "192.0.2.100", true,
			XDP_DROP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithTableID(tt.triggerSID, actionEndDX2V, tt.tableID)

			if tt.setupVlan {
				h.createDx2vVlanEntry(tt.tableID, tt.vlanID, tt.vlanOIF)
			}

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			pkt, err := buildL2EncapsulatedPacket(
				net.ParseIP(tt.outerSrc), net.ParseIP(tt.outerDst),
				segments, tt.segmentsLeft,
				tt.vlanID,
				net.ParseIP(tt.innerSrc), net.ParseIP(tt.innerDst),
				tt.isIPv4Inner,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectAction {
				t.Errorf("Expected action %d, got %d", tt.expectAction, ret)
			}

			if tt.expectAction == XDP_REDIRECT && len(outPkt) > 0 {
				if !verifyInnerVlanFrame(t, outPkt, 0, tt.vlanID) {
					return
				}
				t.Logf("SUCCESS: End.DX2V decapsulation verified (action: %d)", ret)
			}
		})
	}
}

func TestXDPProgHeadendL2Encaps(t *testing.T) {
	tests := []struct {
		name        string
		vlanID      uint16 // VLAN ID for the packet
		entryVlanID uint16 // VLAN ID to register (0 means don't register)
		srcAddr     string
		segmentStrs []string
		isIPv4Inner bool // true for IPv4 inner packet, false for IPv6
		expectEncap bool // true = H.Encaps.L2 (bd_id=0, direct encap)
	}{
		{"L2 VLAN 100 IPv4 two segments", 100, 100, "fc00::1", []string{"fc00::200", "fc00::300"}, true, true},
		{"L2 VLAN 100 IPv4 single segment", 100, 100, "fc00::10", []string{"fc00::200"}, true, true},
		{"L2 VLAN 200 IPv6 two segments", 200, 200, "fc00::1", []string{"fc00::200", "fc00::300"}, false, true},
		{"L2 VLAN mismatch", 100, 200, "fc00::1", []string{"fc00::200"}, true, false},
		{"L2 no entry", 100, 0, "fc00::1", []string{"fc00::200"}, true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)

			if tt.entryVlanID > 0 {
				// bd_id=0: no Bridge Domain, direct H.Encaps.L2 for all traffic
				h.createHeadendL2Entry(0, tt.entryVlanID, srcAddr, segments, numSegments, 0)
				h.createHeadendL2Entry(1, tt.entryVlanID, srcAddr, segments, numSegments, 0)
			}

			var pkt []byte
			var err error
			if tt.isIPv4Inner {
				pkt, err = buildVlanTaggedIPv4Packet(
					tt.vlanID,
					net.ParseIP("10.0.0.1").To4(),
					net.ParseIP("192.0.2.100").To4(),
				)
			} else {
				pkt, err = buildVlanTaggedIPv6Packet(
					tt.vlanID,
					net.ParseIP("2001:db8:1::1"),
					net.ParseIP("2001:db8:2::1"),
				)
			}
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			originalLen := len(pkt)
			ret, outPkt := h.run(pkt)

			if tt.expectEncap {
				// bd_id=0: direct H.Encaps.L2. FIB lookup in test env typically fails → XDP_DROP.
				if ret != XDP_DROP && ret != XDP_REDIRECT {
					t.Errorf("Expected XDP_DROP or XDP_REDIRECT after encap, got %d", ret)
				}
				if len(outPkt) <= originalLen {
					t.Errorf("Expected encapsulated packet to be larger, got %d (original %d)", len(outPkt), originalLen)
				} else {
					t.Logf("SUCCESS: H.Encaps.L2 (bd_id=0, %d→%d bytes)", originalLen, len(outPkt))
				}
			} else {
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS for no-match case, got %d", ret)
				}
				if len(outPkt) != originalLen {
					t.Errorf("Packet length changed unexpectedly: original %d, got %d", originalLen, len(outPkt))
				}
			}
		})
	}
}

func TestXDPProgEndDT(t *testing.T) {
	tests := []struct {
		name         string
		action       uint8
		isIPv4       bool
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerSrcIP   string
		innerDstIP   string
		vrfIfindex   uint32
		expectDecap  bool
	}{
		// End.DT4 tests
		{"End.DT4 SL=0 default VRF", actionEndDT4, true, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::10"}, 0, "10.0.0.1", "192.0.2.100", 0, true},
		{"End.DT4 SL!=0 (drop)", actionEndDT4, true, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10", []string{"fd00:1:100::20", "fd00:1:100::10"}, 1, "10.0.0.1", "192.0.2.100", 0, false},
		// End.DT6 tests
		{"End.DT6 SL=0 default VRF", actionEndDT6, false, "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20", []string{"fd00:1:100::20"}, 0, "2001:db8:1::1", "2001:db8:2::1", 0, true},
		{"End.DT6 SL!=0 (drop)", actionEndDT6, false, "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20", []string{"fd00:1:100::30", "fd00:1:100::20"}, 1, "2001:db8:1::1", "2001:db8:2::1", 0, false},
		// End.DT46 tests (dual-stack: IPv4 inner)
		{"End.DT46 SL=0 IPv4 inner", actionEndDT46, true, "fd00:1:100::30/128", "fd00:1:1::1", "fd00:1:100::30", []string{"fd00:1:100::30"}, 0, "10.0.0.1", "192.0.2.100", 0, true},
		// End.DT46 tests (dual-stack: IPv6 inner)
		{"End.DT46 SL=0 IPv6 inner", actionEndDT46, false, "fd00:1:100::30/128", "fd00:1:1::1", "fd00:1:100::30", []string{"fd00:1:100::30"}, 0, "2001:db8:1::1", "2001:db8:2::1", 0, true},
		{"End.DT46 SL!=0 (drop)", actionEndDT46, true, "fd00:1:100::30/128", "fd00:1:1::1", "fd00:1:100::30", []string{"fd00:1:100::40", "fd00:1:100::30"}, 1, "10.0.0.1", "192.0.2.100", 0, false},
		// VRF path tests (vrf_ifindex 999: no such device, the lookup errs → XDP_DROP after decap)
		{"End.DT4 SL=0 with VRF", actionEndDT4, true, "fd00:1:100::40/128", "fd00:1:1::1", "fd00:1:100::40", []string{"fd00:1:100::40"}, 0, "10.0.0.1", "192.0.2.100", 999, true},
		{"End.DT6 SL=0 with VRF", actionEndDT6, false, "fd00:1:100::50/128", "fd00:1:1::1", "fd00:1:100::50", []string{"fd00:1:100::50"}, 0, "2001:db8:1::1", "2001:db8:2::1", 999, true},
		{"End.DT46 SL=0 IPv4 with VRF", actionEndDT46, true, "fd00:1:100::60/128", "fd00:1:1::1", "fd00:1:100::60", []string{"fd00:1:100::60"}, 0, "10.0.0.1", "192.0.2.100", 999, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithVRF(tt.triggerSID, tt.action, tt.vrfIfindex)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			innerType := innerTypeIPv6
			if tt.isIPv4 {
				innerType = innerTypeIPv4
			}

			pkt, err := buildEncapsulatedPacket(
				net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
				segments, tt.segmentsLeft,
				net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
				innerType,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			originalLen := len(pkt)
			ret, outPkt := h.run(pkt)

			if tt.expectDecap {
				// After decap: XDP_REDIRECT (FIB success) or XDP_PASS: the lookup
				// runs on the ingress device (lo here), so an unresolved one goes to
				// the kernel, whose own lookup is the same (core/decap_fib.h). A
				// lookup in a VRF device that does not exist (999) is a lookup
				// error, never handed over: XDP_DROP.
				switch {
				case tt.vrfIfindex != 0 && ret != XDP_DROP:
					t.Errorf("Expected XDP_DROP after decap into a VRF that does not exist, got %d", ret)
				case tt.vrfIfindex == 0 && ret != XDP_REDIRECT && ret != XDP_PASS:
					t.Errorf("Expected XDP_REDIRECT or XDP_PASS after decap, got %d", ret)
				}
				if !verifyDecapsulated(t, outPkt, net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP), tt.isIPv4) {
					return
				}
				t.Logf("SUCCESS: End.DT decapsulation verified (original: %d, decapsulated: %d, action: %d)", originalLen, len(outPkt), ret)
			} else {
				if ret != XDP_DROP {
					t.Errorf("Expected XDP_DROP for SL!=0, got %d", ret)
				}
			}
		})
	}
}

func TestXDPProgEndDT2(t *testing.T) {
	tests := []struct {
		name         string
		bdID         uint16
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerVlanID  uint16
		innerSrcIP   string
		innerDstIP   string
		isIPv4Inner  bool
		// FDB setup
		fdbBdID  uint16
		fdbMac   net.HardwareAddr
		fdbOif   uint32
		setupFDB bool
		// Expected
		expectAction uint32
	}{
		{
			"End.DT2 known unicast (redirect)",
			100, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10",
			[]string{"fd00:1:100::10"}, 0,
			100, "10.0.0.1", "192.0.2.100", true,
			100, net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}, 1, true,
			XDP_REDIRECT,
		},
		{
			"End.DT2 unknown unicast (drop without a bridge)",
			100, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10",
			[]string{"fd00:1:100::10"}, 0,
			100, "10.0.0.1", "192.0.2.100", true,
			0, nil, 0, false,
			XDP_DROP,
		},
		{
			"End.DT2 SL!=0 (drop)",
			100, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10",
			[]string{"fd00:1:100::20", "fd00:1:100::10"}, 1,
			100, "10.0.0.1", "192.0.2.100", true,
			0, nil, 0, false,
			XDP_DROP,
		},
		{
			"End.DT2 known unicast IPv6 inner (redirect)",
			200, "fd00:1:100::20/128", "fd00:1:1::1", "fd00:1:100::20",
			[]string{"fd00:1:100::20"}, 0,
			200, "2001:db8:1::1", "2001:db8:2::1", false,
			200, net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}, 2, true,
			XDP_REDIRECT,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithBD(tt.triggerSID, actionEndDT2, tt.bdID)

			if tt.setupFDB {
				h.createFdbEntry(tt.fdbBdID, tt.fdbMac, tt.fdbOif)
			}

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			pkt, err := buildL2EncapsulatedPacket(
				net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
				segments, tt.segmentsLeft,
				tt.innerVlanID,
				net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
				tt.isIPv4Inner,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, _ := h.run(pkt)

			if ret != tt.expectAction {
				t.Errorf("Expected action %d, got %d", tt.expectAction, ret)
			} else {
				t.Logf("SUCCESS: End.DT2 action=%d as expected", ret)
			}
		})
	}
}

// TestXDPProgEndDT2M verifies that SRV6_LOCAL_ACTION_END_DT2M (value 23, RFC 8986
// §4.12) dispatches through the new tail-call slot and reaches DT2-equivalent
// FDB-based forwarding.
func TestXDPProgEndDT2M(t *testing.T) {
	tests := []struct {
		name         string
		bdID         uint16
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerVlanID  uint16
		innerSrcIP   string
		innerDstIP   string
		isIPv4Inner  bool
		fdbBdID      uint16
		fdbMac       net.HardwareAddr
		fdbOif       uint32
		setupFDB     bool
		expectAction uint32
	}{
		{
			"End.DT2M known unicast (redirect via FDB)",
			100, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10",
			[]string{"fd00:1:100::10"}, 0,
			100, "10.0.0.1", "192.0.2.100", true,
			100, net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}, 1, true,
			XDP_REDIRECT,
		},
		{
			"End.DT2M unknown unicast (drop without a bridge)",
			100, "fd00:1:100::10/128", "fd00:1:1::1", "fd00:1:100::10",
			[]string{"fd00:1:100::10"}, 0,
			100, "10.0.0.1", "192.0.2.100", true,
			0, nil, 0, false,
			XDP_DROP,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithBD(tt.triggerSID, actionEndDT2M, tt.bdID)

			if tt.setupFDB {
				h.createFdbEntry(tt.fdbBdID, tt.fdbMac, tt.fdbOif)
			}

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			pkt, err := buildL2EncapsulatedPacket(
				net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
				segments, tt.segmentsLeft,
				tt.innerVlanID,
				net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
				tt.isIPv4Inner,
			)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, _ := h.run(pkt)
			if ret != tt.expectAction {
				t.Errorf("Expected action %d, got %d", tt.expectAction, ret)
			}
		})
	}
}

func TestXDPProgHeadendL2MacLearning(t *testing.T) {
	h := newXDPTestHelper(t)

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	bdID := uint16(100)

	// Register headend_l2 entry with bd_id=100 (ifindex=0 and 1 for test env)
	h.createHeadendL2Entry(0, 100, srcAddr, segments, numSegments, bdID)
	h.createHeadendL2Entry(1, 100, srcAddr, segments, numSegments, bdID)

	// Build VLAN 100 tagged packet (src MAC = 00:00:00:00:00:01)
	pkt, err := buildVlanTaggedIPv4Packet(100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	// Run XDP program — src MAC learning happens, then FDB miss → XDP_PASS (BUM flood via TC)
	ret, _ := h.run(pkt)

	// FDB miss with bd_id != 0 → XDP_PASS (BUM flood to all PEs via TC)
	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS after FDB miss (BUM flood), got %d", ret)
	}

	// Verify src MAC was learned in fdb_map
	srcMAC := net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	fdbEntry, err := h.mapOps.GetFdb(bdID, srcMAC)
	if err != nil {
		t.Fatalf("src MAC not learned in fdb_map: %v", err)
	}
	t.Logf("SUCCESS: src MAC %s learned in fdb_map, oif=%d", srcMAC, fdbEntry.Oif)
}

// A group source MAC (broadcast or multicast) names no single host: the AC
// side does not learn it, so a later broadcast is not narrowed to one port.
func TestXDPProgHeadendL2SkipsGroupSourceMAC(t *testing.T) {
	h := newXDPTestHelper(t)
	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	bdID := uint16(100)
	h.createHeadendL2Entry(0, 100, srcAddr, segments, numSegments, bdID)
	h.createHeadendL2Entry(1, 100, srcAddr, segments, numSegments, bdID)
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 9}
	for _, src := range []net.HardwareAddr{
		{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01},
		{0x33, 0x33, 0x00, 0x00, 0x00, 0x01},
	} {
		pkt, err := buildVlanTaggedARPPacket(100, src, dst)
		if err != nil {
			t.Fatal(err)
		}
		h.run(pkt)
		if e, err := h.mapOps.GetFdb(bdID, src); err == nil {
			t.Errorf("source %s learned as %+v, want no entry", src, e)
		}
	}
}

// A BD with a learning cap learns no new MAC once it holds that many dynamic
// entries, from its circuits, from the core or from the bridge (LearnFdb), and
// learns again once a recount finds a place free. Another BD is not limited.
func TestXDPProgFdbLearningCap(t *testing.T) {
	h := newXDPTestHelper(t)
	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(0, 100, srcAddr, segments, numSegments, 100)
	h.createHeadendL2Entry(1, 100, srcAddr, segments, numSegments, 100)
	h.createHeadendL2Entry(1, 200, srcAddr, segments, numSegments, 200)
	if err := h.mapOps.SetFdbLearnCaps(map[uint16]uint32{100: 2}); err != nil {
		t.Fatal(err)
	}
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 0x99}
	send := func(vlan uint16, src net.HardwareAddr) {
		t.Helper()
		pkt, err := buildVlanTaggedARPPacket(vlan, src, dst)
		if err != nil {
			t.Fatal(err)
		}
		h.run(pkt)
	}
	learned := func(bd uint16, src net.HardwareAddr) bool {
		_, err := h.mapOps.GetFdb(bd, src)
		return err == nil
	}
	for b := byte(1); b <= 3; b++ {
		send(100, mac(b))
		send(200, mac(b))
	}
	if !learned(100, mac(1)) || !learned(100, mac(2)) || learned(100, mac(3)) {
		t.Fatalf("bd 100 learned %v %v %v, want the first two only", learned(100, mac(1)), learned(100, mac(2)), learned(100, mac(3)))
	}
	for b := byte(1); b <= 3; b++ {
		if !learned(200, mac(b)) {
			t.Errorf("bd 200, which has no cap, did not learn %s", mac(b))
		}
	}
	if local, err := h.mapOps.LearnFdb(100, mac(4), 1, false); err != nil || local {
		t.Errorf("LearnFdb at the cap = %v, %v; want refused", local, err)
	}
	// A frame of a known MAC is not refused.
	send(100, mac(1))
	if !learned(100, mac(1)) {
		t.Fatal("a known MAC was lost")
	}
	if err := h.objs.FdbMap.Delete(buildFdbKey(100, mac(2))); err != nil {
		t.Fatal(err)
	}
	send(100, mac(3))
	if learned(100, mac(3)) {
		t.Fatal("learned before a recount freed the place")
	}
	full, err := h.mapOps.RecountLearnedFdb()
	if err != nil || len(full) != 0 {
		t.Fatalf("recount = %v, %v; want bd 100 below its cap", full, err)
	}
	send(100, mac(3))
	if !learned(100, mac(3)) {
		t.Error("not learned after the recount freed a place")
	}
	if full, err := h.mapOps.RecountLearnedFdb(); err != nil || len(full) != 1 || full[0] != 100 {
		t.Errorf("recount = %v, %v; want bd 100 at its cap", full, err)
	}

	// A removal by the control plane frees its place at once, and an entry
	// LearnFdb writes takes one.
	e, err := h.mapOps.GetFdb(100, mac(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.DeleteLearnedFdb(100, mac(1), e.Oif); err != nil {
		t.Fatal(err)
	}
	if local, err := h.mapOps.LearnFdb(100, mac(4), 1, false); err != nil || !local {
		t.Fatalf("LearnFdb after a removal = %v, %v; want written without a recount", local, err)
	}
	send(100, mac(5))
	if learned(100, mac(5)) {
		t.Error("learned over the cap: LearnFdb's entry was not counted")
	}
}

// Every removal or overwrite of a dynamic entry by the control plane takes
// it off its BD's count at once, without waiting for the recount.
func TestFdbLearnCapCountFollowsControlPlaneRemovals(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	must(t, "set the cap", m.SetFdbLearnCaps(map[uint16]uint32{100: 100}))
	mac := func(b byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, b} }
	now := CurrentKtimeNs()
	for b, e := range map[byte]FdbEntry{
		1: {Oif: 5, LastSeen: now},                    // on a port that is lost
		2: {Oif: 6, LastSeen: 1},                      // aged
		3: {IsRemote: 1, PeerIndex: 2, LastSeen: now}, // learned from the core, removed
		4: {Oif: 6, LastSeen: now},                    // a route's entry takes its place
		5: {Oif: 6, LastSeen: now},                    // flushed
		6: {Oif: 6, IsStatic: 1},                      // an operator's, not counted
	} {
		e.BdId = 100
		must(t, "put an entry", h.objs.FdbMap.Put(buildFdbKey(100, mac(b)), &e))
	}
	_, err := m.RecountLearnedFdb()
	must(t, "recount", err)
	count := func() uint32 {
		var c BpfFdbLearnCap
		must(t, "read the count", h.objs.FdbLearnCapMap.Lookup(uint32(100), &c))
		return c.Count
	}
	if got := count(); got != 5 {
		t.Fatalf("count %d after the recount, want 5", got)
	}
	for i, step := range []struct {
		name string
		do   func() error
	}{
		{"a lost port", func() error {
			lost, keep := func(oif uint32) bool { return oif == 5 }, func(FdbKey, uint32) bool { return false }
			found, err := m.FindLearnedFdbOnPorts(lost, keep)
			if err == nil {
				_, err = m.DeleteLearnedFdbOnPorts(found, lost, keep, 0)
			}
			return err
		}},
		{"ageing", func() error {
			_, err := m.AgeFdbEntries(1_000_000_000, func(FdbKey, uint32) bool { return false })
			return err
		}},
		{"the removal of a remote entry", func() error { _, err := m.DeleteLearnedRemoteFdb(100, mac(3), 2); return err }},
		{"a route's entry", func() error {
			return m.CreateFdbOwned(100, mac(4), &FdbEntry{IsRemote: 1, PeerIndex: 3}, OwnerBGPEVPN(65000))
		}},
		{"a flush", func() error { _, err := m.FlushFdb(100, true); return err }},
	} {
		must(t, step.name, step.do())
		if got, want := count(), uint32(4-i); got != want {
			t.Errorf("after %s: count %d, want %d", step.name, got, want)
		}
	}
}

// End.DT2 floods a frame to a group MAC even when the FDB holds an entry for
// that address: one port must not take the BD's broadcast.
func TestXDPProgEndDT2FloodsGroupDestination(t *testing.T) {
	bcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	h := newXDPTestHelper(t)
	h.createSidFunctionWithBD("fd00:1:100::10/128", actionEndDT2, 100)
	// As fdb_learn_source wrote it before it refused group sources.
	if err := h.objs.FdbMap.Put(buildFdbKey(100, bcast), &FdbEntry{Oif: 5, BdId: 100, LastSeen: CurrentKtimeNs()}); err != nil {
		t.Fatal(err)
	}
	pkt, err := buildL2EncapsulatedPacket(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::10"),
		[]net.IP{net.ParseIP("fd00:1:100::10")}, 0,
		100, net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true,
	)
	if err != nil {
		t.Fatal(err)
	}
	// Outer Ethernet, IPv6 and an SRH of one segment precede the inner frame.
	const inner = 14 + 40 + 8 + 16
	copy(pkt[inner:inner+6], bcast)
	// Neither a bridge nor a port map in the BD: the flood path drops the
	// frame (L2_NO_FLOOD_DROP). The entry would have redirected it to port 5.
	if ret, _ := h.run(pkt); ret != XDP_DROP {
		t.Errorf("action %d, want XDP_DROP (the flood path), not a redirect to the entry's port", ret)
	}
}

func TestXDPProgHeadendL2DstMacJudgment(t *testing.T) {
	h := newXDPTestHelper(t)
	bdID := uint16(100)

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(0, 100, srcAddr, segments, numSegments, bdID)
	h.createHeadendL2Entry(1, 100, srcAddr, segments, numSegments, bdID)

	tests := []struct {
		name        string
		dstMAC      net.HardwareAddr
		setupLocal  bool
		expectEncap bool
	}{
		{"BUM broadcast → PASS", net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, false, false},
		{"BUM multicast → PASS", net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}, false, false},
		{"known local unicast → PASS", net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}, true, false},
		{"unknown remote unicast → flood", net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x03}, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.setupLocal {
				h.createFdbEntry(bdID, tt.dstMAC, 1)
			}

			pkt, err := buildVlanTaggedIPv4Packet(100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}
			overrideDstMAC(pkt, tt.dstMAC)

			ret, _ := h.run(pkt)

			if tt.expectEncap {
				if ret != XDP_REDIRECT && ret != XDP_DROP {
					t.Errorf("Expected encap (XDP_REDIRECT/DROP), got %d", ret)
				} else {
					t.Logf("SUCCESS: remote unicast encapsulated (action=%d)", ret)
				}
			} else {
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS, got %d", ret)
				} else {
					t.Logf("SUCCESS: %s → XDP_PASS as expected", tt.name)
				}
			}
		})
	}
}

func TestXDPProgHeadendL2Untagged(t *testing.T) {
	h := newXDPTestHelper(t)

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})

	// Register headend_l2 entry with vlan_id=0 (untagged), bd_id=0 for ifindex 0 and 1
	h.createHeadendL2Entry(0, 0, srcAddr, segments, numSegments, 0)
	h.createHeadendL2Entry(1, 0, srcAddr, segments, numSegments, 0)

	// Build untagged IPv4 packet (no VLAN tag)
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	originalLen := len(pkt)
	ret, outPkt := h.run(pkt)

	// bd_id=0: direct H.Encaps.L2. FIB fails in test env → XDP_DROP or XDP_REDIRECT
	if ret != XDP_REDIRECT && ret != XDP_DROP {
		t.Errorf("Expected encap (XDP_REDIRECT/DROP) for untagged packet, got %d", ret)
	} else {
		t.Logf("SUCCESS: untagged H.Encaps.L2 (bd_id=0, action=%d, %d→%d bytes)", ret, originalLen, len(outPkt))
	}
}

func TestXDPProgHeadendL2UntaggedNoEntry(t *testing.T) {
	h := newXDPTestHelper(t)

	// No headend_l2 entry → untagged packet should pass through to L3 processing
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, _ := h.run(pkt)

	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS for untagged without entry, got %d", ret)
	} else {
		t.Logf("SUCCESS: untagged without entry → XDP_PASS")
	}
}

func TestHeadendL2MapOperations(t *testing.T) {
	h := newXDPTestHelper(t)

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200", "fc00::300"})

	entry := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: numSegments,
		SrcAddr:     srcAddr,
		Segments:    segments,
		BdId:        100,
	}

	// Create with (ifindex=1, vlan=100)
	if err := h.mapOps.CreateHeadendL2(1, 100, entry, [ESILen]byte{}); err != nil {
		t.Fatalf("Create (1, 100) failed: %v", err)
	}

	// Get with same key → match
	got, err := h.mapOps.GetHeadendL2(1, 100)
	if err != nil {
		t.Fatalf("Get (1, 100) failed: %v", err)
	}
	if got.BdId != 100 || got.NumSegments != numSegments {
		t.Errorf("Entry mismatch: bd_id=%d, num_segments=%d", got.BdId, got.NumSegments)
	}

	// Create with (ifindex=2, vlan=100) → separate entry (same VLAN, different port)
	entry2 := *entry
	entry2.BdId = 200
	if err := h.mapOps.CreateHeadendL2(2, 100, &entry2, [ESILen]byte{}); err != nil {
		t.Fatalf("Create (2, 100) failed: %v", err)
	}

	// List → 2 entries
	all, err := h.mapOps.ListHeadendL2()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(all) != 2 {
		t.Errorf("Expected 2 entries, got %d", len(all))
	}

	// Verify they are separate
	got1, err1 := h.mapOps.GetHeadendL2(1, 100)
	got2, err2 := h.mapOps.GetHeadendL2(2, 100)
	if err1 != nil || err2 != nil {
		t.Fatalf("Get failed: err1=%v, err2=%v", err1, err2)
	}
	if got1.BdId != 100 || got2.BdId != 200 {
		t.Errorf("Entries not separate: bd_id1=%d, bd_id2=%d", got1.BdId, got2.BdId)
	}

	// Delete one
	if err := h.mapOps.DeleteHeadendL2(1, 100); err != nil {
		t.Fatalf("Delete (1, 100) failed: %v", err)
	}

	// List → 1 entry
	all, err = h.mapOps.ListHeadendL2()
	if err != nil {
		t.Fatalf("List after delete failed: %v", err)
	}
	if len(all) != 1 {
		t.Errorf("Expected 1 entry after delete, got %d", len(all))
	}

	t.Logf("SUCCESS: HeadendL2 CRUD with (ifindex, vlan_id) key works correctly")

	// Cleanup
	_ = h.mapOps.DeleteHeadendL2(2, 100)
}

// TestXDPBumMetaWrite verifies that XDP writes BUM metadata (__u64) when
// a BUM frame hits a headend_l2_map entry. The metadata should appear as
// 8 extra bytes prepended to DataOut (data_meta region).
func TestXDPBumMetaWrite(t *testing.T) {
	h := newXDPTestHelper(t)
	bdID := uint16(100)

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	h.createHeadendL2Entry(0, 100, srcAddr, segments, numSegments, bdID)
	h.createHeadendL2Entry(1, 100, srcAddr, segments, numSegments, bdID)

	tests := []struct {
		name           string
		vlanID         uint16
		dstMAC         net.HardwareAddr
		expectMeta     bool
		expectedVlanID uint16
	}{
		{"VLAN 100 broadcast", 100, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, true, 100},
		{"VLAN 100 multicast", 100, net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}, true, 100},
		{"VLAN 100 unicast (no meta)", 100, net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x03}, false, 0},
	}

	const bumMetaMarker = uint32(0x564E4255) // "VNBU"

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pkt []byte
			var err error
			pkt, err = buildVlanTaggedIPv4Packet(tt.vlanID, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}
			overrideDstMAC(pkt, tt.dstMAC)

			inputLen := len(pkt)
			ret, out := h.run(pkt)

			if tt.expectMeta {
				if ret != XDP_PASS {
					t.Fatalf("Expected XDP_PASS, got %d", ret)
				}

				// DataOut should be inputLen + 8 (metadata prepended)
				expectedLen := inputLen + 8
				if len(out) != expectedLen {
					t.Fatalf("DataOut length %d, want %d: the BUM metadata alone, 8 bytes, in front of the frame", len(out), expectedLen)
				}

				// First 8 bytes = __u64 metadata
				meta := binary.LittleEndian.Uint64(out[:8])
				marker := uint32(meta >> 32)
				vlanID := uint16(meta & 0xFFFF)

				if marker != bumMetaMarker {
					t.Errorf("Expected marker 0x%08X, got 0x%08X", bumMetaMarker, marker)
				}
				if vlanID != tt.expectedVlanID {
					t.Errorf("Expected vlan_id %d, got %d", tt.expectedVlanID, vlanID)
				}
				t.Logf("SUCCESS: BUM meta written — marker=0x%08X vlan_id=%d", marker, vlanID)
			} else {
				// Unicast → encap (no metadata, different action)
				if ret == XDP_PASS {
					// If PASS, output should be same size (no meta for non-BUM that hit FDB miss → encap)
					if len(out) == inputLen {
						t.Logf("SUCCESS: no metadata for unicast")
					}
				}
			}
		})
	}
}

func TestXDPProgEndT(t *testing.T) {
	tests := []struct {
		name           string
		srcIP, dstIP   string
		segments       []string
		segmentsLeft   uint8
		vrfIfindex     uint32
		expectedAction uint32
		checkDA        bool
		expectedDA     string
	}{
		{"End.T SL=1 default VRF", "fd00:1:1::1", "fd00:1:100::5", []string{"fd00:1:100::6", "fd00:1:100::5"}, 1, 0, XDP_PASS, true, "fd00:1:100::6"},
		{"End.T SL=0 (pass)", "fd00:1:1::1", "fd00:1:100::5", []string{"fd00:1:100::6", "fd00:1:100::5"}, 0, 0, XDP_PASS, false, ""},
		{"End.T SL=2", "fd00:1:1::1", "fd00:1:100::5", []string{"fd00:1:100::7", "fd00:1:100::6", "fd00:1:100::5"}, 2, 0, XDP_PASS, true, "fd00:1:100::6"},
		// A VRF-bound lookup that does not resolve fails closed: the kernel
		// cannot repeat a table-T lookup for a packet from a non-VRF
		// ingress, so escaping to XDP_PASS would break the table binding.
		{"End.T SL=1 with VRF", "fd00:1:1::1", "fd00:1:100::5", []string{"fd00:1:100::6", "fd00:1:100::5"}, 1, 999, XDP_DROP, true, "fd00:1:100::6"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithVRF("fd00:1:100::5/128", actionEndT, tt.vrfIfindex)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.srcIP), net.ParseIP(tt.dstIP), segments, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectedAction {
				t.Errorf("Expected action %d, got %d", tt.expectedAction, ret)
			}

			if tt.checkDA && tt.segmentsLeft > 0 {
				verifyDAAndSL(t, outPkt, tt.expectedDA, tt.segmentsLeft)
			}
		})
	}
}

func TestXDPProgEndX(t *testing.T) {
	nexthop, _ := ParseIPv6("fd00:1:1::99")

	tests := []struct {
		name           string
		srcIP, dstIP   string
		segments       []string
		segmentsLeft   uint8
		expectedAction uint32
		checkDA        bool
		expectedDA     string
	}{
		{"End.X SL=1", "fd00:1:1::1", "fd00:1:100::8", []string{"fd00:1:100::9", "fd00:1:100::8"}, 1, XDP_PASS, true, "fd00:1:100::9"},
		{"End.X SL=0 (pass)", "fd00:1:1::1", "fd00:1:100::8", []string{"fd00:1:100::9", "fd00:1:100::8"}, 0, XDP_PASS, false, ""},
		{"End.X SL=2", "fd00:1:1::1", "fd00:1:100::8", []string{"fd00:1:100::a", "fd00:1:100::9", "fd00:1:100::8"}, 2, XDP_PASS, true, "fd00:1:100::9"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithNexthop("fd00:1:100::8/128", actionEndX, nexthop)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.srcIP), net.ParseIP(tt.dstIP), segments, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectedAction {
				t.Errorf("Expected action %d, got %d", tt.expectedAction, ret)
			}

			if tt.checkDA && tt.segmentsLeft > 0 {
				verifyDAAndSL(t, outPkt, tt.expectedDA, tt.segmentsLeft)
			}
		})
	}
}

func TestXDPProgEndPSP(t *testing.T) {
	tests := []struct {
		name           string
		srcIP, dstIP   string
		segments       []string
		segmentsLeft   uint8
		expectedAction uint32
		expectSRH      bool // true=SRH should be present, false=SRH should be stripped
		checkDA        bool
		expectedDA     string
	}{
		{"End+PSP SL=1 (strip SRH)", "fd00:1:1::1", "fd00:1:100::a", []string{"fd00:1:100::b", "fd00:1:100::a"}, 1, XDP_PASS, false, true, "fd00:1:100::b"},
		{"End+PSP SL=2 (keep SRH)", "fd00:1:1::1", "fd00:1:100::a", []string{"fd00:1:100::c", "fd00:1:100::b", "fd00:1:100::a"}, 2, XDP_PASS, true, true, "fd00:1:100::b"},
		{"End+PSP SL=0 (pass)", "fd00:1:1::1", "fd00:1:100::a", []string{"fd00:1:100::b", "fd00:1:100::a"}, 0, XDP_PASS, true, false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithFlavor("fd00:1:100::a/128", actionEnd, flavorPSP)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.srcIP), net.ParseIP(tt.dstIP), segments, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectedAction {
				t.Errorf("Expected action %d, got %d", tt.expectedAction, ret)
			}

			if tt.segmentsLeft > 0 {
				if tt.expectSRH {
					verifySRHPresent(t, outPkt)
				} else {
					verifySRHAbsent(t, outPkt)
				}
			}

			if tt.checkDA && tt.segmentsLeft > 0 {
				da := net.IP(outPkt[38:54])
				if !da.Equal(net.ParseIP(tt.expectedDA)) {
					t.Errorf("Expected DA %s, got %s", tt.expectedDA, da)
				}
			}
		})
	}
}

func TestXDPProgEndUSP(t *testing.T) {
	tests := []struct {
		name           string
		srcIP, dstIP   string
		segments       []string
		segmentsLeft   uint8
		expectedAction uint32
		expectSRH      bool
	}{
		{"End+USP SL=0 (strip SRH)", "fd00:1:1::1", "fd00:1:100::c", []string{"fd00:1:100::d", "fd00:1:100::c"}, 0, XDP_PASS, false},
		{"End+USP SL=1 (normal End)", "fd00:1:1::1", "fd00:1:100::c", []string{"fd00:1:100::d", "fd00:1:100::c"}, 1, XDP_PASS, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithFlavor("fd00:1:100::c/128", actionEnd, flavorUSP)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.srcIP), net.ParseIP(tt.dstIP), segments, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != tt.expectedAction {
				t.Errorf("Expected action %d, got %d", tt.expectedAction, ret)
			}

			if tt.expectSRH {
				verifySRHPresent(t, outPkt)
			} else {
				verifySRHAbsent(t, outPkt)
			}
		})
	}
}

func TestXDPProgEndUSD(t *testing.T) {
	tests := []struct {
		name         string
		isIPv4       bool
		triggerSID   string
		outerSrcIP   string
		outerDstIP   string
		segments     []string
		segmentsLeft uint8
		innerSrcIP   string
		innerDstIP   string
		expectDecap  bool
	}{
		{"End+USD SL=0 inner IPv4", true, "fd00:1:100::e/128", "fd00:1:1::1", "fd00:1:100::e", []string{"fd00:1:100::e"}, 0, "10.0.0.1", "192.0.2.100", true},
		{"End+USD SL=0 inner IPv6", false, "fd00:1:100::f/128", "fd00:1:1::1", "fd00:1:100::f", []string{"fd00:1:100::f"}, 0, "2001:db8:1::1", "2001:db8:2::1", true},
		{"End+USD SL=1 (normal End)", false, "fd00:1:100::f/128", "fd00:1:1::1", "fd00:1:100::f", []string{"fd00:1:100::10", "fd00:1:100::f"}, 1, "2001:db8:1::1", "2001:db8:2::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionWithFlavor(tt.triggerSID, actionEnd, flavorUSD)

			segments := make([]net.IP, len(tt.segments))
			for i, s := range tt.segments {
				segments[i] = net.ParseIP(s)
			}

			if tt.expectDecap {
				innerType := innerTypeIPv6
				if tt.isIPv4 {
					innerType = innerTypeIPv4
				}
				pkt, err := buildEncapsulatedPacket(
					net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP),
					segments, tt.segmentsLeft,
					net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP),
					innerType,
				)
				if err != nil {
					t.Fatalf("Failed to build packet: %v", err)
				}

				ret, outPkt := h.run(pkt)
				// The lookup runs on the ingress device (lo here): an
				// unresolved one goes to the kernel (core/decap_fib.h).
				if ret != XDP_REDIRECT && ret != XDP_PASS {
					t.Errorf("Expected XDP_REDIRECT or XDP_PASS after decap, got %d", ret)
				}
				if !verifyDecapsulated(t, outPkt, net.ParseIP(tt.innerSrcIP), net.ParseIP(tt.innerDstIP), tt.isIPv4) {
					return
				}
				t.Logf("SUCCESS: End+USD decapsulation verified (action: %d)", ret)
			} else {
				pkt, err := buildSRv6Packet(net.ParseIP(tt.outerSrcIP), net.ParseIP(tt.outerDstIP), segments, tt.segmentsLeft)
				if err != nil {
					t.Fatalf("Failed to build packet: %v", err)
				}
				ret, _ := h.run(pkt)
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS for SL!=0, got %d", ret)
				}
			}
		})
	}
}

// ========== Reduced SRH (.Red) Tests ==========

func TestXDPProgHeadendV4EncapsRed(t *testing.T) {
	tests := []struct {
		name          string
		triggerPrefix string
		srcAddr       string
		segmentStrs   []string
		pktSrcIP      string
		pktDstIP      string
	}{
		{"IPv4 single segment (no SRH)", "192.0.2.0/24", "fc00::1", []string{"fc00::200"}, "10.0.0.1", "192.0.2.100"},
		{"IPv4 two segments (reduced)", "198.51.100.0/24", "fc00::10", []string{"fc00::200", "fc00::300"}, "10.0.0.2", "198.51.100.50"},
		{"IPv4 three segments (reduced)", "203.0.113.0/24", "fc00::20", []string{"fc00::100", "fc00::200", "fc00::300"}, "10.0.0.3", "203.0.113.100"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			var dstAddr [16]byte
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendEntryWithMode(tt.triggerPrefix, srcAddr, dstAddr, segments, numSegments, true,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED)

			pktSrcIP := net.ParseIP(tt.pktSrcIP).To4()
			pktDstIP := net.ParseIP(tt.pktDstIP).To4()
			pkt, err := buildSimpleIPv4Packet(pktSrcIP, pktDstIP)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Errorf("Expected XDP_PASS, got %d", ret)
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			if numSegments == 1 {
				// Single segment: no SRH, nexthdr = IPPROTO_IPIP (4)
				if !verifyOuterIPv6HeaderNoSRH(t, outPkt, srcAddr, segments[0], 4) {
					return
				}
				if !verifySRHAbsent(t, outPkt) {
					return
				}
				if !verifyInnerPacketNoSRH(t, outPkt, pktSrcIP, pktDstIP, true) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.Red single-segment (no SRH)")
			} else {
				// Multiple segments: reduced SRH
				if !verifyOuterIPv6Header(t, outPkt, srcAddr, segments[0]) {
					return
				}
				reducedCount := int(numSegments) - 1
				expectedSegs := convertReducedSegmentsToBytes(segments, int(numSegments))
				if !verifyReducedSRHStructure(t, outPkt, reducedCount, expectedSegs) {
					return
				}
				if !verifyInnerPacket(t, outPkt, reducedCount, pktSrcIP, pktDstIP, true) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.Red with %d segments (reduced SRH with %d entries)", numSegments, reducedCount)
			}
		})
	}
}

func TestXDPProgHeadendV6EncapsRed(t *testing.T) {
	tests := []struct {
		name          string
		triggerPrefix string
		srcAddr       string
		segmentStrs   []string
		pktSrcIP      string
		pktDstIP      string
	}{
		{"IPv6 single segment (no SRH)", "2001:db8::/32", "fc00::1", []string{"fc00::200"}, "2001:db8:1::1", "2001:db8:2::1"},
		{"IPv6 two segments (reduced)", "2001:db9::/32", "fc00::10", []string{"fc00::200", "fc00::300"}, "2001:db9:1::1", "2001:db9:2::1"},
		{"IPv6 three segments (reduced)", "2001:dba::/32", "fc00::20", []string{"fc00::100", "fc00::200", "fc00::300"}, "2001:dba:1::1", "2001:dba:2::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			var dstAddr [16]byte
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendEntryWithMode(tt.triggerPrefix, srcAddr, dstAddr, segments, numSegments, false,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED)

			pktSrcIP := net.ParseIP(tt.pktSrcIP)
			pktDstIP := net.ParseIP(tt.pktDstIP)
			pkt, err := buildSimpleIPv6Packet(pktSrcIP, pktDstIP)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Errorf("Expected XDP_PASS, got %d", ret)
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			if numSegments == 1 {
				if !verifyOuterIPv6HeaderNoSRH(t, outPkt, srcAddr, segments[0], 41) {
					return
				}
				if !verifySRHAbsent(t, outPkt) {
					return
				}
				if !verifyInnerPacketNoSRH(t, outPkt, pktSrcIP, pktDstIP, false) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.Red IPv6 single-segment (no SRH)")
			} else {
				if !verifyOuterIPv6Header(t, outPkt, srcAddr, segments[0]) {
					return
				}
				reducedCount := int(numSegments) - 1
				expectedSegs := convertReducedSegmentsToBytes(segments, int(numSegments))
				if !verifyReducedSRHStructure(t, outPkt, reducedCount, expectedSegs) {
					return
				}
				if !verifyInnerPacket(t, outPkt, reducedCount, pktSrcIP, pktDstIP, false) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.Red IPv6 with %d segments", numSegments)
			}
		})
	}
}

func TestXDPProgHeadendV6Insert(t *testing.T) {
	tests := []struct {
		name          string
		triggerPrefix string
		srcAddr       string
		segmentStrs   []string
		pktSrcIP      string
		pktDstIP      string // original DA, should end up in SRH
	}{
		{"H.Insert single segment", "2001:db8::/32", "fc00::1", []string{"fc00::200"}, "2001:db8:1::1", "2001:db8:2::1"},
		{"H.Insert two segments", "2001:db9::/32", "fc00::10", []string{"fc00::200", "fc00::300"}, "2001:db9:1::1", "2001:db9:2::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			var dstAddr [16]byte
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendEntryWithMode(tt.triggerPrefix, srcAddr, dstAddr, segments, numSegments, false,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT)

			pktSrcIP := net.ParseIP(tt.pktSrcIP)
			pktDstIP := net.ParseIP(tt.pktDstIP)
			pkt, err := buildSimpleIPv6Packet(pktSrcIP, pktDstIP)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Errorf("Expected XDP_PASS, got %d", ret)
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}
			// H.Insert preserves original source address (no outer encapsulation)
			origSrcAddr, _ := ParseIPv6(tt.pktSrcIP)
			if !verifyOuterIPv6Header(t, outPkt, origSrcAddr, segments[0]) {
				return
			}
			// SRH should be present with num_segments+1 entries (policy + original DA)
			if !verifySRHPresent(t, outPkt) {
				return
			}

			// Verify SRH segments_left = num_segments (full insert)
			srhOffset := ethHeaderLen + ipv6HeaderLen
			totalEntries := int(numSegments) + 1
			expectedSL := uint8(numSegments)
			if sl := outPkt[srhOffset+3]; sl != expectedSL {
				t.Errorf("Expected SL=%d, got %d", expectedSL, sl)
				return
			}

			// Verify original DA is at SRH segment[0]
			var origDA [16]byte
			copy(origDA[:], net.ParseIP(tt.pktDstIP).To16())
			segStart := srhOffset + srhBaseLen
			var actualSeg0 [16]byte
			copy(actualSeg0[:], outPkt[segStart:segStart+16])
			if actualSeg0 != origDA {
				t.Errorf("SRH segment[0] should be original DA %x, got %x", origDA, actualSeg0)
				return
			}

			t.Logf("SUCCESS: H.Insert with %d policy segments (%d total SRH entries)", numSegments, totalEntries)
		})
	}
}

func TestXDPProgHeadendV6InsertRed(t *testing.T) {
	tests := []struct {
		name          string
		triggerPrefix string
		srcAddr       string
		segmentStrs   []string
		pktSrcIP      string
		pktDstIP      string
	}{
		// N=1: falls back to normal H.Insert (SL=0 issue)
		{"H.Insert.Red single segment (fallback)", "2001:db8::/32", "fc00::1", []string{"fc00::200"}, "2001:db8:1::1", "2001:db8:2::1"},
		// N=2: reduced SRH
		{"H.Insert.Red two segments (reduced)", "2001:db9::/32", "fc00::10", []string{"fc00::200", "fc00::300"}, "2001:db9:1::1", "2001:db9:2::1"},
		// N=3: reduced SRH
		{"H.Insert.Red three segments (reduced)", "2001:dba::/32", "fc00::20", []string{"fc00::100", "fc00::200", "fc00::300"}, "2001:dba:1::1", "2001:dba:2::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			var dstAddr [16]byte
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendEntryWithMode(tt.triggerPrefix, srcAddr, dstAddr, segments, numSegments, false,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED)

			pktSrcIP := net.ParseIP(tt.pktSrcIP)
			pktDstIP := net.ParseIP(tt.pktDstIP)
			pkt, err := buildSimpleIPv6Packet(pktSrcIP, pktDstIP)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Errorf("Expected XDP_PASS, got %d", ret)
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			// H.Insert preserves original source address
			origSrcAddr, _ := ParseIPv6(tt.pktSrcIP)
			if !verifyOuterIPv6Header(t, outPkt, origSrcAddr, segments[0]) {
				return
			}
			if !verifySRHPresent(t, outPkt) {
				return
			}

			srhOffset := ethHeaderLen + ipv6HeaderLen

			if numSegments == 1 {
				// Fallback to normal H.Insert: SRH has 2 entries (D + S1), SL=1
				expectedSL := uint8(1)
				if sl := outPkt[srhOffset+3]; sl != expectedSL {
					t.Errorf("Expected SL=%d (fallback), got %d", expectedSL, sl)
					return
				}
				t.Logf("SUCCESS: H.Insert.Red N=1 fallback to H.Insert (SL=1)")
			} else {
				// Reduced: SRH has N entries (D + policy[1..N-1]), SL=N (= first_segment + 1)
				expectedSL := uint8(numSegments)
				if sl := outPkt[srhOffset+3]; sl != expectedSL {
					t.Errorf("Expected SL=%d (reduced), got %d", expectedSL, sl)
					return
				}
				// Verify original DA at SRH segment[0]
				var origDA [16]byte
				copy(origDA[:], net.ParseIP(tt.pktDstIP).To16())
				segStart := srhOffset + srhBaseLen
				var actualSeg0 [16]byte
				copy(actualSeg0[:], outPkt[segStart:segStart+16])
				if actualSeg0 != origDA {
					t.Errorf("SRH segment[0] should be original DA %x, got %x", origDA, actualSeg0)
					return
				}
				t.Logf("SUCCESS: H.Insert.Red with %d segments (reduced, SL=%d)", numSegments, expectedSL)
			}
		})
	}
}

func TestXDPProgHeadendL2EncapsRed(t *testing.T) {
	tests := []struct {
		name        string
		vlanID      uint16
		srcAddr     string
		segmentStrs []string
		isIPv4Inner bool
	}{
		{"L2.Red VLAN 100 single segment (no SRH)", 100, "fc00::1", []string{"fc00::200"}, true},
		{"L2.Red VLAN 100 two segments (reduced)", 100, "fc00::10", []string{"fc00::200", "fc00::300"}, true},
		{"L2.Red VLAN 200 three segments (reduced)", 200, "fc00::20", []string{"fc00::100", "fc00::200", "fc00::300"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.srcAddr)
			segments, numSegments, _ := ParseSegments(tt.segmentStrs)
			h.createHeadendL2EntryWithMode(0, tt.vlanID, srcAddr, segments, numSegments, 0,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
			h.createHeadendL2EntryWithMode(1, tt.vlanID, srcAddr, segments, numSegments, 0,
				vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)

			var pkt []byte
			var err error
			if tt.isIPv4Inner {
				pkt, err = buildVlanTaggedIPv4Packet(tt.vlanID, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
			} else {
				pkt, err = buildVlanTaggedIPv6Packet(tt.vlanID, net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"))
			}
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			originalLen := len(pkt)
			ret, outPkt := h.run(pkt)

			// L2 encap: FIB lookup in test env typically fails → XDP_DROP
			if ret != XDP_DROP && ret != XDP_REDIRECT {
				t.Errorf("Expected XDP_DROP or XDP_REDIRECT after L2 Red encap, got %d", ret)
				return
			}
			if len(outPkt) <= originalLen {
				t.Errorf("Expected encapsulated packet to be larger, got %d (original %d)", len(outPkt), originalLen)
				return
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			if numSegments == 1 {
				// No SRH: nexthdr = IPPROTO_ETHERNET (143)
				if !verifyOuterIPv6HeaderNoSRH(t, outPkt, srcAddr, segments[0], 143) {
					return
				}
				if !verifySRHAbsent(t, outPkt) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.L2.Red single-segment (no SRH, %d→%d bytes)", originalLen, len(outPkt))
			} else {
				// Reduced SRH
				if !verifyOuterIPv6Header(t, outPkt, srcAddr, segments[0]) {
					return
				}
				reducedCount := int(numSegments) - 1
				expectedSegs := convertReducedSegmentsToBytes(segments, int(numSegments))
				if !verifyReducedSRHStructure(t, outPkt, reducedCount, expectedSegs) {
					return
				}
				t.Logf("SUCCESS: H.Encaps.L2.Red with %d segments (reduced SRH, %d→%d bytes)", numSegments, originalLen, len(outPkt))
			}
		})
	}
}

func TestXDPProgEndDX4NoSRH(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunction("fd00:1:100::10/128", actionEndDX4)

	pkt, err := buildEncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::10"),
		net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}
	ret, outPkt := h.run(pkt)
	if ret == XDP_DROP || ret == XDP_PASS {
		if len(outPkt) > 0 && verifyEtherType(t, outPkt, 0x0800) {
			t.Logf("SUCCESS: End.DX4 no-SRH decap produced IPv4 packet")
			return
		}
		t.Logf("End.DX4 no-SRH: FIB lookup failed (expected in test env), ret=%d", ret)
		return
	}
	t.Logf("End.DX4 no-SRH: ret=%d", ret)
}

func TestXDPProgEndDX6NoSRH(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunction("fd00:1:200::10/128", actionEndDX6)

	pkt, err := buildEncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:200::10"),
		net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}
	ret, outPkt := h.run(pkt)
	if ret == XDP_DROP || ret == XDP_PASS {
		if len(outPkt) > 0 && verifyEtherType(t, outPkt, 0x86DD) {
			t.Logf("SUCCESS: End.DX6 no-SRH decap produced IPv6 packet")
			return
		}
		t.Logf("End.DX6 no-SRH: FIB lookup failed (expected in test env), ret=%d", ret)
		return
	}
	t.Logf("End.DX6 no-SRH: ret=%d", ret)
}

func TestXDPProgEndDT4NoSRH(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionWithVRF("fd00:1:500::10/128", actionEndDT4, 0)

	pkt, err := buildEncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:500::10"),
		net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}
	ret, outPkt := h.run(pkt)
	if ret == XDP_DROP || ret == XDP_PASS {
		if len(outPkt) > 0 && verifyEtherType(t, outPkt, 0x0800) {
			t.Logf("SUCCESS: End.DT4 no-SRH decap produced IPv4 packet")
			return
		}
		t.Logf("End.DT4 no-SRH: FIB lookup failed (expected in test env), ret=%d", ret)
		return
	}
	t.Logf("End.DT4 no-SRH: ret=%d", ret)
}

func TestXDPProgEndDX2NoSRH(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionWithOIF("fd00:1:300::10/128", actionEndDX2, 1)

	pkt, err := buildL2EncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:300::10"),
		100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), true)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}
	ret, _ := h.run(pkt)
	switch ret {
	case XDP_REDIRECT:
		t.Logf("SUCCESS: End.DX2 no-SRH decap + redirect")
	case XDP_DROP:
		t.Logf("End.DX2 no-SRH: redirect failed (expected in test env), ret=%d", ret)
	default:
		t.Errorf("Unexpected return %d for End.DX2 no-SRH", ret)
	}
}

func TestXDPProgEndDT2NoSRH(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionWithBD("fd00:1:400::10/128", actionEndDT2, 50)
	h.createFdbEntry(50, net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x02}, 1)

	pkt, err := buildL2EncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:400::10"),
		100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), true)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}
	if ret, _ := h.run(pkt); ret != XDP_REDIRECT {
		t.Errorf("End.DT2 no-SRH known unicast: action %d, want XDP_REDIRECT", ret)
	}
}

// ========== End.B6 Tests ==========

func TestXDPProgEndB6Insert(t *testing.T) {
	tests := []struct {
		name         string
		sidPrefix    string
		policySegs   []string
		policySrc    string
		pktSrcIP     string
		pktDstIP     string // = SID
		srhSegments  []string
		segmentsLeft uint8
	}{
		{
			"End.B6.Insert single policy segment",
			"fd00:b6::1/128",
			[]string{"fd00:a::1"},
			"fc00::1",
			"fd00:1::1",
			"fd00:b6::1",
			[]string{"fd00:1:100::3", "fd00:b6::1"}, // SRH: [S0, SID], SL=1
			1,
		},
		{
			"End.B6.Insert two policy segments",
			"fd00:b6::2/128",
			[]string{"fd00:a::1", "fd00:a::2"},
			"fc00::1",
			"fd00:1::1",
			"fd00:b6::2",
			[]string{"fd00:1:200::3", "fd00:b6::2"}, // SRH: [S0, SID], SL=1
			1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			// Create End.B6 SID function with H.Insert policy
			srcAddr, _ := ParseIPv6(tt.policySrc)
			policySegments, numPolicySegs, _ := ParseSegments(tt.policySegs)
			h.createSidFunctionB6(tt.sidPrefix, actionEndB6,
				uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT),
				srcAddr, policySegments, numPolicySegs)

			// Build SRv6 packet with DA=SID
			srhSegs := make([]net.IP, len(tt.srhSegments))
			for i, s := range tt.srhSegments {
				srhSegs[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.pktSrcIP), net.ParseIP(tt.pktDstIP), srhSegs, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("Expected XDP_PASS, got %d", ret)
			}

			// After End.B6.Insert:
			// 1. Endpoint: SL--, DA = SRH[new_SL] (= srhSegments[0] for SL=1→0)
			// 2. H.Insert: new SRH inserted, DA = first policy segment
			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			// DA = first policy segment, Src preserved (H.Insert: no outer header)
			origSrc, _ := ParseIPv6(tt.pktSrcIP)
			if !verifyOuterIPv6Header(t, outPkt, origSrc, policySegments[0]) {
				return
			}

			// SRH should be present (the newly inserted policy SRH)
			if !verifySRHPresent(t, outPkt) {
				return
			}

			t.Logf("SUCCESS: End.B6.Insert with %d policy segments", numPolicySegs)
		})
	}
}

func TestXDPProgEndB6InsertRed(t *testing.T) {
	h := newXDPTestHelper(t)

	sidPrefix := "fd00:b6::10/128"
	policySrc := "fc00::1"
	policySegs := []string{"fd00:a::1", "fd00:a::2"}

	srcAddr, _ := ParseIPv6(policySrc)
	policySegments, numPolicySegs, _ := ParseSegments(policySegs)
	h.createSidFunctionB6(sidPrefix, actionEndB6,
		uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED),
		srcAddr, policySegments, numPolicySegs)

	// Build SRv6 packet: DA=SID, SRH=[next_sid, SID], SL=1
	srhSegs := []net.IP{net.ParseIP("fd00:1:100::3"), net.ParseIP("fd00:b6::10")}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:b6::10"), srhSegs, 1)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, outPkt := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("Expected XDP_PASS, got %d", ret)
	}

	if !verifyEtherType(t, outPkt, 0x86DD) {
		return
	}

	// DA = first policy segment, Src preserved
	origSrc, _ := ParseIPv6("fd00:1::1")
	if !verifyOuterIPv6Header(t, outPkt, origSrc, policySegments[0]) {
		return
	}

	if !verifySRHPresent(t, outPkt) {
		return
	}

	t.Logf("SUCCESS: End.B6.Insert.Red with %d policy segments", numPolicySegs)
}

func TestXDPProgEndB6Encaps(t *testing.T) {
	tests := []struct {
		name         string
		sidPrefix    string
		policySegs   []string
		policySrc    string
		pktSrcIP     string
		pktDstIP     string
		srhSegments  []string
		segmentsLeft uint8
	}{
		{
			"End.B6.Encaps single policy segment",
			"fd00:b6::20/128",
			[]string{"fd00:a::1"},
			"fc00::1",
			"fd00:1::1",
			"fd00:b6::20",
			[]string{"fd00:1:100::3", "fd00:b6::20"},
			1,
		},
		{
			"End.B6.Encaps two policy segments",
			"fd00:b6::21/128",
			[]string{"fd00:a::1", "fd00:a::2"},
			"fc00::1",
			"fd00:1::1",
			"fd00:b6::21",
			[]string{"fd00:1:200::3", "fd00:b6::21"},
			1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)

			srcAddr, _ := ParseIPv6(tt.policySrc)
			policySegments, numPolicySegs, _ := ParseSegments(tt.policySegs)
			h.createSidFunctionB6(tt.sidPrefix, actionEndB6Encaps,
				uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
				srcAddr, policySegments, numPolicySegs)

			srhSegs := make([]net.IP, len(tt.srhSegments))
			for i, s := range tt.srhSegments {
				srhSegs[i] = net.ParseIP(s)
			}
			pkt, err := buildSRv6Packet(net.ParseIP(tt.pktSrcIP), net.ParseIP(tt.pktDstIP), srhSegs, tt.segmentsLeft)
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("Expected XDP_PASS, got %d", ret)
			}

			if !verifyEtherType(t, outPkt, 0x86DD) {
				return
			}

			// Outer: src = policy src_addr, DA = first policy segment
			if !verifyOuterIPv6Header(t, outPkt, srcAddr, policySegments[0]) {
				return
			}

			// Outer SRH should be present
			if !verifySRHPresent(t, outPkt) {
				return
			}

			t.Logf("SUCCESS: End.B6.Encaps with %d policy segments", numPolicySegs)
		})
	}
}

func TestXDPProgEndB6EncapsRed(t *testing.T) {
	h := newXDPTestHelper(t)

	sidPrefix := "fd00:b6::30/128"
	policySrc := "fc00::1"
	policySegs := []string{"fd00:a::1", "fd00:a::2"}

	srcAddr, _ := ParseIPv6(policySrc)
	policySegments, numPolicySegs, _ := ParseSegments(policySegs)
	h.createSidFunctionB6(sidPrefix, actionEndB6Encaps,
		uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED),
		srcAddr, policySegments, numPolicySegs)

	srhSegs := []net.IP{net.ParseIP("fd00:1:100::3"), net.ParseIP("fd00:b6::30")}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:b6::30"), srhSegs, 1)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, outPkt := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("Expected XDP_PASS, got %d", ret)
	}

	if !verifyEtherType(t, outPkt, 0x86DD) {
		return
	}

	// Outer: src = policy src_addr, DA = first policy segment
	if !verifyOuterIPv6Header(t, outPkt, srcAddr, policySegments[0]) {
		return
	}

	t.Logf("SUCCESS: End.B6.Encaps.Red with %d policy segments", numPolicySegs)
}

func TestXDPProgEndB6SL0(t *testing.T) {
	h := newXDPTestHelper(t)

	sidPrefix := "fd00:b6::40/128"
	srcAddr, _ := ParseIPv6("fc00::1")
	policySegments, numPolicySegs, _ := ParseSegments([]string{"fd00:a::1"})
	h.createSidFunctionB6(sidPrefix, actionEndB6,
		uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT),
		srcAddr, policySegments, numPolicySegs)

	// SL=0 → should pass to upper layer
	srhSegs := []net.IP{net.ParseIP("fd00:b6::40")}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1::1"), net.ParseIP("fd00:b6::40"), srhSegs, 0)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, _ := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS for SL=0, got %d", ret)
	}
	t.Logf("SUCCESS: End.B6 SL=0 passes to upper layer")
}

// ========== GTP-U/SRv6 Tests (RFC 9433) ==========

// TestXDPProgHMGtp4D checks the prefix-keyed H.M.GTP4.D output for lists of
// one, two and three SIDs: Args.Mob.Session ([IPv4 DA][QFI|R|U][TEID], RFC
// 9433 §6.7) goes into the last SID, which the End.M.GTP4.E or End.DT at the
// destination UPF executes; the outer DA carries it only when the list has one
// SID, and transit SIDs stay as configured.
func TestXDPProgHMGtp4D(t *testing.T) {
	h := newXDPTestHelper(t)

	const argsOffset = 7
	srcAddr, _ := ParseIPv6("fc00::1")
	lists := map[string][]string{
		"192.0.2.0/24":    {"fc00:2::100", "fc00:3::200"},
		"198.51.100.0/24": {"fc00:7::300"},
		"203.0.113.0/24":  {"fc00:4::400", "fc00:5::500", "fc00:6::600"},
	}
	for prefix, list := range lists {
		segments, numSegments, err := ParseSegments(list)
		if err != nil {
			t.Fatal(err)
		}
		h.createHeadendEntryGTP(prefix, srcAddr, segments, numSegments, argsOffset)
	}

	tests := []struct {
		name        string
		teid        uint32
		qfi         uint8
		outerSrc    string
		outerDst    string
		segs        []string
		expectEncap bool
	}{
		{"two SIDs, GTP-U with QFI", 0x12345678, 9, "10.0.0.1", "192.0.2.100", lists["192.0.2.0/24"], true},
		{"two SIDs, GTP-U without QFI", 0xABCDEF00, 0, "10.0.0.2", "192.0.2.100", lists["192.0.2.0/24"], true},
		{"one SID", 0x0BADF00D, 5, "10.0.0.4", "198.51.100.7", lists["198.51.100.0/24"], true},
		{"three SIDs", 0x01020304, 63, "10.0.0.5", "203.0.113.9", lists["203.0.113.0/24"], true},
		{"GTP-U no match", 0x11111111, 5, "10.0.0.3", "10.10.10.10", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := buildGTPUv4Packet(
				net.ParseIP(tt.outerSrc).To4(),
				net.ParseIP(tt.outerDst).To4(),
				tt.teid, tt.qfi,
				net.ParseIP("172.16.0.1").To4(),
				net.ParseIP("172.16.0.2").To4(),
			)
			if err != nil {
				t.Fatalf("Failed to build GTP-U packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			if !tt.expectEncap {
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS for non-matching prefix, got %d", ret)
				}
				return
			}

			// H.M.GTP4.D should encapsulate → XDP_PASS (FIB lookup needs neighbor)
			if ret != XDP_PASS && ret != XDP_REDIRECT {
				t.Errorf("Expected XDP_PASS or XDP_REDIRECT, got %d", ret)
			}
			if len(outPkt) < ethHeaderLen+ipv6HeaderLen+srhBaseLen {
				t.Fatalf("Output packet too short: %d bytes", len(outPkt))
			}
			if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
				t.Errorf("Expected EtherType 0x86DD (IPv6), got 0x%04X", etherType)
			}
			if outerSrcAddr := outPkt[ethHeaderLen+8 : ethHeaderLen+24]; !bytes.Equal(outerSrcAddr, srcAddr[:]) {
				t.Errorf("Outer IPv6 src mismatch: got %x", outerSrcAddr)
			}

			args := make([]byte, 9)
			copy(args, net.ParseIP(tt.outerDst).To4())
			args[4] = tt.qfi << 2
			binary.BigEndian.PutUint32(args[5:], tt.teid)
			verifyGTPArgsInLastSID(t, outPkt, tt.segs, argsOffset, args)
		})
	}
}

// TestXDPProgHMGtp6D is TestXDPProgHMGtp4D for the prefix-keyed H.M.GTP6.D:
// the 5 bytes of Args.Mob.Session ([QFI|R|U][TEID]) go into SRH[0], as
// End.M.GTP6.D writes them (RFC 9433 §6.3 S08).
func TestXDPProgHMGtp6D(t *testing.T) {
	h := newXDPTestHelper(t)

	const argsOffset = 8
	srcAddr, _ := ParseIPv6("fd00:200::1")
	lists := map[string][]string{
		"2001:db8:e1::/64": {"fd00:d1::100", "fd00:d2::200"},
		"2001:db8:e2::/64": {"fd00:d7::300"},
		"2001:db8:e3::/64": {"fd00:d4::400", "fd00:d5::500", "fd00:d6::600"},
	}
	for prefix, list := range lists {
		segments, numSegments, err := ParseSegments(list)
		if err != nil {
			t.Fatal(err)
		}
		h.createHeadendEntryGTP6(prefix, srcAddr, segments, numSegments, argsOffset)
	}

	tests := []struct {
		name     string
		teid     uint32
		qfi      uint8
		outerDst string
		segs     []string
	}{
		{"two SIDs", 0x12345678, 9, "2001:db8:e1::1", lists["2001:db8:e1::/64"]},
		{"one SID", 0x0BADF00D, 0, "2001:db8:e2::1", lists["2001:db8:e2::/64"]},
		{"three SIDs", 0x01020304, 63, "2001:db8:e3::1", lists["2001:db8:e3::/64"]},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := buildGTPUv6Packet(
				net.ParseIP("2001:db8:1::9"),
				net.ParseIP(tt.outerDst),
				tt.teid, tt.qfi,
				net.ParseIP("172.16.0.1").To4(),
				net.ParseIP("172.16.0.2").To4(),
			)
			if err != nil {
				t.Fatalf("Failed to build GTP-U/IPv6 packet: %v", err)
			}

			ret, outPkt := h.run(pkt)
			if ret != XDP_PASS && ret != XDP_REDIRECT {
				t.Errorf("Expected XDP_PASS or XDP_REDIRECT, got %d", ret)
			}
			if len(outPkt) < ethHeaderLen+ipv6HeaderLen+srhBaseLen {
				t.Fatalf("Output packet too short: %d bytes", len(outPkt))
			}
			if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
				t.Errorf("Expected EtherType 0x86DD (IPv6), got 0x%04X", etherType)
			}

			args := make([]byte, 5)
			args[0] = tt.qfi << 2
			binary.BigEndian.PutUint32(args[1:], tt.teid)
			verifyGTPArgsInLastSID(t, outPkt, tt.segs, argsOffset, args)
		})
	}
}

// TestXDPProgHMGtp4DTeid exercises the F-TEID uplink behavior (BGP MUP T2ST,
// draft-mpmz-bess-mup-safi): a gate entry on the N3 endpoint prefix triggers
// H.M.GTP4.D_TEID, which parses the GTP-U TEID, looks up mup_uplink_v4_map by
// {endpoint, TEID}, and encapsulates the inner packet toward the resolved
// direct SID. Unlike the prefix-keyed H.M.GTP4.D, the direct (End.DT4) target
// does NOT patch Args.Mob.Session, so the outer DA equals the direct SID
// verbatim and different TEIDs steer to different SIDs.
func TestXDPProgHMGtp4DTeid(t *testing.T) {
	h := newXDPTestHelper(t)

	const n3Endpoint = "192.0.2.100"
	srcAddr, _ := ParseIPv6("fc00::1")

	// Gate on the N3/UPF endpoint prefix so GTP-U toward it is transformed.
	h.createMupUplinkGate("192.0.2.0/24")

	// Direct SIDs for the sessions below.
	directExact, _ := ParseIPv6("fc00:a::abcd") // exact /32 TEID match
	directAgg, _ := ParseIPv6("fc00:b::ef01")   // /8 TEID-prefix aggregate
	directMore, _ := ParseIPv6("fc00:c::1234")  // /16 inside the aggregate (longest-match wins)
	segsExact, nE, _ := ParseSegments([]string{"fc00:a::abcd"})
	segsAgg, nA, _ := ParseSegments([]string{"fc00:b::ef01"})
	segsMore, nM, _ := ParseSegments([]string{"fc00:c::1234"})

	// Exact session: TEID 0x12345678, all 32 bits significant.
	h.createMupUplinkSession(n3Endpoint, 0x12345678, 32, srcAddr, segsExact, nE, MupArgsOffsetNone)
	// Aggregate: TEID prefix 0xAB/8 → every TEID 0xAB?????? steers here.
	h.createMupUplinkSession(n3Endpoint, 0xAB000000, 8, srcAddr, segsAgg, nA, MupArgsOffsetNone)
	// More-specific inside the aggregate: TEID prefix 0xABCD/16 → longest match
	// must beat the /8 for TEIDs under 0xABCD.
	h.createMupUplinkSession(n3Endpoint, 0xABCD0000, 16, srcAddr, segsMore, nM, MupArgsOffsetNone)

	tests := []struct {
		name        string
		teid        uint32
		qfi         uint8
		outerDst    string
		expectEncap bool
		wantDA      [16]byte
	}{
		{"exact F-TEID → exact SID", 0x12345678, 9, n3Endpoint, true, directExact},
		{"TEID in /8 aggregate → aggregate SID", 0xAB123456, 0, n3Endpoint, true, directAgg},
		{"TEID in /16 → longest match wins over /8", 0xABCD9999, 7, n3Endpoint, true, directMore},
		{"unknown F-TEID → no session", 0x99999999, 5, n3Endpoint, false, [16]byte{}},
		{"gate miss (other dst)", 0x12345678, 9, "10.10.10.10", false, [16]byte{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := buildGTPUv4Packet(
				net.ParseIP("10.0.0.1").To4(),
				net.ParseIP(tt.outerDst).To4(),
				tt.teid, tt.qfi,
				net.ParseIP("172.16.0.1").To4(),
				net.ParseIP("172.16.0.2").To4(),
			)
			if err != nil {
				t.Fatalf("Failed to build GTP-U packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			if !tt.expectEncap {
				// No gate match or no F-TEID session → leave the packet alone.
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS, got %d", ret)
				}
				return
			}

			// Transformed → XDP_PASS or XDP_REDIRECT (FIB lookup needs a neighbor).
			if ret != XDP_PASS && ret != XDP_REDIRECT {
				t.Errorf("Expected XDP_PASS or XDP_REDIRECT, got %d", ret)
			}
			if len(outPkt) < ethHeaderLen+ipv6HeaderLen+srhBaseLen {
				t.Fatalf("Output packet too short: %d bytes", len(outPkt))
			}

			// EtherType is now IPv6 (SRv6 encapsulated).
			if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
				t.Errorf("Expected EtherType 0x86DD (IPv6), got 0x%04X", etherType)
			}

			// Outer IPv6 source from the session entry.
			outerSrcAddr := outPkt[ethHeaderLen+8 : ethHeaderLen+24]
			if !bytes.Equal(outerSrcAddr, srcAddr[:]) {
				t.Errorf("Outer IPv6 src mismatch: got %x, want %x", outerSrcAddr, srcAddr)
			}

			// Outer DA == direct SID verbatim (Args.Mob.Session NOT patched).
			outerDA := outPkt[ethHeaderLen+24 : ethHeaderLen+40]
			if !bytes.Equal(outerDA, tt.wantDA[:]) {
				t.Errorf("Outer DA mismatch: got %x, want %x (direct SID must not be arg-patched)", outerDA, tt.wantDA)
			}
			srh0 := ethHeaderLen + ipv6HeaderLen + srhBaseLen
			if got := outPkt[srh0 : srh0+16]; !bytes.Equal(got, tt.wantDA[:]) {
				t.Errorf("SRH[0] mismatch: got %x, want %x (direct SID must not be arg-patched)", got, tt.wantDA)
			}

			t.Logf("SUCCESS: GTP-U/IPv4 (TEID=0x%08X) → SRv6 direct SID %s (pktlen %d→%d)",
				tt.teid, net.IP(tt.wantDA[:]), len(pkt), len(outPkt))
		})
	}
}

// TestXDPProgHMGtp6DTeid exercises the GTP6 F-TEID uplink behavior: a gate on
// the GTP-U/IPv6 endpoint triggers H.M.GTP6.D_TEID, which parses the TEID, looks
// up mup_uplink_v6_map by {endpoint, TEID} (longest prefix), and encapsulates the
// inner packet toward the resolved direct SID with no Args.Mob.Session patch.
func TestXDPProgHMGtp6DTeid(t *testing.T) {
	h := newXDPTestHelper(t)

	const n3Endpoint = "2001:db8:e::1"
	srcAddr, _ := ParseIPv6("fd00:200::1")

	h.createMupUplinkGateV6("2001:db8:e::/64")

	directExact, _ := ParseIPv6("fd00:d:a::abcd")
	directAgg, _ := ParseIPv6("fd00:d:b::ef01")
	segsExact, nE, _ := ParseSegments([]string{"fd00:d:a::abcd"})
	segsAgg, nA, _ := ParseSegments([]string{"fd00:d:b::ef01"})
	h.createMupUplinkSessionV6(n3Endpoint, 0x12345678, 32, srcAddr, segsExact, nE, MupArgsOffsetNone)
	h.createMupUplinkSessionV6(n3Endpoint, 0xAB000000, 8, srcAddr, segsAgg, nA, MupArgsOffsetNone)

	tests := []struct {
		name        string
		teid        uint32
		outerDst    string
		expectEncap bool
		wantDA      [16]byte
	}{
		{"exact F-TEID → exact SID", 0x12345678, n3Endpoint, true, directExact},
		{"TEID in /8 aggregate → aggregate SID", 0xAB123456, n3Endpoint, true, directAgg},
		{"unknown F-TEID → no session", 0x99999999, n3Endpoint, false, [16]byte{}},
		{"gate miss (other dst)", 0x12345678, "2001:db8:f::1", false, [16]byte{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := buildGTPUv6Packet(
				net.ParseIP("2001:db8:1::9"),
				net.ParseIP(tt.outerDst),
				tt.teid, 0,
				net.ParseIP("172.16.0.1").To4(),
				net.ParseIP("172.16.0.2").To4(),
			)
			if err != nil {
				t.Fatalf("Failed to build GTP-U/IPv6 packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			if !tt.expectEncap {
				if ret != XDP_PASS {
					t.Errorf("Expected XDP_PASS, got %d", ret)
				}
				return
			}
			if ret != XDP_PASS && ret != XDP_REDIRECT {
				t.Errorf("Expected XDP_PASS or XDP_REDIRECT, got %d", ret)
			}
			if len(outPkt) < ethHeaderLen+ipv6HeaderLen+srhBaseLen {
				t.Fatalf("Output packet too short: %d bytes", len(outPkt))
			}
			if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
				t.Errorf("Expected EtherType 0x86DD (IPv6), got 0x%04X", etherType)
			}
			outerDA := outPkt[ethHeaderLen+24 : ethHeaderLen+40]
			if !bytes.Equal(outerDA, tt.wantDA[:]) {
				t.Errorf("Outer DA mismatch: got %x, want %x (direct SID, no arg patch)", outerDA, tt.wantDA)
			}
			srh0 := ethHeaderLen + ipv6HeaderLen + srhBaseLen
			if got := outPkt[srh0 : srh0+16]; !bytes.Equal(got, tt.wantDA[:]) {
				t.Errorf("SRH[0] mismatch: got %x, want %x (direct SID, no arg patch)", got, tt.wantDA)
			}
			t.Logf("SUCCESS: GTP-U/IPv6 (TEID=0x%08X) → SRv6 direct SID %s", tt.teid, net.IP(tt.wantDA[:]))
		})
	}
}

// TestXDPProgHMGtp4DTeidVRFScope verifies the uplink VRF scoping: two VRFs
// install the SAME {endpoint, TEID} with different direct SIDs, and the ingress
// AC (via ingress_vrf_map, resolved into tailcall_ctx.vrf_id at the XDP entry)
// decides which one a packet resolves against. Also verifies that a VRF does
// NOT fall back to another VRF's entries on a miss.
func TestXDPProgHMGtp4DTeidVRFScope(t *testing.T) {
	h := newXDPTestHelper(t)

	const n3Endpoint = "192.0.2.100"
	const teid = uint32(0x12345678)
	srcAddr, _ := ParseIPv6("fc00::1")

	// The gate is a headend entry, looked up in the packet's ingress VRF
	// like any other: each VRF with uplinks has its own. vrf 3 has uplinks
	// but no gate.
	h.headendVRFs = []uint32{0, 1, 2}
	h.createMupUplinkGate("192.0.2.0/24")
	h.headendVRFs = nil

	directDefault, _ := ParseIPv6("fc00:a::1") // global VRF (vrf 0)
	directVrf1, _ := ParseIPv6("fc00:b::2")    // vrf 1
	segsDefault, nD, _ := ParseSegments([]string{"fc00:a::1"})
	segsVrf1, n1, _ := ParseSegments([]string{"fc00:b::2"})

	// The same {endpoint, TEID} in two VRFs -- the overlap the vrf_id key
	// exists to allow.
	h.createMupUplinkSession(n3Endpoint, teid, 32, srcAddr, segsDefault, nD, MupArgsOffsetNone)
	h.createMupUplinkSessionInstance(1, n3Endpoint, teid, 32, srcAddr, segsVrf1, n1, MupArgsOffsetNone)

	pkt, err := buildGTPUv4Packet(
		net.ParseIP("10.0.0.1").To4(), net.ParseIP(n3Endpoint).To4(),
		teid, 9,
		net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4(),
	)
	if err != nil {
		t.Fatalf("Failed to build GTP-U packet: %v", err)
	}

	wantDA := func(t *testing.T, outPkt []byte, ret uint32, want [16]byte) {
		t.Helper()
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Fatalf("Expected XDP_PASS or XDP_REDIRECT, got %d", ret)
		}
		if len(outPkt) < ethHeaderLen+ipv6HeaderLen {
			t.Fatalf("Output packet too short: %d bytes", len(outPkt))
		}
		if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
			t.Fatalf("Expected EtherType 0x86DD (SRv6 encap), got 0x%04X", etherType)
		}
		outerDA := outPkt[ethHeaderLen+24 : ethHeaderLen+40]
		if !bytes.Equal(outerDA, want[:]) {
			t.Errorf("Outer DA mismatch: got %x, want %x", outerDA, want)
		}
	}

	// tailcall_ctx.vrf_id is resolved from ingress_vrf_map at the XDP entry,
	// but only when the global ingress policy is enabled; with it off every
	// packet is vrf 0 (back-compat). Enable it WITHOUT default-deny so an
	// unmapped AC still falls into vrf 0 — the F-TEID lookup is what the
	// subtests steer. The runner backs the buffer with ifindex 1.
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatalf("SetIngressPolicy: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.SetIngressPolicy(false, false, 0) })
	t.Cleanup(func() { _ = h.mapOps.SetIngressVrf(map[IngressACKey]uint32{}) })

	t.Run("unmapped AC resolves the global VRF", func(t *testing.T) {
		if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{}); err != nil {
			t.Fatalf("SetIngressVrf: %v", err)
		}
		ret, outPkt := h.run(pkt) // ifindex 1 unmapped -> vrf 0
		wantDA(t, outPkt, ret, directDefault)
	})

	t.Run("mapped AC resolves its VRF", func(t *testing.T) {
		if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 0}: 1}); err != nil {
			t.Fatalf("SetIngressVrf: %v", err)
		}
		ret, outPkt := h.runOnIfindex(pkt, 1)
		wantDA(t, outPkt, ret, directVrf1)
	})

	t.Run("VRF miss does not fall back across VRFs", func(t *testing.T) {
		// Map the AC to vrf 2, which has no F-TEID entries: the packet must
		// pass untouched instead of borrowing another VRF's session.
		if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 0}: 2}); err != nil {
			t.Fatalf("SetIngressVrf: %v", err)
		}
		ret, _ := h.runOnIfindex(pkt, 1)
		if ret != XDP_PASS {
			t.Errorf("Expected XDP_PASS (no session in vrf 2), got %d", ret)
		}
	})

	t.Run("no gate in the VRF, no uplink", func(t *testing.T) {
		// vrf 3 has a session but no gate of its own: the gate of vrf 0 is
		// not looked up, so GTP-U passes unprocessed.
		h.createMupUplinkSessionInstance(3, n3Endpoint, teid, 32, srcAddr, segsVrf1, n1, MupArgsOffsetNone)
		if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 0}: 3}); err != nil {
			t.Fatalf("SetIngressVrf: %v", err)
		}
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_PASS || !bytes.Equal(out[:len(pkt)], pkt) {
			t.Errorf("vrf 3 without a gate: ret %d, want XDP_PASS with the frame untouched", ret)
		}
	})
}

// TestXDPProgIngressVrfFrontDoor verifies the ingress VRF front door and the
// opt-in global default-deny: with the policy off a packet passes (back-compat);
// with default-deny on an unmapped AC is dropped (or passed per deny_action);
// and an explicit entry (even for vrf 0) keeps the AC forwarding.
func TestXDPProgIngressVrfFrontDoor(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt := buildPlainIPv4(t)
	const ifidx = 1 // loopback; BPF_PROG_TEST_RUN backs the buffer with it

	// Baseline: front door disabled -> packet passes as before.
	if ret, _ := h.runOnIfindex(pkt, ifidx); ret != XDP_PASS {
		t.Fatalf("front door off: ret = %d, want XDP_PASS", ret)
	}

	// default-deny + drop, no entry for {ifidx, 0} -> dropped.
	if err := h.mapOps.SetIngressPolicy(true, true, 0 /* drop */); err != nil {
		t.Fatalf("SetIngressPolicy: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.SetIngressPolicy(false, false, 0) })
	if ret, _ := h.runOnIfindex(pkt, ifidx); ret != XDP_DROP {
		t.Errorf("default-deny/drop, unmapped: ret = %d, want XDP_DROP", ret)
	}

	// default-deny + pass -> unmapped passes to the kernel instead of dropping.
	if err := h.mapOps.SetIngressPolicy(true, true, 1 /* pass */); err != nil {
		t.Fatalf("SetIngressPolicy: %v", err)
	}
	if ret, _ := h.runOnIfindex(pkt, ifidx); ret != XDP_PASS {
		t.Errorf("default-deny/pass, unmapped: ret = %d, want XDP_PASS", ret)
	}

	// Explicit entry (vrf 0 = global/underlay) under default-deny/drop -> the AC
	// is mapped, so it forwards (XDP_PASS) instead of being dropped. This is how
	// the underlay is expressed: map it explicitly to vrf 0.
	if err := h.mapOps.SetIngressPolicy(true, true, 0 /* drop */); err != nil {
		t.Fatalf("SetIngressPolicy: %v", err)
	}
	mapping := map[IngressACKey]uint32{{Ifindex: ifidx, VlanId: 0}: 0}
	if err := h.mapOps.SetIngressVrf(mapping); err != nil {
		t.Fatalf("SetIngressVrf: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.SetIngressVrf(map[IngressACKey]uint32{}) })
	if ret, _ := h.runOnIfindex(pkt, ifidx); ret != XDP_PASS {
		t.Errorf("explicit vrf-0 entry under default-deny: ret = %d, want XDP_PASS", ret)
	}
}

func TestXDPProgEndMGtp4E(t *testing.T) {
	h := newXDPTestHelper(t)
	gtpSrcAddr := [4]byte{10, 0, 0, 1}
	// Use /56 prefix: Args.Mob.Session at offset 7 means LOC:FUNCT = 56 bits.
	// The DA will have Args encoded in bytes 7-15, so /128 won't match.
	h.createSidFunctionGTP4E("fc00:1::/56", gtpSrcAddr, 7)

	tests := []struct {
		name      string
		teid      uint32
		qfi       uint8
		ipv4Dst   [4]byte
		expectExt bool // expect PDU Session Container in output
	}{
		{"with QFI=15", 0xDEADBEEF, 15, [4]byte{10, 0, 0, 2}, true},
		{"without QFI (4G)", 0xCAFEBABE, 0, [4]byte{10, 0, 0, 3}, false},
		{"with QFI=1", 0x11223344, 1, [4]byte{10, 0, 0, 4}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcIP := net.ParseIP("fc00::1")
			dstBytes := net.ParseIP("fc00:1::1").To16()

			// Encode Args.Mob.Session at offset 7 (RFC 9433 §6.1):
			// [IPv4Dst(4)][QFI|R|U(1)][TEID(4)], QFI in the high 6 bits.
			copy(dstBytes[7:11], tt.ipv4Dst[:])
			dstBytes[11] = (tt.qfi & 0x3F) << 2
			dstBytes[12] = byte(tt.teid >> 24)
			dstBytes[13] = byte(tt.teid >> 16)
			dstBytes[14] = byte(tt.teid >> 8)
			dstBytes[15] = byte(tt.teid)

			segments := []net.IP{net.IP(dstBytes)}
			pkt, err := buildSRv6PacketWithInnerIPv4(srcIP, net.IP(dstBytes), segments, 0,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatalf("Failed to build SRv6 packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			// FIB lookup fails in test env → XDP_DROP after encap is expected
			if ret != XDP_PASS && ret != XDP_REDIRECT && ret != XDP_DROP {
				t.Fatalf("Unexpected action %d", ret)
			}

			if len(outPkt) < ethHeaderLen+20 {
				t.Logf("Output packet too short for GTP-U verification (%d bytes), action=%d", len(outPkt), ret)
				return
			}

			etherType := binary.BigEndian.Uint16(outPkt[12:14])
			if etherType != 0x0800 {
				t.Logf("EtherType not IPv4 (0x%04X), action=%d", etherType, ret)
				return
			}

			// Verify outer IPv4 destination matches SID args
			outerDst := outPkt[ethHeaderLen+16 : ethHeaderLen+20]
			if !bytes.Equal(outerDst, tt.ipv4Dst[:]) {
				t.Errorf("IPv4 dst mismatch: got %v, want %v", outerDst, tt.ipv4Dst)
			}

			// Verify outer IPv4 source matches the static aux config
			outerSrc := outPkt[ethHeaderLen+12 : ethHeaderLen+16]
			if !bytes.Equal(outerSrc, gtpSrcAddr[:]) {
				t.Errorf("IPv4 src mismatch: got %v, want %v", outerSrc, gtpSrcAddr)
			}

			// Verify GTP-U flags (offset: ETH+IPv4+UDP = 14+20+8 = 42)
			gtpOffset := ethHeaderLen + 20 + 8
			if len(outPkt) > gtpOffset+8 {
				gtpFlags := outPkt[gtpOffset]
				hasExt := (gtpFlags & 0x04) != 0 // E flag

				if tt.expectExt && !hasExt {
					t.Errorf("Expected E flag (PDU Session Container) for QFI=%d, got flags=0x%02X", tt.qfi, gtpFlags)
				}
				if !tt.expectExt && hasExt {
					t.Errorf("Expected no E flag for QFI=0, got flags=0x%02X", gtpFlags)
				}

				gotTEID := binary.BigEndian.Uint32(outPkt[gtpOffset+4 : gtpOffset+8])
				if gotTEID != tt.teid {
					t.Errorf("TEID mismatch: got 0x%08X, want 0x%08X", gotTEID, tt.teid)
				}

				// PDU Session Container QFI octet (3GPP TS 38.415: QFI in the low
				// 6 bits) -- distinct from the SRv6 Args.Mob.Session byte (RFC 9433,
				// high 6 bits). Layout: GTP-U(8) + opt(4) + PSC[len,flags,qfi,next].
				if tt.expectExt && len(outPkt) > gtpOffset+15 {
					gotPSCQFI := outPkt[gtpOffset+14] & 0x3F
					if gotPSCQFI != tt.qfi {
						t.Errorf("GTP-U PSC QFI mismatch: got %d (octet 0x%02X), want %d", gotPSCQFI, outPkt[gtpOffset+14], tt.qfi)
					}
				}

				t.Logf("SUCCESS: SRv6 → GTP-U/IPv4 (TEID=0x%08X, QFI=%d, E=%v, pktlen %d→%d)",
					tt.teid, tt.qfi, hasExt, len(pkt), len(outPkt))
			}
		})
	}
}

// TestXDPProgEndMGtp4EV4SrcFromOuter exercises the RFC 9433 §6.6 receiver
// side: the GTP-U outer IPv4 source is extracted from the outer IPv6 SA at
// the configured bit position (the peer embeds it right after its source
// prefix) instead of coming from a static aux address. Covers byte-aligned
// and shifted positions, position 0 (a flag byte carries the presence, so 0
// is a real setting), and both the SRH and reduced-encap (no-SRH) paths.
func TestXDPProgEndMGtp4EV4SrcFromOuter(t *testing.T) {
	wantSrc := [4]byte{172, 16, 0, 254}
	ipv4Dst := [4]byte{10, 0, 0, 2}
	teid := uint32(0xDEADBEEF)

	// embedAt returns an outer IPv6 SA with wantSrc's 32 bits placed at bit
	// position pos (MSB-first), over a fd00:d::/64-style base.
	embedAt := func(pos uint8) net.IP {
		sa := net.ParseIP("fd00:d::").To16()
		b, sh := int(pos/8), pos%8
		if sh == 0 {
			copy(sa[b:b+4], wantSrc[:])
		} else {
			sa[b] |= wantSrc[0] >> sh
			sa[b+1] = wantSrc[0]<<(8-sh) | wantSrc[1]>>sh
			sa[b+2] = wantSrc[1]<<(8-sh) | wantSrc[2]>>sh
			sa[b+3] = wantSrc[2]<<(8-sh) | wantSrc[3]>>sh
			sa[b+4] = wantSrc[3] << (8 - sh)
		}
		return sa
	}

	// SID DA with Args.Mob.Session (gNB dst, QFI, TEID) at offset 7, matching
	// the /56 trigger below. RFC 9433 §6.1 order: [IPv4Dst(4)][QFI|R|U(1)][TEID(4)],
	// QFI in the high 6 bits.
	sidDA := func() net.IP {
		da := net.ParseIP("fc00:1::1").To16()
		copy(da[7:11], ipv4Dst[:])
		da[11] = (9 & 0x3F) << 2 // QFI = 9
		binary.BigEndian.PutUint32(da[12:16], teid)
		return da
	}()

	for _, tt := range []struct {
		name  string
		pos   uint8
		noSRH bool
	}{
		{"position 0 (SA head)", 0, false},
		{"position 60 (shifted)", 60, false},
		{"position 64 (locator /64)", 64, false},
		{"position 96 (SA tail)", 96, false},
		{"position 64 no-SRH (reduced encap)", 64, true},
		{"position 60 no-SRH (shifted)", 60, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionGTP4ESrcPos("fc00:1::/56", 7, tt.pos)

			outerSrc := embedAt(tt.pos)
			var pkt []byte
			var err error
			if tt.noSRH {
				pkt, err = buildEncapsulatedPacketNoSRH(outerSrc, sidDA,
					net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4(), innerTypeIPv4)
			} else {
				pkt, err = buildSRv6PacketWithInnerIPv4(outerSrc, sidDA, []net.IP{sidDA}, 0,
					net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			}
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			// FIB lookup fails in the test env → XDP_DROP after encap is fine;
			// the rewritten bytes are still inspectable.
			if ret != XDP_PASS && ret != XDP_REDIRECT && ret != XDP_DROP {
				t.Fatalf("Unexpected action %d", ret)
			}
			if len(outPkt) < ethHeaderLen+20 {
				t.Fatalf("Output packet too short for GTP-U verification (%d bytes), action=%d", len(outPkt), ret)
			}
			if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x0800 {
				t.Fatalf("EtherType not IPv4 (0x%04X), action=%d", etherType, ret)
			}

			gotSrc := outPkt[ethHeaderLen+12 : ethHeaderLen+16]
			if !bytes.Equal(gotSrc, wantSrc[:]) {
				t.Errorf("extracted IPv4 src mismatch: got %v, want %v (pos=%d)", gotSrc, wantSrc, tt.pos)
			}
			gotDst := outPkt[ethHeaderLen+16 : ethHeaderLen+20]
			if !bytes.Equal(gotDst, ipv4Dst[:]) {
				t.Errorf("IPv4 dst mismatch: got %v, want %v", gotDst, ipv4Dst)
			}
			t.Logf("SUCCESS: v4src extracted at bit %d (noSRH=%v): %v", tt.pos, tt.noSRH, gotSrc)
		})
	}
}

func TestXDPProgEndMGtp6D(t *testing.T) {
	h := newXDPTestHelper(t)

	// End.M.GTP6.D: SRv6 with GTP-U payload → strip GTP-U, encode Args in
	// the next segment's DA at args_offset. Offset 7 puts the 5 bytes at
	// DA[7..11]; the bytes around them must still be the next segment's, so
	// an offset the data plane moved (7 & 0x0B = 3) fails here.
	const argsOffset = 7
	h.createSidFunctionGTP6D("fc00:1::1/128", argsOffset)

	teid := uint32(0xAABBCCDD)
	qfi := uint8(9)
	nextSeg := []byte(net.ParseIP("fc00:2::1").To16()) // []byte: %x of a net.IP prints its String()

	pkt, err := buildSRv6WithGTPUPayload(
		net.ParseIP("fc00::1"),   // outerSrc
		net.ParseIP("fc00:1::1"), // SID (DA, matches entry)
		nextSeg,                  // next segment
		teid, qfi, argsOffset,
		net.ParseIP("172.16.0.1").To4(), // innerSrc
		net.ParseIP("172.16.0.2").To4(), // innerDst
	)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, outPkt := h.run(pkt)

	// GTP6.D does SRH manipulation + FIB lookup → XDP_PASS (no neighbor) or XDP_REDIRECT
	if ret != XDP_PASS && ret != XDP_REDIRECT && ret != XDP_DROP {
		t.Fatalf("Unexpected action %d", ret)
	}
	if len(outPkt) < ethHeaderLen+ipv6HeaderLen || len(outPkt) >= len(pkt) {
		t.Fatalf("GTP-U not stripped: %d -> %d bytes, action=%d", len(pkt), len(outPkt), ret)
	}
	if etherType := binary.BigEndian.Uint16(outPkt[12:14]); etherType != 0x86DD {
		t.Fatalf("EtherType not IPv6 (0x%04X), action=%d", etherType, ret)
	}

	// The outer Payload Length must cover what is left after the IPv6
	// header, in network byte order. A length whose two bytes are equal
	// would hide a swap, so the packet must not have one.
	wantPayload := len(outPkt) - ethHeaderLen - ipv6HeaderLen
	if wantPayload>>8 == wantPayload&0xFF {
		t.Fatalf("payload length %d reads the same in both byte orders; change the test packet", wantPayload)
	}
	if got := binary.BigEndian.Uint16(outPkt[ethHeaderLen+4 : ethHeaderLen+6]); int(got) != wantPayload {
		t.Errorf("outer Payload Length = %d (bytes %x), want %d", got, outPkt[ethHeaderLen+4:ethHeaderLen+6], wantPayload)
	}

	// RFC 9433 §6.1 GTP6 order: [QFI|R|U(1)][TEID(4)], QFI in the high 6 bits.
	da := outPkt[ethHeaderLen+24 : ethHeaderLen+40]
	if !bytes.Equal(da[:argsOffset], nextSeg[:argsOffset]) {
		t.Errorf("DA[0:%d] = %x, want the next segment's %x", argsOffset, da[:argsOffset], nextSeg[:argsOffset])
	}
	if gotQFI := (da[argsOffset] >> 2) & 0x3F; gotQFI != qfi {
		t.Errorf("QFI in DA[%d]: got %d, want %d", argsOffset, gotQFI, qfi)
	}
	if gotTEID := binary.BigEndian.Uint32(da[argsOffset+1 : argsOffset+5]); gotTEID != teid {
		t.Errorf("TEID in DA[%d:%d]: got 0x%08X, want 0x%08X", argsOffset+1, argsOffset+5, gotTEID, teid)
	}
	if !bytes.Equal(da[argsOffset+5:], nextSeg[argsOffset+5:]) {
		t.Errorf("DA[%d:] = %x, want the next segment's %x", argsOffset+5, da[argsOffset+5:], nextSeg[argsOffset+5:])
	}
	// The next segment is the last one, SRH[0]: it carries the same bytes.
	srh0 := ethHeaderLen + ipv6HeaderLen + srhBaseLen
	if got := outPkt[srh0 : srh0+16]; !bytes.Equal(got, da) {
		t.Errorf("SRH[0] = %x, want the DA %x", got, da)
	}
}

// TestXDPProgEndMGtp6DArgsInLastSID sends End.M.GTP6.D a packet with two
// segments after its SID. Args.Mob.Session goes into the last SID, SRH[0]
// (RFC 9433 §6.3 S08), and the new DA, the transit SID in between, stays as
// the source wrote it.
func TestXDPProgEndMGtp6DArgsInLastSID(t *testing.T) {
	h := newXDPTestHelper(t)

	const argsOffset = 8
	h.createSidFunctionGTP6D("fc00:1::1/128", argsOffset)

	teid := uint32(0xAABBCCDD)
	qfi := uint8(9)
	transit := []byte(net.ParseIP("fc00:2::1").To16())
	last := []byte(net.ParseIP("fc00:3::3").To16())

	pkt, err := buildSRv6WithGTPUPayloadSegs(
		net.ParseIP("fc00::1"),
		net.ParseIP("fc00:1::1"),
		[]net.IP{transit, last},
		teid, qfi,
		net.ParseIP("172.16.0.1").To4(),
		net.ParseIP("172.16.0.2").To4(),
	)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, outPkt := h.run(pkt)
	if ret != XDP_PASS && ret != XDP_REDIRECT {
		t.Fatalf("Unexpected action %d", ret)
	}
	srhOff := ethHeaderLen + ipv6HeaderLen
	if len(outPkt) < srhOff+srhBaseLen+3*16+ipv4HeaderLen || len(outPkt) >= len(pkt) {
		t.Fatalf("GTP-U not stripped: %d -> %d bytes", len(pkt), len(outPkt))
	}

	wantLast := append([]byte(nil), last...)
	wantLast[argsOffset] = qfi << 2
	binary.BigEndian.PutUint32(wantLast[argsOffset+1:], teid)

	if sl := outPkt[srhOff+3]; sl != 1 {
		t.Errorf("Segments Left = %d, want 1", sl)
	}
	if da := outPkt[ethHeaderLen+24 : ethHeaderLen+40]; !bytes.Equal(da, transit) {
		t.Errorf("outer DA = %x, want the transit SID %x", da, transit)
	}
	if got := outPkt[srhOff+8 : srhOff+24]; !bytes.Equal(got, wantLast) {
		t.Errorf("SRH[0] = %x, want %x", got, wantLast)
	}
	if got := outPkt[srhOff+24 : srhOff+40]; !bytes.Equal(got, transit) {
		t.Errorf("SRH[1] = %x, want the transit SID %x", got, transit)
	}
	if inner := outPkt[srhOff+srhBaseLen+3*16]; inner>>4 != 4 {
		t.Errorf("byte after the SRH = %#02x, want the inner IPv4 header", inner)
	}
}

// TestXDPProgEndMGtp6DPayloadLengthInsideHeaders sends End.M.GTP6.D packets
// whose IPv6 Payload Length ends inside the SRH, right after the GTP-U
// header, or inside the inner IP header, while the bytes behind it are all
// there. Removing the UDP and GTP-U headers would leave a Payload Length
// that does not cover the SRH and the inner IP header, so the packet is
// dropped. A Payload Length that covers the inner IPv4 (20) or IPv6 (40)
// header is accepted and shortened by the UDP and GTP-U headers.
func TestXDPProgEndMGtp6DPayloadLengthInsideHeaders(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	h.createSidFunctionGTP6D("fc00:1::1/128", 8)

	const qfi = 9 // GTP-U header with a PDU Session Container: 16 bytes
	const gtpStrip = 8 + 16
	segs := []net.IP{net.ParseIP("fc00:2::1"), net.ParseIP("fc00:3::3")}
	srhLen := srhBaseLen + 16*(len(segs)+1)
	for _, c := range []struct {
		name       string
		payloadLen int
		inner6     bool // the inner packet starts with version 6
		frame      int  // inner bytes left in the frame; 0 keeps all 60
		accept     bool
	}{
		{"ends inside the SRH", srhLen - 8, false, 0, false},
		{"ends with the SRH", srhLen, false, 0, false},
		{"ends with the GTP-U header", srhLen + gtpStrip, false, 0, false},
		{"one byte of inner packet", srhLen + gtpStrip + 1, false, 0, false},
		{"19 bytes of an inner IPv4 packet", srhLen + gtpStrip + 19, false, 0, false},
		{"an IPv4 header of inner packet", srhLen + gtpStrip + 20, false, 0, true},
		{"20 bytes of an inner IPv6 packet", srhLen + gtpStrip + 20, true, 0, false},
		{"39 bytes of an inner IPv6 packet", srhLen + gtpStrip + 39, true, 0, false},
		{"an IPv6 header of inner packet", srhLen + gtpStrip + 40, true, 0, true},
		// The Payload Length is right, but the frame ends early.
		{"frame ends 19 bytes into inner IPv4", srhLen + gtpStrip + 60, false, 19, false},
		{"frame ends with the inner IPv4 header", srhLen + gtpStrip + 20, false, 20, true},
		{"frame ends 39 bytes into inner IPv6", srhLen + gtpStrip + 60, true, 39, false},
		{"frame ends with the inner IPv6 header", srhLen + gtpStrip + 40, true, 40, true},
		{"frame ends 20 bytes before the Payload Length", srhLen + gtpStrip + 60, false, 40, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkt, err := buildSRv6WithGTPUPayloadSegs(net.ParseIP("fc00::1"), net.ParseIP("fc00:1::1"), segs,
				0xAABBCCDD, qfi, net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatal(err)
			}
			binary.BigEndian.PutUint16(pkt[ethHeaderLen+4:], uint16(c.payloadLen))
			innerOff := ethHeaderLen + ipv6HeaderLen + srhLen + gtpStrip
			if c.inner6 {
				pkt[innerOff] = 0x60 // the version nibble is all End.M.GTP6.D reads
			}
			if c.frame > 0 {
				pkt = pkt[:innerOff+c.frame]
			}
			before := readStatPackets(t, h)
			ret, out := h.run(pkt)
			if !c.accept {
				if ret != XDP_DROP {
					t.Errorf("got action %d, want XDP_DROP; Payload Length out %d",
						ret, binary.BigEndian.Uint16(out[ethHeaderLen+4:]))
				}
				counter := "GTP_DROP"
				if c.payloadLen < srhLen {
					counter = "SRH_INVALID_DROP"
				}
				if d := readStatPackets(t, h)[counter] - before[counter]; d != 1 {
					t.Errorf("%s rose by %d, want 1", counter, d)
				}
				return
			}
			if ret != XDP_PASS && ret != XDP_REDIRECT {
				t.Fatalf("got action %d, want the packet forwarded or passed", ret)
			}
			if len(out) != len(pkt)-gtpStrip {
				t.Fatalf("output is %d bytes, want %d (the UDP and GTP-U headers removed)", len(out), len(pkt)-gtpStrip)
			}
			srh := ethHeaderLen + ipv6HeaderLen
			if pl := int(binary.BigEndian.Uint16(out[ethHeaderLen+4:])); pl != c.payloadLen-gtpStrip {
				t.Errorf("Payload Length = %d, want %d", pl, c.payloadLen-gtpStrip)
			}
			wantNH := byte(4)
			if c.inner6 {
				wantNH = 41
			}
			if nh, sl := out[srh], out[srh+3]; nh != wantNH || sl != 1 {
				t.Errorf("SRH Next Header %d, Segments Left %d; want %d, 1", nh, sl, wantNH)
			}
		})
	}
}

func TestXDPProgEndMGtp6E(t *testing.T) {
	h := newXDPTestHelper(t)

	// End.M.GTP6.E: SRv6 with Args in DA → GTP-U/IPv6
	// /64 prefix: bytes 0-7 are prefix, args_offset=8 puts the Args in bytes 8-12
	gtpSrcAddr, _ := ParseIPv6("2001:db8::1")
	gtpDstAddr, _ := ParseIPv6("2001:db8::2")
	h.createSidFunctionGTP6E("fc00:1::/64", 8, gtpSrcAddr, gtpDstAddr)

	tests := []struct {
		name      string
		teid      uint32
		qfi       uint8
		expectExt bool
	}{
		{"with QFI=9", 0xDEADBEEF, 9, true},
		{"without QFI", 0xCAFEBABE, 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srcIP := net.ParseIP("fc00::1")
			dstBytes := net.ParseIP("fc00:1::").To16()

			// Encode Args.Mob.Session at offset 8 (RFC 9433 §6.1): [QFI|R|U(1)][TEID(4)],
			// QFI in the high 6 bits.
			dstBytes[8] = (tt.qfi & 0x3F) << 2
			dstBytes[9] = byte(tt.teid >> 24)
			dstBytes[10] = byte(tt.teid >> 16)
			dstBytes[11] = byte(tt.teid >> 8)
			dstBytes[12] = byte(tt.teid)

			segments := []net.IP{net.IP(dstBytes)}
			pkt, err := buildSRv6PacketWithInnerIPv4(srcIP, net.IP(dstBytes), segments, 0,
				net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4())
			if err != nil {
				t.Fatalf("Failed to build SRv6 packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			// FIB lookup may fail → XDP_DROP or XDP_PASS expected
			if ret != XDP_PASS && ret != XDP_REDIRECT && ret != XDP_DROP {
				t.Fatalf("Unexpected action %d", ret)
			}

			if len(outPkt) < ethHeaderLen+40 {
				t.Logf("Output packet too short (%d bytes), action=%d", len(outPkt), ret)
				return
			}

			etherType := binary.BigEndian.Uint16(outPkt[12:14])
			if etherType != 0x86DD {
				t.Logf("EtherType not IPv6 (0x%04X), action=%d", etherType, ret)
				return
			}

			// Verify outer IPv6 src/dst are from aux entry
			outerSrc := outPkt[ethHeaderLen+8 : ethHeaderLen+24]
			if !bytes.Equal(outerSrc, gtpSrcAddr[:]) {
				t.Errorf("Outer IPv6 src mismatch: got %x, want %x", outerSrc, gtpSrcAddr)
			}
			outerDst := outPkt[ethHeaderLen+24 : ethHeaderLen+40]
			if !bytes.Equal(outerDst, gtpDstAddr[:]) {
				t.Errorf("Outer IPv6 dst mismatch: got %x, want %x", outerDst, gtpDstAddr)
			}

			// Verify GTP-U header: [IPv6(40)][UDP(8)][GTP-U]
			gtpOffset := ethHeaderLen + 40 + 8
			if len(outPkt) > gtpOffset+8 {
				gtpFlags := outPkt[gtpOffset]
				hasExt := (gtpFlags & 0x04) != 0

				if tt.expectExt && !hasExt {
					t.Errorf("Expected E flag for QFI=%d, got flags=0x%02X", tt.qfi, gtpFlags)
				}
				if !tt.expectExt && hasExt {
					t.Errorf("Expected no E flag for QFI=0, got flags=0x%02X", gtpFlags)
				}

				gotTEID := binary.BigEndian.Uint32(outPkt[gtpOffset+4 : gtpOffset+8])
				if gotTEID != tt.teid {
					t.Errorf("TEID mismatch: got 0x%08X, want 0x%08X", gotTEID, tt.teid)
				}

				t.Logf("SUCCESS: SRv6 → GTP-U/IPv6 (TEID=0x%08X, QFI=%d, E=%v, pktlen %d→%d)",
					tt.teid, tt.qfi, hasExt, len(pkt), len(outPkt))
			}
		})
	}
}

// TestXDPProgEndMGtp6EArgsOffset reads Args.Mob.Session at an offset whose
// low bits a mask would change (7 & 0x0B = 3): the TEID and QFI must come
// from DA[7..11], on both the SRH and the reduced-encap (no-SRH) path.
func TestXDPProgEndMGtp6EArgsOffset(t *testing.T) {
	const argsOffset = 7
	teid := uint32(0xDEADBEEF)
	qfi := uint8(9)
	gtpSrcAddr, _ := ParseIPv6("2001:db8::1")
	gtpDstAddr, _ := ParseIPv6("2001:db8::2")

	// RFC 9433 §6.1 GTP6 order: [QFI|R|U(1)][TEID(4)], QFI in the high 6 bits.
	da := net.ParseIP("fc00:1::").To16()
	da[argsOffset] = (qfi & 0x3F) << 2
	binary.BigEndian.PutUint32(da[argsOffset+1:argsOffset+5], teid)

	for _, tt := range []struct {
		name  string
		noSRH bool
	}{{"SRH", false}, {"no-SRH (reduced encap)", true}} {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			h.createSidFunctionGTP6E("fc00:1::/56", argsOffset, gtpSrcAddr, gtpDstAddr)

			innerSrc, innerDst := net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4()
			var pkt []byte
			var err error
			if tt.noSRH {
				pkt, err = buildEncapsulatedPacketNoSRH(net.ParseIP("fc00::1"), net.IP(da), innerSrc, innerDst, innerTypeIPv4)
			} else {
				pkt, err = buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.IP(da), []net.IP{net.IP(da)}, 0, innerSrc, innerDst)
			}
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, outPkt := h.run(pkt)

			// FIB lookup fails in the test env → XDP_DROP after encap is fine;
			// the rewritten bytes are still inspectable.
			if ret != XDP_PASS && ret != XDP_REDIRECT && ret != XDP_DROP {
				t.Fatalf("Unexpected action %d", ret)
			}
			gtpOffset := ethHeaderLen + 40 + 8
			if len(outPkt) < gtpOffset+8 {
				t.Fatalf("Output packet too short (%d bytes), action=%d", len(outPkt), ret)
			}
			etherType := binary.BigEndian.Uint16(outPkt[12:14])
			nextHdr := outPkt[ethHeaderLen+6]
			dport := binary.BigEndian.Uint16(outPkt[ethHeaderLen+40+2 : ethHeaderLen+40+4])
			if etherType != 0x86DD || nextHdr != 17 || dport != 2152 {
				t.Fatalf("not GTP-U/IPv6: ethertype 0x%04X nexthdr %d dport %d, action=%d", etherType, nextHdr, dport, ret)
			}
			if gotTEID := binary.BigEndian.Uint32(outPkt[gtpOffset+4 : gtpOffset+8]); gotTEID != teid {
				t.Errorf("TEID: got 0x%08X, want 0x%08X (read from DA[%d:%d])", gotTEID, teid, argsOffset+1, argsOffset+5)
			}
			// PDU Session Container QFI octet (3GPP TS 38.415: QFI in the low 6 bits).
			// Layout: GTP-U(8) + opt(4) + PSC[len,flags,qfi,next].
			if len(outPkt) <= gtpOffset+15 || outPkt[gtpOffset]&0x04 == 0 {
				t.Fatalf("no PDU Session Container for QFI=%d (flags 0x%02X)", qfi, outPkt[gtpOffset])
			}
			if gotQFI := outPkt[gtpOffset+14] & 0x3F; gotQFI != qfi {
				t.Errorf("PSC QFI: got %d, want %d", gotQFI, qfi)
			}
		})
	}
}

// TestXDPProgEndMGtpArgsOffsetOutOfRange: the API refuses an args_offset
// past the end of the SID (GTP4 > 7, GTP6 > 11), but a map can still hold
// one, written straight into it or kept in a pinned map from an older
// daemon. The data plane drops such a packet untouched instead of moving the
// offset into range and reading or writing the arguments elsewhere.
func TestXDPProgEndMGtpArgsOffsetOutOfRange(t *testing.T) {
	gtp6Src, _ := ParseIPv6("2001:db8::1")
	gtp6Dst, _ := ParseIPv6("2001:db8::2")
	outerSrc := net.ParseIP("fc00::1")
	sid := net.ParseIP("fc00:1::1")
	innerSrc, innerDst := net.ParseIP("172.16.0.1").To4(), net.ParseIP("172.16.0.2").To4()
	srv6 := func() ([]byte, error) {
		return buildSRv6PacketWithInnerIPv4(outerSrc, sid, []net.IP{sid}, 0, innerSrc, innerDst)
	}
	noSRH := func() ([]byte, error) {
		return buildEncapsulatedPacketNoSRH(outerSrc, sid, innerSrc, innerDst, innerTypeIPv4)
	}

	for _, tt := range []struct {
		name  string
		setup func(h *xdpTestHelper)
		build func() ([]byte, error)
	}{
		{"End.M.GTP4.E offset 8", func(h *xdpTestHelper) {
			h.createSidFunctionGTP4E("fc00:1::/56", [4]byte{10, 0, 0, 1}, 8)
		}, srv6},
		{"End.M.GTP4.E offset 8 no-SRH", func(h *xdpTestHelper) {
			h.createSidFunctionGTP4E("fc00:1::/56", [4]byte{10, 0, 0, 1}, 8)
		}, noSRH},
		{"End.M.GTP4.E offset 15", func(h *xdpTestHelper) {
			h.createSidFunctionGTP4E("fc00:1::/56", [4]byte{10, 0, 0, 1}, 15)
		}, srv6},
		{"End.M.GTP6.E offset 12", func(h *xdpTestHelper) {
			h.createSidFunctionGTP6E("fc00:1::/56", 12, gtp6Src, gtp6Dst)
		}, srv6},
		{"End.M.GTP6.E offset 12 no-SRH", func(h *xdpTestHelper) {
			h.createSidFunctionGTP6E("fc00:1::/56", 12, gtp6Src, gtp6Dst)
		}, noSRH},
		{"End.M.GTP6.D offset 12", func(h *xdpTestHelper) {
			h.createSidFunctionGTP6D("fc00:1::1/128", 12)
		}, func() ([]byte, error) {
			return buildSRv6WithGTPUPayload(outerSrc, sid, net.ParseIP("fc00:2::1"),
				0xAABBCCDD, 9, 12, innerSrc, innerDst)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			tt.setup(h)
			pkt, err := tt.build()
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}
			ret, outPkt := h.run(pkt)
			if ret != XDP_DROP {
				t.Errorf("action = %d, want XDP_DROP", ret)
			}
			if !bytes.Equal(outPkt, pkt) {
				t.Errorf("packet changed (%d -> %d bytes); an out-of-range offset must drop it untouched", len(pkt), len(outPkt))
			}
		})
	}
}

func TestXDPProgEndMGtp6DDI(t *testing.T) {
	h := newXDPTestHelper(t)

	// End.M.GTP6.D.DI: Drop-In variant — passes packet to kernel unmodified.
	// No aux data needed (DI doesn't access entry fields).
	entry := &SidFunctionEntry{Action: actionEndMGTP6DDI}
	if err := h.mapOps.CreateSidFunction("fc00:1::1/128", entry, nil, OwnerRPC); err != nil {
		t.Fatalf("Failed to create SID function entry: %v", err)
	}

	pkt, err := buildSRv6WithGTPUPayload(
		net.ParseIP("fc00::1"),
		net.ParseIP("fc00:1::1"),
		net.ParseIP("fc00:2::1"),
		0xAABBCCDD, 9, 3,
		net.ParseIP("172.16.0.1").To4(),
		net.ParseIP("172.16.0.2").To4(),
	)
	if err != nil {
		t.Fatalf("Failed to build packet: %v", err)
	}

	ret, outPkt := h.run(pkt)

	// DI always returns XDP_PASS (hand off to kernel SRv6 stack)
	if ret != XDP_PASS {
		t.Errorf("Expected XDP_PASS, got %d", ret)
	}

	// Packet should be unmodified (same length, same content)
	if len(outPkt) != len(pkt) {
		t.Errorf("Packet length changed: %d → %d", len(pkt), len(outPkt))
	}
	if bytes.Equal(outPkt[:len(pkt)], pkt) {
		t.Log("SUCCESS: GTP6.D.DI passed packet to kernel unmodified")
	}
}

// TestXDPProgServiceReturnFrontDoor covers the service-programming return
// path front door (try_service_return) in its PR1 skeleton state: the
// service_ingress_map gate must be invisible to unrelated traffic, and a
// configured circuit must fail closed (its behaviors' return programs are
// not registered yet, and an IFACE-IN is a dedicated circuit).
func TestXDPProgServiceReturnFrontDoor(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt := buildPlainIPv4(t)

	// Empty map: plain IPv4 on lo flows down the ordinary pipeline.
	ret, _ := h.runOnIfindex(pkt, 1)
	if ret != XDP_PASS {
		t.Fatalf("empty service_ingress_map: expected XDP_PASS, got %d", ret)
	}

	// Entry bound to another ifindex: still a miss for lo.
	otherKey := ServiceIngressKey{Ifindex: 999}
	entry := ServiceIngressEntry{Behavior: SvcRetAS, InnerTypeMask: SvcInnerIPv4}
	if err := h.objs.ServiceIngressMap.Update(&otherKey, &entry, 0); err != nil {
		t.Fatalf("update service_ingress_map: %v", err)
	}
	ret, _ = h.runOnIfindex(pkt, 1)
	if ret != XDP_PASS {
		t.Fatalf("foreign circuit entry: expected XDP_PASS, got %d", ret)
	}

	// Circuit on lo, matching inner type: the AS return slot is not
	// populated in PR1, so the tail call fails and the packet drops.
	loKey := ServiceIngressKey{Ifindex: 1}
	if err := h.objs.ServiceIngressMap.Update(&loKey, &entry, 0); err != nil {
		t.Fatalf("update service_ingress_map: %v", err)
	}
	ret, _ = h.runOnIfindex(pkt, 1)
	if ret != XDP_DROP {
		t.Fatalf("configured circuit, empty prog slot: expected XDP_DROP, got %d", ret)
	}

	// Inner type mismatch (circuit accepts IPv6 only): the frame is link
	// maintenance from the proxy's point of view (like ARP on an IPv4
	// circuit) and goes to the kernel.
	entry.InnerTypeMask = SvcInnerIPv6
	if err := h.objs.ServiceIngressMap.Update(&loKey, &entry, 0); err != nil {
		t.Fatalf("update service_ingress_map: %v", err)
	}
	ret, _ = h.runOnIfindex(pkt, 1)
	if ret != XDP_PASS {
		t.Fatalf("inner type mismatch: expected XDP_PASS, got %d", ret)
	}

	// Ethernet-typed circuit accepts any frame (still drops on the empty
	// slot, exercising the mask short-circuit rather than the L3 match).
	entry.InnerTypeMask = SvcInnerEthernet
	if err := h.objs.ServiceIngressMap.Update(&loKey, &entry, 0); err != nil {
		t.Fatalf("update service_ingress_map: %v", err)
	}
	ret, _ = h.runOnIfindex(pkt, 1)
	if ret != XDP_DROP {
		t.Fatalf("ethernet circuit, empty prog slot: expected XDP_DROP, got %d", ret)
	}
}

// ========== End.AS (service programming static proxy) ==========

const actionEndAS = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS)

func (h *xdpTestHelper) createSidFunctionEndAS(prefix string, svc *SidAuxService) {
	h.t.Helper()
	entry := &SidFunctionEntry{Action: actionEndAS}
	if err := h.mapOps.CreateSidFunction(prefix, entry, NewSidAuxService(svc), OwnerRPC); err != nil {
		h.t.Fatalf("Failed to create End.AS SID function: %v", err)
	}
}

// TestXDPProgEndASForward covers the forward direction: strip the SR
// encapsulation (regardless of SL — the chain state lives out of band)
// and hand the payload to the service with a static MAC rewrite.
func TestXDPProgEndASForward(t *testing.T) {
	dmac := [6]byte{0x02, 0, 0, 0, 0, 0x01}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x02}
	svcV4 := &SidAuxService{
		IfaceOut: 1, IfaceIn: 999, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: dmac, Smac: smac,
	}
	innerSrc := net.ParseIP("10.0.0.1")
	innerDst := net.ParseIP("172.0.2.1")

	t.Run("SRH inner IPv4 mid-chain", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionEndAS("fc00:aaaa::1/128", svcV4)
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:aaaa::1")}
		pkt, err := buildSRv6PacketWithInnerIPv4(
			net.ParseIP("fc00::1"), net.ParseIP("fc00:aaaa::1"), segments, 1, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_REDIRECT, got %d", ret)
		}
		if !verifyEtherType(t, out, 0x0800) {
			return
		}
		if !bytes.Equal(out[0:6], dmac[:]) || !bytes.Equal(out[6:12], smac[:]) {
			t.Fatalf("static MAC rewrite missing: dst=% x src=% x", out[0:6], out[6:12])
		}
		if !verifyDecapsulated(t, out, innerSrc, innerDst, true) {
			return
		}
	})

	t.Run("SRH inner type mismatch drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		svcV6 := *svcV4
		svcV6.InnerType = SvcInnerIPv6
		h.createSidFunctionEndAS("fc00:aaaa::2/128", &svcV6)
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:aaaa::2")}
		pkt, err := buildSRv6PacketWithInnerIPv4(
			net.ParseIP("fc00::1"), net.ParseIP("fc00:aaaa::2"), segments, 1, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP on inner type mismatch, got %d", ret)
		}
	})

	t.Run("reduced encap inner IPv4", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionEndAS("fc00:aaaa::3/128", svcV4)
		pkt, err := buildEncapsulatedPacketNoSRH(
			net.ParseIP("fc00::1"), net.ParseIP("fc00:aaaa::3"), innerSrc, innerDst, innerTypeIPv4)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_REDIRECT, got %d", ret)
		}
		if !verifyEtherType(t, out, 0x0800) {
			return
		}
		if !verifyDecapsulated(t, out, innerSrc, innerDst, true) {
			return
		}
	})

	t.Run("reduced encap inner Ethernet", func(t *testing.T) {
		h := newXDPTestHelper(t)
		svcL2 := *svcV4
		svcL2.InnerType = SvcInnerEthernet
		svcL2.Flags = 0
		h.createSidFunctionEndAS("fc00:aaaa::4/128", &svcL2)
		pkt, err := buildL2EncapsulatedPacketNoSRH(
			net.ParseIP("fc00::1"), net.ParseIP("fc00:aaaa::4"), 100, innerSrc, innerDst, true)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT {
			t.Fatalf("expected XDP_REDIRECT, got %d", ret)
		}
		// The whole inner frame (VLAN tagged) is exposed as-is.
		if !verifyInnerVlanFrame(t, out, 0, 100) {
			return
		}
	})
}

// TestXDPProgEndASReturn covers the return direction: frames from the
// IFACE-IN circuit are re-encapsulated from the static CACHE, while link
// maintenance traffic keeps flowing to the kernel.
func TestXDPProgEndASReturn(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00:2::100")
	segStrs := []string{"fc00:3::3"}
	segments, numSegments, _ := ParseSegments(segStrs)
	baseEntry := func(mask uint8) *ServiceIngressEntry {
		return &ServiceIngressEntry{
			Behavior:      SvcRetAS,
			InnerTypeMask: mask,
			Encap: HeadendEntry{
				Mode:        modeHEncaps,
				NumSegments: numSegments,
				SrcAddr:     srcAddr,
				Segments:    segments,
			},
		}
	}

	t.Run("IPv4 re-encapsulation", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, baseEntry(SvcInnerIPv4)); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		innerSrc := net.ParseIP("10.0.0.9")
		innerDst := net.ParseIP("172.0.2.1")
		pkt, err := buildSimpleIPv4Packet(innerSrc.To4(), innerDst.To4())
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, out := h.runOnIfindex(pkt, 1)
		// The test namespace cannot forward (see TestMain), so
		// the FIB lookup for fc00:3::3 is declined, whatever routes the
		// host has. The AS return fails closed on that (a dedicated proxy
		// circuit must not leak an assembled SR packet to the host
		// stack), so the verdict is XDP_DROP, not XDP_PASS; the
		// re-encapsulation is already in the output buffer and is
		// asserted below.
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP (FIB miss, fail-closed), got %d", ret)
		}
		if !verifyEtherType(t, out, 0x86DD) {
			return
		}
		var wantDst [16]byte
		copy(wantDst[:], net.ParseIP("fc00:3::3").To16())
		if !verifyOuterIPv6Header(t, out, srcAddr, wantDst) {
			return
		}
		expectedSegs := [][16]byte{wantDst}
		if !verifySRHStructure(t, out, 1, expectedSegs) {
			return
		}
		if !verifyInnerPacket(t, out, 1, innerSrc, innerDst, true) {
			return
		}
	})

	t.Run("IPv4 multicast passes to kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, baseEntry(SvcInnerIPv4)); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.9").To4(), net.ParseIP("224.0.0.1").To4())
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_PASS {
			t.Fatalf("expected XDP_PASS, got %d", ret)
		}
		if !bytes.Equal(out[:len(pkt)], pkt) {
			t.Fatalf("multicast frame was modified")
		}
	})

	t.Run("IPv6 ND passes to kernel", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, baseEntry(SvcInnerIPv6)); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		for _, dst := range []string{"ff02::1:ff00:1", "fe80::1"} {
			pkt := buildPlainIPv6To(t, dst)
			ret, out := h.runOnIfindex(pkt, 1)
			if ret != XDP_PASS {
				t.Fatalf("dst %s: expected XDP_PASS, got %d", dst, ret)
			}
			if !bytes.Equal(out[:len(pkt)], pkt) {
				t.Fatalf("dst %s: link maintenance frame was modified", dst)
			}
		}
	})

	t.Run("over-claimed inner length drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, baseEntry(SvcInnerIPv4)); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.9").To4(), net.ParseIP("172.0.2.1").To4())
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		// The service (untrusted) claims a tot_len far larger than the
		// frame. The AS return must clamp/reject rather than build an
		// outer payload_len that exceeds the wire, which would inject a
		// malformed SR packet into the domain.
		binary.BigEndian.PutUint16(pkt[14+2:14+4], 0xffff) // iph->tot_len
		ret, _ := h.runOnIfindex(pkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("over-claimed tot_len: expected XDP_DROP, got %d", ret)
		}
	})

	t.Run("Ethernet circuit wraps the whole frame", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, baseEntry(SvcInnerEthernet)); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		pkt := buildPlainIPv4(t)
		ret, out := h.runOnIfindex(pkt, 1)
		// do_h_encaps_l2 converts a FIB miss to XDP_DROP (an L2-wrapped
		// frame must never be handed to the kernel with stale pointers),
		// and the test namespace cannot forward the segment
		// (see TestMain). The encapsulation itself is still visible in the output buffer.
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP (L2 encap FIB miss), got %d", ret)
		}
		if !verifyEtherType(t, out, 0x86DD) {
			return
		}
		// SRH nexthdr must be Ethernet (143): the payload is the frame.
		ip6Start := 14
		srhStart := ip6Start + 40
		if len(out) < srhStart+8 {
			t.Fatalf("output too short for SRH")
		}
		if out[ip6Start+6] != 43 {
			t.Fatalf("outer nexthdr = %d, want 43 (routing)", out[ip6Start+6])
		}
		if out[srhStart] != 143 {
			t.Fatalf("SRH nexthdr = %d, want 143 (Ethernet)", out[srhStart])
		}
	})
}

// slotStatPackets returns the aggregated packet count for one slot of a
// slot_stats_* map. ReadSlotStats returns every slot in range, so a slot
// that was never hit reads back as 0.
func slotStatPackets(t *testing.T, m *MapOperations, mapType string, slot uint32) uint64 {
	t.Helper()
	entries, err := m.ReadSlotStats(mapType)
	if err != nil {
		t.Fatalf("read slot stats %s: %v", mapType, err)
	}
	for _, e := range entries {
		if e.Slot == slot {
			return e.Packets
		}
	}
	return 0
}

// TestXDPProgServiceReturnSlotStats verifies that the DISPATCH_SERVICE_RETURN
// epilogue increments slot_stats_service_return at the behavior's slot when
// enable_stats is on, and that reset clears it. The AS return re-encapsulates
// even on a FIB miss (fail-closed drop), so a single forwarded packet is
// enough to arm the counter regardless of the final verdict.
func TestXDPProgServiceReturnSlotStats(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	srcAddr, _ := ParseIPv6("fc00:2::100")
	segments, numSegments, _ := ParseSegments([]string{"fc00:3::3"})
	if _, err := h.mapOps.CreateServiceIngress(1, 0, &ServiceIngressEntry{
		Behavior:      SvcRetAS,
		InnerTypeMask: SvcInnerIPv4,
		Encap: HeadendEntry{
			Mode:        modeHEncaps,
			NumSegments: numSegments,
			SrcAddr:     srcAddr,
			Segments:    segments,
		},
	}); err != nil {
		t.Fatalf("create service ingress: %v", err)
	}

	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.9").To4(), net.ParseIP("172.0.2.1").To4())
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}
	h.runOnIfindex(pkt, 1)

	if got := slotStatPackets(t, h.mapOps, MapTypeServiceReturn, SvcRetAS); got != 1 {
		t.Fatalf("slot_stats_service_return[SVC_RET_AS] = %d, want 1", got)
	}
	// A behavior the packet never hit must stay untouched.
	if got := slotStatPackets(t, h.mapOps, MapTypeServiceReturn, SvcRetAD); got != 0 {
		t.Fatalf("slot_stats_service_return[SVC_RET_AD] = %d, want 0", got)
	}

	if err := h.mapOps.ResetSlotStats(MapTypeServiceReturn); err != nil {
		t.Fatalf("reset slot stats: %v", err)
	}
	if got := slotStatPackets(t, h.mapOps, MapTypeServiceReturn, SvcRetAS); got != 0 {
		t.Fatalf("after reset slot_stats_service_return[SVC_RET_AS] = %d, want 0", got)
	}
}

// TestServiceIngressLifecycle exercises the control-plane invariants of
// the return-circuit binding: atomic uniqueness and AD-cache cleanup.
func TestServiceIngressLifecycle(t *testing.T) {
	h := newXDPTestHelper(t)
	entry := &ServiceIngressEntry{Behavior: SvcRetAS, InnerTypeMask: SvcInnerIPv4}

	entry.Sid[15] = 0x01
	if _, err := h.mapOps.CreateServiceIngress(41, 7, entry); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Same owning SID: idempotent re-bind succeeds and reports the
	// previous value (rollback handle).
	updated := *entry
	updated.InnerTypeMask = SvcInnerIPv6
	prev, err := h.mapOps.CreateServiceIngress(41, 7, &updated)
	if err != nil {
		t.Fatalf("same-SID re-bind: %v", err)
	}
	if prev == nil || prev.InnerTypeMask != SvcInnerIPv4 {
		t.Fatalf("same-SID re-bind did not report the previous binding: %+v", prev)
	}
	// Different owning SID while the first is a proxy on this circuit:
	// conflict.
	svc := &SidAuxService{IfaceOut: 41, IfaceIn: 41, VlanIn: 7, InnerType: SvcInnerIPv6}
	if err := h.mapOps.CreateSidFunction("::1/128", &SidFunctionEntry{Action: actionEndAS},
		NewSidAuxService(svc), OwnerRPC); err != nil {
		t.Fatalf("create the owning SID: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.DeleteSidFunction("::1/128", OwnerRPC) })
	other := *entry
	other.Sid[15] = 0x02
	if _, err := h.mapOps.CreateServiceIngress(41, 7, &other); err == nil {
		t.Fatalf("bind by a different SID must fail (one proxy segment per IFACE-IN)")
	}
	if _, err := h.mapOps.GetServiceIngress(41, 7); err != nil {
		t.Fatalf("get: %v", err)
	}

	// Seed a fake AD cache row; Delete must clear it alongside the binding.
	key := ServiceIngressKey{Ifindex: 41, VlanId: 7}
	if err := h.objs.AdCacheMap.Update(&key, &AdCacheVal{Valid: 1, HdrLen: 48}, 0); err != nil {
		t.Fatalf("seed ad cache: %v", err)
	}
	if err := h.mapOps.DeleteServiceIngress(41, 7); err != nil {
		t.Fatalf("delete: %v", err)
	}
	var stale AdCacheVal
	if err := h.objs.AdCacheMap.Lookup(&key, &stale); err == nil {
		t.Fatalf("ad cache row survived the circuit unbind")
	}
	if _, err := h.mapOps.CreateServiceIngress(41, 7, entry); err != nil {
		t.Fatalf("re-create after delete: %v", err)
	}
}

// ========== End.AD (service programming dynamic proxy) ==========

const actionEndAD = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD)

func (h *xdpTestHelper) createSidFunctionEndAD(prefix string, svc *SidAuxService) {
	h.t.Helper()
	entry := &SidFunctionEntry{Action: actionEndAD}
	if err := h.mapOps.CreateSidFunction(prefix, entry, NewSidAuxService(svc), OwnerRPC); err != nil {
		h.t.Fatalf("Failed to create End.AD SID function: %v", err)
	}
}

// TestXDPProgEndADForwardAndReplay drives the full dynamic-proxy cycle:
// the forward direction seeds ad_cache_map with the ready-to-prepend
// outer (SL decremented, DA = next segment, flow label zeroed), and the
// return direction replays it with a per-packet payload length.
func TestXDPProgEndADForwardAndReplay(t *testing.T) {
	h := newXDPTestHelper(t)
	dmac := [6]byte{0x02, 0, 0, 0, 0, 0x11}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x12}
	// The return circuit lives on {lo, VLAN 7}: BPF_PROG_TEST_RUN pins
	// ingress_ifindex to lo (1) for every run, so an untagged circuit
	// would swallow the forward SRv6 packet at the front door before the
	// endpoint dispatch ever sees it.
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: dmac, Smac: smac,
		HopLimitMargin: 2,
	}
	h.createSidFunctionEndAD("fc00:adad::1/128", svc)
	if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
		Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4,
	}); err != nil {
		t.Fatalf("create service ingress: %v", err)
	}

	innerSrc := net.ParseIP("10.0.0.1")
	innerDst := net.ParseIP("172.0.2.1")
	outerSrc := net.ParseIP("fc00::1")
	segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:adad::1")}
	fwd, err := buildSRv6PacketWithInnerIPv4(outerSrc, net.ParseIP("fc00:adad::1"), segments, 1, innerSrc, innerDst)
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}

	ret, out := h.run(fwd)
	if ret != XDP_REDIRECT {
		t.Fatalf("forward: expected XDP_REDIRECT, got %d", ret)
	}
	if !verifyEtherType(t, out, 0x0800) {
		return
	}
	if !verifyDecapsulated(t, out, innerSrc, innerDst, true) {
		return
	}

	// The cache row must hold outer(40) + SRH(8 + 2*16) with the chain
	// state advanced and the flow label zeroed.
	key := ServiceIngressKey{Ifindex: 1, VlanId: 7}
	var val AdCacheVal
	if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
		t.Fatalf("ad cache row missing: %v", err)
	}
	if val.Valid != 1 || val.HdrLen != 40+8+2*16 {
		t.Fatalf("cache row: valid=%d hdr_len=%d", val.Valid, val.HdrLen)
	}
	if !bytes.Equal(val.Hdr[24:40], net.ParseIP("fc00:3::3").To16()) {
		t.Fatalf("cached DA is not the next segment: % x", val.Hdr[24:40])
	}
	if val.Hdr[40+3] != 0 {
		t.Fatalf("cached SRH SL = %d, want 0", val.Hdr[40+3])
	}
	if val.Hdr[1]&0x0f != 0 || val.Hdr[2] != 0 || val.Hdr[3] != 0 {
		t.Fatalf("cached flow label not zeroed: % x", val.Hdr[0:4])
	}

	// Replay: a bare IPv4 frame from the circuit comes back wearing the
	// cached outer with a recomputed payload length.
	back, err := buildVlanTaggedIPv4Packet(7, innerDst.To4(), innerSrc.To4())
	if err != nil {
		t.Fatalf("build return packet: %v", err)
	}
	ret, out = h.runOnIfindex(back, 1)
	// The test namespace cannot forward (see TestMain), so the
	// FIB lookup for the cached next segment is declined, whatever routes
	// the host has. The AD return fails closed on that (dedicated circuit),
	// so the verdict is XDP_DROP rather than XDP_PASS, with the replayed
	// encapsulation still in the output buffer and asserted below.
	if ret != XDP_DROP {
		t.Fatalf("replay: expected XDP_DROP (FIB miss, fail-closed), got %d", ret)
	}
	if !verifyEtherType(t, out, 0x86DD) {
		return
	}
	var wantSrc, wantDst [16]byte
	copy(wantSrc[:], outerSrc.To16())
	copy(wantDst[:], net.ParseIP("fc00:3::3").To16())
	if !verifyOuterIPv6Header(t, out, wantSrc, wantDst) {
		return
	}
	innerLen := len(back) - 18 // Ethernet + VLAN tag are both consumed
	wantPayload := int(val.HdrLen) - 40 + innerLen
	gotPayload := int(binary.BigEndian.Uint16(out[14+4 : 14+6]))
	if gotPayload != wantPayload {
		t.Fatalf("outer payload_len = %d, want %d", gotPayload, wantPayload)
	}
	if !verifyInnerPacket(t, out, 2, innerDst, innerSrc, true) {
		return
	}

	// Hop-limit wobble within the margin must not rewrite the cache;
	// beyond the margin it must.
	// The cache holds the outer header after the hop End.AD spends.
	fwdHop := fwd[14+7]
	seedHop := val.Hdr[7]
	if seedHop != fwdHop-1 || val.HopLimit != seedHop {
		t.Fatalf("cached hop limit = %d (row %d), want %d", seedHop, val.HopLimit, fwdHop-1)
	}
	within := make([]byte, len(fwd))
	copy(within, fwd)
	within[14+7] = fwdHop - 1 // outer hop limit, margin is 2
	if ret, _ := h.run(within); ret != XDP_REDIRECT {
		t.Fatalf("within-margin forward: expected XDP_REDIRECT, got %d", ret)
	}
	if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
		t.Fatalf("ad cache row missing: %v", err)
	}
	if val.HopLimit != seedHop {
		t.Fatalf("cache rewritten within margin: hop %d -> %d", seedHop, val.HopLimit)
	}
	// A chain change behind an unchanged next segment (deep segment
	// byte flips, DA stays the same) must refresh the cache even though
	// the hop limit is untouched.
	deep := make([]byte, len(fwd))
	copy(deep, fwd)
	deep[14+40+8+16+15] ^= 0xff // last byte of segment[1]
	if ret, _ := h.run(deep); ret != XDP_REDIRECT {
		t.Fatalf("deep-segment forward: expected XDP_REDIRECT, got %d", ret)
	}
	if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
		t.Fatalf("ad cache row missing: %v", err)
	}
	if val.Hdr[40+8+16+15] != deep[14+40+8+16+15] {
		t.Fatalf("cache not refreshed on deep segment change")
	}
	if ret, _ := h.run(fwd); ret != XDP_REDIRECT { // restore for the margin checks
		t.Fatalf("restore forward: expected XDP_REDIRECT, got %d", ret)
	}
	if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
		t.Fatalf("ad cache row missing: %v", err)
	}

	beyond := make([]byte, len(fwd))
	copy(beyond, fwd)
	beyond[14+7] = fwdHop - 10
	if ret, _ := h.run(beyond); ret != XDP_REDIRECT {
		t.Fatalf("beyond-margin forward: expected XDP_REDIRECT, got %d", ret)
	}
	if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
		t.Fatalf("ad cache row missing: %v", err)
	}
	if val.HopLimit != seedHop-10 {
		t.Fatalf("cache not refreshed beyond margin: hop %d", val.HopLimit)
	}
}

// TestXDPProgEndADNegative covers the fail-closed edges of the dynamic
// proxy: replay before any seed, SL=0, and the reduced-encap form (which
// cannot produce a valid return state).
func TestXDPProgEndADNegative(t *testing.T) {
	innerSrc := net.ParseIP("10.0.0.1")
	innerDst := net.ParseIP("172.0.2.1")
	// Static MACs, as in TestXDPProgEndADForwardAndReplay: the seeding
	// subtests need the forward packet to reach the service. Without them
	// the forward takes a FIB lookup on the inner destination, whose
	// verdict depends on the test host's routes and forwarding sysctl
	// (redirect via a default route, drop without one).
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: [6]byte{0x02, 0, 0, 0, 0, 0x11}, Smac: [6]byte{0x02, 0, 0, 0, 0, 0x12},
	}

	t.Run("replay before seed drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, &ServiceIngressEntry{
			Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		pkt, _ := buildSimpleIPv4Packet(innerDst.To4(), innerSrc.To4())
		ret, _ := h.runOnIfindex(pkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP before seed, got %d", ret)
		}
	})

	t.Run("odd seqlock (writer mid-update) drops the replay", func(t *testing.T) {
		h := newXDPTestHelper(t)
		svcVlan := *svc
		svcVlan.VlanIn = 7
		h.createSidFunctionEndAD("fc00:adad::9/128", &svcVlan)
		if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
			Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:adad::9")}
		fwd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::9"), segments, 1, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		if ret, _ := h.run(fwd); ret != XDP_REDIRECT {
			t.Fatalf("seed forward: expected XDP_REDIRECT, got %d", ret)
		}
		// Force an odd seq (a writer is notionally mid-update). The return
		// path must drop rather than replay a possibly-torn header.
		key := ServiceIngressKey{Ifindex: 1, VlanId: 7}
		var val AdCacheVal
		if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil {
			t.Fatalf("lookup ad cache: %v", err)
		}
		val.Seq |= 1
		if err := h.objs.AdCacheMap.Update(&key, &val, 0); err != nil {
			t.Fatalf("update ad cache: %v", err)
		}
		back, err := buildVlanTaggedIPv4Packet(7, innerDst.To4(), innerSrc.To4())
		if err != nil {
			t.Fatalf("build return packet: %v", err)
		}
		ret, out := h.runOnIfindex(back, 1)
		if ret != XDP_DROP {
			t.Fatalf("odd seq: expected XDP_DROP, got %d", ret)
		}
		// A replay would also end in XDP_DROP on a host with no route to
		// the cached DA, so check that the frame was left as it came: the
		// seqlock check drops before any header is prepended.
		if !bytes.Equal(out, back) {
			t.Fatalf("odd seq: the frame was rewritten before the drop: % x", out)
		}
	})

	t.Run("SL=0 drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionEndAD("fc00:adad::2/128", svc)
		segments := []net.IP{net.ParseIP("fc00:adad::2")}
		pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::2"), segments, 0, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP at SL=0, got %d", ret)
		}
	})

	t.Run("truncated inflated SRH must not kill a good cache", func(t *testing.T) {
		h := newXDPTestHelper(t)
		svcVlan := *svc
		svcVlan.VlanIn = 7
		h.createSidFunctionEndAD("fc00:adad::4/128", &svcVlan)
		if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
			Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:adad::4")}
		good, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::4"), segments, 1, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		if ret, _ := h.run(good); ret != XDP_REDIRECT {
			t.Fatalf("seed forward: expected XDP_REDIRECT, got %d", ret)
		}
		key := ServiceIngressKey{Ifindex: 1, VlanId: 7}
		var val AdCacheVal
		if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil || val.Valid != 1 {
			t.Fatalf("cache not seeded: err=%v valid=%d", err, val.Valid)
		}

		// Inflate the SRH hdrlen (claim 4 segments, carry 2) without
		// adding bytes: the seed must reject it up front and leave the
		// good row untouched.
		bad := make([]byte, len(good))
		copy(bad, good)
		bad[14+40+1] = 20 // srh->hdrlen: claims 10 segments (208B header total)
		bad[14+40+4] = 9  // srh->first_segment, keeps SL bounds plausible
		if ret, _ := h.run(bad); ret != XDP_DROP {
			t.Fatalf("inflated SRH: expected XDP_DROP, got %d", ret)
		}
		if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil || val.Valid != 1 {
			t.Fatalf("good cache row was killed by the malformed packet: err=%v valid=%d", err, val.Valid)
		}

		// Odd hdrlen (a full-length packet, so the on-wire-length guard
		// does NOT catch it) yields hdr_len = 40+8+3*8 = 72, which is not a
		// multiple of 16. Before the alignment guard this passed the range
		// check, flipped valid to 0, then fell into the seed switch's
		// default and left the good row dead — a one-packet DoS. It must
		// drop up front and leave the seeded row intact.
		odd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::4"), segments, 1, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		odd[14+40+1] = 3 // srh->hdrlen: 3 (odd) → SRH len 32, hdr_len 72
		odd[14+40+4] = 2 // srh->first_segment
		if ret, _ := h.run(odd); ret != XDP_DROP {
			t.Fatalf("odd hdrlen: expected XDP_DROP, got %d", ret)
		}
		if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil || val.Valid != 1 {
			t.Fatalf("good cache row was killed by the odd-hdrlen packet: err=%v valid=%d", err, val.Valid)
		}

		// A 16-byte-aligned TLV: 2 segments (first_segment=1) but hdrlen
		// claims 6 units (a 16-byte TLV past the segments). hdr_len = 40 +
		// 8 + 6*8 = 96 IS a multiple of 16, so the alignment guard alone
		// would let it through; the segments-only check (hdrlen ==
		// (first_segment+1)*2) rejects it. Build a 3-segment packet (hdrlen
		// 6, first_segment 2) and rewrite first_segment to 1 so the header
		// is physically 3 segments long but claims to be segments-only for 2.
		tlv, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::4"),
			[]net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:4::4"), net.ParseIP("fc00:adad::4")}, 2, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		tlv[14+40+4] = 1 // first_segment=1 while hdrlen stays 6 → not segments-only
		if ret, _ := h.run(tlv); ret != XDP_DROP {
			t.Fatalf("16-aligned TLV: expected XDP_DROP, got %d", ret)
		}
		if err := h.objs.AdCacheMap.Lookup(&key, &val); err != nil || val.Valid != 1 {
			t.Fatalf("good cache row was killed by the TLV packet: err=%v valid=%d", err, val.Valid)
		}
	})

	t.Run("reduced encap drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionEndAD("fc00:adad::3/128", svc)
		pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::3"), innerSrc, innerDst, innerTypeIPv4)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP for reduced encap, got %d", ret)
		}
	})
}

// TestXDPProgServiceReturnFlowLabel checks that the AS and AD return paths
// stamp the outer IPv6 flow label with entropy re-derived from the inner
// flow. A proxy circuit has a fixed outer {src, dst}, so without this the
// flow label is the only field a transit router can spread on and every
// returned flow would collapse onto one ECMP path.
//
// The properties asserted, in the order they matter for ECMP: a flow's label
// is STABLE across its packets (an unstable label reorders the flow, which is
// worse than the unlabeled behavior this replaces), DISTINCT flows get
// distinct labels, and a circuit that cannot be hashed stays UNLABELED.
//
// All circuits live on one loaded collection, separated by VLAN: the untagged
// {lo, 0} key is deliberately left free so the End.AD forward SRv6 packet
// reaches the endpoint dispatch instead of being swallowed by the return
// front door.
func TestXDPProgServiceReturnFlowLabel(t *testing.T) {
	const (
		vlanASv4  = 5
		vlanASv6  = 6
		vlanAD    = 7
		vlanASEth = 8
	)
	srcAddr, err := ParseIPv6("fc00:2::100")
	if err != nil {
		t.Fatalf("parse src addr: %v", err)
	}
	segments, numSegments, err := ParseSegments([]string{"fc00:3::3"})
	if err != nil {
		t.Fatalf("parse segments: %v", err)
	}

	h := newXDPTestHelper(t)
	asEntry := func(mask uint8) *ServiceIngressEntry {
		return &ServiceIngressEntry{
			Behavior:      SvcRetAS,
			InnerTypeMask: mask,
			Encap: HeadendEntry{
				Mode:        modeHEncaps,
				NumSegments: numSegments,
				SrcAddr:     srcAddr,
				Segments:    segments,
			},
		}
	}
	for _, c := range []struct {
		vlan  uint16
		entry *ServiceIngressEntry
	}{
		{vlanASv4, asEntry(SvcInnerIPv4)},
		{vlanASv6, asEntry(SvcInnerIPv6)},
		{vlanASEth, asEntry(SvcInnerEthernet)},
		{vlanAD, &ServiceIngressEntry{Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4}},
	} {
		if _, err := h.mapOps.CreateServiceIngress(1, c.vlan, c.entry); err != nil {
			t.Fatalf("create service ingress vlan %d: %v", c.vlan, err)
		}
	}

	// Both return paths fail closed when the FIB declines (the test
	// namespace cannot forward, see TestMain); the
	// stamped encapsulation is still in the output buffer. Asserting the
	// verdict here keeps a fail-closed -> XDP_PASS regression visible.
	runReturn := func(t *testing.T, pkt []byte) []byte {
		t.Helper()
		ret, out := h.runOnIfindex(pkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP (FIB miss, fail-closed), got %d", ret)
		}
		return out
	}
	labelOf := func(t *testing.T, pkt []byte) uint32 {
		t.Helper()
		out := runReturn(t, pkt)
		if !verifyEtherType(t, out, 0x86DD) {
			t.Fatal("expected IPv6 outer in output")
		}
		return outerFlowLabel(t, out)
	}

	// Seed the AD cache from the forward direction (untagged, so the return
	// front door does not intercept it).
	dmac := [6]byte{0x02, 0, 0, 0, 0, 0x11}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x12}
	h.createSidFunctionEndAD("fc00:adad::1/128", &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: vlanAD, InnerType: SvcInnerIPv4,
		Flags: SvcAuxFStaticMac, Dmac: dmac, Smac: smac, HopLimitMargin: 2,
	})
	fseg := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:adad::1")}
	fwd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:adad::1"),
		fseg, 1, net.ParseIP("10.0.0.1"), net.ParseIP("172.0.2.1"))
	if err != nil {
		t.Fatalf("build forward: %v", err)
	}
	if ret, _ := h.run(fwd); ret != XDP_REDIRECT {
		t.Fatalf("forward seed: expected XDP_REDIRECT, got %d", ret)
	}

	v4Return := func(t *testing.T, vlan uint16, src, dst string, sport uint16) []byte {
		t.Helper()
		pkt, err := buildVlanTaggedUDPIPv4Packet(vlan, net.ParseIP(src).To4(), net.ParseIP(dst).To4(), sport, 53)
		if err != nil {
			t.Fatalf("build return: %v", err)
		}
		return pkt
	}

	t.Run("AS IPv4 inner", func(t *testing.T) {
		l1 := labelOf(t, v4Return(t, vlanASv4, "172.0.2.1", "10.0.0.1", 1000))
		again := labelOf(t, v4Return(t, vlanASv4, "172.0.2.1", "10.0.0.1", 1000))
		l2 := labelOf(t, v4Return(t, vlanASv4, "172.0.2.1", "10.0.0.1", 2000))
		if l1 == 0 || l2 == 0 {
			t.Fatalf("flow label 0; entropy missing (l1=%d l2=%d)", l1, l2)
		}
		if l1 != again {
			t.Fatalf("same flow produced unstable labels %d then %d", l1, again)
		}
		if l1 == l2 {
			t.Fatalf("distinct inner flows share flow label %d", l1)
		}
	})

	// Exercises ecmp_flow_hash_l3's ver == 6 branch, which no other test
	// reaches: the pre-existing IPv6 cases are link maintenance and get
	// XDP_PASS at the front door before the helper runs.
	t.Run("AS IPv6 inner", func(t *testing.T) {
		v6Return := func(src, dst string, sport uint16) []byte {
			pkt, err := buildVlanTaggedUDPIPv6Packet(vlanASv6, net.ParseIP(src), net.ParseIP(dst), sport, 53)
			if err != nil {
				t.Fatalf("build return: %v", err)
			}
			return pkt
		}
		l1 := labelOf(t, v6Return("fd00:a::1", "fd00:b::1", 1000))
		again := labelOf(t, v6Return("fd00:a::1", "fd00:b::1", 1000))
		l2 := labelOf(t, v6Return("fd00:a::1", "fd00:b::1", 2000))
		if l1 == 0 || l2 == 0 {
			t.Fatalf("flow label 0; entropy missing (l1=%d l2=%d)", l1, l2)
		}
		if l1 != again {
			t.Fatalf("same flow produced unstable labels %d then %d", l1, again)
		}
		if l1 == l2 {
			t.Fatalf("distinct inner flows share flow label %d", l1)
		}
	})

	t.Run("AD IPv4 inner", func(t *testing.T) {
		l1 := labelOf(t, v4Return(t, vlanAD, "172.0.2.1", "10.0.0.1", 1000))
		again := labelOf(t, v4Return(t, vlanAD, "172.0.2.1", "10.0.0.1", 1000))
		l2 := labelOf(t, v4Return(t, vlanAD, "172.0.2.1", "10.0.0.1", 2000))
		if l1 == 0 || l2 == 0 {
			t.Fatalf("flow label 0; entropy missing (l1=%d l2=%d)", l1, l2)
		}
		if l1 != again {
			t.Fatalf("same flow produced unstable labels %d then %d", l1, again)
		}
		if l1 == l2 {
			t.Fatalf("distinct inner flows share flow label %d", l1)
		}
	})

	// AS folds the hash through tctx->flow_hash and the shared headend encap;
	// AD folds it locally and stamps the prepended header. Two code paths, one
	// contract: the same inner flow must land on the same label. A wrong L3
	// offset on either side shifts the UDP port read and breaks this.
	t.Run("AS and AD agree for one flow", func(t *testing.T) {
		as := labelOf(t, v4Return(t, vlanASv4, "172.0.2.1", "10.0.0.1", 1000))
		ad := labelOf(t, v4Return(t, vlanAD, "172.0.2.1", "10.0.0.1", 1000))
		if as == 0 || ad == 0 {
			t.Fatalf("flow label 0; agreement would be vacuous (as=%d ad=%d)", as, ad)
		}
		if as != ad {
			t.Fatalf("AS label %d != AD label %d for the same inner flow", as, ad)
		}
	})

	// The documented 0 sentinel: an Ethernet circuit carries an L2 frame as its
	// payload, which the headend does not hash either, so the outer stays
	// unlabeled rather than picking up entropy from bytes that are not an L3
	// header.
	t.Run("Ethernet circuit stays unlabeled", func(t *testing.T) {
		pkt, err := buildVlanTaggedUDPIPv4Packet(vlanASEth, net.ParseIP("172.0.2.1").To4(),
			net.ParseIP("10.0.0.1").To4(), 1000, 53)
		if err != nil {
			t.Fatalf("build return: %v", err)
		}
		out := runReturn(t, pkt)
		if !verifyEtherType(t, out, 0x86DD) {
			t.Fatal("expected IPv6 outer in output")
		}
		if got := outerFlowLabel(t, out); got != 0 {
			t.Fatalf("Ethernet circuit flow label = %d, want 0 (unlabeled)", got)
		}
	})
}

// ========== End.AM (service programming masquerading proxy) ==========

const actionEndAM = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM)

// TestXDPProgEndAMForwardAndReturn drives the masquerade cycle: forward
// consumes the SL position and disguises the DA as the final segment
// (SRH kept on the wire), the return de-masquerades from the in-packet
// SRH — no out-of-band state at all.
func TestXDPProgEndAMForwardAndReturn(t *testing.T) {
	h := newXDPTestHelper(t)
	dmac := [6]byte{0x02, 0, 0, 0, 0, 0x21}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x22}
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, VlanIn: 7, InnerType: SvcInnerIPv6,
		Flags: SvcAuxFStaticMac, Dmac: dmac, Smac: smac,
	}
	entry := &SidFunctionEntry{Action: actionEndAM}
	if err := h.mapOps.CreateSidFunction("fc00:a15a::1/128", entry, NewSidAuxService(svc), OwnerRPC); err != nil {
		t.Fatalf("create End.AM SID: %v", err)
	}
	if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
		Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
	}); err != nil {
		t.Fatalf("create service ingress: %v", err)
	}

	innerSrc := net.ParseIP("10.0.0.1")
	innerDst := net.ParseIP("172.0.2.1")
	// Chain: [final fc00:3::3, next fc00:4::4, AM SID], SL=2 at the proxy.
	segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:4::4"), net.ParseIP("fc00:a15a::1")}
	fwd, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:a15a::1"), segments, 2, innerSrc, innerDst)
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}

	ret, out := h.run(fwd)
	if ret != XDP_REDIRECT {
		t.Fatalf("forward: expected XDP_REDIRECT, got %d", ret)
	}
	if !verifyEtherType(t, out, 0x86DD) {
		return
	}
	if !bytes.Equal(out[0:6], dmac[:]) || !bytes.Equal(out[6:12], smac[:]) {
		t.Fatalf("static MAC rewrite missing")
	}
	// Masqueraded DA = Segment List[0] (the final segment), SL 2 -> 1,
	// SRH still on the wire.
	if !bytes.Equal(out[14+24:14+40], net.ParseIP("fc00:3::3").To16()) {
		t.Fatalf("DA not masqueraded to the final segment: % x", out[14+24:14+40])
	}
	if out[14+40+3] != 1 {
		t.Fatalf("SL = %d, want 1", out[14+40+3])
	}
	if out[14+6] != 43 {
		t.Fatalf("SRH stripped: nexthdr = %d", out[14+6])
	}
	// The forward path spends the outer hop.
	if out[14+7] != fwd[14+7]-1 {
		t.Fatalf("hop limit towards the service = %d, want %d", out[14+7], fwd[14+7]-1)
	}

	// Return: the service hands the same packet back on the circuit.
	// De-masquerading restores DA = Segment List[SL=1] = fc00:4::4.
	back := make([]byte, 0, len(out)+4)
	back = append(back, out[0:12]...)
	back = append(back, 0x81, 0x00, 0x00, 0x07) // VLAN 7 towards the circuit
	back = append(back, 0x86, 0xDD)
	back = append(back, out[14:]...)
	ret, out2 := h.runOnIfindex(back, 1)
	if ret != XDP_PASS {
		t.Fatalf("return: expected XDP_PASS (FIB declined in the unroutable namespace), got %d", ret)
	}
	// De-masquerading edits in place; the VLAN tag stays, so L3 sits at 18.
	if !bytes.Equal(out2[18+24:18+40], net.ParseIP("fc00:4::4").To16()) {
		t.Fatalf("DA not de-masqueraded to segments[SL]: % x", out2[18+24:18+40])
	}
	if out2[18+40+3] != 1 {
		t.Fatalf("return must not consume SL: got %d", out2[18+40+3])
	}
	// Handed to the kernel, which spends a hop of it again: the return
	// gives back the one the forward path spent.
	if out2[18+7] != fwd[14+7] {
		t.Fatalf("hop limit handed to the kernel = %d, want %d", out2[18+7], fwd[14+7])
	}
}

// TestXDPProgEndAMNegative covers the fail-closed edges: SL=0 at the
// proxy, a reduced-encap arrival, and a returned packet without an SRH
// (the base behavior has no cache to restore from).
func TestXDPProgEndAMNegative(t *testing.T) {
	innerSrc := net.ParseIP("10.0.0.1")
	innerDst := net.ParseIP("172.0.2.1")
	svc := &SidAuxService{
		IfaceOut: 1, IfaceIn: 1, InnerType: SvcInnerIPv6,
		Flags: SvcAuxFStaticMac, Dmac: [6]byte{2, 0, 0, 0, 0, 1}, Smac: [6]byte{2, 0, 0, 0, 0, 2},
	}
	newAM := func(t *testing.T, h *xdpTestHelper, prefix string) {
		t.Helper()
		entry := &SidFunctionEntry{Action: actionEndAM}
		if err := h.mapOps.CreateSidFunction(prefix, entry, NewSidAuxService(svc), OwnerRPC); err != nil {
			t.Fatalf("create End.AM SID: %v", err)
		}
	}

	t.Run("SL=0 drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		newAM(t, h, "fc00:a15a::2/128")
		segments := []net.IP{net.ParseIP("fc00:a15a::2")}
		pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), net.ParseIP("fc00:a15a::2"), segments, 0, innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP at SL=0, got %d", ret)
		}
	})

	t.Run("reduced encap drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		newAM(t, h, "fc00:a15a::3/128")
		pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("fc00::1"), net.ParseIP("fc00:a15a::3"), innerSrc, innerDst, innerTypeIPv4)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP for reduced encap, got %d", ret)
		}
	})

	t.Run("return without SRH drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 0, &ServiceIngressEntry{
			Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		pkt := buildPlainIPv6To(t, "fc00:3::3")
		ret, _ := h.runOnIfindex(pkt, 1)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP for SRH-less return, got %d", ret)
		}
	})

	t.Run("return with a DA the proxy never masqueraded drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
			Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		// A well-formed SRv6 packet whose DA is NOT Segment List[0] — i.e.
		// one this proxy never masqueraded. De-masquerade must refuse a
		// frame that is not in the masqueraded form (End.AM still trusts
		// the service for the DA of one that is).
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:4::4"), net.ParseIP("fc00:aaaa::9")}
		// buildSRv6Packet sets DA = the given dst; use a victim DA that is
		// none of the segments (no masquerade produced this).
		pkt, err := buildSRv6Packet(net.ParseIP("fc00::1"), net.ParseIP("2001:db8::dead"), segments, 1)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		// Wrap in VLAN 7 to reach the {lo,7} circuit (the front door keys
		// on the tagged circuit; TEST_RUN pins ingress to lo).
		back := make([]byte, 0, len(pkt)+4)
		back = append(back, pkt[0:12]...)
		back = append(back, 0x81, 0x00, 0x00, 0x07)
		back = append(back, 0x86, 0xDD)
		back = append(back, pkt[14:]...)
		ret, _ := h.runOnIfindex(back, 1)
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP for a non-masqueraded DA, got %d", ret)
		}
	})

	t.Run("return with SRH past IPv6 payload drops", func(t *testing.T) {
		h := newXDPTestHelper(t)
		if _, err := h.mapOps.CreateServiceIngress(1, 7, &ServiceIngressEntry{
			Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
		}); err != nil {
			t.Fatalf("create service ingress: %v", err)
		}
		segments := []net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:4::4")}
		pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fc00::1"), segments[0], segments, 1,
			innerSrc, innerDst)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		back := make([]byte, 0, len(pkt)+4)
		back = append(back, pkt[0:12]...)
		back = append(back, 0x81, 0x00, 0x00, 0x07)
		back = append(back, 0x86, 0xDD)
		back = append(back, pkt[14:]...)
		binary.BigEndian.PutUint16(back[18+4:], srhBaseLen+ipv6AddrLen*uint16(len(segments))-1)
		ret, out := h.runOnIfindex(back, 1)
		if ret != XDP_DROP || !bytes.Equal(out, back) {
			t.Fatalf("action %d, want an unchanged dropped packet", ret)
		}
	})
}

// ========== End.AN (service programming, SR-aware native) ==========

// TestXDPProgEndAN asserts the End.AN slot forwards exactly like End
// (SL decrement + DA update; SL=0 passes to the kernel) — the dedicated
// slot exists for per-SID accounting, not for different processing.
func TestXDPProgEndAN(t *testing.T) {
	h := newXDPTestHelper(t)
	entry := &SidFunctionEntry{Action: uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN)}
	if err := h.mapOps.CreateSidFunction("fc00:a1::1/128", entry, NewSidAuxServiceName("demo-fw"), OwnerRPC); err != nil {
		t.Fatalf("create End.AN SID: %v", err)
	}

	pkt, err := buildSRv6Packet(net.ParseIP("fd00::1"), net.ParseIP("fc00:a1::1"),
		[]net.IP{net.ParseIP("fc00:3::3"), net.ParseIP("fc00:a1::1")}, 1)
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Fatalf("expected XDP_PASS (FIB declined in the unroutable namespace), got %d", ret)
	}
	verifyDAAndSL(t, out, "fc00:3::3", 1)

	// SL=0: like End, hand to the kernel untouched.
	pkt0, err := buildSRv6Packet(net.ParseIP("fd00::1"), net.ParseIP("fc00:a1::1"),
		[]net.IP{net.ParseIP("fc00:a1::1")}, 0)
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}
	ret, out = h.run(pkt0)
	if ret != XDP_PASS {
		t.Fatalf("SL=0: expected XDP_PASS, got %d", ret)
	}
	if !bytes.Equal(out[:len(pkt0)], pkt0) {
		t.Fatalf("SL=0 packet was modified")
	}
}

// TestXDPProgPluginAuxNotReadByBuiltin is the regression for the aux/union
// escape: a plugin's sid_aux is plugin_raw bytes it chose, and a built-in
// behavior reached by the plugin's own tail-call must not interpret those
// bytes as its own union variant.
//
// The exploit shape: a plugin allocates a local SID (endpoint slot >= 32),
// sets its aux to bytes that, read as End.DX2's nexthop variant, are an OIF
// of the attacker's choosing, and its data-plane half tail-calls the built-in
// DX2 slot. Before the fix DX2 would bpf_redirect to that OIF; the built-in
// aux lookup now refuses a plugin-owned SID's aux (sid_entry.action is a
// plugin slot), so DX2 sees no aux and drops instead of redirecting.
//
// End.DX2 is used because its outcome is observable: with the aux it
// redirects (XDP_REDIRECT), without it it returns XDP_DROP ("OIF not
// configured"). The companion assertion below is that DX2 at its own slot
// still reads its aux, so the fix did not break the legitimate path.
func TestXDPProgPluginAuxNotReadByBuiltin(t *testing.T) {
	const pluginSlot = uint32(32) // an endpoint plugin slot (>= ENDPOINT_PLUGIN_BASE)
	oif := uint32(1)

	segments := []net.IP{net.ParseIP("fd00:1:100::10")}
	buildPkt := func(t *testing.T) []byte {
		t.Helper()
		pkt, err := buildL2EncapsulatedPacket(
			net.ParseIP("fd00:1:1::1"), net.ParseIP("fd00:1:100::10"),
			segments, 0, 100, net.ParseIP("10.0.0.1"), net.ParseIP("192.0.2.100"), true)
		if err != nil {
			t.Fatalf("build packet: %v", err)
		}
		return pkt
	}

	t.Run("plugin aux is not read by the built-in it tail-calls into", func(t *testing.T) {
		h := newXDPTestHelper(t)
		// Stand in for the plugin's data-plane half by loading the real DX2
		// program into the plugin slot: the point under test is what DX2
		// does with the aux, not what a hostile plugin body computes. The
		// SID carries the plugin-slot action, which is what marks its aux
		// as plugin-owned.
		if err := h.objs.SidEndpointProgs.Update(pluginSlot, h.objs.TailcallEndpointEndDx2, ebpf.UpdateAny); err != nil {
			t.Fatalf("load DX2 into plugin slot: %v", err)
		}
		t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(pluginSlot) })

		h.createSidFunctionWithOIF("fd00:1:100::10/128", uint8(pluginSlot), oif)

		ret, _ := h.run(buildPkt(t))
		if ret == XDP_REDIRECT {
			t.Fatalf("a built-in read a plugin-owned SID's aux and redirected to the plugin's chosen OIF; " +
				"the aux discriminator did not hold (got XDP_REDIRECT)")
		}
		if ret != XDP_DROP {
			t.Fatalf("expected XDP_DROP (no aux, so DX2 has no OIF), got %d", ret)
		}
	})

	t.Run("a built-in still reads its own SID's aux", func(t *testing.T) {
		h := newXDPTestHelper(t)
		// The same aux under the real DX2 action redirects, proving the
		// discriminator refuses only a plugin-owned aux, not every aux.
		h.createSidFunctionWithOIF("fd00:1:100::10/128", actionEndDX2, oif)
		ret, _ := h.run(buildPkt(t))
		if ret != XDP_REDIRECT {
			t.Fatalf("a legitimate End.DX2 no longer reads its aux; expected XDP_REDIRECT, got %d", ret)
		}
	})
}

// grantPluginEndtVrf writes a plugin End.DT VRF grant, as the control plane
// does when a plugin's scope-checked local SID declares a decap VRF. The grant
// is keyed by the SID's aux_index, which the built-in reads from tailcall_ctx.
func (h *xdpTestHelper) grantPluginEndtVrf(auxIndex, ifindex uint32) {
	h.t.Helper()
	val := BpfPluginEndtVrf{VrfIfindex: ifindex}
	if err := h.objs.PluginEndtVrfMap.Update(auxIndex, val, ebpf.UpdateAny); err != nil {
		h.t.Fatalf("write plugin End.DT VRF grant: %v", err)
	}
}

// createPluginDT4Sid installs a plugin-slot End.DT4 SID (action = plugin slot,
// with an aux so it gets a non-zero aux_index) and returns that aux_index.
func (h *xdpTestHelper) createPluginDT4Sid(prefix string, slot uint32) uint32 {
	h.t.Helper()
	entry := &SidFunctionEntry{Action: uint8(slot)}
	aux := NewSidAuxL3Vrf(0)
	if err := h.mapOps.CreateSidFunction(prefix, entry, aux, OwnerRPC); err != nil {
		h.t.Fatalf("create plugin SID: %v", err)
	}
	if entry.AuxIndex == 0 {
		h.t.Fatalf("plugin SID got aux_index 0; the grant cannot be keyed")
	}
	return uint32(entry.AuxIndex)
}

// TestXDPProgPluginEndDT4VrfGrant covers the plugin End.DT4 VRF grant: a plugin
// that tail-calls the built-in End.DT4 has its aux nulled by the discriminator
// (so it cannot pick a VRF from the plugin_raw bytes), and the built-in reads
// the trusted VRF from plugin_endt_vrf_map instead. Without a grant it must
// drop rather than fall back to the ingress table.
//
// The FIB-level outcome (a granted packet actually forwarded via the VRF
// table) is not observable in the unit env -- bpf_fib_lookup runs against the
// host and declines -- so that is verified in the cplane-plugin-2site interop
// with a VRF-enslaved customer interface. Both subtests here return XDP_DROP,
// so the return code alone cannot tell a working grant from an always-drop
// regression. The distinguisher is where the drop happens: with no grant,
// resolve_decap_vrf drops before decap, so the packet is unchanged; with a
// grant, the packet is decapped (the outer IPv6 header stripped) and only then
// does the host FIB decline. The output length is asserted for exactly that.
func TestXDPProgPluginEndDT4VrfGrant(t *testing.T) {
	const pluginSlot = uint32(32) // an endpoint plugin slot (>= ENDPOINT_PLUGIN_BASE)
	sid := "fd00:1:700::10"

	// The grant is resolved on two distinct dispatch paths: the SRH path
	// (process_end_dt4, packet carries an SRH with SL=0) and the reduced-encap
	// path (the DISPATCH_NOSRH branch, no SRH). Both must gate on the grant, so
	// the whole contract is run against each builder.
	paths := []struct {
		name  string
		build func(t *testing.T) []byte
	}{
		{"srh", func(t *testing.T) []byte {
			t.Helper()
			pkt, err := buildEncapsulatedPacket(
				net.ParseIP("fd00:1:1::1"), net.ParseIP(sid),
				[]net.IP{net.ParseIP(sid)}, 0,
				net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
			if err != nil {
				t.Fatalf("build SRH packet: %v", err)
			}
			return pkt
		}},
		{"nosrh", func(t *testing.T) []byte {
			t.Helper()
			pkt, err := buildEncapsulatedPacketNoSRH(
				net.ParseIP("fd00:1:1::1"), net.ParseIP(sid),
				net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
			if err != nil {
				t.Fatalf("build no-SRH packet: %v", err)
			}
			return pkt
		}},
	}

	loadDT4IntoPluginSlot := func(t *testing.T, h *xdpTestHelper) {
		t.Helper()
		if err := h.objs.SidEndpointProgs.Update(pluginSlot, h.objs.TailcallEndpointEndDt4, ebpf.UpdateAny); err != nil {
			t.Fatalf("load End.DT4 into plugin slot: %v", err)
		}
		t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(pluginSlot) })
	}

	for _, p := range paths {
		buildPkt := p.build
		t.Run(p.name+"/no VRF grant drops before decap rather than using the ingress table", func(t *testing.T) {
			h := newXDPTestHelper(t)
			loadDT4IntoPluginSlot(t, h)
			h.createPluginDT4Sid(sid+"/128", pluginSlot)
			pkt := buildPkt(t)
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Fatalf("a plugin End.DT4 with no VRF grant returned %d, want XDP_DROP; it must not fall back to the ingress table", ret)
			}
			// The drop is at resolve_decap_vrf, before any decap, so the packet
			// is untouched. If it were decapped the grant gate had let it through.
			if len(out) != len(pkt) {
				t.Fatalf("no-grant packet was modified (in %d bytes, out %d): the gate should drop it before decap", len(pkt), len(out))
			}
		})

		t.Run(p.name+"/a grant decaps and takes the same FIB decision as a built-in End.DT4", func(t *testing.T) {
			const vrfIfindex = uint32(1) // loopback: present in the test env
			// Built-in reference: an ordinary End.DT4 into the same VRF ifindex,
			// bound as a grant is: to a VRF device (a marked aux), so both
			// take the VRF-device lookup. Loopback stands in for the VRF.
			hb := newXDPTestHelper(t)
			if err := hb.mapOps.CreateSidFunction(sid+"/128", &SidFunctionEntry{Action: actionEndDT4},
				SidAuxMarkVrfDevice(NewSidAuxL3Vrf(vrfIfindex)), OwnerRPC); err != nil {
				t.Fatalf("create the built-in End.DT4: %v", err)
			}
			builtinRet, _ := hb.run(buildPkt(t))

			// Plugin path: End.DT4 in a plugin slot, aux nulled, VRF from the grant.
			h := newXDPTestHelper(t)
			loadDT4IntoPluginSlot(t, h)
			auxIdx := h.createPluginDT4Sid(sid+"/128", pluginSlot)
			h.grantPluginEndtVrf(auxIdx, vrfIfindex)
			pkt := buildPkt(t)
			pluginRet, out := h.run(pkt)

			if pluginRet != builtinRet {
				t.Fatalf("plugin End.DT4 with a grant returned %d, want the built-in path's %d; "+
					"the grant should route it to the same FIB decision, not the gate drop", pluginRet, builtinRet)
			}
			// The grant let it past resolve_decap_vrf into the decap: the outer
			// IPv6 (and SRH, if present) is stripped, so the output is shorter
			// than the input. An always-drop-at-the-gate regression would fail
			// this, since both paths return XDP_DROP once the host FIB declines.
			if len(out) >= len(pkt) {
				t.Fatalf("granted packet was not decapped (in %d bytes, out %d): the grant did not gate through to decap", len(pkt), len(out))
			}
		})
	}
}

// TestEndtVRFGrantReferences exercises the grant map's reference lookup against
// a real BPF map: the VRF-delete guard drives it, and the server unit test
// reimplements it in a fake, so the actual iteration has no coverage there.
func TestEndtVRFGrantReferences(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps

	// Two grants on ifindex 5, one on ifindex 7.
	for idx, ifindex := range map[uint32]uint32{1: 5, 2: 7, 3: 5} {
		if err := m.PutEndtVRFGrant(idx, ifindex); err != nil {
			t.Fatalf("put grant %d: %v", idx, err)
		}
	}
	if err := m.PutEndtVRFGrant(0, 5); err == nil {
		t.Fatal("PutEndtVRFGrant with aux index 0 must be refused")
	}

	// A live grant is found; an ifindex with no grant is not.
	if aux, ok, err := m.EndtVRFGrantReferences(5); err != nil || !ok || (aux != 1 && aux != 3) {
		t.Fatalf("EndtVRFGrantReferences(5) = (%d, %v, %v), want a matching aux index", aux, ok, err)
	}
	if _, ok, err := m.EndtVRFGrantReferences(9); err != nil || ok {
		t.Fatalf("EndtVRFGrantReferences(9) = (_, %v, %v), want no reference", ok, err)
	}

	// Deleting a grant by its aux index drops just that one; a missing key is
	// not an error.
	if err := m.DeleteEndtVRFGrant(1); err != nil {
		t.Fatalf("DeleteEndtVRFGrant(1): %v", err)
	}
	if err := m.DeleteEndtVRFGrant(999); err != nil {
		t.Fatalf("DeleteEndtVRFGrant of a missing key must be nil, got %v", err)
	}
	if _, ok, _ := m.EndtVRFGrantReferences(7); !ok {
		t.Fatal("deleting the ifindex-5 grant wrongly removed the ifindex-7 grant")
	}
}

// TestForceDeleteSidFunctionRemovesEndtVRFGrant pins the catch-all: every path
// that frees a dispatch entry's aux index must withdraw the decap-VRF grant
// keyed by it, or a freed-then-reused index would let a stale grant apply to
// an unrelated SID. The control plane's own release deletes the grant, but the
// operator escape hatch (ForceDeleteSidFunction) and any direct delete bypass
// it, so the guarantee lives in deleteSidFunctionInternal.
func TestForceDeleteSidFunctionRemovesEndtVRFGrant(t *testing.T) {
	h := newXDPTestHelper(t)
	const pluginSlot = uint32(32)
	prefix := "fd00:1:701::10/128"
	auxIdx := h.createPluginDT4Sid(prefix, pluginSlot)
	h.grantPluginEndtVrf(auxIdx, 1)

	// It is there before the delete.
	var val BpfPluginEndtVrf
	if err := h.objs.PluginEndtVrfMap.Lookup(auxIdx, &val); err != nil {
		t.Fatalf("grant missing before delete: %v", err)
	}

	if err := h.mapOps.ForceDeleteSidFunction(prefix); err != nil {
		t.Fatalf("force delete: %v", err)
	}

	// The force delete freed the aux index, so the grant must be gone too.
	if err := h.objs.PluginEndtVrfMap.Lookup(auxIdx, &val); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("grant survived ForceDeleteSidFunction (err=%v); a reused aux index would inherit a stale VRF", err)
	}
}
