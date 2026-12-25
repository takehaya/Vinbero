package bpf_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/vishvananda/netlink"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// setupReplaceForwardingEnv installs a veth pair with IPv6 forwarding, a
// permanent neighbor, and IPv6 routes covering fc00::/7 so real bpf_fib_lookup
// returns XDP_REDIRECT on every hop of the REPLACE-C-SID chain without
// triggering STATS_REPLACE_CSID_DROP.
func setupReplaceForwardingEnv(t *testing.T) {
	t.Helper()
	for _, fwd := range []string{
		"/proc/sys/net/ipv6/conf/default/forwarding",
		"/proc/sys/net/ipv6/conf/all/forwarding",
	} {
		prev, err := os.ReadFile(fwd)
		if err != nil {
			t.Skipf("cannot read %s: %v", fwd, err)
		}
		if err := os.WriteFile(fwd, []byte("1\n"), 0o644); err != nil {
			t.Skipf("cannot enable IPv6 forwarding: %v", err)
		}
		p, old := fwd, prev
		t.Cleanup(func() { _ = os.WriteFile(p, old, 0o644) })
	}

	macA, _ := net.ParseMAC("02:aa:00:00:00:0a")
	macB, _ := net.ParseMAC("02:aa:00:00:00:0b")
	veth := &netlink.Veth{
		LinkAttrs:        netlink.LinkAttrs{Name: "rpk-a", HardwareAddr: macA},
		PeerName:         "rpk-b",
		PeerHardwareAddr: macB,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("cannot create veth pair (needs root / netns): %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })

	for _, name := range []string{"rpk-a", "rpk-b"} {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName(%s): %v", name, err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatalf("LinkSetUp(%s): %v", name, err)
		}
	}

	linkA, err := netlink.LinkByName("rpk-a")
	if err != nil {
		t.Fatalf("LinkByName(rpk-a): %v", err)
	}
	addrA, err := netlink.ParseAddr("fdff::1/64")
	if err != nil {
		t.Fatalf("ParseAddr: %v", err)
	}
	if err := netlink.AddrAdd(linkA, addrA); err != nil {
		t.Fatalf("AddrAdd: %v", err)
	}
	gw := net.ParseIP("fdff::2")
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    linkA.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
		IP:           gw,
		HardwareAddr: macB,
	}); err != nil {
		t.Fatalf("NeighAdd: %v", err)
	}
	_, ulaNet, _ := net.ParseCIDR("fc00::/7")
	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: linkA.Attrs().Index,
		Dst:       ulaNet,
		Gw:        gw,
	}); err != nil {
		t.Fatalf("RouteAdd(fc00::/7): %v", err)
	}
}

func buildTestIPv4Packet(t *testing.T, srcIP, dstIP net.IP, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip4 := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    srcIP,
		DstIP:    dstIP,
	}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 54321}
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip4, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

// runXDP runs prog once on pkt. The 4 zero bytes of metadata vinbero_main
// writes on entry (src/core/xdp_meta.h) are taken off the output.
func runXDP(t *testing.T, prog *ebpf.Program, pkt []byte) (uint32, []byte) {
	t.Helper()
	ctx := struct{ Data, DataEnd, DataMeta, IngressIfindex, RxQueueIndex, EgressIfindex uint32 }{DataEnd: uint32(len(pkt))}
	ctxOut := ctx
	opts := ebpf.RunOptions{
		Data:       pkt,
		DataOut:    make([]byte, 1500),
		Context:    ctx,
		ContextOut: &ctxOut,
		Repeat:     1,
	}
	ret, err := prog.Run(&opts)
	if err != nil {
		t.Fatalf("VinberoMain.Run: %v", err)
	}
	if out := opts.DataOut; ctxOut.Data == 4 && len(out) >= 4 && out[0]|out[1]|out[2]|out[3] == 0 {
		return ret, out[4:]
	}
	return ret, opts.DataOut
}

func readReplaceDropCount(t *testing.T, mapOps *bpf.MapOperations) uint64 {
	t.Helper()
	stats, err := mapOps.ReadStats()
	if err != nil {
		t.Fatalf("ReadStats: %v", err)
	}
	for _, s := range stats {
		if s.Name == "REPLACE_CSID_DROP" {
			return s.Packets
		}
	}
	return 0
}

func packetOuterDA(t *testing.T, pkt []byte) netip.Addr {
	t.Helper()
	const ethLen, ipv6Len = 14, 40
	if len(pkt) < ethLen+ipv6Len {
		t.Fatalf("packet too short for Eth+IPv6: %d bytes", len(pkt))
	}
	var da [16]byte
	copy(da[:], pkt[ethLen+24:ethLen+40])
	return netip.AddrFrom16(da)
}

func makeReplaceHopSpec(block [6]byte, csidBits uint8, hopIdx int) (headend.SegmentSpec, string) {
	var raw [16]byte
	copy(raw[:6], block[:])
	if csidBits == 32 {
		csid := 0x1111_0001 + uint32(hopIdx)*0x0001_0001
		binary.BigEndian.PutUint32(raw[6:10], csid)
		addr := netip.AddrFrom16(raw)
		return headend.SegmentSpec{
			SID:       addr,
			Behavior:  bgp.BehaviorEndReplaceCSID,
			Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
		}, netip.PrefixFrom(addr, 80).String()
	}
	csid := uint16(0x0101 + hopIdx)
	binary.BigEndian.PutUint16(raw[6:8], csid)
	addr := netip.AddrFrom16(raw)
	return headend.SegmentSpec{
		SID:       addr,
		Behavior:  bgp.BehaviorEndReplaceCSID,
		Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 0, FunctionLen: 16, ArgumentLen: 0},
	}, netip.PrefixFrom(addr, 64).String()
}

// TestReplaceCSID_PackerToXDPRoundTrip proves end-to-end compatibility between
// headend.PackSegments, sr_policy_map, XDP headend encaps (both H.Encaps and
// H.Encaps.Red), hop-by-hop XDP SRV6_LOCAL_ACTION_END_REPLACE execution, and
// final End.DT4 decapsulation for 32-bit (K=4: N=1, 3, 5) and 16-bit (K=8:
// N=1, 9) REPLACE-C-SID transport chains.
func TestReplaceCSID_PackerToXDPRoundTrip(t *testing.T) {
	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	setupReplaceForwardingEnv(t)

	mapOps := bpf.NewMapOperations(objs)
	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	srcAddr := netip.MustParseAddr("fc00::1").As16()
	innerSrc := net.ParseIP("10.0.0.1").To4()
	innerDst := net.ParseIP("192.0.2.100").To4()
	innerPayload := []byte("vinbero-replace-csid-e2e-payload")

	geometries := []struct {
		name     string
		csidBits uint8
		hops     int
	}{
		{"32bit_N1", 32, 1},
		{"32bit_N3", 32, 3},
		{"32bit_N5_fullK", 32, 5},
		{"16bit_N1", 16, 1},
		{"16bit_N9_fullK", 16, 9},
	}

	modes := []struct {
		name       string
		mode       uint8
		serviceSID netip.Addr
	}{
		{
			name:       "H_Encaps_ClassicServiceSID",
			mode:       uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
			serviceSID: netip.MustParseAddr("fd00:9:9::1"),
		},
		{
			name:       "H_Encaps_Red_uSIDServiceSID",
			mode:       uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED),
			serviceSID: netip.MustParseAddr("fc00:0:900:d004::"),
		},
	}

	policyID := uint32(1)
	for _, g := range geometries {
		for _, m := range modes {
			policyID++
			pid := policyID
			t.Run(fmt.Sprintf("%s/%s", g.name, m.name), func(t *testing.T) {
				specs := make([]headend.SegmentSpec, g.hops)
				prefixes := make([]string, g.hops)
				for i := range g.hops {
					specs[i], prefixes[i] = makeReplaceHopSpec(block, g.csidBits, i)
				}

				packed, err := headend.PackSegments(specs, headend.PackOptions{
					ForSRPolicyTransport: true,
					MaxSegments:          bpf.MaxSegments - 1,
				})
				if err != nil {
					t.Fatalf("PackSegments: %v", err)
				}
				if err := mapOps.UpsertSRPolicy(pid, packed.Segments); err != nil {
					t.Fatalf("UpsertSRPolicy: %v", err)
				}
				t.Cleanup(func() { _ = mapOps.DeleteSRPolicy(pid) })

				var segs [bpf.MaxSegments][bpf.IPv6AddrLen]uint8
				segs[0] = m.serviceSID.As16()
				he := &bpf.HeadendEntry{
					Mode:        m.mode,
					NumSegments: 1,
					PolicyId:    pid,
					SrcAddr:     srcAddr,
					Segments:    segs,
				}
				if err := mapOps.CreateHeadendV4("192.0.2.0/24", he, bpf.OwnerRPC); err != nil {
					t.Fatalf("CreateHeadendV4: %v", err)
				}
				t.Cleanup(func() { _ = mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC) })

				dropsBefore := readReplaceDropCount(t, mapOps)

				// Step 1: Headend encapsulation via sr_policy_map.
				origPkt := buildTestIPv4Packet(t, innerSrc, innerDst, innerPayload)
				ret, curPkt := runXDP(t, objs.VinberoMain, origPkt)
				if ret != bpf.XDP_REDIRECT {
					t.Fatalf("headend encaps action = %d, want XDP_REDIRECT (%d)", ret, bpf.XDP_REDIRECT)
				}
				if gotDA := packetOuterDA(t, curPkt); gotDA != specs[0].SID {
					t.Fatalf("post-encap DA = %s, want H_0 %s", gotDA, specs[0].SID)
				}
				// Remove headend before endpoint hops so End.DT4 decapsulated IPv4 doesn't re-match it.
				if err := mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC); err != nil {
					t.Fatalf("DeleteHeadendV4: %v", err)
				}

				// Step 2: Walk hop-by-hop through each REPLACE-C-SID endpoint H_0 .. H_{N-1}.
				csidBytes := g.csidBits / 8
				idxMask := byte((16 / int(csidBytes)) - 1)
				for hop := range g.hops {
					entry := &bpf.SidFunctionEntry{
						Action: uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE),
					}
					aux := bpf.NewSidAuxReplace([16]byte{}, 6, csidBytes)
					if err := mapOps.CreateSidFunction(prefixes[hop], entry, aux, bpf.OwnerRPC); err != nil {
						t.Fatalf("hop %d CreateSidFunction(%s): %v", hop, prefixes[hop], err)
					}
					ret, curPkt = runXDP(t, objs.VinberoMain, curPkt)
					if err := mapOps.DeleteSidFunction(prefixes[hop], bpf.OwnerRPC); err != nil {
						t.Fatalf("hop %d DeleteSidFunction(%s): %v", hop, prefixes[hop], err)
					}
					if ret != bpf.XDP_REDIRECT {
						t.Fatalf("hop %d (%s) action = %d, want XDP_REDIRECT (%d)", hop, prefixes[hop], ret, bpf.XDP_REDIRECT)
					}
					if gotDrops := readReplaceDropCount(t, mapOps) - dropsBefore; gotDrops != 0 {
						t.Fatalf("hop %d incremented STATS_REPLACE_CSID_DROP to %d, want 0", hop, gotDrops)
					}
					gotDA := packetOuterDA(t, curPkt)
					if hop < g.hops-1 {
						// Verify block+C-SID match next hop H_{hop+1} (ignoring low index bits in byte 15).
						gotRaw := gotDA.As16()
						wantRaw := specs[hop+1].SID.As16()
						gotRaw[15] &^= idxMask
						if gotRaw != wantRaw {
							t.Fatalf("hop %d -> next DA (masked) = %s, want H_%d %s (raw got=%s)",
								hop, netip.AddrFrom16(gotRaw), hop+1, specs[hop+1].SID, gotDA)
						}
					} else if gotDA != m.serviceSID {
						t.Fatalf("final transport hop %d -> DA = %s, want service SID %s", hop, gotDA, m.serviceSID)
					}
				}

				// Step 3: Final End.DT4 decapsulation on the service SID.
				svcPrefix := m.serviceSID.String() + "/128"
				dt4Entry := &bpf.SidFunctionEntry{
					Action: uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4),
				}
				if err := mapOps.CreateSidFunction(svcPrefix, dt4Entry, bpf.NewSidAuxL3Vrf(0), bpf.OwnerRPC); err != nil {
					t.Fatalf("CreateSidFunction(End.DT4): %v", err)
				}
				ret, decapPkt := runXDP(t, objs.VinberoMain, curPkt)
				if err := mapOps.DeleteSidFunction(svcPrefix, bpf.OwnerRPC); err != nil {
					t.Fatalf("DeleteSidFunction(End.DT4): %v", err)
				}
				if ret != bpf.XDP_PASS && ret != bpf.XDP_REDIRECT {
					t.Fatalf("End.DT4 action = %d, want XDP_PASS or XDP_REDIRECT", ret)
				}
				if gotDrops := readReplaceDropCount(t, mapOps) - dropsBefore; gotDrops != 0 {
					t.Fatalf("STATS_REPLACE_CSID_DROP = %d, want 0", gotDrops)
				}

				// Verify intact decapsulated inner IPv4 packet & payload.
				parsed := gopacket.NewPacket(decapPkt, layers.LayerTypeEthernet, gopacket.Default)
				ipLayer := parsed.Layer(layers.LayerTypeIPv4)
				if ipLayer == nil {
					t.Fatalf("decapsulated packet missing IPv4 layer (len=%d)", len(decapPkt))
				}
				ip4 := ipLayer.(*layers.IPv4)
				if !ip4.SrcIP.Equal(innerSrc) || !ip4.DstIP.Equal(innerDst) {
					t.Fatalf("inner IPv4 %s -> %s, want %s -> %s", ip4.SrcIP, ip4.DstIP, innerSrc, innerDst)
				}
				app := parsed.ApplicationLayer()
				if app == nil || !bytes.Equal(app.Payload(), innerPayload) {
					var gotPayload []byte
					if app != nil {
						gotPayload = app.Payload()
					}
					t.Fatalf("inner payload = %q, want %q", gotPayload, innerPayload)
				}
			})
		}
	}
}

// TestReplaceCSID_PackerPlainEndTail walks the list the packer builds for a
// REPLACE-C-SID SID followed by a plain End of the same block and structure,
// [X, C{E}] (RFC 9800 Section 6.2), through Vinbero's endpoints: X writes E's
// C-SID with index K-1 into the DA, E (End, installed for its locator and
// function as Section 5.3 recommends) moves on to the service SID, and
// End.DT4 decapsulates.
func TestReplaceCSID_PackerPlainEndTail(t *testing.T) {
	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	setupReplaceForwardingEnv(t)
	mapOps := bpf.NewMapOperations(objs)

	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	x, xPrefix := makeReplaceHopSpec(block, 32, 0)
	e := x
	eRaw := x.SID.As16()
	binary.BigEndian.PutUint32(eRaw[6:10], 0x2222_0001)
	e.SID = netip.AddrFrom16(eRaw)
	e.Behavior = 0x0001 // End, no C-SID flavor
	ePrefix := netip.PrefixFrom(e.SID, 80).String()
	serviceSID := netip.MustParseAddr("fd00:9:9::1")

	packed, err := headend.PackSegments([]headend.SegmentSpec{x, e}, headend.PackOptions{
		ForSRPolicyTransport: true,
		MaxSegments:          bpf.MaxSegments - 1,
	})
	if err != nil {
		t.Fatalf("PackSegments: %v", err)
	}
	var c [16]byte
	binary.BigEndian.PutUint32(c[12:16], 0x2222_0001)
	if want := []netip.Addr{x.SID, netip.AddrFrom16(c)}; len(packed.Segments) != 2 ||
		packed.Segments[0] != want[0] || packed.Segments[1] != want[1] {
		t.Fatalf("packed = %v, want %v", packed.Segments, want)
	}

	const pid = uint32(40)
	if err := mapOps.UpsertSRPolicy(pid, packed.Segments); err != nil {
		t.Fatalf("UpsertSRPolicy: %v", err)
	}
	t.Cleanup(func() { _ = mapOps.DeleteSRPolicy(pid) })
	var segs [bpf.MaxSegments][bpf.IPv6AddrLen]uint8
	segs[0] = serviceSID.As16()
	he := &bpf.HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
		NumSegments: 1,
		PolicyId:    pid,
		SrcAddr:     netip.MustParseAddr("fc00::1").As16(),
		Segments:    segs,
	}
	if err := mapOps.CreateHeadendV4("192.0.2.0/24", he, bpf.OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4: %v", err)
	}
	t.Cleanup(func() { _ = mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC) })
	dropsBefore := readReplaceDropCount(t, mapOps)

	innerSrc, innerDst := net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4()
	ret, pkt := runXDP(t, objs.VinberoMain, buildTestIPv4Packet(t, innerSrc, innerDst, []byte("plain-end-tail")))
	if ret != bpf.XDP_REDIRECT || packetOuterDA(t, pkt) != x.SID {
		t.Fatalf("headend: action %d DA %s, want XDP_REDIRECT to %s", ret, packetOuterDA(t, pkt), x.SID)
	}
	if err := mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC); err != nil {
		t.Fatalf("DeleteHeadendV4: %v", err)
	}

	hop := func(prefix string, action vinberov1.Srv6LocalAction, aux *bpf.SidAuxEntry, want netip.Addr) {
		t.Helper()
		entry := &bpf.SidFunctionEntry{Action: uint8(action)}
		if err := mapOps.CreateSidFunction(prefix, entry, aux, bpf.OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction(%s): %v", prefix, err)
		}
		ret, pkt = runXDP(t, objs.VinberoMain, pkt)
		if err := mapOps.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
			t.Fatalf("DeleteSidFunction(%s): %v", prefix, err)
		}
		if ret != bpf.XDP_REDIRECT {
			t.Fatalf("%s %s: action %d, want XDP_REDIRECT", action, prefix, ret)
		}
		if got := packetOuterDA(t, pkt); got != want {
			t.Fatalf("%s %s: DA %s, want %s", action, prefix, got, want)
		}
	}
	eWithIndex := e.SID.As16()
	eWithIndex[15] = 3 // K-1
	hop(xPrefix, vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		bpf.NewSidAuxReplace([16]byte{}, 6, 4), netip.AddrFrom16(eWithIndex))
	hop(ePrefix, vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, nil, serviceSID)
	if got := readReplaceDropCount(t, mapOps) - dropsBefore; got != 0 {
		t.Fatalf("STATS_REPLACE_CSID_DROP = %d, want 0", got)
	}

	svcPrefix := serviceSID.String() + "/128"
	dt4 := &bpf.SidFunctionEntry{Action: uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)}
	if err := mapOps.CreateSidFunction(svcPrefix, dt4, bpf.NewSidAuxL3Vrf(0), bpf.OwnerRPC); err != nil {
		t.Fatalf("CreateSidFunction(End.DT4): %v", err)
	}
	ret, pkt = runXDP(t, objs.VinberoMain, pkt)
	_ = mapOps.DeleteSidFunction(svcPrefix, bpf.OwnerRPC)
	if ret != bpf.XDP_PASS && ret != bpf.XDP_REDIRECT {
		t.Fatalf("End.DT4 action = %d, want XDP_PASS or XDP_REDIRECT", ret)
	}
	ip4, ok := gopacket.NewPacket(pkt, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok || !ip4.DstIP.Equal(innerDst) {
		t.Fatalf("decapsulated packet has no inner IPv4 to %s", innerDst)
	}
}

// TestNextCSID_PackerPlainEndTail walks the list the packer builds for two
// uN SIDs followed by a classic End of the same block and node length,
// [C{1,2,E}] (RFC 9800 Section 6.2, S10-S14), through Vinbero's endpoints:
// each uN shifts the container, which leaves exactly E's SID in the DA, E
// (End, installed at /128) moves on to the service SID, and End.DT4
// decapsulates.
func TestNextCSID_PackerPlainEndTail(t *testing.T) {
	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	setupReplaceForwardingEnv(t)
	mapOps := bpf.NewMapOperations(objs)

	uN := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}
	end := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	n1, n2 := netip.MustParseAddr("fc00:0:1::"), netip.MustParseAddr("fc00:0:2::")
	e := netip.MustParseAddr("fc00:0:3:1::")
	serviceSID := netip.MustParseAddr("fd00:9:9::1")
	packed, err := headend.PackSegments([]headend.SegmentSpec{
		{SID: n1, Structure: uN, Behavior: 0x002B},
		{SID: n2, Structure: uN, Behavior: 0x002B},
		{SID: e, Structure: end, Behavior: 0x0001},
	}, headend.PackOptions{ForSRPolicyTransport: true})
	if err != nil {
		t.Fatalf("PackSegments: %v", err)
	}
	container := netip.MustParseAddr("fc00:0:1:2:3:1::")
	if len(packed.Segments) != 1 || packed.Segments[0] != container {
		t.Fatalf("packed = %v, want [%s]", packed.Segments, container)
	}

	const pid = uint32(41)
	if err := mapOps.UpsertSRPolicy(pid, packed.Segments); err != nil {
		t.Fatalf("UpsertSRPolicy: %v", err)
	}
	t.Cleanup(func() { _ = mapOps.DeleteSRPolicy(pid) })
	var segs [bpf.MaxSegments][bpf.IPv6AddrLen]uint8
	segs[0] = serviceSID.As16()
	he := &bpf.HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
		NumSegments: 1,
		PolicyId:    pid,
		SrcAddr:     netip.MustParseAddr("fc00::1").As16(),
		Segments:    segs,
	}
	if err := mapOps.CreateHeadendV4("192.0.2.0/24", he, bpf.OwnerRPC); err != nil {
		t.Fatalf("CreateHeadendV4: %v", err)
	}
	t.Cleanup(func() { _ = mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC) })

	innerSrc, innerDst := net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4()
	ret, pkt := runXDP(t, objs.VinberoMain, buildTestIPv4Packet(t, innerSrc, innerDst, []byte("next-end-tail")))
	if ret != bpf.XDP_REDIRECT || packetOuterDA(t, pkt) != container {
		t.Fatalf("headend: action %d DA %s, want XDP_REDIRECT to %s", ret, packetOuterDA(t, pkt), container)
	}
	if err := mapOps.DeleteHeadendV4("192.0.2.0/24", bpf.OwnerRPC); err != nil {
		t.Fatalf("DeleteHeadendV4: %v", err)
	}

	hop := func(prefix string, action vinberov1.Srv6LocalAction, aux *bpf.SidAuxEntry, want netip.Addr) {
		t.Helper()
		entry := &bpf.SidFunctionEntry{Action: uint8(action)}
		if err := mapOps.CreateSidFunction(prefix, entry, aux, bpf.OwnerRPC); err != nil {
			t.Fatalf("CreateSidFunction(%s): %v", prefix, err)
		}
		ret, pkt = runXDP(t, objs.VinberoMain, pkt)
		if err := mapOps.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
			t.Fatalf("DeleteSidFunction(%s): %v", prefix, err)
		}
		if ret != bpf.XDP_REDIRECT {
			t.Fatalf("%s %s: action %d, want XDP_REDIRECT", action, prefix, ret)
		}
		if got := packetOuterDA(t, pkt); got != want {
			t.Fatalf("%s %s: DA %s, want %s", action, prefix, got, want)
		}
	}
	hop("fc00:0:1::/48", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, bpf.NewSidAuxUsid([16]byte{}, 4),
		netip.MustParseAddr("fc00:0:2:3:1::"))
	hop("fc00:0:2::/48", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, bpf.NewSidAuxUsid([16]byte{}, 4), e)
	hop(e.String()+"/128", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, nil, serviceSID)

	svcPrefix := serviceSID.String() + "/128"
	dt4 := &bpf.SidFunctionEntry{Action: uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)}
	if err := mapOps.CreateSidFunction(svcPrefix, dt4, bpf.NewSidAuxL3Vrf(0), bpf.OwnerRPC); err != nil {
		t.Fatalf("CreateSidFunction(End.DT4): %v", err)
	}
	ret, pkt = runXDP(t, objs.VinberoMain, pkt)
	_ = mapOps.DeleteSidFunction(svcPrefix, bpf.OwnerRPC)
	if ret != bpf.XDP_PASS && ret != bpf.XDP_REDIRECT {
		t.Fatalf("End.DT4 action = %d, want XDP_PASS or XDP_REDIRECT", ret)
	}
	ip4, ok := gopacket.NewPacket(pkt, layers.LayerTypeEthernet, gopacket.Default).Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok || !ip4.DstIP.Equal(innerDst) {
		t.Fatalf("decapsulated packet has no inner IPv4 to %s", innerDst)
	}
}
