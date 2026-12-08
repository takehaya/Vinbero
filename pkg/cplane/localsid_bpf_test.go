package cplane

import (
	"net"
	"net/netip"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/packet"
	sdkcplane "github.com/takehaya/vinbero/sdk/go/cplane"
)

func buildTestSRv6Packet(t *testing.T, srcIP, dstIP netip.Addr, segments []netip.Addr) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip6 := &layers.IPv6{
		Version:    6,
		SrcIP:      srcIP.AsSlice(),
		DstIP:      dstIP.AsSlice(),
		NextHeader: layers.IPProtocol(43),
		HopLimit:   64,
	}
	srh := &packet.Srv6Layer{
		NextHeader:   58,
		HdrExtLen:    uint8(len(segments) * 2),
		RoutingType:  4,
		SegmentsLeft: 1,
		LastEntry:    uint8(len(segments) - 1),
		Segments:     segments,
	}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
	_ = icmp.SetNetworkLayerForChecksum(ip6)
	echo := &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip6, srh, icmp, echo, gopacket.Payload(make([]byte, 32))); err != nil {
		t.Fatalf("serialize SRv6 packet: %v", err)
	}
	return buf.Bytes()
}

// TestLocalSIDArgumentBPF verifies end-to-end kernel BPF_MAP_TYPE_LPM_TRIE
// matching and XDP tail-call dispatch for a parameterized plugin local SID
// installed via LocalSIDSet.
func TestLocalSIDArgumentBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF_PROG_LOAD / BPF_PROG_TEST_RUN")
	}

	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)

	const pluginSlot uint32 = 33
	if err := objs.SidEndpointProgs.Update(pluginSlot, objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
		t.Fatalf("register plugin slot %d: %v", pluginSlot, err)
	}
	t.Cleanup(func() { _ = objs.SidEndpointProgs.Delete(pluginSlot) })

	locMgr := argumentTestLocators(t)
	set := NewLocalSIDSet(locMgr, mapOps, nil, nil)

	allocs, _, err := set.Apply(ownerA, []LocalSID{{
		Name: "self", Locator: "main", Slot: pluginSlot, ArgumentLen: 32,
	}}, unlimited)
	if err != nil {
		t.Fatalf("apply parameterized local SID: %v", err)
	}
	baseSID := allocs[0].SID
	dstWithArg, err := sdkcplane.WithSIDArgument(baseSID, sdkcplane.SIDStructure{
		LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32,
	}, 32, 0x12345678)
	if err != nil {
		t.Fatalf("WithSIDArgument: %v", err)
	}

	runAndDelta := func(dst netip.Addr) (uint32, uint64) {
		t.Helper()
		before, err := mapOps.ReadSlotStats(bpf.MapTypeEndpoint)
		if err != nil {
			t.Fatalf("ReadSlotStats before: %v", err)
		}
		pkt := buildTestSRv6Packet(t, netip.MustParseAddr("2001:db8::1"), dst, []netip.Addr{
			netip.MustParseAddr("fd00:1::99"), dst,
		})
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1500), Repeat: 1}
		ret, err := objs.VinberoMain.Run(&opts)
		if err != nil {
			t.Fatalf("VinberoMain.Run(%s): %v", dst, err)
		}
		after, err := mapOps.ReadSlotStats(bpf.MapTypeEndpoint)
		if err != nil {
			t.Fatalf("ReadSlotStats after: %v", err)
		}
		return ret, after[pluginSlot].Packets - before[pluginSlot].Packets
	}

	// With ArgumentLen=32 (/64 LPM entry), packet carrying non-zero argument bits
	// must match sid_function_map and tail-call plugin slot 33.
	ret, delta := runAndDelta(dstWithArg)
	if ret != 2 {
		t.Fatalf("AL=32 XDP return = %d, want XDP_PASS (2)", ret)
	}
	if delta != 1 {
		t.Fatalf("AL=32 slot_stats_endpoint[%d] delta = %d, want 1 (dst=%s, base=%s)", pluginSlot, delta, dstWithArg, baseSID)
	}

	// Downgrade to ArgumentLen=0 (/128 LPM entry): dstWithArg must miss, while
	// exact baseSID must hit slot 33.
	if _, _, err := set.Apply(ownerA, []LocalSID{{
		Name: "self", Locator: "main", Slot: pluginSlot, ArgumentLen: 0,
	}}, unlimited); err != nil {
		t.Fatalf("downgrade local SID to AL=0: %v", err)
	}
	if _, delta = runAndDelta(dstWithArg); delta != 0 {
		t.Fatalf("AL=0 dstWithArg unexpectedly hit slot %d (delta=%d)", pluginSlot, delta)
	}
	ret, delta = runAndDelta(baseSID)
	if ret != 2 || delta != 1 {
		t.Fatalf("AL=0 baseSID return=%d delta=%d, want return=2 delta=1", ret, delta)
	}
}
