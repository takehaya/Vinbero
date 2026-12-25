package bpf

import (
	"bytes"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// skBuffCtx mirrors struct __sk_buff from linux/bpf.h.
// Only fields allowed by convert___skb_to_skb() ctx_in are set;
// the rest must remain zero or the kernel returns EINVAL.
//
// Allowed fields: mark, priority, ingress_ifindex, ifindex, cb[5],
//
//	tstamp, wire_len, gso_segs, gso_size, hwtstamp
//
// NOT allowed (must be zero): data, data_end, data_meta, and others
// in the range offsetofend(cb)..offsetof(tstamp).
type skBuffCtx struct {
	Len            uint32
	PktType        uint32
	Mark           uint32
	QueueMapping   uint32
	Protocol       uint32
	VlanPresent    uint32
	VlanTci        uint32
	VlanProto      uint32
	Priority       uint32
	IngressIfindex uint32
	Ifindex        uint32
	TcIndex        uint32
	Cb             [5]uint32
	Hash           uint32
	TcClassid      uint32
	Data           uint32
	DataEnd        uint32
	NapiId         uint32
	Family         uint32
	RemoteIp4      uint32
	LocalIp4       uint32
	RemoteIp6      [4]uint32
	LocalIp6       [4]uint32
	RemotePort     uint32
	LocalPort      uint32
	DataMeta       uint32
	FlowKeys       uint64
	Tstamp         uint64
	WireLen        uint32
	GsoSegs        uint32
	Sk             uint64
	GsoSize        uint32
	TstampType     uint8
	Pad            [3]uint8
	Hwtstamp       uint64
}

// tcTestHelper provides common test utilities for TC program testing
type tcTestHelper struct {
	t      *testing.T
	objs   *BpfObjects
	mapOps *MapOperations
}

func newTCTestHelper(t *testing.T) *tcTestHelper {
	t.Helper()
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("Failed to load BPF objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	return &tcTestHelper{
		t:      t,
		objs:   objs,
		mapOps: NewMapOperations(objs),
	}
}

// run executes the TC program with proper __sk_buff context.
func (h *tcTestHelper) run(pkt []byte, ifindex uint32) (uint32, []byte) {
	h.t.Helper()
	ctx := skBuffCtx{
		Ifindex: ifindex,
	}
	ctxOut := skBuffCtx{}
	opts := ebpf.RunOptions{
		Data:       pkt,
		DataOut:    make([]byte, 1500),
		Context:    ctx,
		ContextOut: &ctxOut,
		Repeat:     1,
	}
	ret, err := h.objs.VinberoTcIngress.Run(&opts)
	if err != nil {
		h.t.Fatalf("Failed to run TC BPF program: %v", err)
	}
	return ret, opts.DataOut
}

// TestTCBumNoMeta verifies that packets without XDP BUM metadata pass through.
// skb->data_meta == skb->data in BPF_PROG_RUN (no metadata area),
// so tc_read_bum_meta returns false → TC_ACT_OK immediately.
func TestTCBumNoMeta(t *testing.T) {
	h := newTCTestHelper(t)
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		pkt  func() ([]byte, error)
	}{
		{
			"unicast IPv4 → TC_ACT_OK",
			func() ([]byte, error) {
				return buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.1").To4())
			},
		},
		{
			"unicast IPv6 → TC_ACT_OK",
			func() ([]byte, error) {
				return buildSimpleIPv6Packet(net.ParseIP("fd00::1"), net.ParseIP("fd00::2"))
			},
		},
		{
			"VLAN tagged IPv4 → TC_ACT_OK",
			func() ([]byte, error) {
				return buildVlanTaggedIPv4Packet(100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.1").To4())
			},
		},
		{
			"broadcast MAC without meta → TC_ACT_OK",
			func() ([]byte, error) {
				pkt, err := buildVlanTaggedIPv4Packet(100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.1").To4())
				if err != nil {
					return nil, err
				}
				overrideDstMAC(pkt, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
				return pkt, nil
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := tt.pkt()
			if err != nil {
				t.Fatalf("Failed to build packet: %v", err)
			}

			ret, _ := h.run(pkt, uint32(lo.Index))
			if ret != uint32(TC_ACT_OK) {
				t.Errorf("Expected TC_ACT_OK (%d), got %d", TC_ACT_OK, ret)
			} else {
				t.Logf("SUCCESS: %s (ifindex=%d)", tt.name, lo.Index)
			}
		})
	}
}

// TestTCBumProgramLoaded verifies the TC program is loaded alongside the XDP program
// and shares the same maps (headend_l2_map, fdb_map).
func TestTCBumProgramLoaded(t *testing.T) {
	h := newTCTestHelper(t)

	if h.objs.VinberoTcIngress == nil {
		t.Fatal("TC BUM program not loaded")
	}

	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	entry := &HeadendEntry{
		Mode:        3, // H.Encaps.L2
		NumSegments: numSegments,
		SrcAddr:     srcAddr,
		Segments:    segments,
		BdId:        100,
	}

	if err := h.mapOps.CreateHeadendL2(1, 100, entry, [ESILen]byte{}); err != nil {
		t.Fatalf("Failed to create headend L2 entry: %v", err)
	}
	t.Cleanup(func() { _ = h.mapOps.DeleteHeadendL2(1, 100) })

	got, err := h.mapOps.GetHeadendL2(1, 100)
	if err != nil {
		t.Fatalf("Failed to get headend L2 entry: %v", err)
	}
	if got.NumSegments != numSegments || got.BdId != 100 {
		t.Errorf("Map entry mismatch: segments=%d bd_id=%d", got.NumSegments, got.BdId)
	}

	t.Logf("SUCCESS: TC program loaded, maps shared with XDP")
}

// NOTE on TC BUM encap path testing:
//
// BPF_PROG_TEST_RUN for SchedCLS does NOT support injecting skb->data_meta.
// The kernel's convert___skb_to_skb() requires the range from
// offsetofend(__sk_buff, cb) to offsetof(__sk_buff, tstamp) — which includes
// data, data_end, and data_meta — to be zero (EINVAL otherwise).
// See: net/bpf/test_run.c L907-912
//
// The BUM encap+clone path (which reads XDP metadata via skb->data_meta)
// requires integration testing with network namespaces where XDP→TC chain
// runs on real interfaces.
//
// What IS unit-tested:
//   - TC fast-path: no metadata → TC_ACT_OK with proper ifindex (TestTCBumNoMeta)
//   - TC program loads and shares maps with XDP (TestTCBumProgramLoaded)
//   - XDP writes correct BUM metadata marker+vlan_id (TestXDPBumMetaWrite)

// runTCEncapCopy runs the tc path's encapsulation of one BUM copy (the
// clone tc_dispatch_bum_clones sends back to the AC, lo here, without a copy
// device, with the peer in cb[]) and returns the output packet. The test run returns the packet as the
// program left it, so the outer headers are there whether the outer lookup
// redirects the copy or drops it.
func (h *tcTestHelper) runTCEncapCopy(pkt []byte, bdID, index uint16, vlanID uint32) []byte {
	h.t.Helper()
	ctx := skBuffCtx{Ifindex: 1, Cb: [5]uint32{tcCopyMarker, uint32(bdID), uint32(index), vlanID, 1}}
	opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1600), Context: ctx, ContextOut: &skBuffCtx{}, Repeat: 1}
	if _, err := h.objs.VinberoTcIngress.Run(&opts); err != nil {
		h.t.Fatalf("tc test run: %v", err)
	}
	return opts.DataOut
}

// A tc-path BUM copy to a peer carries the SRH RFC 8986 gives its mode:
// H.Encaps.L2 lists every segment with Segments Left at the last index;
// H.Encaps.L2.Red leaves the first segment out of the SRH, so Segments Left
// is the number of entries the SRH holds, one past its Last Entry, and the
// first segment's node takes the next one from the list. The segment at
// Segments Left - 1 is always the second segment.
func TestTCBumCopySRHSegmentsLeft(t *testing.T) {
	const bdID = 300
	l2 := uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	red := uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
	for _, tt := range []struct {
		name          string
		mode          uint8
		segs          []string
		wantSL        uint8
		wantLastEntry uint8
	}{
		{"H.Encaps.L2 two segments", l2, []string{"fc00:b1::1", "fc00:b2::1"}, 1, 1},
		{"H.Encaps.L2.Red two segments", red, []string{"fc00:b1::1", "fc00:b2::1"}, 1, 0},
		{"H.Encaps.L2.Red three segments", red, []string{"fc00:b1::1", "fc00:b2::1", "fc00:b3::1"}, 2, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newTCTestHelper(t)
			src, _ := ParseIPv6("fc00:b0::1")
			segs, n, err := ParseSegments(tt.segs)
			if err != nil {
				t.Fatal(err)
			}
			peer := &HeadendEntry{Mode: tt.mode, NumSegments: n, SrcAddr: src, Segments: segs}
			if err := h.mapOps.CreateBdPeer(bdID, 0, peer, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
				t.Fatalf("CreateBdPeer: %v", err)
			}
			// The copy is back on its source AC, lo's untagged circuit.
			ac := &HeadendEntry{Mode: l2, NumSegments: n, SrcAddr: src, Segments: segs, BdId: bdID}
			if err := h.mapOps.CreateHeadendL2(1, 0, ac, [ESILen]byte{}); err != nil {
				t.Fatalf("CreateHeadendL2: %v", err)
			}

			pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1").To4(), net.ParseIP("10.97.0.1").To4())
			if err != nil {
				t.Fatal(err)
			}
			overrideDstMAC(pkt, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			out := h.runTCEncapCopy(pkt, bdID, 0, 0)

			ip6 := out[ethHeaderLen:]
			if ip6[6] != 43 {
				t.Fatalf("outer next header %d, want 43 (routing)", ip6[6])
			}
			if da, s1 := ip6[24:40], segs[0]; !bytes.Equal(da, s1[:]) {
				t.Errorf("outer DA %x, want the first segment %x", da, s1)
			}
			srh := ip6[ipv6HeaderLen:]
			sl, lastEntry := srh[3], srh[4]
			if sl != tt.wantSL || lastEntry != tt.wantLastEntry {
				t.Fatalf("SRH Segments Left %d, Last Entry %d; want %d, %d", sl, lastEntry, tt.wantSL, tt.wantLastEntry)
			}
			// No TLVs: Hdr Ext Len counts the segment list only, 2 units per entry.
			if hdrExtLen, want := int(srh[1]), 2*(int(lastEntry)+1); hdrExtLen != want {
				t.Errorf("SRH Hdr Ext Len %d, want %d for Last Entry %d", hdrExtLen, want, lastEntry)
			}
			next := srh[8+16*int(sl-1) : 8+16*int(sl)]
			if s2 := segs[1]; !bytes.Equal(next, s2[:]) {
				t.Errorf("segment list[%d] = %x, want the second segment %x", sl-1, next, s2)
			}
		})
	}
}
