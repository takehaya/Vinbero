package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/cilium/ebpf"
)

// Values of DISPATCH_* in src/core/xdp_tailcall.h.
const (
	dispatchLocalSID = iota
	dispatchNoSRH
	dispatchHeadendV4
	dispatchHeadendV6
	dispatchHeadendL2
	dispatchServiceReturn
)

// setTailcallContext writes the tail-call context a program run directly will
// read. union is the content of the sid_entry / headend union.
func (h *xdpTestHelper) setTailcallContext(t *testing.T, dispatch uint8, union any) {
	t.Helper()
	var buf bytes.Buffer
	header := BpfTailcallCtx{L3Offset: ethHeaderLen, DispatchType: dispatch}
	for _, field := range []any{
		header.L3Offset, header.DispatchType, header.InnerProto, header.Slot, header.IrbRouted,
		header.SvcVlanId, header.VrfId, header.FlowHash, union,
	} {
		if err := binary.Write(&buf, binary.NativeEndian, field); err != nil {
			t.Fatal(err)
		}
	}
	value := make([]byte, h.objs.TailcallCtxMap.ValueSize())
	if buf.Len() > len(value) {
		t.Fatalf("context of %d bytes, the map holds %d", buf.Len(), len(value))
	}
	copy(value, buf.Bytes())
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	perCPU := make([][]byte, cpus)
	for i := range perCPU {
		perCPU[i] = value
	}
	if err := h.objs.TailcallCtxMap.Update(uint32(0), perCPU, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// The union of the context is a headend_entry only after a headend dispatch. A
// built-in headend program reached from an endpoint slot must drop instead of
// encapsulating with the segments an earlier packet left there.
func TestXDPProgHeadendRefusesEndpointContext(t *testing.T) {
	h := newXDPTestHelper(t)
	v6, err := buildSimpleIPv6Packet(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"))
	if err != nil {
		t.Fatal(err)
	}
	v4, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("10.0.0.2").To4())
	if err != nil {
		t.Fatal(err)
	}
	stale := struct {
		Mode, NumSegments      uint8
		FoldCsidLen, FoldSlots uint8
		PolicyID               uint32
		SrcAddr, DstAddr       [16]uint8
		Segments               [10][16]uint8
	}{NumSegments: 2, FoldCsidLen: 2, FoldSlots: 0x42}
	copy(stale.SrcAddr[:], net.ParseIP("fd00::1"))
	copy(stale.Segments[0][:], net.ParseIP("fd00:a::1"))
	copy(stale.Segments[1][:], net.ParseIP("fd00:b::1"))

	for _, tc := range []struct {
		name string
		prog *ebpf.Program
		pkt  []byte
		own  uint8
	}{
		{"H.Encaps v4", h.objs.TailcallHeadendV4H_encaps, v4, dispatchHeadendV4},
		{"H.Encaps v6", h.objs.TailcallHeadendV6H_encaps, v6, dispatchHeadendV6},
		{"H.Encaps.Red v6", h.objs.TailcallHeadendV6H_encapsRed, v6, dispatchHeadendV6},
		{"H.Encaps.L2", h.objs.TailcallHeadendL2H_encaps, v6, dispatchHeadendL2},
		{"H.Encaps.L2.Red", h.objs.TailcallHeadendL2H_encapsRed, v6, dispatchHeadendL2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dispatch := range []uint8{dispatchLocalSID, dispatchNoSRH, dispatchServiceReturn} {
				h.setTailcallContext(t, dispatch, stale)
				ret, out, err := runXDPProg(tc.prog, tc.pkt, xdpMdCtx{})
				if err != nil {
					t.Fatal(err)
				}
				if ret != XDP_DROP || !bytes.Equal(out, tc.pkt) {
					t.Errorf("dispatch %d: ret = %d, %d bytes became %d; want an untouched XDP_DROP",
						dispatch, ret, len(tc.pkt), len(out))
				}
			}
			// The same context from its own dispatcher is encapsulated.
			h.setTailcallContext(t, tc.own, stale)
			_, out, err := runXDPProg(tc.prog, tc.pkt, xdpMdCtx{})
			if err != nil {
				t.Fatal(err)
			}
			if len(out) <= len(tc.pkt) {
				t.Errorf("dispatch %d: the packet was not encapsulated", tc.own)
			}
		})
	}
}

// A built-in endpoint reached from a headend slot would read the headend mode
// as its SID action.
func TestXDPProgEndpointRefusesHeadendContext(t *testing.T) {
	h := newXDPTestHelper(t)
	const sid, nextSeg = "fd00:5a3::1", "fd00:5a3::99"
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fd00:1::1"), net.ParseIP(sid),
		[]net.IP{net.ParseIP(nextSeg), net.ParseIP(sid)}, 1,
		net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatal(err)
	}
	for dispatch := uint8(dispatchLocalSID); dispatch <= dispatchServiceReturn; dispatch++ {
		h.setTailcallContext(t, dispatch, [4]uint8{actionEnd})
		ret, out, err := runXDPProg(h.objs.TailcallEndpointEnd, pkt, xdpMdCtx{})
		if err != nil {
			t.Fatal(err)
		}
		// Both endpoint dispatches are accepted by tailcall_ctx_read_endpoint:
		// DISPATCH_LOCALSID advances the SRH, while DISPATCH_NOSRH hands a
		// non-USD End packet to the kernel untouched instead of parsing an SRH
		// or dropping as a refused context.
		if dispatch == dispatchLocalSID {
			if got := outerDA(out, ethHeaderLen); !got.Equal(net.ParseIP(nextSeg)) {
				t.Errorf("endpoint dispatch %d must be processed: ret = %d, DA = %s, want %s", dispatch, ret, got, nextSeg)
			}
			continue
		}
		if dispatch == dispatchNoSRH {
			if ret != XDP_PASS || !bytes.Equal(out, pkt) {
				t.Errorf("endpoint dispatch %d: ret = %d (DA %s), want an untouched XDP_PASS", dispatch, ret, outerDA(out, ethHeaderLen))
			}
			continue
		}
		if ret != XDP_DROP || !bytes.Equal(out, pkt) {
			t.Errorf("dispatch %d: ret = %d (DA %s), want an untouched XDP_DROP", dispatch, ret, outerDA(out, ethHeaderLen))
		}
	}
}
