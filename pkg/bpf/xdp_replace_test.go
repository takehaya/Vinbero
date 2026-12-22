package bpf

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"

	"github.com/vishvananda/netlink"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// End / End.X with REPLACE-CSID (RFC 9800 Sec.4.2) data-plane tests.
//
// Layout used throughout (LNFL=32, K=4 unless noted): 48-bit locator
// block fd00:aabb:ccdd, 32-bit C-SID, so the trigger prefix is /80 and
// the DA's low 2 bits carry the container index. Packed containers are
// encoded as 16-byte segment list entries with position 0 in the most
// significant bytes.
const (
	actionEndReplace  = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE)
	actionEndXReplace = uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE)

	replBlockBytes = uint8(6)
)

func (h *xdpTestHelper) createSidFunctionReplace(prefix string, action uint8, flavor uint8, nexthop [16]byte, csidLen uint8) {
	h.t.Helper()
	entry := &SidFunctionEntry{Action: action, Flavor: flavor}
	aux := NewSidAuxReplace(nexthop, replBlockBytes, csidLen)
	if err := h.mapOps.CreateSidFunction(prefix, entry, aux, OwnerRPC); err != nil {
		h.t.Fatalf("Failed to create SID function entry: %v", err)
	}
}

// mkContainer32 builds a packed container for LNFL=32: pos0 lands in the
// most significant 4 bytes (IETF bit order), pos3 in the least.
func mkContainer32(pos0, pos1, pos2, pos3 uint32) net.IP {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b[0:], pos0)
	binary.BigEndian.PutUint32(b[4:], pos1)
	binary.BigEndian.PutUint32(b[8:], pos2)
	binary.BigEndian.PutUint32(b[12:], pos3)
	return net.IP(b)
}

// replDA builds a DA for the /80 entry: block + csid + zero argument with
// the index in the low bits of byte 15.
func replDA(csid uint32, idx uint8) net.IP {
	b := make([]byte, 16)
	copy(b, []byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd})
	binary.BigEndian.PutUint32(b[6:], csid)
	b[15] = idx
	return net.IP(b)
}

// replDA16 builds a DA for a /64 LNFL=16 entry: block + 16-bit csid + zero
// argument with the 3-bit index in byte 15.
func replDA16(csid uint16, idx uint8) net.IP {
	b := make([]byte, 16)
	copy(b, []byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd})
	binary.BigEndian.PutUint16(b[6:], csid)
	b[15] = idx
	return net.IP(b)
}

func TestXDPProgEndReplace(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	// The USD subtest needs the same behavior with a different flavor. It
	// goes on its own locator rather than a second helper, whose map reset
	// would drop the entry above out from under the later subtests.
	h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, flavorUSD, [16]byte{}, 4)

	src := net.ParseIP("fd00:1:1::1")

	t.Run("walk within a container", func(t *testing.T) {
		// idx=2: read SegList[SL=1][1], replace the C-SID, idx becomes 1.
		// SL and the SRH stay untouched.
		segs := []net.IP{
			mkContainer32(0, 0, 0, 0),                                     // SegList[0], unused this hop
			mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd), // SegList[1], current
		}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected fail-closed XDP_DROP (FIB miss), got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x510500bb, 1); !got.Equal(want) {
			t.Errorf("DA = %v, want %v", got, want)
		}
		if out[ethHeaderLen+ipv6HeaderLen+3] != 1 {
			t.Errorf("segments_left mutated to %d, want 1", out[ethHeaderLen+ipv6HeaderLen+3])
		}
		if hl := outPktHopLimit(t, out); hl != 63 {
			t.Errorf("hop limit = %d, want 63", hl)
		}
	})

	t.Run("cross into the next container", func(t *testing.T) {
		// idx=0: SL 1 -> 0, idx wraps to K-1=3 and the C-SID comes from
		// the new container's least significant position.
		segs := []net.IP{
			mkContainer32(0x52060011, 0x52060022, 0x52060033, 0x52060044), // becomes current
			mkContainer32(0, 0, 0, 0),
		}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 0), segs, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x52060044, 3); !got.Equal(want) {
			t.Errorf("DA = %v, want %v", got, want)
		}
		if out[ethHeaderLen+ipv6HeaderLen+3] != 0 {
			t.Errorf("segments_left = %d, want 0", out[ethHeaderLen+ipv6HeaderLen+3])
		}
	})

	t.Run("early container end loads the next full SID", func(t *testing.T) {
		// idx=2 but SegList[1][1] == 0: R06-R10 replaces the whole DA
		// with SegList[0] (a fully formed SID, not a packed container).
		next := net.ParseIP("fd00:9:9::99")
		segs := []net.IP{
			next,
			mkContainer32(0x510500aa, 0, 0x510500cc, 0x510500dd),
		}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 1)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
		}
		if got := outPktDA(t, out); !got.Equal(next) {
			t.Errorf("DA = %v, want %v (full SID load)", got, next)
		}
		if out[ethHeaderLen+ipv6HeaderLen+3] != 0 {
			t.Errorf("segments_left = %d, want 0", out[ethHeaderLen+ipv6HeaderLen+3])
		}
	})

	t.Run("terminal with index zero passes up", func(t *testing.T) {
		segs := []net.IP{mkContainer32(0, 0, 0, 0)}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 0), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Errorf("expected XDP_PASS, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x11112222, 0); !got.Equal(want) {
			t.Errorf("DA = %v, want %v (untouched)", got, want)
		}
	})

	t.Run("terminal via zero C-SID below the index passes up", func(t *testing.T) {
		// SL=0, idx=2, SegList[0][1] == 0: S02's second disjunct.
		segs := []net.IP{mkContainer32(0x510500aa, 0, 0x510500cc, 0x510500dd)}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Errorf("expected XDP_PASS, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x11112222, 2); !got.Equal(want) {
			t.Errorf("DA = %v, want %v (untouched)", got, want)
		}
	})

	t.Run("hop limit exhausted drops before any mutation", func(t *testing.T) {
		segs := []net.IP{
			mkContainer32(0, 0, 0, 0),
			mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd),
		}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 1)
		if err != nil {
			t.Fatal(err)
		}
		pkt[ethHeaderLen+7] = 1 // hop limit
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected XDP_DROP, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x11112222, 2); !got.Equal(want) {
			t.Errorf("DA = %v, want %v (unmutated)", got, want)
		}
	})

	t.Run("inflated last entry beyond the declared SRH drops", func(t *testing.T) {
		// A short SRH whose first_segment points past its Hdr Ext Len
		// must not let payload bytes be read as C-SIDs.
		segs := []net.IP{mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd)}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkt[ethHeaderLen+ipv6HeaderLen+4] = 5 // first_segment, but hdrlen covers 1 entry
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected XDP_DROP, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x11112222, 2); !got.Equal(want) {
			t.Errorf("DA = %v, want %v (unmutated)", got, want)
		}
	})

	t.Run("terminal non-tunnel payload with USD passes up", func(t *testing.T) {
		// RFC 8986 Sec.4.16.3: USD decaps tunnelled payloads only; a plain
		// ICMPv6 terminal packet keeps normal upper-layer processing.
		segs := []net.IP{mkContainer32(0, 0, 0, 0)}
		pkt, err := buildSRv6Packet(src, replDA(0x33334444, 0), segs, 0)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_PASS {
			t.Errorf("expected XDP_PASS, got %d", ret)
		}
		if got, want := outPktDA(t, out), replDA(0x33334444, 0); !got.Equal(want) {
			t.Errorf("DA = %v, want %v (untouched)", got, want)
		}
	})

	t.Run("segments_left beyond last entry drops", func(t *testing.T) {
		segs := []net.IP{mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd)}
		pkt, err := buildSRv6Packet(src, replDA(0x11112222, 2), segs, 3)
		if err != nil {
			t.Fatal(err)
		}
		ret, _ := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected XDP_DROP, got %d", ret)
		}
	})
}

// PSP at the R09 insertion point: a zero C-SID ends the container early,
// the next entry is loaded as a full 128-bit SID, and since it is the
// last segment (nsl == 0) the SRH is popped around it.
func TestXDPProgEndReplacePSPEarlyContainerEnd(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)

	next := net.ParseIP("fd00:9:9::99")
	segs := []net.IP{
		next,
		mkContainer32(0x510500aa, 0, 0x510500cc, 0x510500dd), // SegList[1][1] == 0
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 2), segs, 1)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
	}
	if got := outPktDA(t, out); !got.Equal(next) {
		t.Errorf("DA = %v, want %v (full SID load)", got, next)
	}
	if nh := out[ethHeaderLen+6]; nh == 43 {
		t.Errorf("SRH still present after PSP (nexthdr=%d)", nh)
	}
}

// A zero C-SID in position K-1 of the next container is the reserved
// terminator where a well-formed sequence always has its first C-SID:
// the cross path must drop without advancing anything.
func TestXDPProgEndReplaceZeroFirstCsidDrops(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)

	segs := []net.IP{
		mkContainer32(0x52060011, 0x52060022, 0x52060033, 0), // K-1 (first C-SID) zero
		mkContainer32(0, 0, 0, 0),
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 0), segs, 1)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected XDP_DROP, got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x11112222, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v (unmutated)", got, want)
	}
	if out[ethHeaderLen+ipv6HeaderLen+3] != 1 {
		t.Errorf("segments_left = %d, want 1 (unmutated)", out[ethHeaderLen+ipv6HeaderLen+3])
	}
}

// Consecutive C-SIDs on the same node: an advance whose new DA matches
// another local entry cannot be reached by FIB self-forwarding, so it is
// re-dispatched to that entry's slot (like uN's shift loop). Two entries
// on one node walk two steps of the same container in a single pass.
func TestXDPProgEndReplaceSameNodeRedispatch(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, 0, [16]byte{}, 4)

	// DA = entry A, idx=2; SegList[0][1] = entry B's C-SID, [0][0] a
	// foreign C-SID. Execution 1 (A): idx->1, DA C-SID = B -> local
	// re-match, tail call into B. Execution 2 (B): idx->0, DA C-SID =
	// foreign -> FIB (miss, fail-closed drop). Two hop limits spent.
	segs := []net.IP{mkContainer32(0x510500aa, 0x33334444, 0, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 2), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP after both steps, got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x510500aa, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v (replace at A, re-dispatch, replace at B)", got, want)
	}
	if hl := outPktHopLimit(t, out); hl != 62 {
		t.Errorf("hop limit = %d, want 62 (two logical hops)", hl)
	}
}

// The early-container-end full-SID load can also land on a local SID
// (Copilot round-3 finding): it must be re-dispatched, not FIB-dropped.
func TestXDPProgEndReplaceEarlyEndLandsOnLocalSid(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, 0, [16]byte{}, 4)

	// idx=2 but SegList[1][1]==0: load SegList[0] as the full next SID,
	// which is entry B's bare SID (idx=0, SL now 0) -> re-dispatch -> B
	// terminal -> XDP_PASS (local delivery).
	segs := []net.IP{
		net.ParseIP("fd00:aabb:ccdd:3333:4444::"),
		mkContainer32(0x510500aa, 0, 0x510500cc, 0x510500dd),
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 2), segs, 1)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("expected XDP_PASS (terminal at the loaded local SID), got %d", ret)
	}
	if got, want := outPktDA(t, out), net.ParseIP("fd00:aabb:ccdd:3333:4444::"); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
}

// PSP fires before a same-node re-dispatch: the pop is the advancing
// entry's own step, so the next entry receives the packet already
// SRH-less and is dispatched on the no-SRH contract.
func TestXDPProgEndReplacePSPThenSameNodeTerminal(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, 0, [16]byte{}, 4)

	// SL=0, idx=1 at A: advance reads SegList[0][0] = B, idx becomes 0,
	// R20.1 holds (SL==0 && idx==0) so A pops the SRH, then the local
	// re-match hands the bare packet to B, whose terminal passes it up.
	segs := []net.IP{mkContainer32(0x33334444, 0, 0, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 1), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("expected XDP_PASS (terminal at B after the pop), got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x33334444, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
	if nh := out[ethHeaderLen+6]; nh == 43 {
		t.Errorf("SRH still present after PSP (nexthdr=%d)", nh)
	}
}

func TestXDPProgEndReplacePSP(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)

	// SL=0, idx=1: not terminal (SegList[0][0] != 0). The execution
	// replaces the C-SID, idx becomes 0, and R20.1 (SL==0 && idx==0)
	// pops the SRH.
	segs := []net.IP{mkContainer32(0x510500aa, 0, 0, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 1), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x510500aa, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
	if nh := out[ethHeaderLen+6]; nh == 43 {
		t.Errorf("SRH still present after PSP (nexthdr=%d)", nh)
	}
}

func TestXDPProgEndXReplace(t *testing.T) {
	h := newXDPTestHelper(t)
	var nexthop [16]byte
	copy(nexthop[:], net.ParseIP("fe80::1").To16())
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndXReplace, 0, nexthop, 4)

	// Same walk as End(REP), forwarded towards the aux nexthop. Forwarding
	// is off in the test namespace, so the adjacency lookup fails and the
	// packet drops (an unresolved neighbour would be handed to tc instead:
	// adjacency_handoff_test.go).
	segs := []net.IP{
		mkContainer32(0, 0, 0, 0),
		mkContainer32(0x510500aa, 0x510500bb, 0x510500cc, 0x510500dd),
	}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 2), segs, 1)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
	}
	if got, want := outPktDA(t, out), replDA(0x510500bb, 1); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
}

func TestXDPProgEndReplaceCsid16(t *testing.T) {
	h := newXDPTestHelper(t)
	// LNFL=16: K=8, 3 index bits, C-SID at bytes [6..8), trigger /64.
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111::/64", actionEndReplace, 0, [16]byte{}, 2)

	da := make(net.IP, 16)
	copy(da, []byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x11})
	da[15] = 5 // idx
	container := make(net.IP, 16)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint16(container[i*2:], uint16(0xa0a0+i))
	}
	segs := []net.IP{mkContainer32(0, 0, 0, 0), container}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), da, segs, 1)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
	}
	want := make(net.IP, 16)
	copy(want, da)
	binary.BigEndian.PutUint16(want[6:], 0xa0a4) // SegList[1][4]
	want[15] = 4
	if got := outPktDA(t, out); !got.Equal(want) {
		t.Errorf("DA = %v, want %v", got, want)
	}
}

// Terminal USD with the SRH present: SL=0 at a bare REPLACE SID with a
// tunnelled payload strips everything down to the inner packet
// (endpoint_handle_usd), exactly like classic End+USD.
func TestXDPProgEndReplaceUSDTerminal(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorUSD, [16]byte{}, 4)

	segs := []net.IP{replDA(0x11112222, 0)}
	pkt, err := buildEncapsulatedPacket(
		net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 0), segs, 0,
		net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_REDIRECT && ret != XDP_PASS {
		t.Errorf("expected XDP_REDIRECT or XDP_PASS (lookup on the ingress device) after decap, got %d", ret)
	}
	if got, want := outPktDA(t, out), net.ParseIP("2001:db8::2"); !got.Equal(want) {
		t.Errorf("inner DA = %v, want %v (outer + SRH stripped)", got, want)
	}
}

// Terminal USP: the SRH is popped and the packet continues to the DA.
func TestXDPProgEndReplaceUSPTerminal(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorUSP, [16]byte{}, 4)

	segs := []net.IP{replDA(0x11112222, 0)}
	pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 0), segs, 0)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_PASS {
		t.Errorf("expected XDP_PASS (the kernel processes the next header), got %d", ret)
	}
	if nh := out[ethHeaderLen+6]; nh == 43 {
		t.Errorf("SRH still present after USP (nexthdr=%d)", nh)
	}
	if got, want := outPktDA(t, out), replDA(0x11112222, 0); !got.Equal(want) {
		t.Errorf("DA = %v, want %v (unchanged)", got, want)
	}
}

// End.X(REP) + USD: the exposed packet leaves over the adjacency, both
// at an SRH terminal and on the no-SRH reduced-encaps path.
func TestXDPProgEndXReplaceUSDAdjacency(t *testing.T) {
	h := newXDPTestHelper(t)
	nexthop, mac := adjacencyEnv(t)
	var nh [16]byte
	copy(nh[:], nexthop.To16())
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndXReplace, flavorUSD, nh, 4)

	t.Run("SRH terminal", func(t *testing.T) {
		segs := []net.IP{replDA(0x11112222, 0)}
		pkt, err := buildEncapsulatedPacket(
			net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 0), segs, 0,
			net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT {
			fatalNoRedirect(t, ret)
		}
		if got, want := outPktDA(t, out), net.ParseIP("2001:db8::2"); !got.Equal(want) {
			t.Errorf("inner DA = %v, want %v", got, want)
		}
		if got := net.HardwareAddr(out[0:6]); got.String() != mac.String() {
			t.Errorf("eth dst = %v, want %v", got, mac)
		}
	})

	t.Run("no SRH", func(t *testing.T) {
		pkt, err := buildEncapsulatedPacketNoSRH(
			net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 0),
			net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_REDIRECT {
			fatalNoRedirect(t, ret)
		}
		if got := net.HardwareAddr(out[0:6]); got.String() != mac.String() {
			t.Errorf("eth dst = %v, want %v", got, mac)
		}
	})
}

func TestXDPProgEndReplaceUSDNoSrh(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorUSD, [16]byte{}, 4)

	// A bare REPLACE SID as the last C-SID of a reduced-encaps packet:
	// no SRH, tunnelled payload, USD decaps. The nonzero index is ignored
	// (RFC 9800 Sec.4.2: without an SRH the Argument is not processed).
	pkt, err := buildEncapsulatedPacketNoSRH(
		net.ParseIP("fd00:1:1::1"), replDA(0x11112222, 2),
		net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"), innerTypeIPv6)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_REDIRECT && ret != XDP_PASS {
		t.Errorf("expected XDP_REDIRECT or XDP_PASS (lookup on the ingress device), got %d", ret)
	}
	if got, want := outPktDA(t, out), net.ParseIP("2001:db8::2"); !got.Equal(want) {
		t.Errorf("inner DA = %v, want %v (decapped)", got, want)
	}
}

// 1-SID (N == 1) REPLACE-C-SID transport followed by an explicit all-zero
// terminator container (::) and a 128-bit uncompressed Service SID: crossing
// at idx=0 recognizes :: and reloads the full 128-bit Service SID under both
// Full SRH (H.Encaps) and Reduced SRH (H.Encaps.Red), for LNFL=32 (K=4) and
// LNFL=16 (K=8), preserving both zero and non-zero low bits of the Service SID.
func TestXDPProgEndReplaceZeroTerminator1SID(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
	h.createSidFunctionReplace("fd00:aabb:ccdd:5555::/64", actionEndReplace, 0, [16]byte{}, 2)

	src := net.ParseIP("fd00:1:1::1")
	csidVariants := []struct {
		name string
		h0   net.IP
	}{
		{"csid32_K4", replDA(0x11112222, 0)},
		{"csid16_K8", replDA16(0x5555, 0)},
	}
	svcSIDs := []struct {
		name string
		sid  net.IP
	}{
		{"zero_low_bits", net.ParseIP("fd00:9:9:d004::")},
		{"nonzero_low_bits", net.ParseIP("fd00:9:9::1")},
	}

	for _, cv := range csidVariants {
		for _, sv := range svcSIDs {
			for _, reduced := range []bool{false, true} {
				form := "H.Encaps"
				segs := []net.IP{sv.sid, net.IPv6zero, cv.h0}
				if reduced {
					form = "H.Encaps.Red"
					segs = []net.IP{sv.sid, net.IPv6zero}
				}
				name := fmt.Sprintf("%s/%s/%s", cv.name, sv.name, form)
				t.Run(name, func(t *testing.T) {
					pkt, err := buildSRv6Packet(src, cv.h0, segs, 2)
					if err != nil {
						t.Fatal(err)
					}
					ret, out := h.run(pkt)
					if ret != XDP_DROP {
						t.Errorf("expected fail-closed XDP_DROP (FIB miss), got %d", ret)
					}
					if got := outPktDA(t, out); !got.Equal(sv.sid) {
						t.Errorf("DA = %v, want %v (full 128-bit Service SID)", got, sv.sid)
					}
					if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
						t.Errorf("segments_left = %d, want 0", sl)
					}
					if hl := outPktHopLimit(t, out); hl != 63 {
						t.Errorf("hop limit = %d, want 63", hl)
					}
				})
			}
		}
	}
}

// (1 + K)-SID (N == 5 for K=4) REPLACE-C-SID full-container transport + ::
// terminator + 128-bit Service SID: walk all 5 hops sequentially with resolved
// underlay forwarding so every hop redirects cleanly, hop limit decrements by
// 1 per hop, final DA == S_svc, segments_left == 0, and STATS_REPLACE_CSID_DROP == 0.
func TestXDPProgEndReplaceZeroTerminatorFullContainerWalk(t *testing.T) {
	requireScratchNetns(t)
	nexthop, _ := adjacencyEnv(t)
	linkA, err := netlink.LinkByName("uadj-a")
	if err != nil {
		t.Fatalf("uadj-a: %v", err)
	}
	for _, cidr := range []string{"fd00:aabb:ccdd::/48", "fd00:9:9::/48"} {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", cidr, err)
		}
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: linkA.Attrs().Index,
			Dst:       dst,
			Gw:        nexthop,
		}); err != nil {
			t.Fatalf("route add %s: %v", cidr, err)
		}
	}

	src := net.ParseIP("fd00:1:1::1")
	csids := [5]uint32{0x11110001, 0x11110002, 0x11110003, 0x11110004, 0x11110005}
	prefixes := [5]string{
		"fd00:aabb:ccdd:1111:0001::/80",
		"fd00:aabb:ccdd:1111:0002::/80",
		"fd00:aabb:ccdd:1111:0003::/80",
		"fd00:aabb:ccdd:1111:0004::/80",
		"fd00:aabb:ccdd:1111:0005::/80",
	}
	svcSID := net.ParseIP("fd00:9:9::1")
	fullContainer := mkContainer32(csids[4], csids[3], csids[2], csids[1])

	for _, reduced := range []bool{false, true} {
		form := "H.Encaps"
		segs := []net.IP{svcSID, net.IPv6zero, fullContainer, replDA(csids[0], 0)}
		if reduced {
			form = "H.Encaps.Red"
			segs = []net.IP{svcSID, net.IPv6zero, fullContainer}
		}
		t.Run(form, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			delta := statDelta(t, h)

			pkt, err := buildSRv6Packet(src, replDA(csids[0], 0), segs, 3)
			if err != nil {
				t.Fatal(err)
			}

			for hop := 0; hop < len(csids); hop++ {
				h.createSidFunctionReplace(prefixes[hop], actionEndReplace, 0, [16]byte{}, 4)
				ret, out := h.run(pkt)
				if err := h.mapOps.DeleteSidFunction(prefixes[hop], OwnerRPC); err != nil {
					t.Fatalf("hop %d delete SID: %v", hop+1, err)
				}
				if ret != XDP_REDIRECT {
					t.Fatalf("hop %d: expected XDP_REDIRECT, got %d", hop+1, ret)
				}

				wantHL := uint8(64 - (hop + 1))
				if hl := outPktHopLimit(t, out); hl != wantHL {
					t.Fatalf("hop %d: hop limit = %d, want %d", hop+1, hl, wantHL)
				}

				if hop < len(csids)-1 {
					wantDA := replDA(csids[hop+1], uint8(3-hop))
					if got := outPktDA(t, out); !got.Equal(wantDA) {
						t.Fatalf("hop %d: DA = %v, want %v", hop+1, got, wantDA)
					}
					if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 2 {
						t.Fatalf("hop %d: segments_left = %d, want 2", hop+1, sl)
					}
				} else {
					if got := outPktDA(t, out); !got.Equal(svcSID) {
						t.Fatalf("hop %d: final DA = %v, want %v", hop+1, got, svcSID)
					}
					if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
						t.Fatalf("hop %d: final segments_left = %d, want 0", hop+1, sl)
					}
				}
				pkt = out
			}

			if got := delta("REPLACE_CSID_DROP"); got != 0 {
				t.Errorf("REPLACE_CSID_DROP = %d, want 0", got)
			}
		})
	}
}

// PSP flavor on a 1-SID (N == 1) :: terminator transition: since loading
// SegList[nsl - 1] lands on SL == 0, the SRH is stripped and DA == S_svc.
func TestXDPProgEndReplacePSPZeroTerminator(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavorPSP, [16]byte{}, 4)

	src := net.ParseIP("fd00:1:1::1")
	h0 := replDA(0x11112222, 0)
	svcSID := net.ParseIP("fd00:9:9::1")

	for _, reduced := range []bool{false, true} {
		form := "H.Encaps"
		segs := []net.IP{svcSID, net.IPv6zero, h0}
		if reduced {
			form = "H.Encaps.Red"
			segs = []net.IP{svcSID, net.IPv6zero}
		}
		t.Run(form, func(t *testing.T) {
			pkt, err := buildSRv6Packet(src, h0, segs, 2)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
			}
			if got := outPktDA(t, out); !got.Equal(svcSID) {
				t.Errorf("DA = %v, want %v", got, svcSID)
			}
			verifySRHAbsent(t, out)
			if hl := outPktHopLimit(t, out); hl != 63 {
				t.Errorf("hop limit = %d, want 63", hl)
			}
		})
	}

	// When another uncompressed SID follows S_svc (nsl - 1 == 1 != 0),
	// PSP must keep the SRH intact.
	t.Run("non-penultimate keeps SRH", func(t *testing.T) {
		finalSID := net.ParseIP("fd00:9:9::2")
		pkt, err := buildSRv6Packet(src, h0, []net.IP{finalSID, svcSID, net.IPv6zero, h0}, 3)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_DROP {
			t.Errorf("expected fail-closed XDP_DROP, got %d", ret)
		}
		if got := outPktDA(t, out); !got.Equal(svcSID) {
			t.Errorf("DA = %v, want %v", got, svcSID)
		}
		verifySRHPresent(t, out)
		if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 1 {
			t.Errorf("segments_left = %d, want 1", sl)
		}
		if hl := outPktHopLimit(t, out); hl != 63 {
			t.Errorf("hop limit = %d, want 63", hl)
		}
	})
}

// Same-node local-SID redispatch on a 1-SID :: terminator transition:
// END_REPLACE transitioning via :: to another local SID on the same node
// (END_REPLACE terminal, End.DT4, or END_REPLACE+USD) executes the target
// behavior in the same pass.
func TestXDPProgEndReplaceZeroTerminatorLocalRedispatch(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	h0 := replDA(0x11112222, 0)

	t.Run("local END_REPLACE terminal", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
		h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, 0, [16]byte{}, 4)

		target := net.ParseIP("fd00:aabb:ccdd:3333:4444::")
		for _, reduced := range []bool{false, true} {
			form := "H.Encaps"
			segs := []net.IP{target, net.IPv6zero, h0}
			if reduced {
				form = "H.Encaps.Red"
				segs = []net.IP{target, net.IPv6zero}
			}
			t.Run(form, func(t *testing.T) {
				pkt, err := buildSRv6Packet(src, h0, segs, 2)
				if err != nil {
					t.Fatal(err)
				}
				ret, out := h.run(pkt)
				if ret != XDP_PASS {
					t.Errorf("expected XDP_PASS at local terminal SID, got %d", ret)
				}
				if got := outPktDA(t, out); !got.Equal(target) {
					t.Errorf("DA = %v, want %v", got, target)
				}
				if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
					t.Errorf("segments_left = %d, want 0", sl)
				}
				if hl := outPktHopLimit(t, out); hl != 63 {
					t.Errorf("hop limit = %d, want 63", hl)
				}
			})
		}
	})

	t.Run("local End.DT4", func(t *testing.T) {
		innerSrc := net.ParseIP("10.0.0.1").To4()
		innerDst := net.ParseIP("192.0.2.100").To4()
		dt4SID := net.ParseIP("fd00:9:9::1")

		for _, flavor := range []struct {
			name string
			val  uint8
		}{
			{"plain", 0},
			{"PSP", flavorPSP},
		} {
			t.Run(flavor.name, func(t *testing.T) {
				h := newXDPTestHelper(t)
				h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, flavor.val, [16]byte{}, 4)
				h.createSidFunctionWithVRF("fd00:9:9::1/128", actionEndDT4, 0)

				segs := []net.IP{dt4SID, net.IPv6zero}
				pkt, err := buildEncapsulatedPacket(src, h0, segs, 2, innerSrc, innerDst, innerTypeIPv4)
				if err != nil {
					t.Fatal(err)
				}
				ret, out := h.run(pkt)
				if ret != XDP_PASS && ret != XDP_REDIRECT {
					t.Errorf("expected XDP_PASS or XDP_REDIRECT after End.DT4 decap, got %d", ret)
				}
				verifyDecapsulated(t, out, innerSrc, innerDst, true)
			})
		}
	})

	t.Run("local END_REPLACE USD", func(t *testing.T) {
		h := newXDPTestHelper(t)
		h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
		h.createSidFunctionReplace("fd00:aabb:ccdd:3333:4444::/80", actionEndReplace, flavorUSD, [16]byte{}, 4)

		target := net.ParseIP("fd00:aabb:ccdd:3333:4444::")
		innerSrc := net.ParseIP("2001:db8::1")
		innerDst := net.ParseIP("2001:db8::2")
		pkt, err := buildEncapsulatedPacket(src, h0, []net.IP{target, net.IPv6zero, h0}, 2, innerSrc, innerDst, innerTypeIPv6)
		if err != nil {
			t.Fatal(err)
		}
		ret, out := h.run(pkt)
		if ret != XDP_PASS && ret != XDP_REDIRECT {
			t.Errorf("expected XDP_PASS or XDP_REDIRECT after USD decap, got %d", ret)
		}
		verifyDecapsulated(t, out, innerSrc, innerDst, false)
	})
}

// End.X(REP) transitioning via :: to S_svc forwards over the configured
// adjacency rather than doing a FIB lookup on S_svc.
func TestXDPProgEndXReplaceZeroTerminatorAdjacency(t *testing.T) {
	requireScratchNetns(t)
	nexthop, mac := adjacencyEnv(t)
	var nh [16]byte
	copy(nh[:], nexthop.To16())

	h := newXDPTestHelper(t)
	h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndXReplace, 0, nh, 4)

	src := net.ParseIP("fd00:1:1::1")
	h0 := replDA(0x11112222, 0)
	// S_svc has no FIB route; only adjacency forwarding can redirect it.
	svcSID := net.ParseIP("fd00:9:9::1")

	for _, reduced := range []bool{false, true} {
		form := "H.Encaps"
		segs := []net.IP{svcSID, net.IPv6zero, h0}
		if reduced {
			form = "H.Encaps.Red"
			segs = []net.IP{svcSID, net.IPv6zero}
		}
		t.Run(form, func(t *testing.T) {
			pkt, err := buildSRv6Packet(src, h0, segs, 2)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if ret != XDP_REDIRECT {
				fatalNoRedirect(t, ret)
			}
			if got := outPktDA(t, out); !got.Equal(svcSID) {
				t.Errorf("DA = %v, want %v", got, svcSID)
			}
			if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
				t.Errorf("segments_left = %d, want 0", sl)
			}
			if hl := outPktHopLimit(t, out); hl != 63 {
				t.Errorf("hop limit = %d, want 63", hl)
			}
			if got := net.HardwareAddr(out[0:6]); got.String() != mac.String() {
				t.Errorf("eth dst = %v, want %v (adjacency MAC)", got, mac)
			}
		})
	}
}

// Malformed zero-first-CSID containers must still drop unmutated and count
// STATS_REPLACE_CSID_DROP: a trailing :: with no following SID (nsl == 0)
// and any container with pos[K-1] == 0 but non-zero upper bytes.
func TestXDPProgEndReplaceZeroTerminatorMalformedDrops(t *testing.T) {
	src := net.ParseIP("fd00:1:1::1")
	h0 := replDA(0x11112222, 0)
	svcSID := net.ParseIP("fd00:9:9::1")

	tests := []struct {
		name string
		segs []net.IP
		sl   uint8
	}{
		{
			name: "trailing_zero_container_nsl0_full_srh",
			segs: []net.IP{net.IPv6zero, h0},
			sl:   1,
		},
		{
			name: "trailing_zero_container_nsl0_reduced_srh",
			segs: []net.IP{net.IPv6zero},
			sl:   1,
		},
		{
			name: "nonzero_upper_half_posKminus1_zero_full_srh",
			segs: []net.IP{svcSID, mkContainer32(0x52060011, 0, 0, 0), h0},
			sl:   2,
		},
		{
			name: "nonzero_upper_half_posKminus1_zero_reduced_srh",
			segs: []net.IP{svcSID, mkContainer32(0x52060011, 0, 0, 0)},
			sl:   2,
		},
		{
			name: "nonzero_lower_half_posKminus1_zero",
			segs: []net.IP{svcSID, mkContainer32(0, 0, 0x00000001, 0), h0},
			sl:   2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelperWithStats(t)
			h.createSidFunctionReplace("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, 0, [16]byte{}, 4)
			delta := statDelta(t, h)

			pkt, err := buildSRv6Packet(src, h0, tc.segs, tc.sl)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if ret != XDP_DROP {
				t.Errorf("expected XDP_DROP, got %d", ret)
			}
			if got := outPktDA(t, out); !got.Equal(h0) {
				t.Errorf("DA = %v, want %v (unmutated)", got, h0)
			}
			if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != tc.sl {
				t.Errorf("segments_left = %d, want %d (unmutated)", sl, tc.sl)
			}
			if hl := outPktHopLimit(t, out); hl != 64 {
				t.Errorf("hop limit = %d, want 64 (unmutated)", hl)
			}
			if got := delta("REPLACE_CSID_DROP"); got != 1 {
				t.Errorf("REPLACE_CSID_DROP = %d, want 1", got)
			}
		})
	}
}

// End.LBS(REP) transitioning via :: to an uncompressed 128-bit Service SID
// reloads the full 128-bit SID intact (R06-R10) rather than composing onto
// its target block (which only applies to compressed C-SID advances).
func TestXDPProgEndLbsReplaceZeroTerminator(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunctionLbs("fd00:aabb:ccdd:1111:2222::/80", actionEndReplace, [16]byte{}, 6, 4, net.ParseIP("fd77:7777:7777::"), 6)

	src := net.ParseIP("fd00:1:1::1")
	h0 := replDA(0x11112222, 0)
	svcSID := net.ParseIP("fd00:9:9::1")
	pkt, err := buildSRv6Packet(src, h0, []net.IP{svcSID, net.IPv6zero}, 2)
	if err != nil {
		t.Fatal(err)
	}
	ret, out := h.run(pkt)
	if ret != XDP_DROP {
		t.Errorf("expected fail-closed XDP_DROP (FIB miss), got %d", ret)
	}
	if got := outPktDA(t, out); !got.Equal(svcSID) {
		t.Errorf("DA = %v, want %v (full 128-bit Service SID, not target block)", got, svcSID)
	}
	if sl := out[ethHeaderLen+ipv6HeaderLen+3]; sl != 0 {
		t.Errorf("segments_left = %d, want 0", sl)
	}
	if hl := outPktHopLimit(t, out); hl != 63 {
		t.Errorf("hop limit = %d, want 63", hl)
	}
}
