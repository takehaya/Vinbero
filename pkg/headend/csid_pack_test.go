package headend

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

func replaceSpec32(block [6]byte, csid uint32, idx uint8) SegmentSpec {
	var raw [16]byte
	copy(raw[:6], block[:])
	binary.BigEndian.PutUint32(raw[6:10], csid)
	raw[15] = idx
	return SegmentSpec{
		SID:       netip.AddrFrom16(raw),
		Behavior:  bgp.BehaviorEndReplaceCSID,
		Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
	}
}

func replaceSpec16(block [6]byte, csid uint16, idx uint8) SegmentSpec {
	var raw [16]byte
	copy(raw[:6], block[:])
	binary.BigEndian.PutUint16(raw[6:8], csid)
	raw[15] = idx
	return SegmentSpec{
		SID:       netip.AddrFrom16(raw),
		Behavior:  bgp.BehaviorEndReplaceCSID,
		Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 0, FunctionLen: 16, ArgumentLen: 0},
	}
}

func container32(pos0, pos1, pos2, pos3 uint32) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint32(b[0:4], pos0)
	binary.BigEndian.PutUint32(b[4:8], pos1)
	binary.BigEndian.PutUint32(b[8:12], pos2)
	binary.BigEndian.PutUint32(b[12:16], pos3)
	return netip.AddrFrom16(b)
}

func container16(pos [8]uint16) netip.Addr {
	var b [16]byte
	for i, v := range pos {
		binary.BigEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return netip.AddrFrom16(b)
}

func TestPackSegments_ReplaceCSID32(t *testing.T) {
	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	csids := make([]uint32, 10)
	specs := make([]SegmentSpec, 10)
	for i := range csids {
		csids[i] = 0x1000_0001 + uint32(i)*0x0001_0001
		specs[i] = replaceSpec32(block, csids[i], 0)
	}

	// Exhaustively check R=1..10 for both standalone and SR Policy transport.
	for r := 1; r <= 10; r++ {
		for _, forTransport := range []bool{false, true} {
			name := fmt.Sprintf("R=%d/transport=%v", r, forTransport)
			t.Run(name, func(t *testing.T) {
				got, err := PackSegments(specs[:r], PackOptions{
					ForSRPolicyTransport: forTransport,
					MaxSegments:          bpf.MaxSegments,
				})
				if err != nil {
					t.Fatalf("PackSegments: %v", err)
				}
				var want []netip.Addr
				want = append(want, specs[0].SID)
				// Pack csids[1..r-1] into 4-slot containers from pos=3 down to pos=0.
				for base := 1; base < r; base += 4 {
					var slots [4]uint32
					for offset := 0; offset < 4 && base+offset < r; offset++ {
						slots[3-offset] = csids[base+offset]
					}
					want = append(want, container32(slots[0], slots[1], slots[2], slots[3]))
				}
				if forTransport && (r == 1 || (r-1)%4 == 0) {
					want = append(want, netip.IPv6Unspecified())
				}
				if !slices.Equal(got.Segments, want) {
					t.Fatalf("Segments =\n  %v\nwant:\n  %v", got.Segments, want)
				}
				wantReduced := len(want) < r
				if got.Reduced != wantReduced {
					t.Errorf("Reduced = %v, want %v", got.Reduced, wantReduced)
				}
			})
		}
	}
}

func TestPackSegments_ReplaceCSID16(t *testing.T) {
	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	csids := make([]uint16, 18)
	specs := make([]SegmentSpec, 18)
	for i := range csids {
		csids[i] = uint16(0x0101 + i)
		specs[i] = replaceSpec16(block, csids[i], 0)
	}

	// Exhaustively check R=1..18 (covering R=1, 8, 9=1+K, 10, 17=1+2K, 18).
	for r := 1; r <= 18; r++ {
		for _, forTransport := range []bool{false, true} {
			name := fmt.Sprintf("R=%d/transport=%v", r, forTransport)
			t.Run(name, func(t *testing.T) {
				got, err := PackSegments(specs[:r], PackOptions{
					ForSRPolicyTransport: forTransport,
					MaxSegments:          bpf.MaxSegments,
				})
				if err != nil {
					t.Fatalf("PackSegments: %v", err)
				}
				var want []netip.Addr
				want = append(want, specs[0].SID)
				for base := 1; base < r; base += 8 {
					var slots [8]uint16
					for offset := 0; offset < 8 && base+offset < r; offset++ {
						slots[7-offset] = csids[base+offset]
					}
					want = append(want, container16(slots))
				}
				if forTransport && (r == 1 || (r-1)%8 == 0) {
					want = append(want, netip.IPv6Unspecified())
				}
				if !slices.Equal(got.Segments, want) {
					t.Fatalf("Segments =\n  %v\nwant:\n  %v", got.Segments, want)
				}
				if wantReduced := len(want) < r; got.Reduced != wantReduced {
					t.Errorf("Reduced = %v, want %v", got.Reduced, wantReduced)
				}
			})
		}
	}
}

func TestPackSegments_MixedReplaceClassicAndNextCSID(t *testing.T) {
	blockA := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0x00, 0x01}
	blockB := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0x00, 0x02}
	classicSID := netip.MustParseAddr("fd00:9999::1")
	uStructNode := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 0}
	uStructFunc := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}

	t.Run("R=1 REPLACE followed by Classic emits :: even when not transport", func(t *testing.T) {
		segs := []SegmentSpec{
			replaceSpec32(blockA, 0x11112222, 0),
			{SID: classicSID},
		}
		got, err := PackSegments(segs, PackOptions{})
		if err != nil {
			t.Fatalf("PackSegments: %v", err)
		}
		want := []netip.Addr{segs[0].SID, netip.IPv6Unspecified(), classicSID}
		if !slices.Equal(got.Segments, want) {
			t.Fatalf("got %v, want %v", got.Segments, want)
		}
	})

	t.Run("R=5 REPLACE followed by different REPLACE block emits :: between blocks", func(t *testing.T) {
		segs := []SegmentSpec{
			replaceSpec32(blockA, 0x10010001, 0),
			replaceSpec32(blockA, 0x10020002, 0),
			replaceSpec32(blockA, 0x10030003, 0),
			replaceSpec32(blockA, 0x10040004, 0),
			replaceSpec32(blockA, 0x10050005, 0),
			replaceSpec32(blockB, 0x20010001, 0),
			replaceSpec32(blockB, 0x20020002, 0),
		}
		got, err := PackSegments(segs, PackOptions{ForSRPolicyTransport: true})
		if err != nil {
			t.Fatalf("PackSegments: %v", err)
		}
		want := []netip.Addr{
			segs[0].SID,
			container32(0x10050005, 0x10040004, 0x10030003, 0x10020002),
			netip.IPv6Unspecified(),
			segs[5].SID,
			container32(0, 0, 0, 0x20020002),
		}
		if !slices.Equal(got.Segments, want) {
			t.Fatalf("got %v, want %v", got.Segments, want)
		}
		if !got.Reduced {
			t.Error("expected Reduced=true")
		}
	})

	t.Run("NEXT-C-SID F3216 packs uN + uA into one container then transitions to REPLACE", func(t *testing.T) {
		segs := []SegmentSpec{
			{SID: netip.MustParseAddr("fc00:0000:0100::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0200::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0300:d004::"), Structure: uStructFunc},
			replaceSpec32(blockA, 0x11112222, 0),
			replaceSpec32(blockA, 0x33334444, 0),
		}
		got, err := PackSegments(segs, PackOptions{ForSRPolicyTransport: true})
		if err != nil {
			t.Fatalf("PackSegments: %v", err)
		}
		want := []netip.Addr{
			netip.MustParseAddr("fc00:0:100:200:300:d004::"),
			segs[3].SID,
			container32(0, 0, 0, 0x33334444),
		}
		if !slices.Equal(got.Segments, want) {
			t.Fatalf("got %v, want %v", got.Segments, want)
		}
		if !got.Reduced {
			t.Error("expected Reduced=true")
		}
	})

	t.Run("NEXT-C-SID spills cleanly to second container without splitting uA pair", func(t *testing.T) {
		segs := []SegmentSpec{
			{SID: netip.MustParseAddr("fc00:0000:0100::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0200::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0300::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0400::"), Structure: uStructNode},
			{SID: netip.MustParseAddr("fc00:0000:0500::"), Structure: uStructNode},
			// 5 slots used out of 6; a 2-slot uA must spill intact into container 2.
			{SID: netip.MustParseAddr("fc00:0000:0600:e001::"), Structure: uStructFunc},
		}
		got, err := PackSegments(segs, PackOptions{})
		if err != nil {
			t.Fatalf("PackSegments: %v", err)
		}
		want := []netip.Addr{
			netip.MustParseAddr("fc00:0:100:200:300:400:500:0"),
			netip.MustParseAddr("fc00:0:600:e001::"),
		}
		if !slices.Equal(got.Segments, want) {
			t.Fatalf("got %v, want %v", got.Segments, want)
		}
		if !got.Reduced {
			t.Error("expected Reduced=true")
		}
	})
}

func TestPackSegments_Errors(t *testing.T) {
	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}

	cases := []struct {
		name string
		segs []SegmentSpec
		opts PackOptions
	}{
		{name: "empty", segs: nil},
		{name: "invalid SID", segs: []SegmentSpec{{SID: netip.Addr{}}}},
		{name: "IPv4 SID", segs: []SegmentSpec{{SID: netip.MustParseAddr("10.0.0.1")}}},
		{name: "4-in-6 SID", segs: []SegmentSpec{{SID: netip.MustParseAddr("::ffff:10.0.0.1")}}},
		{name: "unspecified SID", segs: []SegmentSpec{{SID: netip.IPv6Unspecified()}}},
		{
			name: "REPLACE zero C-SID",
			segs: []SegmentSpec{replaceSpec32(block, 0, 0)},
		},
		{
			name: "REPLACE 32-bit non-zero byte-15 index bits",
			segs: []SegmentSpec{replaceSpec32(block, 0x11112222, 1)},
		},
		{
			name: "REPLACE 16-bit non-zero byte-15 index bit 2",
			segs: []SegmentSpec{replaceSpec16(block, 0x1234, 4)},
		},
		{
			name: "REPLACE bad geometry block_len=0",
			segs: []SegmentSpec{{
				SID:       netip.MustParseAddr("fd00:1::1"),
				Behavior:  bgp.BehaviorEndReplaceCSID,
				Structure: bgp.SIDStructure{LocatorBlockLen: 0, LocatorNodeLen: 16, FunctionLen: 16},
			}},
		},
		{
			name: "REPLACE bad geometry csid_len=24",
			segs: []SegmentSpec{{
				SID:       netip.MustParseAddr("fd00:1::"),
				Behavior:  bgp.BehaviorEndReplaceCSID,
				Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 8, FunctionLen: 16},
			}},
		},
		{
			name: "REPLACE block + csid > 120",
			segs: []SegmentSpec{{
				SID:       netip.MustParseAddr("fd00:1:2:3:4:5:6::"),
				Behavior:  bgp.BehaviorEndReplaceCSID,
				Structure: bgp.SIDStructure{LocatorBlockLen: 96, LocatorNodeLen: 16, FunctionLen: 16},
			}},
		},
		{
			name: "overflow default transport MaxSegments (9)",
			segs: func() []SegmentSpec {
				out := make([]SegmentSpec, 10)
				for i := range out {
					out[i] = SegmentSpec{SID: netip.MustParseAddr(fmt.Sprintf("fd00:1::%x", i+1))}
				}
				return out
			}(),
			opts: PackOptions{ForSRPolicyTransport: true},
		},
		{
			name: "overflow custom MaxSegments=2 for R=5 REPLACE transport (needs 3)",
			segs: []SegmentSpec{
				replaceSpec32(block, 0x1, 0),
				replaceSpec32(block, 0x2, 0),
				replaceSpec32(block, 0x3, 0),
				replaceSpec32(block, 0x4, 0),
				replaceSpec32(block, 0x5, 0),
			},
			opts: PackOptions{ForSRPolicyTransport: true, MaxSegments: 2},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := PackSegments(tc.segs, tc.opts); err == nil {
				t.Fatalf("PackSegments succeeded with %+v, want error", got)
			}
		})
	}
}

func BenchmarkPackSegmentsReplaceCSID16Hops(b *testing.B) {
	block := [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	specs := make([]SegmentSpec, 16)
	for i := range specs {
		specs[i] = replaceSpec32(block, 0x1000_0001+uint32(i), 0)
	}
	opts := PackOptions{ForSRPolicyTransport: true, MaxSegments: bpf.MaxSegments - 1}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		packed, err := PackSegments(specs, opts)
		if err != nil {
			b.Fatal(err)
		}
		if len(packed.Segments) != 5 {
			b.Fatalf("len = %d, want 5", len(packed.Segments))
		}
	}
}

// A full REPLACE container needs a full-format restart before the spill.
// A shorter NEXT run can pay for it on either side of the boundary.
func TestPackSegments_ReplaceSpill(t *testing.T) {
	next := []SegmentSpec{
		{SID: netip.MustParseAddr("fc00:0:1::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}, Behavior: behaviorEndNextCSID},
		{SID: netip.MustParseAddr("fc00:0:2:3:4::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}, Behavior: 0x0018},
	}
	for _, width := range []int{2, 4} {
		var run []SegmentSpec
		k := 16 / width
		for i := 1; i <= k+1; i++ {
			spec := tailReplace(uint32(i))
			if width == 2 {
				spec = replaceSpec16(tailBlock, uint16(i), 0)
			}
			run = append(run, spec)
		}
		for _, specs := range [][]SegmentSpec{slices.Concat(next, run), slices.Concat(run, next)} {
			packed, err := PackSegments(specs, PackOptions{ForSRPolicyTransport: true, MaxSegments: 5})
			if err != nil {
				t.Fatal(err)
			}
			if len(packed.Segments) != 5 || slices.Contains(packed.Segments, netip.IPv6Unspecified()) {
				t.Fatalf("want two REPLACE sequences and one NEXT container, got %v", packed.Segments)
			}
			i := slices.Index(packed.Segments, run[0].SID)
			if i < 0 || packed.Segments[i+2] != run[k-1].SID || packed.Segments[i+3] != netip.MustParseAddr(fmt.Sprintf("::%x", k+1)) {
				t.Fatalf("restart and spill: %v", packed.Segments)
			}
		}
	}
}

func TestReplaceRestartKeepsArgument(t *testing.T) {
	run := []SegmentSpec{tailReplace(1), tailReplace(2), tailReplace(3), tailReplace(4), tailReplace(5),
		{SID: netip.MustParseAddr("fc00:0:1::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}, Behavior: behaviorEndNextCSID},
		{SID: netip.MustParseAddr("fc00:0:2:3:4::"), Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}, Behavior: 0x0018}}
	// A legacy input may have argument bits above the two index bits.
	// Restarting from D would silently lose the bits inherited from A.
	run[0].SID = tailSID(tailBlock, 1, 0x10)
	got, err := PackSegments(run, PackOptions{})
	if err != nil || !slices.Contains(got.Segments, netip.IPv6Unspecified()) {
		t.Fatalf("unsafe restart: %v %v", got, err)
	}
}

func TestReplaceFoldBoundary(t *testing.T) {
	for n, offset := range map[int]uint8{1: 16, 2: 12, 3: 8, 4: 4, 5: 16} {
		var run []SegmentSpec
		for i := range n {
			run = append(run, tailReplace(uint32(i+1)))
		}
		got, err := PackSegments(run, PackOptions{ForSRPolicyTransport: true})
		if err != nil || got.Fold != (bpf.PolicyFold{Offset: offset, KindCSID: bpf.FoldReplace | 4, BlockLen: 6}) {
			t.Fatalf("%d SIDs: %v %v", n, got, err)
		}
	}
}
