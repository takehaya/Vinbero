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

// Behavior codepoints used below (RFC 8986 and RFC 9800 Table 1).
const (
	behaviorEnd         uint16 = 0x0001
	behaviorEndX        uint16 = 0x0005
	behaviorEndNextCSID uint16 = 0x002B
	behaviorUANextCSID  uint16 = 0x0034
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func specsOf(st bgp.SIDStructure, behavior uint16, sids ...string) []SegmentSpec {
	out := make([]SegmentSpec, len(sids))
	for i, s := range sids {
		out[i] = SegmentSpec{SID: netip.MustParseAddr(s), Structure: st, Behavior: behavior}
	}
	return out
}

// A SID is compressed only when it has a C-SID flavor (RFC 9800 Section
// 6.2); a classic SID whose structure has a uSID shape goes out as it is.
func TestPackSegments_OnlyCSIDFlavorSIDsCompress(t *testing.T) {
	f3216Func := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	f3216Node := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}
	f3216NodeArg := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 80}
	f3216FuncArg := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64}

	cases := []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "classic End SIDs of a 32/16/16 locator stay as they are",
			segs: specsOf(f3216Func, behaviorEnd, "fc00:0:1:1::", "fc00:0:2:1::"),
			want: addrs("fc00:0:1:1::", "fc00:0:2:1::"),
		},
		{
			name: "classic End.X SIDs stay as they are",
			segs: specsOf(f3216Func, behaviorEndX, "fc00:0:1:e001::", "fc00:0:2:e002::"),
			want: addrs("fc00:0:1:e001::", "fc00:0:2:e002::"),
		},
		{
			name: "opaque behavior stays as it is",
			segs: specsOf(f3216Node, 0xFFFF, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1::", "fc00:0:2::"),
		},
		{
			name: "End with NEXT-CSID and the Section 6.1 argument length packs",
			segs: specsOf(f3216NodeArg, behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1:2::"),
		},
		{
			name: "End with NEXT-CSID and no argument length packs",
			segs: specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1:2::"),
		},
		{
			name: "uN then uA with NEXT-CSID codepoints pack into one container",
			segs: append(specsOf(f3216NodeArg, behaviorEndNextCSID, "fc00:0:1::"),
				specsOf(f3216FuncArg, behaviorUANextCSID, "fc00:0:2:e002::")...),
			want: addrs("fc00:0:1:2:e002::"),
		},
		{
			name: "NEXT-CSID codepoint with an argument length outside Section 6.1 stays as it is",
			segs: specsOf(bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 16},
				behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1::", "fc00:0:2::"),
		},
		{
			name: "unset behavior with a no-argument uSID structure packs",
			segs: specsOf(f3216Node, 0, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1:2::"),
		},
		{
			name: "unset behavior with an argument length stays as it is",
			segs: specsOf(f3216NodeArg, 0, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1::", "fc00:0:2::"),
		},
		{
			name: "a classic End that ends a NEXT-C-SID run is packed into its container",
			segs: append(specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
				specsOf(f3216Func, behaviorEnd, "fc00:0:3:1::")...),
			want: addrs("fc00:0:1:2:3:1::"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PackSegments(tc.segs, PackOptions{ForSRPolicyTransport: true})
			if err != nil {
				t.Fatalf("PackSegments: %v", err)
			}
			if !slices.Equal(got.Segments, tc.want) {
				t.Fatalf("got %v, want %v", got.Segments, tc.want)
			}
			if wantReduced := len(tc.want) < len(tc.segs); got.Reduced != wantReduced {
				t.Errorf("Reduced = %v, want %v", got.Reduced, wantReduced)
			}
		})
	}
}

// A NEXT-C-SID SID that cannot be split into uSIDs goes out as it is
// (RFC 9800 Section 6.2, last paragraph of the method) instead of failing
// the whole list.
func TestPackSegments_UnsplittableNextCSIDEmitsVerbatim(t *testing.T) {
	f3216Func := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	f3216Node := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}

	cases := []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "uN SIDs described with their locator's function length",
			segs: specsOf(f3216Func, behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
			want: addrs("fc00:0:1::", "fc00:0:2::"),
		},
		{
			name: "a container packed already",
			segs: specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1:2:3::"),
			want: addrs("fc00:0:1:2:3::"),
		},
		{
			name: "zero node uSID",
			segs: specsOf(f3216Func, 0, "fc00:0:0:d004::"),
			want: addrs("fc00:0:0:d004::"),
		},
		{
			name: "zero function uSID",
			segs: specsOf(f3216Func, 0, "fc00:0:100::"),
			want: addrs("fc00:0:100::"),
		},
		{
			name: "an unsplittable SID inside a run ends it and the run resumes after it",
			segs: specsOf(f3216Node, behaviorEndNextCSID,
				"fc00:0:1::", "fc00:0:2::", "fc00:0:3:4:5::", "fc00:0:6::", "fc00:0:7::"),
			want: addrs("fc00:0:1:2::", "fc00:0:3:4:5::", "fc00:0:6:7::"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PackSegments(tc.segs, PackOptions{ForSRPolicyTransport: true})
			if err != nil {
				t.Fatalf("PackSegments: %v", err)
			}
			if !slices.Equal(got.Segments, tc.want) {
				t.Fatalf("got %v, want %v", got.Segments, tc.want)
			}
		})
	}

	// An unusable address is still refused.
	bad := specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1::")
	bad = append(bad, SegmentSpec{SID: netip.MustParseAddr("::ffff:10.0.0.1"), Structure: f3216Node, Behavior: behaviorEndNextCSID})
	if _, err := PackSegments(bad, PackOptions{}); err == nil {
		t.Fatal("PackSegments accepted a 4-in-6 segment inside a NEXT-C-SID run")
	}
}

var tailBlock = [6]byte{0xfd, 0x00, 0xaa, 0xbb, 0x00, 0x01}

// 48/16/16/48, valid for compression (RFC 9800 Section 6.1).
var tailStruct = bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48}

func tailSID(block [6]byte, csid uint32, arg byte) netip.Addr {
	var raw [16]byte
	copy(raw[:6], block[:])
	binary.BigEndian.PutUint32(raw[6:10], csid)
	raw[15] = arg
	return netip.AddrFrom16(raw)
}

func tailReplace(csid uint32) SegmentSpec {
	return SegmentSpec{SID: tailSID(tailBlock, csid, 0), Structure: tailStruct, Behavior: bgp.BehaviorEndReplaceCSID}
}

// A SID without the REPLACE-CSID flavor right after a REPLACE-C-SID run is
// packed as the run's last C-SID (RFC 9800 Section 6.2 S06-S14, Section 4.2)
// instead of after an all-zero container that only Vinbero reads.
func TestPackSegments_ReplaceRunEndsWithPlainSID(t *testing.T) {
	plainEnd := SegmentSpec{SID: tailSID(tailBlock, 0x22220001, 0), Structure: tailStruct, Behavior: behaviorEnd}
	cases := []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "X then a plain End of the same block and structure",
			segs: []SegmentSpec{tailReplace(0x11110001), plainEnd},
			want: []netip.Addr{tailSID(tailBlock, 0x11110001, 0), container32(0, 0, 0, 0x22220001)},
		},
		{
			name: "X, Y then a plain End shares the container",
			segs: []SegmentSpec{tailReplace(0x11110001), tailReplace(0x11110002), plainEnd},
			want: []netip.Addr{tailSID(tailBlock, 0x11110001, 0), container32(0, 0, 0x22220001, 0x11110002)},
		},
		{
			name: "X then an End.DT4",
			segs: []SegmentSpec{tailReplace(0x11110001),
				{SID: tailSID(tailBlock, 0x33330001, 0), Structure: tailStruct, Behavior: 0x0013}},
			want: []netip.Addr{tailSID(tailBlock, 0x11110001, 0), container32(0, 0, 0, 0x33330001)},
		},
		{
			name: "a full container then a plain End opens the next one",
			segs: []SegmentSpec{tailReplace(0x11110001), tailReplace(0x11110002), tailReplace(0x11110003),
				tailReplace(0x11110004), tailReplace(0x11110005), plainEnd},
			want: []netip.Addr{
				tailSID(tailBlock, 0x11110001, 0),
				container32(0x11110005, 0x11110004, 0x11110003, 0x11110002),
				container32(0, 0, 0, 0x22220001),
			},
		},
	}
	for _, tc := range cases {
		for _, transport := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/transport=%v", tc.name, transport), func(t *testing.T) {
				got, err := PackSegments(tc.segs, PackOptions{ForSRPolicyTransport: transport})
				if err != nil {
					t.Fatalf("PackSegments: %v", err)
				}
				if !slices.Equal(got.Segments, tc.want) {
					t.Fatalf("got %v, want %v", got.Segments, tc.want)
				}
				if wantReduced := len(tc.want) < len(tc.segs); got.Reduced != wantReduced {
					t.Errorf("Reduced = %v, want %v", got.Reduced, wantReduced)
				}
			})
		}
	}

	// A following SID that ComCheck or Section 6.1 refuses is not packed, and
	// the run still ends with the all-zero container.
	x := tailReplace(0x11110001)
	zeroTerm := func(next SegmentSpec) []netip.Addr {
		return []netip.Addr{x.SID, netip.IPv6Unspecified(), next.SID}
	}
	refused := []struct {
		name string
		next SegmentSpec
		head SegmentSpec
	}{
		{"another block", SegmentSpec{SID: tailSID([6]byte{0xfd, 0, 0xaa, 0xbb, 0, 2}, 0x22220001, 0), Structure: tailStruct, Behavior: behaviorEnd}, x},
		{"another structure", SegmentSpec{SID: plainEnd.SID, Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 32, ArgumentLen: 48}, Behavior: behaviorEnd}, x},
		{"a non-zero argument", SegmentSpec{SID: tailSID(tailBlock, 0x22220001, 0x10), Structure: tailStruct, Behavior: behaviorEnd}, x},
		{"no structure", SegmentSpec{SID: plainEnd.SID, Behavior: behaviorEnd}, x},
		{"unset behavior", SegmentSpec{SID: plainEnd.SID, Structure: tailStruct}, x},
		{"opaque behavior", SegmentSpec{SID: plainEnd.SID, Structure: tailStruct, Behavior: 0xFFFF}, x},
		{"End.DT2M, which reads its argument", SegmentSpec{SID: plainEnd.SID, Structure: tailStruct, Behavior: 0x0018}, x},
		{"End.M.GTP4.E, which reads its argument", SegmentSpec{SID: plainEnd.SID, Structure: tailStruct, Behavior: 0x0048}, x},
		{"a NEXT-CSID flavor", SegmentSpec{SID: plainEnd.SID, Structure: tailStruct, Behavior: behaviorEndNextCSID}, x},
		{
			"a structure without the Section 6.1 argument length",
			SegmentSpec{SID: plainEnd.SID, Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}, Behavior: behaviorEnd},
			SegmentSpec{SID: x.SID, Structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}, Behavior: bgp.BehaviorEndReplaceCSID},
		},
	}
	for _, tc := range refused {
		for _, transport := range []bool{false, true} {
			t.Run(fmt.Sprintf("not packed: %s/transport=%v", tc.name, transport), func(t *testing.T) {
				got, err := PackSegments([]SegmentSpec{tc.head, tc.next}, PackOptions{ForSRPolicyTransport: transport})
				if err != nil {
					t.Fatalf("PackSegments: %v", err)
				}
				if want := zeroTerm(tc.next); !slices.Equal(got.Segments, want) {
					t.Fatalf("got %v, want %v", got.Segments, want)
				}
			})
		}
	}
}

// End.LBS and End.XLBS move the rest of the sequence onto their target block
// (RFC 9800 Section 7), so a run ends after them.
func TestPackSegments_RunEndsAfterLocatorBlockSwap(t *testing.T) {
	f3216Node := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}
	f3216NodeArg := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 80}
	const (
		endLBSNext  uint16 = 0x0060
		endXLBSNext uint16 = 0x0061
		endLBSRepl  uint16 = 0x008C
		endXLBSRepl uint16 = 0x008D
	)
	for _, tc := range []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "End.LBS with NEXT-CSID",
			segs: append(specsOf(f3216NodeArg, endLBSNext, "fc00:0:1::"),
				specsOf(f3216NodeArg, behaviorEndNextCSID, "fc00:0:2::", "fc00:0:3::")...),
			want: addrs("fc00:0:1::", "fc00:0:2:3::"),
		},
		{
			name: "End.XLBS with NEXT-CSID inside a run",
			segs: append(append(specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1::"),
				specsOf(f3216Node, endXLBSNext, "fc00:0:2::")...),
				specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:3::")...),
			want: addrs("fc00:0:1:2::", "fc00:0:3::"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PackSegments(tc.segs, PackOptions{})
			if err != nil {
				t.Fatalf("PackSegments: %v", err)
			}
			if !slices.Equal(got.Segments, tc.want) {
				t.Fatalf("got %v, want %v", got.Segments, tc.want)
			}
		})
	}

	lbs := func(csid uint32, behavior uint16) SegmentSpec {
		s := tailReplace(csid)
		s.Behavior = behavior
		return s
	}
	plainEnd := SegmentSpec{SID: tailSID(tailBlock, 0x22220001, 0), Structure: tailStruct, Behavior: behaviorEnd}
	for _, tc := range []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "End.LBS with REPLACE-CSID first",
			segs: []SegmentSpec{lbs(0x11110001, endLBSRepl), tailReplace(0x11110002)},
			want: []netip.Addr{tailSID(tailBlock, 0x11110001, 0), netip.IPv6Unspecified(), tailSID(tailBlock, 0x11110002, 0)},
		},
		{
			name: "End.XLBS with REPLACE-CSID inside a run, then a plain End",
			segs: []SegmentSpec{tailReplace(0x11110001), lbs(0x11110002, endXLBSRepl), plainEnd},
			want: []netip.Addr{tailSID(tailBlock, 0x11110001, 0), container32(0, 0, 0, 0x11110002), plainEnd.SID},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PackSegments(tc.segs, PackOptions{})
			if err != nil {
				t.Fatalf("PackSegments: %v", err)
			}
			if !slices.Equal(got.Segments, tc.want) {
				t.Fatalf("got %v, want %v", got.Segments, tc.want)
			}
		})
	}
}

// The SID right after a NEXT-C-SID run is packed into the run's last
// container (RFC 9800 Section 6.2, S10-S14) when the shift before it leaves
// exactly that SID in the DA.
func TestPackSegments_NextRunEndsWithPlainSID(t *testing.T) {
	f3216Func := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	f3216Node := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}
	f3216FuncArg := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64}
	run := func(sids ...string) []SegmentSpec { return specsOf(f3216Node, behaviorEndNextCSID, sids...) }
	end := func(st bgp.SIDStructure, behavior uint16, sid string) []SegmentSpec {
		return specsOf(st, behavior, sid)
	}
	cat := func(parts ...[]SegmentSpec) []SegmentSpec { return slices.Concat(parts...) }

	for _, tc := range []struct {
		name string
		segs []SegmentSpec
		want []netip.Addr
	}{
		{
			name: "the SID after the folded one starts a new entry",
			segs: cat(run("fc00:0:1::", "fc00:0:2::"), end(f3216Func, behaviorEnd, "fc00:0:3:1::"), run("fc00:0:4::")),
			want: addrs("fc00:0:1:2:3:1::", "fc00:0:4::"),
		},
		{
			name: "End.X with its argument length",
			segs: cat(run("fc00:0:1::"), end(f3216FuncArg, behaviorEndX, "fc00:0:2:e002::")),
			want: addrs("fc00:0:1:2:e002::"),
		},
		{
			name: "node and function fill the container exactly",
			segs: cat(run("fc00:0:1::", "fc00:0:2::", "fc00:0:3::", "fc00:0:4::"), end(f3216Func, behaviorEnd, "fc00:0:5:1::")),
			want: addrs("fc00:0:1:2:3:4:5:1"),
		},
		{
			name: "node and function do not fit the container",
			segs: cat(run("fc00:0:1::", "fc00:0:2::", "fc00:0:3::", "fc00:0:4::", "fc00:0:5::"), end(f3216Func, behaviorEnd, "fc00:0:6:1::")),
			want: addrs("fc00:0:1:2:3:4:5:0", "fc00:0:6:1::"),
		},
		{
			name: "F4816 run and End.X",
			segs: cat(specsOf(bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16}, behaviorEndNextCSID, "fc00:0:0:1::"),
				end(bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}, behaviorEndX, "fc00:0:0:2:e001::")),
			want: addrs("fc00:0:0:1:2:e001::"),
		},
		{
			name: "argument not zero",
			segs: cat(run("fc00:0:1::"), end(f3216FuncArg, behaviorEnd, "fc00:0:2:1::7")),
			want: addrs("fc00:0:1::", "fc00:0:2:1::7"),
		},
		{
			name: "non-byte-aligned argument fills the remaining bits",
			segs: cat(run("fc00:0:1::"), end(bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 13, ArgumentLen: 51}, 0x0018, "fc00:0:2:1::7:0")),
			want: addrs("fc00:0:1:2:1::7"),
		},
		{
			name: "FRR F3216 service after Linux next-csid nodes",
			segs: cat(run("fc00:0:1::", "fc00:0:2::"), end(f3216Func, 0xffff, "fc00:0:3:e001::")),
			want: addrs("fc00:0:1:2:3:e001::"),
		},
		{
			name: "advertised argument does not fit even though it is zero",
			segs: cat(run("fc00:0:1::"), end(f3216FuncArg, 0x0018, "fc00:0:2:1::")),
			want: addrs("fc00:0:1::", "fc00:0:2:1::"),
		},
		{
			name: "bits beyond the stated function",
			segs: cat(run("fc00:0:1::"), end(f3216Func, behaviorEnd, "fc00:0:2:1:5::")),
			want: addrs("fc00:0:1::", "fc00:0:2:1:5::"),
		},
		{
			name: "other block",
			segs: cat(run("fc00:0:1::"), end(f3216Func, behaviorEnd, "fc00:1:2:1::")),
			want: addrs("fc00:0:1::", "fc00:1:2:1::"),
		},
		{
			name: "other node length",
			segs: cat(run("fc00:0:1::"), end(bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32}, behaviorEnd, "fc00:0:2:1::")),
			want: addrs("fc00:0:1:2:1::"),
		},
		{
			name: "End.DT2M, which reads its argument",
			segs: cat(run("fc00:0:1::"), end(f3216Func, 0x0018, "fc00:0:2:1::")),
			want: addrs("fc00:0:1:2:1::"),
		},
		{
			name: "a run that ends at End.LBS",
			segs: cat(end(f3216Node, 0x0060, "fc00:0:1::"), end(f3216Func, behaviorEnd, "fc00:0:2:1::")),
			want: addrs("fc00:0:1::", "fc00:0:2:1::"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := PackSegments(tc.segs, PackOptions{ForSRPolicyTransport: true})
			if err != nil {
				t.Fatalf("PackSegments: %v", err)
			}
			if !slices.Equal(got.Segments, tc.want) {
				t.Fatalf("got %v, want %v", got.Segments, tc.want)
			}
			if wantReduced := len(tc.want) < len(tc.segs); got.Reduced != wantReduced {
				t.Errorf("Reduced = %v, want %v", got.Reduced, wantReduced)
			}
		})
	}

	// Section 6.3 rule 2 permits an earlier pop at the endpoint
	// preceding the final container. A PSP within it can still shift.
	psp := cat(specsOf(f3216Node, 0x002C, "fc00:0:1::"), end(f3216Func, behaviorEnd, "fc00:0:2:1::"))
	for _, tc := range []struct {
		opts PackOptions
		want []netip.Addr
	}{
		{PackOptions{}, addrs("fc00:0:1:2:1::")},
		{PackOptions{ForSRPolicyTransport: true}, addrs("fc00:0:1:2:1::")},
	} {
		got, err := PackSegments(psp, tc.opts)
		if err != nil {
			t.Fatalf("PackSegments(%+v): %v", tc.opts, err)
		}
		if !slices.Equal(got.Segments, tc.want) {
			t.Fatalf("PackSegments(%+v) = %v, want %v", tc.opts, got.Segments, tc.want)
		}
	}

	// At the transport limit: groups of two uN and a classic End fit one
	// entry each only when the End is folded.
	var segs []SegmentSpec
	var want []netip.Addr
	limit := bpf.MaxSegments - 1
	for g := 1; g <= limit; g++ {
		segs = cat(segs, run(fmt.Sprintf("fc00:0:%x::", 3*g), fmt.Sprintf("fc00:0:%x::", 3*g+1)),
			end(f3216Func, behaviorEnd, fmt.Sprintf("fc00:0:%x:1::", 3*g+2)))
		want = append(want, netip.MustParseAddr(fmt.Sprintf("fc00:0:%x:%x:%x:1::", 3*g, 3*g+1, 3*g+2)))
	}
	got, err := PackSegments(segs, PackOptions{ForSRPolicyTransport: true})
	if err != nil {
		t.Fatalf("PackSegments at the limit: %v", err)
	}
	if !slices.Equal(got.Segments, want) {
		t.Fatalf("got %v, want %v", got.Segments, want)
	}
}
