package headend

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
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
			name: "a classic End ends a NEXT-C-SID run",
			segs: append(specsOf(f3216Node, behaviorEndNextCSID, "fc00:0:1::", "fc00:0:2::"),
				specsOf(f3216Func, behaviorEnd, "fc00:0:3:1::")...),
			want: addrs("fc00:0:1:2::", "fc00:0:3:1::"),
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
