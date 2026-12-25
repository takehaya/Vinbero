package bgp_test

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestSIDStructureClassification(t *testing.T) {
	cases := []struct {
		name     string
		s        bgp.SIDStructure
		behavior uint16
		want     bgp.SIDClass
		wantUSID bool
	}{
		{
			name:     "F3216 service SID (sum 64)",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassNextCSID,
			wantUSID: true,
		},
		{
			name:     "F4816 service SID (sum 80)",
			s:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassNextCSID,
			wantUSID: true,
		},
		{
			name:     "F3232 service SID (sum 96)",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32},
			want:     bgp.SIDClassNextCSID,
			wantUSID: true,
		},
		{
			name:     "F3216 with NEXT-CSID behavior codepoint 0x002B",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			behavior: 0x002B,
			want:     bgp.SIDClassNextCSID,
			wantUSID: true,
		},
		{
			name:     "F4816 bare node SID (FunctionLen 0)",
			s:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 0},
			want:     bgp.SIDClassNextCSID,
			wantUSID: true,
		},
		{
			name:     "REPLACE-CSID End 0x0065",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			behavior: 0x0065,
			want:     bgp.SIDClassReplaceCSID,
			wantUSID: true,
		},
		{
			name:     "REPLACE-CSID End.DT4 0x0077 without SID structure",
			s:        bgp.SIDStructure{},
			behavior: 0x0077,
			want:     bgp.SIDClassReplaceCSID,
			wantUSID: false,
		},
		{
			name:     "REPLACE-CSID End.XLBS 0x008D",
			s:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
			behavior: 0x008D,
			want:     bgp.SIDClassReplaceCSID,
			wantUSID: true,
		},
		{
			name:     "non-uniform 32/32/16/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 16},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "128-bit classic 64/32/32/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 64, LocatorNodeLen: 32, FunctionLen: 32},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "classic 48/16/64/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 64},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "non-zero argument is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "zero block len is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 0, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "non-byte-aligned block len is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 36, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "impossible 8-bit tail 56/32/32/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 56, LocatorNodeLen: 32, FunctionLen: 32},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "impossible 8-bit tail 88/16/16/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 88, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "unsupported classic 64/16/16/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 64, LocatorNodeLen: 16, FunctionLen: 16},
			behavior: 0x0013,
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
		{
			name:     "unsupported 8/16/16/0 is classic",
			s:        bgp.SIDStructure{LocatorBlockLen: 8, LocatorNodeLen: 16, FunctionLen: 16},
			want:     bgp.SIDClassClassic,
			wantUSID: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.s.Classification(tc.behavior); got != tc.want {
				t.Errorf("Classification(%#04x) = %v, want %v", tc.behavior, got, tc.want)
			}
			if got := tc.s.IsUSID(); got != tc.wantUSID {
				t.Errorf("IsUSID() = %v, want %v", got, tc.wantUSID)
			}
		})
	}
}

func TestReplaceCSIDBehaviorConstants(t *testing.T) {
	constants := []struct {
		name string
		code uint16
	}{
		{"End", bgp.BehaviorEndReplaceCSID},
		{"End.X", bgp.BehaviorEndXReplaceCSID},
		{"End.T", bgp.BehaviorEndTReplaceCSID},
		{"End.DT6", bgp.BehaviorEndDT6ReplaceCSID},
		{"End.DT4", bgp.BehaviorEndDT4ReplaceCSID},
		{"End.DT46", bgp.BehaviorEndDT46ReplaceCSID},
		{"End.DT2U", bgp.BehaviorEndDT2UReplaceCSID},
		{"End.DT2M", bgp.BehaviorEndDT2MReplaceCSID},
	}
	f3216 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	for _, tc := range constants {
		if !bgp.IsReplaceCSIDBehavior(tc.code) {
			t.Errorf("%s (%#04x): IsReplaceCSIDBehavior = false, want true", tc.name, tc.code)
		}
		if got := f3216.Classification(tc.code); got != bgp.SIDClassReplaceCSID {
			t.Errorf("%s (%#04x) with 32/16/16/0: Classification = %v, want SIDClassReplaceCSID", tc.name, tc.code, got)
		}
	}
}

func TestIsNextCSIDBehavior(t *testing.T) {
	want := map[uint16]bool{}
	for _, r := range [][2]uint16{{0x002B, 0x0032}, {0x0034, 0x003B}, {0x0055, 0x0061}} {
		for c := r[0]; c <= r[1]; c++ {
			want[c] = true
		}
	}
	for c := uint16(0); c < 0x0100; c++ {
		if got := bgp.IsNextCSIDBehavior(c); got != want[c] {
			t.Errorf("IsNextCSIDBehavior(0x%04X) = %v, want %v", c, got, want[c])
		}
		if want[c] && bgp.IsReplaceCSIDBehavior(c) {
			t.Errorf("0x%04X is both NEXT-CSID and REPLACE-CSID", c)
		}
	}
}

func TestSIDStructureValidForCompression(t *testing.T) {
	cases := []struct {
		s    bgp.SIDStructure
		want bool
	}{
		{bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 80}, true},
		{bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48}, true},
		{bgp.SIDStructure{LocatorBlockLen: 48, FunctionLen: 16, ArgumentLen: 64}, true},
		{bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}, false},
		{bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 16}, false},
		{bgp.SIDStructure{LocatorNodeLen: 16, ArgumentLen: 112}, false},
		{bgp.SIDStructure{LocatorBlockLen: 48, ArgumentLen: 80}, false},
		{bgp.SIDStructure{}, false},
	}
	for _, tc := range cases {
		if got := tc.s.ValidForCompression(); got != tc.want {
			t.Errorf("%+v.ValidForCompression() = %v, want %v", tc.s, got, tc.want)
		}
	}
}
