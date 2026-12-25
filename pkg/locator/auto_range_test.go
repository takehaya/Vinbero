package locator

import (
	"net/netip"
	"testing"
)

func TestDefaultFunctionAutoRange(t *testing.T) {
	for _, tc := range []struct {
		name     string
		b        Behavior
		fl       uint8
		lo, hi   uint32
		gibBelow uint32 // 0: no function is GIB
	}{
		{"uSID 16-bit function: the LIB band", BehaviorNextCSID, 16, 0xe000, 0xfdff, 0xe000},
		{"uSID 32-bit function: the LIB band", BehaviorNextCSID, 32, 0xe0000000, 0xfdffffff, 0xe0000000},
		{"classic keeps 16-65534", BehaviorClassic, 16, 0x10, 0xfffe, 0},
		{"REPLACE-C-SID keeps 16-65534", BehaviorReplaceCSID, 16, 0x10, 0xfffe, 0},
		{"classic 32-bit function keeps 16-65534", BehaviorClassic, 32, 0x10, 0xfffe, 0},
		{"classic 8-bit function: 16 up to below its largest value", BehaviorClassic, 8, 0x10, 0xfe, 0},
		{"REPLACE-C-SID 8-bit function: 16 up to below its largest value", BehaviorReplaceCSID, 8, 0x10, 0xfe, 0},
		{"classic 4-bit function: from 1, as 16 does not fit", BehaviorClassic, 4, 1, 0xe, 0},
		{"classic 1-bit function: function 1", BehaviorClassic, 1, 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lo, hi := DefaultFunctionAutoRange(tc.b, tc.fl)
			if lo != tc.lo || hi != tc.hi {
				t.Fatalf("DefaultFunctionAutoRange = %#x-%#x, want %#x-%#x", lo, hi, tc.lo, tc.hi)
			}
			l := Locator{Behavior: tc.b, FunctionLen: tc.fl}
			if tc.gibBelow == 0 {
				if l.GIBFunction(1) {
					t.Errorf("GIBFunction(1) = true on a %v locator", tc.b)
				}
				return
			}
			if !l.GIBFunction(tc.gibBelow-1) || l.GIBFunction(tc.gibBelow) || l.GIBFunction(tc.hi+1) {
				t.Errorf("GIBFunction does not split at %#x", tc.gibBelow)
			}
		})
	}
}

// Each supported NEXT-C-SID format, and a classic or REPLACE-C-SID locator
// with a function narrower than 16 bits, validates with its default range.
func TestDefaultFunctionAutoRange_Validates(t *testing.T) {
	for _, l := range []Locator{
		{Name: "F3216", Prefix: netip.MustParsePrefix("fc00:0:b002::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: BehaviorNextCSID},
		{Name: "F4816", Prefix: netip.MustParsePrefix("fc00:0:1:b002::/64"), BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: BehaviorNextCSID},
		{Name: "F3232", Prefix: netip.MustParsePrefix("fc00:0:b002:1::/64"), BlockLen: 32, NodeLen: 32, FunctionLen: 32, Behavior: BehaviorNextCSID},
		{Name: "classic-fl8", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 8, ArgumentLen: 72, Behavior: BehaviorClassic},
		{Name: "replace-fl8", Prefix: netip.MustParsePrefix("fd00:1::/40"), BlockLen: 32, NodeLen: 8, FunctionLen: 8, Behavior: BehaviorReplaceCSID},
	} {
		l.FunctionAutoStart, l.FunctionAutoEnd = DefaultFunctionAutoRange(l.Behavior, l.FunctionLen)
		if err := l.Validate(); err != nil {
			t.Errorf("%s with the default range: %v", l.Name, err)
		}
	}
}
