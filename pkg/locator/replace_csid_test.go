package locator

import (
	"errors"
	"net/netip"
	"testing"
)

func TestBehaviorReplaceCSID_StringAndParse(t *testing.T) {
	if got := BehaviorReplaceCSID.String(); got != "replace_csid" {
		t.Fatalf("BehaviorReplaceCSID.String() = %q, want replace_csid", got)
	}
	for _, tc := range []struct {
		in   string
		want Behavior
	}{
		{"classic", BehaviorClassic},
		{"usid", BehaviorUSID},
		{"replace_csid", BehaviorReplaceCSID},
		{"replace-csid", BehaviorReplaceCSID},
	} {
		got, err := ParseBehavior(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ParseBehavior(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseBehavior("bogus"); err == nil {
		t.Error("ParseBehavior(bogus) succeeded, want error")
	}
}

func TestLocatorValidate_ReplaceCSID(t *testing.T) {
	validCases := []struct {
		name      string
		loc       Locator
		wantCSID  uint8
		zeroResrv bool
	}{
		{
			name: "32-bit C-SID 48/16/16/0 shorthand",
			loc: Locator{
				Name: "r32", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
			},
			wantCSID: 32, zeroResrv: false,
		},
		{
			name: "32-bit C-SID 48/16/16/48 full 128",
			loc: Locator{
				Name: "r32-full", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
			},
			wantCSID: 32, zeroResrv: false,
		},
		{
			name: "32-bit C-SID 48/0/32/0 node-less",
			loc: Locator{
				Name: "r32-fn32", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd::/48"),
				BlockLen: 48, NodeLen: 0, FunctionLen: 32, ArgumentLen: 0,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xffff_fffe,
			},
			wantCSID: 32, zeroResrv: true,
		},
		{
			name: "32-bit C-SID max block 88/0/32/8",
			loc: Locator{
				Name: "r32-maxbl", Prefix: netip.MustParsePrefix("fd00:1:2:3:4:500::/88"),
				BlockLen: 88, NodeLen: 0, FunctionLen: 32, ArgumentLen: 8,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xffff,
			},
			wantCSID: 32, zeroResrv: true,
		},
		{
			name: "16-bit C-SID 48/0/16/0",
			loc: Locator{
				Name: "r16", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd::/48"),
				BlockLen: 48, NodeLen: 0, FunctionLen: 16, ArgumentLen: 0,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
			},
			wantCSID: 16, zeroResrv: true,
		},
		{
			name: "16-bit C-SID 48/8/8/64 split node+func",
			loc: Locator{
				Name: "r16-split", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1200::/56"),
				BlockLen: 48, NodeLen: 8, FunctionLen: 8, ArgumentLen: 64,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xff,
			},
			wantCSID: 16, zeroResrv: false,
		},
		{
			name: "16-bit C-SID max block 104/0/16/8",
			loc: Locator{
				Name: "r16-maxbl", Prefix: netip.MustParsePrefix("fd00:1:2:3:4:5:600::/104"),
				BlockLen: 104, NodeLen: 0, FunctionLen: 16, ArgumentLen: 8,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
			},
			wantCSID: 16, zeroResrv: true,
		},
		{
			name: "32-bit C-SID zero node bits reserves fn 0",
			loc: Locator{
				Name: "r32-znode", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:0000::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xfffe,
			},
			wantCSID: 32, zeroResrv: true,
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.loc.Validate(); err != nil {
				t.Fatalf("Validate(): %v", err)
			}
			csidLen, ok := tc.loc.ReplaceCSIDLenBits()
			if !ok || csidLen != tc.wantCSID {
				t.Fatalf("ReplaceCSIDLenBits() = (%d, %v), want (%d, true)", csidLen, ok, tc.wantCSID)
			}
			if got := tc.loc.reservesZeroFunction(); got != tc.zeroResrv {
				t.Fatalf("reservesZeroFunction() = %v, want %v", got, tc.zeroResrv)
			}
		})
	}

	invalidCases := []struct {
		name string
		loc  Locator
	}{
		{
			name: "block_len 0",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("::/16"),
				BlockLen: 0, NodeLen: 16, FunctionLen: 16, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "block_len non-byte-aligned",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd::/52"),
				BlockLen: 36, NodeLen: 16, FunctionLen: 16, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "function_len 0",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/80"),
				BlockLen: 48, NodeLen: 32, FunctionLen: 0, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "csid_len 24 invalid",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1100::/56"),
				BlockLen: 48, NodeLen: 8, FunctionLen: 16, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "csid_len 64 invalid",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "block + csid exceeds 120 (overlaps byte 15 index)",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:1:2:3:4:5::/96"),
				BlockLen: 96, NodeLen: 0, FunctionLen: 32, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "16-bit block + csid exceeds 120",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:1:2:3:4:5:6::/112"),
				BlockLen: 112, NodeLen: 0, FunctionLen: 16, Behavior: BehaviorReplaceCSID,
			},
		},
		{
			name: "non-zero argument_len not summing to 128",
			loc: Locator{
				Name: "bad", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 16, Behavior: BehaviorReplaceCSID,
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.loc.Validate(); !errors.Is(err, ErrInvalidLocator) {
				t.Fatalf("Validate() = %v, want ErrInvalidLocator", err)
			}
		})
	}
}

func TestLocatorBuildAndParseSID_ReplaceCSID(t *testing.T) {
	t.Run("node-less 16-bit reserves fn 0 and round-trips", func(t *testing.T) {
		loc := Locator{
			Name: "r16", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd::/48"),
			BlockLen: 48, NodeLen: 0, FunctionLen: 16, ArgumentLen: 0,
			Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xfffe,
		}
		if _, err := loc.BuildSID(0); !errors.Is(err, ErrFunctionReserved) {
			t.Fatalf("BuildSID(0) = %v, want ErrFunctionReserved", err)
		}
		sid, err := loc.BuildSID(0x1234)
		if err != nil {
			t.Fatalf("BuildSID(0x1234): %v", err)
		}
		want := netip.MustParseAddr("fd00:aabb:ccdd:1234::")
		if sid != want {
			t.Fatalf("BuildSID = %s, want %s", sid, want)
		}
		fn, ok, err := loc.ParseSID(sid)
		if err != nil || !ok || fn != 0x1234 {
			t.Fatalf("ParseSID(%s) = (%#x, %v, %v), want (0x1234, true, nil)", sid, fn, ok, err)
		}
		// Zero C-SID rejected by ParseSID.
		if _, ok, err := loc.ParseSID(netip.MustParseAddr("fd00:aabb:ccdd::")); err != nil || ok {
			t.Fatalf("ParseSID(zero csid) = (%v, %v), want (false, nil)", ok, err)
		}
		// Non-zero byte 15 index rejected by ParseSID.
		if _, ok, err := loc.ParseSID(netip.MustParseAddr("fd00:aabb:ccdd:1234::1")); err != nil || ok {
			t.Fatalf("ParseSID(non-zero tail) = (%v, %v), want (false, nil)", ok, err)
		}
	})

	t.Run("non-zero node 32-bit permits fn 0", func(t *testing.T) {
		loc := Locator{
			Name: "r32", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
			BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
			Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xfffe,
		}
		sid, err := loc.BuildSID(0)
		if err != nil {
			t.Fatalf("BuildSID(0) with non-zero node: %v", err)
		}
		if sid != netip.MustParseAddr("fd00:aabb:ccdd:1111::") {
			t.Fatalf("BuildSID(0) = %s", sid)
		}
		fn, ok, err := loc.ParseSID(sid)
		if err != nil || !ok || fn != 0 {
			t.Fatalf("ParseSID(%s) = (%d, %v, %v), want (0, true, nil)", sid, fn, ok, err)
		}
	})

	t.Run("32-bit FunctionLen uses sparseAllocator and skips 0", func(t *testing.T) {
		loc := Locator{
			Name: "r32-sparse", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd::/48"),
			BlockLen: 48, NodeLen: 0, FunctionLen: 32, ArgumentLen: 48,
			Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xffff_fffe,
		}
		alloc := NewFunctionAllocator(&loc)
		if _, ok := alloc.(*sparseAllocator); !ok {
			t.Fatalf("allocator type = %T, want *sparseAllocator", alloc)
		}
		zero := uint32(0)
		if _, err := alloc.Allocate(&zero); !errors.Is(err, ErrFunctionReserved) {
			t.Fatalf("manual Allocate(0) = %v, want ErrFunctionReserved", err)
		}
		fn, err := alloc.Allocate(nil)
		if err != nil || fn != 1 {
			t.Fatalf("auto Allocate() = (%d, %v), want (1, nil)", fn, err)
		}
		sid, err := loc.BuildSID(0x11112222)
		if err != nil || sid != netip.MustParseAddr("fd00:aabb:ccdd:1111:2222::") {
			t.Fatalf("BuildSID(0x11112222) = (%s, %v)", sid, err)
		}
	})

	t.Run("16-bit FunctionLen uses bitmapAllocator and skips 0 when node bits are zero", func(t *testing.T) {
		loc := Locator{
			Name: "r16-bm", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:0000::/64"),
			BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
			Behavior: BehaviorReplaceCSID, FunctionAutoStart: 0, FunctionAutoEnd: 0xfffe,
		}
		alloc := NewFunctionAllocator(&loc)
		if _, ok := alloc.(*bitmapAllocator); !ok {
			t.Fatalf("allocator type = %T, want *bitmapAllocator", alloc)
		}
		zero := uint32(0)
		if _, err := alloc.Allocate(&zero); !errors.Is(err, ErrFunctionReserved) {
			t.Fatalf("manual Allocate(0) = %v, want ErrFunctionReserved", err)
		}
		fn, err := alloc.Allocate(nil)
		if err != nil || fn != 1 {
			t.Fatalf("auto Allocate() = (%d, %v), want (1, nil)", fn, err)
		}
	})
}
