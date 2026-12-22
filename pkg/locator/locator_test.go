package locator

import (
	"errors"
	"net/netip"
	"testing"
)

func makeClassic48(t *testing.T) Locator {
	t.Helper()
	prefix := netip.MustParsePrefix("fd00:1:1::/48")
	return Locator{
		Name: "LOC1", Prefix: prefix,
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior:          BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFE,
	}
}

func makeUSID48(t *testing.T) Locator {
	t.Helper()
	return Locator{
		Name: "USID1", Prefix: netip.MustParsePrefix("fd00:0:b001::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
		Behavior:          BehaviorUSID,
		FunctionAutoStart: 1, FunctionAutoEnd: 0xFFFE,
	}
}

func TestValidate_OK(t *testing.T) {
	loc := makeClassic48(t)
	if err := loc.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestValidate_Errors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Locator)
	}{
		{"empty-name", func(l *Locator) { l.Name = "" }},
		{"bad-prefix-bits", func(l *Locator) { l.BlockLen = 24 }}, // block+node now 40 != prefix 48
		{"oversize-funclen", func(l *Locator) { l.FunctionLen = 64; l.ArgumentLen = 16 }},
		{"auto-end<start", func(l *Locator) { l.FunctionAutoStart = 100; l.FunctionAutoEnd = 50 }},
		{"unknown-behavior", func(l *Locator) { l.Behavior = Behavior(99) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc := makeClassic48(t)
			tc.mutate(&loc)
			if err := loc.Validate(); err == nil {
				t.Errorf("expected error")
			}
		})
	}
}

func TestValidate_USID(t *testing.T) {
	loc := makeUSID48(t)
	if err := loc.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Locator)
	}{
		{"prefix-length", func(l *Locator) { l.NodeLen = 8 }},
		{"function-length", func(l *Locator) { l.FunctionLen = 15 }},
		{"argument-length", func(l *Locator) { l.ArgumentLen = 64 }},
		{"non-f3216-block", func(l *Locator) { l.BlockLen = 40; l.NodeLen = 8 }},
		{"node-csid-zero", func(l *Locator) { l.Prefix = netip.MustParsePrefix("fd00:0:0::/48") }},
		{"non-f3216-node", func(l *Locator) {
			l.BlockLen = 24
			l.NodeLen = 24
			l.Prefix = netip.MustParsePrefix("fd00::/48")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc := makeUSID48(t)
			tc.mutate(&loc)
			if err := loc.Validate(); !errors.Is(err, ErrInvalidLocator) {
				t.Errorf("Validate: got %v, want ErrInvalidLocator", err)
			}
		})
	}
}

// TestValidate_EdgeCaseErrors covers validator checks that the existing
// table neither reaches nor distinguishes by message.
func TestValidate_EdgeCaseErrors(t *testing.T) {
	cases := []struct {
		name   string
		base   func(*testing.T) Locator
		mutate func(*Locator)
		want   string
	}{
		{"invalid-prefix", makeClassic48, func(l *Locator) {
			l.Prefix = netip.Prefix{}
		}, "locator: invalid definition: prefix must be a valid IPv6 prefix"},
		{"ipv4-prefix", makeClassic48, func(l *Locator) {
			l.Prefix = netip.MustParsePrefix("10.0.0.0/8")
		}, "locator: invalid definition: prefix must be a valid IPv6 prefix"},
		{"ipv4-mapped-prefix", makeClassic48, func(l *Locator) {
			l.Prefix = netip.MustParsePrefix("::ffff:10.0.0.0/120")
			l.BlockLen, l.NodeLen = 104, 16
			l.FunctionLen, l.ArgumentLen = 8, 0
			l.FunctionAutoStart, l.FunctionAutoEnd = 1, 9
		}, "locator: invalid definition: prefix ::ffff:10.0.0.0/120 would give IPv4-mapped SIDs"},
		{"prefix-covering-ipv4-mapped", makeClassic48, func(l *Locator) {
			l.Prefix = netip.MustParsePrefix("::/80")
			l.BlockLen, l.NodeLen, l.ArgumentLen = 64, 16, 32
		}, "locator: invalid definition: prefix ::/80 would give IPv4-mapped SIDs"},
		{"classic-zero-function-len", makeClassic48, func(l *Locator) {
			l.FunctionLen = 0
			l.ArgumentLen = 80
		}, "locator: invalid definition: function_len must be > 0"},
		{"usid-node-len", makeUSID48, func(l *Locator) {
			l.NodeLen = 8
			l.Prefix = netip.MustParsePrefix("fd00:0:b001::/40")
		}, "locator: invalid definition: unsupported NEXT-C-SID format 32/8/16/0 (supported: F3216 32/16/16/0, F4816 48/16/16/0, F3232 32/32/32/0)"},
		{"auto-end-exceeds-max", makeClassic48, func(l *Locator) {
			l.FunctionAutoStart = 0
			l.FunctionAutoEnd = 0x10000
		}, "locator: invalid definition: function_auto_end (65536) exceeds function_len max (65535)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc := tc.base(t)
			tc.mutate(&loc)
			err := loc.Validate()
			if !errors.Is(err, ErrInvalidLocator) {
				t.Fatalf("Validate: got %v, want ErrInvalidLocator", err)
			}
			if err.Error() != tc.want {
				t.Errorf("Validate message = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}

// TestValidate_ErrorPrecedence pins which single violation Validate
// reports when a locator breaks several rules: the first check in the
// validator's order wins.
func TestValidate_ErrorPrecedence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Locator)
		want   string
	}{
		{"name-before-prefix", func(l *Locator) {
			l.Name = ""
			l.Prefix = netip.Prefix{}
		}, "locator: invalid definition: name must be non-empty"},
		{"prefix-before-lengths", func(l *Locator) {
			l.Prefix = netip.MustParsePrefix("10.0.0.0/8")
			l.BlockLen = 24
		}, "locator: invalid definition: prefix must be a valid IPv6 prefix"},
		{"classic-sum-before-function-len", func(l *Locator) {
			l.FunctionLen = 0
			l.ArgumentLen = 64
		}, "locator: invalid definition: bit lengths must sum to 128 (got 112)"},
		{"behavior-before-function-cap", func(l *Locator) {
			l.FunctionLen = 40
			l.ArgumentLen = 40
			l.FunctionAutoEnd = 1 << 20
		}, "locator: invalid definition: function_len > 32 is not supported"},
		{"auto-start-before-auto-end-max", func(l *Locator) {
			l.FunctionAutoStart = 0x10000
			l.FunctionAutoEnd = 0x20000
		}, "locator: invalid definition: function_auto_start (65536) exceeds function_len max (65535)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loc := makeClassic48(t)
			tc.mutate(&loc)
			err := loc.Validate()
			if !errors.Is(err, ErrInvalidLocator) {
				t.Fatalf("Validate: got %v, want ErrInvalidLocator", err)
			}
			if err.Error() != tc.want {
				t.Errorf("Validate message = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}

func TestBuildSID_RoundTrip(t *testing.T) {
	loc := makeClassic48(t)
	for _, fn := range []uint32{0, 0x1, 0x10, 0xABCD, 0xFFFF} {
		sid, err := loc.BuildSID(fn)
		if err != nil {
			t.Fatalf("BuildSID(%#x): %v", fn, err)
		}
		got, ok, err := loc.ParseSID(sid)
		if err != nil || !ok {
			t.Fatalf("ParseSID(%s): ok=%v err=%v", sid, ok, err)
		}
		if got != fn {
			t.Errorf("round-trip: got %#x want %#x sid=%s", got, fn, sid)
		}
	}
}

func TestParseSID_ForeignPrefixMisses(t *testing.T) {
	loc := makeClassic48(t)
	foreign := netip.MustParseAddr("2001:db8::1")
	if _, ok, _ := loc.ParseSID(foreign); ok {
		t.Errorf("ParseSID on foreign prefix should miss")
	}
}

func TestBuildSID_OutOfRange(t *testing.T) {
	loc := makeClassic48(t)
	_, err := loc.BuildSID(0x10000) // function_len=16, max=0xFFFF
	if !errors.Is(err, ErrFunctionOutOfRange) {
		t.Errorf("expected ErrFunctionOutOfRange, got %v", err)
	}
}

func TestBuildSID_USIDRoundTrip(t *testing.T) {
	loc := makeUSID48(t)
	for _, fn := range []uint32{1, 0xaa, 0xf321, 0xffff} {
		sid, err := loc.BuildSID(fn)
		if err != nil {
			t.Fatalf("BuildSID(%#x): %v", fn, err)
		}
		got, ok, err := loc.ParseSID(sid)
		if err != nil || !ok || got != fn {
			t.Errorf("ParseSID(%s) = (%#x, %v, %v), want (%#x, true, nil)", sid, got, ok, err, fn)
		}
	}
	sid, err := loc.BuildSID(0xaa)
	if err != nil {
		t.Fatalf("BuildSID(0xaa): %v", err)
	}
	if want := netip.MustParseAddr("fd00:0:b001:aa::"); sid != want {
		t.Errorf("BuildSID(0xaa) = %s, want %s", sid, want)
	}
}

func TestParseSID_USIDRejectsNonZeroRemainder(t *testing.T) {
	loc := makeUSID48(t)
	for _, sid := range []netip.Addr{
		netip.MustParseAddr("fd00:0:b001:aa::1"),
		netip.MustParseAddr("fd00:0:b001:aa:8000::"),
	} {
		if _, ok, err := loc.ParseSID(sid); err != nil || ok {
			t.Errorf("ParseSID(%s) = (ok=%v, err=%v), want (false, nil)", sid, ok, err)
		}
	}
}

func TestParseSID_USIDRejectsZeroFunction(t *testing.T) {
	loc := makeUSID48(t)
	// The bare locator prefix carries CSID 0 (the container terminator),
	// which BuildSID and the allocator refuse to mint; ParseSID must not
	// report it as a valid service uSID either.
	bare := netip.MustParseAddr("fd00:0:b001::")
	if _, ok, err := loc.ParseSID(bare); err != nil || ok {
		t.Errorf("ParseSID(%s) = (ok=%v, err=%v), want (false, nil)", bare, ok, err)
	}
}

func TestBuildSID_USIDZeroReserved(t *testing.T) {
	loc := makeUSID48(t)
	if _, err := loc.BuildSID(0); !errors.Is(err, ErrFunctionReserved) {
		t.Errorf("BuildSID(0): got %v, want ErrFunctionReserved", err)
	}
}

func makeUSIDF4816(t *testing.T) Locator {
	t.Helper()
	return Locator{
		Name: "USID_F4816", Prefix: netip.MustParsePrefix("fc00:0001:0002:0100::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
		Behavior:          BehaviorNextCSID,
		FunctionAutoStart: 1, FunctionAutoEnd: 0xFFFE,
	}
}

func makeUSIDF3232(t *testing.T) Locator {
	t.Helper()
	return Locator{
		Name: "USID_F3232", Prefix: netip.MustParsePrefix("fc00:0000:0001:0001::/64"),
		BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
		Behavior:          BehaviorNextCSID,
		FunctionAutoStart: 1, FunctionAutoEnd: 0xFFFF_FFFE,
	}
}

func TestValidate_NextCSIDFormats(t *testing.T) {
	for _, tc := range []struct {
		name string
		loc  Locator
		want CSIDFormat
	}{
		{"F3216", makeUSID48(t), CSIDFormatF3216},
		{"F4816", makeUSIDF4816(t), CSIDFormatF4816},
		{"F3232", makeUSIDF3232(t), CSIDFormatF3232},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.loc.Validate(); err != nil {
				t.Fatalf("Validate: %v", err)
			}
			got, ok := tc.loc.CSIDFormat()
			if !ok || got != tc.want {
				t.Errorf("CSIDFormat() = (%+v, %v), want (%+v, true)", got, ok, tc.want)
			}
		})
	}

	// Non-uniform 32/32/16/0 must remain rejected, as must zero node CSID
	// in F4816 and F3232 positions.
	invalid := []struct {
		name string
		loc  Locator
	}{
		{"non-uniform-32-32-16-0", Locator{
			Name: "BAD", Prefix: netip.MustParsePrefix("fc00:0000:0001:0001::/64"),
			BlockLen: 32, NodeLen: 32, FunctionLen: 16, ArgumentLen: 0,
			Behavior: BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 100,
		}},
		{"f4816-zero-node", Locator{
			Name: "BAD", Prefix: netip.MustParsePrefix("fc00:0001:0002:0000::/64"),
			BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
			Behavior: BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 100,
		}},
		{"f3232-zero-node", Locator{
			Name: "BAD", Prefix: netip.MustParsePrefix("fc00:0000:0000:0000::/64"),
			BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
			Behavior: BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 100,
		}},
		{"f4832-unsupported", Locator{
			Name: "BAD", Prefix: netip.MustParsePrefix("fc00:0001:0002:0001:0001::/80"),
			BlockLen: 48, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
			Behavior: BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 100,
		}},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.loc.Validate(); !errors.Is(err, ErrInvalidLocator) {
				t.Errorf("Validate = %v, want ErrInvalidLocator", err)
			}
		})
	}
}

func TestBuildAndParseSID_F4816AndF3232(t *testing.T) {
	f4816 := makeUSIDF4816(t)
	sid4816, err := f4816.BuildSID(0x0200)
	if err != nil {
		t.Fatalf("F4816 BuildSID: %v", err)
	}
	if want := netip.MustParseAddr("fc00:0001:0002:0100:0200::"); sid4816 != want {
		t.Errorf("F4816 BuildSID = %s, want %s", sid4816, want)
	}
	if fn, ok, err := f4816.ParseSID(sid4816); err != nil || !ok || fn != 0x0200 {
		t.Errorf("F4816 ParseSID = (%#x, %v, %v), want (0x0200, true, nil)", fn, ok, err)
	}

	f3232 := makeUSIDF3232(t)
	sid3232, err := f3232.BuildSID(0x0002_0003)
	if err != nil {
		t.Fatalf("F3232 BuildSID: %v", err)
	}
	if want := netip.MustParseAddr("fc00:0000:0001:0001:0002:0003::"); sid3232 != want {
		t.Errorf("F3232 BuildSID = %s, want %s", sid3232, want)
	}
	if fn, ok, err := f3232.ParseSID(sid3232); err != nil || !ok || fn != 0x0002_0003 {
		t.Errorf("F3232 ParseSID = (%#x, %v, %v), want (0x00020003, true, nil)", fn, ok, err)
	}
	if _, ok, err := f3232.ParseSID(netip.MustParseAddr("fc00:0000:0001:0001:0002:0003::1")); err != nil || ok {
		t.Errorf("F3232 ParseSID non-zero tail = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
}
