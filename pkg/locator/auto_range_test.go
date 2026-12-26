package locator

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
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

func usidLocator(name, prefix string, lo, hi uint32) Locator {
	return Locator{Name: name, Prefix: netip.MustParsePrefix(prefix), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: BehaviorNextCSID, FunctionAutoStart: lo, FunctionAutoEnd: hi}
}

func observedManager() (*Manager, *observer.ObservedLogs) {
	core, logs := observer.New(zapcore.WarnLevel)
	m := NewManager()
	m.SetLogger(zap.New(core))
	return m, logs
}

func warnings(logs *observer.ObservedLogs, substr string) []observer.LoggedEntry {
	return logs.FilterMessageSnippet(substr).All()
}

// A uSID locator whose automatic range holds a node C-SID of its block is
// warned about and still registered; one in the default band is not.
func TestManager_WarnsNodeCSIDInFunctionRange(t *testing.T) {
	m, logs := observedManager()
	legacy := usidLocator("LEGACY", "fc00:0:b002::/48", 0x10, 0xfffe)
	if err := m.Add(&legacy); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got := warnings(logs, "node C-SID of this block lies in the automatic function range")
	if len(got) != 1 || got[0].ContextMap()["node_csid"] != "0xb002" || got[0].ContextMap()["locator"] != "LEGACY" {
		t.Fatalf("warnings for own node C-SID in the range: %v", got)
	}

	// A second locator of the same block in the LIB band: its own node C-SID
	// 0xb003 is in LEGACY's range, LEGACY's 0xb002 is not in its range.
	lib := usidLocator("LIB", "fc00:0:b003::/48", 0xe000, 0xfdff)
	if err := m.Add(&lib); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got = warnings(logs, "node C-SID of this block lies in the automatic function range")
	if len(got) != 2 || got[1].ContextMap()["node_csid"] != "0xb003" || got[1].ContextMap()["locator"] != "LEGACY" {
		t.Fatalf("warnings after a second locator: %v", got)
	}

	// Another block is not compared, and a LIB range over a GIB node is quiet.
	m2, logs2 := observedManager()
	for _, l := range []Locator{
		usidLocator("A", "fc00:0:b002::/48", 0xe000, 0xfdff),
		usidLocator("B", "fc00:1:b002::/48", 0x10, 0xfffe),
	} {
		if err := m2.Add(&l); err != nil {
			t.Fatalf("Add %s: %v", l.Name, err)
		}
	}
	if got := warnings(logs2, "node C-SID"); len(got) != 1 || got[0].ContextMap()["locator"] != "B" {
		t.Fatalf("warnings across blocks: %v", got)
	}
	// A 32-bit function cannot equal a 16-bit node C-SID of the same block.
	m3, logs3 := observedManager()
	f3232 := Locator{Name: "W", Prefix: netip.MustParsePrefix("fc00:0:b002:1::/64"), BlockLen: 32, NodeLen: 32,
		FunctionLen: 32, Behavior: BehaviorNextCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	for _, l := range []Locator{usidLocator("A", "fc00:0:b002::/48", 0xe000, 0xfdff), f3232} {
		if err := m3.Add(&l); err != nil {
			t.Fatalf("Add %s: %v", l.Name, err)
		}
	}
	if got := warnings(logs3, "node C-SID"); len(got) != 0 {
		t.Fatalf("warnings across C-SID widths: %v", got)
	}
}

// A function below the LIB band in use in a uSID locator is warned about
// once per locator, not once per SID, whichever way it is taken.
func TestManager_WarnsGIBFunctionOncePerLocator(t *testing.T) {
	m, logs := observedManager()
	u := usidLocator("U", "fc00:0:b002::/48", 0xe000, 0xfdff)
	if err := m.Add(&u); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, _, err := m.AllocateSID("U", nil); err != nil {
		t.Fatalf("auto: %v", err)
	}
	if got := warnings(logs, "below the LIB band"); len(got) != 0 {
		t.Fatalf("a function of the LIB band warned: %v", got)
	}
	for _, fn := range []uint32{0x10, 0x11, 0x12} {
		if _, _, err := m.AllocateSID("U", &fn); err != nil {
			t.Fatalf("pin %#x: %v", fn, err)
		}
	}
	fn := uint32(0x13)
	if _, _, err := m.AllocateUsableSID("U", &fn, func(netip.Prefix) error { return nil }); err != nil {
		t.Fatalf("AllocateUsableSID: %v", err)
	}
	got := warnings(logs, "below the LIB band")
	if len(got) != 1 || got[0].ContextMap()["function"] != "0x10" || got[0].ContextMap()["locator"] != "U" {
		t.Fatalf("warnings for GIB functions: %v", got)
	}

	// A classic locator has no GIB: nothing is warned.
	c := Locator{Name: "C", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		ArgumentLen: 64, Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	if err := m.Add(&c); err != nil {
		t.Fatalf("Add classic: %v", err)
	}
	if _, _, err := m.AllocateSID("C", nil); err != nil {
		t.Fatalf("classic auto: %v", err)
	}
	if got := warnings(logs, "below the LIB band"); len(got) != 1 {
		t.Fatalf("a classic function warned: %v", got)
	}
}

// A candidate that the check of AllocateUsableSID refuses and gives back
// spends no warning: the function kept after it does.
func TestManager_WarnsGIBFunctionKeptNotTried(t *testing.T) {
	m, logs := observedManager()
	u := usidLocator("U", "fc00:0:b002::/48", 0xdfff, 0xe0ff)
	if err := m.Add(&u); err != nil {
		t.Fatalf("Add: %v", err)
	}
	refuseFirst := func(p netip.Prefix) error {
		if p.Addr() == netip.MustParseAddr("fc00:0:b002:dfff::") {
			return ErrFunctionInUse
		}
		return nil
	}
	if _, b, err := m.AllocateUsableSID("U", nil, refuseFirst); err != nil || b.Function != 0xe000 {
		t.Fatalf("AllocateUsableSID: %#x %v, want 0xe000", b.Function, err)
	}
	if got := warnings(logs, "below the LIB band"); len(got) != 0 {
		t.Fatalf("a refused candidate warned: %v", got)
	}
	fn := uint32(0x20)
	if _, _, err := m.AllocateUsableSID("U", &fn, func(netip.Prefix) error { return nil }); err != nil {
		t.Fatalf("pin: %v", err)
	}
	if got := warnings(logs, "below the LIB band"); len(got) != 1 || got[0].ContextMap()["function"] != "0x20" {
		t.Fatalf("warnings after a kept GIB function: %v", got)
	}
}

// A reservation restored into a registered locator, and one AllocateReservedSID
// makes, are functions in use too.
func TestManager_WarnsGIBFunctionOfReservations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reserve func(m *Manager, u Locator) error
	}{
		{"restored into a registered locator", func(m *Manager, u Locator) error {
			return m.RestoreSIDReservations([]SIDReservation{{Key: "plugin/a", Locator: u, Function: 0x30}})
		}},
		{"made by AllocateReservedSID", func(m *Manager, _ Locator) error {
			_, _, err := m.AllocateReservedSID("plugin/b", "U")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, logs := observedManager()
			u := usidLocator("U", "fc00:0:b002::/48", 0x30, 0xfdff)
			if err := m.Add(&u); err != nil {
				t.Fatalf("Add: %v", err)
			}
			got, _ := m.Get("U")
			if err := tc.reserve(m, got); err != nil {
				t.Fatalf("reserve: %v", err)
			}
			if w := warnings(logs, "below the LIB band"); len(w) != 1 || w[0].ContextMap()["function"] != "0x30" {
				t.Fatalf("warnings: %v", w)
			}
		})
	}
}

// A SID reservation restored into a locator registered later is a function
// in use too.
func TestManager_WarnsGIBFunctionOfRestoredReservation(t *testing.T) {
	m, logs := observedManager()
	u := usidLocator("U", "fc00:0:b002::/48", 0xe000, 0xfdff)
	if err := m.RestoreSIDReservations([]SIDReservation{{Key: "plugin/a", Locator: u, Function: 0x20}}); err != nil {
		t.Fatalf("RestoreSIDReservations: %v", err)
	}
	if err := m.Add(&u); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if got := warnings(logs, "below the LIB band"); len(got) != 1 || got[0].ContextMap()["function"] != "0x20" {
		t.Fatalf("warnings for a restored reservation: %v", got)
	}
}

// An exhausted automatic range names the settings that widen it, and that
// both bounds have to be written: a bound left out reads as 16 or 65534, so
// writing only function_auto_end of a uSID locator would move its start back
// to 16, among the node C-SIDs.
func TestManager_ExhaustedRangeNamesTheSetting(t *testing.T) {
	m := NewManager()
	u := usidLocator("U", "fc00:0:b002::/48", 0xe000, 0xe001)
	if err := m.Add(&u); err != nil {
		t.Fatalf("Add: %v", err)
	}
	for range 2 {
		if _, _, err := m.AllocateSID("U", nil); err != nil {
			t.Fatalf("auto: %v", err)
		}
	}
	_, _, err := m.AllocateSID("U", nil)
	if !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("third allocation: %v, want ErrPoolExhausted", err)
	}
	for _, want := range []string{`"U"`, "0xe000-0xe001", "both function_auto_start and function_auto_end",
		"left out reads as 16 or 65534", "--function-auto-start and --function-auto-end"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}

// A locator whose range is 0 and 0 hands out nothing automatically, function
// 0 of a classic locator included, and still takes a function named for it.
func TestManager_ZeroRangeHandsOutNothing(t *testing.T) {
	m := NewManager()
	c := Locator{Name: "C", Prefix: netip.MustParsePrefix("fd00:3::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		ArgumentLen: 64, Behavior: BehaviorClassic}
	if err := m.Add(&c); err != nil {
		t.Fatalf("Add: %v", err)
	}
	sid, _, err := m.AllocateSID("C", nil)
	if !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("automatic allocation from a 0-0 locator: %s, %v; want ErrPoolExhausted", sid, err)
	}
	if !strings.Contains(err.Error(), "both function_auto_start and function_auto_end") {
		t.Errorf("error %q does not ask for both bounds", err)
	}
	fn := uint32(0)
	if sid, _, err := m.AllocateSID("C", &fn); err != nil || sid != netip.MustParseAddr("fd00:3::") {
		t.Fatalf("function 0 named: %s, %v", sid, err)
	}
	// A REPLACE-C-SID locator whose node bits are not zero does not reserve
	// function 0 either.
	r := Locator{Name: "R", Prefix: netip.MustParsePrefix("fd00:4:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: BehaviorReplaceCSID}
	if err := m.Add(&r); err != nil {
		t.Fatalf("Add REPLACE-C-SID: %v", err)
	}
	if sid, _, err := m.AllocateSID("R", nil); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("automatic allocation from a 0-0 REPLACE-C-SID locator: %s, %v; want ErrPoolExhausted", sid, err)
	}
}
