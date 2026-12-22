package locator

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestManager_AddListGet(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	got, ok := m.Get("LOC1")
	if !ok {
		t.Fatalf("Get missing")
	}
	if got.Name != "LOC1" || got.Prefix.String() != "fd00:1:1::/48" {
		t.Errorf("Get returned %+v", got)
	}
	if all := m.List(); len(all) != 1 {
		t.Errorf("List returned %d, want 1", len(all))
	}
}

func TestManager_AddDuplicateRejected(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	if err := m.Add(&loc); !errors.Is(err, ErrLocatorExists) {
		t.Errorf("duplicate Add: got %v, want ErrLocatorExists", err)
	}
}

// FindByContaining must resolve nested locator prefixes by longest match in
// either registration order, not by map iteration order: a SID under the
// /64 belongs to the /64's layout even though the /48 also contains it.
func TestManager_FindByContaining_LongestMatch(t *testing.T) {
	wide := makeClassic48(t) // LOC1 fd00:1:1::/48
	narrow := Locator{
		Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:1:1:1::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior:          BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFE,
	}
	sid := netip.MustParseAddr("fd00:1:1:1::100")
	for _, order := range [][]Locator{{wide, narrow}, {narrow, wide}} {
		m := NewManager()
		for i := range order {
			if err := m.Add(&order[i]); err != nil {
				t.Fatalf("Add(%s): %v", order[i].Name, err)
			}
		}
		got, ok := m.FindByContaining(sid)
		if !ok || got.Name != "LOC2" {
			t.Errorf("FindByContaining(%s) = (%+v, %v), want the /64 LOC2", sid, got, ok)
		}
	}
	m := NewManager()
	if err := m.Add(&wide); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, ok := m.FindByContaining(netip.MustParseAddr("fd00:2::1")); ok {
		t.Error("FindByContaining outside every locator must be ok=false")
	}
}

func TestManager_DeleteUnknown(t *testing.T) {
	m := NewManager()
	if err := m.Delete("nope", false); !errors.Is(err, ErrLocatorNotFound) {
		t.Errorf("delete unknown: got %v, want ErrLocatorNotFound", err)
	}
}

func TestManager_AllocReleaseRoundTrip(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	sid, binding, err := m.AllocateSID("LOC1", nil)
	if err != nil {
		t.Fatalf("AllocateSID: %v", err)
	}
	if !sid.IsValid() || !sid.Is6() {
		t.Errorf("AllocateSID returned invalid sid %s", sid)
	}
	if binding.LocatorName != "LOC1" {
		t.Errorf("binding name = %q, want LOC1", binding.LocatorName)
	}
	if got, ok := m.BindingOf(sid); !ok || got != binding {
		t.Errorf("BindingOf: ok=%v got=%+v want %+v", ok, got, binding)
	}

	m.ReleaseSID(sid)
	if _, ok := m.BindingOf(sid); ok {
		t.Errorf("BindingOf after Release: still present")
	}
}

func TestManager_DeleteRejectsInUseUnlessForce(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	if _, _, err := m.AllocateSID("LOC1", nil); err != nil {
		t.Fatalf("alloc: %v", err)
	}
	if err := m.Delete("LOC1", false); !errors.Is(err, ErrLocatorInUse) {
		t.Errorf("Delete in-use: got %v, want ErrLocatorInUse", err)
	}
	if err := m.Delete("LOC1", true); err != nil {
		t.Errorf("force Delete: %v", err)
	}
}

func TestManager_ManualFunction(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	want := uint32(0x42)
	sid, binding, err := m.AllocateSID("LOC1", &want)
	if err != nil {
		t.Fatalf("AllocateSID manual: %v", err)
	}
	if binding.Function != want {
		t.Errorf("manual: got function=%#x want %#x", binding.Function, want)
	}
	expectedSID := netip.MustParseAddr("fd00:1:1:42::")
	if sid != expectedSID {
		t.Errorf("manual sid: got %s, want %s", sid, expectedSID)
	}
}

func TestManager_ReleaseUnknownIsNoOp(t *testing.T) {
	m := NewManager()
	m.ReleaseSID(netip.MustParseAddr("fd00:dead::1")) // must not panic
}

// TestManager_DuplicatePrefixRejected pins the contract that two
// locators cannot share a prefix even under different names -- the
// resulting SID byte representations would collide.
func TestManager_DuplicatePrefixRejected(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("first Add: %v", err)
	}
	dup := loc
	dup.Name = "LOC2"
	if err := m.Add(&dup); !errors.Is(err, ErrLocatorPrefixInUse) {
		t.Errorf("duplicate prefix: got %v, want ErrLocatorPrefixInUse", err)
	}
}

// TestValidate_FunctionLenAboveCap pins the bitmap memory cap: function_len
// values that would back a >2 MiB bitmap are rejected so an operator typo
// cannot silently commit hundreds of megabytes.
func TestValidate_FunctionLenAboveCap(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionLen = maxFunctionLenBits + 1
	loc.ArgumentLen = uint8(128 - uint16(loc.BlockLen) - uint16(loc.NodeLen) - uint16(loc.FunctionLen))
	if err := loc.Validate(); !errors.Is(err, ErrInvalidLocator) {
		t.Errorf("function_len above cap: got %v, want ErrInvalidLocator", err)
	}
}

// TestValidate_AutoStartAboveMax catches a typo where function_auto_start
// exceeds the function_len max. Previously this was only caught when
// function_auto_end < function_auto_start, which depended on what
// function_auto_end happened to be.
func TestValidate_AutoStartAboveMax(t *testing.T) {
	loc := makeClassic48(t)
	loc.FunctionAutoStart = 0xFFFF + 1
	loc.FunctionAutoEnd = 0xFFFF + 1
	if err := loc.Validate(); !errors.Is(err, ErrInvalidLocator) {
		t.Errorf("auto_start above max: got %v, want ErrInvalidLocator", err)
	}
}

// TestBindingTable_RecordRejectsDuplicate guards against a double-Record
// silently overwriting the original binding: if it did, ReleaseSID would
// later return the function to whichever allocator the second Record
// pointed at, possibly the wrong one.
func TestBindingTable_RecordRejectsDuplicate(t *testing.T) {
	bt := NewBindingTable()
	sid := netip.MustParseAddr("fd00:1:1::1")
	if err := bt.Record(sid, Binding{LocatorName: "LOC1", Function: 1}); err != nil {
		t.Fatalf("first Record: %v", err)
	}
	if err := bt.Record(sid, Binding{LocatorName: "LOC2", Function: 2}); !errors.Is(err, ErrBindingExists) {
		t.Errorf("duplicate Record: got %v, want ErrBindingExists", err)
	}
	// Original binding must remain intact.
	got, ok := bt.Lookup(sid)
	if !ok || got.LocatorName != "LOC1" || got.Function != 1 {
		t.Errorf("Lookup after rejected duplicate: got %+v, want LOC1/1", got)
	}
}

// Host bits are normalized away at registration: fd00:a::1/48 and
// fd00:a::/48 must be one locator, and every consumer that compares or
// derives from the prefix assumes the masked form.
func TestAddMasksHostBits(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "hostbits", Prefix: netip.MustParsePrefix("fd00:aaaa:b002::1/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("Add: %v", err)
	}
	loc, ok := m.Get("hostbits")
	if !ok {
		t.Fatal("Get after Add")
	}
	if loc.Prefix != netip.MustParsePrefix("fd00:aaaa:b002::/48") {
		t.Errorf("stored prefix = %s, want masked fd00:aaaa:b002::/48", loc.Prefix)
	}
	if err := m.Add(&Locator{
		Name: "dup", Prefix: netip.MustParsePrefix("fd00:aaaa:b002::2/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); !errors.Is(err, ErrLocatorPrefixInUse) {
		t.Errorf("Add with same masked prefix: err = %v, want ErrLocatorPrefixInUse", err)
	}
}

// A refused delete names the SIDs still bound to the locator (the first
// five in address order) and how many more there are.
func TestManager_DeleteRefusalListsTheBindings(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatalf("Add: %v", err)
	}
	var sids []netip.Addr
	for range 7 {
		sid, _, err := m.AllocateSID("LOC1", nil)
		if err != nil {
			t.Fatalf("alloc: %v", err)
		}
		sids = append(sids, sid)
	}
	slices.SortFunc(sids, netip.Addr.Compare)
	err := m.Delete("LOC1", false)
	if !errors.Is(err, ErrLocatorInUse) {
		t.Fatalf("Delete in-use: got %v, want ErrLocatorInUse", err)
	}
	for _, sid := range sids[:5] {
		if !strings.Contains(err.Error(), sid.String()) {
			t.Errorf("refusal %q does not name %s", err, sid)
		}
	}
	if strings.Contains(err.Error(), sids[5].String()) || !strings.Contains(err.Error(), "and 2 more") {
		t.Errorf("refusal %q, want five SIDs and \"and 2 more\"", err)
	}
}

func TestManager_AutoAllocateSkipsExistingBindingFromNestedLocator(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "parent48", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x12,
	}); err != nil {
		t.Fatalf("Add(parent48): %v", err)
	}
	if err := m.Add(&Locator{
		Name: "child56", Prefix: netip.MustParsePrefix("fd00:1:1::/56"),
		BlockLen: 32, NodeLen: 24, FunctionLen: 8, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x12,
	}); err != nil {
		t.Fatalf("Add(child56): %v", err)
	}

	// Child binds fd00:1:1:10:: (fn 0x10).
	fn10 := uint32(0x10)
	childSID, _, err := m.AllocateSID("child56", &fn10)
	if err != nil {
		t.Fatalf("AllocateSID(child56, 0x10): %v", err)
	}

	// Explicit allocation of the colliding function in parent still fails.
	if _, _, err := m.AllocateSID("parent48", &fn10); !errors.Is(err, ErrBindingExists) {
		t.Fatalf("explicit colliding AllocateSID: got %v, want ErrBindingExists", err)
	}

	// Auto allocation in parent skips 0x10 and picks 0x11.
	parentSID, b, err := m.AllocateSID("parent48", nil)
	if err != nil {
		t.Fatalf("auto AllocateSID(parent48): %v", err)
	}
	if parentSID == childSID || b.Function != 0x11 {
		t.Fatalf("parent auto alloc got %s (fn=0x%x), want fn=0x11 != %s", parentSID, b.Function, childSID)
	}

	// Release child's binding: parent's skipped 0x10 must not have leaked.
	m.ReleaseSID(childSID)
	if _, _, err := m.AllocateSID("parent48", &fn10); err != nil {
		t.Fatalf("parent 0x10 unavailable after child released it: %v", err)
	}
}
