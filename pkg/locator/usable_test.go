package locator

import (
	"errors"
	"net/netip"
	"testing"
)

// An automatic allocation passes over functions usable refuses and frees
// them again; a requested one is refused and freed; nil refuses nothing.
func TestAllocateUsableSID(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "L", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x12,
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	var asked []netip.Prefix
	usable := func(fn netip.Prefix) error {
		asked = append(asked, fn)
		if fn == netip.MustParsePrefix("fd00:1:1:10::/64") {
			return refused
		}
		return nil
	}
	sid, b, err := m.AllocateUsableSID("L", nil, usable)
	if err != nil || b.Function != 0x11 || sid != netip.MustParseAddr("fd00:1:1:11::") {
		t.Fatalf("got %v %+v %v, want function 0x11", sid, b, err)
	}
	if len(asked) != 2 {
		t.Errorf("asked about %v", asked)
	}
	fn := uint32(0x10)
	if _, _, err := m.AllocateSID("L", &fn); err != nil {
		t.Errorf("the refused function stays taken: %v", err)
	}
	m.ReleaseSID(netip.MustParseAddr("fd00:1:1:10::"))

	if _, _, err := m.AllocateUsableSID("L", &fn, usable); !errors.Is(err, refused) {
		t.Errorf("requested: got %v, want the refusal", err)
	}
	if _, _, err := m.AllocateSID("L", &fn); err != nil {
		t.Errorf("a refused requested function stays taken: %v", err)
	}
	m.ReleaseSID(netip.MustParseAddr("fd00:1:1:10::"))

	all := func(netip.Prefix) error { return refused }
	if _, _, err := m.AllocateUsableSID("L", nil, all); !errors.Is(err, refused) || !errors.Is(err, ErrPoolExhausted) {
		t.Errorf("every function refused: got %v", err)
	}
	if sid, _, err := m.AllocateUsableSID("L", &fn, nil); err != nil || sid != netip.MustParseAddr("fd00:1:1:10::") {
		t.Errorf("nil check: got %v %v", sid, err)
	}
}

// A pool larger than the bound: after 64 refusals the allocation stops with
// the refusal, not with an exhausted pool, and gives every function back.
func TestAllocateUsableSIDStopsAfterTheBound(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "L", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x10 + 2*maxUsableSkips,
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	asked := 0
	_, _, err := m.AllocateUsableSID("L", nil, func(netip.Prefix) error { asked++; return refused })
	if !errors.Is(err, refused) || errors.Is(err, ErrPoolExhausted) || asked != maxUsableSkips {
		t.Fatalf("got %v after %d asks, want the refusal after %d", err, asked, maxUsableSkips)
	}
	for fn := uint32(0x10); fn < 0x10+maxUsableSkips; fn++ {
		f := fn
		sid, _, err := m.AllocateSID("L", &f)
		if err != nil {
			t.Fatalf("function %#x stays taken: %v", fn, err)
		}
		m.ReleaseSID(sid)
	}
}

func addL(t *testing.T, m *Manager, block, node, function, arg uint8) {
	t.Helper()
	if err := m.Add(&Locator{
		Name: "L", Prefix: netip.PrefixFrom(netip.MustParseAddr("fd00:1:1::"), int(block)+int(node)).Masked(),
		BlockLen: block, NodeLen: node, FunctionLen: function, ArgumentLen: arg,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatal(err)
	}
}

// The locator is removed while the range of its SID is checked: the SID is
// refused, not handed out for a locator that is gone.
func TestAllocateUsableSIDLocatorGone(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	sid, _, err := m.AllocateUsableSID("L", nil, func(netip.Prefix) error {
		if err := m.Delete("L", true); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if !errors.Is(err, ErrLocatorNotFound) || sid.IsValid() {
		t.Fatalf("got %v %v, want the allocation refused", sid, err)
	}
}

// The locator is deleted and added again under its name with another layout
// while its SID is checked: the SID is refused, since the name now names
// another locator. That the range comes from the layout the SID was cut
// from is TestAllocationKeepsTheLayoutItWasCutFrom.
func TestAllocateUsableSIDLocatorReAdded(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	var asked []netip.Prefix
	sid, _, err := m.AllocateUsableSID("L", nil, func(fn netip.Prefix) error {
		asked = append(asked, fn)
		if err := m.Delete("L", true); err != nil {
			t.Fatal(err)
		}
		addL(t, m, 24, 24, 24, 56)
		return nil
	})
	if len(asked) != 1 || asked[0] != netip.MustParsePrefix("fd00:1:1:10::/64") {
		t.Errorf("asked about %v, want the range of the layout the SID was cut from", asked)
	}
	if !errors.Is(err, ErrLocatorNotFound) || sid.IsValid() {
		t.Fatalf("got %v %v, want the SID of the removed layout refused", sid, err)
	}
}

// A refused SID's locator is deleted and added again, and another caller
// takes the same address from it; giving the refused SID back frees nothing,
// so the other caller keeps its SID.
func TestAllocateUsableSIDReleaseAfterReAdd(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	refused := errors.New("refused")
	taken := netip.MustParseAddr("fd00:1:1:10::")
	calls := 0
	sid, _, err := m.AllocateUsableSID("L", nil, func(netip.Prefix) error {
		calls++
		if calls > 1 {
			return nil
		}
		if err := m.Delete("L", true); err != nil {
			t.Fatal(err)
		}
		addL(t, m, 32, 16, 16, 64)
		fn := uint32(0x10)
		if other, _, err := m.AllocateSID("L", &fn); err != nil || other != taken {
			t.Fatalf("the other caller: %v %v", other, err)
		}
		return refused
	})
	if err != nil || sid == taken {
		t.Fatalf("got %v %v, want another SID", sid, err)
	}
	if b, ok := m.BindingOf(taken); !ok || b.Function != 0x10 {
		t.Errorf("the other caller's SID was freed: %+v %v", b, ok)
	}
	fn := uint32(0x10)
	if _, _, err := m.AllocateSID("L", &fn); !errors.Is(err, ErrFunctionInUse) {
		t.Errorf("the other caller's function is free again: %v", err)
	}
}

// An allocation keeps the layout it was cut from: after the locator is
// deleted and added again under its name with another layout, its range is
// still the old one, it is no longer registered, and releasing it frees
// nothing of the new locator.
func TestAllocationKeepsTheLayoutItWasCutFrom(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	a, err := m.allocate("L", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("L", true); err != nil {
		t.Fatal(err)
	}
	addL(t, m, 24, 24, 24, 56)
	if got, want := a.functionRange(), netip.MustParsePrefix("fd00:1:1:10::/64"); got != want {
		t.Errorf("range %v after the re-add, want %v from the layout it was cut from", got, want)
	}
	if m.registered(a) {
		t.Error("the allocation counts as registered after the re-add")
	}
	other, _, err := m.AllocateSID("L", nil)
	if err != nil {
		t.Fatal(err)
	}
	m.release(a)
	if _, ok := m.BindingOf(other); !ok {
		t.Error("releasing the old allocation freed the new locator's SID")
	}
}

// An explicit request inside the auto range that usable refuses is rolled
// back without moving the cursor: the next automatic SID is the next one,
// neither the one freed just before nor one past the requested function.
func TestAllocateUsableSID_RefusedExplicitLeavesTheCursor(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatal(err)
	}
	first, _, err := m.AllocateSID(loc.Name, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.AllocateSID(loc.Name, nil); err != nil {
		t.Fatal(err)
	}
	m.ReleaseSID(first)
	explicit := uint32(0x100)
	refused := errors.New("refused")
	if _, _, err := m.AllocateUsableSID(loc.Name, &explicit, func(netip.Prefix) error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("explicit request: got %v, want the refusal", err)
	}
	next, b, err := m.AllocateSID(loc.Name, nil)
	if err != nil || b.Function != 0x12 {
		t.Fatalf("next automatic SID: got %v %+v %v, want function 0x12 (%v was freed in this lap)", next, b, err, first)
	}
}

func TestReleaseBindingAfterLocatorReplacement(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	sid, old, err := m.AllocateSID("L", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("L", true); err != nil {
		t.Fatal(err)
	}
	addL(t, m, 32, 16, 16, 64)
	_, current, err := m.AllocateSID("L", &old.Function)
	if err != nil {
		t.Fatal(err)
	}
	m.ReleaseBinding(sid, old)
	if got, ok := m.BindingOf(sid); !ok || got != current {
		t.Fatalf("late release lost replacement binding: %v, %v", got, ok)
	}
	m.ReleaseBinding(sid, current)
	if m.Reserved(sid) {
		t.Fatal("current reservation survived its release")
	}
}
