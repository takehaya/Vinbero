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

// The locator is removed between the allocation and the check of its range:
// the allocation is refused, and nothing is handed out unchecked.
func TestAllocateUsableSIDLocatorGone(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "L", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x20,
	}); err != nil {
		t.Fatal(err)
	}
	afterAllocateForTest = func() {
		if err := m.Delete("L", true); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { afterAllocateForTest = nil })
	checked := false
	sid, _, err := m.AllocateUsableSID("L", nil, func(netip.Prefix) error { checked = true; return nil })
	if !errors.Is(err, ErrLocatorNotFound) || sid.IsValid() {
		t.Fatalf("got %v %v, want the allocation refused", sid, err)
	}
	if checked {
		t.Error("the range of a removed locator was checked")
	}
	if _, ok := m.BindingOf(netip.MustParseAddr("fd00:1:1:10::")); ok {
		t.Error("the refused SID is still bound")
	}
}
