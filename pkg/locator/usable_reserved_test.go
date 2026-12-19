package locator

import (
	"errors"
	"net/netip"
	"testing"
)

// A new key passes over the functions usable refuses, reserves the next one
// with the layout it was cut from, and frees the refused ones. The key then
// gets its reservation back unchecked, even from a check that refuses all.
func TestAllocateUsableReservedSID(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	refused := errors.New("refused")
	usable := func(fn netip.Prefix) error {
		if fn == netip.MustParsePrefix("fd00:1:1:10::/64") {
			return refused
		}
		return nil
	}
	sid, r, err := m.AllocateUsableReservedSID("k", "L", usable)
	if err != nil || r.Function != 0x11 || sid != netip.MustParseAddr("fd00:1:1:11::") || r.Key != "k" {
		t.Fatalf("got %v %+v %v, want function 0x11 reserved for k", sid, r, err)
	}
	if want, _ := m.Get("L"); !r.Locator.SameSIDLayout(want) {
		t.Errorf("reservation layout %+v, want the locator's", r.Locator)
	}
	fn := uint32(0x10)
	other, _, err := m.AllocateSID("L", &fn)
	if err != nil {
		t.Fatalf("the refused function stays taken: %v", err)
	}
	m.ReleaseSID(other)

	all := func(netip.Prefix) error { return refused }
	again, r2, err := m.AllocateUsableReservedSID("k", "L", all)
	if err != nil || again != sid || r2 != r {
		t.Fatalf("the key's own reservation: got %v %+v %v, want %v unchecked", again, r2, err, sid)
	}
	m.ReleaseSID(sid)
	if _, ok := m.BindingOf(sid); !ok {
		t.Error("ReleaseSID dropped a reserved SID")
	}
	m.ReleaseReservedSID("k")
	if _, ok := m.BindingOf(sid); ok {
		t.Error("ReleaseReservedSID left the SID bound")
	}

	if _, _, err := m.AllocateUsableReservedSID("k2", "L", all); !errors.Is(err, refused) {
		t.Errorf("every function refused: got %v", err)
	}
	if _, _, err := m.AllocateReservedSID("k2", "L"); err != nil {
		t.Errorf("a refused key keeps no reservation and its functions are free: %v", err)
	}
	if _, _, err := m.AllocateUsableReservedSID("", "L", usable); err == nil {
		t.Error("an empty key is accepted")
	}
	if _, _, err := m.AllocateUsableReservedSID("k3", "nope", usable); !errors.Is(err, ErrLocatorNotFound) {
		t.Errorf("a missing locator: got %v", err)
	}
}

// After maxUsableSkips refusals the allocation stops with the refusal,
// records no reservation and gives every function back.
func TestAllocateUsableReservedSIDStopsAfterTheBound(t *testing.T) {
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
	_, _, err := m.AllocateUsableReservedSID("k", "L", func(netip.Prefix) error { asked++; return refused })
	if !errors.Is(err, refused) || asked != maxUsableSkips {
		t.Fatalf("got %v after %d asks, want the refusal after %d", err, asked, maxUsableSkips)
	}
	if _, ok := m.reservations["k"]; ok {
		t.Error("a reservation was recorded for a refused key")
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

// The key is reserved by another call while the SID is checked: that
// reservation is returned and the checked function is freed, so one key
// never holds two functions.
func TestAllocateUsableReservedSIDKeyReservedDuringTheCheck(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	var first netip.Addr
	sid, r, err := m.AllocateUsableReservedSID("k", "L", func(netip.Prefix) error {
		if first.IsValid() {
			return nil
		}
		s, _, err := m.AllocateReservedSID("k", "L")
		if err != nil {
			t.Fatal(err)
		}
		first = s
		return nil
	})
	if err != nil || sid != first || r.Key != "k" {
		t.Fatalf("got %v %+v %v, want the reservation made during the check (%v)", sid, r, err, first)
	}
	checked := netip.MustParseAddr("fd00:1:1:10::")
	if first == checked {
		t.Fatalf("the concurrent reservation took the checked function %v", checked)
	}
	if _, ok := m.BindingOf(checked); ok {
		t.Error("the checked function stays bound")
	}
	if len(m.reservedSIDs) != 1 {
		t.Errorf("reserved SIDs %v, want one", m.reservedSIDs)
	}
}

// The key is reserved by another call while usable refuses the checked
// function in a 2-function pool: the existing reservation is returned instead
// of ErrPoolExhausted, and the refused function is freed.
func TestAllocateUsableReservedSIDKeyReservedDuringRefusedCheck(t *testing.T) {
	m := NewManager()
	if err := m.Add(&Locator{
		Name: "L", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0x11,
	}); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("refused")
	var first netip.Addr
	sid, r, err := m.AllocateUsableReservedSID("k", "L", func(netip.Prefix) error {
		s, _, err := m.AllocateReservedSID("k", "L")
		if err != nil {
			t.Fatal(err)
		}
		first = s
		return refused
	})
	if err != nil || sid != first || r.Key != "k" {
		t.Fatalf("got %v %+v %v, want the reservation made during the refused check (%v)", sid, r, err, first)
	}
	checked := netip.MustParseAddr("fd00:1:1:10::")
	if first == checked {
		t.Fatalf("the concurrent reservation took the checked function %v", checked)
	}
	if _, ok := m.BindingOf(checked); ok {
		t.Error("the refused function stays bound")
	}
	if len(m.reservedSIDs) != 1 {
		t.Errorf("reserved SIDs %v, want one", m.reservedSIDs)
	}
}

// The locator is removed while the SID is checked: refused, and nothing is
// reserved for the key.
func TestAllocateUsableReservedSIDLocatorGone(t *testing.T) {
	m := NewManager()
	addL(t, m, 32, 16, 16, 64)
	sid, _, err := m.AllocateUsableReservedSID("k", "L", func(netip.Prefix) error {
		if err := m.Delete("L", true); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if !errors.Is(err, ErrLocatorNotFound) || sid.IsValid() {
		t.Fatalf("got %v %v, want the allocation refused", sid, err)
	}
	if len(m.reservations) != 0 || len(m.reservedSIDs) != 0 {
		t.Errorf("reservations %v %v, want none", m.reservations, m.reservedSIDs)
	}
}
