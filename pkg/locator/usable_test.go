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
