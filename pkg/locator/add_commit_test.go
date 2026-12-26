package locator

import (
	"errors"
	"net/netip"
	"testing"
)

func addCommitLocator() *Locator {
	return &Locator{
		Name:              "loc1",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
}

// AddAndCommit registers a locator with the functions of the SIDs already
// installed inside it, and a failure registers nothing and takes nothing.
func TestManager_AddAndCommit(t *testing.T) {
	boom := errors.New("state file is full")

	t.Run("a failed save registers nothing and takes nothing", func(t *testing.T) {
		m := NewManager()
		claims := []SIDClaim{{Function: 0xc001, Bind: true}, {Function: 0xc002}}
		bound, err := m.AddAndCommit(addCommitLocator(), claims, func() error { return boom })
		if !errors.Is(err, boom) {
			t.Fatalf("AddAndCommit: err = %v, want the commit's error", err)
		}
		if len(bound) != 0 {
			t.Errorf("bound = %v, want nothing", bound)
		}
		if _, ok := m.Get("loc1"); ok {
			t.Error("the locator is registered although the commit failed")
		}
		// The claims went with the entry that was never published, so a
		// later add of the same locator takes the same claims again.
		if _, err := m.AddAndCommit(addCommitLocator(), claims, nil); err != nil {
			t.Fatalf("add after the failed one: %v", err)
		}
	})

	t.Run("an occupied claim a reservation already holds is kept", func(t *testing.T) {
		m := NewManager()
		if err := m.RestoreSIDReservations([]SIDReservation{{Key: "keep", Locator: *addCommitLocator(), Function: 0xc003}}); err != nil {
			t.Fatalf("restore the reservation: %v", err)
		}
		if _, err := m.AddAndCommit(addCommitLocator(), []SIDClaim{{Function: 0xc003}}, nil); err != nil {
			t.Fatalf("AddAndCommit: %v", err)
		}
	})

	t.Run("claims are in use and bound", func(t *testing.T) {
		m := NewManager()
		claims := []SIDClaim{
			{Function: 0xc001, Bind: true}, // the SID's own binding
			{Function: 0xc002},             // occupied only (a nested owner holds it)
		}
		bound, err := m.AddAndCommit(addCommitLocator(), claims, func() error { return nil })
		if err != nil {
			t.Fatalf("AddAndCommit: %v", err)
		}
		want := netip.MustParseAddr("fd00:aaaa:b002:c001::")
		if len(bound) != 1 || bound[0] != want {
			t.Fatalf("bound = %v, want [%s]", bound, want)
		}
		for _, fn := range []uint32{0xc001, 0xc002} {
			f := fn
			if _, _, err := m.AllocateSID("loc1", &f); !errors.Is(err, ErrFunctionInUse) {
				t.Errorf("function %#x is free: err = %v, want ErrFunctionInUse", fn, err)
			}
		}
		recorded, ok := m.BindingOf(want)
		if !ok {
			t.Fatal("the bound SID has no binding")
		}
		if got, wantPrefix := recorded.Prefix, netip.MustParsePrefix("fd00:aaaa:b002:c001::/128"); got != wantPrefix {
			t.Errorf("binding prefix = %v, want %v", got, wantPrefix)
		}
		// An occupied function has no binding, so releasing it by SID is a
		// no-op and only the bound one goes back. A binding read earlier
		// releases only while it is still the recorded one.
		wrong := recorded
		wrong.Function = 0xc002
		if m.ReleaseBinding(want, wrong) {
			t.Error("ReleaseBinding released a binding that is not the recorded one")
		}
		if !m.ReleaseBinding(want, recorded) {
			t.Error("ReleaseBinding did not release the recorded binding")
		}
		freed := uint32(0xc001)
		if _, _, err := m.AllocateSID("loc1", &freed); err != nil {
			t.Errorf("the released function is still in use: %v", err)
		}
	})
}
