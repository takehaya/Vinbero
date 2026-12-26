package locator

import (
	"errors"
	"net/netip"
	"testing"
)

// outerLocator contains addCommitLocator's addresses without being able to
// hold their bindings: a classic locator over fd00:aaaa::/32.
func outerLocator() *Locator {
	return &Locator{
		Name: "outer", Prefix: netip.MustParsePrefix("fd00:aaaa::/32"),
		BlockLen: 32, NodeLen: 0, FunctionLen: 32, ArgumentLen: 64,
		Behavior: BehaviorClassic, FunctionAutoStart: 1, FunctionAutoEnd: 0xffff,
	}
}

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

	t.Run("an occupation goes back with the owner's binding", func(t *testing.T) {
		m := NewManager()
		if _, err := m.AddAndCommit(addCommitLocator(), nil, nil); err != nil {
			t.Fatalf("add the owner: %v", err)
		}
		ownerFn := uint32(0xc001)
		sid, _, err := m.AllocateSID("loc1", &ownerFn)
		if err != nil {
			t.Fatalf("allocate the owner's SID: %v", err)
		}
		// A locator that contains the address but cannot hold its binding.
		outerFn := uint32(0xb002c001)
		if _, err := m.AddAndCommit(outerLocator(), []SIDClaim{{Function: outerFn}}, nil); err != nil {
			t.Fatalf("add the outer locator: %v", err)
		}
		if _, _, err := m.AllocateSID("outer", &outerFn); !errors.Is(err, ErrFunctionInUse) {
			t.Fatalf("the outer locator's function is free: err = %v", err)
		}
		m.ReleaseSID(sid)
		if _, _, err := m.AllocateSID("outer", &outerFn); err != nil {
			t.Fatalf("the occupation outlived the binding: %v", err)
		}
	})

	t.Run("an occupation without a binding at the address is not recorded", func(t *testing.T) {
		m := NewManager()
		if _, err := m.AddAndCommit(addCommitLocator(), []SIDClaim{{Function: 0xc009}}, nil); err != nil {
			t.Fatalf("AddAndCommit: %v", err)
		}
		if len(m.occupied) != 0 {
			t.Errorf("an occupation with no binding to release it was recorded: %v", m.occupied)
		}
	})

	t.Run("deleting a locator drops the occupations it holds", func(t *testing.T) {
		m := NewManager()
		if _, err := m.AddAndCommit(addCommitLocator(), nil, nil); err != nil {
			t.Fatalf("add the owner: %v", err)
		}
		ownerFn := uint32(0xc001)
		if _, _, err := m.AllocateSID("loc1", &ownerFn); err != nil {
			t.Fatalf("allocate the owner's SID: %v", err)
		}
		if _, err := m.AddAndCommit(outerLocator(), []SIDClaim{{Function: 0xb002c001}}, nil); err != nil {
			t.Fatalf("add the outer locator: %v", err)
		}
		if len(m.occupied) == 0 {
			t.Fatal("the occupation was not recorded")
		}
		if err := m.Delete("outer", false); err != nil {
			t.Fatalf("delete the outer locator: %v", err)
		}
		for sid, list := range m.occupied {
			for _, o := range list {
				if o.LocatorName == "outer" {
					t.Errorf("the deleted locator's occupation at %s survived", sid)
				}
			}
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
		if m.ReleaseOrRetarget(want, wrong, nil) {
			t.Error("ReleaseOrRetarget released a binding that is not the recorded one")
		}
		if !m.ReleaseOrRetarget(want, recorded, nil) {
			t.Error("ReleaseOrRetarget did not release the recorded binding")
		}
		freed := uint32(0xc001)
		if _, _, err := m.AllocateSID("loc1", &freed); err != nil {
			t.Errorf("the released function is still in use: %v", err)
		}
	})
}
