package locator

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
)

func TestSIDReservationsPrecedeLocatorRegistration(t *testing.T) {
	loc := makeClassic48(t)
	r := SIDReservation{Key: "plugin/name", Locator: loc, Function: loc.FunctionAutoStart}
	m := NewManager()
	if err := m.RestoreSIDReservations([]SIDReservation{r}); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get(loc.Name); ok {
		t.Fatal("reservation created a locator")
	}
	if err := m.Delete(loc.Name, false); !errors.Is(err, ErrLocatorNotFound) {
		t.Fatalf("pending locator delete: %v", err)
	}
	if _, _, err := m.AllocateReservedSID(r.Key, loc.Name); !errors.Is(err, ErrLocatorNotFound) {
		t.Fatalf("pending reservation: %v", err)
	}
	alias := loc
	alias.Name = "alias"
	if err := m.Add(&alias); !errors.Is(err, ErrLocatorPrefixInUse) {
		t.Fatalf("alias stole pending prefix: %v", err)
	}
	changed := loc
	changed.BlockLen--
	changed.NodeLen++
	if err := m.Add(&changed); err == nil {
		t.Fatal("accepted changed SID structure")
	}
	// Allocation-range changes do not change the address format.
	loc.FunctionAutoStart++
	if err := m.Add(&loc); err != nil {
		t.Fatal(err)
	}
	sid, _, err := m.AllocateReservedSID(r.Key, loc.Name)
	if err != nil {
		t.Fatal(err)
	}
	m.ReleaseSID(sid)
	if _, _, err := m.AllocateSID(loc.Name, &r.Function); !errors.Is(err, ErrFunctionInUse) {
		t.Fatalf("ordinary release dropped reservation: %v", err)
	}
	if err := m.Delete(loc.Name, false); !errors.Is(err, ErrLocatorInUse) {
		t.Fatalf("delete reserved locator: %v", err)
	}
	// Forced rollback removes the live locator, retaining its pending holds.
	if err := m.Delete(loc.Name, true); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.BindingOf(sid); !ok {
		t.Fatal("forced deletion forgot durable reservation")
	}
	if err := m.Add(&loc); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.AllocateSID(loc.Name, &r.Function); !errors.Is(err, ErrFunctionInUse) {
		t.Fatalf("re-add lost reservation: %v", err)
	}
	m.ReleaseReservedSID(r.Key)
	if _, _, err := m.AllocateSID(loc.Name, &r.Function); err != nil {
		t.Fatalf("explicit release did not return function: %v", err)
	}
}

func TestSIDReservationBatchRollsBackOnlyNewReservations(t *testing.T) {
	for _, registered := range []bool{false, true} {
		t.Run(map[bool]string{false: "pending", true: "registered"}[registered], func(t *testing.T) {
			loc := makeClassic48(t)
			m := NewManager()
			if registered {
				if err := m.Add(&loc); err != nil {
					t.Fatal(err)
				}
			}
			a := SIDReservation{Key: "a", Locator: loc, Function: loc.FunctionAutoStart}
			b := a
			b.Key = "b"
			b.Function++
			bad := a
			bad.Key = "collision"
			if err := m.RestoreSIDReservations([]SIDReservation{a}); err != nil {
				t.Fatal(err)
			}
			if err := m.RestoreSIDReservations([]SIDReservation{a, b, bad}); err == nil {
				t.Fatal("accepted duplicate address")
			}
			if !registered {
				if err := m.Add(&loc); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := m.AllocateSID(loc.Name, &a.Function); !errors.Is(err, ErrFunctionInUse) {
				t.Fatalf("rollback dropped existing reservation: %v", err)
			}
			if _, _, err := m.AllocateSID(loc.Name, &b.Function); err != nil {
				t.Fatalf("rollback leaked new reservation: %v", err)
			}
		})
	}
}

func TestSIDReservationsShareAllocationLock(t *testing.T) {
	m := NewManager()
	loc := makeClassic48(t)
	if err := m.Add(&loc); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if i%2 == 0 {
					sid, _, err := m.AllocateSID(loc.Name, nil)
					if err != nil {
						t.Error(err)
						return
					}
					m.ReleaseSID(sid)
				} else {
					// Each goroutine holds a distinct caller identity.
					key := string(rune('a' + i))
					sid, _, err := m.AllocateReservedSID(key, loc.Name)
					if err != nil {
						t.Error(err)
						return
					}
					m.ReleaseSID(sid)
					if _, ok := m.BindingOf(sid); !ok {
						t.Error("reservation disappeared")
					}
					m.ReleaseReservedSID(key)
				}
			}
		}()
	}
	wg.Wait()
	if got := m.bindings.ListByLocator(loc.Name); len(got) != 0 {
		t.Fatalf("leaked bindings: %v", got)
	}
}

// A restored reservation may precede its locator. LocatorOfSID must not
// answer with a nested locator that is registered and also contains the SID.
func TestLocatorOfSID_ReservationBeforeItsLocator(t *testing.T) {
	mk := func(name, prefix string, block, node, arg uint8) Locator {
		return Locator{Name: name, Prefix: netip.MustParsePrefix(prefix), BlockLen: block, NodeLen: node, FunctionLen: 16,
			ArgumentLen: arg, Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	}
	a, b := mk("A", "fd00:1:2::/48", 32, 16, 64), mk("B", "fd00:1:2:10::/64", 48, 16, 48)
	m := NewManager()
	if err := m.RestoreSIDReservations([]SIDReservation{{Key: "k", Locator: a, Function: 0x10}}); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(&b); err != nil {
		t.Fatal(err)
	}
	sid := netip.MustParseAddr("fd00:1:2:10::")
	if got, ok := m.LocatorOfSID(sid); ok {
		t.Errorf("LocatorOfSID before A is registered = %q, want none", got.Name)
	}
	if err := m.Add(&a); err != nil {
		t.Fatal(err)
	}
	if got, ok := m.LocatorOfSID(sid); !ok || got.Name != "A" {
		t.Errorf("LocatorOfSID = %q, %v; want A", got.Name, ok)
	}
}

// A function an allocation is still checking, or has refused, is not
// allocated: LocatorOfSID answers with the nested locator that contains the
// SID. Once the allocation keeps the function, the outer locator owns it.
func TestLocatorOfSID_PassesOverAFunctionBeingChecked(t *testing.T) {
	mk := func(name, prefix string, block, node, arg uint8) Locator {
		return Locator{Name: name, Prefix: netip.MustParsePrefix(prefix), BlockLen: block, NodeLen: node, FunctionLen: 16,
			ArgumentLen: arg, Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	}
	sid := netip.MustParseAddr("fd00:1:2:10::")
	allocs := map[string]func(*Manager, func(netip.Prefix) error) (netip.Addr, error){
		"AllocateUsableSID": func(m *Manager, usable func(netip.Prefix) error) (netip.Addr, error) {
			got, _, err := m.AllocateUsableSID("A", nil, usable)
			return got, err
		},
		"AllocateUsableReservedSID": func(m *Manager, usable func(netip.Prefix) error) (netip.Addr, error) {
			got, _, err := m.AllocateUsableReservedSID("k", "A", usable)
			return got, err
		},
	}
	for name, alloc := range allocs {
		for _, refuse := range []bool{true, false} {
			m := NewManager()
			a, b := mk("A", "fd00:1:2::/48", 32, 16, 64), mk("B", "fd00:1:2:10::/64", 48, 16, 48)
			if err := m.Add(&a); err != nil {
				t.Fatal(err)
			}
			if err := m.Add(&b); err != nil {
				t.Fatal(err)
			}
			var during []string
			usable := func(fn netip.Prefix) error {
				got, _ := m.LocatorOfSID(sid)
				during = append(during, got.Name)
				if refuse && fn.Contains(sid) {
					return errors.New("refused")
				}
				return nil
			}
			got, err := alloc(m, usable)
			if err != nil {
				t.Fatalf("%s refuse=%v: %v", name, refuse, err)
			}
			for i, n := range during {
				if n != "B" {
					t.Errorf("%s refuse=%v: LocatorOfSID during check %d = %q, want B", name, refuse, i, n)
				}
			}
			want := "A"
			if refuse {
				want = "B"
			}
			if loc, _ := m.LocatorOfSID(sid); loc.Name != want {
				t.Errorf("%s refuse=%v: LocatorOfSID after allocating %v = %q, want %s", name, refuse, got, loc.Name, want)
			}
		}
	}
}

// A forced delete, or a release of the SID, takes the binding of a function
// being checked with it. Whatever binds the address next decides
// LocatorOfSID, while the check still runs and after it: a new allocation
// from the re-added locator, or a restored reservation, whose locator may
// not be registered again yet.
func TestLocatorOfSID_BindingTakenDuringCheck(t *testing.T) {
	mk := func(name, prefix string, block, node, arg uint8) Locator {
		return Locator{Name: name, Prefix: netip.MustParsePrefix(prefix), BlockLen: block, NodeLen: node, FunctionLen: 16,
			ArgumentLen: arg, Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	}
	sid := netip.MustParseAddr("fd00:1:2:10::")
	fn := uint32(0x10)
	refused := errors.New("refused")
	restore := func(m *Manager, a Locator) {
		if err := m.RestoreSIDReservations([]SIDReservation{{Key: "k", Locator: a, Function: fn}}); err != nil {
			t.Fatal(err)
		}
	}
	type outcome struct {
		name   string
		ok     bool
		refuse error
	}
	for name, rebind := range map[string]func(*Manager, Locator) outcome{
		"released, then restored": func(m *Manager, a Locator) outcome {
			m.ReleaseSID(sid)
			restore(m, a)
			return outcome{"A", true, refused}
		},
		"forced delete, then reallocated": func(m *Manager, a Locator) outcome {
			if err := m.Delete("A", true); err != nil {
				t.Fatal(err)
			}
			if err := m.Add(&a); err != nil {
				t.Fatal(err)
			}
			if _, _, err := m.AllocateSID("A", &fn); err != nil {
				t.Fatal(err)
			}
			return outcome{"A", true, nil}
		},
		"forced delete, then restored": func(m *Manager, a Locator) outcome {
			if err := m.Delete("A", true); err != nil {
				t.Fatal(err)
			}
			restore(m, a)
			return outcome{"", false, nil}
		},
	} {
		m := NewManager()
		a, b := mk("A", "fd00:1:2::/48", 32, 16, 64), mk("B", "fd00:1:2:10::/64", 48, 16, 48)
		if err := m.Add(&a); err != nil {
			t.Fatal(err)
		}
		if err := m.Add(&b); err != nil {
			t.Fatal(err)
		}
		var want outcome
		usable := func(netip.Prefix) error {
			want = rebind(m, a)
			if got, ok := m.LocatorOfSID(sid); got.Name != want.name || ok != want.ok {
				t.Errorf("%s: LocatorOfSID during the check = %q, %v; want %q, %v", name, got.Name, ok, want.name, want.ok)
			}
			return want.refuse
		}
		_, _, err := m.AllocateUsableSID("A", &fn, usable)
		if wantErr := want.refuse; wantErr == nil && !errors.Is(err, ErrLocatorNotFound) || wantErr != nil && !errors.Is(err, wantErr) {
			t.Errorf("%s: AllocateUsableSID = %v", name, err)
		}
		if got, ok := m.LocatorOfSID(sid); got.Name != want.name || ok != want.ok {
			t.Errorf("%s: LocatorOfSID after the check = %q, %v; want %q, %v", name, got.Name, ok, want.name, want.ok)
		}
	}
}

// An allocation whose binding a forced delete took does not, when it
// returns, end the check of another allocation that bound the same address
// since.
func TestLocatorOfSID_KeepsAnotherAllocationsCheck(t *testing.T) {
	mk := func(name, prefix string, block, node, arg uint8) Locator {
		return Locator{Name: name, Prefix: netip.MustParsePrefix(prefix), BlockLen: block, NodeLen: node, FunctionLen: 16,
			ArgumentLen: arg, Behavior: BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	}
	sid := netip.MustParseAddr("fd00:1:2:10::")
	fn := uint32(0x10)
	m := NewManager()
	a, b := mk("A", "fd00:1:2::/48", 32, 16, 64), mk("B", "fd00:1:2:10::/64", 48, 16, 48)
	if err := m.Add(&a); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(&b); err != nil {
		t.Fatal(err)
	}
	checking, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	first := func(netip.Prefix) error {
		if err := m.Delete("A", true); err != nil {
			t.Fatal(err)
		}
		if err := m.Add(&a); err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _, err := m.AllocateUsableSID("A", &fn, func(netip.Prefix) error {
				close(checking)
				<-resume
				return nil
			})
			done <- err
		}()
		<-checking
		return nil
	}
	if _, _, err := m.AllocateUsableSID("A", nil, first); !errors.Is(err, ErrLocatorNotFound) {
		t.Errorf("first allocation = %v, want ErrLocatorNotFound", err)
	}
	if got, _ := m.LocatorOfSID(sid); got.Name != "B" {
		t.Errorf("LocatorOfSID while the second allocation checks = %q, want B", got.Name)
	}
	close(resume)
	if err := <-done; err != nil {
		t.Fatalf("second allocation: %v", err)
	}
	if got, _ := m.LocatorOfSID(sid); got.Name != "A" {
		t.Errorf("LocatorOfSID after the second allocation = %q, want A", got.Name)
	}
}
