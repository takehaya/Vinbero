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

func TestManager_SaveDoesNotLockOtherLocators(t *testing.T) {
	m := NewManager()
	if err := m.Add(outerLocator()); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("refused")
	err := m.AddAndCommit(addCommitLocator(), func() error {
		if m.mu.TryRLock() {
			m.mu.RUnlock()
			if _, ok := m.Get("loc1"); ok {
				t.Error("published before save")
			}
			if _, _, err := m.AllocateSID("loc1", nil); !errors.Is(err, ErrLocatorNotFound) {
				t.Errorf("pending allocation: %v", err)
			}
			if _, _, err := m.AllocateSID("outer", nil); err != nil {
				t.Fatal(err)
			}
			if err := m.Add(addCommitLocator()); !errors.Is(err, ErrLocatorExists) {
				t.Errorf("pending name: %v", err)
			}
			other := addCommitLocator()
			other.Name = "other"
			if err := m.Add(other); !errors.Is(err, ErrLocatorPrefixInUse) {
				t.Errorf("pending prefix: %v", err)
			}
		} else {
			t.Error("manager read lock unavailable during save")
		}
		return fail
	})
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if _, ok := m.Get("loc1"); ok {
		t.Fatal("published")
	}
	if err := m.Add(addCommitLocator()); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteAndCommit("loc1", false, func() error {
		if _, _, err := m.AllocateSID("loc1", nil); !errors.Is(err, ErrLocatorNotFound) {
			t.Errorf("deleting locator: %v", err)
		}
		if _, _, err := m.AllocateSID("outer", nil); err != nil {
			t.Fatal(err)
		}
		return fail
	}); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if _, _, err := m.AllocateSID("loc1", nil); err != nil {
		t.Fatal(err)
	}
}
