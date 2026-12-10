package bpf

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// R16: a function range is refused to an identity while a held key of
// another identity covers it or lies in it, or a live entry of another
// identity lies in it; the identity a key names is not refused; a live
// entry shorter than the range does not refuse.
func TestSidAddressUsable(t *testing.T) {
	m := holdOps(t, holdTime, 0)
	usable := func(fn string, owner OwnerTag, id sidhold.Identity) error {
		return m.SidAddressUsable(netip.MustParsePrefix(fn), owner, id)
	}
	hold := func(prefix string) {
		mustCreateAs(t, m, prefix, OwnerRPC, idA)
		if err := m.DeleteSidFunction(prefix, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	hold("fd00:2:1:10::/128")                               // in the range fd00:2:1:10::/64
	hold("fd00:2:2::/48")                                   // covers fd00:2:2:10::/64
	mustCreateAs(t, m, "fd00:2:3:10::7/128", OwnerRPC, idA) // live, in the range
	mustCreateAs(t, m, "fd00:2:4::/48", OwnerRPC, idA)      // live, shorter than the range

	for _, fn := range []string{"fd00:2:1:10::/64", "fd00:2:2:10::/64"} {
		err := usable(fn, OwnerRPC, idB)
		wantHeld(t, err, idA)
		var held *SIDHeldError
		if errors.As(err, &held) && held.Until.IsZero() {
			t.Errorf("%s: refusal does not say until when it is held: %v", fn, err)
		}
		if err := usable(fn, OwnerRPC, idA); err != nil {
			t.Errorf("%s: its own identity is refused: %v", fn, err)
		}
		if err := usable(fn, OwnerBuiltin, idA); err == nil {
			t.Errorf("%s: another owner with the same identity is not refused", fn)
		}
	}
	err := usable("fd00:2:3:10::/64", OwnerBuiltin, idB)
	wantHeld(t, err, idA)
	var live *SIDHeldError
	if errors.As(err, &live) && !live.Until.IsZero() {
		t.Errorf("a live entry is refused as held: %v", err)
	}
	if err := usable("fd00:2:3:10::/64", OwnerRPC, idA); err != nil {
		t.Errorf("the live entry's own identity is refused: %v", err)
	}
	if err := usable("fd00:2:4:10::/64", OwnerRPC, idB); err != nil {
		t.Errorf("a shorter live entry refuses: %v", err)
	}
	if err := usable("fd00:2:5:10::/64", OwnerRPC, idB); err != nil {
		t.Errorf("a free range is refused: %v", err)
	}
	if err := usable("fd00:2:3:10::/64", OwnerRPC, sidhold.Anonymous); err == nil {
		t.Error("an install with no identity is handed another identity's range")
	}
}
