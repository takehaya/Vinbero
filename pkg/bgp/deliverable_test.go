package bgp_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// DeliverableFamilies is the one list of families whose routes reach route
// consumers: the eight built-in families the session turns into route
// events, then the registered opaque families by name. ipv4_unicast is
// negotiated with peers only, so it is not in it.
func TestDeliverableFamilies(t *testing.T) {
	builtin := []bgp.Family{
		bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyIPv6Unicast, bgp.FamilySRPolicyIPv6,
		bgp.FamilyEVPN, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyLS,
	}
	got := bgp.DeliverableFamilies()
	if !slices.Equal(got, builtin) {
		t.Fatalf("DeliverableFamilies() = %v, want %v", got, builtin)
	}
	for _, f := range got {
		if !bgp.IsBuiltinFamily(f) || !f.Valid() {
			t.Errorf("%q is deliverable but not a valid built-in family", f)
		}
	}
	got[0] = "overwritten"
	if again := bgp.DeliverableFamilies(); again[0] != bgp.FamilyVPNv4 {
		t.Fatalf("writing to a returned list changed the next one: %v", again)
	}

	registerForTest(t, sliceSessionSpec("test_deliver_b", 1, 221))
	registerForTest(t, sliceSessionSpec("test_deliver_a", 2, 221))
	want := append(slices.Clone(builtin), "test_deliver_a", "test_deliver_b")
	if got := bgp.DeliverableFamilies(); !slices.Equal(got, want) {
		t.Fatalf("with opaque families registered, DeliverableFamilies() = %v, want %v", got, want)
	}

	for _, f := range want {
		if !bgp.IsDeliverableFamily(f) {
			t.Errorf("IsDeliverableFamily(%q) = false for a listed family", f)
		}
	}
	for _, f := range []bgp.Family{bgp.FamilyIPv4Unicast, "", "nonsense", "test_deliver_c"} {
		if bgp.IsDeliverableFamily(f) {
			t.Errorf("IsDeliverableFamily(%q) = true for a family outside the list", f)
		}
	}
	if !bgp.FamilyIPv4Unicast.Valid() || !bgp.IsBuiltinFamily(bgp.FamilyIPv4Unicast) {
		t.Error("ipv4_unicast must stay a valid built-in family: peers still negotiate it")
	}
}

// CheckDeliverableFamily tells a family that is never delivered from a name
// that is wrong: only the first wraps ErrFamilyNotDelivered, and the hint for
// the second lists what a consumer can ask for, so not ipv4_unicast.
func TestCheckDeliverableFamily(t *testing.T) {
	registerForTest(t, sliceSessionSpec("test_check_opaque", 1, 221))
	for _, f := range bgp.DeliverableFamilies() {
		if err := bgp.CheckDeliverableFamily(f); err != nil {
			t.Errorf("CheckDeliverableFamily(%q) = %v, want nil", f, err)
		}
	}
	if err := bgp.CheckDeliverableFamily(bgp.FamilyIPv4Unicast); !errors.Is(err, bgp.ErrFamilyNotDelivered) {
		t.Errorf("CheckDeliverableFamily(ipv4_unicast) = %v, want ErrFamilyNotDelivered", err)
	}
	for _, f := range []bgp.Family{"", "nonsense"} {
		err := bgp.CheckDeliverableFamily(f)
		if err == nil || errors.Is(err, bgp.ErrFamilyNotDelivered) {
			t.Fatalf("CheckDeliverableFamily(%q) = %v, want an unknown family", f, err)
		}
		if msg := err.Error(); !strings.Contains(msg, "unknown family") || !strings.Contains(msg, "vpnv4|") ||
			!strings.Contains(msg, "test_check_opaque") || strings.Contains(msg, "ipv4_unicast") {
			t.Errorf("error %q does not list the deliverable families", msg)
		}
	}
}
