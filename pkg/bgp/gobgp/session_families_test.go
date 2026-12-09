package gobgp

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Every family a peer is configured with must be enabled in its AfiSafi
// capability, whatever the ADD-PATH setting.
func TestFamiliesToAfiSafisEnablesEveryFamily(t *testing.T) {
	name := bgp.Family("test_opaque_afisafi")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))
	fams := []bgp.Family{
		bgp.FamilyVPNv4, bgp.FamilyVPNv6,
		bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast,
		bgp.FamilySRPolicyIPv6, bgp.FamilyEVPN,
		bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6,
		name,
	}

	for _, addPathsReceive := range []bool{false, true} {
		out, err := familiesToAfiSafis(fams, addPathsReceive)
		if err != nil {
			t.Fatalf("familiesToAfiSafis(addPaths=%v): %v", addPathsReceive, err)
		}
		if len(out) != len(fams) {
			t.Fatalf("got %d afi-safis, want %d", len(out), len(fams))
		}
		for i, f := range fams {
			as := out[i]
			if as.GetConfig() == nil {
				t.Fatalf("%s: AfiSafiConfig is nil", f)
			}
			if !as.GetConfig().GetEnabled() {
				t.Errorf("%s: Enabled = false, want true", f)
			}
			want, err := familyToAPI(f)
			if err != nil {
				t.Fatalf("familyToAPI(%q): %v", f, err)
			}
			got := as.GetConfig().GetFamily()
			if got.GetAfi() != want.GetAfi() || got.GetSafi() != want.GetSafi() {
				t.Errorf("%s: family = (%v,%v), want (%v,%v)", f, got.GetAfi(), got.GetSafi(), want.GetAfi(), want.GetSafi())
			}
		}
	}

	if _, err := familiesToAfiSafis([]bgp.Family{"test_unknown_afisafi"}, false); err == nil {
		t.Error("familiesToAfiSafis accepted an unknown family")
	}
}
