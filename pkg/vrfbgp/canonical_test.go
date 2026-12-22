package vrfbgp

import (
	"reflect"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// However a 4-octet AS is written, the binding holds the form received
// routes are decoded into, so the two compare equal.
func TestBind_CanonicalizesRDAndRouteTargets(t *testing.T) {
	legacy := Binding{VRFName: "a", RD: "1.4464:1", ImportRTs: []string{"1.4464:100", "70000:100"}, ExportRTs: []string{"1.4464:100"}}
	families := Binding{VRFName: "a", RD: "1.4464:1", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{
			{RT: "1.4464:100", Direction: DirectionImport}, {RT: "70000:100", Direction: DirectionExport},
		}},
	}}
	for name, b := range map[string]Binding{"legacy lists": legacy, "families": families} {
		for how, load := range map[string]func(*Manager) error{
			"bind": func(m *Manager) error { return m.Bind(b) },
			// A state file an earlier version wrote.
			"restore": func(m *Manager) error {
				saved := b
				if saved.Families != nil {
					saved.ImportRTs, saved.ExportRTs = []string{"1.4464:100"}, []string{"70000:100"}
				}
				return m.Restore([]Binding{saved})
			},
		} {
			t.Run(name+" "+how, func(t *testing.T) {
				m := NewManager()
				if err := load(m); err != nil {
					t.Fatal(err)
				}
				got, _ := m.Get("a")
				want := []RouteTarget{{RT: "70000:100", Direction: DirectionBoth}}
				if rts := got.Families[bgp.FamilyVPNv4].RouteTargets; !reflect.DeepEqual(rts, want) {
					t.Errorf("vpnv4 route targets = %+v, want %+v", rts, want)
				}
				if one := []string{"70000:100"}; !reflect.DeepEqual(got.ImportRTs, one) || !reflect.DeepEqual(got.ExportRTs, one) {
					t.Errorf("legacy lists = %v / %v, want %v", got.ImportRTs, got.ExportRTs, one)
				}
				if vrf, ok := m.MatchImport([]string{"70000:100"}); !ok || vrf != "a" {
					t.Errorf("a received 70000:100 matches (%q, %v), want a", vrf, ok)
				}
				if b, ok := m.BindingByRD("70000:1"); !ok || b.RD != "70000:1" {
					t.Errorf("BindingByRD(70000:1) = (%q, %v)", b.RD, ok)
				}
			})
		}
	}
	if legacy.ImportRTs[0] != "1.4464:100" || families.Families[bgp.FamilyVPNv4].RouteTargets[0].RT != "1.4464:100" {
		t.Error("the caller's binding was changed")
	}
}

func TestValidateRouteTarget_Range(t *testing.T) {
	for _, rt := range []string{"70000:100", "1.4464:100", "65000:4294967295", "192.0.2.1:65535"} {
		if err := ValidateRouteTarget(rt); err != nil {
			t.Errorf("ValidateRouteTarget(%q): %v", rt, err)
		}
	}
	for _, rt := range []string{"", "70000:65536", "192.0.2.1:65536", "1.04464:100", "2001:db8::1:100"} {
		if err := ValidateRouteTarget(rt); err == nil {
			t.Errorf("ValidateRouteTarget(%q) accepted it", rt)
		}
	}
}

// A saved route target with leading zeros matched no route when it was saved.
// It must not start to import one after an upgrade.
func TestRestore_KeepsMalformedRouteTarget(t *testing.T) {
	m := NewManager()
	if err := m.Restore([]Binding{{VRFName: "a", ImportRTs: []string{"65000:01"}}}); err != nil {
		t.Fatal(err)
	}
	if vrf, ok := m.MatchImport([]string{"65000:1"}); ok {
		t.Errorf("a saved 65000:01 imports 65000:1 into %s", vrf)
	}
	if b, _ := m.Get("a"); len(b.ImportRTs) != 1 || b.ImportRTs[0] != "65000:01" {
		t.Errorf("restored import_rts = %v", b.ImportRTs)
	}
}

// 3:000000000001 is how a received RD of the unknown type 3 prints. It is not
// the RD 3:1.
func TestBindingByRD_UnknownRDType(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "a", RD: "3:1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.BindingByRD("3:000000000001"); ok {
		t.Error("an RD of an unknown type found the binding of another RD")
	}
}
