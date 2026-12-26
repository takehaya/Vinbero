package vrfbgp

import (
	"errors"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

func TestManager_BindListUnbind(t *testing.T) {
	m := NewManager()
	if !m.Empty() {
		t.Fatal("a fresh Manager must report Empty()")
	}
	b := Binding{
		VRFName:        "vrf-a",
		ImportRTs:      []string{"65000:100"},
		ExportRTs:      []string{"65000:100"},
		DefaultLocator: "LOC1",
	}
	if err := m.Bind(b); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if m.Empty() {
		t.Error("Empty() = true after Bind")
	}
	if list := m.List(); len(list) != 1 || list[0].VRFName != "vrf-a" {
		t.Errorf("List = %v, want one vrf-a", list)
	}
	if err := m.Unbind("vrf-a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	if !m.Empty() {
		t.Error("Empty() = false after Unbind")
	}
}

func TestManager_BindEmptyNameRejected(t *testing.T) {
	if err := NewManager().Bind(Binding{VRFName: ""}); !errors.Is(err, ErrEmptyVRFName) {
		t.Errorf("Bind with empty name: got %v, want ErrEmptyVRFName", err)
	}
}

func TestManager_UnbindUnknownRejected(t *testing.T) {
	if err := NewManager().Unbind("nope"); !errors.Is(err, ErrBindingNotFound) {
		t.Errorf("Unbind unknown: got %v, want ErrBindingNotFound", err)
	}
}

// TestManager_BindReplaces pins that re-binding a VRF name overwrites the
// previous policy rather than accumulating a second entry.
func TestManager_BindReplaces(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:1"}}); err != nil {
		t.Fatalf("first Bind: %v", err)
	}
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:2"}}); err != nil {
		t.Fatalf("re-Bind: %v", err)
	}
	if list := m.List(); len(list) != 1 {
		t.Errorf("re-Bind must replace, got %d bindings", len(list))
	}
	if _, ok := m.MatchImport([]string{"65000:2"}); !ok {
		t.Error("MatchImport should see the replacement import RT")
	}
	if _, ok := m.MatchImport([]string{"65000:1"}); ok {
		t.Error("MatchImport should not see the stale import RT after replace")
	}
}

func TestManager_MatchImport(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:100", "65000:101"}}); err != nil {
		t.Fatalf("Bind vrf-a: %v", err)
	}
	if err := m.Bind(Binding{VRFName: "vrf-b", ImportRTs: []string{"65000:200"}}); err != nil {
		t.Fatalf("Bind vrf-b: %v", err)
	}

	if vrf, ok := m.MatchImport([]string{"65000:101"}); !ok || vrf != "vrf-a" {
		t.Errorf("MatchImport 65000:101 = (%q,%v), want (vrf-a,true)", vrf, ok)
	}
	if vrf, ok := m.MatchImport([]string{"65000:200"}); !ok || vrf != "vrf-b" {
		t.Errorf("MatchImport 65000:200 = (%q,%v), want (vrf-b,true)", vrf, ok)
	}
	if _, ok := m.MatchImport([]string{"65000:999"}); ok {
		t.Error("MatchImport of an unregistered RT should miss")
	}
	// A route carrying several RTs matches if any one is imported.
	if _, ok := m.MatchImport([]string{"65000:999", "65000:200"}); !ok {
		t.Error("MatchImport should match when any RT is imported")
	}
}

// TestNormalize_LegacyL3VPNExpansion pins that a binding given only the
// legacy ImportRTs/ExportRTs (no Families) expands to both vpnv4 and vpnv6
// and never into evpn: EVPN needs a bridge domain, which only the VRF's
// bridge facet provides, so an EVPN policy must be declared family-scoped.
func TestNormalize_LegacyL3VPNExpansion(t *testing.T) {
	b := Binding{
		VRFName:   "vrf-a",
		ImportRTs: []string{"65000:1"},
		ExportRTs: []string{"65000:1"},
	}.Normalize()
	if _, ok := b.Families[bgp.FamilyVPNv4]; !ok {
		t.Errorf("legacy L3VPN expansion must include vpnv4, got %v", keys(b.Families))
	}
	if _, ok := b.Families[bgp.FamilyVPNv6]; !ok {
		t.Errorf("legacy L3VPN expansion must include vpnv6, got %v", keys(b.Families))
	}
	if _, ok := b.Families[bgp.FamilyEVPN]; ok {
		t.Error("legacy expansion must never populate the evpn family")
	}
	vpnv4 := b.Families[bgp.FamilyVPNv4].RouteTargets
	if len(vpnv4) != 1 || vpnv4[0].RT != "65000:1" || !vpnv4[0].Direction.Has(DirectionImport) || !vpnv4[0].Direction.Has(DirectionExport) {
		t.Errorf("RT shared across import+export must end with DirectionBoth, got %+v", vpnv4)
	}
}

// TestNormalize_FamiliesSourceOfTruth pins that when Families is set the
// legacy ImportRTs/ExportRTs are synthesized from it (so the exporter and
// the legacy MatchImport helpers see one consistent view).
func TestNormalize_FamiliesSourceOfTruth(t *testing.T) {
	b := Binding{
		VRFName: "vrf-a",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{
				{RT: "65000:1", Direction: DirectionImport},
				{RT: "65000:2", Direction: DirectionExport},
			}},
		},
	}.Normalize()
	if !slices.Equal(b.ImportRTs, []string{"65000:1"}) {
		t.Errorf("ImportRTs synthesis = %v, want [65000:1]", b.ImportRTs)
	}
	if !slices.Equal(b.ExportRTs, []string{"65000:2"}) {
		t.Errorf("ExportRTs synthesis = %v, want [65000:2]", b.ExportRTs)
	}
}

// TestMatchImportForFamily_LegacyBindingsMUPDefaultAllow pins that a
// binding given only the legacy form never imports a MUP family: MUP keeps
// its historical default-allow until an operator opts in by writing a new-form
// mup_ipv* family explicitly.
func TestMatchImportForFamily_LegacyBindingsMUPDefaultAllow(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:1"}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if !m.EmptyForFamily(bgp.FamilyMUPIPv4) {
		t.Error("a legacy-form binding must leave MUP_IPv4 EmptyForFamily")
	}
	if _, _, ok := m.MatchImportForFamily([]string{"65000:1"}, bgp.FamilyMUPIPv4); ok {
		t.Error("a legacy-form binding must NOT match a MUP family lookup")
	}
}

func TestMatchImportForFamily_NewFormPerFamilyIsolation(t *testing.T) {
	m := NewManager()
	if _, err := m.VRF().SetBridge("vrf-a", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := m.Bind(Binding{
		VRFName: "vrf-a",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []RouteTarget{
				{RT: "65000:100", Direction: DirectionImport},
			}},
			bgp.FamilyMUPIPv4: {RouteTargets: []RouteTarget{
				{RT: "65000:200", Direction: DirectionImport},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	// EVPN RT only resolves under FamilyEVPN, returning the facet's bd_id.
	vrfName, bdID, ok := m.MatchImportForFamily([]string{"65000:100"}, bgp.FamilyEVPN)
	if !ok || vrfName != "vrf-a" || bdID != 100 {
		t.Errorf("EVPN lookup = (%q, %d, %v), want (vrf-a, 100, true)", vrfName, bdID, ok)
	}
	// The same EVPN RT must NOT resolve under MUP.
	if _, _, ok := m.MatchImportForFamily([]string{"65000:100"}, bgp.FamilyMUPIPv4); ok {
		t.Error("EVPN RT must not leak into a MUP_IPv4 lookup")
	}
	// MUP RT resolves only under MUP family.
	if vrfName, _, ok := m.MatchImportForFamily([]string{"65000:200"}, bgp.FamilyMUPIPv4); !ok || vrfName != "vrf-a" {
		t.Errorf("MUP lookup = (%q, %v), want (vrf-a, true)", vrfName, ok)
	}
}

// An EVPN import lookup skips a binding whose VRF has no bridge facet
// (fail-closed), and a facet-less binding must not shadow a facet-backed
// one that also imports the RT, regardless of name order.
func TestMatchImportForFamily_EVPNRequiresBridgeFacet(t *testing.T) {
	m := NewManager()
	evpnImport := func(rt string) map[bgp.Family]FamilyPolicy {
		return map[bgp.Family]FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: rt, Direction: DirectionImport}}},
		}
	}
	// "aaa" sorts before "evi-b" and would win the deterministic-name
	// selection, but it carries no bridge facet.
	if err := m.Bind(Binding{VRFName: "aaa", Families: evpnImport("65000:100")}); err != nil {
		t.Fatalf("Bind aaa: %v", err)
	}
	if _, _, ok := m.MatchImportForFamily([]string{"65000:100"}, bgp.FamilyEVPN); ok {
		t.Error("an EVPN binding without a bridge facet must not match (fail-closed)")
	}
	if _, err := m.VRF().SetBridge("evi-b", vrf.Bridge{Name: "br200", BdID: 200, Ifindex: 6}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := m.Bind(Binding{VRFName: "evi-b", Families: evpnImport("65000:100")}); err != nil {
		t.Fatalf("Bind evi-b: %v", err)
	}
	vrfName, bdID, ok := m.MatchImportForFamily([]string{"65000:100"}, bgp.FamilyEVPN)
	if !ok || vrfName != "evi-b" || bdID != 200 {
		t.Errorf("EVPN lookup = (%q, %d, %v), want the facet-backed (evi-b, 200, true)", vrfName, bdID, ok)
	}
}

// TestExportRTsForFamily_DirectionFilter pins that ExportRTsForFamily only
// returns RTs with the export bit set, in declaration order.
func TestExportRTsForFamily_DirectionFilter(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{
		VRFName: "vrf-a",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []RouteTarget{
				{RT: "65000:100", Direction: DirectionImport},
				{RT: "65000:200", Direction: DirectionExport},
				{RT: "65000:300", Direction: DirectionBoth},
			}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	got := m.ExportRTsForFamily("vrf-a", bgp.FamilyMUPIPv4)
	want := []string{"65000:200", "65000:300"}
	if !slices.Equal(got, want) {
		t.Errorf("ExportRTsForFamily = %v, want %v", got, want)
	}
	// Unknown VRF or unknown family returns nil rather than panicking.
	if got := m.ExportRTsForFamily("vrf-zzz", bgp.FamilyMUPIPv4); got != nil {
		t.Errorf("unknown vrf must return nil, got %v", got)
	}
	if got := m.ExportRTsForFamily("vrf-a", bgp.FamilyEVPN); got != nil {
		t.Errorf("unknown family must return nil, got %v", got)
	}
}

func TestBindingByRD(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "vrf-a", RD: "10.0.0.1:100"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := m.Bind(Binding{VRFName: "vrf-b", RD: "10.0.0.1:200"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	b, ok := m.BindingByRD("10.0.0.1:100")
	if !ok || b.VRFName != "vrf-a" {
		t.Errorf("BindingByRD = %+v, %v; want vrf-a", b, ok)
	}
	if _, ok := m.BindingByRD(""); ok {
		t.Error("BindingByRD(\"\") must miss")
	}
	if _, ok := m.BindingByRD("10.0.0.1:999"); ok {
		t.Error("BindingByRD of an unknown RD must miss")
	}
	// Ambiguous: two bindings share the same RD -> ok=false.
	if err := m.Bind(Binding{VRFName: "vrf-dup", RD: "10.0.0.1:100"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if _, ok := m.BindingByRD("10.0.0.1:100"); ok {
		t.Error("BindingByRD must be ambiguous (ok=false) when two bindings share the RD")
	}
}

func TestEmptyForFamily(t *testing.T) {
	m := NewManager()
	if !m.EmptyForFamily(bgp.FamilyVPNv4) {
		t.Error("a fresh Manager must report EmptyForFamily=true")
	}
	if err := m.Bind(Binding{
		VRFName: "vrf-a",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: "65000:1", Direction: DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if m.EmptyForFamily(bgp.FamilyVPNv4) {
		t.Error("EmptyForFamily(vpnv4) must be false once a vpnv4 binding exists")
	}
	// EVPN and MUP remain Empty: a vpnv4-only binding does not leak into other AFs.
	if !m.EmptyForFamily(bgp.FamilyEVPN) {
		t.Error("EVPN must remain EmptyForFamily until an EVPN binding exists")
	}
	if !m.EmptyForFamily(bgp.FamilyMUPIPv4) {
		t.Error("MUP must remain EmptyForFamily until a MUP binding exists")
	}
}

// MatchImport (legacy wrapper) must still find a binding that declares only
// the vpnv6 family. The old wrapper hardcoded FamilyVPNv4 and silently
// missed vpnv6-only bindings constructed via `vbctl vrf-bgp family add`.
func TestMatchImport_VPNv6OnlyBindingIsFound(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{
		VRFName: "vrf-v6",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyVPNv6: {RouteTargets: []RouteTarget{{RT: "65000:6", Direction: DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if vrf, ok := m.MatchImport([]string{"65000:6"}); !ok || vrf != "vrf-v6" {
		t.Errorf("MatchImport on a vpnv6-only binding must hit; got (%q,%v)", vrf, ok)
	}
}

// ValidateRouteTarget rejects non-canonical numeric tokens so an operator
// who types "65000:01" instead of "65000:1" gets an error rather than
// silently registering a second RT that downstream RT-key lookups treat as
// distinct from the canonical form.
func TestValidateRouteTarget_RejectsLeadingZeros(t *testing.T) {
	cases := []string{"65000:01", "65000:001", "065000:1"}
	for _, rt := range cases {
		if err := ValidateRouteTarget(rt); err == nil {
			t.Errorf("ValidateRouteTarget(%q) must reject leading zeros", rt)
		}
	}
	if err := ValidateRouteTarget("65000:1"); err != nil {
		t.Errorf("ValidateRouteTarget(canonical) must accept; got %v", err)
	}
}

// Direction(0).String() must not render as "" because ParseDirection("")
// returns DirectionBoth -- so a stray zero would silently round-trip into a
// both-direction RT. The sentinel "invalid" makes the broken state
// observable instead.
func TestDirection_ZeroRendersAsInvalid(t *testing.T) {
	var d Direction
	if got := d.String(); got != "invalid" {
		t.Errorf("Direction(0).String() = %q, want %q", got, "invalid")
	}
	if _, err := ParseDirection("invalid"); err == nil {
		t.Error("ParseDirection(\"invalid\") must reject so the round-trip fails fast")
	}
}

func TestParseMUPGTP4SourcePrefix(t *testing.T) {
	accept := []struct {
		in   string
		want string
	}{
		{"::/0", "::/0"},
		{"fd00:d::/64", "fd00:d::/64"},
		{"2001:db8::/96", "2001:db8::/96"},
		// Non-zero host bits are masked away so two spellings of the same
		// prefix compare equal downstream.
		{"2001:db8::1/64", "2001:db8::/64"},
	}
	for _, c := range accept {
		got, err := ParseMUPGTP4SourcePrefix(c.in, "65000:1")
		if err != nil {
			t.Errorf("ParseMUPGTP4SourcePrefix(%q) = %v, want accept", c.in, err)
			continue
		}
		if got.String() != c.want {
			t.Errorf("ParseMUPGTP4SourcePrefix(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// Empty prefix means "embedding off" and needs no RD.
	if got, err := ParseMUPGTP4SourcePrefix("", ""); err != nil || got.IsValid() {
		t.Errorf("ParseMUPGTP4SourcePrefix(\"\") = (%v, %v), want zero Prefix (off)", got, err)
	}
	reject := []string{
		"fd00:d::/97",        // no room for the 32-bit IPv4 anchor
		"10.0.0.0/24",        // IPv4
		"::ffff:10.0.0.0/96", // 4-in-6 is not IPv6-native
		"fd00:d::",           // missing prefix length
		"not-a-prefix",
	}
	for _, in := range reject {
		if _, err := ParseMUPGTP4SourcePrefix(in, "65000:1"); err == nil {
			t.Errorf("ParseMUPGTP4SourcePrefix(%q) must reject", in)
		}
	}
	// A prefix without rd can never match a route (BindingByRD) and is
	// rejected so the misconfiguration cannot die silently.
	if _, err := ParseMUPGTP4SourcePrefix("fd00:d::/64", ""); err == nil {
		t.Error("ParseMUPGTP4SourcePrefix with empty rd must reject")
	}
}

func keys[K comparable, V any](m map[K]V) []K {
	out := make([]K, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Bind ensures the binding's VRF exists in the attached vrf.Manager (the VRF
// identity and its vrf_id are independent of the binding's lifetime).
func TestBind_EnsuresVRF(t *testing.T) {
	m := NewManager()
	if _, ok := m.VRF().IDForName("a"); ok {
		t.Fatal("VRF a should not exist before Bind")
	}
	if err := m.Bind(Binding{VRFName: "a"}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	id, ok := m.VRF().IDForName("a")
	if !ok || id == 0 {
		t.Errorf("after Bind, VRF a id = %d,%t want non-zero,true", id, ok)
	}
	// Unbind leaves the VRF intact (it may still hold ingress ACs).
	if err := m.Unbind("a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	if id2, ok := m.VRF().IDForName("a"); !ok || id2 != id {
		t.Errorf("after Unbind, VRF a id = %d,%t want stable %d,true", id2, ok, id)
	}
}

// ImportFilterKey changes exactly when the import filter would place some
// route differently: default-allow ending or returning, or a VRF starting or
// stopping to import an RT, even one another VRF imports too.
func TestImportFilterKey(t *testing.T) {
	m := NewManager()
	fam := bgp.FamilyVPNv4
	bind := func(vrf string, rts ...RouteTarget) {
		t.Helper()
		if err := m.Bind(Binding{VRFName: vrf, Families: map[bgp.Family]FamilyPolicy{fam: {RouteTargets: rts}}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	imp := func(rt string) RouteTarget { return RouteTarget{RT: rt, Direction: DirectionImport} }
	exp := func(rt string) RouteTarget { return RouteTarget{RT: rt, Direction: DirectionExport} }

	keys := []string{m.ImportFilterKey(fam)}
	step := func(what string, changed bool) {
		t.Helper()
		key := m.ImportFilterKey(fam)
		if got := key != keys[len(keys)-1]; got != changed {
			t.Errorf("%s: key %q -> %q, changed = %v, want %v", what, keys[len(keys)-1], key, got, changed)
		}
		keys = append(keys, key)
	}

	bind("vrf-a")
	step("family declared with no RT", false)
	bind("vrf-a", exp("65000:1"))
	step("export-only RT ends default-allow", true)
	bind("vrf-a", exp("65000:1"), imp("65000:2"))
	step("import RT added", true)
	bind("vrf-b", imp("65000:2"))
	step("RT another VRF already imports", true)
	if err := m.Unbind("vrf-a"); err != nil {
		t.Fatal(err)
	}
	step("binding removed, its RT still imported elsewhere", true)
	bind("vrf-b", exp("65000:2"))
	step("import RT removed", true)
	if err := m.Unbind("vrf-b"); err != nil {
		t.Fatal(err)
	}
	step("last binding removed", true)
	if keys[len(keys)-1] != keys[0] {
		t.Errorf("default-allow key = %q, want %q as on a fresh manager", keys[len(keys)-1], keys[0])
	}
	if m.ImportFilterKey(bgp.FamilyVPNv6) != keys[0] {
		t.Error("vpnv6 key moved with vpnv4 bindings")
	}
}

// The import filter hook hears about every mutation that changed a family's
// key, compared under the lock: a change undone by the next mutation (A-B-A)
// is reported twice, not missed, and a mutation that leaves the key alone is
// not reported.
func TestImportFilterHook(t *testing.T) {
	m := NewManager()
	var got []ImportFilterChange
	m.SetImportFilterHook(func(c []ImportFilterChange) { got = append(got, c...) })
	bind := func(vrf string, fams map[bgp.Family]FamilyPolicy) {
		t.Helper()
		if err := m.Bind(Binding{VRFName: vrf, Families: fams}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	imp := func(rts ...string) FamilyPolicy {
		var fp FamilyPolicy
		for _, rt := range rts {
			fp.RouteTargets = append(fp.RouteTargets, RouteTarget{RT: rt, Direction: DirectionBoth})
		}
		return fp
	}

	bind("vrf-a", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv4: imp("65000:1")})
	bind("vrf-a", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv4: imp("65000:1", "65000:2")})
	bind("vrf-a", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv4: imp("65000:1")})
	bind("vrf-a", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv4: imp("65000:1")}) // unchanged
	bind("vrf-b", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv4: imp("65000:1"), bgp.FamilyVPNv6: imp("65000:9")})
	if err := m.Unbind("vrf-a"); err != nil { // vrf-b still imports 65000:1, vrf-a no longer does
		t.Fatal(err)
	}
	if err := m.Unbind("vrf-b"); err != nil {
		t.Fatal(err)
	}
	want := []ImportFilterChange{
		{bgp.FamilyVPNv4, ImportFilterDefaultAllow, "import:vrf-a=65000:1"},
		{bgp.FamilyVPNv4, "import:vrf-a=65000:1", "import:vrf-a=65000:1,vrf-a=65000:2"},
		{bgp.FamilyVPNv4, "import:vrf-a=65000:1,vrf-a=65000:2", "import:vrf-a=65000:1"},
		{bgp.FamilyVPNv4, "import:vrf-a=65000:1", "import:vrf-a=65000:1,vrf-b=65000:1"},
		{bgp.FamilyVPNv6, ImportFilterDefaultAllow, "import:vrf-b=65000:9"},
		{bgp.FamilyVPNv4, "import:vrf-a=65000:1,vrf-b=65000:1", "import:vrf-b=65000:1"},
		{bgp.FamilyVPNv4, "import:vrf-b=65000:1", ImportFilterDefaultAllow},
		{bgp.FamilyVPNv6, "import:vrf-b=65000:9", ImportFilterDefaultAllow},
	}
	if !slices.Equal(got, want) {
		t.Errorf("changes =\n%v\nwant\n%v", got, want)
	}
}

type failingVRFStore struct {
	err   error
	saved []vrf.State
}

func (f *failingVRFStore) SaveVRFState(s vrf.State) error {
	if f.err != nil {
		return f.err
	}
	f.saved = append(f.saved, s)
	return nil
}

// StageVRFState and Synced make the fake a vrf.StateStore whose writes are
// done (or fail) when they are recorded.
func (f *failingVRFStore) StageVRFState(s vrf.State) func() error {
	err := f.SaveVRFState(s)
	return func() error { return err }
}

func (f *failingVRFStore) Synced() func() error { return func() error { return nil } }

// Bindings are not saved, so an unwritable state file does not fail a bind.
// The id it allocated is written by the next save that succeeds.
func TestManager_BindDoesNotDependOnTheStateFile(t *testing.T) {
	m := NewManager()
	store := &failingVRFStore{err: errors.New("read-only file system")}
	m.VRF().SetStore(store)
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:1"}}); err != nil {
		t.Fatalf("Bind with an unwritable state file: %v", err)
	}
	if _, ok := m.Get("vrf-a"); !ok {
		t.Fatal("binding not stored")
	}
	if err := m.Bind(Binding{VRFName: "vrf-a", ImportRTs: []string{"65000:2"}}); err != nil {
		t.Fatalf("rebind with an unwritable state file: %v", err)
	}
	id, _ := m.VRF().IDForName("vrf-a")
	store.err = nil
	if err := m.VRF().Save(); err != nil {
		t.Fatal(err)
	}
	if len(store.saved) != 1 || len(store.saved[0].VRFs) != 1 || store.saved[0].VRFs[0].ID != id {
		t.Errorf("saved %+v, want vrf-a with id %d", store.saved, id)
	}
}

// ImportTargetsForFamily returns every VRF that imports one of the route's
// RTs, once each and in name order, and reports default-allow only while no
// binding declares the family with an RT.
func TestImportTargetsForFamily(t *testing.T) {
	m := NewManager()
	fam := bgp.FamilyVPNv4
	bind := func(vrf string, fams map[bgp.Family]FamilyPolicy) {
		t.Helper()
		if err := m.Bind(Binding{VRFName: vrf, Families: fams}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	rts := func(dir Direction, rts ...string) FamilyPolicy {
		var fp FamilyPolicy
		for _, rt := range rts {
			fp.RouteTargets = append(fp.RouteTargets, RouteTarget{RT: rt, Direction: dir})
		}
		return fp
	}
	names := func(ts []ImportTarget) []string {
		var out []string
		for _, t := range ts {
			out = append(out, t.Name)
		}
		return out
	}

	if ts, allow := m.ImportTargetsForFamily([]string{"65000:1"}, fam); !allow || ts != nil {
		t.Fatalf("fresh manager: targets %v allow %v, want default-allow", ts, allow)
	}
	bind("empty", map[bgp.Family]FamilyPolicy{fam: {}})
	if _, allow := m.ImportTargetsForFamily(nil, fam); !allow {
		t.Fatal("a family entry with no RT must keep default-allow")
	}
	bind("vrf-b", map[bgp.Family]FamilyPolicy{fam: rts(DirectionImport, "65000:1", "65000:2")})
	bind("vrf-a", map[bgp.Family]FamilyPolicy{fam: rts(DirectionBoth, "65000:1")})
	bind("export-only", map[bgp.Family]FamilyPolicy{fam: rts(DirectionExport, "65000:1")})
	bind("other-family", map[bgp.Family]FamilyPolicy{bgp.FamilyVPNv6: rts(DirectionImport, "65000:1")})

	ts, allow := m.ImportTargetsForFamily([]string{"65000:2", "65000:1"}, fam)
	if allow || !slices.Equal(names(ts), []string{"vrf-a", "vrf-b"}) {
		t.Fatalf("targets %v allow %v, want [vrf-a vrf-b] once each", names(ts), allow)
	}
	for _, target := range ts {
		if id, _ := m.VRF().IDForName(target.Name); id != target.ID || id == 0 {
			t.Errorf("%s: id %d, want the VRF's id %d", target.Name, target.ID, id)
		}
	}
	if ts, allow := m.ImportTargetsForFamily([]string{"65000:9"}, fam); allow || len(ts) != 0 {
		t.Errorf("unmatched route: targets %v allow %v, want none and not default-allow", names(ts), allow)
	}
	if ts, _ := m.ImportTargetsForFamily([]string{"65000:2"}, fam); !slices.Equal(names(ts), []string{"vrf-b"}) {
		t.Errorf("65000:2: targets %v, want [vrf-b]", names(ts))
	}
	if ts, allow := m.ImportTargetsForFamily([]string{"65000:1"}, bgp.FamilyVPNv6); allow || !slices.Equal(names(ts), []string{"other-family"}) {
		t.Errorf("vpnv6: targets %v allow %v, want [other-family]", names(ts), allow)
	}
}

// endpoint_behavior is 0 for the built-in End.DT4 / End.DT6 or a codepoint
// from 0x8000 to 0xFFFE: the assigned range below belongs to the behaviors
// Vinbero implements itself, and 0xFFFF is Opaque.
func TestParseEndpointBehavior(t *testing.T) {
	for _, v := range []uint32{0, 0x8000, 0x8001, 0x87FF, 0x8800, 0xFFFE} {
		got, err := ParseEndpointBehavior(v)
		if err != nil || uint32(got) != v {
			t.Errorf("ParseEndpointBehavior(%#x) = (%#x, %v), want accept", v, got, err)
		}
	}
	for _, v := range []uint32{1, 0x0012, 0x0013, 0x7FFF, 0xFFFF, 0x10000, 0x18001} {
		if got, err := ParseEndpointBehavior(v); err == nil {
			t.Errorf("ParseEndpointBehavior(%#x) = %#x, want reject", v, got)
		}
	}
}

// The endpoint behavior is part of the binding: Bind keeps it and Normalize
// does not drop it.
func TestBind_KeepsEndpointBehavior(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "tenant-a", RD: "65000:100", ExportRTs: []string{"65000:100"}, EndpointBehavior: 0x8001}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	got, ok := m.Get("tenant-a")
	if !ok || got.EndpointBehavior != 0x8001 {
		t.Fatalf("stored endpoint behavior = %#x (found %v), want 0x8001", got.EndpointBehavior, ok)
	}
	if err := m.Bind(Binding{VRFName: "tenant-bad", RD: "65000:101", ExportRTs: []string{"65000:101"}, EndpointBehavior: 19}); err == nil {
		t.Fatal("Bind accepted built-in endpoint behavior 19")
	}
	if err := m.Bind(Binding{VRFName: "tenant-bad", RD: "65000:101", ExportRTs: []string{"65000:101"}, EndpointBehavior: 0xFFFF}); err == nil {
		t.Fatal("Bind accepted opaque endpoint behavior 0xFFFF")
	}
}

// Bind and Restore set each binding's VRFID to its VRF object's vrf_id:
// the same after an unbind and a bind again, another for a VRF made again
// under the same name.
func TestManager_BindingNamesItsVRFObject(t *testing.T) {
	m := NewManager()
	b := Binding{VRFName: "vrf-a", ExportRTs: []string{"65000:100"}, DefaultLocator: "LOC1"}
	boundID := func() uint32 {
		t.Helper()
		got, ok := m.Get("vrf-a")
		v, vok := m.VRF().Get("vrf-a")
		if !ok || !vok || got.VRFID == 0 || got.VRFID != v.ID {
			t.Fatalf("binding %+v (bound %v), VRF object %+v (exists %v)", got, ok, v, vok)
		}
		return got.VRFID
	}
	if err := m.Bind(b); err != nil {
		t.Fatal(err)
	}
	first := boundID()
	if err := m.Unbind("vrf-a"); err != nil {
		t.Fatal(err)
	}
	if err := m.Bind(b); err != nil {
		t.Fatal(err)
	}
	if again := boundID(); again != first {
		t.Errorf("vrf_id %d after binding again, want %d", again, first)
	}
	if err := m.Unbind("vrf-a"); err != nil {
		t.Fatal(err)
	}
	m.VRF().Delete("vrf-a")
	if err := m.Bind(b); err != nil {
		t.Fatal(err)
	}
	if made := boundID(); made == first {
		t.Errorf("a VRF made again kept vrf_id %d", first)
	}

	restored := NewManager()
	if err := restored.Restore([]Binding{b.Normalize()}); err != nil {
		t.Fatal(err)
	}
	got, _ := restored.Get("vrf-a")
	if v, _ := restored.VRF().Get("vrf-a"); got.VRFID == 0 || got.VRFID != v.ID {
		t.Errorf("restored binding %+v, VRF object %+v", got, v)
	}
}

// Get, List and BindingByRD say whether the binding's vrf_id is on disk now.
func TestManager_BindingSaysItsVRFIDIsSaved(t *testing.T) {
	m := NewManager()
	st := &vrfStore{}
	m.VRF().SetStore(st)
	st.err = errors.New("disk full")
	if err := m.Bind(Binding{VRFName: "vrf-a", RD: "65000:1", ExportRTs: []string{"65000:100"}, DefaultLocator: "LOC1"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := m.Get("vrf-a"); b.VRFID == 0 || b.VRFSaved {
		t.Fatalf("unwritten: %+v", b)
	}
	st.err = nil
	if err := m.VRF().Save(); err != nil {
		t.Fatal(err)
	}
	if b, _ := m.Get("vrf-a"); !b.VRFSaved {
		t.Errorf("Get after the write: %+v", b)
	}
	if l := m.List(); len(l) != 1 || !l[0].VRFSaved {
		t.Errorf("List after the write: %+v", l)
	}
	if b, ok := m.BindingByRD("65000:1"); !ok || !b.VRFSaved {
		t.Errorf("BindingByRD after the write: %+v (%v)", b, ok)
	}
}

// vrfStore is a vrf.StateStore whose writes fail while err is set.
type vrfStore struct{ err error }

func (s *vrfStore) StageVRFState(vrf.State) func() error {
	err := s.err
	return func() error { return err }
}

func (s *vrfStore) Synced() func() error { return func() error { return nil } }

// The global VRF's id 0 is on disk like any saved id: a binding named
// "global" is VRFSaved from Bind, from Get and List, and after a restart.
func TestManager_GlobalBindingIsSaved(t *testing.T) {
	m := NewManager()
	m.VRF().SetStore(&vrfStore{})
	b := Binding{VRFName: "global", ExportRTs: []string{"65000:100"}, DefaultLocator: "LOC1"}
	if err := m.Bind(b); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Get("global")
	if l := m.List(); got.VRFID != 0 || !got.VRFSaved || len(l) != 1 || l[0].VRFID != 0 || !l[0].VRFSaved {
		t.Fatalf("Get %+v, List %+v: want vrf_id 0, saved", got, l)
	}
	restarted := NewManager()
	if err := restarted.Restore([]Binding{b}); err != nil {
		t.Fatal(err)
	}
	if again := restarted.List(); len(again) != 1 || again[0].VRFID != 0 || !again[0].VRFSaved {
		t.Errorf("after a restart: %+v", again)
	}
}

func TestManager_ImportTargetsForEVPNL3(t *testing.T) {
	m := NewManager()
	targets, _ := m.ImportTargetsForEVPNL3([]string{"65000:200"}, "")
	if len(targets) != 1 || targets[0].Name != vrf.GlobalVRFName || targets[0].ID != vrf.GlobalVRFID {
		t.Fatalf("empty EVPN targets = %+v, want global default-allow", targets)
	}

	if err := m.Bind(Binding{
		VRFName: "vrf-l3",
		Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []RouteTarget{{RT: "65000:200", Direction: DirectionImport}}},
		},
		EVPNRT5: EVPNRT5Config{Enabled: true, RouterMAC: "02:AA:BB:CC:DD:EE"},
	}); err != nil {
		t.Fatalf("Bind(vrf-l3): %v", err)
	}
	b, _ := m.Get("vrf-l3")
	if b.EVPNRT5.RouterMAC != "02:aa:bb:cc:dd:ee" {
		t.Errorf("RouterMAC not normalized: got %q", b.EVPNRT5.RouterMAC)
	}

	if _, _, ok := m.MatchImportForFamily([]string{"65000:200"}, bgp.FamilyEVPN); ok {
		t.Fatal("MatchImportForFamily(FamilyEVPN) must still require Bridge != nil for L2")
	}

	targets, _ = m.ImportTargetsForEVPNL3([]string{"65000:200"}, "")
	if len(targets) != 1 || targets[0].Name != "vrf-l3" || targets[0].ID == 0 {
		t.Fatalf("ImportTargetsForEVPNL3(65000:200) = %+v, want vrf-l3 (ID != 0)", targets)
	}
	if got, _ := m.ImportTargetsForEVPNL3([]string{"65000:999"}, ""); len(got) != 0 {
		t.Fatalf("ImportTargetsForEVPNL3(65000:999) = %+v, want empty", got)
	}
	if err := m.Bind(Binding{
		VRFName: "vrf-bad",
		EVPNRT5: EVPNRT5Config{Enabled: true, RouterMAC: "not-a-mac"},
	}); err == nil {
		t.Fatal("expected Bind to reject invalid evpn_rt5.router_mac")
	}
	if err := m.Bind(Binding{
		VRFName:          "vrf-claimed-rt5",
		EndpointBehavior: 0x8001,
		EVPNRT5:          EVPNRT5Config{Enabled: true},
	}); err == nil {
		t.Fatal("expected Bind to reject evpn_rt5.enabled combined with endpoint_behavior")
	}
}

// List goes in VRF name order, so the boot loops over it enable and reserve
// in the same order on every start.
func TestManager_ListIsSortedByVRFName(t *testing.T) {
	m := NewManager()
	names := []string{"red", "blue", "green", "amber", "violet", "cyan", "indigo", "black"}
	for _, n := range names {
		if err := m.Bind(Binding{VRFName: n, RD: "65000:1"}); err != nil {
			t.Fatalf("Bind %s: %v", n, err)
		}
	}
	for range 20 {
		got := m.List()
		for i := 1; i < len(got); i++ {
			if got[i-1].VRFName >= got[i].VRFName {
				t.Fatalf("List order %v is not by VRF name", got)
			}
		}
	}
}
