package vrfbgp

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// The walks below are the lookups as they were before bindingIndex: each
// visits every binding. The index must give the same answers.

func walkMatchImportForFamily(m *Manager, rts []string, fam bgp.Family) (vrfName string, bdID uint16, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, b := range m.bindings {
		if ok && b.VRFName >= vrfName {
			continue
		}
		if !slices.ContainsFunc(b.Families[fam].RouteTargets, func(rt RouteTarget) bool {
			return rt.imports() && slices.Contains(rts, rt.RT)
		}) {
			continue
		}
		var facetBD uint16
		if fam == bgp.FamilyEVPN {
			var hasBridge bool
			if facetBD, hasBridge = m.vrf.BridgeBdID(b.VRFName); !hasBridge {
				continue
			}
		}
		vrfName, bdID, ok = b.VRFName, facetBD, true
	}
	return vrfName, bdID, ok
}

func walkEmptyForFamily(m *Manager, fam bgp.Family) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, b := range m.bindings {
		if fp, has := b.Families[fam]; has && len(fp.RouteTargets) > 0 {
			return false
		}
	}
	return true
}

func walkImportTargetsForFamily(m *Manager, rts []string, fam bgp.Family) ([]ImportTarget, bool) {
	if walkEmptyForFamily(m, fam) {
		return nil, true
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var targets []ImportTarget
	for _, b := range m.bindings {
		for _, rt := range b.Families[fam].RouteTargets {
			if !rt.imports() || !slices.Contains(rts, rt.RT) {
				continue
			}
			if id, ok := m.vrf.IDForName(b.VRFName); ok {
				targets = append(targets, ImportTarget{Name: b.VRFName, ID: id})
			}
			break
		}
	}
	slices.SortFunc(targets, func(a, b ImportTarget) int { return strings.Compare(a.Name, b.Name) })
	return targets, false
}

// walkEVPNL3Key is the EVPN L3 part of ImportFilterKey, counted over every
// binding: default-allow while no binding of a VRF that routes declares
// FamilyEVPN (these tests make no IRB facet, so no VRF takes host routes by
// vpnv4 / vpnv6 RTs).
func walkEVPNL3Key(m *Manager, fam bgp.Family) string {
	if fam != bgp.FamilyEVPN {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, b := range m.bindings {
		if len(b.Families[bgp.FamilyEVPN].RouteTargets) > 0 && !m.vrf.IsBridgeOnly(b.VRFName) {
			return ""
		}
	}
	return ImportFilterEVPNL3DefaultAllow
}

func walkImportFilterKey(m *Manager, fam bgp.Family) string {
	if fam != bgp.FamilyEVPN && walkEmptyForFamily(m, fam) {
		return ImportFilterDefaultAllow
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var pairs []string
	for _, b := range m.bindings {
		name := b.VRFName
		if fam == bgp.FamilyEVPN && m.vrf.IsBridgeOnly(name) {
			name += ImportFilterBridgeOnly
		}
		for _, rt := range b.Families[fam].RouteTargets {
			if rt.imports() {
				pairs = append(pairs, name+"="+rt.RT)
			}
		}
	}
	slices.Sort(pairs)
	return "import:" + strings.Join(slices.Compact(pairs), ",") + walkEVPNL3Key(m, fam)
}

func walkBindingByRD(m *Manager, rd string) (Binding, bool) {
	if rd == "" {
		return Binding{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var found Binding
	n := 0
	for _, b := range m.bindings {
		if b.RD == rd {
			found, n = b, n+1
		}
	}
	if n != 1 {
		return Binding{}, false
	}
	return m.StampSaved(found), true
}

var (
	indexTestFamilies = []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyEVPN, bgp.FamilyMUPIPv4}
	// 1.4464:100 is another spelling of 70000:100.
	indexTestRTs        = []string{"65000:1", "65000:2", "65000:3", "70000:100", "1.4464:100", "10.0.0.1:7"}
	indexTestRDs        = []string{"", "", "65000:10", "65000:11", "1.4464:12", "70000:12"}
	indexTestDirections = []Direction{DirectionImport, DirectionExport, DirectionBoth}
)

func indexTestName(r *rand.Rand) string { return fmt.Sprintf("vrf-%d", r.Intn(8)) }

func randomRTs(r *rand.Rand, n int) []string {
	out := make([]string, r.Intn(n+1))
	for i := range out {
		out[i] = indexTestRTs[r.Intn(len(indexTestRTs))]
	}
	return out
}

// randomBinding returns a binding of name with random families, route
// targets (duplicates and two spellings of one included) and RD, or only the
// legacy lists.
func randomBinding(r *rand.Rand, name string) Binding {
	b := Binding{VRFName: name, RD: indexTestRDs[r.Intn(len(indexTestRDs))]}
	if r.Intn(5) == 0 {
		b.ImportRTs, b.ExportRTs = randomRTs(r, 3), randomRTs(r, 2)
		return b
	}
	b.Families = map[bgp.Family]FamilyPolicy{}
	for _, fam := range indexTestFamilies {
		if r.Intn(2) == 0 {
			continue
		}
		var fp FamilyPolicy
		for _, rt := range randomRTs(r, 3) {
			fp.RouteTargets = append(fp.RouteTargets, RouteTarget{RT: rt, Direction: indexTestDirections[r.Intn(3)]})
		}
		b.Families[fam] = fp
	}
	return b
}

// rebuiltIndex indexes m's bindings from scratch.
func rebuiltIndex(m *Manager) bindingIndex {
	x := newBindingIndex()
	for _, b := range m.bindings {
		x.add(b)
	}
	return x
}

// sameIndex compares two indexes ignoring the order of each binding's keys.
func sameIndex(a, b bindingIndex) bool {
	norm := func(x bindingIndex) bindingIndex {
		keys := make(map[string]indexKeys, len(x.keys))
		for name, k := range x.keys {
			k.imports = slices.Clone(k.imports)
			slices.SortFunc(k.imports, func(p, q familyRT) int {
				return strings.Compare(string(p.fam)+" "+p.rt, string(q.fam)+" "+q.rt)
			})
			k.declared = slices.Clone(k.declared)
			slices.Sort(k.declared)
			keys[name] = k
		}
		x.keys = keys
		return x
	}
	return reflect.DeepEqual(norm(a), norm(b))
}

// checkIndexAgainstWalk compares every indexed lookup with the walk over all
// bindings, for queries drawn from r, and the index with one rebuilt from the
// bindings.
func checkIndexAgainstWalk(t *testing.T, m *Manager, r *rand.Rand, step string) {
	t.Helper()
	m.mu.RLock()
	same := sameIndex(m.index, rebuiltIndex(m))
	m.mu.RUnlock()
	if !same {
		t.Fatalf("%s: index %+v differs from one rebuilt from the bindings %+v", step, m.index, rebuiltIndex(m))
	}
	for _, fam := range append(indexTestFamilies, bgp.FamilyMUPIPv6) {
		if got, want := m.EmptyForFamily(fam), walkEmptyForFamily(m, fam); got != want {
			t.Fatalf("%s: EmptyForFamily(%s) = %v, walk %v", step, fam, got, want)
		}
		if got, want := m.ImportFilterKey(fam), walkImportFilterKey(m, fam); got != want {
			t.Fatalf("%s: ImportFilterKey(%s) = %q, walk %q", step, fam, got, want)
		}
		for range 4 {
			rts := randomRTs(r, 3)
			for i := range rts {
				// Received routes carry the canonical form.
				rts[i] = strings.Replace(rts[i], "1.4464:", "70000:", 1)
			}
			name, bd, ok := m.MatchImportForFamily(rts, fam)
			wname, wbd, wok := walkMatchImportForFamily(m, rts, fam)
			if name != wname || bd != wbd || ok != wok {
				t.Fatalf("%s: MatchImportForFamily(%v, %s) = (%q, %d, %v), walk (%q, %d, %v)", step, rts, fam, name, bd, ok, wname, wbd, wok)
			}
			targets, allow := m.ImportTargetsForFamily(rts, fam)
			wtargets, wallow := walkImportTargetsForFamily(m, rts, fam)
			if !reflect.DeepEqual(targets, wtargets) || allow != wallow {
				t.Fatalf("%s: ImportTargetsForFamily(%v, %s) = (%v, %v), walk (%v, %v)", step, rts, fam, targets, allow, wtargets, wallow)
			}
		}
	}
	for _, rd := range append(indexTestRDs, "65000:99") {
		rd = strings.Replace(rd, "1.4464:", "70000:", 1)
		b, ok := m.BindingByRD(rd)
		wb, wok := walkBindingByRD(m, rd)
		if ok != wok || !reflect.DeepEqual(b, wb) {
			t.Fatalf("%s: BindingByRD(%q) = (%+v, %v), walk (%+v, %v)", step, rd, b, ok, wb, wok)
		}
	}
}

// randomIndexEdit applies one random edit to m and its VRFs and describes it.
func randomIndexEdit(t *testing.T, m *Manager, r *rand.Rand) string {
	t.Helper()
	name := indexTestName(r)
	switch op := r.Intn(10); {
	case op < 5:
		b := randomBinding(r, name)
		if err := m.Bind(b); err != nil {
			t.Fatalf("Bind %+v: %v", b, err)
		}
		return fmt.Sprintf("bind %+v", b)
	case op < 7:
		err := m.Unbind(name)
		return fmt.Sprintf("unbind %s (%v)", name, err)
	case op == 7:
		// Restore refuses a VRF already bound; the refusal must leave the
		// index alone as well.
		b := randomBinding(r, name).Normalize()
		err := m.Restore([]Binding{b})
		return fmt.Sprintf("restore %+v (%v)", b, err)
	case op == 8:
		// Each name has its own bridge and bd, so SetBridge never conflicts.
		n, err := strconv.Atoi(strings.TrimPrefix(name, "vrf-"))
		if err != nil {
			t.Fatalf("name %q: %v", name, err)
		}
		if _, err := m.VRF().SetBridge(name, vrf.Bridge{Name: "br-" + name, BdID: uint16(100 + n), Ifindex: uint32(1000 + n)}); err != nil {
			t.Fatalf("SetBridge %s: %v", name, err)
		}
		return "set bridge " + name
	default:
		if r.Intn(2) == 0 {
			m.VRF().RemoveBridge(name)
			return "remove bridge " + name
		}
		// A VRF deleted under its binding: the walk skipped it for
		// ImportTargetsForFamily, and so must the index.
		m.VRF().Delete(name)
		return "delete vrf " + name
	}
}

// TestBindingIndexMatchesWalk edits random bindings and VRFs and, after each
// edit, compares every lookup the index serves with the walk over all
// bindings it replaces: the same results in the same order.
func TestBindingIndexMatchesWalk(t *testing.T) {
	for seed := int64(1); seed <= 100; seed++ {
		r := rand.New(rand.NewSource(seed))
		m := NewManager()
		if seed%2 == 0 {
			m.SetImportFilterHook(func([]ImportFilterChange) {})
		}
		var initial []Binding
		for i := range 4 {
			initial = append(initial, randomBinding(r, fmt.Sprintf("vrf-%d", 2*i)).Normalize())
		}
		if err := m.Restore(initial); err != nil {
			t.Fatalf("seed %d: Restore: %v", seed, err)
		}
		checkIndexAgainstWalk(t, m, r, fmt.Sprintf("seed %d restore", seed))
		for step := range 60 {
			what := randomIndexEdit(t, m, r)
			checkIndexAgainstWalk(t, m, r, fmt.Sprintf("seed %d step %d (%s)", seed, step, what))
		}
	}
}

// TestBindingIndexIgnoresChangedSlices changes a stored binding's route
// targets in place, which a caller must not do (Binding is read-only once
// handed out), and checks that unbinding still takes out what was indexed,
// so such an edit cannot leave entries behind.
func TestBindingIndexIgnoresChangedSlices(t *testing.T) {
	m := NewManager()
	if err := m.Bind(Binding{VRFName: "vrf-a", RD: "65000:1", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: "65000:1", Direction: DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	got, _ := m.Get("vrf-a")
	got.Families[bgp.FamilyVPNv4].RouteTargets[0].RT = "65000:2"
	if err := m.Unbind("vrf-a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	if _, _, ok := m.MatchImportForFamily([]string{"65000:1"}, bgp.FamilyVPNv4); ok {
		t.Error("an unbound VRF still matches the route target it was bound with")
	}
	if !m.EmptyForFamily(bgp.FamilyVPNv4) {
		t.Error("EmptyForFamily(vpnv4) = false with no binding")
	}
	if n := len(m.index.imports) + len(m.index.declared) + len(m.index.byRD) + len(m.index.keys); n != 0 {
		t.Errorf("index holds %d entries with no binding: %+v", n, m.index)
	}
}

// TestBindingIndexConcurrentLookups binds and unbinds a second importer of a
// route target while other goroutines look the route target up: every
// lookup sees one whole state, with or without the second importer.
func TestBindingIndexConcurrentLookups(t *testing.T) {
	m := NewManager()
	m.SetImportFilterHook(func([]ImportFilterChange) {})
	vpn := func(name, rd string) Binding {
		return Binding{VRFName: name, RD: rd, Families: map[bgp.Family]FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: "65000:1", Direction: DirectionImport}}},
		}}
	}
	if err := m.Bind(vpn("vrf-b", "65000:2")); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			var err error
			if i%2 == 0 {
				err = m.Bind(vpn("vrf-a", "65000:2"))
			} else {
				err = m.Unbind("vrf-a")
			}
			if err != nil {
				t.Errorf("edit %d: %v", i, err)
				return
			}
		}
	}()
	rts := []string{"65000:1"}
	for range 20000 {
		targets, allow := m.ImportTargetsForFamily(rts, bgp.FamilyVPNv4)
		names := make([]string, len(targets))
		for i, tg := range targets {
			names[i] = tg.Name
		}
		if allow || (len(names) != 1 && !slices.Equal(names, []string{"vrf-a", "vrf-b"})) || names[len(names)-1] != "vrf-b" {
			t.Fatalf("ImportTargetsForFamily = (%v, %v), want vrf-b with or without vrf-a", names, allow)
		}
		if name, _, ok := m.MatchImportForFamily(rts, bgp.FamilyVPNv4); !ok || (name != "vrf-a" && name != "vrf-b") {
			t.Fatalf("MatchImportForFamily = (%q, %v), want vrf-a or vrf-b", name, ok)
		}
		// vrf-b alone holds the RD, or vrf-a and vrf-b both do.
		if b, ok := m.BindingByRD("65000:2"); ok && b.VRFName != "vrf-b" {
			t.Fatalf("BindingByRD = %q, want vrf-b or no unique binding", b.VRFName)
		}
		if m.EmptyForFamily(bgp.FamilyVPNv4) {
			t.Fatal("EmptyForFamily(vpnv4) = true with vrf-b bound")
		}
	}
	close(stop)
	<-done
}

// TestBindingIndexConcurrentDefaultAllow binds and unbinds the only binding
// of a family while other goroutines look a route up under it: a lookup sees
// either default-allow or the binding, never neither.
func TestBindingIndexConcurrentDefaultAllow(t *testing.T) {
	m := NewManager()
	m.SetImportFilterHook(func([]ImportFilterChange) {})
	a := Binding{VRFName: "vrf-a", Families: map[bgp.Family]FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []RouteTarget{{RT: "65000:1", Direction: DirectionImport}}},
	}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			var err error
			if i%2 == 0 {
				err = m.Bind(a)
			} else {
				err = m.Unbind("vrf-a")
			}
			if err != nil {
				t.Errorf("edit %d: %v", i, err)
				return
			}
		}
	}()
	rts := []string{"65000:1"}
	for range 20000 {
		targets, allow := m.ImportTargetsForFamily(rts, bgp.FamilyVPNv4)
		if allow != (len(targets) == 0) || (len(targets) == 1 && targets[0].Name != "vrf-a") || len(targets) > 1 {
			t.Fatalf("ImportTargetsForFamily = (%v, %v), want (nil, true) or ([vrf-a], false)", targets, allow)
		}
		if name, _, ok := m.MatchImportForFamily(rts, bgp.FamilyVPNv4); ok != (name == "vrf-a") {
			t.Fatalf("MatchImportForFamily = (%q, %v), want vrf-a or nothing", name, ok)
		}
	}
	close(stop)
	<-done
}
