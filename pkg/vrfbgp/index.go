package vrfbgp

import (
	"github.com/takehaya/vinbero/pkg/bgp"
)

// bindingIndex keys the bindings by what a received route is looked up by,
// so the lookup costs the route's own route targets and the bindings that
// match them rather than a walk over every binding. Manager keeps it in step
// with its bindings map under mu: every write to that map goes through
// putLocked or deleteLocked. Empty inner sets are removed, so the index holds
// nothing for a route target or RD no binding names.
type bindingIndex struct {
	// imports maps a family and a route target to the VRF names whose
	// binding imports that route target under that family.
	imports map[bgp.Family]map[string]map[string]struct{}
	// declared counts, per family, the bindings that declare it with at
	// least one route target of any direction (emptyForFamilyLocked).
	declared map[bgp.Family]int
	// byRD maps a non-empty RD to the VRF names whose binding has it.
	byRD map[string]map[string]struct{}
	// keys holds, per VRF name, what add indexed it under, so remove undoes
	// exactly that even if the stored binding's slices were changed since.
	keys map[string]indexKeys
}

// indexKeys is what one binding is indexed under.
type indexKeys struct {
	imports  []familyRT
	declared []bgp.Family
	rd       string
}

type familyRT struct {
	fam bgp.Family
	rt  string
}

func newBindingIndex() bindingIndex {
	return bindingIndex{
		imports:  make(map[bgp.Family]map[string]map[string]struct{}),
		declared: make(map[bgp.Family]int),
		byRD:     make(map[string]map[string]struct{}),
		keys:     make(map[string]indexKeys),
	}
}

// indexKeysOf returns what b is indexed under. A family this run does not
// have (PendingFamilyReason) is not indexed, and a binding that waits for
// its families (FamiliesPending) is not indexed under its RD either: such a
// binding imports nothing until a start has a family of it.
func indexKeysOf(b Binding) indexKeys {
	k := indexKeys{rd: b.RD}
	if b.FamiliesPending() {
		return indexKeys{}
	}
	for fam, fp := range b.Families {
		if ValidateFamily(string(fam)) != nil {
			continue
		}
		if len(fp.RouteTargets) > 0 {
			k.declared = append(k.declared, fam)
		}
		for _, rt := range fp.RouteTargets {
			if rt.imports() {
				k.imports = append(k.imports, familyRT{fam: fam, rt: rt.RT})
			}
		}
	}
	return k
}

// add indexes b under b.VRFName, which must not be indexed.
func (x *bindingIndex) add(b Binding) {
	k := indexKeysOf(b)
	x.keys[b.VRFName] = k
	for _, fam := range k.declared {
		x.declared[fam]++
	}
	for _, e := range k.imports {
		rts := x.imports[e.fam]
		if rts == nil {
			rts = make(map[string]map[string]struct{})
			x.imports[e.fam] = rts
		}
		addName(rts, e.rt, b.VRFName)
	}
	if k.rd != "" {
		addName(x.byRD, k.rd, b.VRFName)
	}
}

// remove undoes the add of name's binding, if it was added.
func (x *bindingIndex) remove(name string) {
	k, ok := x.keys[name]
	if !ok {
		return
	}
	delete(x.keys, name)
	for _, fam := range k.declared {
		if x.declared[fam]--; x.declared[fam] == 0 {
			delete(x.declared, fam)
		}
	}
	for _, e := range k.imports {
		rts := x.imports[e.fam]
		removeName(rts, e.rt, name)
		if len(rts) == 0 {
			delete(x.imports, e.fam)
		}
	}
	if k.rd != "" {
		removeName(x.byRD, k.rd, name)
	}
}

func addName(sets map[string]map[string]struct{}, key, name string) {
	set := sets[key]
	if set == nil {
		set = make(map[string]struct{}, 1)
		sets[key] = set
	}
	set[name] = struct{}{}
}

func removeName(sets map[string]map[string]struct{}, key, name string) {
	set := sets[key]
	delete(set, name)
	if len(set) == 0 {
		delete(sets, key)
	}
}

// importersLocked calls fn with the name of each binding that imports one of
// rts under fam, once per route target that matches (a binding importing two
// of rts comes twice), in no particular order. The caller holds m.mu.
func (m *Manager) importersLocked(rts []string, fam bgp.Family, fn func(name string)) {
	byRT := m.index.imports[fam]
	if byRT == nil {
		return
	}
	for _, rt := range rts {
		for name := range byRT[rt] {
			fn(name)
		}
	}
}

// putLocked stores b as the binding of b.VRFName, replacing any earlier one.
// The caller holds m.mu for writing.
func (m *Manager) putLocked(b Binding) {
	m.index.remove(b.VRFName)
	m.bindings[b.VRFName] = b
	m.index.add(b)
}

// deleteLocked removes the binding of name, if any. The caller holds m.mu
// for writing.
func (m *Manager) deleteLocked(name string) {
	m.index.remove(name)
	delete(m.bindings, name)
}
