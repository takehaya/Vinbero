package cplane

import (
	"fmt"
	"sort"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// A group is a set of outputs one plugin declares under a key it chooses.
// The host keeps every group a plugin has applied, so a declaration that
// replaces some of them is applied as the difference to what those groups
// held, and the rest are not looked at.
//
// Every output belongs to exactly one group of its plugin. That is checked
// on the state a declaration leaves, so one declaration may move an output
// from one group to another; a group claiming an output another group
// keeps is refused before anything is written.
//
// The composition's headends are the group keyed "". A GROUPS declaration
// names the other groups, each with the input context its outputs are
// checked against and the sources (paths) it was built from.

// headendOutput is a headend entry as a group output.
type headendOutput struct {
	af AddressFamily
	id headend.ID
}

type outputGroup struct {
	context  string
	sources  []uint64
	headends map[headendOutput]bpf.HeadendEntry
	// gen is the source tracker's condemnation number read before the
	// group's sources were checked (sources.go).
	gen uint64
	keptGroup
}

// keptGroup is, for a group the host holds since a registration replaced the
// instance that declared it (outputs_kept.go), the kind of declaration whose
// first complete one ends it, and when that registration was. It is zero for
// every other group; a held one without it was left by an earlier run of the
// daemon and waits for the restart's decision (groups_restored.go).
type keptGroup struct {
	endedBy v1.PluginApplyKind
	since   time.Time
}

// groupStore is one plugin's applied groups. It is read and changed only
// under the plugin's applyMu.
type groupStore struct {
	groups   map[string]*outputGroup
	byOutput map[headendOutput]string
	// A pending composition can release these keys. A keyed path edit
	// checks that reservation without listing unrelated live groups.
	keptKeys map[string]bool
	// stamp is the headend reconciler's stamp after the store's last
	// successful apply. While the reconciler's records still carry it, a
	// declaration is applied as the store's difference; zero applies the
	// next declaration in full.
	stamp headend.Stamp
	// unsure is set when an apply failed after it began to change the
	// maps (headend.ChangedMaps): what they hold is known only by
	// reading them, until the next apply that succeeds, which is a full
	// one. While it is set, the store's groups are not applied in full on
	// their own (applyApartLocked).
	unsure bool
	// settleAfter and settleErr are when the full apply that removes what
	// a failed apply left may be tried again after it failed, and why it
	// failed (settleUnsureLocked).
	settleAfter time.Time
	settleErr   error
	// Only a retry of the same composition would write its partial
	// outputs again. A newer commit supersedes it even if refused.
	unsureCompositionSeq uint64
	// unchecked holds removals whose owner lookup failed after a
	// partial write. Resolve them before using the record again.
	unchecked map[AddressFamily][]headend.ID
	// sources is the plugin's source tracker, which indexes the groups by
	// the sources they name; nil for a plugin without an input policy. It
	// is set when the plugin is built and never changes.
	sources *sourceTracker
	// condemned is the groups to remove because a source they name is not
	// live, each with the condemnation's number: a group applied with a
	// stamp at least that is a replacement and stays.
	condemned map[string]uint64
	// left is the outputs an earlier run of the daemon left, whichever
	// group holds them now, while an input loss gives them back to restored
	// groups (giveBackLeft, groups_restored.go).
	left map[headendOutput]struct{}
}

// groupReplace is one group's outputs after a declaration. A group with no
// outputs is deleted.
type groupReplace struct {
	key     string
	context string
	sources []uint64
	v4, v6  []HeadendDesired
	gen     uint64
	// keep is outputs the group holds now and keeps as they are, though
	// v4 and v6 do not name them: the entries a refused group of the same
	// declaration claims from it (shrinkRemovalsLocked).
	keep map[headendOutput]bool
	// shrinks marks a group that only gives up outputs (a removal that
	// keeps some), nothing else of it changing: its sources and stamp
	// stay, and so do the tracker's index and the group's condemnations.
	shrinks bool
}

// groupTxn is a declaration checked against the store and not yet applied.
type groupTxn struct {
	store *groupStore
	// next is each replaced group's new state, nil when it is deleted.
	next map[string]*outputGroup
	// claimed is every output a replaced group names, by group.
	claimed map[headendOutput]string
	changes []headend.Change
	// shrinks is the replaced groups that only give up outputs.
	shrinks map[string]bool
}

// begin checks a declaration replacing the given groups and works out the
// headend changes it makes. The store is unchanged until commit.
func (s *groupStore) begin(replaces []groupReplace) (*groupTxn, error) {
	t := &groupTxn{store: s, next: make(map[string]*outputGroup, len(replaces)), claimed: map[headendOutput]string{}}
	for _, g := range replaces {
		if _, dup := t.next[g.key]; dup {
			return nil, fmt.Errorf("group %q declared twice", g.key)
		}
		t.next[g.key] = nil
	}
	for _, g := range replaces {
		next, err := t.build(g)
		if err != nil {
			return nil, err
		}
		t.next[g.key] = next
		if g.shrinks && next != nil {
			if t.shrinks == nil {
				t.shrinks = map[string]bool{}
			}
			t.shrinks[g.key] = true
		}
	}
	t.changes = t.diff()
	return t, nil
}

// build is one replaced group's new state. An output it names must not be
// named by another replaced group, nor held by a group the declaration
// keeps.
func (t *groupTxn) build(g groupReplace) (*outputGroup, error) {
	out := &outputGroup{context: g.context, sources: g.sources, gen: g.gen, headends: make(map[headendOutput]bpf.HeadendEntry, len(g.v4)+len(g.v6))}
	for _, af := range []AddressFamily{AFv4, AFv6} {
		set := g.v4
		if af == AFv6 {
			set = g.v6
		}
		for _, d := range set {
			if err := t.add(out, g.key, af, d); err != nil {
				return nil, err
			}
		}
	}
	if err := t.keep(out, g); err != nil {
		return nil, err
	}
	if len(out.headends) == 0 {
		return nil, nil
	}
	return out, nil
}

func (t *groupTxn) add(out *outputGroup, key string, af AddressFamily, d HeadendDesired) error {
	if d.Entry == nil {
		return fmt.Errorf("apply %s set: nil entry for %q", af, d.TriggerPrefix)
	}
	id, err := headend.Key(af, d)
	if err != nil {
		return err
	}
	o := headendOutput{af: af, id: id}
	if _, dup := out.headends[o]; dup {
		return fmt.Errorf("apply %s set: %q declared twice", af, id)
	}
	if other, ok := t.claimed[o]; ok {
		return fmt.Errorf("headend %s %s declared by groups %q and %q", af, id, other, key)
	}
	if holder, ok := t.store.byOutput[o]; ok && holder != key {
		_, replaced := t.next[holder]
		switch {
		case !replaced && isRestoredKey(holder):
			// A declared group takes over a restored output: the
			// restored group goes in the same transaction, and the
			// entry is written only if it differs.
			t.next[holder] = nil
		case !replaced:
			return fmt.Errorf("headend %s %s is held by group %q", af, id, holder)
		}
	}
	t.claimed[o] = key
	out.headends[o] = *d.Entry
	return nil
}

// keep adds the outputs g keeps as they are and does not name, at the
// value the store holds. Each must be g's now.
func (t *groupTxn) keep(out *outputGroup, g groupReplace) error {
	held := t.store.groups[g.key]
	for o := range g.keep {
		if _, named := out.headends[o]; named {
			continue
		}
		var e bpf.HeadendEntry
		ok := held != nil && t.store.byOutput[o] == g.key
		if ok {
			e, ok = held.headends[o]
		}
		if !ok {
			return fmt.Errorf("headend %s %s to keep is not held by group %q", o.af, o.id, g.key)
		}
		if other, claimed := t.claimed[o]; claimed {
			return fmt.Errorf("headend %s %s declared by groups %q and %q", o.af, o.id, other, g.key)
		}
		t.claimed[o] = g.key
		out.headends[o] = e
	}
	return nil
}

// diff lists the outputs the replaced groups held and no group names any
// more, and the outputs whose value is new.
func (t *groupTxn) diff() []headend.Change {
	var out []headend.Change
	for key, next := range t.next {
		if old := t.store.groups[key]; old != nil {
			for o := range old.headends {
				if _, kept := t.claimed[o]; !kept {
					out = append(out, headend.Change{Family: o.af, Desired: o.desired(nil), Remove: true})
				}
			}
		}
		if next == nil {
			continue
		}
		for o, e := range next.headends {
			if prev, ok := t.store.value(o); ok && prev == e {
				continue
			}
			out = append(out, headend.Change{Family: o.af, Desired: o.desired(&e)})
		}
	}
	return out
}

// full is every output of every group after the declaration, by family.
func (t *groupTxn) full() (v4, v6 []HeadendDesired) {
	add := func(g *outputGroup) {
		for o, e := range g.headends {
			if o.af == AFv6 {
				v6 = append(v6, o.desired(&e))
			} else {
				v4 = append(v4, o.desired(&e))
			}
		}
	}
	for key, g := range t.store.groups {
		if _, replaced := t.next[key]; !replaced {
			add(g)
		}
	}
	for _, g := range t.next {
		if g != nil {
			add(g)
		}
	}
	return v4, v6
}

// forgetLeft makes the outputs the declaration removes no longer ones an
// earlier run left: declared again, they are this run's. After a partial
// apply only confirmed removals lose that protection (dropGone).
func (t *groupTxn) forgetLeft() {
	for key := range t.next {
		old := t.store.groups[key]
		if old == nil {
			continue
		}
		for o := range old.headends {
			if _, kept := t.claimed[o]; !kept {
				delete(t.store.left, o)
			}
		}
	}
}

// commit installs the declaration after its apply succeeded, with the
// reconciler's stamp that apply returned.
func (t *groupTxn) commit(stamp headend.Stamp) {
	t.forgetLeft()
	s := t.store
	if s.groups == nil {
		s.groups = map[string]*outputGroup{}
		s.byOutput = map[headendOutput]string{}
	}
	for key := range t.next {
		if old := s.groups[key]; old != nil {
			for o := range old.headends {
				if s.byOutput[o] == key {
					delete(s.byOutput, o)
				}
			}
			if !t.shrinks[key] {
				s.sources.name(key, old, false)
			}
		}
	}
	for key, next := range t.next {
		if t.shrinks[key] {
			s.groups[key] = next
			for o := range next.headends {
				s.byOutput[o] = key
			}
			continue
		}
		s.install(key, next)
	}
	s.stamp = stamp
}

// removing is what the declaration removes: the outputs the replaced
// groups hold and no group of the declaration names, by family.
func (t *groupTxn) removing() map[AddressFamily][]headend.ID {
	out := map[AddressFamily][]headend.ID{}
	for key := range t.next {
		if old := t.store.groups[key]; old != nil {
			for o := range old.headends {
				if _, named := t.claimed[o]; !named {
					out[o.af] = append(out[o.af], o.id)
				}
			}
		}
	}
	return out
}

// dropGone takes out of the store's record the outputs the declaration
// removed and the maps no longer hold under the owner (gone), after its
// apply failed once it had begun to change the maps. A record of them
// would make a full apply of the store write them back, and be refused
// once another owner takes the key. What the owner still holds stays
// recorded, so a full apply does not have to remove it before anything
// else, and its removal is retried. An entry whose delete failed after
// its value went and before its owner record did counts as held, and a
// full apply writes it back until that removal succeeds. What the declaration names
// stays as recorded: the failed apply wrote or kept it, and the retry of
// the declaration writes it. A group left with no outputs goes.
func (s *groupStore) dropGone(gone map[headendOutput]bool) {
	keys := make(map[string]bool)
	for o := range gone {
		delete(s.left, o)
		if key, ok := s.byOutput[o]; ok {
			keys[key] = true
		}
	}
	for key := range keys {
		old := s.groups[key]
		if old == nil {
			continue
		}
		kept := &outputGroup{context: old.context, sources: old.sources, gen: old.gen, headends: make(map[headendOutput]bpf.HeadendEntry, len(old.headends))}
		for o, e := range old.headends {
			if !gone[o] {
				kept.headends[o] = e
				continue
			}
			if s.byOutput[o] == key {
				delete(s.byOutput, o)
			}
		}
		switch {
		case len(kept.headends) == len(old.headends):
		case len(kept.headends) == 0:
			s.sources.name(key, old, false)
			delete(s.groups, key)
			delete(s.keptKeys, key)
			delete(s.condemned, key)
		default:
			// Same sources and stamp: the tracker's index and the
			// group's condemnations stay as they are.
			s.groups[key] = kept
		}
	}
}

// install puts one replaced group in place. A replacement stamped after
// the group's condemnation ends it.
func (s *groupStore) install(key string, next *outputGroup) {
	if next == nil {
		delete(s.groups, key)
		delete(s.keptKeys, key)
		delete(s.condemned, key)
		return
	}
	s.groups[key] = next
	if next.endedBy != 0 {
		if s.keptKeys == nil {
			s.keptKeys = map[string]bool{}
		}
		s.keptKeys[key] = true
	} else {
		delete(s.keptKeys, key)
	}
	for o := range next.headends {
		s.byOutput[o] = key
	}
	s.sources.name(key, next, true)
	if gen, ok := s.condemned[key]; ok && next.gen >= gen {
		delete(s.condemned, key)
	}
}

// condemn marks a group for removal unless it was applied after the
// condemnation gen.
func (s *groupStore) condemn(key string, gen uint64) {
	g := s.groups[key]
	if g == nil || g.gen >= gen {
		return
	}
	if s.condemned == nil {
		s.condemned = map[string]uint64{}
	}
	s.condemned[key] = max(s.condemned[key], gen)
}

// reset forgets every group, after the plugin's outputs were removed
// outside the store. The next declaration is applied in full.
func (s *groupStore) reset() {
	s.keptKeys = nil
	s.groups, s.byOutput, s.stamp, s.condemned, s.left = nil, nil, 0, nil, nil
	s.settleAfter, s.settleErr, s.unsureCompositionSeq, s.unchecked = time.Time{}, nil, 0, nil
	s.sources.groupsReset()
}

// sparedByCleanup is the keys of the groups a cleanup that is not strict
// keeps: those naming a source, those held under KEEP and, with restored,
// those left by a previous run.
func (s *groupStore) sparedByCleanup(restored bool) map[string]bool {
	keys := map[string]bool{}
	for key, g := range s.groups {
		spared := key != "" && len(g.sources) > 0
		if isRestoredKey(key) {
			spared = restored && g.endedBy == 0 || s.sources.keepsOnLoss() && g.endedBy != 0
		}
		if spared {
			keys[key] = true
		}
	}
	return keys
}

// limitRecheck keeps only the probes needed before applying keep.
func (s *groupStore) limitRecheck(keep map[string]bool) {
	for af, ids := range s.unchecked {
		need := ids[:0]
		for _, id := range ids {
			if key, ok := s.byOutput[headendOutput{af: af, id: id}]; ok && keep[key] {
				need = append(need, id)
			}
		}
		if len(need) == 0 {
			delete(s.unchecked, af)
		} else {
			s.unchecked[af] = need
		}
	}
}

// keepOnly forgets every group but keep's, after the plugin's other
// outputs were removed outside the store, or are owed removal. The kept
// groups keep their condemnations; the next declaration is applied in full.
func (s *groupStore) keepOnly(keep map[string]bool) {
	for key, g := range s.groups {
		if keep[key] {
			continue
		}
		for o := range g.headends {
			if s.byOutput[o] == key {
				delete(s.byOutput, o)
			}
		}
		s.sources.name(key, g, false)
		delete(s.groups, key)
		delete(s.keptKeys, key)
		delete(s.condemned, key)
	}
	s.stamp = 0
	s.settleAfter, s.settleErr, s.unsureCompositionSeq = time.Time{}, nil, 0
}

// Only the composition has an empty key.
func (s *groupStore) hasKeyed() bool {
	_, composition := s.groups[""]
	return len(s.groups) > 1 || len(s.groups) == 1 && !composition
}

// hasDeclaredGroup excludes the composition and the host's own holds.
func (s *groupStore) hasDeclaredGroup() bool {
	for key := range s.groups {
		if key != "" && !isRestoredKey(key) {
			return true
		}
	}
	return false
}

// keyed is the keys of the groups a GROUPS declaration made, sorted.
func (s *groupStore) keyed() []string {
	keys := make([]string, 0, len(s.groups))
	for key := range s.groups {
		if key != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}

// value is the entry the store holds for an output.
func (s *groupStore) value(o headendOutput) (bpf.HeadendEntry, bool) {
	holder, ok := s.byOutput[o]
	if !ok {
		return bpf.HeadendEntry{}, false
	}
	e, ok := s.groups[holder].headends[o]
	return e, ok
}

func (o headendOutput) desired(e *bpf.HeadendEntry) HeadendDesired {
	return HeadendDesired{VRF: o.id.VRF, TriggerPrefix: o.id.Prefix, Entry: e}
}
