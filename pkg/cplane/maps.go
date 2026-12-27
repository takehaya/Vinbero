package cplane

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const mapKind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_MAP

type PluginMap interface {
	Shape() bpf.PluginMapShape
	Snapshot() (map[string]string, error)
	Write(put map[string]string, remove []string) error
}

// MapOrder is the only part of a declaration the kernel maps cannot
// recover. The quota distinguishes a reduced limit from overlapping
// declarations during a restart.
type MapOrder struct {
	Names []string
	Quota int
}

// MapRegistry holds the FD until ReleaseMap. BindMap reports whether
// this attempt acquired the binding (only those need rolling back).
type MapRegistry interface {
	BindMap(owner, id string) (PluginMap, bool, error)
	ReleaseMap(owner, id string) error
	OwnerMaps(owner string) []string
	MapOwners() map[string][]string
	LoadMapOrder(string) (MapOrder, error)
	SaveMapOrder(string, MapOrder) error
}

var mapID = regexp.MustCompile(`^(headend_v4|headend_v6|endpoint):([1-9][0-9]*)/[a-zA-Z_][a-zA-Z_0-9]{0,63}$`)

func (s Scope) allowsSlot(kind string, n uint32) bool {
	slots := map[string][]uint32{bpf.MapTypeHeadendV4: s.HeadendV4Slots, bpf.MapTypeHeadendV6: s.HeadendV6Slots, bpf.MapTypeEndpoint: s.EndpointSlots}
	return slices.Contains(slots[kind], n)
}

func (s Scope) validateMaps() error {
	ids := slices.Clip(s.Maps)
	for _, t := range s.Observe {
		if id, ok := strings.CutPrefix(t, "map:"); ok {
			ids = append(ids, id)
		}
	}
	for i, id := range ids {
		fields := mapID.FindStringSubmatch(id)
		if fields == nil {
			return fmt.Errorf("invalid map %q", id)
		}
		n, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || bpf.ValidatePluginSlot(fields[1], uint32(n)) != nil || (i < len(s.Maps) && !s.allowsSlot(fields[1], uint32(n))) {
			return fmt.Errorf("map %q outside slot scope", id)
		}
	}
	return nil
}

type rows = map[string]string
type mapDeclaration struct {
	order    []string
	sets     map[string]rows
	complete map[string]bool
}

func decodeMaps(items []*v1.PluginMapEntry, scope *Scope, handles map[string]PluginMap) (mapDeclaration, error) {
	d := mapDeclaration{sets: map[string]rows{}, complete: map[string]bool{}}
	for _, e := range items {
		id := e.GetMap()
		set, seen := d.sets[id]
		if !seen {
			if !mapID.MatchString(id) || scope != nil && !slices.Contains(scope.Maps, id) {
				return d, fmt.Errorf("map %q outside scope", id)
			}
			d.order = append(d.order, id)
			if len(e.Key) == 0 && len(e.Value) == 0 {
				d.sets[id] = nil
				continue
			}
			set = rows{}
			d.sets[id] = set
		}
		k := string(e.Key)
		if _, duplicate := set[k]; duplicate || set == nil || len(k) == 0 || len(e.Value) == 0 {
			return d, fmt.Errorf("duplicate or empty entry in map %s", id)
		}
		if handles != nil {
			h := handles[id]
			if h == nil || !h.Shape().ValidEntry(e.Key, e.Value) || len(set) >= int(h.Shape().MaxEntries) {
				return d, fmt.Errorf("map %s: invalid key, value or capacity", id)
			}
		}
		set[k] = string(e.Value)
	}
	return d, nil
}

// Keep the positions of maps omitted by a partial declaration. Restating
// the backend table alone must not move it behind the lookup table.
func (d mapDeclaration) reorder(order []string) {
	i := 0
	for j, id := range order {
		if _, named := d.sets[id]; named {
			order[j] = d.order[i]
			i++
		}
	}
}

// Carry staged sets not mentioned by this commit through publication.
func (d *mapDeclaration) carry(prev mapDeclaration) {
	order := slices.Clone(prev.order)
	for _, id := range d.order {
		if _, seen := prev.sets[id]; !seen {
			order = append(order, id)
		}
	}
	d.reorder(order)
	for _, id := range prev.order {
		if _, ok := d.sets[id]; !ok {
			d.sets[id] = prev.sets[id]
			d.complete[id] = prev.complete[id]
		}
	}
	d.order = order
}

// Reserve the keys of an accepted staged declaration before a live
// commit can overtake its publication. Inherited sets have their own
// deadline and do not count against the successor's declaration.
func (p *PluginOps) chargeMapsLocked(t *applyTxn, s *mapOwner) {
	if p.mapCounts == nil {
		p.mapCounts = map[string]int{}
	}
	for id, set := range t.maps.sets {
		if s == nil || s.tables[id].seq == t.seq {
			p.mapCounts[id] = len(set)
		}
	}
}

func (p *PluginOps) checkMapsLocked(t *applyTxn) error {
	if t.declarationErr != nil {
		return t.declarationErr
	}
	d, err := decodeMaps(t.mapItems, &p.guard.scope, p.mapHandles)
	if err != nil {
		return err
	}
	if w := p.mapReplay; w != nil && p.restoredState.decided && t.policyEpoch > p.mapEpoch && w.completeReplay(t.policyEpoch) {
		for id := range d.sets {
			d.complete[id] = true
		}
	}
	for _, prev := range p.staged {
		if prev.kind == mapKind {
			d.carry(prev.maps)
		}
	}
	n := 0
	for _, set := range d.sets {
		n += len(set)
	}
	for id, count := range p.mapCounts {
		if _, named := d.sets[id]; !named {
			n += count
		}
	}
	if q := p.quotas.MaxMapEntries; q >= 0 && n > q {
		return &pendingLimitError{fmt.Sprintf("map entry quota %d exceeded", q)}
	}
	t.maps, t.mapItems = d, nil
	return nil
}

type mapState struct {
	table                   PluginMap
	declared, current, held rows
	uncertain, clean        bool
	inherited               time.Time
	seq                     uint64
}

// mapOwner belongs to the registration name, protected by applyMu. A
// successful pass shares its immutable result with the declaration.
type mapOwner struct {
	adopted, reducing bool
	saved             MapOrder
	tables            map[string]*mapState
	order             []string
	retry             time.Time
	backoff           time.Duration
	problems          issues
}

func (p *PluginOps) declareMapsLocked(t *applyTxn) error {
	s := p.mapOwner()
	if s == nil {
		return fmt.Errorf("map owner unavailable")
	}
	d := t.maps
	n := 0
	for id, m := range s.tables {
		set, ok := d.sets[id]
		if !ok || t.seq < m.seq {
			if !m.inherited.IsZero() {
				continue
			}
			set = m.declared
		}
		n += len(set)
	}
	if q := p.quotas.MaxMapEntries; q >= 0 && n > q {
		return &pendingLimitError{fmt.Sprintf("map entry quota %d exceeded", q)}
	}
	// Preserve dependency order across one-table replacements and later flushes.
	wait := s.retry.After(time.Now())
	order := slices.Clone(s.order)
	d.reorder(s.order)
	wait = wait && slices.Equal(order, s.order)
	for _, id := range d.order {
		m := s.tables[id]
		if t.seq < m.seq {
			continue
		}
		wait = wait && maps.Equal(m.declared, d.sets[id]) && !(d.complete[id] && len(m.held) > 0)
		m.clean = false
		m.declared, m.inherited, m.seq = d.sets[id], time.Time{}, t.seq
		if d.complete[id] {
			m.held = nil
		}
	}
	p.mu.Lock()
	p.chargeMapsLocked(t, s)
	p.mu.Unlock()
	p.markApplied(t)
	if wait {
		return &policyWaiting{fmt.Errorf("map write pending until %s", s.retry)}
	}
	if err := p.reconcileMapsLocked(s); err != nil {
		return &policyWaiting{err}
	}
	return nil
}

func (m *mapState) target() rows {
	if len(m.held) == 0 {
		return m.declared
	}
	want := maps.Clone(m.held)
	for k, v := range m.declared {
		if _, held := m.held[k]; !held {
			want[k] = v
		}
	}
	return want
}

type mapDiff struct {
	want, put rows
	remove    []string
}

func (m *mapState) diff() (mapDiff, error) {
	if m.uncertain {
		live, err := m.table.Snapshot()
		if err != nil {
			return mapDiff{}, err
		}
		m.current, m.uncertain = live, false
	}
	d := mapDiff{want: m.target()}
	for k, v := range d.want {
		if m.current[k] != v {
			if d.put == nil {
				d.put = rows{}
			}
			d.put[k] = v
		}
	}
	for k := range m.current {
		if _, ok := d.want[k]; !ok {
			d.remove = append(d.remove, k)
		}
	}
	return d, nil
}

// Stop on the first failure. The next pass must read back even a failed
// batch, since the kernel may have applied a prefix of it.
func (s *mapOwner) apply(changes map[string]mapDiff) (string, error) {
	for _, id := range s.order {
		m := s.tables[id]
		if m.clean {
			continue
		}
		d, err := m.diff()
		if err != nil {
			return id, err
		}
		changes[id] = d
		if len(d.put) > 0 {
			m.uncertain = true
			if err = m.table.Write(d.put, nil); err != nil {
				return id, err
			}
		}
	}
	for _, id := range slices.Backward(s.order) {
		m := s.tables[id]
		if m.clean {
			continue
		}
		d := changes[id]
		if len(d.remove) > 0 {
			m.uncertain = true
			if err := m.table.Write(nil, d.remove); err != nil {
				return id, err
			}
		}
		m.current, m.uncertain, m.clean = d.want, false, true
	}
	return "", nil
}

func (p *PluginOps) applyMapsLocked(s *mapOwner, changes map[string]mapDiff) (string, error) {
	q := p.quotas.MaxMapEntries
	if s.reducing {
		// Until the prune succeeds a restart must still recognize the
		// lower quota, even if the dependency order has changed.
		q = s.saved.Quota
	}
	if len(s.order) > 0 && (!slices.Equal(s.saved.Names, s.order) || s.saved.Quota != q) {
		order := MapOrder{Names: slices.Clone(s.order), Quota: q}
		if err := p.mapBook.registry.SaveMapOrder(p.policyName, order); err != nil {
			s.saved.Names = nil // a rename may have preceded a failed directory sync
			return s.order[0], err
		}
		s.saved = order
	}
	return s.apply(changes)
}

// A failed syscall may have written a prefix. Report what still
// differs, including dependent tables the pass never reached.
func (s *mapOwner) pendingIssues(failed string) issues {
	out := issues{}
	for id, m := range s.tables {
		if m.clean {
			continue
		}
		d, err := m.diff()
		if err != nil {
			out["map/"+id] = v1.PluginItemStatus_REASON_APPLY
			continue
		}
		for k := range d.put {
			out[fmt.Sprintf("map/%s/%x", id, k)] = v1.PluginItemStatus_REASON_APPLY
		}
		for _, k := range d.remove {
			out[fmt.Sprintf("map/%s/%x", id, k)] = v1.PluginItemStatus_REASON_APPLY
		}
	}
	if len(out) == 0 {
		out["map/"+failed] = v1.PluginItemStatus_REASON_APPLY
	}
	return out
}

func (p *PluginOps) reconcileMapsLocked(s *mapOwner) error {
	changes := make(map[string]mapDiff, len(s.order))
	id, err := p.applyMapsLocked(s, changes)
	s.problems = nil
	s.retry = time.Time{}
	if err == nil {
		s.reducing = false
		s.backoff = 0
	} else {
		s.problems = s.pendingIssues(id)
		s.backoff = min(time.Minute, max(time.Second, s.backoff*2))
		s.retry = time.Now().Add(s.backoff)
		if p.mapSweeper != nil {
			p.mapSweeper.wake()
		}
		err = fmt.Errorf("map %s pending: %w", id, err)
	}
	p.mu.Lock()
	p.mapPending = err != nil
	if w := p.mapReplay; w != nil && !s.hasHold() {
		if p.headendReplay == nil && p.policyReplay == nil {
			w.trackLive.Store(false)
		}
		p.mapReplay = nil
	}
	p.mu.Unlock()
	if o := p.observations; o != nil {
		o.replace(&o.mapIssues, s.problems)
	}
	return err
}

func (s *mapOwner) hasHold() bool {
	for _, m := range s.tables {
		if len(m.held) > 0 {
			return true
		}
	}
	return false
}

func (p *PluginOps) flushMapsLocked() error {
	s := p.mapOwner()
	if s == nil {
		return nil
	}
	p.mu.Lock()
	p.mapCounts = nil
	p.mu.Unlock()
	for _, m := range s.tables {
		m.clean = false
		m.declared, m.held, m.inherited = nil, nil, time.Time{}
	}
	return p.reconcileMapsLocked(s)
}

// An owner may have pinned a map before its manifest could be saved.
func mapScope(ids []string) Scope {
	s := Scope{Maps: ids}
	for _, id := range ids {
		fields := mapID.FindStringSubmatch(id)
		if fields == nil {
			continue
		}
		slot, _ := strconv.ParseUint(fields[2], 10, 32)
		switch fields[1] {
		case bpf.MapTypeEndpoint:
			s.EndpointSlots = append(s.EndpointSlots, uint32(slot))
		case bpf.MapTypeHeadendV4:
			s.HeadendV4Slots = append(s.HeadendV4Slots, uint32(slot))
		case bpf.MapTypeHeadendV6:
			s.HeadendV6Slots = append(s.HeadendV6Slots, uint32(slot))
		}
	}
	return s
}
