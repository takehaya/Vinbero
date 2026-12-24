// Package resolve relates two typed, context-authorized route collections.
package resolve

import (
	"fmt"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
	"net/netip"
	"slices"
)

type State uint8

const (
	Missing State = iota
	Present
	Invalid
	Ambiguous
)

type Value[T comparable] struct {
	State  State
	Value  T
	Reason string
}

func Known[T comparable](v T) Value[T]            { return Value[T]{State: Present, Value: v} }
func Absent[T comparable](reason string) Value[T] { return Value[T]{State: Missing, Reason: reason} }
func Bad[T comparable](reason string) Value[T]    { return Value[T]{State: Invalid, Reason: reason} }

type Field[T comparable, V comparable] struct {
	Name string
	Get  func(T) Value[V]
}
type LeftRef[T comparable, V comparable] struct{ field Field[T, V] }
type RightRef[T comparable, V comparable] struct{ field Field[T, V] }

func Left[T comparable, V comparable](f Field[T, V]) LeftRef[T, V]   { return LeftRef[T, V]{f} }
func Right[T comparable, V comparable](f Field[T, V]) RightRef[T, V] { return RightRef[T, V]{f} }

type Condition[L comparable, R comparable] struct {
	rightKey func(R) (any, string)
	leftKeys func(L) (probeKeys, string)
	match    func(L, R) (bool, string)
	valid    bool
	// prefixes marks a right index keyed by masked netip.Prefix values.
	prefixes bool
}

// Contains carries a validated address; Equal keeps its generic key.
type probeKeys struct {
	values  []any
	address netip.Addr
}

func read[T comparable, V comparable](f Field[T, V], v T) (V, string) {
	var zero V
	if f.Get == nil || f.Name == "" {
		return zero, "invalid field accessor"
	}
	x := f.Get(v)
	if x.State != Present {
		return zero, fmt.Sprintf("%s: state=%d %s", f.Name, x.State, x.Reason)
	}
	return x.Value, ""
}
func Equal[L comparable, R comparable, V comparable](l LeftRef[L, V], r RightRef[R, V]) Condition[L, R] {
	return Condition[L, R]{
		rightKey: func(v R) (any, string) { x, e := read(r.field, v); return x, e },
		leftKeys: func(v L) (probeKeys, string) {
			x, e := read(l.field, v)
			return probeKeys{values: []any{x}}, e
		},
		match: func(a L, b R) (bool, string) {
			x, e := read(l.field, a)
			if e != "" {
				return false, e
			}
			y, e := read(r.field, b)
			return e == "" && x == y, e
		},
		valid: l.field.Name != "" && r.field.Name != "" && l.field.Get != nil && r.field.Get != nil,
	}
}

// prefixProbe is the scratch of one Contains evaluation. It records the prefix
// lengths the right index holds for each address family, longest first, and the
// index buckets each probed address reaches at those lengths, so a repeated
// address costs no further index lookup. It never caches accessor results,
// matches, or work-budget charges. Each lookup is charged before it is made, and
// the cache holds at most probeCacheBuckets buckets, so its memory depends
// neither on the work bound, which a long call timeout raises, nor on the View.
// An address first met once the cache is full is looked up at every visit. The
// cache is released after every evaluation rather than kept for the next.
type prefixProbe struct {
	present [2][129]bool
	lengths [2][]int
	// starts maps an address to the offset of its buckets in arena; an
	// address has one bucket per length of its family.
	starts map[netip.Addr]int
	arena  [][]int
	// lookups counts index lookups in the last evaluation, for tests.
	lookups int
}

// probeCacheBuckets bounds the buckets one evaluation caches: 2^16 slice
// headers, 1.5 MiB in a 64-bit guest. A variable so that tests can lower it.
var probeCacheBuckets = 1 << 16

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

func (p *prefixProbe) reset() {
	p.present = [2][129]bool{}
	p.lengths, p.starts, p.arena = [2][]int{}, nil, nil
}

// record notes the length of an indexed right prefix.
func (p *prefixProbe) record(key any) {
	if prefix, ok := key.(netip.Prefix); ok {
		p.present[family(prefix.Addr())][prefix.Bits()] = true
	}
}

// seal lists the recorded lengths longest first, the order in which a full
// walk from the address's bit length down to /0 meets them.
func (p *prefixProbe) seal() {
	for f := range p.present {
		for bits := len(p.present[f]) - 1; bits >= 0; bits-- {
			if p.present[f][bits] {
				p.lengths[f] = append(p.lengths[f], bits)
			}
		}
	}
}

// start returns the offset of address's buckets in arena, reserving the end
// of arena for an address not seen before in this evaluation, or -1 when its
// family has no indexed length, so there is nothing to cache, or the cache has
// no room for its buckets.
func (p *prefixProbe) start(address netip.Addr) int {
	if start, ok := p.starts[address]; ok {
		return start
	}
	n := len(p.lengths[family(address)])
	if n == 0 || len(p.arena)+n > probeCacheBuckets {
		return -1
	}
	if p.starts == nil {
		p.starts = map[netip.Addr]int{}
	}
	p.starts[address] = len(p.arena)
	return len(p.arena)
}

// bucket returns the index bucket of address at the j-th recorded length of
// its family. An address's buckets are visited in order, longest first, and
// one address at a time, so a bucket not cached yet is the next one in arena.
// The right index is immutable during the walk.
func (p *prefixProbe) bucket(address netip.Addr, start, j int, index map[any][]int) []int {
	if start < 0 {
		p.lookups++
		return index[netip.PrefixFrom(address, p.lengths[family(address)][j]).Masked()]
	}
	if start+j == len(p.arena) {
		p.lookups++
		bits := p.lengths[family(address)][j]
		p.arena = append(p.arena, index[netip.PrefixFrom(address, bits).Masked()])
	}
	return p.arena[start+j]
}

// Contains indexes the right prefix. A left address probes only the prefix
// lengths the right index holds for its family, at most 33 or 129.
func Contains[L comparable, R comparable](r RightRef[R, netip.Prefix], l LeftRef[L, netip.Addr]) Condition[L, R] {
	return Condition[L, R]{
		rightKey: func(v R) (any, string) {
			p, e := read(r.field, v)
			if e == "" && (!p.IsValid() || p.Addr().Is4In6()) {
				e = "invalid prefix"
			}
			return p.Masked(), e
		},
		leftKeys: func(v L) (probeKeys, string) {
			a, e := read(l.field, v)
			if e != "" {
				return probeKeys{}, e
			}
			if !a.IsValid() || a.Is4In6() {
				return probeKeys{}, "invalid address"
			}
			return probeKeys{address: a}, ""
		},
		match: func(a L, b R) (bool, string) {
			ip, e := read(l.field, a)
			if e != "" {
				return false, e
			}
			p, e := read(r.field, b)
			return e == "" && p.Contains(ip), e
		},
		valid:    l.field.Name != "" && r.field.Name != "" && l.field.Get != nil && r.field.Get != nil,
		prefixes: true,
	}
}
func All[L comparable, R comparable](first Condition[L, R], rest ...Condition[L, R]) Condition[L, R] {
	out := first
	// The copy keeps the conditions whose validity is recorded below, even if
	// the caller reuses the slice it passed as rest.
	conditions := append([]Condition[L, R]{first}, rest...)
	out.match = func(l L, r R) (bool, string) {
		for _, c := range conditions {
			if c.match == nil {
				return false, "invalid predicate"
			}
			ok, e := c.match(l, r)
			if !ok || e != "" {
				return false, e
			}
		}
		return true, ""
	}
	for _, c := range rest {
		out.valid = out.valid && c.valid
	}
	return out
}

// LongestPrefix ranks candidates by prefix length. Over a field without a name
// or a getter the rank has no name either, so Register refuses it. If the caller
// names that rank anyway, every matching candidate reports invalid_rank.
func LongestPrefix[R comparable](r RightRef[R, netip.Prefix]) Field[R, int] {
	name := ""
	if r.field.Name != "" && r.field.Get != nil {
		name = "longest(" + r.field.Name + ")"
	}
	return Field[R, int]{Name: name, Get: func(v R) Value[int] {
		p, e := read(r.field, v)
		if e == "" && !p.IsValid() {
			e = "invalid prefix"
		}
		if e != "" {
			return Bad[int](e)
		}
		return Known(p.Bits())
	}}
}

type Selector[T comparable] struct {
	Families []string
	Project  func(routes.Entry) Value[T]
}
type Choice uint8

const Unique Choice = 1

type Rule[L comparable, R comparable] struct {
	Name, Context string
	Left          Selector[L]
	Right         Selector[R]
	Match         Condition[L, R]
	Rank          *Field[R, int]
	Choose        Choice
}

type Pair[L comparable, R comparable] struct {
	Left                  L
	Right                 R
	Context               string
	Revision              uint64
	LeftPaths, RightPaths []cplane.BGPPathKey
}
type Issue struct {
	Rule, Code, Reason string
	Key                cplane.BGPPathKey
}

// Limits bound an Engine. A zero MaxWork is sized from the host's call
// timeout when the configure envelope carries one, WorkPerCallSecond for each
// second of it. Without a call timeout, from a host that does not send one or
// for a native controller, it takes WorkPerPath for each path the View may
// hold, and never less than DefaultMaxWork.
type Limits struct{ MaxRules, MaxWork, MaxIssues int }

// Defaults for an Engine whose limits are not given. A unit is one selected
// path, one probed index bucket, one candidate match, or, when the envelope
// carries a call timeout, one supporting path copied into a result.
//
// The host stops a call into a WASM instance that runs past its call timeout
// however many paths the View holds, so there the bound follows the timeout:
// in a WASM guest WorkPerCallSecond units take roughly half a second, which
// leaves the other half to the controller's own work for each path, and an
// evaluation that needs more is reported as incomplete input rather than
// stopped. The default timeout of 2 seconds gives 2^19 units, and the bound
// stops growing at 2^31-1 units, about 8,192 seconds. The units estimate
// time and are no deadline: a slower or busier host, or a controller whose
// own work outgrows the other half, can still be stopped first. A native
// controller spends far less time on a unit and gets no call timeout in its
// envelope, so it keeps the bound that grows with the View and the accounting
// of a host that does not send the timeout.
const (
	DefaultMaxWork    = 1 << 20
	WorkPerPath       = DefaultMaxWork / routes.DefaultMaxPaths
	WorkPerCallSecond = 1 << 18
)

// maxTimeoutWork keeps a bound sized from a long call timeout within an int
// of 32 bits.
const maxTimeoutWork = 1<<31 - 1

// defaultWork is the work bound of an Engine whose MaxWork is not given.
func defaultWork(v *routes.View) int {
	if ms := v.CallTimeoutMs(); ms != 0 {
		return int(min(uint64(ms)*WorkPerCallSecond/1000, maxTimeoutWork))
	}
	return max(DefaultMaxWork, v.Limits().MaxPaths*WorkPerPath)
}

type Status struct {
	Ready    bool
	Revision uint64
	Issues   []Issue
}
type evaluator interface {
	evaluate(*routes.View, *budget)
	clear()
}
type Engine struct {
	view   *routes.View
	limits Limits
	rules  map[string]evaluator
	order  []string
	status Status
}
type budget struct {
	remaining, maxIssues int
	// copies charges the supporting paths a pair copies. Only a bound that
	// follows the host's call timeout charges them; without one the
	// accounting stays as it was before the timeout was sent, so nothing
	// accepted then is refused now.
	copies   bool
	exceeded bool
	issues   []Issue
}

func (b *budget) spend(n int) bool {
	b.remaining -= n
	if b.remaining < 0 {
		b.exceeded = true
		return false
	}
	return true
}
func (b *budget) issue(i Issue) {
	if len(b.issues) < b.maxIssues {
		b.issues = append(b.issues, i)
	}
}
func NewEngine(v *routes.View, limits Limits) (*Engine, error) {
	if v == nil {
		return nil, fmt.Errorf("resolve: nil view")
	}
	if limits.MaxRules == 0 {
		limits.MaxRules = 16
	}
	if limits.MaxWork == 0 {
		limits.MaxWork = defaultWork(v)
	}
	if limits.MaxIssues == 0 {
		limits.MaxIssues = 128
	}
	if limits.MaxRules < 1 || limits.MaxWork < 1 || limits.MaxIssues < 1 {
		return nil, fmt.Errorf("resolve: positive limits required")
	}
	return &Engine{view: v, limits: limits, rules: map[string]evaluator{}}, nil
}
func (e *Engine) Limits() Limits { return e.limits }
func (e *Engine) Status() Status {
	s := e.status
	s.Issues = append([]Issue(nil), s.Issues...)
	return s
}
func (e *Engine) Update(events []cplane.Event) []cplane.EventResult {
	results := e.view.Update(events)
	s := e.view.Status()
	e.status = Status{Ready: s.Ready, Revision: s.Revision}
	if !s.Ready {
		for _, r := range e.rules {
			r.clear()
		}
		return results
	}
	b := &budget{remaining: e.limits.MaxWork, maxIssues: e.limits.MaxIssues, copies: e.view.CallTimeoutMs() != 0}
	for _, name := range e.order {
		e.rules[name].evaluate(e.view, b)
		if b.exceeded {
			break
		}
	}
	e.status.Issues = b.issues
	if b.exceeded {
		e.status.Ready = false
		for _, r := range e.rules {
			r.clear()
		}
		results = append(results, e.view.Invalidate(0, "resolve: work budget exceeded"))
	}
	return results
}

type Plan[L comparable, R comparable] struct {
	rule  Rule[L, R]
	pairs []Pair[L, R]
	// Evaluation scratch belongs to the already allocated plan. It is
	// released on entry and exit, so no index buckets survive an evaluation.
	probe prefixProbe
}

func (p *Plan[L, R]) Results() []Pair[L, R] {
	out := make([]Pair[L, R], len(p.pairs))
	copy(out, p.pairs)
	for i := range out {
		out[i].LeftPaths = append([]cplane.BGPPathKey(nil), out[i].LeftPaths...)
		out[i].RightPaths = append([]cplane.BGPPathKey(nil), out[i].RightPaths...)
	}
	return out
}

// Range visits results in order without allocating an outer snapshot slice.
// Each pair's path lists are independent copies, as in Results; Left and Right
// are copied by value. Engine updates must not run concurrently or from visit.
func (p *Plan[L, R]) Range(visit func(Pair[L, R])) {
	for _, pair := range p.pairs {
		pair.LeftPaths = append([]cplane.BGPPathKey(nil), pair.LeftPaths...)
		pair.RightPaths = append([]cplane.BGPPathKey(nil), pair.RightPaths...)
		visit(pair)
	}
}

// CopyResults overwrites dst with the current results and returns the resized
// slice, reusing its capacity and each pair's path-list capacity when possible.
// The caller must exclusively own dst and its path slices, with nonoverlapping
// backing storage (including capacity);
// previous contents are invalidated, including aliases to those slices.
// As with Results, path lists are copied independently of the plan, while Left
// and Right are copied by value. Pass nil to obtain a new independent snapshot.
// Discarded entries within the supplied lengths are cleared. Pass the previous
// returned slice without shortening it to preserve that clearing guarantee.
// Retained capacity can be released by dropping dst.
func (p *Plan[L, R]) CopyResults(dst []Pair[L, R]) []Pair[L, R] {
	n := len(p.pairs)
	dst = slices.Grow(dst, max(0, n-len(dst)))
	clear(dst[min(n, len(dst)):])
	dst = dst[:n]
	for i := range p.pairs {
		pair := &p.pairs[i]
		left, right := dst[i].LeftPaths, dst[i].RightPaths
		clear(left[min(len(left), len(pair.LeftPaths)):])
		clear(right[min(len(right), len(pair.RightPaths)):])
		dst[i] = *pair
		dst[i].LeftPaths = append(left[:0], pair.LeftPaths...)
		dst[i].RightPaths = append(right[:0], pair.RightPaths...)
	}
	return dst
}

func (p *Plan[L, R]) clear() { p.pairs = nil }
func Register[L comparable, R comparable](e *Engine, r Rule[L, R]) (*Plan[L, R], error) {
	if e == nil || r.Name == "" || e.rules[r.Name] != nil || len(e.rules) >= e.limits.MaxRules {
		return nil, fmt.Errorf("resolve: duplicate/empty name or rule limit")
	}
	if r.Left.Project == nil || r.Right.Project == nil || !r.Match.valid || r.Match.rightKey == nil || r.Match.leftKeys == nil || r.Choose != Unique {
		return nil, fmt.Errorf("resolve: selectors, indexed predicate and Unique required")
	}
	for _, fs := range [][]string{r.Left.Families, r.Right.Families} {
		if len(fs) == 0 {
			return nil, fmt.Errorf("resolve: explicit families required")
		}
		for _, f := range fs {
			if !e.view.Allows(r.Context, f) {
				return nil, fmt.Errorf("resolve: ungranted context/family %q/%q", r.Context, f)
			}
		}
	}
	if r.Rank != nil && (r.Rank.Name == "" || r.Rank.Get == nil) {
		return nil, fmt.Errorf("resolve: invalid rank")
	}
	p := &Plan[L, R]{rule: r}
	e.rules[r.Name] = p
	e.order = append(e.order, r.Name)
	return p, nil
}

type destination struct {
	codec string
	afi   uint16
	safi  uint8
	nlri  string
}

func dest(k cplane.BGPPathKey) destination { return destination{k.Codec, k.AFI, k.SAFI, k.Destination} }

type candidate[T comparable] struct {
	value       T
	destination destination
	keys        []cplane.BGPPathKey
}

func selected(e routes.Entry, ctx string, families []string) bool {
	found := false
	for _, c := range e.Contexts {
		if c == ctx {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for _, f := range families {
		if e.Family == f {
			return true
		}
	}
	return false
}
func (p *Plan[L, R]) evaluate(v *routes.View, b *budget) {
	p.probe.reset()
	p.probe.lookups = 0
	defer p.probe.reset()
	// Keep capacity while ready, but release every previous route/path reference.
	clear(p.pairs)
	p.pairs = p.pairs[:0]
	r := p.rule
	type group struct {
		destination destination
		value       R
	}
	right := []candidate[R]{}
	groups := map[group]int{}
	index := map[any][]int{}
	v.Range(func(entry routes.Entry) {
		if b.exceeded || !selected(entry, r.Context, r.Right.Families) || !b.spend(1) {
			return
		}
		x := r.Right.Project(entry)
		if x.State == Missing {
			return
		}
		if x.State != Present {
			b.issue(Issue{r.Name, "invalid_right", x.Reason, entry.Key})
			return
		}
		g := group{dest(entry.Key), x.Value}
		if i, held := groups[g]; held {
			right[i].keys = append(right[i].keys, entry.Key)
			return
		}
		k, reason := r.Match.rightKey(x.Value)
		if reason != "" {
			b.issue(Issue{r.Name, "invalid_right_field", reason, entry.Key})
			return
		}
		i := len(right)
		groups[g] = i
		right = append(right, candidate[R]{x.Value, g.destination, []cplane.BGPPathKey{entry.Key}})
		index[k] = append(index[k], i)
		if r.Match.prefixes {
			p.probe.record(k)
		}
	})
	p.probe.seal()
	v.Range(func(entry routes.Entry) {
		p.evaluateLeftEntry(entry, v, right, index, b)
	})
}

func (p *Plan[L, R]) rankCandidates(
	entry routes.Entry,
	leftVal L,
	candidates []int,
	right []candidate[R],
	b *budget,
	best, bestRank, ties *int,
) bool {
	r := p.rule
	for _, i := range candidates {
		if !b.spend(1) {
			return false
		}
		c := right[i]
		ok, why := r.Match.match(leftVal, c.value)
		if why != "" {
			b.issue(Issue{r.Name, "invalid_match", why, entry.Key})
		}
		if !ok {
			continue
		}
		rank := 0
		if r.Rank != nil {
			n, e := read(*r.Rank, c.value)
			if e != "" {
				b.issue(Issue{r.Name, "invalid_rank", e, entry.Key})
				continue
			}
			rank = n
		}
		if *best < 0 || rank > *bestRank {
			*best, *bestRank, *ties = i, rank, 1
		} else if rank == *bestRank {
			*ties++
		}
	}
	return true
}

func (p *Plan[L, R]) evaluateLeftEntry(entry routes.Entry, v *routes.View, right []candidate[R], index map[any][]int, b *budget) {
	r := p.rule
	if b.exceeded || !selected(entry, r.Context, r.Left.Families) || !b.spend(1) {
		return
	}
	x := r.Left.Project(entry)
	if x.State == Missing {
		return
	}
	if x.State != Present {
		b.issue(Issue{r.Name, "invalid_left", x.Reason, entry.Key})
		return
	}
	keys, reason := r.Match.leftKeys(x.Value)
	if reason != "" {
		b.issue(Issue{r.Name, "invalid_left_field", reason, entry.Key})
		return
	}
	best, bestRank, ties := -1, 0, 0
	// Each bucket is charged before it is looked up, and also when the
	// address's bucket is cached, so the work does not depend on path order.
	count, start := len(keys.values), 0
	if keys.address.IsValid() {
		count, start = len(p.probe.lengths[family(keys.address)]), p.probe.start(keys.address)
	}
	for j := 0; j < count; j++ {
		if !b.spend(1) {
			return
		}
		var candidates []int
		if keys.address.IsValid() {
			candidates = p.probe.bucket(keys.address, start, j, index)
		} else {
			candidates = index[keys.values[j]]
		}
		if !p.rankCandidates(entry, x.Value, candidates, right, b, &best, &bestRank, &ties) {
			return
		}
	}
	if best < 0 {
		b.issue(Issue{r.Name, "unresolved", "no matching candidate", entry.Key})
		return
	}
	if ties != 1 {
		b.issue(Issue{r.Name, "ambiguous", "multiple distinct highest-ranked candidates", entry.Key})
		return
	}
	c := right[best]
	// Results, Range and CopyResults hand the caller a copy of every
	// supporting right path of the pair, which costs as much as matching them:
	// without the charge, one candidate supported by many paths makes each
	// result grow with the View, outside the work bound. The pair itself shares
	// the candidate's paths, which nothing changes once the right side is
	// indexed, so the pairs of one candidate hold one list between them.
	if b.copies && !b.spend(len(c.keys)) {
		return
	}
	p.pairs = append(p.pairs, Pair[L, R]{x.Value, c.value, r.Context, v.Status().Revision, []cplane.BGPPathKey{entry.Key}, c.keys[:len(c.keys):len(c.keys)]})
}
