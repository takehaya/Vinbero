package cplane

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
)

// Each fault covers the next n operations of one kind. Probe metadata
// belongs to the group transaction. RegisterShared and Unregister have
// no error return, so inject the failure at the map boundary.
type pathFaults struct {
	*pathFixture
	kind, left int
	cause      error
}

const (
	groupPut = iota
	groupDelete
	probePut
	probeDelete
	triggerPut
	triggerDelete
)

func (f *pathFaults) fail(kind int) error {
	if f.kind != kind || f.left == 0 {
		return nil
	}
	f.left--
	return f.cause
}
func (f *pathFaults) PutEcmpGroupPolicy(id uint32, paths []bpf.EcmpPath, owner bpf.OwnerTag, primary uint8, closed bool) error {
	if err := f.fail(groupPut); err != nil {
		return err
	}
	if err := f.pathFixture.PutEcmpGroupPolicy(id, paths, owner, primary, closed); err != nil {
		return err
	}
	return f.fail(probePut)
}
func (f *pathFaults) DeleteEcmpGroup(id uint32, owner bpf.OwnerTag) error {
	if err := f.fail(groupDelete); err != nil {
		return fmt.Errorf("retire group: %w", err)
	}
	if err := f.pathFixture.DeleteEcmpGroup(id, owner); err != nil {
		return err
	}
	return f.fail(probeDelete)
}
func (f *pathFaults) CreateHeadendV4(k string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if err := f.fail(triggerPut); err != nil {
		return err
	}
	return f.fakeHeadendOps.CreateHeadendV4(k, e, o)
}
func (f *pathFaults) CreateHeadendV6(k string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if err := f.fail(triggerPut); err != nil {
		return err
	}
	return f.fakeHeadendOps.CreateHeadendV6(k, e, o)
}
func (f *pathFaults) DeleteHeadendV4(k string, o bpf.OwnerTag) error {
	if err := f.fail(triggerDelete); err != nil {
		return err
	}
	return f.fakeHeadendOps.DeleteHeadendV4(k, o)
}
func (f *pathFaults) DeleteHeadendV6(k string, o bpf.OwnerTag) error {
	if err := f.fail(triggerDelete); err != nil {
		return err
	}
	return f.fakeHeadendOps.DeleteHeadendV6(k, o)
}

// Standalone and input-policy registrations have different declaration
// kinds. Run both against the same small universe. A weight identifies a
// set independently of host IDs and normalization. Sets share three probes.
var modelPrefixes = [...]string{"10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32", "fd00:12::/64", "fd00:13::/64"}

const localPath = 5

type pathState [len(modelPrefixes)]int
type pathModel struct {
	*pathFaults
	p        *PluginOps
	want     pathState
	held     pathState
	sid      netip.Addr
	revision uint64
	full     bool
}

func newPathModel(t *testing.T, strict bool) *pathModel {
	s := newServiceFake()
	f := &pathFaults{pathFixture: newPathFixture(t, s.fakeHeadendOps)}
	pool := &pathPool{maps: f, prober: f}
	var p *PluginOps
	if strict {
		p = compositionOpsOn(t, s)
		p.paths = pool
		p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
		publishComposition(t, p)
	} else {
		p = f.plugin(pool, "chain")
		p.caps[wasm.CapLocalSID] = struct{}{}
		p.localSIDs = NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	}
	r, err := headend.NewReconciler(f, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	p.routeWake = make(chan struct{}, 1)
	m := &pathModel{p: p, pathFaults: f}
	if !strict {
		live, _, err := p.localSIDs.Apply(p.owner, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
		if err != nil {
			t.Fatal(err)
		}
		m.sid = live[0].SID
	}
	return m
}

func (m *pathModel) entry(i, v int) *v1.PluginHeadendEntry {
	e := pathDeclaration(modelPrefixes[i], fmt.Sprintf("fd00:2::%d", v%3+1))
	e.Paths = e.Paths[:1]
	e.Paths[0].Weight = uint32(v)
	if v == localPath && !m.p.strictInputs {
		e.Paths[0].Segments[1] = m.sid.String()
	}
	return e
}
func (m *pathModel) installed() (s pathState) {
	for i, k := range modelPrefixes {
		e := m.v4[k]
		if i >= 4 {
			e = m.v6[k]
		}
		if e == nil || e.GroupId == 0 {
			continue
		}
		g := m.groups[e.GroupId]
		if g == nil || m.owners[e.GroupId] != m.p.owner {
			m.t.Fatalf("dangling trigger %s -> %x", k, e.GroupId)
		}
		s[i] = int(g.Weight[0])
	}
	return s
}

// A commit can always reuse or remove existing sets, including after a
// quota reduction. An unwritten key continues to spend its old quota.
func (m *pathModel) fits(old, next pathState) bool {
	var have, sets [6]bool
	var targets [3]bool
	var n, k int
	grows := false
	for _, v := range old {
		have[v] = true
	}
	for _, v := range next {
		if v == 0 || sets[v] {
			continue
		}
		grows = grows || !have[v]
		sets[v] = true
		n++
		if !targets[v%3] {
			targets[v%3] = true
			k++
		}
	}
	q := m.p.quotas
	return !grows || (q.MaxECMPGroups < 0 || n <= q.MaxECMPGroups) && (q.MaxProbeTargets < 0 || k <= q.MaxProbeTargets)
}

func (m *pathModel) family(af AddressFamily, v, mask int, staged bool) {
	p := m.p
	next := m.want
	var entries []*v1.PluginHeadendEntry
	for j := range 2 {
		i := int(af)*4 + j
		next[i] = 0
		if mask&(1<<j) != 0 && v != 0 {
			next[i] = v
			entries = append(entries, m.entry(i, v))
		}
	}
	if staged {
		p.BeginInstance()
	}
	err := commitPaths(p, af, entries...)
	if staged && err == nil {
		err = p.Publish()
	}
	if !m.fits(m.want, next) {
		if !errors.As(err, new(*QuotaError)) {
			m.t.Fatalf("missing family refusal %v -> %v: %v", m.want, next, err)
		}
		for j := range 2 {
			i := int(af)*4 + j
			m.want[i] = m.installed()[i]
			if m.held[i] != 0 {
				m.want[i] = 0
			}
		}
		return
	}
	if err != nil && !errors.Is(err, errPathCapacity) {
		if m.kind == groupDelete || m.kind == probeDelete {
			m.t.Errorf("retirement failed an apply (queued=%t): %v", p.pending[headendKinds[af]] != nil, err)
		}
		if !staged || p.pending[headendKinds[af]] == nil {
			m.t.Fatalf("lost family %v: %v", next, err)
		}
	}
	m.want = next
}

func (m *pathModel) strictEdit(v, mask int) {
	p := m.p
	old := m.installed()
	old[3] = m.want[3]
	next := old
	if mask == 0 {
		next[3] = v
		m.revision++
		c := &v1.PluginApplyChunk{DesiredRevision: m.revision}
		if v != 0 {
			c.ForwardingHeadends = []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: m.entry(3, v)}}
		}
		err := putComposition(p, c)
		if !m.fits(old, next) {
			if !errors.As(err, new(*QuotaError)) {
				m.t.Fatalf("missing composition refusal: %v", err)
			}
			return
		}
		if err != nil && !acceptedWaiting(err) {
			m.t.Fatalf("composition refused: %v", err)
		}
		m.want[3] = v
		return
	}
	var groups []*v1.PluginGroupReplace
	for i := range 3 {
		if mask&(1<<i) == 0 {
			continue
		}
		g := grp(modelPrefixes[i])
		if v != 0 {
			g.Headends = []*v1.PluginHeadendEntry{m.entry(i, v)}
		}
		groups = append(groups, g)
		next[i] = v
	}
	if err := putGroups(p, groups...); err != nil {
		m.t.Fatal(err)
	}
	_, _, why := p.OutputState()
	if !m.fits(old, next) {
		if why == "" {
			m.t.Fatalf("missing keyed refusal %v -> %v", old, next)
		}
		for i := range 3 {
			if mask&(1<<i) != 0 {
				m.want[i] = old[i]
			}
		}
		return
	}
	got := m.installed()
	for i := range 3 {
		if mask&(1<<i) == 0 {
			continue
		}
		m.want[i] = v
		if i != 2 && got[i] != v && !m.full && m.left == 0 && m.cause == nil {
			m.t.Fatalf("joint replacement blocked (owner=%s): %v -> %v got %v: %s", m.owner4[modelPrefixes[2]], old, next, got, why)
		}
	}
}

func (m *pathModel) retry() {
	p := m.p
	if p.pathRetry.Load() != 0 {
		p.pathRetry.Store(1)
	}
	if p.edits.next.Load() > 0 {
		p.edits.next.Store(1)
	}
	p.groups.settleAfter = time.Time{}
	p.RetryPending()
}
func (m *pathModel) recover() {
	if m.full {
		m.p.paths.used = len(m.p.paths.reserved)
	}
	m.left, m.cause, m.full = 0, nil, false
	m.retry()
}
func (m *pathModel) takeover(restore, replace bool) {
	p := m.p
	if replace {
		q := m.plugin(p.paths, "chain")
		q.headend, q.headendHolds, q.routeIntent, q.quotas, q.localSIDs, q.caps, q.routeWake = p.headend, p.headendHolds, p.routeIntent, p.quotas, p.localSIDs, p.caps, p.routeWake
		p, m.p = q, q
	}
	if _, err := p.pruneOutOfScope(context.Background(), restore, nil); err != nil {
		m.t.Fatal(err)
	}
	m.want = m.installed()
	for i, v := range m.want {
		if restore {
			m.held[i] = v
		}
		if m.held[i] != 0 {
			m.want[i] = 0
		}
	}
}
func (m *pathModel) expire() {
	if h := m.p.headendHolds[m.p.owner]; h != nil {
		m.p.expireHeadendsLocked(h)
		clear(m.held[:])
	}
}
func (m *pathModel) foreign(on bool) {
	const owner = bpf.OwnerTag("other")
	k := modelPrefixes[2]
	if on && m.v4[k] == nil {
		if err := m.fakeHeadendOps.CreateHeadendV4(k, &bpf.HeadendEntry{}, owner); err != nil {
			m.t.Fatal(err)
		}
	} else if !on && m.owner4[k] == owner {
		if err := m.fakeHeadendOps.DeleteHeadendV4(k, owner); err != nil {
			m.t.Fatal(err)
		}
	}
}
func (m *pathModel) step(op, v, mask int) {
	p := m.p
	if op < 10 {
		if p.strictInputs {
			m.strictEdit(v, mask)
			return
		}
		if v == localPath && !p.localSIDs.OwnsSID(p.owner, m.sid) {
			v = 2
		}
		m.family(AddressFamily(op%2), v, 1+mask%3, op < 2 || m.left > 0)
		return
	}
	switch op {
	case 10:
		p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1+v%3, 1+mask%3
	case 11:
		p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 8, 8
	case 12, 13:
		m.kind, m.left, m.cause = v, 1+mask%3, syscall.EPERM
		if mask > 3 {
			m.cause = syscall.ENOSPC
		}
	case 14:
		m.full = true
		p.paths.used = pluginGroupLimit
	case 15:
		m.recover()
	case 16:
		m.retry()
	case 17, 18:
		if p.strictInputs {
			m.foreign(op == 17)
		} else if len(p.pending) == 0 && m.left == 0 && (op == 18 || p.headendHolds[p.owner] == nil) {
			m.takeover(op == 17, op == 18 || mask%2 == 0)
		}
	case 19:
		m.expire()
	case 20:
		if p.strictInputs {
			if v%2 == 0 {
				_ = p.failInput("lost")
			} else {
				_ = p.failInputSparing("trap")
			}
			m.want = pathState{}
			left := m.left
			p.RetryPending()
			if (m.kind == groupDelete || m.kind == probeDelete) && m.left != left {
				m.t.Fatal("input cleanup retried early")
			}
			m.recover()
			p.BeginInstance()
			publishComposition(m.t, p)
		} else if p.localSIDs.OwnsSID(p.owner, m.sid) {
			if err := commitLocalSIDs(m.t, p); err == nil {
				for i, x := range m.want {
					if m.held[i] == localPath {
						m.held[i] = 0
					}
					if x == localPath {
						m.want[i] = 0
					}
				}
			}
		}
	case 21:
		if len(p.pending)+len(p.groupDecl) == 0 {
			p.BeginInstance()
			if !p.strictInputs && v%2 == 0 {
				if err := commitPaths(p, AFv4, m.entry(0, 1)); err != nil {
					m.t.Fatal(err)
				}
				p.BeginInstance() // trap before publication
			}
			if err := p.finishInputReplay(); err != nil {
				m.t.Fatal(err)
			}
			if err := p.Publish(); err != nil && !p.groups.unsure {
				m.t.Fatal(err)
			}
		}
	case 22:
		if err := p.Flush(); err != nil {
			m.recover()
			if err = p.Flush(); err != nil {
				m.t.Fatal(err)
			}
		}
		m.want = pathState{}
		clear(m.held[:])
	}
}

func (m *pathModel) check(final bool) {
	p := m.p
	got := m.installed()
	for _, v := range got {
		if v == localPath && !p.strictInputs && !p.localSIDs.OwnsSID(p.owner, m.sid) {
			m.t.Fatal("trigger to released SID")
		}
	}
	if !p.strictInputs {
		var views [2][6]int
		for i, v := range m.want {
			if v != 0 {
				views[i/4][v]++
			}
		}
		for af, sets := range p.usage.family {
			for _, set := range sets {
				views[af][set.Members[0].Weight]--
			}
		}
		if views != [2][6]int{} {
			m.t.Fatalf("family count differences %v, want %v installed %v held %v", views, m.want, got, m.held)
		}
	}
	checkPathCounters(m.t, p)
	if !final {
		return
	}
	if got != m.want || p.PendingDeclarations() != 0 || p.inputCleanupPending || p.groups.unsure {
		_, _, why := p.OutputState()
		m.t.Fatalf("after recovery got %v want %v pending %d: %s", got, m.want, p.PendingDeclarations(), why)
	}
	live := map[uint32]bool{}
	for _, entries := range []map[string]*bpf.HeadendEntry{m.v4, m.v6} {
		for _, e := range entries {
			live[e.GroupId] = true
		}
	}
	for i, v := range m.want {
		if v == 0 {
			continue
		}
		af := AddressFamily(i / 4)
		d, err := decodeHeadend(m.entry(i, v), af, netip.Addr{})
		if err != nil {
			m.t.Fatal(err)
		}
		e := m.v4[modelPrefixes[i]]
		if af == AFv6 {
			e = m.v6[modelPrefixes[i]]
		}
		id := e.GroupId
		if !p.matchesHeadend(*e, d) || len(m.entries[id]) != 1 || *m.entries[id][0] != d.paths.Members[0].Entry || !reflect.DeepEqual(m.probes[id], d.paths.targets()) {
			m.t.Fatalf("wrong policy or probes for %s", modelPrefixes[i])
		}
	}
	n := len(live)
	if o := p.pathOwner(); o != nil && (len(o.groups) != n || len(o.dirty) != 0 || o.repair) {
		m.t.Fatalf("owner inventory has %d groups, %d dirty", len(o.groups), len(o.dirty))
	}
	if len(m.groups) != n || len(m.owners) != n || len(m.probes) != n || p.paths.used != n || len(p.paths.reserved) != n {
		m.t.Fatalf("live %v, pool %d maps %d probes %d", live, p.paths.used, len(m.groups), len(m.probes))
	}
}

func (m *pathModel) settle() {
	m.foreign(false)
	m.recover()
	m.expire()
	for range 4 {
		m.retry()
	}
	m.check(true)
}

// Minimal traces from the random walk. The first column is the operation,
// the second selects a set or fault, the third selects keys or duration.
func TestHeadendPathTraces(t *testing.T) {
	for _, tc := range []struct {
		name   string
		strict bool
		steps  [][3]int
	}{
		{"retire during publication", false, [][3]int{{0, 2, 0}, {17, 0, 1}, {2, 3, 1}, {13, groupDelete, 1}, {0, localPath, 1}, {20, 0, 0}, {16, 0, 0}}},
		{"switch shared set", true, [][3]int{{17, 0, 0}, {10, 0, 0}, {6, 5, 3}, {5, 2, 7}}},
		{"adopt IPv6", false, [][3]int{{1, 2, 1}, {18, 1, 0}, {10, 0, 0}, {2, 3, 0}}},
		{"lost input", true, [][3]int{{3, 2, 6}, {12, probeDelete, 2}, {20, 1, 6}}},
		{"failed expiry after adoption", false, [][3]int{{2, 2, 0}, {17, 0, 1}, {13, triggerDelete, 0}, {19, 0, 0}}},
		{"interrupted SID release", false, [][3]int{{7, localPath, 2}, {12, triggerDelete, 1}, {3, localPath, 1}, {20, 0, 0}}},
		{"two-family SID release", false, [][3]int{{2, 4, 1}, {3, localPath, 1}, {17, 0, 1}, {2, localPath, 1}, {13, triggerDelete, 0}, {20, 0, 0}}},
		{"live SID", false, [][3]int{{9, localPath, 2}, {20, 0, 0}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newPathModel(t, tc.strict)
			for _, s := range tc.steps {
				m.step(s[0], s[1], s[2])
				m.check(false)
			}
			m.settle()
		})
	}
}

func TestHeadendPathModel(t *testing.T) {
	first, _ := strconv.Atoi(os.Getenv("VINBERO_PATH_SEED"))
	n, _ := strconv.Atoi(os.Getenv("VINBERO_PATH_SEQUENCES"))
	if n == 0 {
		n = 850
	}
	t.Logf("seeds %d..%d", first, first+n-1)
	for seed := first; seed < first+n; seed++ {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(uint64(seed), 733))
			m := newPathModel(t, seed%2 == 0)
			var trace []int
			defer func() {
				if t.Failed() {
					t.Logf("seed %d steps (operation, set, mask): %v", seed, trace)
				}
			}()
			for range 40 {
				op, v, mask := r.IntN(23), r.IntN(6), r.IntN(8)
				trace = append(trace, op*100+v*10+mask)
				m.step(op, v, mask)
				m.check(false)
			}
			m.settle()
		})
	}
}

func TestHeadendPathOverlappingClaims(t *testing.T) {
	m := newPathModel(t, true)
	m.step(10, 0, 0)
	m.strictEdit(1, 1)
	b, c := grp("b"), grp("c")
	b.Headends = []*v1.PluginHeadendEntry{m.entry(1, 2)}
	c.Headends = []*v1.PluginHeadendEntry{m.entry(1, 1)}
	if putGroupsKept(t, m.p, b, c) == "" || m.installed() != m.want {
		t.Fatalf("competing claims spent an extra set: %v", m.installed())
	}
	m.settle()
}

// A staged family waiting for a VRF already owns its path quota.
// A SID release must also cover the interval when RetryPending owns it.
func TestHeadendPathSIDBeforeVRF(t *testing.T) {
	for _, retrying := range []bool{false, true} {
		t.Run(fmt.Sprintf("retrying=%t", retrying), func(t *testing.T) {
			m := newPathModel(t, false)
			p := m.p
			vrfs := &fakeVRFs{}
			p.vrfs = vrfs
			p.BeginInstance()
			e := m.entry(0, localPath)
			e.Vrf = testVRF
			if err := commitPaths(p, AFv4, e, m.entry(1, 2)); err != nil {
				t.Fatal(err)
			}
			if err := p.Publish(); err == nil || p.pending[headendKinds[AFv4]] == nil || len(p.usage.sets) != 2 {
				t.Fatal("expected an admitted family waiting for its VRF", err)
			}
			checkPathCounters(t, p)
			if retrying {
				p.retrying, p.pending = p.pending, nil
			}
			if err := commitLocalSIDs(t, p); err != nil || p.localSIDs.OwnsSID(p.owner, m.sid) {
				t.Fatal("could not release SID", err)
			}
			vrfs.ids = map[string]uint32{testVRF: 0}
			if retrying {
				if err := p.retryHeld(p.retrying[headendKinds[AFv4]]); err != nil {
					t.Fatal(err)
				}
				p.retrying = nil
			}
			m.want[1] = 2
			m.settle()
		})
	}
}

func TestHeadendPathSIDOwnerRepair(t *testing.T) {
	m := newPathModel(t, false)
	p := m.p
	p.paths.maps = &failedOwnerRepair{pathFixture: m.pathFixture}
	r, err := headend.NewReconciler(interruptedTrigger{m.fakeHeadendOps}, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	if err := commitPaths(p, AFv4, m.entry(0, localPath)); err == nil || len(m.v4) != 1 || len(m.owner4) != 0 || !p.pathOwner().repair {
		t.Fatal("expected trigger with missing owner", err)
	}
	if err := commitLocalSIDs(t, p); err != nil || p.localSIDs.OwnsSID(p.owner, m.sid) {
		t.Fatal("could not release SID", err)
	}
	m.settle()
}

func TestHeadendPathUnresolvedKey(t *testing.T) {
	m := newPathModel(t, true)
	p := m.p
	p.guard.scope.VRFs = []string{testVRF}
	vrfs := &fakeVRFs{}
	p.vrfs = vrfs
	m.step(10, 0, 0)
	m.strictEdit(1, 3)
	a, b := grp(modelPrefixes[0]), grp(modelPrefixes[1])
	a.Headends = []*v1.PluginHeadendEntry{m.entry(0, 2)}
	b.Headends = []*v1.PluginHeadendEntry{m.entry(1, 2)}
	b.Headends[0].Vrf = testVRF
	if err := putGroups(p, a, b); err != nil {
		t.Fatal(err)
	}
	if got := m.installed(); got[0] != 2 || got[1] != 1 {
		t.Fatalf("missing VRF blocked another key in the same commit: %v", got)
	}
	checkPathCounters(t, p)
	vrfs.ids = map[string]uint32{testVRF: 0}
	m.want[0], m.want[1] = 2, 2
	m.settle()
}

type interruptedPathScan struct {
	*pathFaults
	failScan bool
}

func (f *interruptedPathScan) ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	if f.failScan {
		f.failScan = false
		return nil, syscall.EPERM
	}
	return f.pathFixture.ListHeadendV4IDs()
}

func TestHeadendPathRepairCounters(t *testing.T) {
	m := newPathModel(t, false)
	p := m.p
	scan := &interruptedPathScan{pathFaults: m.pathFaults}
	p.paths.maps = scan
	m.family(AFv4, 1, 1, false)
	scan.failScan = true
	m.step(12, triggerPut, 0)
	if err := commitPaths(p, AFv4, m.entry(1, 2)); err == nil || !p.pathOwner().repair {
		t.Fatal("expected interrupted scan", err)
	}
	m.want = pathState{}
	m.recover()
	checkPathCounters(t, p)
	m.settle()
}

func TestHeadendPathCompositionBeforeConflict(t *testing.T) {
	m := newPathModel(t, true)
	m.step(10, 0, 0)
	m.foreign(true)
	c := &v1.PluginApplyChunk{DesiredRevision: 1}
	for i := range 2 {
		c.ForwardingHeadends = append(c.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile", Entry: m.entry(3-i, i+1)})
	}
	if err := putComposition(m.p, c); !errors.As(err, new(*QuotaError)) {
		t.Errorf("conflict masked path refusal: %v", err)
	}
	m.step(11, 0, 0)
	m.settle()
}

func TestHeadendPathUnresolvedExpiry(t *testing.T) {
	m := newPathModel(t, false)
	p := m.p
	m.family(AFv4, 1, 1, false)
	m.takeover(true, false)
	vrfs := &fakeVRFs{}
	p.vrfs = vrfs
	p.BeginInstance()
	e := m.entry(1, 2)
	e.Vrf = testVRF
	if err := commitPaths(p, AFv4, e); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil || p.pending[headendKinds[AFv4]] == nil {
		t.Fatal("expected an unresolved declaration", err)
	}
	m.step(12, triggerDelete, 0)
	m.expire()
	checkPathCounters(t, p)
	vrfs.ids = map[string]uint32{testVRF: 0}
	m.want[1] = 2
	m.settle()
}

func TestHeadendPathTakeoverRetirement(t *testing.T) {
	m := newPathModel(t, true)
	p := m.p
	m.strictEdit(1, 1)
	m.step(12, groupDelete, 2)
	m.strictEdit(0, 1)
	if m.left != 2 || p.PendingDeclarations() != 1 {
		t.Fatal("expected one failed retirement", m.left, p.PendingDeclarations())
	}
	p.pathRetry.Store(time.Now().Add(time.Minute).UnixNano())
	if _, err := p.PruneOutOfScope(context.Background()); err != nil || m.left != 2 || p.PendingDeclarations() != 1 {
		t.Fatal("automatic takeover advanced the retirement deadline", err, m.left, p.PendingDeclarations())
	}
	checkPathCounters(t, p)
	m.left = 0
	if err := p.Flush(); err != nil || p.PendingDeclarations() != 0 || len(m.groups) != 0 {
		t.Fatal("explicit flush did not retire the remaining group", err)
	}
	m.settle()
}

func TestHeadendPathFlushStopsBeforePrune(t *testing.T) {
	m := newPathModel(t, false)
	m.family(AFv4, 1, 1, false)
	m.takeover(true, false)
	p := m.p
	p.localSIDs.inventory = &sidInventoryStore{write: scriptedInventoryWrites("fail")}
	p.localSIDs.behind = true
	if err := p.Flush(); err == nil || len(m.v4) != 1 {
		t.Fatal("expected inventory failure before pruning", err)
	}
	checkPathCounters(t, p)
	p.localSIDs.inventory = nil
	m.step(22, 0, 0)
	m.settle()
}

func TestHeadendPathStagedCommits(t *testing.T) {
	m := newPathModel(t, true)
	p := m.p
	m.strictEdit(1, 3)
	m.foreign(true)
	m.step(10, 1, 1) // two sets and two targets
	p.BeginInstance()
	group := func(i, v int) *v1.PluginGroupReplace {
		g := grp(modelPrefixes[i])
		g.Headends = []*v1.PluginHeadendEntry{m.entry(i, v)}
		return g
	}
	if err := putGroups(p, group(0, 2), group(1, 2), group(2, 3)); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, group(3, 4)); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); !errors.As(err, new(*QuotaError)) || m.installed() != (pathState{2, 2}) {
		t.Fatal("only the second commit should exceed quota", err, m.installed())
	}
	checkPathCounters(t, p)
	m.step(10, 0, 0)
	m.foreign(false)
	m.retry()
	m.want = pathState{2, 2, 3}
	if got := m.installed(); got != m.want {
		t.Fatal("retry lost the first commit's quota decision", got)
	}
	m.step(11, 0, 0)
	m.settle()
}
