package cplane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
)

// Each fault skips some operations of one kind, then fails the next n. Probe metadata
// belongs to the group transaction. RegisterShared and Unregister have
// no error return, so inject the failure at the map boundary.
type pathFaults struct {
	*pathFixture
	kind, left, skip int
	failedKey        string
	failScan         bool
	lostOwner        bool
	deletesByID      map[uint32]int
	cause            error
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
	if f.skip > 0 {
		f.skip--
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
	if f.deletesByID == nil {
		f.deletesByID = map[uint32]int{}
	}
	f.deletesByID[id]++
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
		f.failedKey = k
		return err
	}
	if f.lostOwner && e.GroupId != 0 {
		f.v4[k] = e
		delete(f.owner4, k)
		f.lostOwner = false
		return syscall.EPERM
	}
	return f.fakeHeadendOps.CreateHeadendV4(k, e, o)
}
func (f *pathFaults) CreateHeadendV6(k string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if err := f.fail(triggerPut); err != nil {
		f.failedKey = k
		return err
	}
	return f.fakeHeadendOps.CreateHeadendV6(k, e, o)
}
func (f *pathFaults) DeleteHeadendV4(k string, o bpf.OwnerTag) error {
	if err := f.fail(triggerDelete); err != nil {
		f.failedKey = k
		return err
	}
	return f.fakeHeadendOps.DeleteHeadendV4(k, o)
}
func (f *pathFaults) DeleteHeadendV6(k string, o bpf.OwnerTag) error {
	if err := f.fail(triggerDelete); err != nil {
		f.failedKey = k
		return err
	}
	return f.fakeHeadendOps.DeleteHeadendV6(k, o)
}

func (f *pathFaults) ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	if f.failScan {
		f.failScan = false
		return nil, syscall.EPERM
	}
	return f.pathFixture.ListHeadendV4IDs()
}

// Standalone and input-policy registrations have different declaration
// kinds. Run both against the same small universe. A weight identifies a
// set independently of host IDs and normalization. Sets share three probes.
var modelPrefixes = [...]string{"10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.4/32", "fd00:12::/64", "fd00:13::/64"}

const localPath = 5
const localPlain = 6

type pathState [len(modelPrefixes)]int
type pathModel struct {
	*pathFaults
	p          *PluginOps
	want       pathState
	partial    [2]*pathState // successful prefix of a failed live write behind an overlay
	held       pathState
	sid        netip.Addr
	revision   uint64
	padding    int
	contested  bool
	clock      bool // time advances only inside synctest
	vrfs       *fakeVRFs
	unresolved bool
	releasing  bool
	keys       [6]string
	members    [6]pathMember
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
	m.vrfs = &fakeVRFs{ids: map[string]uint32{testVRF: 0}}
	p.vrfs = m.vrfs
	p.guard.scope.VRFs = []string{testVRF}
	return m
}

func (m *pathModel) entry(i, v int) *v1.PluginHeadendEntry {
	if v == localPlain {
		return &v1.PluginHeadendEntry{TriggerPrefix: modelPrefixes[i], SrcAddr: "fd00::1", Segments: []string{m.sid.String()}}
	}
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
		if e != nil && e.GroupId == 0 && e.NumSegments > 0 {
			s[i] = localPlain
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
// quota reduction. A waiting key spends its accepted value.
func (m *pathModel) fits(old, next pathState) bool {
	var have, sets [6]bool
	var targets [3]bool
	var n, k int
	grows := false
	for _, v := range old {
		if v != localPlain {
			have[v] = true
		}
	}
	for _, v := range next {
		if v == 0 || v == localPlain || sets[v] {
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

// The ledger changes on admission. For a failed live family without a
// retry, apply just the successful prefix of the sorted deletes and puts.
// A restart overlay instead rolls back to its previous declaration.
func (m *pathModel) family(af AddressFamily, v, mask int, staged bool) {
	p := m.p
	first := int(af) * 4
	end := min(first+3, len(m.want))
	next := m.want
	var entries []*v1.PluginHeadendEntry
	for i := first; i < end; i++ {
		next[i] = 0
		if mask&(1<<(i-first)) != 0 && v != 0 {
			next[i] = v
			entries = append(entries, m.entry(i, v))
		}
	}
	fits := m.fits(m.want, next)
	if !fits && (p.pending[headendKinds[af]] != nil || m.left != 0) {
		// Finish the previous transaction before testing omission on refusal.
		m.recover()
		m.check(false)
		if v == localPath && !p.localSIDs.OwnsSID(p.owner, m.sid) {
			v = 2
		}
		m.family(af, v, mask, staged)
		return
	}
	if staged {
		p.BeginInstance()
	}
	m.failedKey = ""
	err := commitPaths(p, af, entries...)
	if staged && err == nil {
		err = p.Publish()
	}
	if !fits {
		if !errors.As(err, new(*QuotaError)) {
			m.t.Fatalf("missing family refusal %v -> %v: %v", m.want, next, err)
		}
		for i := first; i < end; i++ {
			if surviving := m.partial[af]; surviving != nil {
				m.want[i] = surviving[i]
			}
			if next[i] == 0 || m.held[i] != 0 {
				m.want[i] = 0
			}
		}
		m.partial[af] = nil
		return
	}
	if err == nil || errors.Is(err, errPathCapacity) || staged {
		if err != nil && p.pending[headendKinds[af]] == nil {
			m.t.Fatalf("lost family %v: %v", next, err)
		}
		if err != nil && (m.kind == groupDelete || m.kind == probeDelete) && !errors.Is(err, errPathCapacity) {
			m.t.Fatalf("retirement failed an apply: %v", err)
		}
		m.partial[af] = nil
		m.want = next
		return
	}
	if m.kind == groupDelete || m.kind == probeDelete || !errors.Is(err, m.cause) {
		m.t.Fatalf("unexpected live failure: %v", err)
	}
	if m.failedKey == "" {
		return
	}
	m.interruptedFamily(af, next)
}

// Deletes precede puts within each family. An interrupted withdrawal can
// also complete the first family before it stops in the second one.
func (m *pathModel) interruptedFamily(af AddressFamily, next pathState) {
	first := int(af) * 4
	end := min(first+3, len(m.want))
	done := int(af) < slices.Index(modelPrefixes[:], m.failedKey)/4
	surviving := &m.want
	if slices.ContainsFunc(m.held[first:end], func(v int) bool { return v != 0 }) {
		if m.partial[af] == nil {
			prior := m.want
			m.partial[af] = &prior
		}
		surviving = m.partial[af]
	}
	for i := first; i < end; i++ {
		if m.held[i] != 0 {
			continue
		}
		before := modelPrefixes[i] < m.failedKey
		if done || (m.kind == triggerPut && (next[i] == 0 || before)) || (m.kind == triggerDelete && next[i] == 0 && before) {
			surviving[i] = next[i]
		}
	}
}

func (m *pathModel) strictEdit(v, mask int) {
	p := m.p
	old := m.want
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
			if i == 1 && m.unresolved {
				g.Headends[0].Vrf = testVRF
			}
		}
		groups = append(groups, g)
		next[i] = v
	}
	if err := putGroups(p, groups...); err != nil {
		m.t.Fatal(err)
	}
	_, _, why := p.OutputState()
	if !m.fits(old, next) {
		if !strings.Contains(p.groupFailure, "declared, quota") {
			m.t.Fatalf("missing keyed refusal %v -> %v: %s", old, next, why)
		}
		return
	}
	if strings.Contains(p.groupFailure, "declared, quota") {
		m.t.Fatalf("unexpected keyed refusal %v -> %v: %s", old, next, why)
	}
	got := m.installed()
	for i := range 3 {
		if mask&(1<<i) == 0 {
			continue
		}
		m.want[i] = v
		if i != 2 && !(i == 1 && m.unresolved) && got[i] != v && m.padding == 0 && m.left == 0 && m.cause == nil {
			m.t.Fatalf("joint replacement blocked (owner=%s): %v -> %v got %v: %s", m.owner4[modelPrefixes[2]], old, next, got, why)
		}
	}
}

func (m *pathModel) retry() {
	p := m.p
	if m.clock {
		// A virtual minute covers the maximum backoff. No writes to timers.
		time.Sleep(time.Minute)
	} else {
		if p.pathRetry.Load() != 0 {
			p.pathRetry.Store(1)
		}
		if p.edits.next.Load() > 0 {
			p.edits.next.Store(1)
		}
		p.groups.settleAfter = time.Time{}
	}
	p.RetryPending()
	m.released()
}
func (m *pathModel) recover() {
	m.p.paths.used -= m.padding
	m.left, m.cause, m.padding = 0, nil, 0
	m.vrfs.ids = map[string]uint32{testVRF: 0}
	m.unresolved = false
	m.retry()
}
func (m *pathModel) takeover(restore, replace bool) {
	p := m.p
	if replace {
		q := m.plugin(p.paths, "chain")
		q.headend, q.headendHolds, q.routeIntent, q.quotas, q.localSIDs, q.caps, q.routeWake = p.headend, p.headendHolds, p.routeIntent, p.quotas, p.localSIDs, p.caps, p.routeWake
		q.vrfs = p.vrfs
		p, m.p = q, q
	}
	if _, err := p.pruneOutOfScope(context.Background(), restore, nil); err != nil {
		m.t.Fatal(err)
	}
	// A replacement inherits the old held keys and the visible additions.
	// It cannot see postponed overrides of the held keys.
	for i, v := range m.want {
		if surviving := m.partial[i/4]; surviving != nil {
			m.want[i] = surviving[i]
		}
		if restore {
			m.held[i] = v
		}
		if m.held[i] != 0 {
			m.want[i] = 0
		}
	}
	m.partial = [2]*pathState{}
}
func (m *pathModel) expire() {
	if h := m.p.headendHolds[m.p.owner]; h != nil {
		m.p.expireHeadendsLocked(h)
		clear(m.held[:])
		m.partial = [2]*pathState{}
	}
}
func (m *pathModel) foreign(on bool) {
	const owner = bpf.OwnerTag("other")
	k := modelPrefixes[2]
	if on && m.v4[k] == nil {
		m.contested = true
		if err := m.fakeHeadendOps.CreateHeadendV4(k, &bpf.HeadendEntry{}, owner); err != nil {
			m.t.Fatal(err)
		}
	} else if !on && m.contested {
		m.contested = false
		if err := m.fakeHeadendOps.DeleteHeadendV4(k, owner); err != nil {
			m.t.Fatal(err)
		}
	}
}
func (m *pathModel) released() {
	if !m.releasing || m.p.localSIDs.OwnsSID(m.p.owner, m.sid) {
		return
	}
	m.releasing = false
	for af, partial := range m.partial {
		if partial == nil {
			continue
		}
		for i, v := range *partial {
			if i/4 == af && (v >= localPath || m.want[i] >= localPath || m.held[i] >= localPath) {
				m.partial[af] = nil
			}
		}
	}
	for _, view := range []*pathState{&m.held, &m.want} {
		for i, v := range view {
			if v == localPath || v == localPlain {
				view[i] = 0
			}
		}
	}
}

// A failed withdrawal keeps the declaration, but a later refusal can
// expose successful prunes or puts from this attempt behind a hold.
func (m *pathModel) interruptedWithdrawal() {
	last := slices.Index(modelPrefixes[:], m.failedKey)
	if last < 0 {
		return
	}
	for af := 0; af <= last/4; af++ {
		if m.p.pending[headendKinds[af]] != nil {
			continue
		}
		next := m.want
		affected := false
		for i := af * 4; i < min(af*4+3, len(next)); i++ {
			if next[i] >= localPath {
				next[i] = 0
				affected = true
			}
			partial := m.partial[af]
			if m.held[i] >= localPath || partial != nil && partial[i] >= localPath {
				affected = true
			}
		}
		if affected {
			m.interruptedFamily(AddressFamily(af), next)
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
		af := AddressFamily(op % 2)
		staged := op < 2 || m.left > 0 && (op < 6 || p.pending[headendKinds[af]] != nil)
		m.family(af, v, 1+mask%3, staged)
		return
	}
	switch op {
	case 10:
		p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1+v%3, 1+mask%3
	case 11:
		p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 8, 8
	case 12, 13:
		m.kind, m.left, m.cause = v, 1+mask%3, syscall.EPERM
		m.skip = 0
		if op == 13 {
			m.skip = mask % 3
		}
		if mask > 3 {
			m.cause = syscall.ENOSPC
		}
	case 14:
		m.padding += pluginGroupLimit - p.paths.used
		p.paths.used = pluginGroupLimit
	case 15:
		m.recover()
	case 16:
		m.retry()
	case 17, 18:
		if p.strictInputs {
			m.foreign(op == 17)
		} else if op == 18 || p.headendHolds[p.owner] == nil {
			if len(p.pending) != 0 || m.left != 0 {
				m.recover()
				m.check(false)
			}
			m.takeover(op == 17, op == 18 || mask%2 == 0)
		}
	case 19:
		m.expire()
	case 20:
		if p.strictInputs {
			debt := maps.Clone(m.deletesByID)
			if v%2 == 0 {
				m.inputError(p.failInput("lost"))
			} else {
				m.inputError(p.failInputSparing("trap"))
			}
			m.want = pathState{}
			for id, n := range debt {
				if m.deletesByID[id] != n {
					m.t.Fatal("input loss advanced retirement deadline")
				}
			}
			left := m.left
			p.RetryPending()
			if (m.kind == groupDelete || m.kind == probeDelete) && m.left != left {
				m.t.Fatal("input cleanup retried early")
			}
			m.recover()
			p.BeginInstance()
			publishComposition(m.t, p)
		} else if p.localSIDs.OwnsSID(p.owner, m.sid) {
			m.failedKey = ""
			m.releasing = true
			if err := commitLocalSIDs(m.t, p); err != nil {
				if !p.localSIDs.OwnsSID(p.owner, m.sid) || p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID] == nil {
					m.t.Fatalf("failed withdrawal lost SID or retry: %v", err)
				}
				m.interruptedWithdrawal()
			}
			m.released()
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
		m.partial = [2]*pathState{}
		m.releasing = false
	case 23:
		if p.strictInputs {
			m.unresolved = true
			m.vrfs.ids = nil
		} else if p.localSIDs.OwnsSID(p.owner, m.sid) {
			m.family(AFv4, localPlain, 1+mask%7, v%2 == 0 || p.pending[headendKinds[AFv4]] != nil)
		}
	}
}

func (m *pathModel) inputError(err error) {
	if err != nil && (m.p.cleanup == cleanupNone || m.cause == nil) {
		m.t.Fatalf("unexpected input cleanup failure: %v", err)
	}
}

// Build the single-member wire identity directly from the input. The
// model never asks the reconciler which sets or targets should count.
func (m *pathModel) identity(v int) string {
	if m.keys[v] != "" {
		return m.keys[v]
	}
	d := m.entry(0, v).Paths[0]
	var e bpf.HeadendEntry
	e.Mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
	e.NumSegments = 2
	e.SrcAddr = netip.MustParseAddr(d.SrcAddr).As16()
	for i, s := range d.Segments {
		e.Segments[i] = netip.MustParseAddr(s).As16()
	}
	e.DstAddr = e.Segments[0]
	member := pathMember{Weight: uint16(v), Entry: e, Dst: netip.MustParseAddr(d.Probe.Dst), Transit: []netip.Addr{netip.AddrFrom16(e.DstAddr)}}
	raw, err := json.Marshal(pathSet{Members: []pathMember{member}, FailClosed: true})
	if err != nil {
		m.t.Fatal(err)
	}
	m.keys[v], m.members[v] = string(raw), member
	return m.keys[v]
}
func (m *pathModel) check(final bool) {
	p := m.p
	got := m.installed()
	sets, targets := map[string]int{}, map[string]int{}
	var family [2][6]int
	for i, v := range m.want {
		if v == 0 || v == localPlain {
			continue
		}
		k := m.identity(v)
		sets[k]++
		if sets[k] == 1 {
			member := m.members[v]
			targets[fmt.Sprint(member.Dst, member.Transit)]++
		}
		if !p.strictInputs {
			family[i/4][v]++
		}
	}
	for af, view := range p.usage.family {
		for _, s := range view {
			family[af][s.Members[0].Weight]--
		}
	}
	if family != [2][6]int{} || !maps.Equal(sets, p.usage.sets) || !maps.Equal(targets, p.usage.targets) {
		m.t.Fatalf("charges differ: ledger %v held %v installed %v, family diff %v, sets %d/%d targets %d/%d", m.want, m.held, got, family, len(p.usage.sets), len(sets), len(p.usage.targets), len(targets))
	}
	m.references(got)
	if p.pathRetry.Load() != 0 && p.PendingDeclarations() == 0 {
		m.t.Fatal("retirement not reported")
	}
	if !final {
		return
	}
	if got != m.want || p.PendingDeclarations() != 0 || p.cleanup != cleanupNone || p.groups.unsure {
		_, _, why := p.OutputState()
		m.t.Fatalf("after recovery got %v want %v pending %d: %s", got, m.want, p.PendingDeclarations(), why)
	}
	live := map[uint32]bool{}
	for _, entries := range []map[string]*bpf.HeadendEntry{m.v4, m.v6} {
		for _, e := range entries {
			if e.GroupId != 0 {
				live[e.GroupId] = true
			}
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

func (m *pathModel) references(got pathState) {
	p := m.p
	o := p.pathOwner()
	refs := map[uint32]int{}
	bySet := map[int]uint32{}
	var counts [2]int
	for i, k := range modelPrefixes {
		af := i / 4
		entries, owners := m.v4, m.owner4
		if af == 1 {
			entries, owners = m.v6, m.owner6
		}
		e, owner := entries[k], owners[k]
		if i == 2 && m.contested {
			if owner != "other" || e == nil || *e != (bpf.HeadendEntry{}) {
				m.t.Fatalf("lost foreign owner on %s", k)
			}
			continue
		}
		if e == nil {
			if owner != "" {
				m.t.Fatalf("owner %s without trigger %s", owner, k)
			}
			continue
		}

		if owner != p.owner {
			m.t.Fatalf("trigger %s owner %s want %s", k, owner, p.owner)
		}
		v, id := got[i], e.GroupId
		if (v == localPath || v == localPlain) && !p.strictInputs && !p.localSIDs.OwnsSID(p.owner, m.sid) {
			m.t.Fatalf("trigger %s to released SID, group %x", k, id)
		}
		if v == localPlain && e.NumSegments == 1 && e.Segments[0] == m.sid.As16() {
			continue
		}
		if v < 1 || v > 5 || o == nil || o.refs[af][headend.ID{Prefix: k}] != id || o.groups[id] == nil {
			m.t.Fatalf("missing reverse reference %s -> %x", k, id)
		}
		if other := bySet[v]; other != 0 && other != id {
			m.t.Fatalf("duplicate IDs for set %d: %x and %x", v, other, id)
		}
		bySet[v] = id
		refs[id]++
		counts[af]++
		m.identity(v)
		member := m.members[v]
		g := m.groups[id]
		if *e != (bpf.HeadendEntry{Mode: member.Entry.Mode, GroupId: id}) || g.NumPaths != 1 || g.Primary != 1 || g.Flags != 1 || len(m.entries[id]) != 1 || *m.entries[id][0] != member.Entry {
			m.t.Fatalf("wrong policy for %s", k)
		}
		if probes := m.probes[id]; len(probes) != 1 || probes[0].PathIndex != 0 || probes[0].Dst != member.Dst || !slices.Equal(probes[0].Segments, member.Transit) {
			m.t.Fatalf("wrong probes for %s: %v", k, probes)
		}
	}
	if o == nil {
		return
	}
	for id, g := range o.groups {
		if refs[id] != g.refs {
			m.t.Fatalf("group %x has %d refs want %d", id, g.refs, refs[id])
		}
	}
	if counts != o.probed || len(o.refs[0]) != counts[0] || len(o.refs[1]) != counts[1] {
		m.t.Fatalf("reverse count mismatch: %v want %v", o.probed, counts)
	}
}

func (m *pathModel) settle() {
	m.foreign(false)
	m.recover()
	m.expire()
	for range 4 {
		m.retry()
	}
	if m.releasing {
		m.t.Fatal("withdrawal did not finish")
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

// Some walks start at a harder boundary. Vary the values, families,
// conflict, failure position and recovery order, then continue with the
// same random operations. No case copies the result back into the ledger.
func (m *pathModel) boundary(r *rand.Rand) {
	p := m.p
	a := 1 + r.IntN(5)
	b := a%5 + 1
	af := AddressFamily(r.IntN(2))
	key := 1 << r.IntN(2)
	staged := r.IntN(2) == 0
	switch r.IntN(9) {
	case 0, 1:
		if p.strictInputs {
			m.step(10, 0, 0)
			blocked := 4
			switch r.IntN(3) {
			case 0:
				m.foreign(true)
			case 1:
				blocked = 2
				m.step(23, 0, 0)
			case 2:
				m.step(14, 0, 0)
			}
			m.strictEdit(a, blocked)
			m.strictEdit(b, 1)
		} else {
			// Leave room for two unheld entries. A failed write can leave
			// just the first of them installed behind the overlay.
			m.family(AFv4, a, 4, false)
			m.takeover(true, staged)
			m.step(12, triggerPut, r.IntN(3))
			m.skip = r.IntN(3)
			m.family(AFv4, localPath+r.IntN(2), 3, staged)
			m.step(20, 0, 0)
		}
	case 2:
		if p.strictInputs {
			m.step(10, 0, 0)
			m.foreign(true)
			m.revision++
			c := &v1.PluginApplyChunk{DesiredRevision: m.revision}
			for i, v := range []int{a, b} {
				c.ForwardingHeadends = append(c.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile", Entry: m.entry(2+i, v)})
			}
			if err := putComposition(p, c); !errors.As(err, new(*QuotaError)) {
				m.t.Fatalf("composition conflict masked quota: %v", err)
			}
		} else {
			m.family(af, a, key, false)
			m.takeover(true, false)
			m.step(12, triggerDelete, r.IntN(3))
			m.expire()
			m.recover()
			if m.installed() != (pathState{}) {
				m.t.Fatal("expiry retry lost")
			}
		}
	case 3:
		if p.strictInputs {
			m.step(10, 0, 0)
			m.strictEdit(a, 3)
			m.step(23, 0, 0)
			m.strictEdit(b, 3)
		} else {
			m.family(AFv4, a, key, false)
			m.failScan = true
			m.lostOwner = staged
			m.step(12, triggerPut, 0)
			if staged {
				m.left = 0
			}
			err := commitPaths(p, AFv4, m.entry(2, localPath))
			if err == nil || !p.pathOwner().repair {
				m.t.Fatal("expected interrupted repair", err)
			}
			m.want = pathState{}
			if staged {
				m.step(20, 0, 0)
			} else {
				m.recover()
			}
		}
	case 4:
		if !p.strictInputs {
			m.family(af, a, key, false)
			m.takeover(true, false)
			p.BeginInstance()
			i := int(af)*4 + key%2
			e := m.entry(i, b)
			e.Vrf = testVRF
			m.vrfs.ids = nil
			if err := commitPaths(p, af, e); err != nil {
				m.t.Fatal(err)
			}
			if err := p.Publish(); err == nil {
				m.t.Fatal("missing VRF succeeded")
			}
			m.want[i] = b
			m.step(12, triggerDelete, r.IntN(3))
			m.expire()
			m.recover()
			m.check(false)
		}
	case 5:
		if !p.strictInputs {
			// Keep only persistent group records and kernel entries.
			p.paths.store = newTestStore(m.t)
			m.family(af, a, key, false)
			clear(m.probes)
			p.paths = &pathPool{maps: m, prober: m, store: p.paths.store}
			if err := p.paths.seed(); err != nil {
				m.t.Fatal(err)
			}
			if o := p.pathOwner(); o == nil || len(o.refs[af]) != 1 || o.probed[af] != 1 {
				m.t.Fatal("cold pool lost the trigger")
			}
			m.takeover(staged, true)
			m.p.paths.store = nil
		}
	case 6, 7:
		if p.strictInputs {
			m.strictEdit(a, key)
		} else {
			m.family(af, a, key, false)
		}
		m.step(12, groupDelete+2*r.IntN(2), 2)
		if p.strictInputs {
			m.strictEdit(0, key)
		} else {
			m.family(af, 0, 0, staged)
		}
		if m.left != 2 || p.PendingDeclarations() != 1 || p.pathRetry.Load() <= time.Now().UnixNano() {
			m.t.Fatalf("missing retirement backoff, faults left %d", m.left)
		}
		switch r.IntN(4) {
		case 0:
			m.left = 0
			if err := p.Flush(); err != nil || p.PendingDeclarations() != 0 {
				m.t.Fatalf("flush failed to pay debt: %v", err)
			}
		case 1:
			if p.strictInputs {
				m.step(20, a, 0)
			} else {
				m.takeover(staged, false)
			}
		case 2:
			if p.strictInputs {
				if _, err := p.PruneOutOfScope(context.Background()); err != nil {
					m.t.Fatal(err)
				}
			} else {
				m.family(af, b, key, staged)
			}
			if m.left != 2 {
				m.t.Fatal("early retirement")
			}
		case 3:
			if m.clock {
				time.Sleep(time.Until(time.Unix(0, p.pathRetry.Load())) - time.Nanosecond)
				p.RetryPending()
				if m.left != 2 {
					m.t.Fatal("retry before deadline")
				}
				time.Sleep(time.Nanosecond)
				p.RetryPending()
				if m.left != 1 {
					m.t.Fatal("missed deadline")
				}
			}
		}
	case 8:
		if p.strictInputs {
			m.strictEdit(a, 3)
			m.foreign(true)
			m.step(10, 0, 0)
			m.strictEdit(b, 7)
		} else {
			m.family(AFv4, a, key, false)
			m.family(AFv6, localPath, key, false)
			m.takeover(true, false)
			m.family(AFv4, localPath, key, false)
			m.step(12, triggerDelete, r.IntN(3))
			m.step(20, 0, 0)
		}
	}
}

func TestHeadendPathModel(t *testing.T) {
	first, _ := strconv.Atoi(os.Getenv("VINBERO_PATH_SEED"))
	n, _ := strconv.Atoi(os.Getenv("VINBERO_PATH_SEQUENCES"))
	if n == 0 {
		n = 600
	}
	t.Logf("seeds %d..%d", first, first+n-1)
	for seed := first; seed < first+n; seed++ {
		walk := func(t *testing.T) {
			r := rand.New(rand.NewPCG(uint64(seed), 733))
			m := newPathModel(t, seed%2 == 0)
			m.clock = seed%4 < 2
			var trace []int
			defer func() {
				if t.Failed() {
					t.Logf("seed %d steps (operation, set, mask): %v", seed, trace)
				}
			}()
			if seed%3 != 0 {
				m.boundary(r)
				m.check(false)
			}
			for range 40 {
				op, v, mask := r.IntN(24), r.IntN(6), r.IntN(8)
				trace = append(trace, op*100+v*10+mask)
				m.step(op, v, mask)
				m.check(false)
			}
			m.settle()
		}
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			if seed%4 < 2 {
				synctest.Test(t, walk)
			} else {
				walk(t)
			}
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

func TestHeadendPathWaitingKeys(t *testing.T) {
	for _, wait := range []string{"owner", "VRF", "pool"} {
		t.Run(wait, func(t *testing.T) {
			m := newPathModel(t, true)
			m.step(10, 0, 0)
			key := 4
			switch wait {
			case "owner":
				m.foreign(true)
			case "VRF":
				m.step(23, 0, 0)
				key = 2
			case "pool":
				m.step(14, 0, 0)
			}
			m.strictEdit(1, key)
			m.strictEdit(2, 1)
			m.check(false)
			m.settle()
		})
	}
}

// A split component runs with the committed decision even when evaluated
// alone it would add a second set. Exercise the component writer directly
// with the previous store still in place.
func TestHeadendPathAdmittedComponent(t *testing.T) {
	m := newPathModel(t, true)
	m.step(10, 0, 0)
	m.strictEdit(1, 3)
	var changes []groupDeclared
	for i := range 2 {
		g := grp(modelPrefixes[i])
		g.Headends = []*v1.PluginHeadendEntry{m.entry(i, 2)}
		d, err := m.p.normalizeGroup(g)
		if err != nil {
			t.Fatal(err)
		}
		changes = append(changes, d)
	}
	if err := m.p.checkPathQuota(m.p.groupPathDelta(changes)); err != nil {
		t.Fatal(err)
	}
	for i := range changes {
		if err := m.p.applyProtectingLocked(changes[i:i+1], nil); err != nil {
			t.Fatal(err)
		}
		m.want[i] = 2
	}
	m.settle()
}

// A refusal leaves the surviving additions as the restart view. A later
// failed live edit must not change that view by pruning an addition or
// writing another one before it fails.
func TestHeadendPathInterruptedAfterRefusal(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mask, skip int
	}{
		{"prune before failure", 1, 0},
		{"put before failure", 3, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newPathModel(t, false)
			m.family(AFv4, 2, 4, false)
			m.takeover(true, false)
			m.family(AFv4, 2, 2, false)
			m.family(AFv6, 2, 1, false)
			m.step(10, 0, 0)
			m.family(AFv4, 1, 3, false) // refused while IPv6 uses set 2
			m.check(false)
			m.step(11, 0, 0)
			m.step(13, triggerPut, tc.skip)
			m.family(AFv4, 1, tc.mask, false)
			if m.failedKey == "" {
				t.Fatal("expected a trigger write failure")
			}
			m.check(false)
			m.settle()
		})
	}
}

// A path quota refusal cannot supersede an accepted composition, even
// when the earlier write stopped between its two triggers.
func TestHeadendPathPartialCompositionRefusal(t *testing.T) {
	m := newPathModel(t, true)
	m.step(10, 0, 0)
	commit := func(a, b int) error {
		m.revision++
		c := &v1.PluginApplyChunk{DesiredRevision: m.revision}
		for i, v := range []int{a, b} {
			c.ForwardingHeadends = append(c.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile", Entry: m.entry(i, v)})
		}
		return putComposition(m.p, c)
	}
	m.step(13, triggerPut, 1)
	if err := commit(1, 1); !acceptedWaiting(err) || m.installed() != (pathState{1}) {
		t.Fatalf("expected a partial composition, got %v, %v", m.installed(), err)
	}
	m.want = pathState{1, 1}
	m.check(false)
	if err := commit(2, 3); !errors.As(err, new(*QuotaError)) {
		t.Fatalf("expected a quota refusal, got %v", err)
	}
	m.check(false)
	m.settle()
}

// A retry may resolve a missing VRF but still be blocked by the pool.
// Resolution belongs to the write, not to a new admission of this key.
func TestHeadendPathRetryKeepsAdmission(t *testing.T) {
	m := newPathModel(t, true)
	m.step(23, 0, 0)
	m.strictEdit(1, 2)
	key := modelPrefixes[1]
	pg := m.p.admitted[key]
	if pg == nil || len(pg.v4) != 1 || pg.v4[0].VRF != 0 {
		t.Fatal("missing admission while the VRF is unavailable")
	}
	m.vrfs.ids = map[string]uint32{testVRF: 7}
	m.step(14, 0, 0)
	m.retry()
	if m.p.admitted[key] != pg || pg.v4[0].VRF != 0 {
		t.Fatal("retry replaced the admitted declaration")
	}
	m.check(false)
	m.settle()
}

// The failed withdrawal deleted an unheld addition before the rewrite
// of the held key failed. A quota refusal must not revive that addition.
func TestHeadendPathRefusalAfterSIDPrune(t *testing.T) {
	m := newPathModel(t, false)
	m.family(AFv4, 1, 4, false)
	m.takeover(true, false)
	m.step(13, triggerPut, 1)
	m.family(AFv4, localPath, 3, false)
	m.step(20, 0, 0)
	if !m.releasing || m.failedKey != modelPrefixes[2] {
		t.Fatal("expected a failed rewrite of the held key")
	}
	m.family(AFv6, localPath, 3, false)
	m.step(10, 0, 0)
	m.family(AFv4, 1, 1, false)
	m.check(false)
	m.settle()
}
