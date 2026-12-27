package cplane

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

const (
	backends = "headend_v4:16/backends"
	buckets  = "headend_v4:16/buckets"
)

type testMaps struct {
	failRead    string
	saved       MapOrder
	failRelease string
	dispatch    *fakeHeadendOps
	tables      map[string]*testMap
	log         []string
	fail        string
}
type testMap struct {
	*testMaps
	name, owner string
	live        map[string]string
}

func (f *testMaps) BindMap(owner, id string) (PluginMap, bool, error) {
	t := f.tables[id]
	if t == nil || t.owner != "" && t.owner != owner {
		return nil, false, errors.New("cannot bind")
	}
	fresh := t.owner == ""
	t.owner = owner
	return t, fresh, nil
}
func (f *testMaps) ReleaseMap(owner, id string) error {
	if f.failRelease == id {
		return errors.New("unpin failure")
	}
	if f.tables[id].owner != owner {
		return errors.New("wrong owner")
	}
	f.tables[id].owner = ""
	return nil
}
func (f *testMaps) LoadMapOrder(string) (MapOrder, error)       { return f.saved, nil }
func (f *testMaps) SaveMapOrder(_ string, order MapOrder) error { f.saved = order; return nil }
func (f *testMaps) MapOwners() map[string][]string {
	owners := map[string][]string{}
	for id, m := range f.tables {
		if m.owner != "" {
			owners[m.owner] = append(owners[m.owner], id)
		}
	}
	return owners
}

func (f *testMaps) OwnerMaps(owner string) []string {
	var ids []string
	for id, t := range f.tables {
		if t.owner == owner {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}
func (f *testMap) Shape() bpf.PluginMapShape {
	return bpf.PluginMapShape{Type: ebpf.Hash, KeySize: 1, ValueSize: 1, MaxEntries: 10}
}
func (f *testMap) Snapshot() (map[string]string, error) {
	if f.failRead == f.name {
		return nil, errors.New("snapshot failure")
	}
	return maps.Clone(f.live), nil
}
func (f *testMap) Write(add map[string]string, del []string) error {
	if len(add) != 0 {
		f.log = append(f.log, "+"+f.name)
		maps.Copy(f.live, add)
	}
	if len(del) != 0 {
		f.log = append(f.log, "-"+f.name)
		if f.fail != f.name {
			for _, k := range del {
				delete(f.live, k)
			}
		}
	}
	if f.fail == f.name {
		return errors.New("write failure")
	}
	return nil
}
func mapManager(t *testing.T, gr bool) (*Manager, *testMaps, Registration) {
	f := &testMaps{dispatch: newFakeHeadendOps(), tables: map[string]*testMap{}}
	for _, id := range []string{backends, buckets} {
		f.tables[id] = &testMap{testMaps: f, name: id, live: map[string]string{}}
	}
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(), Headend: f.dispatch, Maps: f, AwaitRestartDecision: gr, Quotas: Quotas{MaxMapEntries: 2}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	r := Registration{Name: "lb", Module: declareModule(t), Capabilities: wasm.Capabilities{wasm.CapMap: {}}, Scope: Scope{HeadendV4Slots: []uint32{16}, Maps: []string{backends, buckets}}}
	return m, f, r
}
func entry(id, key, value string) *v1.PluginMapEntry {
	return &v1.PluginMapEntry{Map: id, Key: []byte(key), Value: []byte(value)}
}
func declareMaps(p *PluginOps, entries ...*v1.PluginMapEntry) error {
	gen, err := p.ApplyBegin(uint32(mapKind))
	if err != nil {
		return err
	}
	for _, e := range entries {
		b, err := proto.Marshal(&v1.PluginApplyChunk{MapEntries: []*v1.PluginMapEntry{e}})
		if err != nil {
			return err
		}
		if err = p.ApplyPut(gen, b); err != nil {
			return err
		}
	}
	return p.ApplyCommit(gen)
}
func TestMapDeclaration(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	a, b := entry(backends, "a", "1"), entry(buckets, "b", "2")
	for range 2 {
		if err := declareMaps(p, a, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range [][]*v1.PluginMapEntry{{a, a}, {a, entry(backends, "b", "2")}, {entry(backends, "b", "22")}, {entry("other", "a", "1")}} {
		if err := declareMaps(p, bad...); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if err := declareMaps(p, entry(backends, "c", "1"), entry(buckets, "d", "2")); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.log, []string{"+" + backends, "+" + buckets, "+" + backends, "+" + buckets, "-" + buckets, "-" + backends}) {
		t.Fatal(f.log)
	}
	if err := declareMaps(p, entry(backends, "", "")); err != nil || len(f.tables[backends].live) != 0 || len(f.tables[buckets].live) != 1 {
		t.Fatalf("partial clear %v: %v", err, f.log)
	}
	wire, err := EncodeGrants(r.Capabilities, nil, nil, r.Scope)
	if err != nil {
		t.Fatal(err)
	}
	g, err := sdk.DecodeGrants(wire)
	if err != nil || !slices.Equal(g.Maps, r.Scope.Maps) {
		t.Fatalf("grants %+v %v", g, err)
	}
	r.Name = "other"
	if err = m.Register(context.Background(), r); !errors.Is(err, ErrGrantHeld) {
		t.Fatal(err)
	}
}
func TestMapPartialFailure(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	f.fail = backends
	if err := declareMaps(p, entry(backends, "a", "1"), entry(buckets, "a", "2")); !acceptedWaiting(err) {
		t.Fatalf("write returned %v", err)
	}
	if len(f.tables[buckets].live) != 0 {
		t.Fatal("wrote dependent map")
	}
	m.applyMu.Lock()
	s := p.mapOwner()
	_, wrong := s.problems["map/"+backends+"/61"]
	_, pending := s.problems["map/"+buckets+"/61"]
	deadline := s.retry
	m.applyMu.Unlock()
	if wrong || !pending {
		t.Fatal("self did not reflect the partial write")
	}
	if err := declareMaps(p, entry(backends, "a", "1"), entry(buckets, "a", "2")); !acceptedWaiting(err) {
		t.Fatalf("duplicate did not stay pending: %v", err)
	}
	m.applyMu.Lock()
	same := deadline.Equal(s.retry) && len(f.log) == 1
	m.applyMu.Unlock()
	if !same {
		t.Fatal("duplicate bypassed the retry deadline")
	}
	if err := m.Unregister(context.Background(), r.Name); err == nil || f.tables[backends].owner == "" {
		t.Fatalf("lost failed cleanup %v", err)
	}
	f.fail = ""
	if err := m.Unregister(context.Background(), r.Name); err != nil || len(f.tables[backends].live) != 0 || f.tables[backends].owner != "" {
		t.Fatalf("retry %v", err)
	}
}
func TestMapRestartAndReplacement(t *testing.T) {
	t.Run("restore order", testMapRestoreOrder)
	t.Run("restart without graceful restart", testMapStart)
	t.Run("restart during hold", testMapSecondRestart)
	m, f, r := mapManager(t, true)
	a := f.tables[backends]
	a.live["a"] = "1"
	a.owner = r.Name
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "2"), entry(backends, "b", "3")); err != nil || a.live["a"] != "1" || a.live["b"] != "3" {
		t.Fatalf("hold %v %v", a.live, err)
	}
	p = policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "4")); err != nil || a.live["a"] != "1" {
		t.Fatalf("handover %v %v", a.live, err)
	}
	m.applyMu.Lock()
	p.restoredHoldOverride = time.Millisecond
	m.applyMu.Unlock()
	m.RestartDecided()
	deadline := time.Now().Add(time.Second)
	for {
		m.applyMu.Lock()
		done := a.live["a"] == "4"
		m.applyMu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("deferred value not applied")
		}
		time.Sleep(time.Millisecond)
	}
	r.Scope.Maps = []string{buckets}
	policyRegister(t, m, r)
	if len(a.live) != 0 || a.owner != "" {
		t.Fatal("scope did not revoke map")
	}
}
func TestMapScope(t *testing.T) {
	for _, id := range []string{"headend_v4:016/backends", "endpoint:16/backends", "headend_v4:16/../m", "headend_v4:17/m"} {
		if _, err := ParseScope(ScopeSpec{Maps: []string{id}, HeadendV4Slots: []uint32{16}}); err == nil || !strings.Contains(err.Error(), "map") {
			t.Fatalf("%q %v", id, err)
		}
	}
}

func TestMapTrapAndLoss(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, strictMapRegistration(r))
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	if err := p.failInputSparing("trap"); err != nil {
		t.Fatal(err)
	}
	p.BeginInstance()
	if f.tables[backends].live["a"] != "1" {
		t.Fatal("trap cleared table")
	}
	if err := p.failInput("incomplete"); err != nil {
		t.Fatal(err)
	}
	if len(f.tables[backends].live) != 0 {
		t.Fatal("strict loss left table")
	}
}

func TestMapSilentReplacement(t *testing.T) {
	m, f, r := mapManager(t, false)
	if err := declareMaps(policyRegister(t, m, r), entry(backends, "a", "1"), entry(buckets, "b", "2")); err != nil {
		t.Fatal(err)
	}
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	m.applyMu.Lock()
	p.restoredHoldOverride = time.Nanosecond
	m.applyMu.Unlock()
	p.sweepMaps()
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if len(f.tables[buckets].live) != 0 || f.tables[backends].live["a"] != "1" {
		t.Fatalf("wrong expiry: %v", f.log)
	}
}

func TestMapStageAndPoison(t *testing.T) {
	t.Run("dependency order", testMapStageOrder)
	t.Run("charge the successor", testMapStageQuota)
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	p.mu.Lock()
	p.published = false
	p.mu.Unlock()
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	if err := declareMaps(p, entry(buckets, "b", "2")); err != nil {
		t.Fatal(err)
	}
	if len(f.log) != 0 {
		t.Fatal("applied before publication")
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	if len(f.log) != 2 {
		t.Fatal(f.log)
	}
	gen, err := p.ApplyBegin(uint32(mapKind))
	if err != nil {
		t.Fatal(err)
	}
	if p.ApplyPut(gen, []byte{0xff}) == nil || p.ApplyCommit(gen) == nil {
		t.Fatal("committed malformed transaction")
	}
}

func TestMapFailedPrune(t *testing.T) {
	t.Run("failed rollback", testMapFailedRollback)
	t.Run("prune dispatch first", testMapPruneAfterDispatch)
	m, f, r := mapManager(t, false)
	if err := declareMaps(policyRegister(t, m, r), entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	f.fail = backends
	r.Scope.Maps = []string{buckets}
	if m.Register(context.Background(), r) == nil || m.Forget(r.Name) == nil {
		t.Fatal("lost owner")
	}
	f.fail = ""
	if err := m.Unregister(context.Background(), r.Name); err != nil {
		t.Fatal(err)
	}
	if len(f.tables[backends].live) != 0 || len(f.OwnerMaps(r.Name)) != 0 {
		t.Fatal("unrestored cleanup failed")
	}
}

func TestMapManifest(t *testing.T) {
	_, _, r := mapManager(t, false)
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Save(r); err != nil {
		t.Fatal(err)
	}
	got, err := store.load(r.Name)
	if err != nil || !slices.Equal(got.Scope.Maps, r.Scope.Maps) || !got.Capabilities.Has(wasm.CapMap) {
		t.Fatalf("grants %v %v", got.Scope.Maps, err)
	}
}

func testMapStageOrder(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	p.mu.Lock()
	p.published = false
	p.mu.Unlock()
	if err := declareMaps(p, entry(backends, "a", "1"), entry(buckets, "b", "2")); err != nil {
		t.Fatal(err)
	}
	if err := declareMaps(p, entry(backends, "a", "3")); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.log, []string{"+" + backends, "+" + buckets}) || f.tables[backends].live["a"] != "3" {
		t.Fatalf("partial staged declaration changed dependency order: %v", f.log)
	}
}

func testMapPruneAfterDispatch(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	const prefix = "10.99.0.0/24"
	f.dispatch.seedV4(prefix, p.owner)
	f.dispatch.failDelete(prefix)
	r.Scope.Maps = []string{buckets}
	if err := m.Register(context.Background(), r); err == nil {
		t.Fatal("registration succeeded despite failed headend prune")
	}
	a := f.tables[backends]
	if a.owner != r.Name || a.live["a"] != "1" {
		t.Fatal("removed the backing map before the headend")
	}
	clearDeleteFailure(f.dispatch)
	if err := m.Unregister(context.Background(), r.Name); err != nil || a.owner != "" || len(a.live) != 0 {
		t.Fatalf("failed to finish cleanup: %v", err)
	}
}

func testMapFailedRollback(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		m, f, r := mapManager(t, false)
		if upgrade {
			old := r
			old.Scope.Maps = []string{backends}
			policyRegister(t, m, old)
		}
		r.Scope.Maps = append(r.Scope.Maps, "headend_v4:16/missing")
		f.failRelease = buckets
		if m.Register(context.Background(), r) == nil || f.tables[buckets].owner != r.Name {
			t.Fatal("failed rollback did not leave a binding")
		}
		f.failRelease = ""
		if err := m.Unregister(context.Background(), r.Name); err != nil || len(f.OwnerMaps(r.Name)) != 0 {
			t.Errorf("unregister after failed rollback (upgrade=%t): %v, owners %v", upgrade, err, f.OwnerMaps(r.Name))
		}
	}
}

func testMapStageQuota(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1"), entry(backends, "b", "2")); err != nil {
		t.Fatal(err)
	}
	p.BeginInstance()
	if err := declareMaps(p, entry(buckets, "c", "3")); err == nil {
		t.Fatal("same controller exceeded its quota during replay")
	}
	p = policyRegister(t, m, r)
	p.BeginInstance()
	if err := declareMaps(p, entry(buckets, "c", "3")); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := declareMaps(p, entry(backends, "", "")); err != nil || f.tables[buckets].live["c"] != "3" {
		t.Fatalf("lost the accepted set on publication: %v %v", err, f.log)
	}
}

func testMapRestoreOrder(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(buckets, "b", "1"), entry(backends, "a", "2")); err != nil {
		t.Fatal(err)
	}
	m.Close(context.Background())
	b := mapBook{registry: f}
	s, err := b.adopt(r.Name, r.Scope.Maps, false)
	if err != nil {
		t.Fatal(err)
	}
	f.log = nil
	f.fail = backends
	if _, err := s.apply(map[string]mapDiff{}); err == nil || !slices.Equal(f.log, []string{"-" + backends}) {
		t.Fatalf("lost the declaration order on restart: %v %v", err, f.log)
	}
}

func testMapStart(t *testing.T) {
	m, f, r := mapManager(t, false)
	a := f.tables[backends]
	a.owner, a.live["a"] = r.Name, "1"
	p := policyRegister(t, m, r)
	if len(f.log) != 0 || a.live["a"] != "1" {
		t.Fatal("cleared the table before the first declaration")
	}
	if err := declareMaps(p, entry(backends, "a", "2")); err != nil || a.live["a"] != "2" {
		t.Fatalf("did not replace immediately: %v", err)
	}
}

func testMapSecondRestart(t *testing.T) {
	for _, prior := range []int{2, 3} {
		m, f, r := mapManager(t, true)
		a := f.tables[backends]
		a.owner = r.Name
		a.live = rows{"a": "1", "b": "2", "c": "3"}
		f.saved = MapOrder{Names: r.Scope.Maps, Quota: prior}
		p := policyRegister(t, m, r)
		if err := declareMaps(p, entry(backends, "", "")); err != nil {
			t.Fatal(err)
		}
		if (len(a.live) == 3) != (prior == 2) {
			t.Fatalf("prior limit %d: %v", prior, a.live)
		}
	}
}

func strictMapRegistration(r Registration) Registration {
	r.Backend, r.NativeID, r.Module = BackendNative, "bgp-observer", nil
	r.Families = []bgp.Family{bgp.FamilyVPNv4}
	r.Input = customInputPolicy(1, 0)
	return r
}

func TestMapAddingInputPreservesHold(t *testing.T) {
	m, f, r := mapManager(t, true)
	a := f.tables[backends]
	a.owner, a.live["a"] = r.Name, "1"
	p := policyRegister(t, m, r)
	if err := m.Register(context.Background(), strictMapRegistration(r)); !errors.Is(err, ErrInputPolicyHeld) {
		t.Fatalf("changed a held input policy: %v", err)
	}
	if err := declareMaps(p, entry(backends, "a", "2")); err != nil || a.live["a"] != "1" {
		t.Fatalf("adding input dropped the restart hold: %v %v", err, f.log)
	}
}

func TestMapRetryDuringStrictCleanup(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, strictMapRegistration(r))
	f.fail = backends
	if err := declareMaps(p, entry(backends, "a", "1"), entry(buckets, "a", "2")); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	const prefix = "10.99.0.0/24"
	f.dispatch.seedV4(prefix, p.owner)
	f.dispatch.failDelete(prefix)
	if err := p.failInput("lost"); err == nil {
		t.Fatal("expected incomplete cleanup")
	}
	m.applyMu.Lock()
	f.fail = ""
	p.mapOwner().retry = time.Now().Add(-time.Second)
	m.applyMu.Unlock()
	p.sweepMaps()
	m.applyMu.Lock()
	written := len(f.tables[buckets].live) > 0
	m.applyMu.Unlock()
	if written {
		t.Fatal("retried a stale declaration during strict cleanup")
	}
	clearDeleteFailure(f.dispatch)
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
}

func TestMapRetryAdoption(t *testing.T) {
	for _, gr := range []bool{false, true} {
		m, f, r := mapManager(t, gr)
		a := f.tables[backends]
		a.owner, a.live["a"] = r.Name, "1"
		f.failRead = backends
		if m.Register(context.Background(), r) == nil {
			t.Fatal("ignored failed read")
		}
		f.failRead = ""
		p := policyRegister(t, m, r)
		if len(f.log) != 0 || a.live["a"] != "1" {
			t.Fatal("retry discarded pinned entries")
		}
		if err := declareMaps(p, entry(backends, "a", "2")); err != nil || (a.live["a"] == "1") != gr {
			t.Fatalf("wrong hold after retry: %v %v", err, f.log)
		}
	}
}

func TestMapRetryReducedQuota(t *testing.T) {
	m, f, r := mapManager(t, true)
	a := f.tables[backends]
	a.owner = r.Name
	a.live = rows{"a": "1", "b": "2", "c": "3"}
	f.saved = MapOrder{Names: r.Scope.Maps, Quota: 3}
	f.fail = backends
	policyRegister(t, m, r)
	m.Close(context.Background())
	next, f2, r2 := mapManager(t, true)
	a2 := f2.tables[backends]
	a2.owner, a2.live, f2.saved = a.owner, maps.Clone(a.live), f.saved
	policyRegister(t, next, r2)
	if len(a.live) != 3 || len(a2.live) != 0 {
		t.Fatalf("restart protected an over-quota set: %v %v", a.live, a2.live)
	}
}

func TestMapReplacementAfterFailedRollback(t *testing.T) {
	m, f, r := mapManager(t, false)
	old := r
	old.Scope = testScope()
	old.Capabilities = wasm.Capabilities{wasm.CapHeadend: {}}
	policyRegister(t, m, old)
	r.Scope.Maps = []string{backends, "headend_v4:16/missing"}
	f.failRelease = backends
	if m.Register(context.Background(), r) == nil || f.tables[backends].owner != r.Name {
		t.Fatal("expected failed acquisition and rollback")
	}
	f.failRelease = ""
	policyRegister(t, m, old)
	if f.tables[backends].owner != "" {
		t.Fatal("replacement left an unused reservation")
	}
}
func TestMapQuotaDenial(t *testing.T) {
	m, _, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1"), entry(backends, "b", "2")); err != nil {
		t.Fatal(err)
	}
	err := declareMaps(p, entry(buckets, "c", "3"))
	var denied interface{ Denied() bool }
	if !errors.As(err, &denied) || !denied.Denied() {
		t.Errorf("quota error %T %v does not signal Denied", err, err)
	}
}

// Lose input with dispatch still installed, then fail to read a newly
// granted map. Neither installed nor pending entries may survive the retry.
func TestMapStrictLossAcrossFailedTakeover(t *testing.T) {
	m, f, r := mapManager(t, false)
	r = strictMapRegistration(r)
	r.Scope.Maps = []string{backends}
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	const prefix = "10.99.0.0/24"
	f.dispatch.seedV4(prefix, p.owner)
	f.dispatch.failDelete(prefix)
	if err := p.failInput("lost"); err == nil {
		t.Fatal("expected incomplete cleanup")
	}
	r.Scope.Maps = []string{backends, buckets}
	f.failRead = buckets
	if err := m.Register(t.Context(), r); err == nil || !strings.Contains(err.Error(), "snapshot failure") {
		t.Fatalf("expected failed adoption, got %v", err)
	}
	clearDeleteFailure(f.dispatch)
	f.failRead = ""
	policyRegister(t, m, r)
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if len(f.tables[backends].live) != 0 || m.isFlushPending(r.Name) {
		t.Fatalf("unfinished strict cleanup: %v", f.log)
	}
}

func TestMapOmittedRows(t *testing.T) {
	f := &testMaps{}
	large := rows{}
	for i := range 100_000 {
		large[strconv.Itoa(i)] = "x"
	}
	s := &mapOwner{order: []string{backends}, tables: map[string]*mapState{
		backends: {table: &testMap{testMaps: f, name: backends, live: rows{}}, declared: large},
	}}
	if _, err := s.apply(map[string]mapDiff{}); err != nil {
		t.Fatal(err)
	}
	s.order = append(s.order, buckets)
	s.tables[buckets] = &mapState{table: &testMap{testMaps: f, name: buckets, live: rows{}}, declared: rows{"a": "1"}}
	changes := map[string]mapDiff{}
	if _, err := s.apply(changes); err != nil {
		t.Fatal(err)
	}
	compared := 0
	for _, d := range changes {
		compared += len(d.want)
	}
	if compared != 1 {
		t.Fatalf("compared %d declared rows, want 1", compared)
	}
}

func TestMapTrapCleanupAcrossFailedTakeover(t *testing.T) {
	m, f, r := mapManager(t, false)
	r = strictMapRegistration(r)
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	const prefix = "10.99.0.0/24"
	f.dispatch.seedV4(prefix, p.owner)
	f.dispatch.failDelete(prefix)
	if err := p.failInputSparing("trap"); err == nil {
		t.Fatal("expected incomplete cleanup")
	}
	if err := m.Register(t.Context(), r); err == nil || !m.isFlushPending(r.Name) {
		t.Fatalf("lost the dispatch cleanup after a trap: %v", err)
	}
	clearDeleteFailure(f.dispatch)
	policyRegister(t, m, r)
	if m.isFlushPending(r.Name) || f.tables[backends].live["a"] != "1" {
		t.Fatal("the retry must finish cleanup and keep the declaration")
	}
}

// A drop of an identified route allows a successor to spare other groups.
// A later strict loss, even during a flush that spares maps, must survive.
func TestMapIncomingCleanupScope(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		ops, f, _ := lossOps(t, loss)
		ops.noteInputLoss()
		if ops.handoverCleanup() != cleanupNone {
			t.Fatalf("%s: escalated an identified drop to owner removal", loss)
		}
		if err := ops.cleanupInput(); err != nil {
			t.Fatal(err)
		}
		f.seedV4("10.0.0.1/32", ops.owner)
		f.beforeDelete = func(string) { ops.noteStrictInputLoss() }
		if err := ops.flush(cleanupSpare, false); err != nil {
			t.Fatal(err)
		}
		if ops.handoverCleanup() != cleanupFull {
			t.Fatalf("%s: a partial flush acknowledged strict cleanup", loss)
		}
	}
}

// Only adoption and an uncertain write need a new snapshot. A guest
// restart and a same-owner takeover both have the previous declaration.
func TestMapProgramUpdates(t *testing.T) {
	m, f, r := mapManager(t, false)
	p := policyRegister(t, m, r)
	row := entry(backends, "a", "1")
	if err := declareMaps(p, row); err != nil {
		t.Fatal(err)
	}
	live := f.tables[backends].live
	live["a"], live["x"] = "2", "3"
	f.failRead = backends
	if err := p.failInputSparing("trap"); err != nil {
		t.Fatal(err)
	}
	p.BeginInstance()
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := declareMaps(p, row); err != nil || live["a"] != "2" {
		t.Fatalf("guest restart: %v, %v", live, err)
	}
	p = policyRegister(t, m, r)
	if err := declareMaps(p, row); err != nil || live["a"] != "2" || live["x"] != "3" {
		t.Fatalf("takeover: %v, %v", live, err)
	}
	f.failRead, f.fail = "", backends
	if err := declareMaps(p, row, entry(backends, "b", "4")); !acceptedWaiting(err) {
		t.Fatalf("expected failed write, got %v", err)
	}
	m.applyMu.Lock()
	f.fail = ""
	m.applyMu.Unlock()
	if err := declareMaps(p, row); err != nil || !maps.Equal(live, rows{"a": "1"}) {
		t.Fatalf("read-back: %v, %v", live, err)
	}
}

type stopDuringAdoption struct {
	*testMaps
	stop func()
}

func (f *stopDuringAdoption) OwnerMaps(owner string) []string {
	if f.stop != nil {
		f.stop()
	}
	return f.testMaps.OwnerMaps(owner)
}

func TestSRPolicyStopBeforeAdoption(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	f := &stopDuringAdoption{testMaps: &testMaps{}}
	m.mapBook.registry = f
	r := strictMapRegistration(policyReg(t))
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	p := policyRegister(t, m, r)
	w.failure(errors.New("cannot install"))
	if err := declarePolicies(p, candidate(100)); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	f.stop = func() {
		m.markPluginDead(m.plugins[r.Name])
		w.mu.Lock()
		w.fail, w.refuseDelete = nil, true
		w.mu.Unlock()
	}
	stoppedBeforeTakeover(t, m.Register(t.Context(), r))
	w.check(t, 0, "")
}

func TestMapStopDuringHandover(t *testing.T) {
	m, f, r := mapManager(t, false)
	r = strictMapRegistration(r)
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	p := policyRegister(t, m, r)
	f.fail = backends
	if err := declareMaps(p, entry(backends, "a", "1"), entry(buckets, "a", "2")); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	f.dispatch.seedV4("10.1.0.0/24", p.owner)
	stopped := false
	f.dispatch.beforeDelete = func(string) {
		stopped = true
		m.markPluginDead(m.plugins[r.Name])
		f.fail = buckets
	}
	if err := m.Register(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if !stopped || slices.Contains(f.log, "+"+buckets) {
		t.Fatalf("stopped %v, writes %v, buckets %v", stopped, f.log, f.tables[buckets].live)
	}
}

// A stopped plugin without an input policy normally keeps its state for
// inspection. It cannot keep what an earlier unregister already revoked.
func TestMapStopDuringAdoptionAfterUnregister(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	f := &stopDuringAdoption{testMaps: &testMaps{tables: map[string]*testMap{}}}
	f.tables[backends] = &testMap{testMaps: f.testMaps, name: backends, live: rows{}}
	m.mapBook.registry = f
	r := policyReg(t)
	r.Backend, r.NativeID, r.Module = BackendNative, "bgp-observer", nil
	r.Capabilities[wasm.CapMap] = struct{}{}
	r.Scope.HeadendV4Slots, r.Scope.Maps = []uint32{16}, []string{backends}
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	w.failure(errors.New("failed withdrawal"))
	if err := m.Unregister(t.Context(), r.Name); err == nil {
		t.Fatal("expected failed withdrawal")
	}
	w.failure(nil)
	r.Scope.SRPolicyColors = []string{"200"}
	f.stop = func() { m.markPluginDead(m.plugins[r.Name]) }
	stoppedBeforeTakeover(t, m.Register(t.Context(), r))
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if len(f.tables[backends].live) != 0 || len(w.live) != 0 {
		t.Fatalf("retained map %v candidates %v", f.tables[backends].live, w.live)
	}
}

// When a replacement interrupts a recoverable restart, it must prune
// dispatch while preserving the registration's standing declaration.
func TestMapTrapInterruptedByTakeover(t *testing.T) {
	m, f, r := mapManager(t, false)
	r = strictMapRegistration(r)
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	p := policyRegister(t, m, r)
	if err := declareMaps(p, entry(backends, "a", "1")); err != nil {
		t.Fatal(err)
	}
	old := m.plugins[r.Name]
	f.dispatch.seedV4("10.1.0.0/24", p.owner)
	entered, release := make(chan struct{}), make(chan struct{})
	f.dispatch.beforeDelete = func(string) {
		close(entered)
		<-release
	}
	if !old.worker.submitBarrier(func() { old.worker.onFail(errors.New("trap")) }) {
		t.Fatal("worker stopped")
	}
	waitEntered(t, entered)
	done := make(chan error, 1)
	go func() { done <- m.Register(t.Context(), r) }()
	waitFor(t, "new controller", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.plugins[r.Name] != old
	})
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if f.dispatch.countV4() != 0 || f.tables[backends].live["a"] != "1" {
		t.Fatalf("dispatch after trap: %d, map %v", f.dispatch.countV4(), f.tables[backends].live)
	}
}
