package cplane

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// pinnedFakeSIDOps is fakeSIDOps with the aux side of the map layer: the aux
// entry each dispatch entry points at and who allocated it, as
// *bpf.MapOperations keeps them. It stands for the pinned maps a restarted
// daemon finds.
type pinnedFakeSIDOps struct {
	*fakeSIDOps
	auxMu    sync.Mutex
	aux      map[uint32]bpf.SidAuxEntry
	auxOwner map[uint32]string
	readErr  error // when set, GetSidAux fails
}

func newPinnedFakeSIDOps() *pinnedFakeSIDOps {
	return &pinnedFakeSIDOps{
		fakeSIDOps: newFakeSIDOps(),
		aux:        map[uint32]bpf.SidAuxEntry{},
		auxOwner:   map[uint32]string{},
	}
}

func (f *pinnedFakeSIDOps) CreateSidFunctionAs(prefix string, e *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error {
	if err := f.fakeSIDOps.CreateSidFunctionAs(prefix, e, aux, owner, id); err != nil {
		return err
	}
	if aux != nil {
		f.auxMu.Lock()
		f.aux[uint32(e.AuxIndex)] = *aux
		f.auxOwner[uint32(e.AuxIndex)] = bpf.AuxOwnerBuiltin
		f.auxMu.Unlock()
	}
	return nil
}

func (f *pinnedFakeSIDOps) GetSidAux(index uint32) (*bpf.SidAuxEntry, error) {
	f.auxMu.Lock()
	defer f.auxMu.Unlock()
	if f.readErr != nil {
		return nil, f.readErr
	}
	a := f.aux[index]
	return &a, nil
}

func (f *pinnedFakeSIDOps) AuxIndexOwner(index uint32) string {
	f.auxMu.Lock()
	defer f.auxMu.Unlock()
	return f.auxOwner[index]
}

// restartFixture is one daemon run over shared pinned maps and one store:
// each restart reopens the inventory and starts with an empty grant map,
// as the grant map is not pinned.
type restartFixture struct {
	t       *testing.T
	store   *Store
	maps    *pinnedFakeSIDOps
	grants  *fakeGrantOps
	resolve func(string) (uint32, error)
	set     *LocalSIDSet
	changes int
	// now, when set, is each run's clock from before the inventory is
	// read, as the daemon's is.
	now func() time.Time
}

func newRestartFixture(t *testing.T) *restartFixture {
	f := &restartFixture{t: t, store: newTestStore(t), maps: newPinnedFakeSIDOps(), resolve: decapResolver}
	f.start()
	return f
}

// start begins a daemon run: a fresh tracker over the reopened inventory
// and a fresh grant map.
func (f *restartFixture) start() {
	f.t.Helper()
	f.store = reopenInventory(f.t, f.store)
	f.grants = newFakeGrantOps()
	f.maps.grants = f.grants
	f.set = NewLocalSIDSet(inventoryAllocator(f.t), f.maps, f.grants,
		byIfindex(func(name string) (uint32, error) { return f.resolve(name) }))
	if f.now != nil {
		f.set.now = f.now
	}
	if err := f.set.enablePersistence(f.store); err != nil {
		f.t.Fatal(err)
	}
	f.changes = 0
	f.set.SetChangeHook(func(string, []uint16) error { f.changes++; return nil })
	f.maps.resetLog()
}

func (f *restartFixture) apply(want []LocalSID) []AllocatedSID {
	f.t.Helper()
	got, _, err := f.set.Apply(ownerA, want, unlimited)
	if err != nil {
		f.t.Fatalf("apply: %v", err)
	}
	return got
}

func (f *restartFixture) inventory() []byte {
	f.t.Helper()
	body, err := os.ReadFile(filepath.Join(f.store.Dir(), "local-sids", "state.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	return body
}

func adoptDeclaration() []LocalSID {
	return []LocalSID{
		{Name: "decap", Locator: "main", Slot: 33, AuxRaw: []byte{1, 2, 3}, DecapVRF: "tenant-a"},
		{Name: "plain", Locator: "main", Slot: 34},
		{Name: "wide", Locator: "main", Slot: 35, ArgumentLen: 16},
	}
}

func byName(sids []AllocatedSID, name string) AllocatedSID {
	for _, s := range sids {
		if s.Name == name {
			return s
		}
	}
	return AllocatedSID{}
}

// After a restart, a redeclaration that asks for exactly what the earlier
// run installed keeps the pinned entries: nothing is deleted or written to
// sid_function_map, the inventory is not rewritten, and only the decap
// grant goes into this run's (empty) grant map, keyed by the pinned aux
// index. The SID then serves as before.
func TestRestartAdoptsIdenticalPinnedSIDs(t *testing.T) {
	f := newRestartFixture(t)
	want := adoptDeclaration()
	before := f.apply(want)

	f.start()
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("a SID from the inventory answered before its redeclaration")
	}
	inventory := f.inventory()
	got, res, err := f.set.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	if ops := f.maps.log(); len(ops) != 0 {
		t.Fatalf("identical redeclaration wrote the dispatch map: %v", ops)
	}
	if res.Created != 0 || res.Updated != len(want) {
		t.Fatalf("result %+v, want %d kept", res, len(want))
	}
	if !bytes.Equal(f.inventory(), inventory) {
		t.Fatal("adoption rewrote the inventory")
	}
	for _, w := range want {
		b, g := byName(before, w.Name), byName(got, w.Name)
		if g.SID != b.SID || g.auxIndex != b.auxIndex || g.stranded {
			t.Errorf("%s: adopted %+v, earlier run %+v", w.Name, g, b)
		}
	}
	decap := byName(got, "decap")
	if f.grants.grants[decap.auxIndex] != 42 || f.grants.count() != 1 {
		t.Fatalf("grants %v, want only %d=42", f.grants.grants, decap.auxIndex)
	}
	sid, _, ok := f.set.DecapSID(ownerA, "tenant-a")
	if !ok || sid != decap.SID {
		t.Fatalf("DecapSID = %s, %v; want %s", sid, ok, decap.SID)
	}
	if !f.set.OwnsSID(ownerA, byName(got, "wide").SID) {
		t.Fatal("adopted argument SID is not owned")
	}
	if f.changes == 0 {
		t.Fatal("adoption did not run the change hook")
	}
	// Once adopted, a redeclaration is the ordinary no-op.
	f.apply(want)
	if ops := f.maps.log(); len(ops) != 0 {
		t.Fatalf("second redeclaration wrote the dispatch map: %v", ops)
	}

	// The next restart adopts again: nothing it does is durable.
	f.start()
	again := f.apply(want)
	if ops := f.maps.log(); len(ops) != 0 {
		t.Fatalf("second restart wrote the dispatch map: %v", ops)
	}
	if byName(again, "decap").auxIndex != decap.auxIndex || f.grants.grants[decap.auxIndex] != 42 {
		t.Fatalf("second restart: %+v, grants %v", byName(again, "decap"), f.grants.grants)
	}
}

// A redeclaration that differs from what the earlier run installed, at the
// same address, is removed and installed again, as before: only an identical
// one is kept. (One that moves the address is handed over:
// TestHandoverAfterRestart.)
func TestRestartReinstallsChangedDeclaration(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*LocalSID)
	}{
		{"aux", func(s *LocalSID) { s.AuxRaw = []byte{9} }},
		{"slot", func(s *LocalSID) { s.Slot = 40 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRestartFixture(t)
			want := adoptDeclaration()[:1]
			before := f.apply(want)
			prefix := before[0].dispatchPrefix()

			f.start()
			tc.change(&want[0])
			got := f.apply(want)
			ops := f.maps.log()
			if len(ops) != 2 || ops[0] != "delete "+prefix || ops[1] != "create "+got[0].dispatchPrefix() {
				t.Fatalf("ops %v, want delete %s then create", ops, prefix)
			}
			if got[0].SID != before[0].SID || got[0].stranded {
				t.Fatalf("reinstalled %+v, earlier %+v", got[0], before[0])
			}
		})
	}
}

// When the pinned state is not exactly what installing the declaration
// would write, the entry is not adopted.
func TestRestartDoesNotAdoptDifferingPinnedState(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(f *restartFixture, prefix string, auxIndex uint32)
		wantOps func(prefix string) []string
	}{
		{"entry gone", func(f *restartFixture, prefix string, _ uint32) {
			f.maps.mu.Lock()
			delete(f.maps.entries, prefix)
			delete(f.maps.owners, prefix)
			f.maps.mu.Unlock()
		}, func(prefix string) []string { return []string{"create " + prefix} }},
		{"other action", func(f *restartFixture, prefix string, _ uint32) {
			f.maps.mu.Lock()
			f.maps.entries[prefix].Action = 36
			f.maps.mu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
		{"flavor set", func(f *restartFixture, prefix string, _ uint32) {
			f.maps.mu.Lock()
			f.maps.entries[prefix].Flavor = 1
			f.maps.mu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
		{"ownerless", func(f *restartFixture, prefix string, _ uint32) {
			f.maps.mu.Lock()
			delete(f.maps.owners, prefix)
			f.maps.mu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
		{"aux bytes", func(f *restartFixture, _ string, auxIndex uint32) {
			f.maps.auxMu.Lock()
			f.maps.aux[auxIndex] = *bpf.NewSidAuxPluginRaw([]byte{1, 2, 4})
			f.maps.auxMu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
		{"aux tail", func(f *restartFixture, _ string, auxIndex uint32) {
			raw := make([]byte, bpf.SidAuxPluginRawMax)
			copy(raw, []byte{1, 2, 3})
			raw[bpf.SidAuxPluginRawMax-1] = 7
			f.maps.auxMu.Lock()
			f.maps.aux[auxIndex] = *bpf.NewSidAuxPluginRaw(raw)
			f.maps.auxMu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
		{"aux owned by a plugin slot", func(f *restartFixture, _ string, auxIndex uint32) {
			f.maps.auxMu.Lock()
			f.maps.auxOwner[auxIndex] = bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, 33)
			f.maps.auxMu.Unlock()
		}, func(prefix string) []string { return []string{"delete " + prefix, "create " + prefix} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRestartFixture(t)
			want := adoptDeclaration()[:1]
			before := f.apply(want)
			prefix := before[0].dispatchPrefix()

			f.start()
			tc.mutate(f, prefix, before[0].auxIndex)
			got := f.apply(want)
			if ops := f.maps.log(); !slices.Equal(ops, tc.wantOps(prefix)) {
				t.Fatalf("ops %v, want %v", ops, tc.wantOps(prefix))
			}
			if got[0].SID != before[0].SID || got[0].stranded || f.grants.grants[got[0].auxIndex] != 42 {
				t.Fatalf("installed %+v, grants %v", got[0], f.grants.grants)
			}
		})
	}
}

// A failed read of the pinned state, or a decap VRF that does not resolve
// yet, fails the declaration with nothing removed: the earlier run's entry
// keeps forwarding, and the retry adopts it.
func TestRestartAdoptionFailureKeepsPinnedEntry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fail  func(f *restartFixture)
		clear func(f *restartFixture)
	}{
		{"aux read", func(f *restartFixture) { f.maps.readErr = errors.New("map read failed") },
			func(f *restartFixture) { f.maps.readErr = nil }},
		{"VRF resolve", func(f *restartFixture) {
			f.resolve = func(string) (uint32, error) { return 0, errors.New("vrf not there yet") }
		}, func(f *restartFixture) { f.resolve = decapResolver }},
		{"grant write", func(f *restartFixture) { f.grants.putErr = errors.New("grant map full") },
			func(f *restartFixture) { f.grants.putErr = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRestartFixture(t)
			want := adoptDeclaration()[:1]
			before := f.apply(want)
			prefix := before[0].dispatchPrefix()

			f.start()
			tc.fail(f)
			if _, _, err := f.set.Apply(ownerA, want, unlimited); err == nil {
				t.Fatal("apply succeeded")
			}
			if ops := f.maps.log(); len(ops) != 0 {
				t.Fatalf("a failed adoption wrote the dispatch map: %v", ops)
			}
			if _, present := f.maps.entryFor(prefix); !present {
				t.Fatal("the pinned entry was removed")
			}
			if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
				t.Fatal("a SID whose adoption failed answered")
			}
			tc.clear(f)
			got := f.apply(want)
			if ops := f.maps.log(); len(ops) != 0 || got[0].auxIndex != before[0].auxIndex {
				t.Fatalf("retry: ops %v, %+v", ops, got[0])
			}
			if f.grants.grants[got[0].auxIndex] != 42 {
				t.Fatalf("retry grants %v", f.grants.grants)
			}
		})
	}
}

// A plugin that does not come back declares nothing: its SIDs stay
// unconfirmed and are not served. A name it drops when it does come back is
// removed, with the change hook first, while the names it keeps are adopted.
func TestRestartWithoutRedeclarationStaysUnconfirmed(t *testing.T) {
	f := newRestartFixture(t)
	want := adoptDeclaration()
	before := f.apply(want)

	f.start()
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("an unredeclared SID answered")
	}
	for _, s := range before {
		if f.set.OwnsSID(ownerA, s.SID) {
			t.Fatalf("an unredeclared SID %s is owned", s.SID)
		}
		if _, present := f.maps.entryFor(s.dispatchPrefix()); !present {
			t.Fatalf("an unredeclared SID %s lost its pinned entry", s.SID)
		}
	}

	keep := []LocalSID{want[0], want[2]}
	got, res, err := f.set.Apply(ownerA, keep, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	dropped := byName(before, "plain").dispatchPrefix()
	if ops := f.maps.log(); !slices.Equal(ops, []string{"delete " + dropped}) {
		t.Fatalf("ops %v, want only the dropped name deleted", ops)
	}
	if res.Pruned != 1 || res.Updated != 2 || len(got) != 2 {
		t.Fatalf("result %+v, got %d", res, len(got))
	}
}

// Adoption keys on the slot number; whether that slot holds a program is
// still checked before the SID is served.
func TestRestartAdoptedSIDStillNeedsItsSlot(t *testing.T) {
	f := newRestartFixture(t)
	want := adoptDeclaration()[:1]
	f.apply(want)

	f.start()
	ready := false
	f.set.SetEndpointSlotChecker(func(slot uint32) bool { return ready && slot == 33 })
	got := f.apply(want)
	if ops := f.maps.log(); len(ops) != 0 {
		t.Fatalf("ops %v", ops)
	}
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("an adopted SID answered with its slot empty")
	}
	ready = true
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != got[0].SID {
		t.Fatalf("DecapSID = %s, %v once the slot holds a program", sid, ok)
	}
}

// A tracker whose map layer cannot read aux entries (an embedder's
// SIDFunctionOps) keeps the remove-then-install behaviour.
func TestRestartWithoutAuxReaderReinstalls(t *testing.T) {
	store := newTestStore(t)
	maps, grants := newFakeSIDOps(), newFakeGrantOps()
	first := persistentSet(t, store, inventoryAllocator(t), maps, grants, decapResolver)
	want := adoptDeclaration()[:1]
	out, _, err := first.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	maps.resetLog()
	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), maps, newFakeGrantOps(), decapResolver)
	if _, _, err := next.Apply(ownerA, want, unlimited); err != nil {
		t.Fatal(err)
	}
	prefix := out[0].dispatchPrefix()
	if ops := maps.log(); !slices.Equal(ops, []string{"delete " + prefix, "create " + prefix}) {
		t.Fatalf("ops %v", ops)
	}
}

// The daemon's restart, through the manager: a stored plugin is restored
// over the earlier run's pinned maps, and once WaitRestored returns its
// claimed-behavior SID already resolves -- adopted, with no dispatch write,
// and granted in this run's grant map -- so the VRF it serves can be
// advertised before the neighbors are added. A grant write that fails at
// first is retried within the wait; one that keeps failing ends the wait
// at its bound with the pinned entry untouched.
func TestRestoredPluginAdoptsItsSIDBeforeWaitRestoredReturns(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failFor   time.Duration // grant writes fail for this long after the restore; <0: always
		bound     time.Duration
		wantReady bool
	}{
		{"identical", 0, 5 * time.Second, true},
		{"transient grant failure", 300 * time.Millisecond, 5 * time.Second, true},
		{"grant keeps failing", -1, 600 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testRestoredPluginAdoption(t, tc.failFor, tc.bound, tc.wantReady)
		})
	}
}

func testRestoredPluginAdoption(t *testing.T, failFor, bound time.Duration, wantReady bool) {
	ctx := context.Background()
	store := newTestStore(t)
	maps := newPinnedFakeSIDOps()
	locators := func() *locator.Manager {
		m := locator.NewManager()
		if err := m.Add(&locator.Locator{
			Name: "main", Prefix: netip.MustParsePrefix("fd00:1::/48"),
			BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
			Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
		}); err != nil {
			t.Fatal(err)
		}
		return m
	}
	run := func(store *Store, grants *fakeGrantOps) *Manager {
		maps.grants = grants
		m, err := NewManager(exampleManagerConfig(ManagerConfig{
			Source: newFakeSource(), Claims: demux.NewClaimRegistry(nil), Headend: newFakeHeadendOps(),
			Locators: locators(), SIDFunctions: maps, EndtVRFGrants: grants,
			ResolveVRF:        byIfindex(func(string) (uint32, error) { return 7, nil }),
			EncapSource:       testEncapSource,
			LocatorInfo:       testLocators(),
			VRFBindings:       testBindings(),
			EndpointSlotReady: func(slot uint32) bool { return slot == 32 },
			Store:             store,
		}))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	first := run(store, newFakeGrantOps())
	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Register(ctx, exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t),
		Config:    []byte(fmt.Sprintf(`{"schema_version":1,"routing":{"decap_vrf":%q}}`, testVRF)),
		Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
	})); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, first, "custom-behavior")
	sid, _, ok := first.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !ok {
		t.Fatal("the plugin's SID did not resolve in the first run")
	}
	first.Close(ctx)

	maps.resetLog()
	grants := newFakeGrantOps()
	if failFor != 0 {
		grants.putErr = errors.New("grant map busy")
	}
	if failFor > 0 {
		timer := time.AfterFunc(failFor, func() {
			grants.mu.Lock()
			grants.putErr = nil
			grants.mu.Unlock()
		})
		defer timer.Stop()
	}
	restarted := run(reopenInventory(t, store), grants)
	defer restarted.Close(ctx)
	if err := restarted.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if got := restarted.WaitRestored(ctx, bound); got != wantReady {
		t.Fatalf("WaitRestored = %v, want %v", got, wantReady)
	}
	if waited := time.Since(started); waited > bound+time.Second {
		t.Fatalf("waited %s, bound %s", waited, bound)
	}
	if ops := maps.log(); len(ops) != 0 {
		t.Fatalf("the restore rewrote the dispatch map: %v", ops)
	}
	got, _, ok := restarted.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !wantReady {
		if ok {
			t.Fatal("a SID whose grant could not be written resolved")
		}
		return
	}
	if !ok || got != sid {
		t.Fatalf("after WaitRestored the SID resolves as (%s, %v), want %s", got, ok, sid)
	}
	if grants.count() != 1 {
		t.Fatalf("grants in the restarted run: %v", grants.grants)
	}
}

// WaitRestored is bounded: a plugin that has not handled what it was given
// does not hold the start beyond the bound, and a cancelled start stops
// waiting.
func TestWaitRestoredIsBounded(t *testing.T) {
	m := &Manager{plugins: map[string]*plugin{}}
	w := &worker{}
	w.submitted = 1
	m.plugins["slow"] = &plugin{name: "slow", worker: w, ops: &PluginOps{}}
	start := time.Now()
	if m.WaitRestored(context.Background(), 20*time.Millisecond) {
		t.Fatal("a plugin that never caught up was reported restored")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the wait was not bounded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if m.WaitRestored(ctx, time.Hour) {
		t.Fatal("a cancelled wait was reported complete")
	}
	forceGeneration(m.plugins["slow"].ops, genDeadKept)
	if !m.WaitRestored(context.Background(), time.Millisecond) {
		t.Fatal("a dead plugin held the wait")
	}
}

// One plugin whose declaration never applies does not keep the wait from
// retrying another's: every restored plugin is retried on each pass, so the
// one with a transient failure is applied within the bound whichever the
// manager looks at first.
func TestWaitRestoredRetriesEveryPlugin(t *testing.T) {
	held := func(t *testing.T, retry func(*PluginOps)) *plugin {
		t.Helper()
		ops, err := NewPluginOps(PluginOpsConfig{
			Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
			Capabilities: testCaps(), Guard: testGuard(),
		})
		if err != nil {
			t.Fatal(err)
		}
		ops.pending = map[v1.PluginApplyKind]*applyTxn{v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID: {}}
		w := newWorker("held", zap.NewNop(), nil, func(error) {}, func(*v1.PluginEventStatus) {}, nil, 0,
			func() { retry(ops) })
		t.Cleanup(w.close)
		return &plugin{worker: w, ops: ops}
	}
	for attempt := 0; attempt < 6; attempt++ {
		var retries atomic.Int32
		recovers := held(t, func(ops *PluginOps) {
			if retries.Add(1) >= 2 {
				ops.mu.Lock()
				ops.pending = nil
				ops.mu.Unlock()
			}
		})
		m := &Manager{plugins: map[string]*plugin{
			"stuck":    held(t, func(*PluginOps) {}),
			"recovers": recovers,
		}}
		if m.WaitRestored(context.Background(), 700*time.Millisecond) {
			t.Fatal("a plugin whose declaration never applied was reported restored")
		}
		if n := recovers.ops.PendingDeclarations(); n != 0 {
			t.Fatalf("attempt %d: the recovering plugin still holds %d declarations after %d retries", attempt, n, retries.Load())
		}
	}
}
