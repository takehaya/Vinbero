package cplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := NewStore(filepath.Join(t.TempDir(), "plugins"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	return s
}

func storedRegistration(t *testing.T) Registration {
	t.Helper()
	return Registration{
		Name:         "declare",
		Module:       declareModule(t),
		Families:     []bgp.Family{bgp.FamilyVPNv4},
		Behaviors:    []uint16{0x8001},
		Capabilities: testCaps(), Scope: testScope(),
		TickInterval: 250 * time.Millisecond,
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s := newTestStore(t)
	want := storedRegistration(t)
	if err := s.Save(want); err != nil {
		t.Fatalf("save: %v", err)
	}

	got, err := s.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("stored %d registrations, want 1", len(got))
	}
	r := got[0]
	if r.Name != want.Name {
		t.Errorf("name = %q, want %q", r.Name, want.Name)
	}
	if len(r.Module) != len(want.Module) {
		t.Errorf("module is %d bytes, want %d", len(r.Module), len(want.Module))
	}
	if len(r.Families) != 1 || r.Families[0] != bgp.FamilyVPNv4 {
		t.Errorf("families = %v", r.Families)
	}
	if len(r.Behaviors) != 1 || r.Behaviors[0] != 0x8001 {
		t.Errorf("behaviors = %v", r.Behaviors)
	}
	if !r.Capabilities.Has(wasm.CapHeadend) {
		t.Errorf("capabilities = %v, want the saved set", r.Capabilities.Names())
	}
	if r.TickInterval != 250*time.Millisecond {
		t.Errorf("tick interval = %s, want 250ms", r.TickInterval)
	}
	// The scope is half of the grant. A plugin restored with its
	// capabilities and without its scope comes back able to declare
	// nothing; restored the other way round it comes back able to write
	// where it was never allowed.
	if strings.Join(r.Scope.Locators, ",") != strings.Join(want.Scope.Locators, ",") {
		t.Errorf("locators = %v, want %v", r.Scope.Locators, want.Scope.Locators)
	}
	if strings.Join(r.Scope.VRFs, ",") != strings.Join(want.Scope.VRFs, ",") {
		t.Errorf("VRFs = %v, want %v", r.Scope.VRFs, want.Scope.VRFs)
	}
	if strings.Join(r.Scope.HeadendPrefixStrings(), ",") !=
		strings.Join(want.Scope.HeadendPrefixStrings(), ",") {
		t.Errorf("headend prefixes = %v, want %v",
			r.Scope.HeadendPrefixStrings(), want.Scope.HeadendPrefixStrings())
	}
	if len(r.Scope.EndpointSlots) != len(want.Scope.EndpointSlots) {
		t.Errorf("endpoint slots = %v, want %v", r.Scope.EndpointSlots, want.Scope.EndpointSlots)
	}
}

// Saving the same name again replaces what was there, so an upgrade does
// not leave the previous module behind to be restored later.
func TestStoreSaveReplaces(t *testing.T) {
	s := newTestStore(t)
	reg := storedRegistration(t)
	if err := s.Save(reg); err != nil {
		t.Fatalf("first save: %v", err)
	}
	reg.Behaviors = []uint16{0x8002}
	if err := s.Save(reg); err != nil {
		t.Fatalf("second save: %v", err)
	}
	got, err := s.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 1 || len(got[0].Behaviors) != 1 || got[0].Behaviors[0] != 0x8002 {
		t.Fatalf("stored %+v, want only the second save", got)
	}
}

func TestStoreRemove(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save(storedRegistration(t)); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := s.Remove("declare"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	got, err := s.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("store still holds %d registrations", len(got))
	}
	// Removing what is not there is how unregistering a plugin the store
	// never held has to behave.
	if err := s.Remove("declare"); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
}

// A bundle name is the file name too, so a name that could leave the
// directory must be refused rather than written wherever it points.
func TestStoreRefusesUnsafeNames(t *testing.T) {
	s := newTestStore(t)
	for _, name := range []string{"../escape", "with/slash", ".hidden", ""} {
		if err := s.Save(Registration{Name: name, Module: []byte{0}}); err == nil {
			t.Errorf("name %q was accepted", name)
		}
		if err := s.Remove(name); err == nil {
			t.Errorf("removing name %q was accepted", name)
		}
	}
}

// A manifest from a format this daemon does not write is reported rather
// than misread.
func TestStoreRefusesAnUnknownManifestVersion(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save(storedRegistration(t)); err != nil {
		t.Fatalf("save: %v", err)
	}
	path := filepath.Join(s.Dir(), "declare.json")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	bumped := bytes.Replace(body, []byte(`"version": 2`), []byte(`"version": 99`), 1)
	if bytes.Equal(bumped, body) {
		t.Fatalf("could not find the version field in %s", body)
	}
	if err := os.WriteFile(path, bumped, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if _, err := s.List(); err == nil {
		t.Fatal("a manifest from an unknown version was accepted")
	}
}

// A nil store is the "no persistence" configuration, and every call has
// to be safe on it so the manager needs no branch of its own.
func TestNilStoreIsSafe(t *testing.T) {
	var s *Store
	if err := s.Save(Registration{Name: "declare"}); err != nil {
		t.Errorf("save on a nil store: %v", err)
	}
	if err := s.Remove("declare"); err != nil {
		t.Errorf("remove on a nil store: %v", err)
	}
	got, err := s.List()
	if err != nil || got != nil {
		t.Errorf("list on a nil store = (%v, %v)", got, err)
	}
}

// The point of the store: a plugin registered before a restart is running
// after it, without anyone re-pushing it.
func TestManagerRestoresFromTheStore(t *testing.T) {
	store := newTestStore(t)
	src := newFakeSource()
	first, _ := newTestManagerWithStore(t, src, store)
	if err := first.Register(context.Background(), storedRegistration(t)); err != nil {
		t.Fatalf("register: %v", err)
	}
	first.Close(context.Background())

	// A new daemon: fresh manager, same store.
	src2 := newFakeSource()
	second, ops := newTestManagerWithStore(t, src2, store)
	if err := second.Restore(context.Background()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if names := second.List(); len(names) != 1 || names[0] != "declare" {
		t.Fatalf("after restore the manager runs %v, want the stored plugin", names)
	}
	// And it is really running: an event reaches it and it declares.
	src2.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
	waitDelivered(t, second, "declare")
	if ops.countV4() != 1 {
		t.Fatalf("the restored plugin declared %d entries, want 1", ops.countV4())
	}
}

// Unregistering is what tells the store to forget: a plugin an operator
// took away must not come back on the next restart.
func TestUnregisterRemovesFromTheStore(t *testing.T) {
	store := newTestStore(t)
	src := newFakeSource()
	m, _ := newTestManagerWithStore(t, src, store)
	if err := m.Register(context.Background(), storedRegistration(t)); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := m.Unregister(context.Background(), "declare"); err != nil {
		t.Fatalf("unregister: %v", err)
	}
	got, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("the store still holds %d registrations", len(got))
	}
}

func TestUnregisterStoreFailureRemainsRetryable(t *testing.T) {
	store := newTestStore(t)
	src := newFakeSource()
	claims := newFakeClaims()
	m, ops := newTestManagerWithStoreAndClaims(t, src, store, claims)
	if err := m.Register(context.Background(), storedRegistration(t)); err != nil {
		t.Fatalf("register: %v", err)
	}
	src.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
	waitDelivered(t, m, "declare")
	if ops.countV4() != 1 {
		t.Fatal("setup: plugin did not declare forwarding state")
	}

	// A nonempty directory makes manifest removal fail even as root.
	manifestPath := store.manifestPath("declare")
	savedManifest := filepath.Join(t.TempDir(), "declare.json")
	if err := os.Rename(manifestPath, savedManifest); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(manifestPath, 0o700); err != nil {
		t.Fatal(err)
	}
	blocker := filepath.Join(manifestPath, "blocker")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Unregister(context.Background(), "declare"); err == nil {
		t.Fatal("unregister reported success despite failing to remove the manifest")
	}
	if st, ok := m.StatsFor("declare"); !ok || !st.Dead {
		t.Fatal("failed unregister must remain visible as a stopped, retryable registration")
	}
	if !claims.claimed("declare") {
		t.Fatal("failed unregister released the behavior claim before durable removal")
	}
	if ops.countV4() != 0 {
		t.Fatal("unregister did not flush owned state before removing the manifest")
	}

	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(manifestPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(savedManifest, manifestPath); err != nil {
		t.Fatal(err)
	}
	if err := m.Unregister(context.Background(), "declare"); err != nil {
		t.Fatalf("retry unregister: %v", err)
	}
	if _, ok := m.StatsFor("declare"); ok || claims.claimed("declare") {
		t.Fatal("successful retry retained the registration or behavior claim")
	}
	m.Close(context.Background())
	restarted, _ := newTestManagerWithStore(t, newFakeSource(), store)
	if err := restarted.Restore(context.Background()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if names := restarted.List(); len(names) != 0 {
		t.Fatalf("restart restored unregistered plugins: %v", names)
	}
}

// Shutting the daemon down is not unregistering, so the store keeps what
// it had and the next start brings it back.
func TestCloseKeepsTheStore(t *testing.T) {
	store := newTestStore(t)
	src := newFakeSource()
	m, _ := newTestManagerWithStore(t, src, store)
	if err := m.Register(context.Background(), storedRegistration(t)); err != nil {
		t.Fatalf("register: %v", err)
	}
	m.Close(context.Background())
	got, err := store.List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("close left %d registrations in the store, want 1", len(got))
	}
}

// An upgrade must never leave one registration's settings paired with
// another's module. The manifest names the module file, so replacing the
// manifest is what switches versions -- and until it does, the old pair is
// still intact on disk.
func TestUpgradeKeepsManifestAndModuleTogether(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	first := Registration{Name: "p", Module: []byte("module-v1"), Config: []byte("v1")}
	if err := s.Save(first); err != nil {
		t.Fatalf("save v1: %v", err)
	}
	v1Manifest, err := s.readManifest("p")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}

	second := Registration{Name: "p", Module: []byte("module-v2"), Config: []byte("v2")}
	if err := s.Save(second); err != nil {
		t.Fatalf("save v2: %v", err)
	}
	v2Manifest, err := s.readManifest("p")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if v1Manifest.Module == v2Manifest.Module {
		t.Fatal("the upgrade wrote over the module the old manifest named")
	}
	// The superseded file is gone, so an upgrade does not accumulate one
	// module per version forever.
	if _, err := os.Stat(filepath.Join(dir, v1Manifest.Module)); !os.IsNotExist(err) {
		t.Errorf("the superseded module is still on disk: %v", err)
	}

	got, err := s.load("p")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if string(got.Module) != "module-v2" || string(got.Config) != "v2" {
		t.Fatalf("loaded module %q with config %q, want the v2 pair",
			got.Module, got.Config)
	}
}

// A manifest written before the store named its module still resolves: it
// refers to the single <name>.wasm the store used to keep.
func TestLegacyManifestWithoutAModuleNameStillLoads(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := s.Save(Registration{Name: "p", Module: []byte("legacy")}); err != nil {
		t.Fatalf("save: %v", err)
	}
	m, err := s.readManifest("p")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	// Rewrite it the way the older store did: module beside the manifest
	// under the plugin's own name, and no module field.
	if err := os.Rename(filepath.Join(dir, m.Module), s.modulePath("p")); err != nil {
		t.Fatalf("rename: %v", err)
	}
	m.Module = ""
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := os.WriteFile(s.manifestPath("p"), body, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	got, err := s.load("p")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if string(got.Module) != "legacy" {
		t.Fatalf("module = %q, want the legacy file's contents", got.Module)
	}
}

// One unreadable manifest must not take the rest with it. Stopping at the
// first would leave every plugin later in the order unregistered while the
// state it wrote is still pinned in the maps, owned by nobody.
func TestListReturnsWhatItCouldReadAlongsideTheError(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	for _, name := range []string{"aaa", "zzz"} {
		if err := s.Save(Registration{Name: name, Module: []byte(name)}); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
	}
	// "mmm" sorts between them, so a scan that stops at it would drop zzz.
	if err := os.WriteFile(filepath.Join(dir, "mmm.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad manifest: %v", err)
	}

	regs, err := s.List()
	if err == nil {
		t.Fatal("a corrupt manifest was not reported")
	}
	var names []string
	for _, reg := range regs {
		names = append(names, reg.Name)
	}
	if len(names) != 2 || names[0] != "aaa" || names[1] != "zzz" {
		t.Fatalf("List returned %v, want both readable plugins", names)
	}
}

// A registration whose module is gone will fail to restore, and its
// codepoints are exactly the ones that must stay claimed: nothing
// implements them, so the built-in appliers must not be handed those
// routes. Reserving through List would read the modules, drop this
// registration from the list, and reserve nothing for it.
func TestClaimsAreReservedEvenWhenTheModuleIsGone(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := s.Save(Registration{
		Name: "broken", Module: []byte("module"), Behaviors: []uint16{0x8001},
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	m, err := s.readManifest("broken")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, m.Module)); err != nil {
		t.Fatalf("remove module: %v", err)
	}

	// The registration is unusable, and List says so.
	if regs, err := s.List(); err == nil || len(regs) != 0 {
		t.Fatalf("List returned %d registrations and error %v, want none and an error", len(regs), err)
	}

	claims, err := s.ListClaims()
	if err != nil {
		t.Fatalf("ListClaims: %v", err)
	}
	if len(claims) != 1 || claims[0].Name != "broken" || len(claims[0].Behaviors) != 1 {
		t.Fatalf("ListClaims returned %v, want the broken plugin's behavior", claims)
	}
}

// The module name comes off disk, and a path is not a name. A manifest
// pointing outside the store would have the daemon read a file it should
// not, and delete it on the next upgrade.
func TestManifestCannotNameAModuleOutsideTheStore(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if err := s.Save(Registration{Name: "p", Module: []byte("real")}); err != nil {
		t.Fatalf("save: %v", err)
	}

	// A file the store has no business touching, beside its directory.
	outside := filepath.Join(filepath.Dir(dir), "elsewhere.wasm")
	if err := os.WriteFile(outside, []byte("not ours"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	m, err := s.readManifest("p")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	m.Module = "../elsewhere.wasm"
	body, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := os.WriteFile(s.manifestPath("p"), body, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	if _, err := s.load("p"); err == nil {
		t.Fatal("a manifest naming a module outside the store was loaded")
	}
	// Saving over it must not take the outside file with it.
	if err := s.Save(Registration{Name: "p", Module: []byte("new")}); err != nil {
		t.Fatalf("save: %v", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("the save deleted a file outside the store: %v", err)
	}
}

// A module belonging to another plugin is refused too: the name is part of
// what makes the file this registration's.
func TestManifestCannotNameAnotherPluginsModule(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	for _, name := range []string{"a", "b"} {
		if err := s.Save(Registration{Name: name, Module: []byte(name)}); err != nil {
			t.Fatalf("save %s: %v", name, err)
		}
	}
	bManifest, err := s.readManifest("b")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	aManifest, err := s.readManifest("a")
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	aManifest.Module = bManifest.Module
	body, err := json.Marshal(aManifest)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := os.WriteFile(s.manifestPath("a"), body, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if _, err := s.load("a"); err == nil {
		t.Fatal("a manifest naming another plugin's module was loaded")
	}
}

// Bundle names may contain a dot, so a store that rejected one when
// resolving the module would let a plugin register and then fail to come
// back -- which is the one thing the store exists to prevent.
func TestAModuleForADottedPluginNameRoundTrips(t *testing.T) {
	s := newTestStore(t)
	reg := Registration{Name: "acl.v2", Module: []byte("module"), Behaviors: []uint16{0x8001}}
	if err := s.Save(reg); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.load("acl.v2")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if string(got.Module) != "module" {
		t.Fatalf("module = %q, want what was saved", got.Module)
	}
	claims, err := s.ListClaims()
	if err != nil {
		t.Fatalf("ListClaims: %v", err)
	}
	if len(claims) != 1 || claims[0].Name != "acl.v2" {
		t.Fatalf("ListClaims returned %v, want the dotted plugin", claims)
	}
}

// A restore inherits the state its predecessor pinned in the maps, so a
// stored scope that no longer covers all of it has to prune on the way
// back, not only on an in-process re-register.
func TestRestoreRemovesStateTheStoredScopeDoesNotCover(t *testing.T) {
	src := newFakeSource()
	store := newTestStore(t)
	m, ops := newTestManagerWithStore(t, src, store)

	// State a previous run left behind under this plugin's owner. One
	// prefix the stored scope will cover, one it will not.
	owner := bpf.OwnerPluginBundle("declare")
	if _, err := ApplyHeadendSet(ops, m.leases, owner, AFv4, []HeadendDesired{
		{TriggerPrefix: "10.7.0.0/24", Entry: &bpf.HeadendEntry{Mode: 1, NumSegments: 1}},
		{TriggerPrefix: "10.9.0.0/24", Entry: &bpf.HeadendEntry{Mode: 1, NumSegments: 1}},
	}, unlimited); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// A coherent stored registration -- headend only, scoped to a prefix
	// that covers one of the two entries. checkScopeCoversCapabilities
	// would refuse an empty scope with a capability, so the scope has to
	// actually name what the capability needs.
	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapHeadend)})
	if err != nil {
		t.Fatalf("caps: %v", err)
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.7.0.0/16"}})
	if err != nil {
		t.Fatalf("scope: %v", err)
	}
	reg := Registration{
		Name:         "declare",
		Module:       declareModule(t),
		Capabilities: caps,
		Scope:        scope,
	}
	if err := store.Save(reg); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := m.Restore(context.Background()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	held, err := OwnedHeadendEntries(ops, owner, AFv4)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(held) != 1 || held[0].TriggerPrefix != "10.7.0.0/24" {
		t.Fatalf("held %+v, want only the prefix the stored scope covers", held)
	}
}

// A manifest written before scopes existed is a version this daemon does
// not write, so restoring it is refused rather than run under an empty
// scope that would prune the forwarding state it wrote. The state stays
// pinned and the plugin lands in the unrestored set.
func TestRestoreRefusesAPreScopeManifest(t *testing.T) {
	src := newFakeSource()
	store := newTestStore(t)
	claims := newFakeClaims()
	m, ops := newTestManagerWithStoreAndClaims(t, src, store, claims)

	owner := bpf.OwnerPluginBundle("declare")
	if _, err := ApplyHeadendSet(ops, m.leases, owner, AFv4, []HeadendDesired{{
		TriggerPrefix: "10.9.0.0/24",
		Entry:         &bpf.HeadendEntry{Mode: 1, NumSegments: 1},
	}}, unlimited); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// Write a manifest at the previous version, with no scope block, the
	// way the pre-scope build did.
	writePreScopeManifest(t, store, "declare", declareModule(t))

	// The daemon reserves stored behaviors before it builds anything, so a
	// route carrying one is withheld from the built-in appliers even for a
	// plugin that never starts. A refused manifest whose behaviors are still
	// listed must keep that reservation, not release it.
	if err := m.ReserveClaims(); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if !claims.claimed("declare") {
		t.Fatalf("the stored behavior was not reserved before restore")
	}

	// Restore returns the aggregated load error, but does not treat it as
	// fatal: the state stays pinned and the plugin is recorded unrestored.
	if err := m.Restore(context.Background()); err == nil {
		t.Fatal("restore did not report the unloadable manifest")
	}
	held, err := OwnedHeadendEntries(ops, owner, AFv4)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(held) != 1 {
		t.Fatalf("held %+v, want the pinned entry left in place", held)
	}
	unrestored := m.Unrestored()
	if len(unrestored) != 1 || unrestored[0].Name != "declare" {
		t.Fatalf("unrestored = %+v, want the refused plugin", unrestored)
	}
	// The behaviors carry through so an operator can see which codepoints are
	// held on behalf of a plugin that will not start.
	if len(unrestored[0].Behaviors) != 1 || unrestored[0].Behaviors[0] != 0x8001 {
		t.Errorf("unrestored behaviors = %v, want the reserved codepoint", unrestored[0].Behaviors)
	}
	// The reservation survives the refused restore: releasing it would let a
	// route carrying the codepoint reach the built-in appliers.
	if !claims.claimed("declare") {
		t.Error("the refused manifest released its behavior reservation")
	}
}

// writePreScopeManifest writes a version-1 manifest (no scope block) and its
// module, mimicking what the build before this change left on disk.
func writePreScopeManifest(t *testing.T, store *Store, name string, module []byte) {
	t.Helper()
	moduleFile := name + "-preScope.wasm"
	if err := os.WriteFile(filepath.Join(store.Dir(), moduleFile), module, 0o600); err != nil {
		t.Fatalf("write module: %v", err)
	}
	body := fmt.Sprintf(`{"version":1,"name":%q,"behaviors":[32769],"capabilities":["headend"],"module":%q,"saved_at":"2026-01-01T00:00:00Z"}`,
		name, moduleFile)
	if err := os.WriteFile(filepath.Join(store.Dir(), name+".json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

// A registration is validated before anything is written, so a refused one
// leaves the store exactly as it found it.
func TestStoreRefusesInvalidRegistrationsBeforeWriting(t *testing.T) {
	cases := []struct {
		name    string
		reg     Registration
		wantErr string
	}{
		{
			name:    "native without identity",
			reg:     Registration{Name: "p", Backend: BackendNative},
			wantErr: "cplane store: invalid native identity",
		},
		{
			name: "native with a module",
			reg: Registration{Name: "p", Backend: BackendNative, Module: []byte("m"),
				NativeID: "id", NativeVersion: "v", NativeIdentity: "i"},
			wantErr: "cplane store: invalid native identity",
		},
		{
			name:    "unknown backend",
			reg:     Registration{Name: "p", Backend: "elf"},
			wantErr: `cplane store: unknown backend "elf"`,
		},
		{
			name:    "wasm with native identity",
			reg:     Registration{Name: "p", Module: []byte("m"), NativeID: "id"},
			wantErr: "cplane store: WASM registration has native identity",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestStore(t)
			err := s.Save(tc.reg)
			if err == nil {
				t.Fatalf("save accepted %+v", tc.reg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want %q", err, tc.wantErr)
			}
			entries, err := os.ReadDir(s.Dir())
			if err != nil {
				t.Fatalf("read store: %v", err)
			}
			for _, e := range entries {
				// The store's own bookkeeping exists before any save.
				if e.Name() == "local-sids" || e.Name() == "local-sids.version" {
					continue
				}
				t.Errorf("a refused registration wrote %q", e.Name())
			}
		})
	}
}

// Replacing a module leaves no trace of the superseded one, so an upgrade
// does not accumulate a file per version.
func TestStoreSaveRemovesTheSupersededModule(t *testing.T) {
	s := newTestStore(t)
	if err := s.Save(Registration{Name: "p", Module: []byte("module-v1")}); err != nil {
		t.Fatalf("first save: %v", err)
	}
	superseded := filepath.Join(s.Dir(), moduleFileName("p", []byte("module-v1")))
	if err := s.Save(Registration{Name: "p", Module: []byte("module-v2")}); err != nil {
		t.Fatalf("second save: %v", err)
	}
	if _, err := os.Stat(superseded); !os.IsNotExist(err) {
		t.Errorf("the superseded module is still on disk: %v", err)
	}
}

// Saving the same bytes again names the same module, which is already the
// one the manifest refers to: it must not be deleted.
func TestStoreSaveKeepsTheModuleTheManifestStillNames(t *testing.T) {
	s := newTestStore(t)
	reg := Registration{Name: "p", Module: []byte("module-v1")}
	if err := s.Save(reg); err != nil {
		t.Fatalf("first save: %v", err)
	}
	if err := s.Save(reg); err != nil {
		t.Fatalf("second save: %v", err)
	}
	kept := filepath.Join(s.Dir(), moduleFileName("p", []byte("module-v1")))
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("the module the manifest names was removed: %v", err)
	}
	if _, err := s.load("p"); err != nil {
		t.Fatalf("load after re-save: %v", err)
	}
}

// A module that cannot be written fails the save before the manifest is
// touched, so a restart sees no registration at all.
func TestStoreSaveReportsAModuleWriteFailure(t *testing.T) {
	s := newTestStore(t)
	// A directory where the module file has to go makes the final rename
	// fail, whatever the process's privileges.
	target := filepath.Join(s.Dir(), moduleFileName("p", []byte("module")))
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("block the module path: %v", err)
	}
	err := s.Save(Registration{Name: "p", Module: []byte("module")})
	if err == nil {
		t.Fatal("save reported success despite failing to write the module")
	}
	if !strings.Contains(err.Error(), `cplane store: write module for "p"`) {
		t.Fatalf("error = %q, want a module write failure", err)
	}
	if _, statErr := os.Stat(s.manifestPath("p")); !os.IsNotExist(statErr) {
		t.Errorf("a failed module write left a manifest behind: %v", statErr)
	}
}

// A manifest that cannot be written fails the save after the module landed.
// The module is left behind: it is what the next successful save reuses,
// and nothing refers to it.
func TestStoreSaveReportsAManifestWriteFailureAndKeepsTheModule(t *testing.T) {
	s := newTestStore(t)
	if err := os.Mkdir(s.manifestPath("p"), 0o700); err != nil {
		t.Fatalf("block the manifest path: %v", err)
	}
	err := s.Save(Registration{Name: "p", Module: []byte("module")})
	if err == nil {
		t.Fatal("save reported success despite failing to write the manifest")
	}
	if !strings.Contains(err.Error(), `cplane store: write manifest for "p"`) {
		t.Fatalf("error = %q, want a manifest write failure", err)
	}
	module := filepath.Join(s.Dir(), moduleFileName("p", []byte("module")))
	if _, statErr := os.Stat(module); statErr != nil {
		t.Errorf("the module written before the manifest was removed: %v", statErr)
	}
}

// A current-version manifest that parses but whose module will not load must
// still surface its scope, so the grant it holds stays reserved against
// another plugin while its state is pinned. Deleting the module file after a
// Save reproduces the missing-.wasm case.
func TestUnloadableManifestCarriesItsScope(t *testing.T) {
	store := newTestStore(t)
	scope := mustScope(t, ScopeSpec{
		Locators: []string{"main"}, VRFs: []string{testVRF},
		HeadendPrefixes: []string{"10.0.0.0/16"},
		HeadendV4Slots:  []uint32{16}, HeadendV6Slots: []uint32{16},
		EndpointSlots: []uint32{32},
	})
	if err := store.Save(Registration{
		Name: "declare", Module: declareModule(t),
		Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: scope,
	}); err != nil {
		t.Fatalf("save: %v", err)
	}
	// Remove the module so load fails after the manifest (and its scope) parse.
	entries, _ := os.ReadDir(store.Dir())
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".wasm") {
			if err := os.Remove(filepath.Join(store.Dir(), e.Name())); err != nil {
				t.Fatalf("remove module: %v", err)
			}
		}
	}

	un := store.Unloadable()
	if len(un) != 1 || un[0].Name != "declare" {
		t.Fatalf("Unloadable() = %+v, want the plugin whose module is gone", un)
	}
	// The scope came through, so its grant can be reserved.
	if err := un[0].Scope.CheckHeadend(AFv4, "10.0.7.0/24", 16); err != nil {
		t.Errorf("the unloadable manifest lost its headend grant: %v", err)
	}
	if len(un[0].Scope.Locators) != 1 || un[0].Scope.Locators[0] != "main" {
		t.Errorf("the unloadable manifest lost its locators: %v", un[0].Scope.Locators)
	}
}

func TestStoreHostGrantVersion(t *testing.T) {
	for _, scope := range []Scope{
		{Observe: []string{"link:svc0"}},
		{AdvertisePrefixes: []string{anycastPrefix}},
		{Observe: []string{"link:svc0"}, AdvertisePrefixes: []string{anycastPrefix}, SRPolicyColors: []string{"42"}},
	} {
		s := newTestStore(t)
		reg := storedRegistration(t)
		reg.Scope = scope
		if scope.hasSRPolicyScope() {
			reg.Backend, reg.NativeID, reg.NativeVersion, reg.NativeIdentity, reg.Module = BackendNative, "native", "1", "id", nil
		}
		if err := s.Save(reg); err != nil {
			t.Fatal(err)
		}
		m, err := s.readManifest(reg.Name)
		if err != nil || m.Version != 7 {
			t.Fatalf("scope %+v: version %d, err %v", scope, m.Version, err)
		}
		check := func(got Scope) {
			t.Helper()
			if !slices.Equal(got.Observe, scope.Observe) || !slices.Equal(got.AdvertisePrefixes, scope.AdvertisePrefixes) {
				t.Fatalf("lost host grants: %+v", got)
			}
		}
		got, err := s.load(reg.Name)
		if err != nil {
			t.Fatal(err)
		}
		check(got.Scope)
		m.Backend = "unsupported"
		writeLoadManifest(t, s, reg.Name, m)
		bad := s.Unloadable()
		if len(bad) != 1 {
			t.Fatal(bad)
		}
		check(bad[0].Scope)
	}
}

func TestStorePreservesSmallCallTimeout(t *testing.T) {
	s := newTestStore(t)
	reg := storedRegistration(t)
	for _, d := range []time.Duration{0, time.Nanosecond, 2500 * time.Microsecond} {
		reg.Limits.CallTimeout = d
		if err := s.Save(reg); err != nil {
			t.Fatal(err)
		}
		got, err := s.List()
		if err != nil || len(got) != 1 {
			t.Fatalf("read saved plugin: %v, count %d", err, len(got))
		}
		want := d.Truncate(time.Millisecond)
		if d > 0 && want == 0 {
			want = time.Millisecond
		}
		if got[0].Limits.CallTimeout != want {
			t.Errorf("saved %v, restored %v, want %v", d, got[0].Limits.CallTimeout, want)
		}
	}
}
