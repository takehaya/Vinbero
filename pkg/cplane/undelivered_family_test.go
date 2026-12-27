package cplane

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"google.golang.org/protobuf/proto"
)

// storeFiles reads every file of a plugin store directory.
func storeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := os.ReadFile(path)
		out[path] = string(body)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// withUnicastGrant adds to p a grant that is well formed for a unicast family
// and names ipv4_unicast.
func withUnicastGrant(p *v1.CplaneInputPolicy) *v1.CplaneInputPolicy {
	p = proto.Clone(p).(*v1.CplaneInputPolicy)
	p.Contexts[0].Grants = append(p.Contexts[0].Grants, &v1.CplaneInputGrant{
		Families: []string{"ipv4_unicast"}, Prefixes: []string{"0.0.0.0/0"}, Peers: []string{"192.0.2.1"},
	})
	return p
}

// A registration that subscribes to a family no plugin receives, or names one
// in an input grant, is refused before anything is touched. The request here
// upgrades a running plugin and drops a behavior, so going on with the
// subscription would replace its claims and withdraw the exports of the dropped
// behavior; its module is not WASM, so building it would fail with another
// error. The grant is also a changed input policy, which is refused later for
// that reason: the caller is told about the family first.
func TestUndeliveredFamilyIsRefusedBeforeAnythingChanges(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		change func(*Registration)
		want   string
	}{
		{"subscription", func(r *Registration) {
			r.Families = []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast}
		}, `family "ipv4_unicast" is not delivered`},
		{"input grant", func(r *Registration) { r.Input = withUnicastGrant(compositionPolicy()) },
			`input "mobile": family "ipv4_unicast" is not delivered`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var claimCalls, exportCalls int
			claims := &interceptReplaceClaims{ClaimRegistry: demux.NewClaimRegistry(nil),
				onReplace: func(string, []uint16) { claimCalls++ }}
			d := demux.New(&rollbackRouteFeed{}, nil, nil)
			d.SetClaimRegistry(claims.ClaimRegistry)
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.Stop)
			dir := filepath.Join(t.TempDir(), "plugins")
			store, err := NewStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			locs := locator.NewManager()
			main := inventoryLocator()
			if err := locs.Add(&main); err != nil {
				t.Fatal(err)
			}
			sids, grants := newFakeSIDOps(), newFakeGrantOps()
			sids.grants = grants
			m, err := NewManager(ManagerConfig{
				AllowNative: true, Source: d, Claims: claims, Headend: newFakeHeadendOps(), Store: store,
				Locators: locs, SIDFunctions: sids, EndtVRFGrants: grants,
				ResolveVRF:         byIfindex(func(string) (uint32, error) { return 7, nil }),
				EncapSource:        testEncapSource,
				LocatorInfo:        testLocators(),
				VRFBindings:        testBindings(),
				OnClaimedSIDChange: func(string, []uint16) error { exportCalls++; return nil },
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close(ctx) })
			caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
			if err != nil {
				t.Fatal(err)
			}
			scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
			if err != nil {
				t.Fatal(err)
			}
			reg := Registration{
				Name: "custom-behavior", Backend: BackendNative, NativeID: native.CustomBehavior,
				Config:    fmt.Appendf(nil, `{"schema_version":1,"routing":{"behavior":32769,"decap_vrf":%q}}`, testVRF),
				Behaviors: []uint16{0x8001, 0x8002}, Capabilities: caps, Scope: scope,
			}
			if err := m.Register(ctx, reg); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, reg.Name)
			exported, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002)
			if !ok {
				t.Fatal("the running plugin serves no SID for 0x8002")
			}
			m.mu.Lock()
			running := m.plugins[reg.Name]
			m.mu.Unlock()
			stored := storeFiles(t, dir)
			claimCalls, exportCalls = 0, 0

			bad := reg
			bad.Backend, bad.NativeID = BackendWASM, ""
			bad.Module, bad.Behaviors = []byte("not wasm"), []uint16{0x8001}
			tc.change(&bad)
			err = m.Register(ctx, bad)
			if !errors.Is(err, bgp.ErrFamilyNotDelivered) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Register = %v, want %s", err, tc.want)
			}

			if held := slices.Sorted(slices.Values(claims.Claims(reg.Name))); claimCalls != 0 || !slices.Equal(held, reg.Behaviors) {
				t.Errorf("claims were replaced %d times and are now %#x", claimCalls, held)
			}
			if got, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); exportCalls != 0 || !ok || got != exported {
				t.Errorf("exports were re-derived %d times; 0x8002 is served by (%s, %v), want %s", exportCalls, got, ok, exported)
			}
			if !maps.Equal(storeFiles(t, dir), stored) {
				t.Error("the store changed")
			}
			m.mu.Lock()
			current := m.plugins[reg.Name]
			m.mu.Unlock()
			if current != running || current.isDead() {
				t.Error("the running plugin was replaced or stopped")
			}
		})
	}
}

// A mistake in what a registration asks is reported as that mistake whether or
// not the daemon runs native controllers. Only a native registration that is
// right otherwise is refused for being native.
func TestRegistrationContentIsCheckedBeforeItsBackend(t *testing.T) {
	scoped := mustScope(t, ScopeSpec{VRFs: []string{"red"}, HeadendPrefixes: []string{"10.0.0.0/8"}})
	for _, tc := range []struct {
		name   string
		change func(*Registration)
		want   string
	}{
		{"subscription", func(r *Registration) { r.Families = []bgp.Family{bgp.FamilyIPv4Unicast} }, `family "ipv4_unicast" is not delivered`},
		{"input grant", func(r *Registration) { r.Input = withUnicastGrant(r.Input) }, `family "ipv4_unicast" is not delivered`},
		{"input policy", func(r *Registration) { r.Input.Version = 2 }, "version 1"},
		{"delegation outside the scope", func(r *Registration) { r.Input.Contexts[0].MupVrf, r.Scope = "blue", scoped }, "outside plugin scope"},
		{"capability outside the scope", func(r *Registration) { r.Input, r.Scope = nil, mustScope(t, ScopeSpec{VRFs: []string{"red"}}) }, ErrScopeDoesNotCoverCapabilities.Error()},
		{"nothing", func(*Registration) {}, ErrNativeDisabled.Error()},
	} {
		for _, allowed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, native controllers %v", tc.name, allowed), func(t *testing.T) {
				m, err := NewManager(ManagerConfig{AllowNative: allowed, Source: &compositionSource{newFakeSource()}, Headend: newFakeHeadendOps()})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { m.Close(context.Background()) })
				reg := delegatingRegistration(t)
				reg.Behaviors = nil
				tc.change(&reg)
				_, err = m.prepareRegistration(&reg)
				if allowed && tc.want == ErrNativeDisabled.Error() {
					if err != nil {
						t.Fatalf("a valid registration: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("prepareRegistration = %v, want %q", err, tc.want)
				}
			})
		}
	}
}

// The same unicast grant is accepted for ipv6_unicast, so what is refused
// above is the family. A name no family has is refused as unknown instead.
func TestDeliveredFamilyCheckNamesOnlyTheFamily(t *testing.T) {
	policy := withUnicastGrant(compositionPolicy())
	grant := policy.Contexts[0].Grants[1]
	grant.Families, grant.Prefixes = []string{"ipv6_unicast"}, []string{"::/0"}
	reg := Registration{Name: "p", Input: policy}
	if err := checkDeliveredFamilies(&reg); err != nil {
		t.Fatalf("ipv6_unicast grant: %v", err)
	}
	if _, err := parseInputPolicy(policy, nil); err != nil {
		t.Fatalf("ipv6_unicast grant: %v", err)
	}
	grant.Families = []string{"nonsense"}
	if err := checkDeliveredFamilies(&reg); err == nil || errors.Is(err, bgp.ErrFamilyNotDelivered) {
		t.Fatalf("unknown family in a grant: %v", err)
	}
}

// A repeated family is subscribed to once: a snapshot lists the loc-rib per
// name, so it would replay the family twice.
func TestRepeatedFamilyIsSubscribedOnce(t *testing.T) {
	m, _ := newTestManager(t, newFakeSource(), newFakeClaims())
	reg := Registration{Name: "declare", Module: declareModule(t), Capabilities: testCaps(), Scope: testScope(),
		Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN, bgp.FamilyVPNv4}}
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	got := m.plugins[reg.Name].reg.Families
	m.mu.Unlock()
	if want := []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN}; !slices.Equal(got, want) {
		t.Fatalf("subscribed to %v, want %v", got, want)
	}
}

// A manifest an earlier daemon stored with ipv4_unicast in its subscription is
// not restored: the plugin is reported with the reason, and its claims and its
// manifest stay. Registering it again without the family brings it back.
func TestRestoreReportsStoredUndeliveredFamily(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	reg := storedRegistration(t)
	reg.Families = []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast}
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	claims := demux.NewClaimRegistry(nil)
	d := demux.New(&rollbackRouteFeed{}, nil, nil)
	d.SetClaimRegistry(claims)
	m, _ := newTestManagerWithStoreAndClaims(t, d, store, claims)
	if err := m.ReserveClaims(); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	un := m.Unrestored()
	if len(un) != 1 || un[0].Name != reg.Name || !strings.Contains(un[0].Reason, `"ipv4_unicast" is not delivered`) {
		t.Fatalf("unrestored = %+v", un)
	}
	if len(m.List()) != 0 || !slices.Equal(claims.Claims(reg.Name), reg.Behaviors) {
		t.Fatalf("running %v, claims %#x", m.List(), claims.Claims(reg.Name))
	}
	if regs, err := store.List(); err != nil || len(regs) != 1 {
		t.Fatalf("stored registrations: %v, %v", regs, err)
	}

	reg.Families = []bgp.Family{bgp.FamilyVPNv4}
	if err := m.Register(ctx, reg); err != nil {
		t.Fatalf("registering again without the family: %v", err)
	}
	if len(m.Unrestored()) != 0 || !slices.Equal(m.List(), []string{reg.Name}) {
		t.Fatalf("after registering again: unrestored %+v, running %v", m.Unrestored(), m.List())
	}
}

// delegationDaemon is one daemon run over store: a demux with a built-in applier
// and a manager that delegates every MUP route its plugins' policies match.
type delegationDaemon struct {
	m         *Manager
	feed      *rollbackRouteFeed
	claims    *demux.ClaimRegistry
	installed int // advertisements the built-in applier received
	private   int // of those, advertisements with the behavior delegatingRegistration claims
}

func startDelegationDaemon(t *testing.T, store *Store) *delegationDaemon {
	t.Helper()
	r := &delegationDaemon{feed: &rollbackRouteFeed{}, claims: demux.NewClaimRegistry(nil)}
	d := demux.New(r.feed, nil, nil)
	d.SetClaimRegistry(r.claims)
	t.Cleanup(d.Stop)
	if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyMUPIPv4}, func(ev bgp.RouteEvent) {
		if !ev.IsWithdraw {
			r.installed++
			if ev.EndpointBehavior == privateBehavior {
				r.private++
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := ReserveStoredClaims(store, r.claims, nil); err != nil {
		t.Fatal(err)
	}
	maps := newServiceFake()
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: d, Store: store, Claims: r.claims, Headend: maps, ForwardingMaps: maps,
		ResolveMUPInstance: func(string) (uint32, error) { return 7, nil },
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	r.m = m
	return r
}

// privateBehavior is the endpoint behavior delegatingRegistration claims.
const privateBehavior = 0x8001

// delegatingRegistration is a plugin whose policy delegates MUP routes to it.
func delegatingRegistration(t *testing.T) Registration {
	t.Helper()
	caps, err := wasm.ParseCapabilities([]string{"headend", "mup", "evpn"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8", "192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	impl, ok := native.Lookup(native.MUPComposition)
	if !ok {
		t.Fatal("the composition plugin is not in the catalog")
	}
	return Registration{
		Name: "mobile", Backend: BackendNative, NativeID: native.MUPComposition,
		NativeVersion: impl.Version, NativeIdentity: impl.Identity,
		Config:    []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7,"observe_only":false}`),
		Behaviors: []uint16{privateBehavior}, Capabilities: caps, Scope: scope, Input: compositionPolicy(),
	}
}

// blockManifestRemoval makes the store unable to remove name's manifest, also
// as root, until the returned function puts the manifest back.
func blockManifestRemoval(t *testing.T, store *Store, name string) func() {
	t.Helper()
	path, saved := store.manifestPath(name), filepath.Join(t.TempDir(), "manifest")
	if err := errors.Join(os.Rename(path, saved), os.MkdirAll(filepath.Join(path, "blocker"), 0o700)); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.Remove(filepath.Join(path, "blocker")), os.Remove(path), os.Rename(saved, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// A stored plugin that names ipv4_unicast does not start either, and the routes
// it was delegated stay away from the built-in appliers, before and after the
// failed restore: its forwarding state may still be installed, and a built-in
// would write over it. Every way the plugin leaves gives them back, with its
// claims, and so does the next start of the daemon.
func TestStoredUndeliveredFamilyKeepsItsDelegationUntilThePluginLeaves(t *testing.T) {
	ctx := context.Background()
	inGrant := func(r *Registration) { r.Input = withUnicastGrant(r.Input) }
	inSubscription := func(r *Registration) {
		r.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN, bgp.FamilyIPv4Unicast}
	}
	unregister := func(m *Manager, name string) error { return m.Unregister(ctx, name) }
	for _, tc := range []struct {
		name   string
		store  func(*Registration)
		repair bool // register the plugin without the family before it leaves
		leave  func(*Manager, string) error
	}{
		{"grant, unregister", inGrant, false, unregister},
		{"grant, forget", inGrant, false, (*Manager).Forget},
		{"subscription, unregister", inSubscription, false, unregister},
		{"subscription, forget", inSubscription, false, (*Manager).Forget},
		{"subscription, register again, unregister", inSubscription, true, unregister},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newTestStore(t)
			reg := delegatingRegistration(t)
			tc.store(&reg)
			if err := store.Save(reg); err != nil {
				t.Fatal(err)
			}
			delegated := mupFixture(t)[2]
			if delegated.MUP.Type != bgp.MUPRouteTypeT2ST {
				t.Fatalf("the fixture is a %s route, want t2st", delegated.MUP.Type)
			}
			// A route of a type the policy does not delegate, kept from the
			// built-in only by the plugin's behavior claim.
			claimed := mupFixture(t)[3]
			claimed.EndpointBehavior = privateBehavior
			r := startDelegationDaemon(t, store)
			r.feed.emit(claimed)
			withheld := func(when string) {
				t.Helper()
				r.feed.emit(delegated)
				if r.installed != 0 || !slices.Equal(r.claims.Claims(reg.Name), reg.Behaviors) {
					t.Fatalf("%s: the built-in received the delegated route %d times, claims %#x", when, r.installed, r.claims.Claims(reg.Name))
				}
			}

			withheld("before the restore")
			if err := r.m.Restore(ctx); err != nil {
				t.Fatal(err)
			}
			if un := r.m.Unrestored(); len(un) != 1 || !strings.Contains(un[0].Reason, `"ipv4_unicast" is not delivered`) {
				t.Fatalf("unrestored = %+v", un)
			}
			withheld("after the failed restore")

			if tc.repair {
				fixed := reg
				fixed.Families = reg.Families[:3]
				if err := r.m.Register(ctx, fixed); err != nil {
					t.Fatal(err)
				}
				withheld("after registering again")
			} else {
				changed := reg
				changed.Families, changed.Input = nil, compositionPolicy()
				changed.Input.MaxPaths = 1
				if err := r.m.Register(ctx, changed); err == nil || !strings.Contains(err.Error(), "clean up before replacing") {
					t.Fatalf("registering with another input policy while the old one is held: %v", err)
				}
			}

			// A refused output and a flush it still owes are remembered by name.
			r.m.detachedCleanup[reg.Name] = cleanupFull
			seeded := &groupRefusal{reason: "refused before the plugin left"}
			r.m.mu.Lock()
			r.m.refusals = map[string]*groupRefusal{reg.Name: seeded}
			r.m.mu.Unlock()

			unblock := blockManifestRemoval(t, store, reg.Name)
			if err := tc.leave(r.m, reg.Name); err == nil {
				t.Fatal("the plugin left although the store still holds it")
			}
			withheld("after a removal the store refused")
			r.m.mu.Lock()
			refusal := r.m.refusals[reg.Name]
			r.m.mu.Unlock()
			if refusal != seeded || !r.m.isFlushPending(reg.Name) {
				t.Fatalf("after a removal the store refused: refusal kept %v, flush pending %v", refusal == seeded, r.m.isFlushPending(reg.Name))
			}
			unblock()

			if err := tc.leave(r.m, reg.Name); err != nil {
				t.Fatal(err)
			}
			// The claims are given up after the refresh, so it cannot hand the
			// built-in the retained route of the claimed behavior.
			if r.installed != 1 || r.private != 0 {
				t.Fatalf("the built-in received the retained routes %d times, %d of them the claimed one; want only the delegated one, once",
					r.installed, r.private)
			}
			r.feed.emit(delegated)
			if r.installed != 2 {
				t.Fatal("the built-in did not receive a new advertisement of the delegated route")
			}
			if un, held := r.m.Unrestored(), r.claims.Claims(reg.Name); len(un) != 0 || len(held) != 0 {
				t.Fatalf("still held: unrestored %+v, claims %#x", un, held)
			}
			r.m.mu.Lock()
			refusal = r.m.refusals[reg.Name]
			r.m.mu.Unlock()
			if refusal != nil || r.m.isFlushPending(reg.Name) {
				t.Fatalf("still remembered: refusal %v, flush pending %v", refusal, r.m.isFlushPending(reg.Name))
			}

			next := startDelegationDaemon(t, store)
			if err := next.m.Restore(ctx); err != nil {
				t.Fatal(err)
			}
			next.feed.emit(delegated)
			if next.installed != 1 || len(next.m.Unrestored()) != 0 {
				t.Fatalf("after a restart the built-in received the route %d times, unrestored %+v", next.installed, next.m.Unrestored())
			}
		})
	}
}

// Forgetting a stored plugin that kept no route away from the built-in appliers
// sends them nothing: a refresh would also repeat routes that did not change.
// The plugin has an input policy; it only delegates nothing.
func TestForgetWithoutDelegationLeavesTheBuiltinsAlone(t *testing.T) {
	store := newTestStore(t)
	reg := delegatingRegistration(t)
	reg.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN, bgp.FamilyIPv4Unicast}
	reg.Input.Contexts[0].DelegateMupTypes, reg.Input.Contexts[0].DelegateEvpn = nil, false
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	r := startDelegationDaemon(t, store)
	if err := r.m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if un := r.m.Unrestored(); len(un) != 1 || !strings.Contains(un[0].Reason, `"ipv4_unicast" is not delivered`) {
		t.Fatalf("unrestored = %+v", un)
	}
	r.feed.emit(mupFixture(t)[2])
	if r.installed != 1 {
		t.Fatalf("setup: the built-in received the route %d times, want 1", r.installed)
	}
	if err := r.m.Forget(reg.Name); err != nil {
		t.Fatal(err)
	}
	if r.installed != 1 || len(r.m.Unrestored()) != 0 || len(r.claims.Claims(reg.Name)) != 0 {
		t.Fatalf("after forget: the built-in received the route %d times, unrestored %+v, claims %#x",
			r.installed, r.m.Unrestored(), r.claims.Claims(reg.Name))
	}
}

// A plugin whose registration could not be saved runs and keeps the record of
// its failed restore. Unregistering it ends the record too: it reserves the
// plugin's input policy and grants, and would refuse them to the next one.
func TestUnregisterEndsTheRecordOfAnUnsavedRegistration(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	reg := delegatingRegistration(t)
	reg.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN, bgp.FamilyIPv4Unicast}
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	r := startDelegationDaemon(t, store)
	if err := r.m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	reg.Families = reg.Families[:3]
	unblock := blockManifestRemoval(t, store, reg.Name)
	if err := r.m.Register(ctx, reg); err == nil || !strings.Contains(err.Error(), "could not be persisted") {
		t.Fatalf("Register = %v, want a failure to save", err)
	}
	unblock()
	if len(r.m.List()) != 1 || len(r.m.Unrestored()) != 1 {
		t.Fatalf("setup: running %v, unrestored %+v", r.m.List(), r.m.Unrestored())
	}
	if err := r.m.Unregister(ctx, reg.Name); err != nil {
		t.Fatal(err)
	}
	if un := r.m.Unrestored(); len(un) != 0 {
		t.Fatalf("unrestored after unregister = %+v", un)
	}
	other := reg
	other.Name = "other"
	if err := r.m.Register(ctx, other); err != nil {
		t.Fatalf("another plugin asking for what the first one held: %v", err)
	}
}

func (m *Manager) isFlushPending(name string) bool {
	return m.detachedCleanup[name] != cleanupNone
}
