package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// keptRig is one plugin registered with every kind of output its controller
// makes, on maps that log each removal.
type keptRig struct {
	m    *Manager
	src  *handoffSource
	maps *handoffMaps
	sids *fakeSIDOps
	adv  *fakeOpaqueAdvertiser
	reg  Registration
}

// newKeptRig registers the controller kind: "groups" and "composition"
// install a headend per route, keyed or not, and a local SID, "mup" two
// headends and an uplink, and "opaque" keyed headends, a local SID and two
// advertisements.
func newKeptRig(t *testing.T, kind string, persist bool) *keptRig {
	t.Helper()
	return newKeptRigWith(t, kind, persist, func(*Registration) {})
}

// newKeptRigWith is newKeptRig with a registration edit changed.
func newKeptRigWith(t *testing.T, kind string, persist bool, edit func(*Registration)) *keptRig {
	t.Helper()
	r := &keptRig{maps: &handoffMaps{serviceFake: newServiceFake()}, sids: newFakeSIDOps(),
		adv: &fakeOpaqueAdvertiser{fakeAdvertiser: &fakeAdvertiser{failWithdraw: "none"}},
		src: &handoffSource{compositionSource: &compositionSource{newFakeSource()}}}
	locators, grants := argumentTestLocators(t), newFakeGrantOps()
	r.sids.grants = grants
	cfg := ManagerConfig{AllowNative: true, Source: r.src, Claims: newFakeClaims(), Headend: r.maps, ForwardingMaps: r.maps,
		EncapSource: testEncapSource, LocatorInfo: locators, Locators: locators, VRFBindings: testBindings(), SIDFunctions: r.sids,
		EndtVRFGrants: grants, ResolveVRF: byIfindex(decapResolver),
		Advertiser: r.adv, ResolveMUPInstance: func(string) (uint32, error) { return 7, nil },
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }}
	if persist {
		store, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		cfg.Store = store
	}
	var err error
	if r.m, err = NewManager(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.m.Close(context.Background()) })
	switch kind {
	case "mup":
		r.reg = handoffRegistration(t, BackendNative)
		r.src.setRib(mupFixture(t)...)
	case "opaque":
		r.reg = opaqueSessionRegistration(t)
		r.src.setRib(opaqueSessionRoute(t, "10.1.0.0/24", 7), opaqueSessionRoute(t, "10.1.1.0/24", 8))
	default:
		r.reg = Registration{Name: "custom-behavior", Behaviors: []uint16{0x8001}, Capabilities: testCaps(), Scope: testScope(),
			Input: customInputPolicy(16, 0), Config: customKeptConfig(kind == "groups", "main"),
			Backend: BackendNative, NativeID: native.CustomBehavior, NativeVersion: native.ImplementationVersion}
		r.src.setRib(resyncRoutes(t, 2)...)
	}
	edit(&r.reg)
	r.register(t, r.reg)
	return r
}

// customKeptConfig configures the custom controller; without a locator it
// declares no local SID.
func customKeptConfig(groups bool, locator string) []byte {
	sid := ""
	if locator != "" {
		sid = fmt.Sprintf(`"locator":%q,"slot":33,`, locator)
	}
	return fmt.Appendf(nil, `{"schema_version":1,"routing":{%s"headend_source":"fd00:feed::1","headend_groups":%t}}`, sid, groups)
}

func (r *keptRig) register(t *testing.T, reg Registration) {
	t.Helper()
	if err := r.m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, r.m, reg.Name)
}

// plugin is the running generation.
func (r *keptRig) plugin() *plugin { return runningPlugin(r.m, r.reg.Name) }

func runningPlugin(m *Manager, name string) *plugin {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.plugins[name]
}

// outputs is everything the plugin has installed or advertised, sorted.
func (r *keptRig) outputs(t *testing.T) []string {
	t.Helper()
	var out []string
	r.maps.mu.Lock()
	for k := range r.maps.v4 {
		out = append(out, "headend "+k)
	}
	for k := range r.maps.uplinks {
		out = append(out, fmt.Sprintf("uplink %x", k.Teid))
	}
	r.maps.mu.Unlock()
	for k := range mustEntries(t, r.sids) {
		out = append(out, "sid "+k)
	}
	for _, route := range r.m.advertise.LiveRoutes(bpf.OwnerPluginBundle(r.reg.Name)) {
		out = append(out, fmt.Sprintf("route %x", route.key()))
	}
	slices.Sort(out)
	return out
}

// takeRemovals is what was removed or withdrawn since the last call.
func (r *keptRig) takeRemovals() []string {
	_, removed := r.takeChanges()
	return removed
}

// takeChanges is the headends and local SIDs written since the last call, and
// what was removed or withdrawn.
func (r *keptRig) takeChanges() (written, out []string) {
	split := func(ops []string) {
		for _, op := range ops {
			if strings.HasPrefix(op, "create") {
				written = append(written, op)
			}
		}
		out = append(out, deletes(ops)...)
	}
	split(r.maps.takeWrites())
	r.maps.mu.Lock()
	for range r.maps.uplinkDeletes {
		out = append(out, "delete uplink")
	}
	r.maps.uplinkDeletes = 0
	r.maps.mu.Unlock()
	r.sids.mu.Lock()
	split(r.sids.ops)
	r.sids.ops = nil
	r.sids.mu.Unlock()
	r.adv.mu.Lock()
	for range r.adv.withdrawn {
		out = append(out, "withdraw")
	}
	r.adv.withdrawn = nil
	r.adv.mu.Unlock()
	return written, out
}

// reregister registers next, runs during once the takeover is done and
// before the replay delivers anything, and waits until the replay is
// handled.
func (r *keptRig) reregister(t *testing.T, next Registration, during func()) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	r.src.setGate(entered, release)
	defer r.src.setGate(nil, nil)
	done := make(chan error, 1)
	go func() { done <- r.m.Register(context.Background(), next) }()
	// The registration may return before its replay reads the routes.
	for returned := done; ; {
		select {
		case <-entered:
		case err := <-returned:
			if err != nil {
				t.Fatal(err)
			}
			done <- nil
			returned = nil
			continue
		case <-time.After(90 * time.Second):
			t.Fatal("no replay")
		}
		break
	}
	func() {
		defer close(release)
		during()
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, r.m, next.Name)
}

// awaited is the kinds of declaration the plugin still keeps outputs for.
func awaited(p *plugin) []v1.PluginApplyKind {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	var kinds []v1.PluginApplyKind
	for _, kind := range []v1.PluginApplyKind{
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS,
		v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID,
	} {
		waits := kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE && len(p.ops.keptRoutes) > 0 ||
			kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION && len(p.ops.keptServices) > 0
		waits = waits || len(p.ops.groups.heldFor(kind)) > 0 ||
			kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID && len(p.ops.undeclaredSIDs(true)) > 0
		if waits {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// keptStarts is since when each output the plugin keeps from a replaced
// instance waits to be declared: by group key and by local SID name, and by
// key for the routes and the service entries.
func keptStarts(p *plugin) map[string]time.Time {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	starts := map[string]time.Time{}
	for key, since := range p.ops.keptRoutes {
		starts["route "+key] = since
	}
	for key, since := range p.ops.keptServices {
		starts[fmt.Sprint("service ", key)] = since
	}
	for _, key := range p.ops.groups.kept() {
		starts[key] = p.ops.groups.groups[key].since
	}
	for _, got := range p.ops.undeclaredSIDs(true) {
		starts["sid "+got.Name] = got.keptSince
	}
	return starts
}

// passKeptBound lets the time end in which the named plugin may declare what
// its predecessor left, and waits until the sweeper has removed the rest.
func passKeptBound(t *testing.T, m *Manager, name string) {
	t.Helper()
	p := runningPlugin(m, name)
	setRestoredHold(p, time.Nanosecond)
	p.input.sweeper.wake()
	waitFor(t, "the outputs of the replaced instance to go at the bound", func() bool { return len(awaited(p)) == 0 })
	setRestoredHold(p, 0)
}

// without is have less the outputs in gone.
func without(have []string, gone ...string) []string {
	return slices.DeleteFunc(slices.Clone(have), func(o string) bool { return slices.Contains(gone, o) })
}

// A registration that changes something keeps every output it still allows,
// from the takeover on, and removes the others before the new instance
// starts. Nothing kept is removed or withdrawn in between, and once the new
// instance has declared its state the host waits for nothing.
func TestChangedRegistrationKeepsWhatItAllows(t *testing.T) {
	scoped := func(t *testing.T, headends string, opaque ...string) Scope {
		t.Helper()
		scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{headends}, Locators: []string{"main"}, VRFs: []string{testVRF},
			EndpointSlots: []uint32{33}, OpaqueFamilies: opaque})
		if err != nil {
			t.Fatal(err)
		}
		return scope
	}
	second := "headend 10.1.1.0/24"
	both := []string{"headend 10.1.0.0/24", second}
	config := func(_ *testing.T, reg *Registration, _ *PluginOps) {
		reg.Config = append(slices.Clone(reg.Config), ' ')
	}
	limits := func(_ *testing.T, reg *Registration, _ *PluginOps) { reg.Limits.CallTimeout = time.Minute }
	failure := func(_ *testing.T, _ *Registration, old *PluginOps) {
		old.mu.Lock()
		old.outputFailure = "injected failure"
		old.mu.Unlock()
	}
	unapplied := func(_ *testing.T, _ *Registration, old *PluginOps) {
		old.mu.Lock()
		old.desiredRevision++
		old.mu.Unlock()
	}
	narrowed := func(headends string, opaque ...string) func(*testing.T, *Registration, *PluginOps) {
		return func(t *testing.T, reg *Registration, _ *PluginOps) { reg.Scope = scoped(t, headends, opaque...) }
	}
	noHeadend := func(t *testing.T, reg *Registration, _ *PluginOps) {
		var err error
		if reg.Capabilities, err = wasm.ParseCapabilities([]string{"advertise", "local_sid"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		kind, name string
		change     func(*testing.T, *Registration, *PluginOps)
		gone       []string
	}{
		{"groups", "configuration", config, nil},
		{"groups", "limits", limits, nil},
		{"groups", "output failure", failure, nil},
		{"groups", "scope", narrowed("10.1.0.0/24"), []string{second}},
		{"groups", "capability", noHeadend, both},
		{"composition", "configuration", config, nil},
		{"composition", "unapplied revision", unapplied, nil},
		{"composition", "scope", narrowed("10.1.0.0/24"), []string{second}},
		{"composition", "capability", noHeadend, both},
		{"mup", "configuration", config, nil},
		{"mup", "output failure", failure, nil},
		// The uplink goes with its gate, 192.0.2.1/32.
		{"mup", "scope", func(t *testing.T, reg *Registration, _ *PluginOps) {
			reg.Scope, _ = ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
		}, nil},
		{"mup", "capability", func(t *testing.T, reg *Registration, _ *PluginOps) {
			var err error
			if reg.Capabilities, err = wasm.ParseCapabilities([]string{"mup"}); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"opaque", "configuration", config, nil},
		{"opaque", "scope", narrowed("10.1.0.0/24", "slice_session"), []string{second}},
	} {
		for _, persist := range []bool{true, false} {
			if tc.kind == "opaque" && !persist {
				continue // compiling the module is slow, and "groups" covers it
			}
			t.Run(fmt.Sprintf("%s/%s/store=%t", tc.kind, tc.name, persist), func(t *testing.T) {
				r := newKeptRig(t, tc.kind, persist)
				before, values := r.outputs(t), r.maps.snapshotV4()
				if len(before) < 3 {
					t.Fatalf("the first instance installed only %q", before)
				}
				gone := tc.gone
				if tc.kind == "mup" && tc.name == "scope" {
					gone = without(before, "headend 10.0.0.1/32")
				} else if tc.kind == "mup" && tc.name == "capability" {
					gone = before
				}
				next := r.reg
				tc.change(t, &next, r.plugin().ops)
				r.takeRemovals()
				r.reregister(t, next, func() {
					if got, want := r.outputs(t), without(before, gone...); !slices.Equal(got, want) {
						t.Errorf("before the replay: %q, want %q", got, want)
					}
				})
				if got, want := r.outputs(t), without(before, gone...); !slices.Equal(got, want) {
					t.Errorf("after the replay: %q, want %q", got, want)
				}
				written, removed := r.takeChanges()
				if len(removed) != len(gone) {
					t.Errorf("removed %q, want only %q", removed, gone)
				}
				for key, entry := range r.maps.snapshotV4() {
					if was := values[key]; was == nil || *entry != *was {
						t.Errorf("%s is %+v, was %+v", key, entry, was)
					}
				}
				// An uplink's gate is written once per apply, and every headend
				// by the first apply after one was removed (ForgetApplied).
				written = slices.DeleteFunc(written, func(w string) bool { return tc.kind == "mup" && strings.HasSuffix(w, " 192.0.2.1/32") })
				if len(written) != 0 && len(gone) == 0 {
					t.Errorf("wrote %q again", written)
				}
				if kinds := awaited(r.plugin()); tc.name != "capability" && len(kinds) != 0 {
					t.Errorf("still waiting for %v after the new instance declared its state", kinds)
				}
			})
		}
	}
}

// What the new instance does not declare goes with its first complete
// declaration, not at the bound: here the rib lost a route while nothing told
// the old instance, and the new configuration names no locator.
func TestFirstDeclarationEndsKeptOutputs(t *testing.T) {
	for _, tc := range []struct{ kind, gone string }{
		{"groups", "headend 10.1.1.0/24"},
		{"composition", "headend 10.1.1.0/24"},
		{"mup", "headend 10.0.0.1/32"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			r := newKeptRig(t, tc.kind, true)
			before := r.outputs(t)
			next := r.reg
			next.Config = append(slices.Clone(next.Config), ' ')
			if tc.kind == "mup" {
				r.src.setRib(mupFixture(t)[2:]...)
			} else {
				r.src.setRib(resyncRoutes(t, 1)...)
			}
			r.reregister(t, next, func() {
				if got := r.outputs(t); !slices.Equal(got, before) {
					t.Errorf("before the replay: %q, want %q", got, before)
				}
				setRestoredHold(r.plugin(), time.Hour)
			})
			if got, want := r.outputs(t), without(before, tc.gone); !slices.Equal(got, want) {
				t.Errorf("after the replay: %q, want %q", got, want)
			}
			if kinds := awaited(r.plugin()); len(kinds) != 0 {
				t.Errorf("still waiting for %v", kinds)
			}
		})
	}
}

// An instance that declares its headends the other way -- one composition
// after keyed groups, or the reverse -- takes the entries over that it
// declares, with no write, and those it does not go at the bound, for no
// declaration of the kind that made them comes.
func TestKeptOutputsAcrossDeclarationKinds(t *testing.T) {
	for _, groups := range []bool{true, false} {
		t.Run(fmt.Sprintf("to groups=%t", groups), func(t *testing.T) {
			kind := "groups"
			if groups {
				kind = "composition"
			}
			r := newKeptRig(t, kind, true)
			before := r.outputs(t)
			r.src.setRib(resyncRoutes(t, 1)...)
			next := r.reg
			next.Config = customKeptConfig(groups, "main")
			r.takeRemovals()
			r.reregister(t, next, func() { setRestoredHold(r.plugin(), time.Hour) })
			if got := r.outputs(t); !slices.Equal(got, before) {
				t.Fatalf("after the replay: %q, want %q", got, before)
			}
			if kinds := awaited(r.plugin()); len(kinds) != 1 {
				t.Fatalf("waiting for %v, want the kind the replaced instance used", kinds)
			}
			// What the host holds has its bound: a plugin that declares no
			// group of its own owes no statement about it.
			if st, _ := r.m.StatsFor(r.reg.Name); st.OutputFailure != "" {
				t.Fatalf("shown as failing: %q", st.OutputFailure)
			}
			passKeptBound(t, r.m, r.reg.Name)
			if got, want := r.outputs(t), without(before, "headend 10.1.1.0/24"); !slices.Equal(got, want) {
				t.Fatalf("after the bound: %q, want %q", got, want)
			}
			if removed := r.takeRemovals(); len(removed) != 1 {
				t.Fatalf("removed %q, want one entry", removed)
			}
		})
	}
}

// A local SID the new instance does not declare goes at the latest at the
// bound, and one it declared again stays, with or without a store.
func TestKeptLocalSIDs(t *testing.T) {
	for _, persist := range []bool{true, false} {
		for _, declared := range []bool{true, false} {
			t.Run(fmt.Sprintf("store=%t/declared=%t", persist, declared), func(t *testing.T) {
				r := newKeptRig(t, "groups", persist)
				before := mustEntries(t, r.sids)
				if len(before) != 1 {
					t.Fatalf("local SIDs of the first instance: %v", before)
				}
				next := r.reg
				locator := ""
				if declared {
					locator = "main"
				}
				next.Config = append(customKeptConfig(true, locator), ' ')
				r.reregister(t, next, func() {
					if got := mustEntries(t, r.sids); len(got) != 1 {
						t.Errorf("local SIDs before the replay: %v", got)
					}
				})
				passKeptBound(t, r.m, r.reg.Name)
				if got := mustEntries(t, r.sids); len(got) != map[bool]int{true: 1}[declared] {
					t.Fatalf("local SIDs after the bound: %v", got)
				}
				if v4 := sortedV4(r.maps.fakeHeadendOps); len(v4) != 2 {
					t.Fatalf("headends after the bound: %v", v4)
				}
			})
		}
	}
}

// observing registers r's plugin again as one that only watches its input:
// it declares nothing, so everything kept waits for the bound. A blank in the
// configuration makes it another change.
func (r *keptRig) observing(blanks int) Registration {
	next := r.reg
	next.Config = fmt.Appendf(nil, `{"context":"mobile","source":"fd00:feed::1","args_offset":7,"observe_only":true%*s}`, blanks, "")
	return next
}

// The bound counts from the registration that first kept an output:
// registering again, changed or not, does not extend it.
func TestRegisteringAgainDoesNotExtendTheBound(t *testing.T) {
	r := newKeptRig(t, "mup", false)
	before := r.outputs(t)
	r.register(t, r.observing(0))
	first := keptStarts(r.plugin())
	if len(first) != 2 { // a headend and the service entries
		t.Fatalf("waits for a declaration: %v", first)
	}
	for _, blanks := range []int{0, 1} {
		r.register(t, r.observing(blanks))
		if again := keptStarts(r.plugin()); !maps.Equal(again, first) {
			t.Fatalf("the bound moved from %v to %v", first, again)
		}
	}
	if got := r.outputs(t); !slices.Equal(got, before) {
		t.Fatalf("before the bound: %q, want %q", got, before)
	}
	passKeptBound(t, r.m, r.reg.Name)
	if got := r.outputs(t); len(got) != 0 {
		t.Fatalf("after the bound: %q", got)
	}
}

// age lets the plugin's kept outputs, all of them, have waited for d.
func age(p *plugin, d time.Duration) {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	since := time.Now().Add(-d)
	if p.ops.inheritedGoal() {
		p.ops.forward.txn.inherited = since
	}
	for key := range p.ops.keptRoutes {
		p.ops.keptRoutes[key] = since
	}
	for key := range p.ops.keptServices {
		p.ops.keptServices[key] = since
	}
	for _, key := range p.ops.groups.kept() {
		p.ops.groups.groups[key].since = since
	}
	set, owner := p.ops.localSIDs, p.ops.owner
	set.mu.Lock()
	defer set.mu.Unlock()
	for name, got := range set.live[owner] {
		if got.keptFromReplaced() {
			got.keptSince = since
			set.live[owner][name] = got
		}
	}
}

// The bound is 5 seconds, and T_stale when stale_seconds sets it longer, as
// after a restart, for every kind of output: what has waited a second less is
// still there, and a second more ends it.
func TestKeptOutputsWaitFiveSecondsOrTStale(t *testing.T) {
	for _, kind := range []string{"groups", "composition", "mup", "opaque"} {
		for stale, hold := range map[uint32]time.Duration{0: 5 * time.Second, 3: 5 * time.Second, 30: 30 * time.Second} {
			t.Run(fmt.Sprintf("%s/%d", kind, stale), func(t *testing.T) {
				r := newKeptRig(t, kind, false)
				// A registered plugin's input policy cannot change.
				if err := r.m.Unregister(context.Background(), r.reg.Name); err != nil {
					t.Fatal(err)
				}
				r.m.sidHoldTime = 55 * time.Second // allows a stale_seconds of up to 30
				r.reg.Input = proto.Clone(r.reg.Input).(*v1.CplaneInputPolicy)
				r.reg.Input.OnInputLoss, r.reg.Input.StaleSeconds = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, stale
				r.register(t, r.reg)
				before := r.outputs(t)
				next := r.reg
				next.Config = append(slices.Clone(next.Config), ' ')
				r.reregister(t, next, func() {
					p := r.plugin()
					age(p, hold-time.Second)
					if wait := p.ops.expireKept(); wait <= 0 || wait > time.Second {
						t.Errorf("a second before the bound: the next is due in %v", wait)
					}
					if got := r.outputs(t); !slices.Equal(got, before) {
						t.Errorf("a second before the bound: %q, want %q", got, before)
					}
					age(p, hold+time.Second)
					if wait := p.ops.expireKept(); wait != 0 {
						t.Errorf("a second after the bound: the next is due in %v", wait)
					}
					if got := r.outputs(t); len(got) != 0 {
						t.Errorf("a second after the bound: %q", got)
					}
				})
				// The local SID gets another address.
				if got := r.outputs(t); len(got) != len(before) {
					t.Errorf("declared after the bound: %q, want what there was: %q", got, before)
				}
			})
		}
	}
}

// Unregistering, and the death of the new instance, remove what it kept at
// once.
func TestKeptOutputsGoWithThePlugin(t *testing.T) {
	for _, how := range []string{"unregistered", "dead"} {
		t.Run(how, func(t *testing.T) {
			r := newKeptRig(t, "mup", true)
			r.register(t, r.observing(0))
			if len(r.outputs(t)) == 0 {
				t.Fatal("the registration kept nothing")
			}
			if how == "dead" {
				r.m.markPluginDead(r.plugin())
			} else if err := r.m.Unregister(context.Background(), r.reg.Name); err != nil {
				t.Fatal(err)
			}
			if got := r.outputs(t); len(got) != 0 {
				t.Fatalf("left behind: %q", got)
			}
		})
	}
}

// An event the old instance was never handed ends no output early: the new
// instance's replay starts after it. Unchanged, the registration may not
// inherit the groups the event would have changed, so it keeps them the same
// way.
func TestUndeliveredEventKeepsOutputs(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprintf("changed=%t", changed), func(t *testing.T) {
			m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
			twoRoutes(t, m, src, ops, p)
			entered, release := stall(t, p)
			src.emit("custom-behavior", vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
			waitEntered(t, entered)
			// Queued behind the stalled call, and dropped at the teardown.
			src.emit("custom-behavior", vpnWithdraw(t, "10.1.1.0/24"))
			src.setRib(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
			ops.takeWrites()
			reg := p.reg
			if changed {
				reg.Config = append(slices.Clone(reg.Config), ' ')
			}
			done := make(chan error, 1)
			go func() { done <- m.Register(context.Background(), reg) }()
			<-p.worker.stop
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, "custom-behavior")
			waitFor(t, "the withdrawn route's entry to go", func() bool { return !installed(ops, "10.1.1.0/24") })
			if removed := deletes(ops.takeWrites()); slices.Contains(removed, "delete v4 10.1.0.0/24") {
				t.Fatalf("the registration removed an entry both instances declare: %v", removed)
			}
			if st, _ := m.StatsFor("custom-behavior"); st.InputFault != "" || !st.InputReady {
				t.Fatalf("the new instance failed for the old one's event: %+v", st)
			}
		})
	}
}

// A lost input under on_input_loss keep leaves what the new instance has not
// declared to the bound, but for the advertisements; strict and remove take
// it out at once.
func TestLossBeforeTheFirstDeclaration(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{lossKeep, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE, lossStrict} {
		for _, kind := range []string{"groups", "composition", "mup", "opaque"} {
			t.Run(kind+"/"+loss.String(), func(t *testing.T) {
				r := newKeptRigWith(t, kind, false, func(reg *Registration) {
					reg.Input.OnInputLoss = loss
					if loss == lossStrict {
						reg.Input.StaleSeconds = 0
					}
				})
				before := slices.DeleteFunc(r.outputs(t), func(o string) bool { return strings.HasPrefix(o, "route ") })
				next := r.reg
				next.Config = append(slices.Clone(next.Config), ' ')
				r.reregister(t, next, func() {
					p := r.plugin()
					p.ops.noteInputLoss()
					if err := p.ops.cleanupInput(); err != nil {
						t.Errorf("cleanup: %v", err)
					}
					want := before
					if loss != lossKeep {
						want = nil
					}
					if got := r.outputs(t); !slices.Equal(got, want) {
						t.Errorf("after the loss: %q, want %q", got, want)
					}
				})
			})
		}
	}
}

// Two plugins select overlapping destinations; the one that holds them is
// registered again selecting one less. Its other entries never go, and the
// other plugin, whose declaration the host refused so far, gets the released
// one.
func TestMovingADestinationByTheSelection(t *testing.T) {
	r := newKeptRigWith(t, "groups", true, func(reg *Registration) {
		reg.Name, reg.Config = "old", selecting("10.1.0.0/24", "10.1.1.0/24", "10.1.2.0/24")
	})
	moving := customInputRouteOf(t, 0x8002, "10.1.2.0/24", "fd00:2::9", "65000:1", false)
	r.src.setRib(append(resyncRoutes(t, 3), moving)...)
	r.register(t, r.reg)
	other := r.reg
	other.Name, other.Behaviors, other.Config = "new", []uint16{0x8002}, selecting("10.1.2.0/24")
	var err error
	if other.Scope, err = ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.1.0.0/16"}}); err != nil {
		t.Fatal(err)
	}
	if other.Capabilities, err = wasm.ParseCapabilities([]string{"headend"}); err != nil {
		t.Fatal(err)
	}
	r.register(t, other)
	holder := func(prefix string) bpf.OwnerTag {
		r.maps.mu.Lock()
		defer r.maps.mu.Unlock()
		return r.maps.owner4[prefix]
	}
	was, now := bpf.OwnerPluginBundle("old"), bpf.OwnerPluginBundle("new")
	if got := holder("10.1.2.0/24"); got != was {
		t.Fatalf("before the change %q holds the destination, want %q", got, was)
	}
	if st, _ := r.m.StatsFor("new"); st.PendingDeclarations == 0 {
		t.Fatalf("the other plugin declared nothing: %+v", st)
	}
	r.takeRemovals()
	next := r.reg
	next.Config = selecting("10.1.0.0/24", "10.1.1.0/24")
	r.register(t, next)
	if removed := r.takeRemovals(); !slices.Equal(removed, []string{"delete v4 10.1.2.0/24"}) {
		t.Fatalf("removed %q, want only the released destination", removed)
	}
	// Any event for the other plugin has the host try its declaration again.
	r.src.emit("new", moving)
	waitFor(t, "the other plugin to take the released destination", func() bool { return holder("10.1.2.0/24") == now })
	for _, prefix := range []string{"10.1.0.0/24", "10.1.1.0/24"} {
		if got := holder(prefix); got != was {
			t.Fatalf("%s is held by %q", prefix, got)
		}
	}
	if removed := r.takeRemovals(); len(removed) != 0 {
		t.Fatalf("removed %q after the release", removed)
	}
}

// selecting configures the custom controller to steer only prefixes.
func selecting(prefixes ...string) []byte {
	quoted := make([]string, len(prefixes))
	for i, p := range prefixes {
		quoted[i] = strconv.Quote(p)
	}
	return fmt.Appendf(nil, `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true,"headend_prefixes":[%s]}}`,
		strings.Join(quoted, ","))
}

// The new configuration decapsulates the local SID into another VRF: the SID
// gets another address with the replay, whether or not the plugin store is on,
// and the headends never go. The old one drains with the store on, while the
// scope grants its VRF, and is removed otherwise.
func TestRegistrationMovesTheDecapVRF(t *testing.T) {
	config := func(vrf string) []byte {
		return fmt.Appendf(nil, `{"schema_version":1,"routing":{"locator":"main","slot":33,"decap_vrf":%q,"headend_source":"fd00:feed::1","headend_groups":true}}`, vrf)
	}
	const from, to = 42, 43 // the devices of tenant-a and tenant-b (decapResolver)
	for name, tc := range map[string]struct {
		persist       bool
		before, after []string // the VRFs the scope grants
		drains        bool
	}{
		"store on, both granted":     {persist: true, before: []string{"tenant-a", "tenant-b"}, after: []string{"tenant-a", "tenant-b"}, drains: true},
		"store on, granted with it":  {persist: true, before: []string{"tenant-a"}, after: []string{"tenant-a", "tenant-b"}, drains: true},
		"store on, old one revoked":  {persist: true, before: []string{"tenant-a"}, after: []string{"tenant-b"}},
		"store off, both granted":    {before: []string{"tenant-a", "tenant-b"}, after: []string{"tenant-a", "tenant-b"}},
		"store off, granted with it": {before: []string{"tenant-a"}, after: []string{"tenant-a", "tenant-b"}},
		"store off, old one revoked": {before: []string{"tenant-a"}, after: []string{"tenant-b"}},
	} {
		t.Run(name, func(t *testing.T) {
			scope := func(vrfs []string) Scope {
				s, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.1.0.0/16"}, Locators: []string{"main"}, VRFs: vrfs, EndpointSlots: []uint32{33}})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			r := newKeptRigWith(t, "groups", tc.persist, func(reg *Registration) {
				reg.Scope, reg.Config = scope(tc.before), config("tenant-a")
			})
			// decaps is the device each SID with an entry decapsulates into.
			decaps := func() map[string]uint32 {
				out, grants := map[string]uint32{}, r.sids.grants.(*fakeGrantOps)
				entries := mustEntries(t, r.sids)
				grants.mu.Lock()
				defer grants.mu.Unlock()
				for sid, entry := range entries {
					out[sid] = grants.grants[uint32(entry.AuxIndex)]
				}
				return out
			}
			before := decaps()
			if len(before) != 1 {
				t.Fatalf("before the registration %v", before)
			}
			next := r.reg
			next.Scope, next.Config = scope(tc.after), config("tenant-b")
			r.takeRemovals()
			r.register(t, next)
			p := r.plugin()
			setRestoredHold(p, time.Nanosecond)
			p.ops.expireKept()
			moved := false
			got := decaps()
			for sid, dev := range got {
				if was, old := before[sid]; old && (dev != was || dev != from) {
					t.Fatalf("%s decapsulates into %d, before into %d", sid, dev, was)
				} else if !old {
					moved = dev == to
				}
			}
			if _, drains := got[slices.Collect(maps.Keys(before))[0]]; !moved || drains != tc.drains || len(got) > 2 {
				t.Fatalf("SIDs %v, before %v", got, before)
			}
			if st, _ := r.m.StatsFor(r.reg.Name); st.PendingDeclarations != 0 {
				t.Fatalf("%d declarations pending", st.PendingDeclarations)
			}
			for _, removal := range r.takeRemovals() {
				if strings.Contains(removal, "10.1.") {
					t.Fatalf("removed %q", removal)
				}
			}
		})
	}
}

// A changed registration whose new instance stops before the old one is
// retired keeps nothing: there is no instance to declare the outputs again, so
// the host removes all of the owner's, the last write of the old instance and
// what that had kept from the one before included, before the registration
// returns ErrStoppedBeforeTakeover. The bound is not waited for, and the next
// registration writes them again.
func TestStoppedBeforeTakeoverKeepsNoOutputs(t *testing.T) {
	for _, kind := range []string{"groups", "composition", "mup"} {
		for _, persist := range []bool{true, false} {
			for _, chained := range []bool{false, true} {
				if chained && kind != "mup" { // the one with an observing configuration
					continue
				}
				t.Run(fmt.Sprintf("%s/store=%t/chained=%t", kind, persist, chained), func(t *testing.T) {
					r := newKeptRig(t, kind, persist)
					before := r.outputs(t)
					var late bgp.RouteEvent
					if kind == "mup" {
						late = mupFixture(t)[0]
					} else {
						late = customInputRoute(t, "10.1.9.0/24", "fd00:2::9", "65000:1", false)
					}
					if chained {
						// It declares nothing, so what it kept waits for the bound.
						r.register(t, r.observing(1))
						if got := r.outputs(t); !slices.Equal(got, before) || len(awaited(r.plugin())) == 0 {
							t.Fatalf("kept %q for %v, want %q", got, awaited(r.plugin()), before)
						}
					}
					r.takeRemovals()
					next := r.reg
					next.Config = append(slices.Clone(next.Config), ' ', ' ')
					succ, release, done := registeringInTheWindow(t, r.m, r.src.fakeSource, r.plugin(), late, next)
					r.m.markPluginDead(succ)
					if removed := r.takeRemovals(); len(removed) != 0 {
						t.Fatalf("removed %q while the old instance may still write", removed)
					}
					release()
					stoppedBeforeTakeover(t, <-done)
					if got, kinds := r.outputs(t), awaited(succ); len(got) != 0 || len(kinds) != 0 {
						t.Fatalf("left %q, waiting for %v", got, kinds)
					}
					if st, _ := r.m.StatsFor(r.reg.Name); !st.Dead || st.CleanupPending {
						t.Fatalf("stats %+v", st)
					}
					r.register(t, next)
					// The local SID was released, so it may get another address.
					if got := r.outputs(t); len(got) != len(before) {
						t.Fatalf("after the next registration %q, want %q", got, before)
					}
				})
			}
		}
	}
}

// opaqueSessionRegistration is the opaque session controller, which only
// exists as a WASM module: it originates routes under an input policy.
func opaqueSessionRegistration(t *testing.T) Registration {
	t.Helper()
	spec := bgp.OpaqueFamilySpec{Name: "slice_session", AFI: 1, SAFI: 220, FixedLen: 12, KeyBytes: 5}
	if err := gobgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bgp.UnregisterOpaqueFamily(spec.Name)
		gp.UnregisterOpaqueFamily(gp.NewFamily(spec.AFI, spec.SAFI))
	})
	module, err := os.ReadFile("../../out/cplane-opaque-session.wasm")
	if err != nil {
		if os.Getenv("VINBERO_CPLANE_PARITY") == "1" {
			t.Fatal(err)
		}
		t.Skip("make cplane-opaque-session")
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.1.0.0/16"}, Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{33}, OpaqueFamilies: []string{"slice_session"}})
	if err != nil {
		t.Fatal(err)
	}
	return Registration{Name: "opaque-session", Module: module, Behaviors: []uint16{0x8002}, Capabilities: testCaps(), Scope: scope,
		Families: []bgp.Family{"slice_session"}, TickInterval: 500 * time.Millisecond,
		Input: &v1.CplaneInputPolicy{Version: 1, MaxBatchEvents: 16, StaleSeconds: 5, OnInputLoss: v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP,
			Contexts: []*v1.CplaneInputContext{{Name: "peer-sessions", Grants: []*v1.CplaneInputGrant{{Families: []string{"slice_session"}, Peers: []string{"2001:db8:ff::1"}}}}}},
		Config: []byte(`{"schema_version":1,"family":"slice_session","behavior":32770,"locator":"main","slot":33,"local_sid_name":"opaque-pe2","headend_src":"fd00:200::","next_hop":"2001:db8:ff::2","min_ver":1,"max_ver":2,"initial_agreed_ver":2,"input_context":"peer-sessions","local_sessions":[{"prefix":"10.2.0.0/24","session_arg":8194},{"prefix":"10.2.1.0/24","session_arg":8195}],"receive_prefixes":["10.1.0.0/16"]}`)}
}
func opaqueSessionRoute(t *testing.T, prefix string, arg byte) bgp.RouteEvent {
	t.Helper()
	pfx := netip.MustParsePrefix(prefix)
	a := pfx.Addr().As4()
	raw := []byte{a[0], a[1], a[2], a[3], byte(pfx.Bits()), 1, 2, 0, 0, 0, arg, 0}
	nlri, err := gp.NewPluginOpaqueNLRI(gp.NewFamily(1, 220), raw)
	if err != nil {
		t.Fatal(err)
	}
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	attrs := []gp.PathAttributeInterface{gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service,
		gp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:100:0:1::"), gp.SRBehavior(0x8002), gp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 32, 0, 0))))}
	p, err := gobgppath.Encode(gp.NewFamily(1, 220), nlri, attrs)
	if err != nil {
		t.Fatal(err)
	}
	return bgp.RouteEvent{Family: "slice_session", Source: bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ff::1")}, EndpointBehavior: 0x8002,
		Opaque:  &bgp.OpaqueRoute{Family: "slice_session", NLRI: raw, RouteKey: nlri.RouteKey(), SRv6SID: "fd00:100:0:1::", NextHop: "2001:db8:ff::1", SIDStructure: st, EndpointBehavior: 0x8002},
		BGPPath: &bgp.EncodedBGPPath{Codec: p.Codec, AFI: p.AFI, SAFI: p.SAFI, NLRI: p.NLRI, RouteKey: nlri.RouteKey(), Attributes: p.Attributes}}
}

// A predecessor that owes a removal, or whose input still misses a path,
// leaves nothing to keep.
func TestOwedStateIsFlushedByAChangedRegistration(t *testing.T) {
	for name, owe := range map[string]func(*testing.T, *Manager, *fakeHeadendOps, *plugin){
		"nothing": func(*testing.T, *Manager, *fakeHeadendOps, *plugin) {},
		"removal": func(t *testing.T, m *Manager, ops *fakeHeadendOps, p *plugin) {
			// The removal of the group still fails when the old worker stops.
			ops.failDelete("10.1.9.0/24")
			p.input.sources.see(EncodeRouteEvent(vpnWithdraw(t, "10.1.0.0/24")), m.seq.Add(1))
		},
		"lost path": func(t *testing.T, _ *Manager, _ *fakeHeadendOps, p *plugin) {
			p.input.sources.mu.Lock()
			defer p.input.sources.mu.Unlock()
			p.input.sources.paths[sourceOf(t, vpnPath(t, "10.1.0.0/24", "fd00:2::1"))].lostSeq = 1
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
			twoRoutes(t, m, src, ops, p)
			setStale(p, time.Hour)
			owe(t, m, ops, p)
			src.mu.Lock()
			src.snapshotErr = errors.New("no rib")
			src.mu.Unlock()
			ops.takeWrites()
			reg := p.reg
			reg.Scope.HeadendPrefixes = append(slices.Clone(reg.Scope.HeadendPrefixes), netip.MustParsePrefix("10.250.0.0/16"))
			// The flush meets the same failure, and the registration reports it.
			if err := m.Register(context.Background(), reg); (err != nil) != (name == "removal") {
				t.Fatalf("registration: %v", err)
			}
			// 10.1.1.0/24 rests on the path that is neither lost nor withdrawn.
			if flushed := slices.Contains(ops.takeWrites(), "delete v4 10.1.1.0/24"); flushed != (name != "nothing") {
				t.Fatalf("flushed = %v", flushed)
			}
		})
	}
}

// A route that cannot be withdrawn at the bound is tried again until it is
// gone, whether or not the local SID it leads to waits for the bound too. The
// SID stays while the route does.
func TestKeptRouteThatCannotBeWithdrawnIsTriedAgain(t *testing.T) {
	for _, declared := range []bool{false, true} {
		t.Run(fmt.Sprintf("local SID declared=%t", declared), func(t *testing.T) {
			r := newKeptRig(t, "opaque", true)
			r.src.mu.Lock()
			r.src.snapshotErr = errors.New("no rib")
			r.src.mu.Unlock()
			next := r.reg
			next.Config = append(slices.Clone(next.Config), ' ')
			if err := r.m.Register(context.Background(), next); err != nil {
				t.Fatal(err)
			}
			ops := r.plugin().ops
			routes := ops.advertise.LiveRoutes(ops.owner)
			if len(routes) == 0 || len(mustEntries(t, r.sids)) != 1 || len(awaited(r.plugin())) == 0 {
				t.Fatalf("kept routes %v, local SIDs %v, waiting for %v", routes, mustEntries(t, r.sids), awaited(r.plugin()))
			}
			if declared {
				// Applied directly: with no replay, a declaration would wait.
				ops.applyMu.Lock()
				ops.localSIDs.mu.Lock()
				sid := ops.localSIDs.live[ops.owner]["opaque-pe2"]
				ops.localSIDs.mu.Unlock()
				err := ops.applyLocalSIDTxnLocked(&applyTxn{sids: []LocalSID{{Name: sid.Name, Locator: sid.Locator, Slot: sid.slot,
					AuxRaw: sid.auxRaw, DecapVRF: sid.decapVRF, ArgumentLen: sid.argumentLen}}})
				ops.applyMu.Unlock()
				if kinds := awaited(r.plugin()); err != nil || slices.Contains(kinds, v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID) {
					t.Fatalf("declaring the local SID: %v, waiting for %v", err, kinds)
				}
			}
			refuse := func(prefix string) {
				r.adv.mu.Lock()
				defer r.adv.mu.Unlock()
				r.adv.failWithdraw = prefix
			}
			refuse(routes[0].Prefix)
			setRestoredHold(r.plugin(), time.Nanosecond)
			for range 3 {
				if wait := ops.expireKept(); wait <= 0 {
					t.Fatal("no other try is due while a route is left")
				}
				if left := ops.advertise.LiveRoutes(ops.owner); len(left) != len(routes) || len(mustEntries(t, r.sids)) != 1 {
					t.Fatalf("routes %v, local SIDs %v while the withdrawal fails", left, mustEntries(t, r.sids))
				}
			}
			refuse("none")
			if wait := ops.expireKept(); wait != 0 {
				t.Fatalf("something is waited for after the withdrawal: %v", wait)
			}
			if left := ops.advertise.LiveRoutes(ops.owner); len(left) != 0 || (len(mustEntries(t, r.sids)) == 1) != declared {
				t.Fatalf("routes %v, local SIDs %v after the withdrawal", left, mustEntries(t, r.sids))
			}
		})
	}
}

// composing registers r's plugin, which declares keyed groups, again as one
// that declares a composition and no local SID.
func (r *keptRig) composing() Registration {
	next := r.reg
	next.Config = customKeptConfig(false, "")
	return next
}

// backdate moves the start of each headend and local SID p keeps since before
// then by d into the past.
func backdate(p *plugin, then time.Time, d time.Duration) {
	p.ops.applyMu.Lock()
	defer p.ops.applyMu.Unlock()
	for _, key := range p.ops.groups.kept() {
		if g := p.ops.groups.groups[key]; g.since.Before(then) {
			g.since = g.since.Add(-d)
			p.ops.groups.groups[key] = g
		}
	}
	p.ops.localSIDs.mu.Lock()
	defer p.ops.localSIDs.mu.Unlock()
	live := p.ops.localSIDs.live[p.ops.owner]
	for name, got := range live {
		if got.keptFromReplaced() && got.keptSince.Before(then) {
			got.keptSince = got.keptSince.Add(-d)
			live[name] = got
		}
	}
}

// What the instance in between declared itself is kept from the registration
// that replaces that instance, not from the one before.
func TestOutputDeclaredInBetweenHasItsOwnBound(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	r.src.setRib()
	next := r.composing()
	r.register(t, next)
	p := r.plugin()
	setRestoredHold(p, time.Hour)
	first := keptStarts(p)
	if len(first) != 3 { // two headends and the local SID
		t.Fatalf("waits for a declaration: %v", first)
	}
	// The instance in between declares a group and does not state its
	// declaration complete.
	if err := putGroups(p.ops, vpnGroup("y", "vpn", "10.1.9.0/24")); err != nil {
		t.Fatal(err)
	}
	next.Config = append(slices.Clone(next.Config), ' ')
	r.reregister(t, next, func() {
		p := r.plugin()
		setRestoredHold(p, time.Hour)
		again := keptStarts(p)
		var latest time.Time
		for output, since := range again {
			if was, ok := first[output]; ok && !since.Equal(was) {
				t.Errorf("the bound of %q moved from %v to %v", output, was, since)
			}
			latest = later(latest, since)
		}
		if len(again) != len(first)+1 || slices.Contains(slices.Collect(maps.Values(first)), latest) {
			t.Errorf("starts %v after %v, want one more and later", again, first)
		}
		// The bound passes for what the first registration kept.
		backdate(p, latest, 2*time.Hour)
		if wait := p.ops.expireKept(); wait <= 0 {
			t.Errorf("nothing waits any more")
		}
		if got := r.outputs(t); !slices.Equal(got, []string{"headend 10.1.9.0/24"}) {
			t.Errorf("after the first bound: %q", got)
		}
		setRestoredHold(p, time.Hour)
	})
	passKeptBound(t, r.m, r.reg.Name)
	if got := r.outputs(t); len(got) != 0 {
		t.Fatalf("after the second bound: %q", got)
	}
}

// An output that cannot be removed at its bound is tried again for as long as
// it takes, and a later registration keeps what was declared meanwhile.
func TestStuckRemovalDoesNotShortenALaterBound(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	r.maps.failDelete("10.1.1.0/24")
	r.src.setRib(resyncRoutes(t, 1)...)
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.register(t, next)
	p := r.plugin()
	stuck := keptStarts(p)
	if len(stuck) != 1 {
		t.Fatalf("only the headend that cannot be removed should wait: %v", stuck)
	}
	p.ops.applyMu.Lock()
	for key := range stuck {
		p.ops.groups.groups[key].since = time.Now().Add(-time.Hour)
	}
	p.ops.applyMu.Unlock()
	next.Config = append(slices.Clone(next.Config), ' ')
	r.reregister(t, next, func() {
		if wait := r.plugin().ops.expireKept(); wait != restoredRetryEvery {
			t.Errorf("the next try is due in %v", wait)
		}
		if got := r.outputs(t); len(got) != 3 {
			t.Errorf("before the replay: %q", got)
		}
	})
	r.maps.failDelete("")
	waitFor(t, "the removal that failed", func() bool { return len(awaited(r.plugin())) == 0 })
	if got, want := r.outputs(t), []string{"headend 10.1.0.0/24", "sid fd00:1:1:1::/128"}; !slices.Equal(got, want) {
		t.Fatalf("in the end: %q, want %q", got, want)
	}
}

// Kept headends do not take the place of declared ones: those both instances
// declare stay, and the others make room.
func TestDeclaredOutputsComeBeforeKeptOnes(t *testing.T) {
	for _, from := range []string{"groups", "composition"} {
		t.Run("from "+from, func(t *testing.T) {
			r := newKeptRig(t, from, false)
			r.m.quotas.MaxHeadendEntries = 2
			r.src.setRib(resyncRoutes(t, 1)[0], customInputRoute(t, "10.1.2.0/24", "fd00:2::3", "65000:1", false))
			next := r.reg
			next.Config = customKeptConfig(from != "groups", "main")
			r.takeRemovals()
			r.reregister(t, next, func() { setRestoredHold(r.plugin(), time.Hour) })
			want := []string{"headend 10.1.0.0/24", "headend 10.1.2.0/24", "sid fd00:1:1:1::/128"}
			if got := r.outputs(t); !slices.Equal(got, want) {
				t.Fatalf("after the replay: %q, want %q", got, want)
			}
			if removed := r.takeRemovals(); !slices.Equal(removed, []string{"delete v4 10.1.1.0/24"}) {
				t.Fatalf("removed %q", removed)
			}
			if st, _ := r.m.StatsFor(r.reg.Name); st.OutputFailure != "" || st.PendingDeclarations != 0 {
				t.Fatalf("output failure %q, %d declarations pending", st.OutputFailure, st.PendingDeclarations)
			}
		})
	}
}

// An owner record whose headend is gone, which a removal that failed part way
// leaves, is dropped and costs no other output.
func TestBareOwnerRecordKeepsTheRest(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	before, owner := r.outputs(t), r.plugin().ops.owner
	r.maps.tamperV4(func(_ map[string]*bpf.HeadendEntry, owners map[string]bpf.OwnerTag) { owners["10.1.7.0/24"] = owner })
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.takeRemovals()
	r.reregister(t, next, func() {
		if got := r.outputs(t); !slices.Equal(got, before) {
			t.Errorf("before the replay: %q, want %q", got, before)
		}
	})
	if removed := r.takeRemovals(); !slices.Equal(removed, []string{"delete v4 10.1.7.0/24"}) {
		t.Errorf("removed %q", removed)
	}
}

// A set of routes of which one is refused leaves the others advertised,
// whichever of them comes first, as without a replaced instance: they are
// declared, so no bound withdraws them.
func TestPartlyRefusedRoutesStayAdvertised(t *testing.T) {
	for refused := range 2 {
		t.Run(fmt.Sprintf("route=%d", refused), func(t *testing.T) {
			r := newKeptRig(t, "opaque", false)
			routes := r.m.advertise.LiveRoutes(r.plugin().ops.owner)
			if len(routes) != 2 {
				t.Fatalf("setup: %d routes", len(routes))
			}
			r.adv.mu.Lock()
			r.adv.failKey = routes[refused].OpaqueRouteKey
			r.adv.mu.Unlock()
			before := r.outputs(t)
			next := r.reg
			// Change an attribute so the host actually has to send an update.
			next.Config = []byte(strings.Replace(string(next.Config), "2001:db8:ff::2", "2001:db8:ff::3", 1))
			r.takeRemovals()
			r.register(t, next)
			if st, _ := r.m.StatsFor(r.reg.Name); st.OutputFailure == "" && st.PendingDeclarations == 0 {
				t.Fatalf("setup: the set was not refused: %+v", st)
			}
			passKeptBound(t, r.m, r.reg.Name)
			if got := r.outputs(t); !slices.Equal(got, before) {
				t.Fatalf("after the bound: %q, want %q", got, before)
			}
			if removed := r.takeRemovals(); len(removed) != 0 {
				t.Fatalf("removed %q", removed)
			}
		})
	}
}

// declareRoutes declares routes as a commit of p's controller would.
func declareRoutes(t *testing.T, p *plugin, routes ...AdvertisedRoute) error {
	t.Helper()
	txn := &applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, routes: routes}
	p.ops.mu.Lock()
	txn.inputEpoch = p.ops.inputEpoch
	published := p.ops.recordCommitLocked(txn)
	p.ops.mu.Unlock()
	if !published {
		t.Fatal("the commit was staged")
	}
	return p.ops.applySuperseding(txn)
}

// sid is the address of the rig's local SID.
func (r *keptRig) sid(t *testing.T) string {
	t.Helper()
	for prefix := range mustEntries(t, r.sids) {
		return netip.MustParsePrefix(prefix).Addr().String()
	}
	t.Fatal("no local SID")
	return ""
}

// A route the replaced instance declared is bounded although it is not on the
// wire at the registration: its VRF has no binding then, or the binding is back
// and the route could not be sent yet. After the bound nothing brings it back.
func TestRouteOffTheWireIsBounded(t *testing.T) {
	for _, owed := range []bool{false, true} {
		t.Run(fmt.Sprintf("owed=%t", owed), func(t *testing.T) {
			r := newKeptRig(t, "groups", false)
			old := r.plugin()
			if err := declareRoutes(t, old, vpnRoute("10.7.0.0/24", r.sid(t))); err != nil {
				t.Fatal(err)
			}
			routes := func() int { return r.m.advertise.LiveCount(old.ops.owner) }
			refuse := func(prefix string) {
				r.adv.mu.Lock()
				defer r.adv.mu.Unlock()
				r.adv.failOn = prefix
			}
			bindings := old.ops.guard.bindings.(*fakeBindingSource)
			binding, _ := bindings.Get(testVRF)
			rebind := func() {
				bindings.set(testVRF, binding)
				r.m.ReconcileAdvertised(context.Background())
			}
			bindings.remove(testVRF)
			r.m.ReconcileAdvertised(context.Background())
			if owed {
				refuse("10.7.0.0/24")
				rebind()
			}
			if routes() != 0 {
				t.Fatal("setup: the route is on the wire")
			}
			next := r.reg
			next.Config = append(slices.Clone(next.Config), ' ')
			r.reregister(t, next, func() { setRestoredHold(r.plugin(), time.Hour) })
			p := r.plugin()
			if owed {
				refuse("")
				allowRouteRetry(p.ops)
				p.ops.RetryPending()
				if routes() != 1 {
					t.Fatal("setup: the route owed was not sent")
				}
			}
			passKeptBound(t, r.m, r.reg.Name)
			if !owed {
				rebind()
			}
			p.ops.RetryPending()
			if got := routes(); got != 0 {
				t.Fatalf("after the bound: %d routes the new instance never declared", got)
			}
		})
	}
}

// A set that fails part way is the declaration from then on, in place of the
// replaced instance's: a route only that one declared, and that was off the
// wire, does not come back when the host pays the advertisement it owes.
func TestFailedSetReplacesTheKeptDeclaration(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	old, sid := r.plugin(), r.sid(t)
	declared, stuck, off := vpnRoute("10.7.0.0/24", sid), vpnRoute("10.7.1.0/24", sid), vpnRoute("10.7.2.0/24", sid)
	if err := declareRoutes(t, old, declared, stuck, off); err != nil {
		t.Fatal(err)
	}
	live := func() []string {
		var prefixes []string
		for _, route := range r.m.advertise.LiveRoutes(old.ops.owner) {
			prefixes = append(prefixes, route.Prefix)
		}
		slices.Sort(prefixes)
		return prefixes
	}
	fail := func(send, withdraw string) {
		r.adv.mu.Lock()
		defer r.adv.mu.Unlock()
		r.adv.failOn, r.adv.failWithdraw = send, withdraw
	}
	bindings := old.ops.guard.bindings.(*fakeBindingSource)
	binding, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	r.m.ReconcileAdvertised(context.Background())
	fail(off.Prefix, "none")
	bindings.set(testVRF, binding)
	r.m.ReconcileAdvertised(context.Background())
	want := []string{declared.Prefix, stuck.Prefix}
	if got := live(); !slices.Equal(got, want) {
		t.Fatalf("setup: %q, want %q", got, want)
	}
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.reregister(t, next, func() { setRestoredHold(r.plugin(), time.Hour) })
	p := r.plugin()
	fail(off.Prefix, stuck.Prefix)
	if declareRoutes(t, p, declared) == nil {
		t.Fatal("setup: the set was applied")
	}
	fail("", "none")
	allowRouteRetry(p.ops)
	p.ops.RetryPending()
	// Re-derivation now also finishes the failed withdrawal. Neither
	// the omitted route nor the one off the wire belongs to the set.
	want = []string{declared.Prefix}
	if got := live(); !slices.Equal(got, want) {
		t.Fatalf("after the retry: %q, want %q", got, want)
	}
}

// A group that is refused for one of its headends still declares the others:
// the statement that the declaration is complete does not end a kept one it
// names, which goes at the bound. One that no group names ends at once.
func TestRefusedGroupKeepsTheHeadendsItNames(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	r.src.setRib()
	// An instance that composes, so that its own replay ends no keyed headend.
	r.reregister(t, r.composing(), func() { setRestoredHold(r.plugin(), time.Hour) })
	named, unnamed := "headend 10.1.0.0/24", "headend 10.1.1.0/24"
	if got := r.outputs(t); !slices.Contains(got, named) || !slices.Contains(got, unnamed) {
		t.Fatalf("setup: %q", got)
	}
	g := vpnGroup("x", "vpn", "10.1.0.7/24")
	g.Headends = append(g.Headends, &v1.PluginHeadendEntry{TriggerPrefix: "192.168.0.0/24", Segments: []string{"fd00:9::1"}, SrcAddr: "fd00:feed::1"})
	p := r.plugin()
	if err := completeGroups(p.ops, g); err != nil {
		t.Fatal(err)
	}
	if n := p.ops.PendingDeclarations(); n != 1 {
		t.Fatalf("setup: %d declarations pending, want the refused group", n)
	}
	if got := r.outputs(t); !slices.Contains(got, named) || slices.Contains(got, unnamed) {
		t.Fatalf("after the refused declaration: %q, want %q and not %q", got, named, unnamed)
	}
	passKeptBound(t, r.m, r.reg.Name)
	if got := r.outputs(t); slices.Contains(got, named) {
		t.Fatalf("after the bound: %q", got)
	}
}

// So does a set of which one route the replaced instance left cannot be
// withdrawn. The set is the declaration from then on, and applying it again
// withdraws that route. A set refused as a whole declares nothing.
func TestRoutesDeclaredByAFailedSet(t *testing.T) {
	routes := func(sid string) []AdvertisedRoute {
		return []AdvertisedRoute{vpnRoute("10.7.0.0/24", sid), vpnRoute("10.7.1.0/24", sid)}
	}
	for name, tc := range map[string]struct {
		stuck, declared int
		refused         bool
		want            int // routes left at the bound
	}{
		"first stuck":  {stuck: 0, declared: 1, want: 2},
		"second stuck": {stuck: 1, declared: 0, want: 2},
		"refused":      {stuck: -1, declared: 0, refused: true, want: 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := newKeptRig(t, "groups", false)
			all := routes(r.sid(t))
			if err := declareRoutes(t, r.plugin(), all...); err != nil {
				t.Fatal(err)
			}
			next := r.reg
			next.Config = append(slices.Clone(next.Config), ' ')
			r.register(t, next)
			p := r.plugin()
			setRestoredHold(p, time.Hour)
			if got := awaited(p); !slices.Equal(got, []v1.PluginApplyKind{v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE}) {
				t.Fatalf("setup: waits for %v", got)
			}
			if tc.stuck >= 0 {
				r.adv.mu.Lock()
				r.adv.failWithdraw = all[tc.stuck].Prefix
				r.adv.mu.Unlock()
			}
			set := []AdvertisedRoute{all[tc.declared]}
			if tc.refused {
				set = append(set, set[0])
			}
			if declareRoutes(t, p, set...) == nil {
				t.Fatal("setup: the set was applied")
			}
			setRestoredHold(p, time.Nanosecond)
			p.ops.expireKept()
			if got := r.m.advertise.LiveCount(p.ops.owner); got != tc.want {
				t.Fatalf("at the bound: %d routes, want %d", got, tc.want)
			}
			if tc.refused {
				return
			}
			r.adv.mu.Lock()
			r.adv.failWithdraw = "none"
			r.adv.mu.Unlock()
			if err := declareRoutes(t, p, set...); err != nil {
				t.Fatal(err)
			}
			if left := r.m.advertise.LiveRoutes(p.ops.owner); len(left) != 1 || left[0].Prefix != set[0].Prefix {
				t.Fatalf("once it can be withdrawn: %+v", left)
			}
		})
	}
}

// Local SIDs wait at the bound for a headend that cannot be removed, which
// may lead to them.
func TestKeptLocalSIDWaitsForTheOtherRemovals(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	r.src.setRib()
	r.maps.failDelete("10.1.1.0/24")
	r.register(t, r.composing())
	ops := r.plugin().ops
	setRestoredHold(r.plugin(), time.Nanosecond)
	if wait := ops.expireKept(); wait != restoredRetryEvery {
		t.Fatalf("the next try is due in %v", wait)
	}
	if got, want := r.outputs(t), []string{"headend 10.1.1.0/24", "sid fd00:1:1:1::/128"}; !slices.Equal(got, want) {
		t.Fatalf("while a removal fails: %q, want %q", got, want)
	}
	r.maps.failDelete("")
	if wait := ops.expireKept(); wait != 0 || len(r.outputs(t)) != 0 {
		t.Fatalf("after the removal: next in %v, %q", wait, r.outputs(t))
	}
}

// When the headends cannot be made what the groups record, an unchanged
// registration keeps them as a changed one does, each for the declaration
// that replaces it.
func TestUnmatchedGroupsAreKeptByTheirKind(t *testing.T) {
	r := newKeptRig(t, "composition", false)
	old := r.plugin().ops
	if err := putGroups(old, vpnGroup("y", "vpn", "10.1.9.0/24")); err != nil {
		t.Fatal(err)
	}
	r.maps.tamperV4(func(main map[string]*bpf.HeadendEntry, owners map[string]bpf.OwnerTag) {
		main["10.1.8.0/24"], owners["10.1.8.0/24"] = main["10.1.9.0/24"], old.owner
	})
	r.maps.failDelete("10.1.8.0/24")
	r.reregister(t, r.reg, func() {
		ops := r.plugin().ops
		ops.applyMu.Lock()
		defer ops.applyMu.Unlock()
		for kind, want := range map[v1.PluginApplyKind]int{
			v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION: 3, // its two and the one no group records
			v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS:      1,
		} {
			if held := ops.groups.heldFor(kind); len(held) != want {
				t.Errorf("%v ends %q, want %d", kind, held, want)
			}
		}
	})
}

// Each local SID, and each drain held for one, waits from the registration
// that first kept it, and one an earlier run left from the restart's decision
// (no start). Only what is due goes, and the cleanup of a lost input keeps
// only what a registration kept.
func TestLocalSIDsWaitEachFromTheirOwnStart(t *testing.T) {
	first := time.Now()
	second := first.Add(time.Second)
	waiting := func(t *testing.T) *LocalSIDSet {
		t.Helper()
		set := newHandoverFixture(t).set
		var sids []LocalSID
		for _, name := range []string{"earlier run", "first", "second"} {
			sids = append(sids, LocalSID{Name: name, Locator: "main", Slot: 32, AuxRaw: []byte{1}})
		}
		if _, _, err := set.Apply(ownerA, sids, unlimited); err != nil {
			t.Fatal(err)
		}
		set.mu.Lock()
		for name, since := range map[string]time.Time{"earlier run": {}, "first": first} {
			got := set.live[ownerA][name]
			got.awaitingRedeclare, got.keptSince = true, since
			set.live[ownerA][name] = got
		}
		held := set.live[ownerA]["second"]
		held.Name, held.drain = "drain", drainState{phase: drainHeld}
		set.draining[ownerA] = []AllocatedSID{held}
		set.mu.Unlock()
		set.MarkAwaitingRedeclare(ownerA, second)
		return set
	}
	starts := func(set *LocalSIDSet) map[string]time.Time {
		out := map[string]time.Time{}
		for _, got := range set.unadopted(ownerA) {
			out[got.Name] = got.keptSince
		}
		return out
	}
	want := map[string]time.Time{"earlier run": {}, "first": first, "second": second, "drain": second}
	t.Run("bound", func(t *testing.T) {
		set := waiting(t)
		if got := starts(set); !maps.Equal(got, want) {
			t.Fatalf("starts %v, want %v", got, want)
		}
		due := func(got AllocatedSID) bool { return got.keptSince.Equal(first) }
		if drop := set.UnadoptedDropAddresses(ownerA, due); len(drop) != 1 {
			t.Fatalf("addresses to go: %v", drop)
		}
		if aborted, err := set.ReleaseUnadoptedIf(ownerA, due, nil); aborted || err != nil {
			t.Fatalf("aborted %t, %v", aborted, err)
		}
		want := maps.Clone(want)
		delete(want, "first")
		if got := starts(set); !maps.Equal(got, want) {
			t.Fatalf("left %v, want %v", got, want)
		}
	})
	t.Run("lost input", func(t *testing.T) {
		set := waiting(t)
		if err := set.ReleaseNotAwaitedIf(ownerA, nil); err != nil {
			t.Fatal(err)
		}
		want := maps.Clone(want)
		delete(want, "earlier run")
		if got := starts(set); !maps.Equal(got, want) {
			t.Fatalf("left %v, want %v", got, want)
		}
	})
}

// A name that is declared, with a change or without, ends the wait of its older
// addresses too, and one an earlier run left is not confirmed before its entry
// is checked.
func TestConfirmedLocalSIDEndsTheWaitOfItsDrains(t *testing.T) {
	set := newHandoverFixture(t).set
	declared := func(names ...string) (sids []LocalSID) {
		for _, name := range names {
			sids = append(sids, LocalSID{Name: name, Locator: "main", Slot: 32, AuxRaw: []byte{1}})
		}
		return sids
	}
	names := []string{"changed", "earlier run", "missing", "same"}
	if _, _, err := set.Apply(ownerA, declared(names...), unlimited); err != nil {
		t.Fatal(err)
	}
	set.mu.Lock()
	for _, name := range names {
		held := set.live[ownerA][name]
		held.drain = drainState{phase: drainHeld}
		set.draining[ownerA] = append(set.draining[ownerA], held)
	}
	set.mu.Unlock()
	set.MarkAwaitingRedeclare(ownerA, time.Now())
	set.mu.Lock()
	left := set.live[ownerA]["earlier run"]
	left.fromInventory = true
	set.live[ownerA]["earlier run"] = left
	set.mu.Unlock()
	set.ConfirmDeclared(ownerA, append(declared("earlier run", "same"), LocalSID{Name: "changed", Locator: "main", Slot: 33}), unlimited)
	var waits []string
	for _, got := range set.unadopted(ownerA) {
		if !got.keptSince.IsZero() {
			waits = append(waits, got.Name)
		}
	}
	slices.Sort(waits)
	if want := []string{"earlier run", "earlier run", "missing", "missing"}; !slices.Equal(waits, want) {
		t.Fatalf("still wait: %q, want %q", waits, want)
	}
}

// Register four times without waiting for any replay. Only the headend
// the earlier run left undeclared should go, after the restart decision.
func TestQuickReplacementsCarryRestoredGroups(t *testing.T) {
	for _, changed := range []bool{false, true} {
		for _, decideBetween := range []bool{false, true} {
			t.Run(fmt.Sprintf("changed=%t/decided=%t", changed, decideBetween), func(t *testing.T) {
				r := newRestartRig(t, customGroupsConfig, 0)
				m, _ := r.restart(t, r.firstRun(t), true)
				r.ops.takeWrites()
				reg := r.reg
				for i := range 4 {
					if changed {
						reg.Config = append(slices.Clone(reg.Config), ' ')
					}
					if err := m.Register(context.Background(), reg); err != nil {
						t.Fatal(err)
					}
					if i == 1 {
						setRestoredHold(current(m), 30*time.Second)
						if decideBetween {
							m.RestartDecided()
						}
					}
				}
				p := current(m)
				setRestoredHold(p, 30*time.Second)
				if !decideBetween {
					waitDelivered(t, m, "custom-behavior")
					if writes := r.ops.takeWrites(); len(writes) != 0 {
						t.Fatalf("the replacements wrote %v, want nothing", writes)
					}
					if keys := p.ops.restoredKeys(); len(keys) != 1 {
						t.Fatalf("restored groups of the successor: %q", keys)
					}
					m.RestartDecided()
				}
				waitFor(t, "the replay after the decision to end the restored group", func() bool { return !installed(r.ops, "10.1.9.0/24") })
				waitDelivered(t, m, "custom-behavior")
				if got := sortedV4(r.ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) {
					t.Fatalf("entries after the decision: %v", got)
				}
				if removed := deletes(r.ops.takeWrites()); !slices.Equal(removed, []string{"delete v4 10.1.9.0/24"}) {
					t.Fatalf("removed %v", removed)
				}
				p.ops.mu.Lock()
				st := p.ops.restoredState
				p.ops.mu.Unlock()
				if !st.decided {
					t.Fatalf("the last instance has no decision: %+v", st)
				}
			})
		}
	}
}

// Stop publication after it checks the registry, while it waits for the
// shared apply lock. The next registration moves the sources before the
// worker finishes publishing.
func (r *keptRig) replaceDuringPublication(t *testing.T, first, second Registration, keyed bool, paused func(*plugin)) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	r.src.setGate(entered, release)
	defer r.src.setGate(nil, nil)
	if err := r.m.Register(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(60 * time.Second):
		close(release)
		t.Fatal("no replay")
	}
	p := r.plugin()
	setRestoredHold(p, time.Hour)
	starts := keptStarts(p)
	taken := make(chan struct{})
	script(t, p, func(b *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		out, err := call()
		if hasEventKind(b, v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY) {
			p.ops.applyMu.Lock()
			close(taken)
		}
		return out, err
	})
	// Keep the successor from restating the groups until we have checked
	// the deadline each headend carried through the swap.
	resume := make(chan struct{})
	defer close(resume)
	r.src.setGate(make(chan struct{}), resume)
	close(release)
	select {
	case <-taken:
	case <-time.After(60 * time.Second):
		t.Fatal("no end of replay")
	}
	done := make(chan error, 1)
	func() {
		defer p.ops.applyMu.Unlock()
		waitFor(t, "publication to mark the input ready", func() bool {
			p.ops.mu.Lock()
			defer p.ops.mu.Unlock()
			return p.ops.inputReady
		})
		go func() { done <- r.m.Register(context.Background(), second) }()
		select {
		case <-p.worker.stop:
			// Compiling the second module under -race can take longer
			// than the default hold. We still hold the shared applyMu.
			r.plugin().ops.restoredHoldOverride = time.Hour
		case err := <-done:
			t.Fatalf("registration returned before teardown: %v", err)
		case <-time.After(90 * time.Second):
			t.Fatal("the second registration did not stop the worker")
		}
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(starts) == 0 {
		t.Fatal("the first replacement kept nothing")
	}
	if paused != nil {
		defer paused(r.plugin())
	}
	again := keptStarts(r.plugin())
	for key, since := range starts {
		if isRestoredKey(key) && !again[key].Equal(since) && keyed {
			t.Errorf("headend %q held since %v, now %v", key, since, again[key])
		}
	}
}

func TestSecondRegistrationDuringPublication(t *testing.T) {
	for _, kind := range []string{"groups", "composition", "mup", "opaque"} {
		for _, changed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/changed=%t", kind, changed), func(t *testing.T) {
				r := newKeptRig(t, kind, false)
				before, values := r.outputs(t), r.maps.snapshotV4()
				first := r.reg
				first.Config = append(slices.Clone(first.Config), ' ')
				second := first
				if changed {
					second.Config = append(slices.Clone(second.Config), ' ')
				}
				r.takeChanges()
				r.replaceDuringPublication(t, first, second, kind == "groups" || kind == "opaque", nil)
				if got := r.outputs(t); !slices.Equal(got, before) {
					t.Errorf("after the second registration: %q, want %q", got, before)
				}
				waitDelivered(t, r.m, r.reg.Name)
				if got := r.outputs(t); !slices.Equal(got, before) {
					t.Errorf("after the replay: %q, want %q", got, before)
				}
				if removed := r.takeRemovals(); len(removed) != 0 {
					t.Errorf("removed %q", removed)
				}
				for key, entry := range r.maps.snapshotV4() {
					if was := values[key]; was == nil || *entry != *was {
						t.Errorf("%s is %+v, was %+v", key, entry, was)
					}
				}
			})
		}
	}
}

// A source check can first find the tracker closed at commit or at
// publication. Even a group checked before that one must stay pending.
func TestHandedOverGroupsStayPending(t *testing.T) {
	for _, atCommit := range []bool{true, false} {
		t.Run(fmt.Sprintf("at commit=%t", atCommit), func(t *testing.T) {
			p, f, tracker := trackedOps(t)
			p.beginInputReplay()
			_, h := pathKeyOf("one")
			handPath(tracker, "one", 1, "mobile")
			if atCommit {
				tracker.handOver(nil)
			}
			a := withSources(grp("a", [2]byte{1, 1}))
			b := withSources(grp("b", [2]byte{2, 2}), h)
			if err := completeGroups(p, a, b); err != nil {
				t.Fatal(err)
			}
			if !atCommit {
				tracker.handOver(nil)
			}
			publishReplay(t, p)
			wantOwned(t, p, f)
			p.mu.Lock()
			defer p.mu.Unlock()
			if !p.groupSweepDueLocked() || p.groupDecl["a"] == nil || p.groupDecl["b"] == nil {
				t.Fatalf("sweep due %t, pending %v", p.groupSweepDueLocked(), slices.Sorted(maps.Keys(p.groupDecl)))
			}
		})
	}
}

func TestKeptWithdrawalSurvivesGroupRepair(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	old := r.plugin()
	route := vpnRoute("10.7.0.0/24", r.sid(t))
	if err := declareRoutes(t, old, route); err != nil {
		t.Fatal(err)
	}
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.register(t, next)
	p := r.plugin()
	ops := p.ops
	if len(awaited(p)) != 1 || ops.advertise.LiveCount(ops.owner) != 1 {
		t.Fatal("setup")
	}
	r.adv.mu.Lock()
	r.adv.failWithdraw = route.Prefix
	r.adv.mu.Unlock()
	if err := declareAdvertise(t, ops); err == nil || ops.PendingDeclarations() != 1 {
		t.Fatalf("want failed withdrawal with retry, got %v", err)
	}
	// The host replays input after a refused GROUPS put. The plugin
	// restates its groups and local SID but makes no new ADVERTISE call.
	groups, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.ApplyPut(groups, []byte{0xff}); err == nil {
		t.Fatal("expected refused groups put")
	}
	r.m.repairRefusedGroups(p)
	waitFor(t, "repair replay", func() bool { return ops.groupsTakenWhole() })
	waitDelivered(t, r.m, r.reg.Name)
	if n, _, _ := resyncState(r.m, p); n != 1 || !ops.groupsTakenWhole() {
		t.Fatalf("expected one successful repair replay, got %d", n)
	}
	r.adv.mu.Lock()
	r.adv.failWithdraw = "none"
	r.adv.mu.Unlock()

	setRestoredHold(p, time.Nanosecond)
	ops.expireKept()
	allowRouteRetry(ops)
	ops.RetryPending()
	if ops.advertise.LiveCount(ops.owner) != 0 {
		t.Errorf("omitted route still live, pending %d, waiting for %v", ops.PendingDeclarations(), awaited(p))
	}
}

func TestKeptSIDPruneWithLowerQuota(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	g := vpnGroup("local", "vpn", "10.1.9.0/24")
	g.Headends[0].Segments = []string{r.sid(t)}
	if err := putGroups(r.plugin().ops, g); err != nil {
		t.Fatal(err)
	}
	if len(r.maps.snapshotV4()) != 3 {
		t.Fatal("setup")
	}
	r.m.quotas.MaxHeadendEntries = 1
	next := r.composing()
	next.Capabilities, _ = wasm.ParseCapabilities([]string{"headend", "advertise"})
	r.src.setRib(resyncRoutes(t, 1)...)
	r.reregister(t, next, func() {
		got := r.maps.snapshotV4()
		if got["10.1.9.0/24"] != nil || got["10.1.0.0/24"] == nil || got["10.1.1.0/24"] == nil {
			t.Errorf("before replay, want both unrelated headends, got %v", r.outputs(t))
		}
	})
}

func TestKeptRemovalsApartWithLowerQuota(t *testing.T) {
	owner, f := compositionOps(t)
	if err := putComposition(owner, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 1}, [2]byte{3, 1})); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, owner, f)
	p.quotas.MaxHeadendEntries = 1
	f.failDelete("10.0.0.1/32")
	if err := p.removeHeldLocked(p.groups.kept()[:2]); err == nil {
		t.Fatal("expected the first removal to fail")
	}
	if f.v4["10.0.0.1/32"] == nil || f.v4["10.0.0.2/32"] != nil || f.v4["10.0.0.3/32"] == nil {
		t.Fatalf("expected only the second headend removed: %v", f.owner4)
	}
}

func TestKeptHeadendBeforeLocalSID(t *testing.T) {
	for _, name := range []string{"revoke local_sid", "empty SID set", "expiry", "cleanup", "drain", "restored"} {
		t.Run(name, func(t *testing.T) {
			revoke := name == "revoke local_sid"
			r := newKeptRigWith(t, "groups", name == "drain", func(reg *Registration) { reg.Input.OnInputLoss = lossKeep })
			sid := netip.MustParseAddr(r.sid(t))
			prefix := "10.1.9.0/24"
			g := vpnGroup("local", "vpn", prefix)
			g.Headends[0].Segments = []string{sid.String()}
			if err := putGroups(r.plugin().ops, g); err != nil {
				t.Fatal(err)
			}
			reaches := func() bool {
				e := r.maps.snapshotV4()[prefix]
				return e != nil && e.Segments[0] == sid.As16()
			}
			if !reaches() {
				t.Fatal("setup")
			}
			next := r.composing()
			if revoke {
				next.Capabilities, _ = wasm.ParseCapabilities([]string{"headend", "advertise"})
			}
			r.src.setRib()
			r.register(t, next)
			p := r.plugin()
			setRestoredHold(p, time.Hour)
			switch name {
			case "expiry":
				// The SID is older than the group. Its deadline still
				// removes the group first, even after a failed attempt.
				p.ops.applyMu.Lock()
				set := p.ops.localSIDs
				set.mu.Lock()
				for key, got := range set.live[p.ops.owner] {
					got.keptSince = time.Now().Add(-2 * time.Hour)
					set.live[p.ops.owner][key] = got
				}
				set.mu.Unlock()
				p.ops.applyMu.Unlock()
				r.maps.failDelete(prefix)
				if wait := p.ops.expireKept(); wait != restoredRetryEvery || !reaches() ||
					!set.OwnsSID(p.ops.owner, sid) || len(mustEntries(t, r.sids)) != 1 {
					t.Fatalf("failed removal left %q, next sweep in %s", r.outputs(t), wait)
				}
				r.maps.failDelete("")
				p.ops.expireKept()
			case "drain":
				ops := p.ops
				set := ops.localSIDs
				ops.applyMu.Lock()
				set.mu.Lock()
				for key, got := range set.live[ops.owner] {
					delete(set.live[ops.owner], key)
					got.drain = drainState{phase: drainQuiet, since: time.Now().Add(-2 * drainGrace)}
					set.draining[ops.owner] = append(set.draining[ops.owner], got)
				}
				set.mu.Unlock()
				ops.applyMu.Unlock()
				if err := ops.DrainLocalSIDs(context.Background(), time.Now()); err != nil {
					t.Fatal(err)
				}
			case "cleanup":
				ops := p.ops
				ops.applyMu.Lock()
				ops.localSIDs.ConfirmDeclared(ops.owner, ops.localSIDs.LiveSIDs(ops.owner), -1)
				ops.applyMu.Unlock()
				ops.noteInputLoss()
				if err := ops.cleanupInput(); err != nil {
					t.Fatal(err)
				}
			case "restored", "empty SID set":
				if name == "restored" {
					p.ops.applyMu.Lock()
					for _, k := range p.ops.groups.kept() {
						p.ops.groups.groups[k].keptGroup = keptGroup{}
					}
					p.ops.applyMu.Unlock()
				}
				gen, err := p.ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
				if err != nil {
					t.Fatal(err)
				}
				if err := p.ops.ApplyCommit(gen); err != nil {
					t.Fatal(err)
				}
			}
			if reaches() || p.ops.localSIDs.OwnsSID(p.ops.owner, sid) || len(mustEntries(t, r.sids)) != 0 {
				t.Errorf("expected %s and its target %s removed, waiting for %v", prefix, sid, awaited(p))
			}
		})
	}
}

type sharedHeadendMaps struct {
	*fakeHeadendOps
	reads, capacity int
	fullErr         error
}

func (m *sharedHeadendMaps) ListHeadendV4() (map[string]*bpf.HeadendEntry, error) {
	m.reads++
	return m.fakeHeadendOps.ListHeadendV4()
}

func (m sharedHeadendMaps) HeadendV4Capacity() int { return m.capacity }
func (m sharedHeadendMaps) HeadendV6Capacity() int { return 2 }
func (m sharedHeadendMaps) CreateHeadendV4(key string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if len(m.v4) >= m.HeadendV4Capacity() && m.v4[key] == nil {
		return m.fullErr
	}
	return m.fakeHeadendOps.CreateHeadendV4(key, e, o)
}

func keptSharedMap(t *testing.T) (*PluginOps, *sharedHeadendMaps) {
	t.Helper()
	m := &sharedHeadendMaps{fakeHeadendOps: newFakeHeadendOps(), capacity: 2, fullErr: syscall.ENOSPC}
	h, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.CreateHeadendV4("10.0.0.9/32", &bpf.HeadendEntry{}, ownerB); err != nil {
		t.Fatal(err)
	}
	old, _ := compositionOps(t)
	old.headend = h
	if err := putGroups(old, grp("old", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	const v6 = "fd00:123::/64"
	if err := m.CreateHeadendV6(v6, &bpf.HeadendEntry{}, old.owner); err != nil {
		t.Fatal(err)
	}
	p, _ := compositionOps(t)
	m.reads = 0
	p.guard.scope.HeadendPrefixes = append(p.guard.scope.HeadendPrefixes, netip.MustParsePrefix(v6))
	p.headend = h
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(p.groups.kept()) != 2 {
		t.Fatal("expected one kept headend in each family")
	}
	if m.reads > 2 {
		t.Fatalf("listed headend entries %d times, want only prune and adoption", m.reads)
	}
	return p, m
}

func TestKeptSharedMapProtectsOtherGroups(t *testing.T) {
	p, m := keptSharedMap(t)
	// The new key sorts first, so the combined write fails before k changes.
	// Each group grows by one entry, so the retries keep that order.
	a, k := grp("a", [2]byte{0, 2}), grp("k", [2]byte{1, 3}, [2]byte{3, 1})
	a.Sources, k.Sources = nil, nil
	failed, err, _ := p.applyGroupsLocked(map[string]*pendingGroup{"a": {g: a}, "k": {g: k}}, false, false, nil)
	if err != nil || !errors.Is(failed["a"], syscall.ENOSPC) || !errors.Is(failed["k"], syscall.ENOSPC) || m.owner4["10.0.0.1/32"] != p.owner {
		t.Fatalf("claimed headend displaced: owners %v, failed %v, sweep %v", m.owner4, failed, err)
	}
}

func TestKeptSharedMapProtectsPendingComposition(t *testing.T) {
	p, m := keptSharedMap(t)
	p.beginInputReplay()
	c := forwardingComposition(1, [2]byte{0, 1}, [2]byte{1, 2})
	if err := putComposition(p, c); err != nil {
		t.Fatalf("composition: %v", err)
	}
	if err := putGroups(p, withSources(grp("new", [2]byte{2, 2}))); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); !errors.Is(err, syscall.ENOSPC) || p.PendingDeclarations() == 0 {
		t.Fatalf("expected ENOSPC and pending composition, got %v", err)
	}
	if m.v4["10.0.0.1/32"] == nil {
		t.Fatalf("a pending composition claims .1 but GROUPS evicted it, owners %v", m.owner4)
	}
}

func TestKeptHeadendsAfterRepeatedMapFull(t *testing.T) {
	p, m := keptSharedMap(t)
	c := forwardingComposition(1, [2]byte{2, 1}, [2]byte{3, 1})
	if err := putComposition(p, c); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("expected the other owner to leave room for just one entry: %v", err)
	}
	if m.owner4["10.0.0.2/32"] != p.owner || m.owner4["10.0.0.9/32"] != ownerB || len(m.v6) != 1 {
		t.Fatalf("after retry: v4 %v, v6 %v", m.owner4, m.owner6)
	}
}

func TestKeptHeadendsAtBothLimits(t *testing.T) {
	p, m := keptSharedMap(t)
	// Remove the other owner's entry, leaving a two-slot v4 map for this plugin.
	if err := m.DeleteHeadendV4("10.0.0.9/32", ownerB); err != nil {
		t.Fatal(err)
	}
	p.quotas.MaxHeadendEntries = 2
	c := forwardingComposition(1, [2]byte{2, 1}, [2]byte{3, 1})
	if err := putComposition(p, c); err != nil {
		t.Fatalf("both desired headends fit, but got %v, v4 %v v6 %v", err, m.owner4, m.owner6)
	}
	if m.owner4["10.0.0.2/32"] != p.owner || m.owner4["10.0.0.3/32"] != p.owner || len(m.v6) != 0 {
		t.Fatalf("after retry: v4 %v, v6 %v", m.owner4, m.owner6)
	}
}

func TestKeptHeadendsMakeRoomInSharedMap(t *testing.T) {
	t.Run("full trie", func(t *testing.T) { checkKeptHeadendRetry(t, syscall.ENOSPC) })
	t.Run("full owner map", func(t *testing.T) { checkKeptHeadendRetry(t, syscall.E2BIG) })
}

func checkKeptHeadendRetry(t *testing.T, fullErr error) {
	t.Helper()
	p, m := keptSharedMap(t)
	m.fullErr = fullErr
	const v6 = "fd00:123::/64"
	c := desiredComposition(1)
	c.MupUplinks = nil
	c.EvpnForwards = nil
	c.ForwardingHeadends[0].Entry.TriggerPrefix = "10.0.0.2/32"
	if err := putComposition(p, c); err != nil {
		t.Fatalf("new entry refused, shared map holds %v: %v", m.owner4, err)
	}
	if m.owner4["10.0.0.9/32"] != ownerB || m.owner4["10.0.0.2/32"] != p.owner ||
		m.v4["10.0.0.1/32"] != nil || m.owner6[v6] != p.owner {
		t.Fatalf("wrong entries after retry: v4 %v, v6 %v", m.owner4, m.owner6)
	}
}

func TestTrapBeforeRecoveryPublication(t *testing.T) {
	r := newKeptRig(t, "mup", false)
	r.register(t, r.observing(0))
	p := r.plugin()

	entered, release := make(chan struct{}), make(chan struct{})
	r.src.setGate(entered, release)
	defer close(release)
	script(t, p, func(_ *v1.PluginEventBatch, _ func() ([]byte, error)) ([]byte, error) { return nil, errors.New("trap") })
	r.src.emit(r.reg.Name, mupFixture(t)[0])
	waitEntered(t, entered)
	r.src.setGate(nil, nil)
	if len(r.outputs(t)) == 0 {
		t.Fatal("setup")
	}
	r.register(t, r.observing(1))
	if got := r.outputs(t); len(got) > 0 {
		t.Errorf("registration during unfinished trap recovery kept %v", got)
	}
}

type failUplinkWrite struct{ *serviceFake }

func (m failUplinkWrite) CreateMupUplinkV4Owned(id uint32, ep string, teid uint32, bits uint8, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if teid == 256 {
		return syscall.EIO
	}
	return m.serviceFake.CreateMupUplinkV4Owned(id, ep, teid, bits, e, o)
}

func takeOverComposition(t *testing.T, old *PluginOps, f *serviceFake) *PluginOps {
	t.Helper()
	p := compositionOpsOn(t, f)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	p.services = old.services
	p.headend = old.headend
	if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, p)
	return p
}

func TestKeptCompositionSparesUnchangedEntriesAtExpiry(t *testing.T) {
	for _, step := range []string{"prune uplink", "write headend", "write uplink"} {
		t.Run(step, func(t *testing.T) {
			old, f := compositionOps(t)
			c := desiredComposition(1)
			// The unchanged uplink sorts after the one that may fail.
			last := proto.Clone(c.MupUplinks[0]).(*v1.PluginMupUplink)
			last.Teid = 512
			c.MupUplinks = append(c.MupUplinks, last)
			if err := putComposition(old, c); err != nil {
				t.Fatal(err)
			}
			p := takeOverComposition(t, old, f)
			c.MupUplinks[0].Segments = []string{"fd00:b::2"}
			switch step {
			case "prune uplink":
				c.MupUplinks = c.MupUplinks[1:]
				f.failFTDelete = true
			case "write headend":
				c.ForwardingHeadends = forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2}).ForwardingHeadends
				f.failOn = "10.0.0.2/32"
			case "write uplink":
				p.services.maps = failUplinkWrite{f}
			}
			if err := putComposition(p, c); err == nil {
				t.Fatal("expected a failed composition")
			}
			f.failFTDelete = false
			p.restoredHoldOverride = time.Nanosecond
			p.expireKept()
			key := serviceKey(7, last.Endpoint, last.Teid, 32)
			if f.v4["10.0.0.1/32"] == nil || len(f.entries) != 1 || f.uplinks[key] != p.owner ||
				len(f.peers) != 1 || len(f.fdb) != 1 {
				t.Fatalf("after expiry: headends %v, uplinks %v, peers %v, MACs %v", f.owner4, f.uplinks, f.peers, f.fdb)
			}
		})
	}
}

func TestKeptUplinkAfterFailedWrite(t *testing.T) {
	old, f := compositionOps(t)
	c := desiredComposition(1)
	c.EvpnForwards = nil
	first := proto.Clone(c.MupUplinks[0]).(*v1.PluginMupUplink)
	first.Teid = 128
	c.MupUplinks = append(c.MupUplinks, first)
	if err := putComposition(old, c); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	if len(f.entries) != 2 || len(p.keptServices) == 0 {
		t.Fatal("no kept service")
	}
	p.services.maps = failUplinkWrite{f}
	first.Segments = []string{"fd00:b::3"}
	c.MupUplinks[0].Segments = []string{"fd00:b::2"}
	if err := putComposition(p, c); !errors.Is(err, syscall.EIO) {
		t.Fatalf("setup: %v", err)
	}
	p.services.maps = f // only the first write failed
	p.restoredHoldOverride = time.Nanosecond
	p.expireKept()
	written := f.entries[serviceKey(7, first.Endpoint, first.Teid, 32)]
	if len(f.entries) != 1 || written.Segments[0] != netip.MustParseAddr("fd00:b::3").As16() {
		t.Fatalf("after expiry: %v, want only the updated uplink", f.entries)
	}
	p.RetryPending()
	if len(f.entries) != 2 {
		t.Fatalf("after retry: %v, want both uplinks", f.entries)
	}
}

func TestKeptHeadendsAfterTransientPruneFailure(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	r.src.setRib(resyncRoutes(t, 1)...)
	next := r.reg
	next.Scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}
	const drop = "10.1.1.0/24"
	attempts := 0
	r.maps.mu.Lock()
	r.maps.beforeDelete = func(prefix string) {
		if prefix == drop {
			attempts++
			if attempts == 1 {
				r.maps.failDelete(drop)
			} else {
				r.maps.failDelete("")
			}
		}
	}
	r.maps.mu.Unlock()
	r.takeRemovals()
	r.reregister(t, next, func() {
		if !installed(r.maps.fakeHeadendOps, "10.1.0.0/24") {
			t.Errorf("allowed entry missing before replay, removals %v", r.takeRemovals())
		}
	})
	if attempts != 2 {
		t.Fatalf("want one failed delete and one successful retry, got %d attempts", attempts)
	}
}

// The successor never receives its replay before the deadline. Its sweeper
// must finish the removal without another declaration from either instance.
func TestKeptBoundAfterInterruptedPublication(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	first := r.reg
	first.Config = append(slices.Clone(first.Config), ' ')
	before := r.outputs(t)
	r.replaceDuringPublication(t, first, first, true, func(p *plugin) {
		age(p, time.Hour-time.Second)
		if wait := p.ops.expireKept(); wait <= 0 || !slices.Equal(r.outputs(t), before) {
			t.Fatalf("before expiry: %q, next sweep in %s", r.outputs(t), wait)
		}
		age(p, time.Hour+time.Second)
		p.input.sweeper.wake()
		waitFor(t, "expiry before the replay", func() bool { return len(keptStarts(p)) == 0 })
		if got := r.outputs(t); len(got) != 0 {
			t.Fatalf("after expiry: %q", got)
		}
	})
	waitDelivered(t, r.m, r.reg.Name)
	// The allocator can pick a different address after expiry.
	if got := r.outputs(t); len(got) != len(before) || !slices.Equal(got[:2], before[:2]) {
		t.Fatalf("after replay: %q, want both headends and a SID", got)
	}
}

// One peer and its MAC match when a second MAC write fails.
// Expiry can remove only the old value of that second MAC.
type failMACWrite struct{ *serviceFake }

func (m failMACWrite) CreateFdbOwned(uint16, net.HardwareAddr, *bpf.FdbEntry, bpf.OwnerTag) error {
	return syscall.EIO
}

func TestKeptMACAfterFailedWrite(t *testing.T) {
	old, f := compositionOps(t)
	c := desiredComposition(1)
	c.MupUplinks = nil
	second := proto.Clone(c.EvpnForwards[0]).(*v1.PluginEvpnForward)
	second.Mac = "02:00:00:00:00:02"
	c.EvpnForwards = append(c.EvpnForwards, second)
	if err := putComposition(old, c); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	for k, e := range f.fdbEntries {
		if k.Mac[5] == 2 {
			e.IsStatic = 0
		}
	}
	p.services.maps = failMACWrite{f}
	if err := putComposition(p, c); !errors.Is(err, syscall.EIO) {
		t.Fatalf("expected failed MAC write, got %v", err)
	}
	p.services.maps = f
	p.restoredHoldOverride = time.Nanosecond
	p.expireKept()
	if len(f.peers) != 1 || len(f.fdb) != 1 {
		t.Fatalf("after expiry: peers %v, MACs %v", f.peers, f.fdb)
	}
	for k := range f.fdb {
		if k.Mac[5] != 1 {
			t.Fatalf("wrong MAC retained: %v", k)
		}
	}
}

// Once the set stands, the old value serves until the update succeeds.
// Neither it nor an unchanged sibling is subject to the previous deadline.
func TestKeptRouteAfterFailedUpdate(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	sid := r.sid(t)
	changed, same := vpnRoute("10.7.0.0/24", sid), vpnRoute("10.7.1.0/24", sid)
	if err := declareRoutes(t, r.plugin(), changed, same); err != nil {
		t.Fatal(err)
	}
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.register(t, next)
	p := r.plugin()
	r.adv.mu.Lock()
	r.adv.failOn = changed.Prefix
	r.adv.mu.Unlock()
	changed.NextHop = "2001:db8::9"
	if err := declareRoutes(t, p, changed, same); err == nil {
		t.Fatal("expected a failed update")
	}
	setRestoredHold(p, time.Nanosecond)
	p.ops.expireKept()
	if routes := p.ops.advertise.LiveRoutes(p.ops.owner); len(routes) != 2 || routes[0].NextHop == changed.NextHop {
		t.Fatalf("after expiry: %+v, want both original values", routes)
	}
}

func TestKeptHeadendMatchesSIDArguments(t *testing.T) {
	set := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	base := netip.MustParseAddr("fd00::1:0")
	set.live[ownerA] = map[string]AllocatedSID{"local": {SID: base, prefixLen: 112}}
	prefixes := set.dispatchPrefixes(ownerA, func(AllocatedSID) bool { return true })
	entry := bpf.HeadendEntry{NumSegments: 2}
	entry.Segments[0] = netip.MustParseAddr("fd00::2:1").As16()
	entry.Segments[1] = base.Next().As16()
	if !targetsSID(entry, prefixes) {
		t.Fatal("the second segment carries an argument for the local SID")
	}
	entry.NumSegments = 1
	if targetsSID(entry, prefixes) {
		t.Fatal("unused segment matched the local SID")
	}
}

func TestKeptRouteExpiryContinuesAfterFailure(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	sid := r.sid(t)
	a, b := vpnRoute("10.7.0.0/24", sid), vpnRoute("10.7.1.0/24", sid)
	if err := declareRoutes(t, r.plugin(), a, b); err != nil {
		t.Fatal(err)
	}
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.register(t, next)
	p := r.plugin()
	r.adv.mu.Lock()
	r.adv.failWithdraw = a.Prefix
	r.adv.mu.Unlock()
	setRestoredHold(p, time.Nanosecond)
	p.ops.expireKept()
	if routes := p.ops.advertise.LiveRoutes(p.ops.owner); len(routes) != 1 || routes[0].Prefix != a.Prefix {
		t.Fatalf("after expiry: %+v, want only the refused withdrawal", routes)
	}
}

func TestKeptGateReleaseRetriedWithoutUplink(t *testing.T) {
	old, f := compositionOps(t)
	c := desiredComposition(1)
	c.ForwardingHeadends = nil
	c.EvpnForwards = nil
	if err := putComposition(old, c); err != nil {
		t.Fatal(err)
	}
	p := compositionOpsOn(t, f)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	p.services, p.headend = old.services, old.headend
	if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
		t.Fatal(err)
	}
	for key := range f.v4 {
		f.failDelete(key)
	}
	p.restoredHoldOverride = time.Nanosecond
	if wait := p.expireKept(); wait != restoredRetryEvery || len(f.entries) != 0 || len(f.v4) != 1 {
		t.Fatalf("expected one gate left and a retry, got %v, %v, %s", f.entries, f.v4, wait)
	}
	f.failDelete("")
	p.expireKept()
	if len(f.v4) != 0 || len(p.services.gates[p.owner]) != 0 {
		t.Fatalf("gate left after retry: %v", f.v4)
	}
}

func TestKeptSharedMapProtectsStagedGroups(t *testing.T) {
	p, m := keptSharedMap(t)
	k := grp("k", [2]byte{1, 1})
	k.Sources = nil
	p.groupDecl = map[string]*pendingGroup{"k": {g: k}}
	c := desiredComposition(1)
	c.MupUplinks, c.EvpnForwards = nil, nil
	c.ForwardingHeadends[0].Entry.TriggerPrefix = "10.0.0.2/32"
	if err := putComposition(p, c); !errors.Is(err, syscall.ENOSPC) || m.owner4["10.0.0.1/32"] != p.owner {
		t.Fatalf("staged claim displaced: %v, %v", m.owner4, err)
	}
}

type fullGateMap struct{ *serviceFake }

func (m fullGateMap) CreateHeadendV4In(v uint32, key string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if len(m.v4) > 0 && m.v4[serviceVRFKey(v, key)] == nil {
		return syscall.ENOSPC
	}
	return m.serviceFake.CreateHeadendV4In(v, key, e, o)
}
func TestKeptGateMakesRoomInSharedMap(t *testing.T) {
	old, f := compositionOps(t)
	h, err := headend.NewReconciler(fullGateMap{f}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old.headend = h
	if err := putGroups(old, grp("old", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	p := compositionOpsOn(t, f)
	p.headend, p.services.headend = h, h
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, p)
	c := desiredComposition(1)
	c.ForwardingHeadends, c.EvpnForwards = nil, nil
	if err := putComposition(p, c); err != nil || len(f.entries) != 1 || f.v4["10.0.0.1/32"] != nil {
		t.Fatalf("gate refused: %v, %v", f.v4, err)
	}
}

func TestKeptRouteEndsWithTargetSID(t *testing.T) {
	r := newKeptRig(t, "groups", false)
	if err := declareRoutes(t, r.plugin(), vpnRoute("10.7.0.0/24", r.sid(t))); err != nil {
		t.Fatal(err)
	}
	next := r.reg
	next.Config = append(slices.Clone(next.Config), ' ')
	r.register(t, next)
	p := r.plugin().ops
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if len(p.keptRoutes) != 1 {
		t.Fatal("missing kept route")
	}
	if err := p.applyLocalSIDTxnLocked(&applyTxn{}); err != nil {
		t.Fatal(err)
	}
	if p.advertise.LiveCount(p.owner) != 0 || len(p.keptRoutes) != 0 {
		t.Fatal("a withdrawn route still forces a timed takeover")
	}
}

// Both updates sort before the addition that the full shared map refuses.
func partiallyUpdatedGroup(t *testing.T) (*PluginOps, *sharedHeadendMaps) {
	t.Helper()
	p, m := keptSharedMap(t)
	m.capacity = 3
	_, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	handPath(p.groups.sources, "one", 1, "mobile")
	handPath(p.groups.sources, "two", 2, "mobile")
	if err := putGroups(p, withSources(grp("k", [2]byte{0, 1}), h1)); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, withSources(grp("k", [2]byte{0, 2}, [2]byte{1, 2}, [2]byte{2, 2}), h2)); err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddr("fd00:a::2").As16()
	for _, prefix := range []string{"10.0.0.0/32", "10.0.0.1/32"} {
		if e := m.v4[prefix]; e == nil || e.Segments[0] != want {
			t.Fatalf("expected %s updated before ENOSPC", prefix)
		}
	}
	if p.PendingDeclarations() == 0 || m.v4["10.0.0.2/32"] != nil {
		t.Fatal("expected the addition to remain pending")
	}
	return p, m
}

func TestKeptHeadendWaitsForACompleteGroup(t *testing.T) {
	p, m := partiallyUpdatedGroup(t)
	_, a := pathKeyOf("one")
	_, b := pathKeyOf("two")
	if got := p.groups.groups["k"]; len(got.headends) != 1 || !slices.Equal(got.sources, []uint64{a}) || len(p.groups.kept()) != 2 {
		t.Fatalf("failed apply changed the group or took over a hold: %+v", got)
	}
	if m.owner4["10.0.0.9/32"] != ownerB || len(m.v6) != 1 {
		t.Fatalf("lost a foreign or held entry before expiry: %v %v", m.owner4, m.owner6)
	}
	p.restoredHoldOverride = time.Nanosecond
	p.expireKept()
	// The full apply restores .0 from the complete group. The pending
	// group changed the value of held .1, so its original deadline stands.
	if e := m.v4["10.0.0.0/32"]; e == nil || e.Segments[0][15] != 1 || len(m.v4) != 2 || m.owner4["10.0.0.9/32"] != ownerB {
		t.Fatalf("want the old group and the other owner: %v", m.owner4)
	}
	m.capacity = 4
	p.RetryPending()
	if got := p.groups.groups["k"]; p.PendingDeclarations() != 0 || len(got.headends) != 3 || !slices.Equal(got.sources, []uint64{b}) || m.owner4["10.0.0.9/32"] != ownerB {
		t.Fatalf("after retry: %+v, owners %v", got, m.owner4)
	}
	for _, k := range []string{"10.0.0.0/32", "10.0.0.1/32", "10.0.0.2/32"} {
		if e := m.v4[k]; e == nil || e.Segments[0][15] != 2 {
			t.Fatalf("missing new value for %s", k)
		}
	}
}

func TestKeptHeadendSurvivesOldSourceWithdrawal(t *testing.T) {
	p, m := partiallyUpdatedGroup(t)
	old, _ := pathKeyOf("one")
	p.groups.sources.see(old, 3)
	handPath(p.groups.sources, "one", 3)
	p.sweepDelivered()
	if m.owner4["10.0.0.1/32"] != p.owner || m.owner4["10.0.0.9/32"] != ownerB {
		t.Fatalf("withdrawing the old source removed a held or foreign entry: %v", m.owner4)
	}
}

func TestKeptExpiryRemovesEVPNDespiteAnUplink(t *testing.T) {
	old, f := compositionOps(t)
	if err := putComposition(old, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	p := compositionOpsOn(t, f)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	p.services, p.headend = old.services, old.headend
	if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.failFTDelete = true
	p.restoredHoldOverride = time.Nanosecond
	if wait := p.expireKept(); wait != restoredRetryEvery || len(f.fdb)+len(f.peers) != 0 || len(f.uplinks) != 1 {
		t.Fatalf("expiry: %d FDB, %d peers, %d uplinks, wait %s", len(f.fdb), len(f.peers), len(f.uplinks), wait)
	}
	f.failFTDelete = false
	p.expireKept()
	if len(f.uplinks) != 0 {
		t.Fatal("uplink removal was not retried")
	}
}

// The conflict with .9 keeps the group pending. A newer declaration
// replaces the earlier one even if it too cannot be applied.
func TestKeptGroupDeadline(t *testing.T) {
	for _, mode := range []string{"same", "changed", "omitted", "superseded", "unresolved", "oversized", "over quota"} {
		t.Run(mode, func(t *testing.T) {
			p, m := keptSharedMap(t)
			declare := func(g *v1.PluginGroupReplace) {
				t.Helper()
				if failure := putGroupsKept(t, p, withSources(g)); failure == "" {
					t.Fatal("expected failed group in output status")
				}
			}
			g := grp("k", [2]byte{1, 1}, [2]byte{9, 1})
			switch mode {
			case "changed":
				g.Headends[0].Segments = []string{"fd00:a::2"}
			case "omitted":
				g.Headends = g.Headends[1:]
			case "superseded":
				declare(g)
				g.Headends = g.Headends[1:]
			case "unresolved":
				g.Headends[1].Vrf = "missing"
			case "oversized":
				declare(g)
				p.maxEntries = 1
			case "over quota":
				p.quotas.MaxHeadendEntries = 1
			}
			declare(g)
			if m.owner4["10.0.0.1/32"] != p.owner {
				t.Fatal("lost .1 before deadline")
			}
			p.restoredHoldOverride = time.Nanosecond
			wait := p.expireKept()
			if kept := mode == "same"; (m.v4["10.0.0.1/32"] != nil) != kept || (wait == restoredRetryEvery) != kept || m.owner4["10.0.0.9/32"] != ownerB {
				t.Fatalf("after deadline: %v, next sweep in %v", m.owner4, wait)
			}
			if mode == "same" {
				declare(grp("k", [2]byte{9, 1}))
				if p.expireKept() != 0 || m.v4["10.0.0.1/32"] != nil {
					t.Fatal("a match ended the hold or extended its deadline")
				}
			}
			if mode == "over quota" {
				// k alone never fits. It must not keep a group out that does.
				putGroupsKept(t, p, withSources(grp("small", [2]byte{3, 1})))
				if m.owner4["10.0.0.3/32"] != p.owner {
					t.Fatalf("a group that fits was not applied: %v", m.owner4)
				}
			}
		})
	}
}

// Refuse the composition before it can prune any output. At the
// deadline the host must resolve it again against the current binding.
func TestKeptCompositionDeadline(t *testing.T) {
	for _, mode := range []string{"same", "changed", "omitted", "superseded", "unresolved", "changed MAC", "omitted MAC"} {
		t.Run(mode, func(t *testing.T) {
			old, f := compositionOps(t)
			if err := putComposition(old, desiredComposition(1)); err != nil {
				t.Fatal(err)
			}
			p := takeOverComposition(t, old, f)
			resolve := p.resolveMUPInstance
			missing := errors.New("missing binding")
			p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
			declare := func(c *v1.PluginApplyChunk) {
				t.Helper()
				if err := putComposition(p, c); !errors.Is(err, missing) {
					t.Fatalf("commit: %v", err)
				}
			}
			c := desiredComposition(1)
			switch mode {
			case "changed":
				c.ForwardingHeadends[0].Entry.Segments = []string{"fd00:a::2"}
				c.MupUplinks[0].Segments = []string{"fd00:b::2"}
				c.EvpnForwards[0].Segments = []string{"fd00:c::3"}
			case "superseded":
				declare(c)
				c.DesiredRevision++
				fallthrough
			case "omitted":
				c.ForwardingHeadends, c.EvpnForwards = nil, nil
				c.MupUplinks[0].Teid++
			case "changed MAC":
				for _, e := range f.fdbEntries {
					e.IsStatic = 0
				}
			case "omitted MAC":
				c.EvpnForwards[0].Mac = ""
			}
			declare(c)
			if mode != "unresolved" {
				p.resolveMUPInstance = resolve
			}
			if len(p.keptServices) != 3 || len(p.groups.kept()) != 1 {
				t.Fatal("failed apply changed the holds")
			}
			p.restoredHoldOverride = time.Nanosecond
			wait := p.expireKept()
			want := [4]bool{}
			switch mode {
			case "same":
				want = [4]bool{true, true, true, true}
			case "changed MAC", "omitted MAC":
				want = [4]bool{true, true, true, false}
			}
			got := [4]bool{f.v4["10.0.0.1/32"] != nil, len(f.entries) == 1, len(f.peers) == 1, len(f.fdb) == 1}
			if got != want || (wait == restoredRetryEvery) != want[0] {
				t.Fatalf("headend, uplink, peer, MAC: %v, want %v, next sweep in %v", got, want, wait)
			}
			if mode == "same" {
				if len(p.keptServices) != 3 || len(p.groups.kept()) != 1 {
					t.Fatal("a match ended the holds")
				}
				p.beginInputReplay()
				if p.expireKept() != 0 || len(f.v4)+len(f.entries)+len(f.peers)+len(f.fdb) != 0 {
					t.Fatal("discarded declaration still protects outputs")
				}
			}
		})
	}
}

// uplinkReadHook runs during once in the middle of an expiry.
type uplinkReadHook struct {
	*serviceFake
	during func()
}

func (m *uplinkReadHook) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	if f := m.during; f != nil {
		m.during = nil
		f()
	}
	return m.serviceFake.ListMupUplinkV4Owners()
}

// During the expiry the worker commits a composition that names the held .1
// and then empties the group that named it. A declaration names it all along.
func TestKeptHeadendClaimMovesDuringExpiry(t *testing.T) {
	old, f := compositionOps(t)
	if err := putComposition(old, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	p.beginInputReplay()
	if err := putGroups(p, withSources(grp("k", [2]byte{1, 1}))); err != nil {
		t.Fatal(err)
	}
	empty, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{withSources(grp("k"))}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyPut(empty, raw); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	hook := &uplinkReadHook{serviceFake: f, during: func() {
		merged := make(chan struct{})
		go func() {
			err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}))
			// The commit reaches pause once the group is replaced, and then
			// waits for the expiry.
			done <- errors.Join(err, p.ApplyCommitPausing(empty, func() func() bool { close(merged); return func() bool { return true } }))
		}()
		select {
		case <-merged:
		case <-time.After(5 * time.Second):
			t.Error("the group was not replaced during the expiry")
		}
	}}
	p.services.maps = hook
	p.restoredHoldOverride = time.Nanosecond
	wait := p.expireKept()
	if err := <-done; err != nil || hook.during != nil {
		t.Fatalf("commit: %v, ran during the expiry: %t", err, hook.during == nil)
	}
	if f.v4["10.0.0.1/32"] == nil || wait != restoredRetryEvery {
		t.Fatalf("lost .1 although a declaration named it all along, next sweep in %v", wait)
	}
}

func TestKeptHeadendDuringPendingRebuild(t *testing.T) {
	old, f := compositionOps(t)
	if err := putGroups(old, grp("old", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	p.policy.contexts[0].spec.MupVrf = "blue"
	p.quotas.MaxHeadendEntries = 1
	c := desiredComposition(1)
	c.ForwardingHeadends, c.EvpnForwards = nil, nil
	if err := putComposition(p, c); err != nil {
		t.Fatal(err)
	}
	missing := errors.New("MUP VRF blue missing")
	p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
	if _, err := p.ReconcileAdvertised(context.Background()); !errors.Is(err, missing) {
		t.Fatalf("binding edit %v", err)
	}
	if len(p.groups.kept()) != 1 || p.PendingDeclarations() != 1 {
		t.Fatal("expected hold and pending composition")
	}
	if err := putGroups(p, withSources(grp("new", [2]byte{2, 2}))); err != nil {
		t.Fatal(err)
	}
	if f.v4["10.0.0.1/32"] == nil {
		t.Errorf("evicted .1 while composition %d is pending, last applied %d", p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION].seq, p.lastApplied[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION])
	}
}

// Let the next worker pass retry a BGP failure without sleeping.
func allowRouteRetry(p *PluginOps) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if p.edits.scheduled() {
		p.edits.retry(1)
	}
	for key, f := range p.delays {
		f.next = time.Time{}
		p.delays[key] = f
	}
}

// A pending group protects the headend it takes over past the hold's bound,
// also after a source changed, until a source leaves.
func TestPendingGroupExtendsAHeadendHoldUntilItsSourceLeaves(t *testing.T) {
	old, f := compositionOps(t)
	if err := putGroups(old, grp("old", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	p.beginInputReplay()
	tr := p.groups.sources
	tr.beginReplay(1)
	w, h := pathKeyOf("one")
	handPath(tr, "one", 2, "mobile")
	if err := putGroups(p, withSources(grp("g", [2]byte{1, 1}), h)); err != nil {
		t.Fatal(err)
	}
	p.restoredHoldOverride = time.Nanosecond
	key, _ := inputSDKRoute(w).BGPKey()
	tr.hand(key, 3, []string{"mobile"}, "k", [32]byte{1})
	if p.expireKept() != restoredRetryEvery {
		t.Fatal("the pending group should protect its headend")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	tr.see(w, 4)
	p.expireKept()
	wantOwned(t, p, f)
}

type expiryInventory struct {
	*serviceFake
	uplinks, fdbs, peers int
}

func (m *expiryInventory) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	m.uplinks++
	return m.serviceFake.ListMupUplinkV4Owners()
}

func (m *expiryInventory) ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error) {
	m.fdbs++
	return m.serviceFake.ListFdbOwners()
}

func (m *expiryInventory) ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error) {
	m.peers++
	return m.serviceFake.ListBdPeerOwners()
}

func TestKeptServicesReadOnlyTheMapsDueAtExpiry(t *testing.T) {
	old, f := compositionOps(t)
	c := desiredComposition(1)
	c.ForwardingHeadends = nil
	if err := putComposition(old, c); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	// Keep a pending declaration without writing any service entries.
	resolve := p.resolveMUPInstance
	missing := errors.New("missing binding")
	p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
	if err := putComposition(p, c); !errors.Is(err, missing) {
		t.Fatalf("commit: %v", err)
	}
	p.resolveMUPInstance = resolve
	checkDueServices(t, p, f)
	p.beginInputReplay()
	if err := putComposition(p, c); err != nil {
		t.Fatal(err)
	}
	checkDueServices(t, p, f)
}

func checkDueServices(t *testing.T, p *PluginOps, f *serviceFake) {
	t.Helper()
	for _, uplink := range []bool{true, false} {
		for key := range p.keptServices {
			since := time.Now()
			if (key.uplink != "") == uplink {
				since = since.Add(-p.restoredHold())
			}
			p.keptServices[key] = since
		}
		m := &expiryInventory{serviceFake: f}
		p.services.maps = m
		if p.expireKept() != restoredRetryEvery || len(p.keptServices) != 3 {
			t.Fatal("expected the matching entries to stay until the next check")
		}
		if uplink && (m.uplinks != 1 || m.fdbs != 0 || m.peers != 0) ||
			!uplink && (m.uplinks != 0 || m.fdbs != 1 || m.peers != 1) {
			t.Errorf("uplink due %t: read uplinks %d, FDB %d, peers %d", uplink, m.uplinks, m.fdbs, m.peers)
		}
	}
}

// Only the second headend survives the failed removal. The successor
// declares both keys again before losing input.
func TestKeptOutputsProtectOnlySurvivorsAfterAnUncheckedRemoval(t *testing.T) {
	old, f := compositionOps(t)
	m := &unreadableRemoval{serviceFake: f}
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	old.headend = r
	g := withSources(grp("g", [2]byte{1, 1}, [2]byte{2, 2}))
	if err := putGroups(old, g); err != nil {
		t.Fatal(err)
	}
	if _, err := old.adoptRestored(context.Background(), false, true); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(old, g); err != nil {
		t.Fatal(err)
	}
	m.fail = true
	f.failDelete("10.0.0.2/32")
	if putGroupsKept(t, old, withSources(grp("g", [2]byte{3, 3}))) == "" || len(old.groups.unchecked) == 0 {
		t.Fatal("expected an unchecked removal")
	}
	wantOwned(t, old, f, "10.0.0.2/32/2")
	m.fail = false
	f.failDelete("")
	p := takeOverComposition(t, old, f)
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	p.noteInputLoss()
	if err := p.cleanupInput(); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.2/32/2")
}

func TestStagedCompositionAtExpiry(t *testing.T) {
	for _, step := range []string{
		"replaying", "ready", "publishing", "replaced", "lost before ready",
		"refused", "hold before refusal", "hold after refusal", "discarded",
	} {
		t.Run(step, func(t *testing.T) {
			old, f := compositionOps(t)
			c := desiredComposition(1)
			if err := putComposition(old, c); err != nil {
				t.Fatal(err)
			}
			p := takeOverComposition(t, old, f)
			p.beginInputReplay()
			if err := putComposition(p, c); err != nil {
				t.Fatal(err)
			}
			switch step {
			case "lost before ready":
				p.groups.sources.replayLost = true
				if err := p.finishInputReplay(); err == nil {
					t.Fatal("expected loss before readiness")
				}
			case "ready", "publishing", "refused", "hold before refusal", "hold after refusal":
				epoch, err := p.markInputReady()
				if err != nil {
					t.Fatal(err)
				}
				if step == "publishing" {
					done := make(chan error, 1)
					func() {
						p.applyMu.Lock()
						defer p.applyMu.Unlock()
						go func() { done <- p.Publish() }()
						waitFor(t, "Publish to take the staged set", func() bool {
							p.mu.Lock()
							defer p.mu.Unlock()
							return len(p.staged) == 0
						})
						p.mu.Lock()
						defer p.mu.Unlock()
						if txn, _ := p.expiryDeclarationsLocked(); txn == nil {
							t.Error("lost protection while publication waited to apply")
						}
					}()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					return
				}
				if step != "ready" {
					if step == "hold before refusal" {
						p.holdInputReplay()
					} else {
						p.groups.sources.replayLost = true
					}
					p.applyMu.Lock()
					_, _, _, err = p.publishInputLocked(epoch)
					p.applyMu.Unlock()
					if err == nil || len(p.staged) == 0 {
						t.Fatal("expected refused publication before the loss clears the staged set")
					}
					if step == "hold after refusal" {
						p.holdInputReplay()
					}
				}
			case "replaced":
				changed := desiredComposition(2)
				changed.ForwardingHeadends[0].Entry.Segments[0] = "fd00:a::2"
				changed.MupUplinks[0].Segments[0] = "fd00:b::2"
				changed.EvpnForwards[0].Segments[0] = "fd00:c::3"
				if err := putComposition(p, changed); err != nil {
					t.Fatal(err)
				}
			case "discarded":
				p.beginInputReplay()
			}
			p.restoredHoldOverride = time.Nanosecond
			wait := p.expireKept()
			if step == "ready" || step == "replaying" {
				if wait != restoredRetryEvery || f.v4["10.0.0.1/32"] == nil || len(f.uplinks) != 1 || len(f.peers) != 1 || len(f.fdb) != 1 {
					t.Fatalf("matching declaration: retry %v, headends %v, services %v", wait, f.owner4, p.keptServices)
				}
			} else if wait != 0 || len(f.v4)+len(f.uplinks)+len(f.peers)+len(f.fdb) != 0 {
				t.Fatalf("unexpected protection: retry %v, headends %v, services %v", wait, f.owner4, p.keptServices)
			}
		})
	}
}

func TestFailedSnapshotStopsProtectingStagedEntries(t *testing.T) {
	t.Run("same instance", func(t *testing.T) { checkFailedSnapshotExpiry(t, false) })
	t.Run("restarted", func(t *testing.T) { checkFailedSnapshotExpiry(t, true) })
}

func checkFailedSnapshotExpiry(t *testing.T, restart bool) {
	old, f := compositionOps(t)
	c := desiredComposition(1)
	if err := putComposition(old, c); err != nil {
		t.Fatal(err)
	}
	p := takeOverComposition(t, old, f)
	src := newFakeSource()
	src.snapshotErr = errors.New("snapshot unavailable")
	// Run the two queued callbacks ourselves, before another replay can start.
	w := &worker{queue: make(chan delivery, 4)}
	pl := &plugin{ops: p, worker: w}
	m := &Manager{snapshots: src, logger: p.logger}
	p.holdInputReplay()
	m.replay(pl, nil, w.beginSnapshot())
	m.plugins = map[string]*plugin{pl.name: pl}
	if len(w.queue) != 2 || (<-w.queue).batch.Events[0].Kind != v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY {
		t.Fatal("expected a start marker and a barrier without an end marker")
	}
	p.beginInputReplay()
	if restart {
		// The replacement handles the rest of the failed replay's queue.
		p.BeginInstance()
		pl.inst = &wasm.Instance{}
	}
	c.ForwardingHeadends = nil // the group takes over the headend
	if err := putComposition(p, c); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, withSources(grp("g", [2]byte{1, 1}))); err != nil {
		t.Fatal(err)
	}
	p.restoredHoldOverride = time.Nanosecond
	if wait := p.expireKept(); wait != restoredRetryEvery || f.v4["10.0.0.1/32"] == nil || len(f.uplinks) != 1 {
		t.Fatalf("lost pending entries before the barrier, retry %v", wait)
	}
	(<-w.queue).complete()
	if wait := p.expireKept(); wait != 0 || len(f.v4)+len(f.uplinks)+len(f.peers)+len(f.fdb) != 0 {
		t.Fatalf("failed replay protected staged entries for %v", wait)
	}
}
