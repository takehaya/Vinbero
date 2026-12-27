package cplaneharness_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplaneharness"
	"google.golang.org/protobuf/proto"
)

func TestHarnessTickUsesTheHostClockAcrossRestart(t *testing.T) {
	module, err := os.ReadFile("../../../pkg/cplane/wasm/testdata/clock.wasm")
	if err != nil {
		t.Fatal(err)
	}
	h := cplaneharness.New(t, module, cplaneharness.Options{})
	if err := h.Tick(time.Hour); err != nil {
		t.Fatal(err)
	}
	h.Restart()
	if err := h.Tick(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
}

// The harness is exercised against the example plugin, which is what a
// plugin author's own test would look like. Building it needs standard Go, so
// the tests skip when the artifact is absent rather than failing on a
// missing toolchain.
func exampleModule(t *testing.T) []byte {
	t.Helper()
	mod, err := os.ReadFile("../../examples/cplane-custom-behavior/plugin.wasm")
	if err != nil {
		t.Skip("sdk/examples/cplane-custom-behavior not built (make cplane-example)")
	}
	return mod
}

// advertise builds a route carrying the example's claimed behavior.
func advertise(prefix, sid string) *v1.PluginRoute {
	return &v1.PluginRoute{
		Family:           "vpnv4",
		Peer:             "192.0.2.1",
		EndpointBehavior: 0x8001,
		Rd:               "65000:1",
		Prefix:           prefix,
		Srv6Sid:          sid,
	}
}

// withdraw is that route going away. It deliberately carries no behavior:
// BGP sends only the NLRI, so a plugin cannot recognize a withdrawal by
// the behavior its advertisement had.
func withdraw(prefix string) *v1.PluginRoute {
	return &v1.PluginRoute{
		Family:     "vpnv4",
		Peer:       "192.0.2.1",
		IsWithdraw: true,
		Rd:         "65000:1",
		Prefix:     prefix,
	}
}

func TestPluginDeclaresOnAdvertise(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	decl, ok := h.LastDeclaration()
	if !ok {
		t.Fatal("the plugin committed nothing")
	}
	if decl.Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4 {
		t.Errorf("declared kind = %v, want headend v4", decl.Kind)
	}
	if len(decl.Entries) != 1 {
		t.Fatalf("declared %d entries, want 1", len(decl.Entries))
	}
	if got := decl.Entries[0].GetTriggerPrefix(); got != "10.0.0.0/24" {
		t.Errorf("trigger prefix = %q, want the advertised prefix", got)
	}
	if segs := decl.Entries[0].GetSegments(); len(segs) != 1 || segs[0] != "fd00:2::100" {
		t.Errorf("segments = %v, want the advertised SID", segs)
	}
}

func TestPluginDropsPrefixOnWithdraw(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("advertise: %v", err)
	}
	if _, err := h.Route(withdraw("10.0.0.0/24")); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	decl, ok := h.LastDeclaration()
	if !ok {
		t.Fatal("the plugin committed nothing")
	}
	if len(decl.Entries) != 0 {
		t.Fatalf("after the withdraw the plugin still declares %d entries", len(decl.Entries))
	}
}

// A plugin must not depend on state from before a restart: the daemon
// re-instantiates after a trap or a budget overrun, and everything the
// plugin knows has to be rebuilt from what it is replayed.
func TestPluginConvergesAfterRestart(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("advertise: %v", err)
	}

	h.Restart()

	// The fresh instance knows nothing until it is replayed.
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("replay: %v", err)
	}
	decl, ok := h.LastDeclaration()
	if !ok {
		t.Fatal("the plugin committed nothing after the restart")
	}
	if len(decl.Entries) != 1 || decl.Entries[0].GetTriggerPrefix() != "10.0.0.0/24" {
		t.Fatalf("after the restart the plugin declares %+v, want the replayed prefix", decl.Entries)
	}
}

// A route naming a behavior the plugin did not claim must not move it.
func TestPluginIgnoresUnclaimedBehavior(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	before := len(h.Declarations())
	route := advertise("10.0.0.0/24", "fd00:2::100")
	route.EndpointBehavior = 0x0013 // End.DT4
	if _, err := h.Route(route); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if decls := h.Declarations(); len(decls) != before {
		t.Fatalf("the plugin declared %+v for a behavior it does not own", decls)
	}
}

// A plugin whose commit is refused must not be left holding an open
// transaction, and must not wedge: the next event still works.
func TestPluginSurvivesRefusedCommit(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{DenyCommits: true})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if decls := h.Declarations(); len(decls) != 0 {
		t.Fatalf("a refused commit was recorded as applied: %+v", decls)
	}
	// Still responsive afterwards.
	if _, err := h.Route(advertise("10.0.1.0/24", "fd00:2::200")); err != nil {
		t.Fatalf("the plugin stopped working after a refused commit: %v", err)
	}
}

func TestHarnessCapturesPluginLogs(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	for _, line := range h.Logs() {
		if strings.Contains(line, "steering 10.0.0.0/24") {
			return
		}
	}
	t.Fatal("plugin logs did not identify the observed route")
}

// exampleConfig renders the example plugin's JSON configuration: its
// behavior codepoint, and optionally the locator, prefix, VRF, slot and next
// hop that make it originate as well as receive.
func exampleConfig(behavior uint64, locator, prefix, vrf string, slot uint64, nextHop string) []byte {
	routing := map[string]any{"behavior": behavior}
	for key, value := range map[string]string{"locator": locator, "prefix": prefix, "vrf": vrf, "next_hop": nextHop} {
		if value != "" {
			routing[key] = value
		}
	}
	if slot != 0 {
		routing["slot"] = slot
	}
	raw, err := json.Marshal(map[string]any{"schema_version": 1, "routing": routing})
	if err != nil {
		panic(err)
	}
	return raw
}

// The config blob retunes the plugin without rebuilding it.
func TestHarnessAppliesConfig(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config: exampleConfig(0x8002, "", "", "", 0, ""),
	})
	before := len(h.Declarations())
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if decls := h.Declarations(); len(decls) != before {
		t.Fatalf("the plugin acted on its compiled-in behavior after being reconfigured: %+v", decls)
	}

	route := advertise("10.0.1.0/24", "fd00:2::200")
	route.EndpointBehavior = 0x8002
	if _, err := h.Route(route); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	decl, ok := h.LastDeclaration()
	if !ok || len(decl.Entries) != 1 {
		t.Fatalf("the plugin ignored its configured behavior: %+v", h.Declarations())
	}
}

func TestHarnessTickIsCallable(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if err := h.Tick(0); err != nil {
		t.Fatalf("tick: %v", err)
	}
}

// The originating half of a plugin, driven without a daemon: it asks for a
// local SID, is told the address, and advertises a prefix behind it naming
// its own behavior codepoint.
func TestHarnessDrivesTheOriginatingHalf(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config:    exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
		Behaviors: []uint16{0x8001},
	})

	var sidDecl, advDecl *cplaneharness.Declaration
	for i := range h.Declarations() {
		d := h.Declarations()[i]
		switch d.Kind {
		case v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID:
			sidDecl = &d
		case v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE:
			advDecl = &d
		}
	}
	if sidDecl == nil {
		t.Fatal("the plugin never asked for a local SID")
	}
	if len(sidDecl.LocalSIDs) != 1 || sidDecl.LocalSIDs[0].GetSlot() != 33 {
		t.Fatalf("declared local SIDs = %+v, want one pointing at slot 33", sidDecl.LocalSIDs)
	}
	if advDecl == nil {
		t.Fatal("the plugin never advertised anything after being given its SID")
	}
	if len(advDecl.Routes) != 1 {
		t.Fatalf("advertised %d routes, want the configured prefix", len(advDecl.Routes))
	}
	route := advDecl.Routes[0]
	// The VRF is what a plugin names; the route distinguisher comes from
	// that VRF's binding in the daemon, so nothing declares it here.
	if route.GetPrefix() != "10.7.0.0/24" || route.GetVrf() != "vpn-a" {
		t.Errorf("advertised %+v, want the configured prefix and VRF", route)
	}
	if route.GetEndpointBehavior() != 0x8001 {
		t.Errorf("advertised behavior = %#x, want the plugin's own", route.GetEndpointBehavior())
	}
	if route.GetSrv6Sid() == "" {
		t.Error("advertised no SID, so it never learned the address it was given")
	}
}

// A plugin configured with no locator is receive-only, which is an
// ordinary way to run one: a node that consumes a behavior without
// originating anything.
func TestHarnessReceiveOnlyPluginOriginatesNothing(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config: exampleConfig(0x8001, "", "", "", 0, ""),
	})
	for _, d := range h.Declarations() {
		if d.Kind == v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE && len(d.Routes) > 0 {
			t.Fatalf("a receive-only plugin advertised %+v", d.Routes)
		}
	}
}

// After a restart the host keeps what the previous instance installed and
// replays the rib. If the replay brings back no matching route, the plugin
// still has to declare -- an empty set -- or the entries the host kept are
// never pruned and blackhole traffic until an unrelated route arrives.
func TestPluginPrunesStaleEntriesAtEndOfReplay(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config: exampleConfig(0x8001, "", "", "", 0, ""),
	})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("advertise: %v", err)
	}
	h.Restart()

	// The replay brings nothing back: everything was withdrawn while the
	// plugin was down.
	before := len(h.Declarations())
	if _, err := h.Deliver(&v1.PluginEvent{
		Kind:         v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
		ReplaySource: "bgp",
	}); err != nil {
		t.Fatalf("end of replay: %v", err)
	}
	if len(h.Declarations()) == before {
		t.Fatal("the plugin declared nothing at end of replay, so stale entries would never be pruned")
	}
	decl, _ := h.LastDeclaration()
	if len(decl.Entries) != 0 {
		t.Fatalf("declared %+v, want the empty set that prunes what it no longer knows about", decl.Entries)
	}
}

// The harness has to refuse what the daemon refuses. A plugin granted only
// advertise cannot open a headend transaction there, so one that tries
// must not pass conformance here and fail in production.
func TestHarnessRefusesADeclarationTheCapabilitiesDoNotCover(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise"},
	})
	before := len(h.Declarations())
	// The example declares headend entries, which this grant does not
	// cover. Delivering a route makes it try.
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if len(h.Declarations()) != before {
		t.Fatal("a headend declaration was accepted from a plugin granted only advertise")
	}
}

// A replacement instance holds the SIDs its predecessor was given but has
// been told nothing, so the daemon tells it again and the plugin can
// advertise behind them. A harness that carried the notification over
// would let a plugin that goes quiet after a restart pass, which is
// exactly the failure this exists to catch.
func TestHarnessTellsARestartedPluginItsLocalSIDsAgain(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config:    exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
		Behaviors: []uint16{0x8001},
	})

	// Being told the address is what lets it advertise, so the
	// advertisement is the observable proof it was told.
	advertisedBefore := advertisedPrefixes(h)
	if len(advertisedBefore) == 0 {
		t.Fatal("the plugin advertised nothing after being given its SID")
	}

	h.Restart()

	advertisedAfter := advertisedPrefixes(h)
	if len(advertisedAfter) <= len(advertisedBefore) {
		t.Fatalf("the restarted instance advertised nothing new: %d declarations before, %d after",
			len(advertisedBefore), len(advertisedAfter))
	}
	last := advertisedAfter[len(advertisedAfter)-1]
	if last != advertisedBefore[0] {
		t.Errorf("after the restart it advertised %q, want the same prefix as before (%q)",
			last, advertisedBefore[0])
	}
}

// advertisedPrefixes is every prefix the plugin has declared, in order.
func advertisedPrefixes(h *cplaneharness.Harness) []string {
	var out []string
	for _, d := range h.Declarations() {
		if d.Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
			continue
		}
		for _, r := range d.Routes {
			out = append(out, r.GetPrefix())
		}
	}
	return out
}

// The harness runs the daemon's own checks, not a second copy of them. A
// harness more forgiving than the daemon passes plugins that then go
// silent in production, which is the one thing it exists to prevent.
func TestHarnessRefusesWhatTheDaemonWouldRefuse(t *testing.T) {
	cases := []struct {
		name  string
		chunk *v1.PluginApplyChunk
		kind  v1.PluginApplyKind
	}{
		{
			name: "an advertisement with no next hop",
			kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE,
			chunk: &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
				Family: "vpnv4", Rd: "65000:1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:2::1",
			}}},
		},
		{
			name: "a headend mode with nothing behind it",
			kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4,
			chunk: &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{
				TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00:2::1"}, Mode: 200,
			}}},
		},
		{
			name: "a prefix in the wrong family",
			kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4,
			chunk: &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{
				TriggerPrefix: "2001:db8::/32", Segments: []string{"fd00:2::1"},
			}}},
		},
		{
			name: "a local SID pointing at a built-in slot",
			kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID,
			chunk: &v1.PluginApplyChunk{LocalSids: []*v1.PluginLocalSid{{
				Name: "svc", Locator: "main", Slot: 1,
			}}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := cplane.ValidateChunk(tc.kind, tc.chunk); err == nil {
				t.Fatal("the harness accepted a declaration the daemon refuses")
			}
		})
	}

	// And what the daemon accepts still passes.
	ok := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{
		TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00:2::1"},
	}}}
	if err := cplane.ValidateChunk(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4, ok); err != nil {
		t.Errorf("a valid declaration was refused: %v", err)
	}
}

// A plugin author can check how much linear memory the plugin holds
// against the limit it will run under.
func TestHarnessReportsLinearMemory(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Limits: wasm.Limits{MaxMemoryPages: 512},
	})
	before := h.MemoryStats()
	if before.MaxPages != 512 || before.Pages == 0 || before.Pages > before.MaxPages {
		t.Fatalf("memory after instantiation = %+v, want a figure within 512 pages", before)
	}
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::100")); err != nil {
		t.Fatalf("advertise: %v", err)
	}
	if after := h.MemoryStats(); after.Pages < before.Pages {
		t.Fatalf("memory went from %d to %d pages; linear memory never shrinks", before.Pages, after.Pages)
	}
}

func TestObservationHarness(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	value, err := proto.Marshal(&v1.PluginItemStatus{State: v1.PluginItemStatus_STATE_WAITING, Reason: v1.PluginItemStatus_REASON_BINDING, Text: "VRF binding unavailable"})
	if err != nil {
		t.Fatal(err)
	}
	o := &v1.PluginObservation{Topic: "self", Key: "advertise/vpnv4/blue/10.7.0.0/24", Value: value}
	if err := h.Observe(o); err != nil {
		t.Fatal(err)
	}
	o.Removed, o.Value = true, nil
	h.Restart()
	if err := h.Observe(o); err != nil {
		t.Fatal(err)
	}
	h.Restart()
	if n := strings.Count(strings.Join(h.Logs(), "\n"), "waiting for "+o.Key+": VRF binding unavailable"); n != 2 {
		t.Fatalf("expected live and replay only: %v", h.Logs())
	}
}

func TestObservationHarnessSmallBuffer(t *testing.T) {
	module, err := os.ReadFile("../../../pkg/cplane/wasm/testdata/features.wasm")
	if err != nil {
		t.Fatal(err)
	}
	h := cplaneharness.New(t, module, cplaneharness.Options{Limits: wasm.Limits{MaxBufferBytes: 19}})
	if err := h.Observe(&v1.PluginObservation{Topic: "self", Key: "composition", Removed: true}); err != nil {
		t.Fatal(err)
	}
	h.Restart()
}

func TestObservationHarnessSequenceGrowth(t *testing.T) {
	module, err := os.ReadFile("../../../pkg/cplane/wasm/testdata/features.wasm")
	if err != nil {
		t.Fatal(err)
	}
	h := cplaneharness.New(t, module, cplaneharness.Options{Limits: wasm.Limits{MaxBufferBytes: 33}})
	value, err := proto.Marshal(&v1.PluginItemStatus{State: v1.PluginItemStatus_STATE_FAILED, Reason: v1.PluginItemStatus_REASON_APPLY})
	if err != nil {
		t.Fatal(err)
	}
	// At sequence 3 the event fits in 33 bytes. The next replay crosses
	// sequence 127, so the same event would now need another byte.
	if err := h.Observe(&v1.PluginObservation{Topic: "self", Key: "composition", Value: value}); err != nil {
		t.Fatal(err)
	}
	for range 124 {
		if _, err := h.Deliver(&v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_MAC}); err != nil {
			t.Fatal(err)
		}
	}
	h.Restart()
}
