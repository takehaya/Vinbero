package cplane

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// A capability says what a plugin may do; a quota says how much. A plugin
// granted headend is meant to write headend entries, and what a quota
// settles is whether a bug in it can fill the map and take every other
// writer's entries with it.
func TestHeadendQuotaBoundsWhatAPluginHolds(t *testing.T) {
	ops := newFakeHeadendOps()
	leases := NewLeases()
	desired := make([]HeadendDesired, 0, 3)
	for i := 0; i < 3; i++ {
		desired = append(desired, desire(fmt.Sprintf("10.0.%d.0/24", i))...)
	}

	if _, err := ApplyHeadendSet(ops, leases, ownerA, AFv4, desired, 2); err == nil {
		t.Fatal("a set larger than the quota was accepted")
	}
	if ops.countV4() != 0 {
		t.Fatalf("a refused set wrote %d entries", ops.countV4())
	}
	// Under the quota it applies as usual.
	if _, err := ApplyHeadendSet(ops, leases, ownerA, AFv4, desired[:2], 2); err != nil {
		t.Fatalf("a set within the quota was refused: %v", err)
	}
}

// The quota counts both families together: a plugin's share of the data
// plane is what it holds, not what it holds per map.
func TestHeadendQuotaCountsBothFamilies(t *testing.T) {
	ops := newFakeHeadendOps()
	leases := NewLeases()
	if _, err := ApplyHeadendSet(ops, leases, ownerA, AFv4, desire("10.0.1.0/24", "10.0.2.0/24"), 3); err != nil {
		t.Fatalf("v4 apply: %v", err)
	}
	v6 := []HeadendDesired{
		{TriggerPrefix: "2001:db8:1::/48", Entry: desire("x")[0].Entry},
		{TriggerPrefix: "2001:db8:2::/48", Entry: desire("x")[0].Entry},
	}
	if _, err := ApplyHeadendSet(ops, leases, ownerA, AFv6, v6, 3); err == nil {
		t.Fatal("the v6 set was accepted although the two families together exceed the quota")
	}
}

func TestAdvertiseQuota(t *testing.T) {
	set := NewAdvertiseSet(&fakeAdvertiser{}, NewLeases())
	routes := []AdvertisedRoute{
		vpnRoute("10.0.1.0/24", "fd00:2::1"),
		vpnRoute("10.0.2.0/24", "fd00:2::2"),
	}
	if _, err := set.Apply(context.Background(), ownerA, routes, 1); err == nil {
		t.Fatal("more routes than the quota were accepted")
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("a refused declaration originated something")
	}
	if _, err := set.Apply(context.Background(), ownerA, routes, 2); err != nil {
		t.Fatalf("a declaration within the quota was refused: %v", err)
	}
}

func TestLocalSIDQuota(t *testing.T) {
	set := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	sids := []LocalSID{
		{Name: "svc-a", Locator: "main", Slot: 33},
		{Name: "svc-b", Locator: "main", Slot: 34},
	}
	if _, _, err := set.Apply(ownerA, sids, 1); err == nil {
		t.Fatal("more SIDs than the quota were accepted")
	}
	if set.LiveCount(ownerA) != 0 {
		t.Fatal("a refused declaration allocated something")
	}
}

// sidsNamed declares one local SID per name, each in its own slot.
func sidsNamed(names ...string) []LocalSID {
	out := make([]LocalSID, 0, len(names))
	for i, name := range names {
		out = append(out, LocalSID{Name: name, Locator: "main", Slot: uint32(33 + i)})
	}
	return out
}

// A lowered local-SID quota refuses only growth: a declaration no larger
// than what the plugin holds is accepted, whatever the quota, and one that
// grows the set is refused above the quota.
func TestLocalSIDQuotaRefusesOnlyGrowth(t *testing.T) {
	type step struct {
		declare []string
		quota   int
		refused bool
	}
	for _, tc := range []struct {
		name  string
		steps []step
		held  int
	}{
		{"same set after the quota is lowered", []step{
			{[]string{"a", "b"}, 2, false},
			{[]string{"a", "b"}, 1, false},
		}, 2},
		{"pruning toward a lowered quota", []step{
			{[]string{"a", "b", "c"}, 3, false},
			{[]string{"a", "b"}, 1, false},
		}, 2},
		{"growth above the quota", []step{
			{[]string{"a", "b"}, 2, false},
			{[]string{"a", "b", "c"}, 2, true},
		}, 2},
		{"growth while over a lowered quota", []step{
			{[]string{"a", "b"}, 2, false},
			{[]string{"a", "b", "c"}, 1, true},
		}, 2},
		{"renaming within what is held", []step{
			{[]string{"a", "b"}, 2, false},
			{[]string{"a", "c"}, 1, false},
		}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sids := newFakeSIDOps()
			set := NewLocalSIDSet(&fakeAllocator{}, sids, nil, nil)
			for i, s := range tc.steps {
				_, _, err := set.Apply(ownerA, sidsNamed(s.declare...), s.quota)
				var quotaErr *QuotaError
				switch {
				case s.refused && !errors.As(err, &quotaErr):
					t.Fatalf("step %d: declaring %v under quota %d: got %v, want a quota refusal", i, s.declare, s.quota, err)
				case !s.refused && err != nil:
					t.Fatalf("step %d: declaring %v under quota %d: %v", i, s.declare, s.quota, err)
				}
			}
			if got := set.LiveCount(ownerA); got != tc.held || sids.count() != tc.held {
				t.Fatalf("holds %d SIDs (%d dispatch entries), want %d", got, sids.count(), tc.held)
			}
		})
	}
}

// Authorization pruning under a lowered quota: three SIDs, a quota of one,
// and a scope that keeps two. The prune is not growth, so the quota does
// not block it.
func TestLocalSIDQuotaDoesNotBlockScopePrune(t *testing.T) {
	sids := newFakeSIDOps()
	set := NewLocalSIDSet(&fakeAllocator{}, sids, nil, nil)
	if _, _, err := set.Apply(ownerA, sidsNamed("a", "b", "c"), unlimited); err != nil {
		t.Fatal(err)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), LocalSIDs: set, Capabilities: testCaps(),
		Guard:  NewGuard(Scope{Locators: []string{"main"}, EndpointSlots: []uint32{33, 34}}, nil, nil),
		Quotas: Quotas{MaxLocalSIDs: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := ops.PruneOutOfScope(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("prune: removed %d, %v", n, err)
	}
	if set.LiveCount(ownerA) != 2 || sids.count() != 2 {
		t.Fatalf("holds %d SIDs (%d dispatch entries) after the prune, want 2", set.LiveCount(ownerA), sids.count())
	}
}

// The quota is read at start, so it is lowered across a restart. With the
// store, the restarted daemon restores what the plugin held and counts it:
// the same set and a smaller one are accepted under the lowered quota, and
// growing back is refused.
func TestLocalSIDQuotaLoweredAcrossRestart(t *testing.T) {
	store := newTestStore(t)
	maps := newFakeSIDOps()
	first := persistentSet(t, store, inventoryAllocator(t), maps, nil, nil)
	if _, _, err := first.Apply(ownerA, sidsNamed("a", "b", "c"), 3); err != nil {
		t.Fatal(err)
	}
	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), maps, nil, nil)
	if _, _, err := next.Apply(ownerA, sidsNamed("a", "b", "c"), 1); err != nil {
		t.Fatalf("redeclaring the held set under quota 1: %v", err)
	}
	if _, _, err := next.Apply(ownerA, sidsNamed("a", "b"), 1); err != nil {
		t.Fatalf("pruning to two under quota 1: %v", err)
	}
	var quotaErr *QuotaError
	if _, _, err := next.Apply(ownerA, sidsNamed("a", "b", "c"), 1); !errors.As(err, &quotaErr) ||
		quotaErr.Declared != 3 || quotaErr.Quota != 1 {
		t.Fatalf("growing back to three under quota 1: got %v, want a quota refusal", err)
	}
	if next.LiveCount(ownerA) != 2 || maps.count() != 2 {
		t.Fatalf("holds %d SIDs (%d dispatch entries), want 2", next.LiveCount(ownerA), maps.count())
	}
}

// A plugin holding more SIDs than a lowered quota and than the smallest
// transaction (4,096 entries) can still declare what it holds, or fewer,
// through the guest-facing calls: the transaction may carry as many
// entries as it holds. One SID more is refused.
func TestLocalSIDQuotaLoweredLargeSetThroughTransaction(t *testing.T) {
	const held = minTransactionEntries + 4
	names := make([]string, held)
	for i := range names {
		names[i] = fmt.Sprintf("s%05d", i)
	}
	declared := func(n int) []LocalSID {
		out := make([]LocalSID, 0, n)
		for _, name := range names[:n] {
			out = append(out, LocalSID{Name: name, Locator: "main", Slot: 33})
		}
		return out
	}
	chunk := func(sids []LocalSID) *v1.PluginApplyChunk {
		c := &v1.PluginApplyChunk{}
		for _, s := range sids {
			c.LocalSids = append(c.LocalSids, &v1.PluginLocalSid{Name: s.Name, Locator: s.Locator, Slot: s.Slot})
		}
		return c
	}
	set := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
	if _, _, err := set.Apply(ownerA, declared(held), unlimited); err != nil {
		t.Fatal(err)
	}
	p, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), LocalSIDs: set, Capabilities: testCaps(),
		Guard:  NewGuard(Scope{Locators: []string{"main"}, EndpointSlots: []uint32{33}}, nil, nil),
		Quotas: Quotas{MaxLocalSIDs: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID
	if err := putChunk(p, kind, chunk(declared(held))); err != nil {
		t.Fatalf("redeclaring the %d held SIDs under quota 1: %v", held, err)
	}
	if err := putChunk(p, kind, chunk(declared(held-2))); err != nil {
		t.Fatalf("shrinking to %d under quota 1: %v", held-2, err)
	}
	if err := putChunk(p, kind, chunk(declared(held-1))); err == nil {
		t.Fatalf("growing back to %d under quota 1 was accepted", held-1)
	}
	if set.LiveCount(ownerA) != held-2 {
		t.Fatalf("holds %d SIDs, want %d", set.LiveCount(ownerA), held-2)
	}
}

// A negative quota is the escape hatch for an operator who means it.
func TestNegativeQuotaIsUnbounded(t *testing.T) {
	ops := newFakeHeadendOps()
	many := make([]HeadendDesired, 0, 50)
	for i := 0; i < 50; i++ {
		many = append(many, desire(fmt.Sprintf("10.1.%d.0/24", i))...)
	}
	if _, err := ApplyHeadendSet(ops, NewLeases(), ownerA, AFv4, many, unlimited); err != nil {
		t.Fatalf("an unbounded quota refused a large set: %v", err)
	}
	if ops.countV4() != 50 {
		t.Fatalf("wrote %d entries, want all 50", ops.countV4())
	}
}

// A sandboxed plugin is otherwise unobservable: one that has fallen
// behind, one restarting in a loop and one with nothing to do all look
// the same from outside.
func TestStatsReportWhatAPluginHolds(t *testing.T) {
	src := newFakeSource()
	m, _ := newTestManager(t, src, newFakeClaims())
	if err := m.Register(context.Background(), Registration{
		Name:         "declare",
		Module:       declareModule(t),
		Behaviors:    []uint16{0x8001},
		Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	src.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
	waitDelivered(t, m, "declare")

	stats := m.Stats()
	if len(stats) != 1 {
		t.Fatalf("stats cover %d plugins, want 1", len(stats))
	}
	s := stats[0]
	if s.Name != "declare" {
		t.Errorf("name = %q", s.Name)
	}
	if s.HeadendEntries != 1 {
		t.Errorf("headend entries = %d, want the one it declared", s.HeadendEntries)
	}
	if len(s.Behaviors) != 1 || s.Behaviors[0] != 0x8001 {
		t.Errorf("behaviors = %v", s.Behaviors)
	}
	if strings.Join(s.Capabilities, ",") == "" {
		t.Error("capabilities are not reported")
	}
	if s.Quotas.MaxHeadendEntries == 0 {
		t.Error("the quota it is measured against is not reported")
	}
	if s.Since.IsZero() {
		t.Error("no start time reported")
	}

	if _, ok := m.StatsFor("declare"); !ok {
		t.Error("StatsFor did not find a running plugin")
	}
	if _, ok := m.StatsFor("nobody"); ok {
		t.Error("StatsFor invented a plugin")
	}
}

// The configured quota has to reach the plugin, not just the stats table.
// An operator who lowers a limit and sees it reported while the apply path
// keeps using the default has been told something untrue.
func TestConfiguredQuotaIsEnforced(t *testing.T) {
	src := newFakeSource()
	ops := newFakeHeadendOps()
	m, err := NewManager(ManagerConfig{
		Source:      src,
		Claims:      newFakeClaims(),
		Headend:     ops,
		EncapSource: testEncapSource,
		// The declare fixture asks for one entry, so a quota of zero
		// entries is one it must not get past. (Zero would mean "take the
		// default", so this asks for the smallest real limit.)
		Quotas: Quotas{MaxHeadendEntries: 1, MaxAdvertisedRoutes: 1, MaxLocalSIDs: 1},
	})
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })

	if err := m.Register(context.Background(), Registration{
		Name: "declare", Module: declareModule(t), Capabilities: testCaps(), Scope: testScope(),
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	stats, ok := m.StatsFor("declare")
	if !ok {
		t.Fatal("no stats for a registered plugin")
	}
	if stats.Quotas.MaxHeadendEntries != 1 {
		t.Fatalf("stats report a quota of %d, want the configured 1", stats.Quotas.MaxHeadendEntries)
	}

	// One entry is within it, so the plugin's declaration applies.
	src.emit("declare", bgp.RouteEvent{Family: bgp.FamilyVPNv4})
	waitDelivered(t, m, "declare")
	if ops.countV4() != 1 {
		t.Fatalf("data plane holds %d entries, want the declared one", ops.countV4())
	}
}

// A plugin told its set was too large can narrow it; one told the host
// failed can only give up. The two have to be distinguishable.
func TestQuotaErrorReadsAsAPolicyRefusal(t *testing.T) {
	err := &QuotaError{What: "headend entries", Declared: 10, Quota: 4}
	if !err.Denied() {
		t.Fatal("a quota refusal does not report itself as denied")
	}
	if !strings.Contains(err.Error(), "quota 4") {
		t.Errorf("error does not say what the quota was: %v", err)
	}
}

// The entry count bounds nothing on its own: the repeated and string
// fields inside an entry have no length of their own, so a guest can
// respect every other limit and still make the host hold gigabytes -- by
// never committing, which is also why nothing reclaims it.
func TestTransactionMemoryIsCapped(t *testing.T) {
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
		Capabilities: testCaps(), Guard: testGuard(), EncapSource: testEncapSource,
		MaxBytesPerTransaction: 4096,
	})
	if err != nil {
		t.Fatalf("new plugin ops: %v", err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
	if err != nil {
		t.Fatalf("begin: %v", err)
	}

	// One entry, well under the entry limit, carrying a payload that is
	// not. The count would let this through; the byte budget must not.
	fat := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{
		TriggerPrefix: "10.0.0.0/24",
		Segments:      []string{"fd00:2::1"},
	}}}
	chunk, err := proto.Marshal(fat)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// Feed the same small chunk until the budget is spent. It must stop,
	// rather than accumulating without bound.
	var accepted int
	for i := 0; i < 10000; i++ {
		if err := ops.ApplyPut(gen, chunk); err != nil {
			break
		}
		accepted++
	}
	if accepted == 0 {
		t.Fatal("the first chunk was refused; the budget is too small to be meaningful")
	}
	if accepted >= 10000 {
		t.Fatal("the transaction accepted chunks without bound")
	}
	if got := accepted * len(chunk); got > 4096+len(chunk) {
		t.Errorf("accepted %d bytes against a 4096 byte budget", got)
	}
}

// A desired set is declared in one transaction, so a transaction carries as
// many entries as the quota it is charged against; a composition carries
// forwarding entries and advertisements together. The limit stays finite
// for an unbounded quota, since a few wire bytes decode into a much larger
// message and the byte limit alone does not bound memory.
func TestTransactionEntryLimitFollowsTheQuotas(t *testing.T) {
	headend := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	composition := v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION
	sids := v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID
	defaults := Quotas{}.withDefaults()
	for _, tc := range []struct {
		q    Quotas
		kind v1.PluginApplyKind
		want int
	}{
		{defaults, headend, 4096},
		{defaults, composition, 8192},
		{defaults, sids, 4096},
		{Quotas{MaxHeadendEntries: 16384}.withDefaults(), headend, 16384},
		{Quotas{MaxHeadendEntries: 16384}.withDefaults(), composition, 16384 + 4096},
		{Quotas{MaxHeadendEntries: 10, MaxAdvertisedRoutes: 10, MaxLocalSIDs: 10}, composition, 4096},
		// An unbounded quota allows what the largest finite one does.
		{Quotas{MaxLocalSIDs: -1}.withDefaults(), headend, 4096},
		{Quotas{MaxHeadendEntries: -1}.withDefaults(), headend, 131072},
		{Quotas{MaxHeadendEntries: -1, MaxAdvertisedRoutes: -1}, composition, 131072},
		{Quotas{MaxHeadendEntries: math.MaxInt, MaxAdvertisedRoutes: math.MaxInt}, composition, 131072},
	} {
		if got := transactionEntryLimit(tc.q, tc.kind); got != tc.want {
			t.Errorf("quotas %+v, kind %v: limit %d, want %d", tc.q, tc.kind, got, tc.want)
		}
	}
}

// A raised quota is not cut back by the transaction's own entry limit.
func TestTransactionCarriesWhatTheQuotaAllows(t *testing.T) {
	entries := make([]*v1.PluginHeadendEntry, 15000)
	for i := range entries {
		entries[i] = &v1.PluginHeadendEntry{TriggerPrefix: fmt.Sprintf("10.1.%d.%d/32", i/256, i%256), Segments: []string{"fd00:2::1"}}
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{HeadendEntries: entries})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		quota int
		fits  bool
	}{{0, false}, {16384, true}, {-1, true}, {1 << 30, true}} {
		ops, err := NewPluginOps(PluginOpsConfig{
			Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
			Capabilities: testCaps(), Guard: testGuard(), EncapSource: testEncapSource,
			Quotas: Quotas{MaxHeadendEntries: tc.quota},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.Publish(); err != nil {
			t.Fatal(err)
		}
		gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
		if err != nil {
			t.Fatal(err)
		}
		err = ops.ApplyPut(gen, chunk)
		if tc.fits && err != nil {
			t.Fatalf("quota %d: a 15,000-entry set was refused: %v", tc.quota, err)
		}
		if !tc.fits && (err == nil || !strings.Contains(err.Error(), "limit 4096")) {
			t.Fatalf("quota %d: put = %v, want the default 4,096-entry transaction limit", tc.quota, err)
		}
	}
}

// The per-kind limit is what the put path enforces, for every kind: a
// composition counts forwarding entries and advertisements against the two
// quotas added, and a local-SID set against the default floor.
func TestPutEnforcesTheLimitOfItsKind(t *testing.T) {
	p, _ := compositionOps(t)
	uplinks := make([]*v1.PluginMupUplink, 8193)
	for i := range uplinks {
		uplinks[i] = &v1.PluginMupUplink{Context: "mobile"}
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{DesiredRevision: 1, MupUplinks: uplinks})
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyPut(g, chunk); err == nil || !strings.Contains(err.Error(), "limit 8192") {
		t.Fatalf("composition put of 8,193 entries = %v, want the 8,192-entry composition limit", err)
	}
	p.ApplyAbort(g)
}

// A positive MaxEntriesPerTransaction overrides the derived limit.
func TestTransactionEntryOverrideRefuses(t *testing.T) {
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
		Capabilities: testCaps(), Guard: testGuard(), EncapSource: testEncapSource,
		MaxEntriesPerTransaction: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatal(err)
	}
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
	if err != nil {
		t.Fatal(err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{
		{TriggerPrefix: "10.1.0.1/32", Segments: []string{"fd00:2::1"}},
		{TriggerPrefix: "10.1.0.2/32", Segments: []string{"fd00:2::1"}},
		{TriggerPrefix: "10.1.0.3/32", Segments: []string{"fd00:2::1"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.ApplyPut(gen, chunk); err == nil || !strings.Contains(err.Error(), "limit 2") {
		t.Fatalf("put of 3 entries with an override of 2 = %v, want refused", err)
	}
}

// A declaration's byte limit grows with its entry limit, so one the quota
// admits is not refused for its size; an explicit setting overrides it.
func TestTransactionByteLimitFollowsTheEntryLimit(t *testing.T) {
	headend := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	for _, tc := range []struct {
		quota, override, want int
	}{
		{0, 0, 2*(16<<20) + 4096*transactionEntryBytes},
		{131072, 0, 2*131072*512 + 131072*transactionEntryBytes},
		{-1, 0, 2*131072*512 + 131072*transactionEntryBytes},
		{131072, 4096, 4096},
	} {
		ops, err := NewPluginOps(PluginOpsConfig{
			Owner: ownerA, Headend: newFakeHeadendOps(), Leases: NewLeases(),
			Capabilities: testCaps(), Guard: testGuard(), EncapSource: testEncapSource,
			Quotas: Quotas{MaxHeadendEntries: tc.quota}, MaxBytesPerTransaction: tc.override,
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := ops.byteLimit(headend); got != tc.want {
			t.Errorf("quota %d, override %d: byte limit %d, want %d", tc.quota, tc.override, got, tc.want)
		}
	}
}
