package apply

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func TestPluginSRPolicySelection(t *testing.T) {
	table, dp := newTestTable()
	a := &Applier{srPolicy: table}
	endpoint := "2001:db8::1"
	key := bgp.SRPolicyKey{Color: 7, Endpoint: netip.MustParseAddr(endpoint), Distinguisher: 1}
	plugin := func(id, pref uint32, sids ...string) {
		t.Helper()
		key.Distinguisher = id
		var path []netip.Addr
		if len(sids) != 0 {
			path = segs(sids...)
		}
		if err := a.ApplyPluginSRPolicy(key, pref, path, 1); err != nil {
			t.Fatal(err)
		}
	}
	check := func(sid string) {
		t.Helper()
		id := table.idOf(key.Color, key.Endpoint)
		if !slices.Equal(dp.current[id], segs(sid)) {
			t.Fatalf("active %v, want %s", dp.current[id], sid)
		}
	}
	plugin(1, 100, "fd00::1")
	plugin(2, 100, "fd00::2")
	check("fd00::2")
	other := key
	other.Color++
	if err := a.ApplyPluginSRPolicy(other, 100, segs("fd00::9"), 1); !errors.Is(err, bgp.ErrSRPolicyCapacity) {
		t.Fatalf("pool: %v", err)
	}
	learned := policy(7, endpoint, bgpCand(1, 100, "fd00::3"))
	table.apply(learned, bgp.PathSource{}, false)
	check("fd00::3")
	local := LocalSRPolicy(7, key.Endpoint, segs("fd00::4"), 0)
	a.ApplyLocalSRPolicy(local, false)
	check("fd00::4")
	plugin(1, 101, "fd00::5")
	check("fd00::5")
	dp.upsertErr = errors.New("failed switch")
	key.Distinguisher = 1
	if err := a.ApplyPluginSRPolicy(key, 0, nil, 1); err == nil {
		t.Fatal("failed fallback accepted")
	}
	check("fd00::5")
	dp.upsertErr = nil
	plugin(1, 0)
	check("fd00::4")
	a.ApplyLocalSRPolicy(local, true)
	check("fd00::3")
	table.apply(learned, bgp.PathSource{}, true)
	check("fd00::2")
	dp.deleteErr = errors.New("failed removal")
	if err := a.ApplyPluginSRPolicy(keyWithID(key, 2), 0, nil, 1); err == nil {
		t.Fatal("failed removal accepted")
	}
	dp.deleteErr = nil
	plugin(2, 0)
	if len(table.pluginKeys)+len(dp.current)+len(table.failed) != 0 {
		t.Fatal("leaked state")
	}
	dp.upsertErr = unix.E2BIG
	if err := a.ApplyPluginSRPolicy(other, 100, segs("fd00::9"), 1); !errors.Is(err, bgp.ErrSRPolicyCapacity) {
		t.Fatalf("kernel capacity: %v", err)
	}
	if len(table.pluginKeys)+len(table.byKey)+len(table.failed) != 0 {
		t.Fatal("rejected policy entered BGP retry")
	}
}

func keyWithID(k bgp.SRPolicyKey, id uint32) bgp.SRPolicyKey { k.Distinguisher = id; return k }

func TestPluginSRPolicyRetainedThroughSweep(t *testing.T) {
	dp := newSRPolicyGRDP()
	dp.policies[7] = segs("fd00::7")
	dp.policies[8] = segs("fd00::8")
	store := &memSRPolicyStore{ids: map[string]uint32{"128/2001:db8::1": 7, "129/2001:db8::1": 8}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	defer a.Close()
	key := bgp.SRPolicyKey{Color: 128, Endpoint: netip.MustParseAddr("2001:db8::1"), Distinguisher: 42}
	if err := a.ApplyPluginSRPolicy(key, 100, segs("fd00::7"), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SweepRetained(); err != nil {
		t.Fatal(err)
	}
	if id := a.srPolicy.idOf(key.Color, key.Endpoint); id != 7 || len(dp.policies) != 1 || !slices.Equal(dp.policies[7], segs("fd00::7")) {
		t.Fatalf("id=%d policies=%v, want only the restored path under id 7", id, dp.policies)
	}
	if err := a.ApplyPluginSRPolicy(key, 0, nil, 1); err != nil {
		t.Fatal(err)
	}
	if len(dp.policies) != 0 {
		t.Fatalf("withdrawn policy survived: %v", dp.policies)
	}
}

func TestPluginSRPolicyFailedFirstWriteDuringRestart(t *testing.T) {
	table, dp := newTestTable()
	a := &Applier{srPolicy: table}
	ep := netip.MustParseAddr("2001:db8::1")
	table.retaining = true
	table.earlierMaxID = 7
	table.retainedIDs = map[policyKey]uint32{{1, ep}: 7}
	table.retainedMapIDs = map[uint32]struct{}{7: {}}
	table.nextID = 7
	// A queued save would scan every policy even though no ID changed.
	table.persister = &srPolicyPersister{notify: make(chan struct{}, 1)}
	dp.current[7] = segs("fd00::7")
	dp.upsertErr = unix.E2BIG
	for color := uint32(1); color <= 20; color++ {
		key := bgp.SRPolicyKey{Color: color, Endpoint: ep, Distinguisher: 1}
		if err := a.ApplyPluginSRPolicy(key, 100, segs("fd00::1"), 1); !errors.Is(err, bgp.ErrSRPolicyCapacity) {
			t.Fatal(err)
		}
	}
	ids := table.snapshotIDs()
	if len(table.byKey) != 1 || len(table.byID) != 1 || len(ids) != 1 || ids["1/2001:db8::1"] != 7 {
		t.Fatalf("expected only retained policy 7, got %v", ids)
	}
	if !slices.Equal(dp.current[7], segs("fd00::7")) || !slices.Equal(table.freeIDs, []uint32{8}) {
		t.Fatalf("retained map %v, reusable IDs %v", dp.current, table.freeIDs)
	}
	if len(table.failed)+len(table.waiting)+len(table.pluginKeys) != 0 {
		t.Fatal("failed first write left work or a pool charge")
	}
	if len(table.persister.notify) != 0 {
		t.Fatal("failed first write queued a snapshot")
	}
	dp.upsertErr = nil
	key := bgp.SRPolicyKey{Color: 2, Endpoint: ep, Distinguisher: 1}
	if err := a.ApplyPluginSRPolicy(key, 100, segs("fd00::2"), 1); err != nil || len(table.persister.notify) != 1 {
		t.Fatalf("new ID was not queued for persistence: %v", err)
	}
}

func TestPluginSRPolicyBGPRefresh(t *testing.T) {
	for _, pref := range []uint32{100, 200} {
		table, dp := newTestTable()
		a := &Applier{srPolicy: table}
		key := bgp.SRPolicyKey{Color: 7, Endpoint: netip.MustParseAddr("2001:db8::1"), Distinguisher: 1}
		path := policy(key.Color, key.Endpoint.String(), bgpCand(1, pref, "fd00::3"))
		ev := bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, LLGRStale: true, SRPolicy: &path}
		a.Apply(ev)
		if err := a.ApplyPluginSRPolicy(key, 100, segs("fd00::1"), 1); err != nil {
			t.Fatal(err)
		}
		id := table.idOf(key.Color, key.Endpoint)
		if !slices.Equal(dp.current[id], segs("fd00::1")) {
			t.Fatalf("stale BGP preference %d: got %v, want plugin", pref, dp.current[id])
		}
		ev.LLGRStale = false
		a.Apply(ev)
		if !slices.Equal(dp.current[id], segs("fd00::3")) {
			t.Fatalf("fresh BGP preference %d: got %v, want BGP", pref, dp.current[id])
		}
	}
}

// Keys that come and go before the sweep leave neither records nor saved ids
// behind. An id of the earlier run stays, because a surviving trigger can
// name it.
func TestPluginSRPolicyWithdrawnDuringRestart(t *testing.T) {
	dp := newSRPolicyGRDP()
	dp.policies[7] = segs("fd00::7")
	store := &memSRPolicyStore{ids: map[string]uint32{"100/2001:db8::1": 7}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	for color := uint32(100); color < 120; color++ {
		key := bgp.SRPolicyKey{Color: color, Endpoint: netip.MustParseAddr("2001:db8::1"), Distinguisher: 1}
		for _, segments := range [][]netip.Addr{segs("fd00::1"), nil} {
			if err := a.ApplyPluginSRPolicy(key, 100, segments, 1); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := len(a.srPolicy.list()); n != 1 {
		t.Errorf("%d policies listed, want only the one of the earlier run", n)
	}
	a.Close()
	if ids := store.SRPolicyIDs(); len(ids) != 1 || ids["100/2001:db8::1"] != 7 {
		t.Errorf("saved ids %v, want only 7 of the earlier run", ids)
	}
}
