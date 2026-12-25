package cplane

import (
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// allocated is what decoding raw into a PluginApplyChunk allocates.
func allocated(t *testing.T, raw []byte) uint64 {
	t.Helper()
	var msg v1.PluginApplyChunk
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if err := proto.Unmarshal(raw, &msg); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(&msg)
	return after.TotalAlloc - before.TotalAlloc
}

func marshal(t *testing.T, m *v1.PluginApplyChunk) []byte {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The cost of a chunk is at least what decoding it allocates, whatever its
// shape, so a transaction's byte limit bounds the host's memory and not
// only the guest's wire bytes.
func TestChunkCostBoundsWhatDecodingAllocates(t *testing.T) {
	empties := &v1.PluginApplyChunk{}
	for range 100_000 {
		empties.HeadendEntries = append(empties.HeadendEntries, &v1.PluginHeadendEntry{})
	}
	segments := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{Segments: make([]string, 200_000)}}}
	sources := &v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{{Key: "k", Sources: make([]uint64, 200_000)}}}
	groups := &v1.PluginApplyChunk{}
	for range 50_000 {
		groups.GroupReplaces = append(groups.GroupReplaces, &v1.PluginGroupReplace{Headends: []*v1.PluginHeadendEntry{{}}})
	}
	attrs := &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{RouteTargets: make([]string, 100_000)}}}
	for range 100_000 {
		attrs.AdvertisedRoutes[0].LargeCommunities = append(attrs.AdvertisedRoutes[0].LargeCommunities, &v1.PluginLargeCommunity{})
	}
	for name, m := range map[string]*v1.PluginApplyChunk{
		"empty headends": empties, "empty segments": segments, "sources": sources,
		"groups": groups, "route attributes": attrs,
	} {
		raw := marshal(t, m)
		cost, err := chunkCost(raw)
		if err != nil {
			t.Fatal(err)
		}
		got := allocated(t, raw)
		t.Logf("%s: %d wire bytes, cost %d, decoding allocated %d", name, len(raw), cost, got)
		if uint64(cost) < got {
			t.Errorf("%s: cost %d is below the %d bytes decoding allocated", name, cost, got)
		}
	}
}

// A headend with ten full-length segments, the largest one a plugin
// declares, fits the bytes the limit allows each entry.
func TestChunkCostOfTheLargestHeadendFitsItsShare(t *testing.T) {
	seg := strings.Repeat("ffff:", 7) + "ffff"
	e := &v1.PluginHeadendEntry{TriggerPrefix: "2001:db8:ffff:ffff:ffff:ffff:ffff:0/112", SrcAddr: seg, Vrf: strings.Repeat("v", 15), Mode: 31}
	for range 10 {
		e.Segments = append(e.Segments, seg)
	}
	one := marshal(t, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{e}})
	two := marshal(t, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{e, e}})
	c1, err := chunkCost(one)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := chunkCost(two)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("one entry: %d wire bytes, costs %d", len(two)-len(one), c2-c1)
	if c2-c1 > transactionEntryBytes {
		t.Fatalf("the entry costs %d, above the %d bytes an entry may take", c2-c1, transactionEntryBytes)
	}
	f := &v1.PluginForwardingHeadend{Context: strings.Repeat("c", 32), Entry: e}
	one = marshal(t, &v1.PluginApplyChunk{ForwardingHeadends: []*v1.PluginForwardingHeadend{f}})
	two = marshal(t, &v1.PluginApplyChunk{ForwardingHeadends: []*v1.PluginForwardingHeadend{f, f}})
	if c1, err = chunkCost(one); err != nil {
		t.Fatal(err)
	}
	if c2, err = chunkCost(two); err != nil {
		t.Fatal(err)
	}
	t.Logf("one forwarding headend: costs %d", c2-c1)
	if c2-c1 > transactionEntryBytes {
		t.Fatalf("the forwarding headend costs %d, above the %d bytes an entry may take", c2-c1, transactionEntryBytes)
	}
}

// A chunk is refused for its cost before it is decoded, and for an unknown
// transaction before it is measured.
func TestApplyPutRefusesBeforeDecoding(t *testing.T) {
	p, err := NewPluginOps(PluginOpsConfig{Owner: "p", Headend: newFakeHeadendOps(), Capabilities: testCaps(), MaxBytesPerTransaction: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	empties := &v1.PluginApplyChunk{}
	for range 100_000 {
		empties.HeadendEntries = append(empties.HeadendEntries, &v1.PluginHeadendEntry{})
	}
	raw := marshal(t, empties)
	if err := p.ApplyPut(99, raw); err == nil || !strings.Contains(err.Error(), "no open transaction") {
		t.Fatalf("put to no transaction: %v", err)
	}
	gen, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 1<<20 {
		t.Fatalf("the chunk is %d wire bytes; the test needs it under the limit", len(raw))
	}
	allocs := testing.AllocsPerRun(1, func() {
		if err := p.ApplyPut(gen, raw); err == nil || !strings.Contains(err.Error(), "bytes, limit") {
			t.Fatalf("a chunk of %d empty entries in %d wire bytes was taken: %v", len(empties.HeadendEntries), len(raw), err)
		}
	})
	if allocs > 100 {
		t.Fatalf("refusing the chunk allocated %v times", allocs)
	}
}
