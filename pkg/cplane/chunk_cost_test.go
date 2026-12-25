package cplane

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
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
	cases := map[string][]byte{}
	for name, m := range map[string]*v1.PluginApplyChunk{
		"empty headends": empties, "empty segments": segments, "sources": sources,
		"groups": groups, "route attributes": attrs,
	} {
		cases[name] = marshal(t, m)
	}
	// Counts across the growth steps of a slice and its size classes.
	for _, n := range []int{1, 7, 255, 257, 1000, 4097, 30_001, 69_805, 150_000} {
		m := &v1.PluginApplyChunk{}
		for range n {
			m.HeadendEntries = append(m.HeadendEntries, &v1.PluginHeadendEntry{})
		}
		cases[fmt.Sprintf("%d empty headends", n)] = marshal(t, m)
		cases[fmt.Sprintf("%d empty segments", n)] = marshal(t, &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{{Segments: make([]string, n)}}})
	}
	// A group whose sources come in packed records of one value each:
	// every record makes the decoder reallocate the whole slice.
	var group []byte
	group = protowire.AppendTag(group, 1, protowire.BytesType)
	group = protowire.AppendString(group, "k")
	for range 5000 {
		group = protowire.AppendTag(group, 3, protowire.BytesType)
		group = protowire.AppendBytes(group, []byte{0})
	}
	var records []byte
	records = protowire.AppendTag(records, 9, protowire.BytesType)
	records = protowire.AppendBytes(records, group)
	cases["packed records of one source"] = records
	// The same field alternating packed and unpacked: each unpacked value
	// grows the slice a packed record left full.
	group = protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "k")
	for range 1500 {
		group = protowire.AppendTag(group, 3, protowire.BytesType)
		group = protowire.AppendBytes(group, []byte{0})
		group = protowire.AppendTag(group, 3, protowire.VarintType)
		group = protowire.AppendVarint(group, 0)
	}
	cases["packed and unpacked sources"] = protowire.AppendBytes(protowire.AppendTag(nil, 9, protowire.BytesType), group)
	// Fields the chunk does not define, kept as unknown bytes.
	var unknown []byte
	for range 200_000 {
		unknown = protowire.AppendVarint(protowire.AppendTag(unknown, 11, protowire.VarintType), 0)
	}
	cases["unknown fields"] = unknown
	// A field the chunk defines, in a wire type it does not take.
	var wrongType []byte
	for range 200_000 {
		wrongType = protowire.AppendBytes(protowire.AppendTag(wrongType, 8, protowire.BytesType), nil)
	}
	cases["desired_revision as bytes"] = wrongType
	// Unknown fields of sizes that make the unknown bytes jump past their
	// doubling, in every entry of a chunk.
	var odd []byte
	for _, total := range []int{22, 40, 56, 225, 352, 485} {
		before := len(odd)
		odd = protowire.AppendTag(odd, 15, protowire.BytesType)
		value := total - before - 2
		if value > 127 {
			value--
		}
		odd = protowire.AppendBytes(odd, make([]byte, value))
	}
	var oddEntries []byte
	for range 1000 {
		oddEntries = protowire.AppendBytes(protowire.AppendTag(oddEntries, 1, protowire.BytesType), odd)
	}
	cases["entries with odd unknown fields"] = oddEntries
	// The same with a tag padded to five bytes, which the decoder writes
	// again in one.
	padded := []byte{0xfa, 0x80, 0x80, 0x80, 0x00}
	padded = protowire.AppendBytes(padded, make([]byte, 30))
	for _, n := range []int{91, 57, 42, 27} {
		padded = protowire.AppendBytes(protowire.AppendTag(padded, 15, protowire.BytesType), make([]byte, n))
	}
	var paddedEntries []byte
	for range 1000 {
		paddedEntries = protowire.AppendBytes(protowire.AppendTag(paddedEntries, 1, protowire.BytesType), padded)
	}
	cases["entries with a padded unknown tag"] = paddedEntries
	// An empty packed record between unpacked sources.
	group = protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "k")
	for i := range 257 {
		if i == 144 {
			group = protowire.AppendBytes(protowire.AppendTag(group, 3, protowire.BytesType), nil)
		}
		group = protowire.AppendVarint(protowire.AppendTag(group, 3, protowire.VarintType), 0)
	}
	var groupsWithEmptyRecord []byte
	for range 1000 {
		groupsWithEmptyRecord = protowire.AppendBytes(protowire.AppendTag(groupsWithEmptyRecord, 9, protowire.BytesType), group)
	}
	cases["groups with an empty packed record"] = groupsWithEmptyRecord
	// A singular message given many times, which the decoder merges:
	// their segments grow one slice.
	var entry []byte
	for range 256 {
		entry = protowire.AppendString(protowire.AppendTag(entry, 2, protowire.BytesType), "")
	}
	var forwarding []byte
	for range 1000 {
		forwarding = protowire.AppendBytes(protowire.AppendTag(forwarding, 2, protowire.BytesType), entry)
	}
	cases["one forwarding headend's entry given 1000 times"] = protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), forwarding)
	for name, raw := range cases {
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

// The largest advertised route the host takes fits the bytes the limit
// allows each advertisement.
func TestChunkCostOfTheLargestAdvertisementFitsItsShare(t *testing.T) {
	r := &v1.PluginAdvertisedRoute{Family: "vpnv6", Prefix: "2001:db8:1:2:3:4:5:0/112", Srv6Sid: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		NextHop: "2001:db8::1", Vrf: strings.Repeat("v", 15), EndpointBehavior: 0xffff}
	for i := range bgp.MaxLargeCommunities {
		r.LargeCommunities = append(r.LargeCommunities, &v1.PluginLargeCommunity{GlobalAdmin: 4200000000, LocalData1: uint32(i) + 4200000000, LocalData2: 4200000000})
	}
	for i := range bgp.MaxPrefixSIDSubSubTLVs {
		r.PrefixSidSubSubTlvs = append(r.PrefixSidSubSubTlvs, &v1.PluginPrefixSidSubSubTlv{Type: uint32(i + 2), Value: make([]byte, bgp.MaxPrefixSIDSubSubTLVValueBytes)})
	}
	c1, err := chunkCost(marshal(t, &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{r}}))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := chunkCost(marshal(t, &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{r, r}}))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the route costs %d", c2-c1)
	if c2-c1 > advertiseEntryBytes {
		t.Fatalf("the route costs %d, above the %d bytes an advertisement may take", c2-c1, advertiseEntryBytes)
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
