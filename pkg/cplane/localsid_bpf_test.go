package cplane

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/packet"
	"github.com/takehaya/vinbero/pkg/sidhold"
	sdkcplane "github.com/takehaya/vinbero/sdk/go/cplane"
)

func buildTestSRv6Packet(t *testing.T, srcIP, dstIP netip.Addr, segments []netip.Addr) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv6,
	}
	ip6 := &layers.IPv6{
		Version:    6,
		SrcIP:      srcIP.AsSlice(),
		DstIP:      dstIP.AsSlice(),
		NextHeader: layers.IPProtocol(43),
		HopLimit:   64,
	}
	srh := &packet.Srv6Layer{
		NextHeader:   58,
		HdrExtLen:    uint8(len(segments) * 2),
		RoutingType:  4,
		SegmentsLeft: 1,
		LastEntry:    uint8(len(segments) - 1),
		Segments:     segments,
	}
	icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeEchoRequest, 0)}
	_ = icmp.SetNetworkLayerForChecksum(ip6)
	echo := &layers.ICMPv6Echo{Identifier: 1, SeqNumber: 1}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip6, srh, icmp, echo, gopacket.Payload(make([]byte, 32))); err != nil {
		t.Fatalf("serialize SRv6 packet: %v", err)
	}
	return buf.Bytes()
}

// TestLocalSIDArgumentBPF verifies end-to-end kernel BPF_MAP_TYPE_LPM_TRIE
// matching and XDP tail-call dispatch for a parameterized plugin local SID
// installed via LocalSIDSet.
func TestLocalSIDArgumentBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF_PROG_LOAD / BPF_PROG_TEST_RUN")
	}

	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)

	const pluginSlot uint32 = 33
	if err := objs.SidEndpointProgs.Update(pluginSlot, objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
		t.Fatalf("register plugin slot %d: %v", pluginSlot, err)
	}
	t.Cleanup(func() { _ = objs.SidEndpointProgs.Delete(pluginSlot) })

	locMgr := argumentTestLocators(t)
	set := NewLocalSIDSet(locMgr, mapOps, nil, nil)

	allocs, _, err := set.Apply(ownerA, []LocalSID{{
		Name: "self", Locator: "main", Slot: pluginSlot, ArgumentLen: 32,
	}}, unlimited)
	if err != nil {
		t.Fatalf("apply parameterized local SID: %v", err)
	}
	baseSID := allocs[0].SID
	dstWithArg, err := sdkcplane.WithSIDArgument(baseSID, sdkcplane.SIDStructure{
		LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32,
	}, 32, 0x12345678)
	if err != nil {
		t.Fatalf("WithSIDArgument: %v", err)
	}

	runAndDelta := func(dst netip.Addr) (uint32, uint64) {
		t.Helper()
		before, err := mapOps.ReadSlotStats(bpf.MapTypeEndpoint)
		if err != nil {
			t.Fatalf("ReadSlotStats before: %v", err)
		}
		pkt := buildTestSRv6Packet(t, netip.MustParseAddr("2001:db8::1"), dst, []netip.Addr{
			netip.MustParseAddr("fd00:1::99"), dst,
		})
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1500), Repeat: 1}
		ret, err := objs.VinberoMain.Run(&opts)
		if err != nil {
			t.Fatalf("VinberoMain.Run(%s): %v", dst, err)
		}
		after, err := mapOps.ReadSlotStats(bpf.MapTypeEndpoint)
		if err != nil {
			t.Fatalf("ReadSlotStats after: %v", err)
		}
		return ret, after[pluginSlot].Packets - before[pluginSlot].Packets
	}

	// With ArgumentLen=32 (/64 LPM entry), packet carrying non-zero argument bits
	// must match sid_function_map and tail-call plugin slot 33.
	ret, delta := runAndDelta(dstWithArg)
	if ret != 2 {
		t.Fatalf("AL=32 XDP return = %d, want XDP_PASS (2)", ret)
	}
	if delta != 1 {
		t.Fatalf("AL=32 slot_stats_endpoint[%d] delta = %d, want 1 (dst=%s, base=%s)", pluginSlot, delta, dstWithArg, baseSID)
	}

	// Downgrade to ArgumentLen=0 (/128 LPM entry): dstWithArg must miss, while
	// exact baseSID must hit slot 33.
	if _, _, err := set.Apply(ownerA, []LocalSID{{
		Name: "self", Locator: "main", Slot: pluginSlot, ArgumentLen: 0,
	}}, unlimited); err != nil {
		t.Fatalf("downgrade local SID to AL=0: %v", err)
	}
	if _, delta = runAndDelta(dstWithArg); delta != 0 {
		t.Fatalf("AL=0 dstWithArg unexpectedly hit slot %d (delta=%d)", pluginSlot, delta)
	}
	ret, delta = runAndDelta(baseSID)
	if ret != 2 || delta != 1 {
		t.Fatalf("AL=0 baseSID return=%d delta=%d, want return=2 delta=1", ret, delta)
	}
}

// recordingMapOps records the dispatch writes a tracker makes through real
// maps.
type recordingMapOps struct {
	*bpf.MapOperations
	ops []string
}

func (r *recordingMapOps) CreateSidFunctionAs(prefix string, e *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error {
	r.ops = append(r.ops, "create "+prefix)
	return r.MapOperations.CreateSidFunctionAs(prefix, e, aux, owner, id)
}

func (r *recordingMapOps) DeleteSidFunction(prefix string, owner bpf.OwnerTag) error {
	r.ops = append(r.ops, "delete "+prefix)
	return r.MapOperations.DeleteSidFunction(prefix, owner)
}

// TestRestartAdoptsPinnedSIDBPF runs a restart over real maps: a second
// MapOperations recovers the aux allocator from the same maps, as a
// restarted daemon does from the pinned ones, and starts with no decap
// grant, as the grant map is not pinned. The redeclaration keeps the entry
// (no delete, no create, the same aux index), writes the grant, and the
// SID still dispatches to its slot.
func TestRestartAdoptsPinnedSIDBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF_PROG_LOAD / BPF_PROG_TEST_RUN")
	}
	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	const pluginSlot uint32 = 33
	if err := objs.SidEndpointProgs.Update(pluginSlot, objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
		t.Fatalf("register plugin slot %d: %v", pluginSlot, err)
	}
	resolve := func(string) (uint32, error) { return 7, nil }
	want := []LocalSID{{Name: "decap", Locator: "main", Slot: pluginSlot, AuxRaw: []byte{1, 2, 3}, DecapVRF: "tenant-a"}}

	store := newTestStore(t)
	firstOps := bpf.NewMapOperations(objs)
	first := persistentSet(t, store, inventoryAllocator(t), firstOps, firstOps, resolve)
	out, _, err := first.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	prefix := out[0].dispatchPrefix()
	if err := firstOps.DeleteEndtVRFGrant(out[0].auxIndex); err != nil {
		t.Fatal(err)
	}

	nextOps := bpf.NewMapOperations(objs)
	if err := nextOps.RecoverAuxIndices(); err != nil {
		t.Fatalf("recover aux: %v", err)
	}
	rec := &recordingMapOps{MapOperations: nextOps}
	next := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), rec, rec, resolve)
	got, _, err := next.Apply(ownerA, want, unlimited)
	if err != nil {
		t.Fatalf("redeclaration: %v", err)
	}
	if len(rec.ops) != 0 {
		t.Fatalf("the redeclaration wrote the dispatch map: %v", rec.ops)
	}
	entry, ok, err := nextOps.GetSidFunctionExact(prefix)
	if err != nil || !ok || uint32(entry.Action) != pluginSlot || uint32(entry.AuxIndex) != out[0].auxIndex || got[0].auxIndex != out[0].auxIndex {
		t.Fatalf("entry after adoption = %+v (%v, %v), earlier aux %d, adopted %+v", entry, ok, err, out[0].auxIndex, got[0])
	}
	var grant bpf.BpfPluginEndtVrf
	if err := objs.PluginEndtVrfMap.Lookup(got[0].auxIndex, &grant); err != nil || grant.VrfIfindex != 7 {
		t.Fatalf("grant after adoption = %+v, %v", grant, err)
	}

	before, err := nextOps.ReadSlotStats(bpf.MapTypeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	sid := got[0].SID
	pkt := buildTestSRv6Packet(t, netip.MustParseAddr("2001:db8::1"), sid, []netip.Addr{netip.MustParseAddr("fd00:1::99"), sid})
	if _, err := objs.VinberoMain.Run(&ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1500), Repeat: 1}); err != nil {
		t.Fatal(err)
	}
	after, err := nextOps.ReadSlotStats(bpf.MapTypeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	if after[pluginSlot].Packets-before[pluginSlot].Packets != 1 {
		t.Fatalf("the adopted SID did not dispatch to slot %d", pluginSlot)
	}
}

// TestHandoverDrainKeepsTheVRFGrantBPF closes F18 over real maps: after a
// decap SID is handed over and its name then released, the draining SID's
// grant alone is what EndtVRFGrantReferences -- the check VrfDelete refuses
// on -- finds for the VRF; once the drain is removed, nothing is found.
func TestHandoverDrainKeepsTheVRFGrantBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF maps")
	}
	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Fatalf("ReadCollection: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	const pluginSlot, vrfIfindex uint32 = 33, 7
	if err := objs.SidEndpointProgs.Update(pluginSlot, objs.TailcallEndpointEnd, ebpf.UpdateAny); err != nil {
		t.Fatalf("register plugin slot %d: %v", pluginSlot, err)
	}
	alloc := inventoryAllocator(t)
	second := secondLocator()
	if err := alloc.Add(&second); err != nil {
		t.Fatal(err)
	}
	ops := bpf.NewMapOperations(objs)
	set := persistentSet(t, newTestStore(t), alloc, ops, ops, func(string) (uint32, error) { return vrfIfindex, nil })
	decl := func(loc string) []LocalSID {
		return []LocalSID{{Name: "decap", Locator: loc, Slot: pluginSlot, DecapVRF: "tenant-a"}}
	}
	before, _, err := set.Apply(ownerA, decl("main"), unlimited)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := set.Apply(ownerA, decl("second"), unlimited); err != nil {
		t.Fatal(err)
	}
	if _, _, err := set.Apply(ownerA, nil, unlimited); err != nil {
		t.Fatal(err)
	}
	aux, found, err := ops.EndtVRFGrantReferences(vrfIfindex)
	if err != nil || !found || aux != before[0].auxIndex {
		t.Fatalf("grant references = %d %v %v, want the draining SID's aux %d", aux, found, err, before[0].auxIndex)
	}
	now := time.Now()
	for _, at := range []time.Time{now, now.Add(drainGrace)} {
		set.now = func() time.Time { return at }
		if _, err := set.drainStep(ownerA, at, func(netip.Addr) bool { return false }); err != nil {
			t.Fatal(err)
		}
	}
	if set.HoldsDraining(ownerA) {
		t.Fatal("drain not removed")
	}
	if _, found, err := ops.EndtVRFGrantReferences(vrfIfindex); err != nil || found {
		t.Fatalf("grant references after the drain went: %v %v", found, err)
	}
}

// TestRestartDoesNotAdoptOntoASharedIndexBPF: pinned maps of a version that
// freed plugin aux under its SIDs can hold an operator's SID on the aux
// index of a decap SID, with the index's tag left or lost. Adopting the
// decap SID there would write its grant for the index, and the operator's
// SID, whose plugin may hand packets to the built-in decapsulation, would
// decapsulate into that VRF too. The redeclaration installs the decap SID on
// a new index, and the shared one gets no grant.
func TestRestartDoesNotAdoptOntoASharedIndexBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root for BPF maps")
	}
	const pluginSlot uint32 = 33
	resolve := func(string) (uint32, error) { return 7, nil }
	want := []LocalSID{{Name: "decap", Locator: "main", Slot: pluginSlot, AuxRaw: []byte{1, 2, 3}, DecapVRF: "tenant-a"}}
	for name, untag := range map[string]bool{"tagged": false, "untagged": true} {
		t.Run(name, func(t *testing.T) {
			objs, err := bpf.ReadCollection(nil, nil)
			if err != nil {
				t.Fatalf("ReadCollection: %v", err)
			}
			t.Cleanup(func() { _ = objs.Close() })
			store := newTestStore(t)
			firstOps := bpf.NewMapOperations(objs)
			out, _, err := persistentSet(t, store, inventoryAllocator(t), firstOps, firstOps, resolve).Apply(ownerA, want, unlimited)
			if err != nil {
				t.Fatalf("first run: %v", err)
			}
			shared := out[0].auxIndex
			if err := firstOps.DeleteEndtVRFGrant(shared); err != nil { // the grant map is not pinned
				t.Fatal(err)
			}
			operator := bpf.LpmKeyV6{Prefixlen: 128, Addr: netip.MustParseAddr("fd00:9::1").As16()}
			if err := objs.SidFunctionMap.Put(&operator, &bpf.SidFunctionEntry{Action: uint8(pluginSlot + 1), AuxIndex: uint16(shared)}); err != nil {
				t.Fatal(err)
			}
			if untag {
				if err := objs.AuxOwnerMap.Put(shared, bpf.BpfAuxOwner{}); err != nil {
					t.Fatal(err)
				}
			}

			nextOps := bpf.NewMapOperations(objs)
			if err := nextOps.RecoverAuxIndices(); err != nil {
				t.Fatalf("recover aux: %v", err)
			}
			got, _, err := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), nextOps, nextOps, resolve).Apply(ownerA, want, unlimited)
			if err != nil {
				t.Fatalf("redeclaration: %v", err)
			}
			if got[0].auxIndex == shared {
				t.Fatalf("the decap SID was adopted on index %d, which another SID refers to", shared)
			}
			var grant bpf.BpfPluginEndtVrf
			if err := objs.PluginEndtVrfMap.Lookup(shared, &grant); !errors.Is(err, ebpf.ErrKeyNotExist) {
				t.Fatalf("the shared index %d has a grant: %+v (%v)", shared, grant, err)
			}
			if err := objs.PluginEndtVrfMap.Lookup(got[0].auxIndex, &grant); err != nil || grant.VrfIfindex != 7 {
				t.Fatalf("grant of the new index %d = %+v, %v", got[0].auxIndex, grant, err)
			}
		})
	}
}
