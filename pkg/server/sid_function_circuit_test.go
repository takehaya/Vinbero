package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// newLiveSidServer builds a SidFunctionServer backed by a real BPF map
// collection. Requires sudo (the CI Unit Test job runs `go test -exec
// "sudo -E"`); loading is skipped with a clear message otherwise.
func newLiveSidServer(t *testing.T) (*SidFunctionServer, *bpf.MapOperations) {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)
	return NewSidFunctionServer(mapOps, nil, nil, nil), mapOps
}

// newLiveSidServerObjs is newLiveSidServer that also returns the maps.
func newLiveSidServerObjs(t *testing.T) (*SidFunctionServer, *bpf.MapOperations, *bpf.BpfObjects) {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)
	return NewSidFunctionServer(mapOps, nil, nil, nil), mapOps, objs
}

// seedAdCacheRow writes an End.AD cache row for the circuit ifindex, as a
// forward packet would.
func seedAdCacheRow(t *testing.T, objs *bpf.BpfObjects, ifindex uint32) {
	t.Helper()
	key := bpf.ServiceIngressKey{Ifindex: ifindex}
	if err := objs.AdCacheMap.Update(&key, &bpf.AdCacheVal{Valid: 1, HdrLen: 48}, 0); err != nil {
		t.Fatalf("seed ad cache: %v", err)
	}
}

func hasAdCacheRow(objs *bpf.BpfObjects, ifindex uint32) bool {
	key := bpf.ServiceIngressKey{Ifindex: ifindex}
	var v bpf.AdCacheVal
	return objs.AdCacheMap.Lookup(&key, &v) == nil
}

func adProxy(prefix string, ifaceIn, oif uint32) *v1.SidFunction {
	in := ifaceIn
	return &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
		TriggerPrefix: prefix,
		Oif:           oif,
		IfaceIn:       &in,
		InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
	}
}

func createSid(t *testing.T, s *SidFunctionServer, sf *v1.SidFunction) {
	t.Helper()
	resp, err := s.SidFunctionCreate(context.Background(),
		connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{sf}}))
	if err != nil {
		t.Fatalf("SidFunctionCreate: %v", err)
	}
	if len(resp.Msg.Errors) != 0 {
		t.Fatalf("SidFunctionCreate errors: %v", resp.Msg.Errors)
	}
}

// TestSidFunctionCircuitLifecycle covers the server-level proxy circuit
// lifecycle: bind on create, orphan cleanup when a re-create moves or
// drops the circuit, and unbind (with ad_cache cleanup) on delete.
func TestSidFunctionCircuitLifecycle(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	const prefix = "fc00:2::10/128"

	t.Run("create binds the circuit", func(t *testing.T) {
		createSid(t, s, adProxy(prefix, 5, 5))
		if _, err := mapOps.GetServiceIngress(5, 0); err != nil {
			t.Fatalf("circuit not bound after create: %v", err)
		}
	})

	t.Run("re-create on a new circuit unbinds the old one", func(t *testing.T) {
		createSid(t, s, adProxy(prefix, 6, 6))
		if _, err := mapOps.GetServiceIngress(6, 0); err != nil {
			t.Fatalf("new circuit not bound: %v", err)
		}
		if _, err := mapOps.GetServiceIngress(5, 0); err == nil {
			t.Fatalf("old circuit was orphaned (still bound after the SID moved)")
		}
	})

	t.Run("re-create as a non-proxy action unbinds the circuit", func(t *testing.T) {
		createSid(t, s, &v1.SidFunction{
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END,
			TriggerPrefix: prefix,
		})
		if _, err := mapOps.GetServiceIngress(6, 0); err == nil {
			t.Fatalf("circuit survived the SID becoming a non-proxy action")
		}
	})

	t.Run("delete unbinds the circuit", func(t *testing.T) {
		createSid(t, s, adProxy(prefix, 7, 7))
		resp, err := s.SidFunctionDelete(context.Background(),
			connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{prefix}}))
		if err != nil {
			t.Fatalf("SidFunctionDelete: %v", err)
		}
		if len(resp.Msg.Errors) != 0 {
			t.Fatalf("delete errors: %v", resp.Msg.Errors)
		}
		// The chained ad_cache delete is covered by pkg/bpf's
		// TestServiceIngressLifecycle; here we assert the server-level
		// unbind on delete.
		if _, err := mapOps.GetServiceIngress(7, 0); err == nil {
			t.Fatalf("circuit survived delete")
		}
	})
}

// TestSidFunctionFlushOwnerScope verifies that an RPC flush does not
// unbind the return circuit of a proxy SID owned by another writer (a
// BGP-owned SID), which the previous all-owner collection did — stealing
// a live SID's circuit and leaking its decapsulated traffic.
func TestSidFunctionFlushOwnerScope(t *testing.T) {
	s, mapOps := newLiveSidServer(t)

	// An RPC-owned proxy SID (will be flushed).
	createSid(t, s, adProxy("fc00:2::20/128", 8, 8))

	// A BGP-owned proxy SID installed directly (survives an RPC flush).
	bgpEntry := &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD)}
	svc := &bpf.SidAuxService{IfaceOut: 9, IfaceIn: 9, InnerType: bpf.SvcInnerIPv4}
	bgpOwner := bpf.OwnerBGPVPN(65000, "65000:100")
	if err := mapOps.CreateSidFunction("fc00:2::21/128", bgpEntry, bpf.NewSidAuxService(svc), bgpOwner); err != nil {
		t.Fatalf("create BGP SID: %v", err)
	}
	if _, err := mapOps.CreateServiceIngress(9, 0, &bpf.ServiceIngressEntry{
		Behavior: bpf.SvcRetAD, InnerTypeMask: bpf.SvcInnerIPv4,
		Sid: netip.MustParseAddr("fc00:2::21").As16(),
	}); err != nil {
		t.Fatalf("bind BGP circuit: %v", err)
	}

	if _, err := s.SidFunctionFlush(context.Background(),
		connect.NewRequest(&v1.SidFunctionFlushRequest{})); err != nil {
		t.Fatalf("SidFunctionFlush: %v", err)
	}

	if _, err := mapOps.GetServiceIngress(8, 0); err == nil {
		t.Fatalf("RPC-owned circuit survived the flush")
	}
	if _, err := mapOps.GetServiceIngress(9, 0); err != nil {
		t.Fatalf("BGP-owned circuit was unbound by an RPC flush: %v", err)
	}
}

// P3 under a concurrent writer: the flush reads a BGP-owned proxy SID's
// circuit, then BGP removes the SID before the flush's delete. The delete
// then finds a held or absent key and succeeds; the flush must neither
// count it nor unbind the circuit it read (BGP may bind it again).
func TestSidFunctionFlushRacingForeignRemoval(t *testing.T) {
	for _, hold := range []time.Duration{0, time.Minute} {
		t.Run(fmt.Sprintf("hold %v", hold), func(t *testing.T) {
			s, mapOps := newLiveSidServer(t)
			if err := mapOps.OpenSidIdentities("", zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mapOps.CloseSidIdentities() })
			mapOps.SetSidHoldTime(hold)

			const prefix = "fc00:2::31/128"
			entry := &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD)}
			svc := &bpf.SidAuxService{IfaceOut: 11, IfaceIn: 11, InnerType: bpf.SvcInnerIPv4}
			bgpOwner := bpf.OwnerBGPVPN(65000, "65000:100")
			if err := mapOps.CreateSidFunctionAs(prefix, entry, bpf.NewSidAuxService(svc), bgpOwner, sidhold.Unknown); err != nil {
				t.Fatalf("create BGP SID: %v", err)
			}
			if _, err := mapOps.CreateServiceIngress(11, 0, &bpf.ServiceIngressEntry{
				Behavior: bpf.SvcRetAD, InnerTypeMask: bpf.SvcInnerIPv4,
				Sid: netip.MustParseAddr("fc00:2::31").As16(),
			}); err != nil {
				t.Fatalf("bind BGP circuit: %v", err)
			}
			s.afterCircuitRead = func(p string) {
				if p == prefix {
					if err := mapOps.DeleteSidFunction(prefix, bgpOwner); err != nil {
						t.Errorf("BGP removal: %v", err)
					}
				}
			}

			flushed, err := s.SidFunctionFlush(context.Background(), connect.NewRequest(&v1.SidFunctionFlushRequest{}))
			if err != nil || flushed.Msg.DeletedCount != 0 {
				t.Fatalf("flush: %v %+v, want 0 deleted", err, flushed)
			}
			if _, err := mapOps.GetServiceIngress(11, 0); err != nil {
				t.Errorf("the BGP circuit was unbound by the flush: %v", err)
			}
		})
	}
}

// P3a, the exact sequence: the delete removes the RPC-owned proxy SID's
// entry, then its owner-row delete fails. The error is returned, and the
// circuit is unbound before it: a retry finds no entry and could not find
// the circuit any more.
func TestSidFunctionDeleteFailedOwnerRowUnbindsCircuit(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	const prefix = "fc00:2::41/128"
	createSid(t, s, adProxy(prefix, 12, 12))
	if _, err := mapOps.GetServiceIngress(12, 0); err != nil {
		t.Fatalf("circuit not bound after create: %v", err)
	}
	mapOps.FailSidOwnerDeleteForTest(errors.New("injected owner-row delete failure"))
	t.Cleanup(func() { mapOps.FailSidOwnerDeleteForTest(nil) })

	resp, err := s.SidFunctionDelete(context.Background(),
		connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{prefix}}))
	if err != nil {
		t.Fatalf("SidFunctionDelete: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Fatalf("delete errors %v, want the owner-row failure", resp.Msg.Errors)
	}
	if e, err := mapOps.GetSidFunction(prefix); err == nil {
		t.Fatalf("SID still installed: %+v", e)
	}
	if _, err := mapOps.GetServiceIngress(12, 0); err == nil {
		t.Errorf("the removed SID's circuit is still bound")
	}
}

// Re-creating an End.AD SID on its circuit with another inner type drops
// the End.AD cache row, also one a forward packet learned through the old
// entry between the circuit bind and the SID write. An identical re-apply
// keeps the row: End.AD drops return packets until it is learned again.
func TestSidFunctionRebindDropsAdCacheLearnedDuringCreate(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)
	s := NewSidFunctionServer(mapOps, nil, nil, nil)
	const prefix = "fc00:2::50/128"
	key := bpf.ServiceIngressKey{Ifindex: 13, VlanId: 0}
	seed := func() {
		t.Helper()
		if err := objs.AdCacheMap.Update(&key, &bpf.AdCacheVal{Valid: 1, HdrLen: 48}, 0); err != nil {
			t.Fatalf("seed ad cache: %v", err)
		}
	}
	cached := func() bool {
		var v bpf.AdCacheVal
		return objs.AdCacheMap.Lookup(&key, &v) == nil
	}
	createSid(t, s, adProxy(prefix, 13, 13))
	seed()

	createSid(t, s, adProxy(prefix, 13, 13))
	if !cached() {
		t.Error("an identical re-apply dropped the End.AD cache row")
	}

	s.afterCircuitBind = func(p string) error {
		if p == prefix {
			seed() // a forward packet through the old IPv4 entry
		}
		return nil
	}
	v6 := adProxy(prefix, 13, 13)
	v6.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6
	createSid(t, s, v6)
	if cached() {
		t.Error("the End.AD cache row learned through the old entry survived the re-create")
	}
}

// A re-create of a live End.AD SID with another inner type that fails after
// the circuit bind puts the old binding back and keeps the End.AD cache row
// the live entry learned: End.AD drops return packets while it is missing.
func TestSidFunctionFailedRebindKeepsAdCache(t *testing.T) {
	s, mapOps, objs := newLiveSidServerObjs(t)
	const prefix = "fc00:2::51/128"
	const ifindex = 14
	createSid(t, s, adProxy(prefix, ifindex, ifindex))
	seedAdCacheRow(t, objs, ifindex)
	before, err := mapOps.GetServiceIngress(ifindex, 0)
	if err != nil {
		t.Fatal(err)
	}

	s.afterCircuitBind = func(string) error { return errors.New("the SID write fails") }
	v6 := adProxy(prefix, ifindex, ifindex)
	v6.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6
	if err := s.createOneSidFunction(v6); err == nil {
		t.Fatal("the create succeeded")
	}
	if after, err := mapOps.GetServiceIngress(ifindex, 0); err != nil || *after != *before {
		t.Fatalf("binding after the failed create = %+v (%v), want %+v", after, err, before)
	}
	if !hasAdCacheRow(objs, ifindex) {
		t.Error("the failed re-create dropped the End.AD cache row of the live SID")
	}
}

// A create that stopped between the circuit bind and the SID write left the
// new binding (inner IPv6) with the old IPv4 entry live, which learned the
// cache row again. Applying the create again finds the binding unchanged,
// but replaces the IPv4 entry, so it drops the row.
func TestSidFunctionRecreateAfterStopDropsAdCacheOfReplacedEntry(t *testing.T) {
	s, mapOps, objs := newLiveSidServerObjs(t)
	const prefix = "fc00:2::52/128"
	const ifindex = 15
	createSid(t, s, adProxy(prefix, ifindex, ifindex))
	v6 := adProxy(prefix, ifindex, ifindex)
	v6.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6
	ingress, err := s.buildServiceIngress(v6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mapOps.CreateServiceIngress(ifindex, 0, ingress); err != nil {
		t.Fatalf("bind: %v", err)
	}
	seedAdCacheRow(t, objs, ifindex) // learned by the IPv4 entry

	createSid(t, s, v6)
	if hasAdCacheRow(objs, ifindex) {
		t.Error("the End.AD cache row the replaced IPv4 entry learned survived the re-create")
	}
}

// A re-create that turns a live End.AD SID into End.AS on its circuit drops
// the End.AD cache row the End.AD entry learned.
func TestSidFunctionActionChangeDropsAdCache(t *testing.T) {
	s, _, objs := newLiveSidServerObjs(t)
	const prefix = "fc00:2::53/128"
	const ifindex = 16
	createSid(t, s, adProxy(prefix, ifindex, ifindex))
	seedAdCacheRow(t, objs, ifindex)
	as := adProxy(prefix, ifindex, ifindex)
	as.Action = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS
	as.Segments = []string{"fc00:9::1"}
	as.SrcAddr = "fc00:9::2"
	createSid(t, s, as)
	if hasAdCacheRow(objs, ifindex) {
		t.Error("the End.AD cache row survived the change to End.AS")
	}
}

func TestSidFunctionCreateExcludesDeviceDeletion(t *testing.T) {
	s, _ := newLiveSidServer(t)
	s.vrfMu = &sync.Mutex{}
	checked := false
	s.afterCircuitBind = func(string) error {
		checked = true
		if s.vrfMu.TryLock() {
			s.vrfMu.Unlock()
			t.Error("device deletion could start between ifindex lookup and SID installation")
		}
		return nil
	}
	createSid(t, s, &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		TriggerPrefix: "fc00:1::1/128", VrfName: "lo",
	})
	if !checked {
		t.Fatal("did not reach SID installation")
	}
}
