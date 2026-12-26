package server

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// endASFunction is an End.AS SID at prefix whose return circuit is ifaceIn.
func endASFunction(prefix string, ifaceIn uint32, seg string) *v1.SidFunction {
	in := ifaceIn
	return &v1.SidFunction{
		Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		TriggerPrefix: prefix,
		Oif:           7,
		IfaceIn:       &in,
		InnerType:     v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4,
		SrcAddr:       "fc00:2::1",
		Segments:      []string{seg},
	}
}

func fnFree(mgr *locator.Manager, fn uint32) bool {
	sid, _, err := mgr.AllocateSID("loc1", &fn)
	if err != nil {
		return false
	}
	mgr.ReleaseSID(sid)
	return true
}

// createOneSidFunction claims (locator_ref, locator function) and binds
// (proxy return circuit) before it writes the SID, and gives every claim and
// binding back when a later step fails: a fresh binding is removed, a
// same-SID re-bind is restored. An entry replaced at the same prefix keeps
// the function until it is deleted, and a proxy SID moved off a circuit
// unbinds it (a failed unbind is logged).
func TestCreateOneSidFunctionRollback(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	core, logs := observer.New(zap.WarnLevel)
	s := NewSidFunctionServer(ops, nil, mgr, zap.New(core))
	foreign := bpf.OwnerTag("bgp:v1:asn=1:test")
	occupy := func(prefix string) {
		t.Helper()
		if err := ops.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END)}, nil, foreign); err != nil {
			t.Fatalf("occupy %s: %v", prefix, err)
		}
	}
	bound := func(ifaceIn uint32) *bpf.ServiceIngressEntry {
		t.Helper()
		e, err := ops.GetServiceIngress(ifaceIn, 0)
		if err != nil {
			return nil
		}
		return e
	}
	u32 := func(v uint32) *uint32 { return &v }

	t.Run("neither trigger nor locator", func(t *testing.T) {
		if err := s.createOneSidFunction(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END}); err == nil ||
			err.Error() != "either trigger_prefix or locator_ref must be set" {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("invalid entry releases the locator_ref function", func(t *testing.T) {
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", u32(0xa001))
		sf.Nexthop = "not-an-address"
		if err := s.createOneSidFunction(sf); err == nil {
			t.Fatal("want the entry rejected")
		}
		if !fnFree(mgr, 0xa001) {
			t.Error("function 0xa001 still claimed")
		}
	})

	t.Run("uA CSID taken by a service SID", func(t *testing.T) {
		fn := uint32(0xa002)
		sid, _, err := mgr.AllocateSID("loc1", &fn)
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.ReleaseSID(sid)
		if err := s.createOneSidFunction(uaSidFunction("fd00:aaaa:b002:a002::/64")); err == nil {
			t.Fatal("want the claim refused")
		}
		if e, _ := ops.GetSidFunction("fd00:aaaa:b002:a002::/64"); e != nil {
			t.Error("entry written")
		}
	})

	t.Run("failed write releases the uA claim", func(t *testing.T) {
		const p = "fd00:aaaa:b002:a003::/64"
		occupy(p)
		err := s.createOneSidFunction(uaSidFunction(p))
		if !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			t.Fatalf("err = %v, want the owner mismatch", err)
		}
		if fnFree(mgr, 0xa003) || mgr.Reserved(netip.MustParseAddr("fd00:aaaa:b002:a003::")) {
			t.Error("CSID 0xa003 must be held only by the foreign entry")
		}
	})

	t.Run("refused locator_ref function is released", func(t *testing.T) {
		// Another owner's entry at a free function: the allocation refuses
		// it (R16) before anything is written.
		occupy("fd00:aaaa:b002:a004::/64")
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", u32(0xa004))
		sf.Nexthop = "fe80::1"
		if err := s.createOneSidFunction(sf); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			t.Fatalf("err = %v, want the address refused", err)
		}
		if fnFree(mgr, 0xa004) || mgr.Reserved(netip.MustParseAddr("fd00:aaaa:b002:a004::")) {
			t.Error("function 0xa004 must be held only by the foreign entry")
		}
	})

	t.Run("failed write removes a fresh binding", func(t *testing.T) {
		const p = "fc00:2::101/128"
		occupy(p)
		if err := s.createOneSidFunction(endASFunction(p, 101, "fc00:3::3")); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			t.Fatalf("err = %v, want the owner mismatch", err)
		}
		if bound(101) != nil {
			t.Error("circuit 101 still bound")
		}
	})

	t.Run("failed write restores a same-SID binding", func(t *testing.T) {
		const p = "fc00:2::102/128"
		prev, err := s.buildServiceIngress(endASFunction(p, 102, "fc00:3::9"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ops.CreateServiceIngress(102, 0, prev); err != nil {
			t.Fatal(err)
		}
		occupy(p)
		if err := s.createOneSidFunction(endASFunction(p, 102, "fc00:3::3")); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			t.Fatalf("err = %v, want the owner mismatch", err)
		}
		if got := bound(102); got == nil || got.Encap.Segments != prev.Encap.Segments {
			t.Errorf("circuit 102 = %+v, want the previous binding back", got)
		}
	})

	t.Run("circuit bound to another SID", func(t *testing.T) {
		if err := s.createOneSidFunction(endASFunction("fc00:2::199/128", 103, "fc00:3::3")); err != nil {
			t.Fatal(err)
		}
		err := s.createOneSidFunction(endASFunction("fc00:2::103/128", 103, "fc00:3::3"))
		if err == nil || err.Error() != "iface_in 103 vlan 0 is already bound to another proxy segment" {
			t.Fatalf("err = %v", err)
		}
		if e, _ := ops.GetSidFunction("fc00:2::103/128"); e != nil {
			t.Error("entry written")
		}
	})

	t.Run("circuit bound by a SID that is gone is taken over", func(t *testing.T) {
		// vinberod stopped between the bind and the SID write: the
		// circuit names a SID that does not exist.
		orphan, err := s.buildServiceIngress(endASFunction("fc00:2::198/128", 106, "fc00:3::3"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ops.CreateServiceIngress(106, 0, orphan); err != nil {
			t.Fatal(err)
		}
		if err := s.createOneSidFunction(endASFunction("fc00:2::106/128", 106, "fc00:3::3")); err != nil {
			t.Fatalf("create over an orphan binding: %v", err)
		}
		if got := bound(106); got == nil || got.Sid != netip.MustParseAddr("fc00:2::106").As16() {
			t.Errorf("circuit 106 = %+v, want the new SID", got)
		}
	})

	t.Run("plugin aux index", func(t *testing.T) {
		action := pluginAction()
		owner := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, uint32(action))
		idx, err := ops.AllocPluginAux(owner)
		if err != nil {
			t.Fatal(err)
		}
		ok := &v1.SidFunction{Action: action, TriggerPrefix: "fc00:2::104/128", PluginAuxIndex: idx}
		if err := s.createOneSidFunction(ok); err != nil {
			t.Fatalf("owned index: %v", err)
		}
		if e, _ := ops.GetSidFunction("fc00:2::104/128"); e == nil || uint32(e.AuxIndex) != idx {
			t.Errorf("entry %+v, want aux index %d", e, idx)
		}
		bad := &v1.SidFunction{Action: action, TriggerPrefix: "fc00:2::105/128", PluginAuxIndex: idx + 100}
		if err := s.createOneSidFunction(bad); err == nil {
			t.Error("unowned index accepted")
		}
		if e, _ := ops.GetSidFunction("fc00:2::105/128"); e != nil {
			t.Error("entry written for an unowned index")
		}
	})

	t.Run("moved circuit is unbound, a kept one is not", func(t *testing.T) {
		const p = "fc00:2::106/128"
		if err := s.createOneSidFunction(endASFunction(p, 106, "fc00:3::3")); err != nil {
			t.Fatal(err)
		}
		if err := s.createOneSidFunction(endASFunction(p, 106, "fc00:3::4")); err != nil {
			t.Fatal(err)
		}
		if bound(106) == nil {
			t.Fatal("re-create on the same circuit unbound it")
		}
		if err := s.createOneSidFunction(endASFunction(p, 107, "fc00:3::4")); err != nil {
			t.Fatal(err)
		}
		if bound(106) != nil || bound(107) == nil {
			t.Errorf("after the move: 106 bound = %v, 107 bound = %v", bound(106) != nil, bound(107) != nil)
		}
		if err := s.createOneSidFunction(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: p}); err != nil {
			t.Fatal(err)
		}
		if bound(107) != nil {
			t.Error("a proxy SID turned into End kept its circuit")
		}
		if n := logs.Len(); n != 0 {
			t.Errorf("logs %v, want none", logs.All())
		}
	})

	t.Run("failed unbind of the old circuit is logged", func(t *testing.T) {
		const p = "fc00:2::108/128"
		if err := s.createOneSidFunction(endASFunction(p, 108, "fc00:3::3")); err != nil {
			t.Fatal(err)
		}
		if err := ops.DeleteServiceIngress(108, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.createOneSidFunction(endASFunction(p, 109, "fc00:3::3")); err != nil {
			t.Fatalf("move: %v", err)
		}
		w := logs.FilterMessage("failed to unbind the superseded proxy return circuit").All()
		if len(w) != 1 || w[0].ContextMap()["trigger_prefix"] != p || w[0].ContextMap()["iface_in"] != uint32(108) ||
			w[0].ContextMap()["vlan_in"] != uint32(0) || !strings.Contains(w[0].ContextMap()["error"].(string), "failed to delete service ingress entry") {
			t.Errorf("warnings %v", logs.All())
		}
	})

	t.Run("a replacement at the uA's prefix keeps the CSID until the entry is deleted", func(t *testing.T) {
		const p = "fd00:aaaa:b002:a005::/64"
		if err := s.createOneSidFunction(uaSidFunction(p)); err != nil {
			t.Fatal(err)
		}
		if fnFree(mgr, 0xa005) {
			t.Fatal("uA CSID not claimed")
		}
		// The END at the same /64 holds the address just as the uA did:
		// releasing its function would let the allocator hand the address
		// to a service SID that shadows the entry.
		if err := s.createOneSidFunction(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: p}); err != nil {
			t.Fatal(err)
		}
		if fnFree(mgr, 0xa005) {
			t.Error("the CSID was released while an entry still holds its address")
		}
		if err := s.deleteOneSidFunction(p); err != nil {
			t.Fatal(err)
		}
		if !fnFree(mgr, 0xa005) {
			t.Error("the CSID was not released when the entry was deleted")
		}
	})

	// Last: with the maps closed, the write fails after the claim, which
	// is released again.
	t.Run("a failed write releases the claim", func(t *testing.T) {
		if err := objs.Close(); err != nil {
			t.Fatal(err)
		}
		if err := s.createOneSidFunction(uaSidFunction("fd00:aaaa:b002:a006::/64")); err == nil {
			t.Fatal("the create succeeded with the maps closed")
		}
		if !fnFree(mgr, 0xa006) {
			t.Error("CSID 0xa006 still claimed")
		}
	})
}
