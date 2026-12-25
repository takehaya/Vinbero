package bpf

import (
	"net/netip"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// proxyIngress returns the binding of the proxy SID sid.
func proxyIngress(sid string, behavior, mask uint8) *ServiceIngressEntry {
	return &ServiceIngressEntry{
		Behavior: behavior, InnerTypeMask: mask,
		Sid: netip.MustParseAddr(sid).As16(),
	}
}

// seedAdCache writes an End.AD cache row for the circuit ifindex/vlan.
func seedAdCache(t *testing.T, h *xdpTestHelper, ifindex uint32, vlan uint16) {
	t.Helper()
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlan}
	if err := h.objs.AdCacheMap.Update(&key, &AdCacheVal{Valid: 1, HdrLen: 48}, 0); err != nil {
		t.Fatalf("seed ad cache: %v", err)
	}
}

func hasAdCache(h *xdpTestHelper, ifindex uint32, vlan uint16) bool {
	key := ServiceIngressKey{Ifindex: ifindex, VlanId: vlan}
	var v AdCacheVal
	return h.objs.AdCacheMap.Lookup(&key, &v) == nil
}

// A binding whose SID is not a proxy on the circuit any more (vinberod
// stopped between the bind and the SID write, or a failed unbind) is taken
// over by the next proxy SID that binds the circuit. A binding whose SID
// is a live proxy on that circuit still refuses.
func TestServiceIngressTakesOverBindingWithoutOwner(t *testing.T) {
	h := newXDPTestHelper(t)
	const vlan = 0
	sidFunc := func(t *testing.T, prefix string, action vinberov1.Srv6LocalAction, ifaceIn uint32) {
		t.Helper()
		entry := &SidFunctionEntry{Action: uint8(action)}
		svc := &SidAuxService{IfaceOut: ifaceIn, IfaceIn: ifaceIn, InnerType: SvcInnerIPv4}
		if err := h.mapOps.CreateSidFunction(prefix, entry, NewSidAuxService(svc), OwnerRPC); err != nil {
			t.Fatalf("create %s: %v", prefix, err)
		}
		t.Cleanup(func() { _ = h.mapOps.DeleteSidFunction(prefix, OwnerRPC) })
	}
	bind := func(ifindex uint32, sid string) (*ServiceIngressEntry, error) {
		return h.mapOps.CreateServiceIngress(ifindex, vlan, proxyIngress(sid, SvcRetAD, SvcInnerIPv4))
	}
	cases := []struct {
		name  string
		setup func(t *testing.T, ifindex uint32)
		taken bool
	}{
		{"no SID", func(*testing.T, uint32) {}, true},
		{"SID is no proxy", func(t *testing.T, _ uint32) {
			sidFunc(t, "fc00:51::a/128", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, 0)
		}, true},
		{"proxy on another circuit", func(t *testing.T, ifindex uint32) {
			sidFunc(t, "fc00:51::a/128", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD, ifindex+1)
		}, true},
		{"proxy on this circuit", func(t *testing.T, ifindex uint32) {
			sidFunc(t, "fc00:51::a/128", vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD, ifindex)
		}, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ifindex := uint32(510 + 10*i)
			t.Cleanup(func() { _ = h.mapOps.DeleteServiceIngress(ifindex, vlan) })
			if _, err := bind(ifindex, "fc00:51::a"); err != nil {
				t.Fatalf("bind A: %v", err)
			}
			seedAdCache(t, h, ifindex, vlan)
			tc.setup(t, ifindex)

			prev, err := bind(ifindex, "fc00:51::b")
			got, gerr := h.mapOps.GetServiceIngress(ifindex, vlan)
			if gerr != nil {
				t.Fatalf("get: %v", gerr)
			}
			if !tc.taken {
				if err == nil {
					t.Fatal("bind B over a live proxy SID succeeded")
				}
				if got.Sid != netip.MustParseAddr("fc00:51::a").As16() || !hasAdCache(h, ifindex, vlan) {
					t.Errorf("refused bind changed the circuit: %+v, cache %v", got, hasAdCache(h, ifindex, vlan))
				}
				return
			}
			if err != nil {
				t.Fatalf("bind B: %v", err)
			}
			if got.Sid != netip.MustParseAddr("fc00:51::b").As16() {
				t.Errorf("circuit bound to %x, want B", got.Sid)
			}
			if prev == nil || prev.Sid != netip.MustParseAddr("fc00:51::a").As16() {
				t.Errorf("prev = %+v, want A's binding for the rollback", prev)
			}
			if hasAdCache(h, ifindex, vlan) {
				t.Error("End.AD cache row of A survived the takeover")
			}
		})
	}
}

// A same-SID re-bind that changes the behavior or the inner type drops the
// End.AD cache row: its outer header was learned for the old binding (an
// IPv4 next header on an IPv6 circuit). An identical re-apply keeps it,
// because End.AD drops return packets until the row is learned again.
func TestServiceIngressRebindDropsStaleAdCache(t *testing.T) {
	h := newXDPTestHelper(t)
	const sid = "fc00:52::a"
	cases := []struct {
		name     string
		behavior uint8
		mask     uint8
		kept     bool
	}{
		{"identical", SvcRetAD, SvcInnerIPv4, true},
		{"inner type", SvcRetAD, SvcInnerIPv6, false},
		{"behavior", SvcRetAM, SvcInnerIPv4, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ifindex := uint32(560 + i)
			t.Cleanup(func() { _ = h.mapOps.DeleteServiceIngress(ifindex, 0) })
			if _, err := h.mapOps.CreateServiceIngress(ifindex, 0, proxyIngress(sid, SvcRetAD, SvcInnerIPv4)); err != nil {
				t.Fatalf("bind: %v", err)
			}
			seedAdCache(t, h, ifindex, 0)
			if _, err := h.mapOps.CreateServiceIngress(ifindex, 0, proxyIngress(sid, tc.behavior, tc.mask)); err != nil {
				t.Fatalf("re-bind: %v", err)
			}
			if got := hasAdCache(h, ifindex, 0); got != tc.kept {
				t.Errorf("End.AD cache row kept = %v, want %v", got, tc.kept)
			}
		})
	}
}
