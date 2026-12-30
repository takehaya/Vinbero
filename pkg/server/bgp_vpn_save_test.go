package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// Changing one VPN route must not copy every route's target list.
// Compare allocation counts so RPC overhead is independent of the bound.
func TestSaveOneVPNRouteAllocations(t *testing.T) {
	measure := func(n int) float64 {
		res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
		if err != nil {
			t.Fatal(err)
		}
		s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, nil, nil, nil)
		s.SetStore(res)
		adv := func(items []*v1.BgpVpnRoute) {
			r, err := s.BgpAdvertiseVpn(t.Context(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: items}))
			if err != nil || len(r.Msg.Errors) != 0 {
				t.Fatalf("advertise: %v, %v", r, err)
			}
		}
		routes := make([]*v1.BgpVpnRoute, n)
		for i := range routes {
			routes[i] = &v1.BgpVpnRoute{
				Family: "vpnv4", Rd: "65000:1", Prefix: fmt.Sprintf("10.0.%d.%d/32", i/256, i%256),
				RouteTargets: []string{"65000:1"}, Srv6Sid: "fd00::1", NextHop: "2001:db8::1",
			}
		}
		adv(routes)
		return testing.AllocsPerRun(3, func() {
			routes[0].Color++
			adv(routes[:1])
		})
	}
	small, large := measure(8), measure(512)
	t.Logf("allocations for 8 and 512 routes: %.0f and %.0f", small, large)
	if large > small+64 {
		t.Fatalf("allocations to save one VPN route: %.0f with 8 routes, %.0f with 512", small, large)
	}
}

// A restore can canonicalize keys and leave records that did not reach BGP.
// An independent full save can also supersede the server's last revision.
// In either case the next edit must include all the server's records.
func TestSingleVPNChangeAfterRestoreAndStoreReplacement(t *testing.T) {
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, nil, nil, nil)
	s.SetStore(res)
	items := batchVPNs()[:2]
	adv := func(routes []*v1.BgpVpnRoute) {
		r, err := s.BgpAdvertiseVpn(t.Context(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: routes}))
		if err != nil || len(r.Msg.Errors) != 0 {
			t.Fatalf("advertise: %v, %v", r, err)
		}
	}
	adv(items)
	if err := res.SaveRuntimeBgpRoutes(nil); err != nil {
		t.Fatal(err)
	}
	items[0].Color = 42
	adv(items[:1])
	if got := res.RuntimeBgpRoutes(); got == nil || len(got.VPN) != 2 || got.VPN[0].Color != 42 {
		t.Fatalf("save with stale revision: %+v", got)
	}
	extra := netresource.ManagedBgpUnicastRoute{Prefix: "192.0.2.0/24", NextHop: "192.0.2.1"}
	if err := s.Restore(t.Context(), &netresource.ManagedBgpRoutes{Unicast: []netresource.ManagedBgpUnicastRoute{extra}}); err != nil {
		t.Fatal(err)
	}
	items[1].Color = 7
	adv(items[1:])
	key := &v1.BgpRouteKey{Family: items[0].Family, Rd: items[0].Rd, Prefix: items[0].Prefix}
	r, err := s.BgpWithdraw(t.Context(), connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{key}}))
	if err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("withdraw: %v, %v", r, err)
	}
	got := res.RuntimeBgpRoutes()
	if got == nil || len(got.VPN) != 1 || got.VPN[0].Color != 7 || len(got.Unicast) != 1 || got.Unicast[0] != extra {
		t.Fatalf("lost records after restore and withdrawal: %+v", got)
	}
}

type refuseVPNWithdraw struct {
	*fakeAdvertiser
	blockSave func()
}

func (f *refuseVPNWithdraw) Withdraw(context.Context, bgp.RouteKey) error {
	f.blockSave()
	return errors.New("withdraw refused")
}

// The first save removed the route. If every attempt to put it back on
// disk fails, the next save must still carry the live advertisement.
func TestSingleVPNChangeReinsertWriteBlocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	m, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv := &refuseVPNWithdraw{&fakeAdvertiser{}, func() {
		if m.RuntimeBgpRoutes() != nil {
			t.Fatal("withdraw before removal was saved")
		}
		if err := os.Rename(path, path+".deleted"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}}
	s := NewBgpRouteServer(adv, nil, nil, nil, nil, nil)
	s.SetStore(m)
	items := batchVPNs()[:1]
	a, err := s.BgpAdvertiseVpn(t.Context(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: items}))
	if err != nil || len(a.Msg.Errors) != 0 {
		t.Fatalf("advertise: %v, %v", a, err)
	}
	key := &v1.BgpRouteKey{Family: items[0].Family, Rd: items[0].Rd, Prefix: items[0].Prefix}
	w, err := s.BgpWithdraw(t.Context(), connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{key}}))
	if err != nil || len(w.Msg.Errors) != 1 {
		t.Fatalf("withdraw: %v, %v", w, err)
	}
	if got := m.RuntimeBgpRoutes(); got == nil || len(got.VPN) != 1 {
		t.Fatalf("manager lost live route: %+v", got)
	}
	if err := os.Rename(path, path+".blocked"); err != nil {
		t.Fatal(err)
	}
	if err := m.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.RuntimeBgpRoutes(); got == nil || len(got.VPN) != 1 || got.VPN[0].Prefix != key.Prefix {
		t.Fatalf("next save lost live route: %+v", got)
	}
}
