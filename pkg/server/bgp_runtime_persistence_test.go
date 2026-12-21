package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type failingSrPolicyStore struct {
	err error
}

func (f failingSrPolicyStore) SaveRuntimeSrPolicies([]netresource.ManagedSrPolicy) error {
	return f.err
}

type failingMupStore struct {
	err error
}

func (f failingMupStore) SaveRuntimeMupRoutes([]netresource.ManagedMupRoute) error {
	return f.err
}

type failingBgpRouteStore struct {
	err error
}

func (f failingBgpRouteStore) SaveRuntimeBgpRoutes(*netresource.ManagedBgpRoutes) error {
	return f.err
}

func TestSrPolicyServer_PersistRestoreAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &fakeSRPolicyCtrl{}
	adv := &fakeSRPolicyAdv{}
	s := NewSrPolicyServer(ctrl, adv, "2001:db8:ff::1", 0)
	s.SetStore(res)

	resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{
			Color: 100, Endpoint: "fd00:2::1", Preference: 200,
			Segments: []string{"fd00:10::1"}, Advertise: true,
		}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("SrPolicyCreate: err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if len(res.RuntimeSrPolicies()) != 1 || !res.RuntimeSrPolicies()[0].Advertise {
		t.Fatalf("persisted policies = %+v, want 1 advertised", res.RuntimeSrPolicies())
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	ctrl2 := &fakeSRPolicyCtrl{}
	adv2 := &fakeSRPolicyAdv{}
	s2 := NewSrPolicyServer(ctrl2, adv2, "2001:db8:ff::1", 0)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeSrPolicies()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(ctrl2.applied) != 1 || ctrl2.applied[0].withdraw || len(adv2.pushed) != 1 {
		t.Fatalf("policy not restored: applied=%+v pushed=%d", ctrl2.applied, len(adv2.pushed))
	}

	ctrl3 := &fakeSRPolicyCtrl{}
	adv3 := &fakeSRPolicyAdv{}
	s3 := NewSrPolicyServer(ctrl3, adv3, "2001:db8:ff::1", 0)
	s3.SetStore(failingSrPolicyStore{err: errors.New("disk full")})
	resp3, err := s3.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{Color: 101, Endpoint: "fd00:2::1", Segments: []string{"fd00:10::1"}, Advertise: true}},
	}))
	if err != nil || len(resp3.Msg.Errors) != 1 {
		t.Fatalf("expected per-item error on save failure, got err=%v opErrs=%v", err, resp3.Msg.Errors)
	}
	if len(ctrl3.applied) != 2 || !ctrl3.applied[1].withdraw {
		t.Fatalf("failed save did not roll back local SR Policy: applied=%+v", ctrl3.applied)
	}
	if len(adv3.withdrawn) != 1 {
		t.Fatalf("failed save did not withdraw BGP SR Policy, withdrawn=%d", len(adv3.withdrawn))
	}
}

func TestMupServer_PersistRestoreAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	adv := &fakeMUPController{}
	s := NewMupServer(adv, "2001:db8:ff::1", 0, nil, nil)
	s.SetStore(res)

	resp, err := s.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
		Routes: []*v1.BgpMupRoute{{
			RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.10", Srv6Sid: "fd00:1:1:10::",
		}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupCreate: err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if len(res.RuntimeMupRoutes()) != 1 {
		t.Fatalf("persisted MUP routes = %+v, want 1", res.RuntimeMupRoutes())
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv2 := &fakeMUPController{}
	s2 := NewMupServer(adv2, "2001:db8:ff::1", 0, nil, nil)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeMupRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	listResp, err := s2.MupList(context.Background(), connect.NewRequest(&v1.MupListRequest{}))
	if err != nil || len(listResp.Msg.Routes) != 1 || len(adv2.pushedDSD) != 1 {
		t.Fatalf("restored MupList=%d pushed=%d err=%v", len(listResp.Msg.Routes), len(adv2.pushedDSD), err)
	}

	adv3 := &fakeMUPController{}
	s3 := NewMupServer(adv3, "2001:db8:ff::1", 0, nil, nil)
	s3.SetStore(failingMupStore{err: errors.New("disk full")})
	resp3, err := s3.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.11", Srv6Sid: "fd00:1:1:11::"}},
	}))
	if err != nil || len(resp3.Msg.Errors) != 1 {
		t.Fatalf("expected save failure opErr, got err=%v opErrs=%v", err, resp3.Msg.Errors)
	}
	if len(s3.routes) != 0 || len(adv3.wdDSD) != 1 {
		t.Fatalf("failed save not rolled back: routes=%d withdrawn=%d", len(s3.routes), len(adv3.wdDSD))
	}
}

func TestBgpRouteServer_PersistRestoreWithdrawAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	fa := &fakeAdvertiser{}
	fp := &fakeSRPolicyAdv{}
	fe := &fakeEvpnAdv{}
	fm := &fakeMUPController{}
	s := NewBgpRouteServer(fa, fp, fe, fm, nil, nil)
	s.SetStore(res)

	if r, err := s.BgpAdvertiseVpn(context.Background(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:1", RouteTargets: []string{"65000:1"}, Srv6Sid: "fd00:1:1:10::", NextHop: "2001:db8::1"}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseVpn: %v %v", err, r.Msg.Errors)
	}
	if r, err := s.BgpAdvertiseUnicast(context.Background(), connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{
		Routes: []*v1.BgpUnicastRoute{{Prefix: "2001:db8:1::/48", NextHop: "2001:db8::1"}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseUnicast: %v %v", err, r.Msg.Errors)
	}
	if r, err := s.BgpAdvertiseEvpnMac(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{
		Macs: []*v1.BgpEvpnMac{{Rd: "65000:10", RouteTargets: []string{"65000:10"}, Mac: "AA:BB:CC:DD:EE:FF", Sid: "fd00:1:1:20::", NextHop: "2001:db8::1"}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseEvpnMac: %v %v", err, r.Msg.Errors)
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fa2 := &fakeAdvertiser{}
	fe2 := &fakeEvpnAdv{}
	s2 := NewBgpRouteServer(fa2, &fakeSRPolicyAdv{}, fe2, &fakeMUPController{}, nil, nil)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeBgpRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(fa2.vpn) != 1 || len(fa2.unicast) != 1 || len(fe2.pushed) != 1 {
		t.Fatalf("restored counts vpn=%d unicast=%d evpnMac=%d, want 1/1/1", len(fa2.vpn), len(fa2.unicast), len(fe2.pushed))
	}

	if r, err := s2.BgpWithdraw(context.Background(), connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{
			{Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:1"},
			{Family: "ipv6_unicast", Prefix: "2001:db8:1::/48"},
		},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdraw: %v %v", err, r.Msg.Errors)
	}
	if r, err := s2.BgpWithdrawEvpnMac(context.Background(), connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{
		Keys: []*v1.BgpEvpnMacKey{{Rd: "65000:10", Mac: "aa:bb:cc:dd:ee:ff"}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdrawEvpnMac: %v %v", err, r.Msg.Errors)
	}
	if got := res2.RuntimeBgpRoutes(); got != nil {
		t.Fatalf("RuntimeBgpRoutes after withdrawing all = %+v, want nil", got)
	}

	fa3 := &fakeAdvertiser{}
	s3 := NewBgpRouteServer(fa3, nil, nil, nil, nil, nil)
	s3.SetStore(failingBgpRouteStore{err: errors.New("disk full")})
	resp3, err := s3.BgpAdvertiseVpn(context.Background(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{Family: "vpnv4", Prefix: "10.9.0.0/24", Rd: "65000:9", RouteTargets: []string{"65000:9"}, Srv6Sid: "fd00:1:1:99::", NextHop: "2001:db8::1"}},
	}))
	if err != nil || len(resp3.Msg.Errors) != 1 || len(resp3.Msg.Advertised) != 0 {
		t.Fatalf("expected save failure rollback: err=%v adv=%d errs=%v", err, len(resp3.Msg.Advertised), resp3.Msg.Errors)
	}
	if len(fa3.withdrawn) != 1 {
		t.Fatalf("failed save did not withdraw VPN route: withdrawn=%d", len(fa3.withdrawn))
	}
}

func TestMupServer_CanonicalDeleteAndRestoreCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	adv := &fakeMUPController{}
	s := NewMupServer(adv, "2001:db8:ff::1", 0, nil, nil)
	s.SetStore(res)

	resp, err := s.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
		Routes: []*v1.BgpMupRoute{
			{RouteType: "dsd", Rd: "65000:1", Address: "2001:db8::0001", Srv6Sid: "fd00:1:1:10::"},
			{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::0002", Teid: 0x12345678, TeidLen: 16, Srv6Sid: "fd00:1:1:11::"},
		},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupCreate: err=%v opErrs=%v", err, resp.Msg.Errors)
	}

	delResp, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{
		Routes: []*v1.BgpMupRoute{
			{RouteType: "dsd", Rd: "65000:1", Address: "2001:db8::1"},
			{RouteType: "t2st", Rd: "65000:1", Endpoint: "2001:db8::2", Teid: 0x12345678, TeidLen: 16},
		},
	}))
	if err != nil || len(delResp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete: err=%v opErrs=%v", err, delResp.Msg.Errors)
	}
	if len(res.RuntimeMupRoutes()) != 0 {
		t.Fatalf("canonical MupDelete left persisted routes: %+v", res.RuntimeMupRoutes())
	}

	capped := NewMupServer(&fakeMUPController{}, "2001:db8:ff::1", 1, nil, nil)
	rerr := capped.Restore(context.Background(), []netresource.ManagedMupRoute{
		{RouteType: "dsd", RD: "65000:1", Address: "2001:db8::1", SRv6SID: "fd00:1:1:10::"},
		{RouteType: "dsd", RD: "65000:1", Address: "2001:db8::2", SRv6SID: "fd00:1:1:11::"},
	})
	if rerr == nil || !strings.Contains(rerr.Error(), "mup_max_routes=1") {
		t.Fatalf("expected maxRoutes error, got %v", rerr)
	}
	if len(capped.routes) != 1 {
		t.Fatalf("capped restore installed %d routes, want 1", len(capped.routes))
	}
}

func TestRestorePartialErrorsPreserveStateAndWrapErrors(t *testing.T) {
	ctrl := &fakeSRPolicyCtrl{}
	adv := &fakeSRPolicyAdv{}
	s := NewSrPolicyServer(ctrl, adv, "", 0)
	err := s.Restore(context.Background(), []netresource.ManagedSrPolicy{{
		Color: 100, Endpoint: "fd00:2::1", Segments: []string{"fd00:10::1"}, Advertise: true,
	}})
	if err == nil {
		t.Fatalf("expected advertise error with empty nextHop")
	}
	if len(ctrl.applied) != 1 || ctrl.applied[0].withdraw {
		t.Fatalf("local SR Policy should remain installed on advertise failure: %+v", ctrl.applied)
	}
	if len(s.saved) != 1 {
		t.Fatalf("s.saved should keep restored local policy, got %d", len(s.saved))
	}
	for _, rec := range s.saved {
		if !rec.Advertise {
			t.Errorf("Restore advertise error must not clear saved Advertise=true")
		}
	}

	pushErr := errors.New("gobgp push failed")
	fe := &fakeEvpnAdv{err: pushErr}
	bs := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	rerr := bs.Restore(context.Background(), &netresource.ManagedBgpRoutes{
		EvpnMac: []netresource.ManagedBgpEvpnMac{{
			RD: "65000:10", MAC: "aa:bb:cc:dd:ee:ff", SID: "fd00:1:1:20::", NextHop: "2001:db8::1",
		}},
	})
	if !errors.Is(rerr, pushErr) {
		t.Fatalf("Restore EVPN MAC push error = %v, want wrapped %v", rerr, pushErr)
	}
}

type canonicalFakeAdvertiser struct {
	*fakeAdvertiser
}

func (c canonicalFakeAdvertiser) CanonicalRD(rd string) (string, error) {
	if rd == "065000:0001" {
		return "65000:1", nil
	}
	return rd, nil
}

type statefulSRPolicyCtrl struct {
	local map[srPolicyLocalKey]bgp.SRPolicy
}

func newStatefulSRPolicyCtrl() *statefulSRPolicyCtrl {
	return &statefulSRPolicyCtrl{local: make(map[srPolicyLocalKey]bgp.SRPolicy)}
}

func (f *statefulSRPolicyCtrl) ApplyLocalSRPolicy(p bgp.SRPolicy, withdraw bool) {
	k := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
	if withdraw {
		delete(f.local, k)
		return
	}
	f.local[k] = p
}

func (f *statefulSRPolicyCtrl) ApplyLocalSRPolicyCapped(p bgp.SRPolicy, max uint32) error {
	k := srPolicyLocalKey{color: p.Color, endpoint: p.Endpoint}
	if _, exists := f.local[k]; !exists && max > 0 && uint32(len(f.local)) >= max {
		return errors.New("limit reached")
	}
	f.local[k] = p
	return nil
}

func (f *statefulSRPolicyCtrl) ListSRPolicies() []apply.SRPolicySnapshot { return nil }

func (f *statefulSRPolicyCtrl) HasLocalSRPolicy(color uint32, endpoint netip.Addr) bool {
	_, ok := f.local[srPolicyLocalKey{color: color, endpoint: endpoint}]
	return ok
}

func TestUnrestoredRecordsSurviveUnrelatedWritesAndCanonicalRDWithdraw(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}

	// SrPolicy: cap=1 genuinely rejects 2nd policy into sp.unrestored; unrelated update preserves both.
	ctrl := newStatefulSRPolicyCtrl()
	adv := &fakeSRPolicyAdv{}
	sp := NewSrPolicyServer(ctrl, adv, "2001:db8:ff::1", 1)
	sp.SetStore(res)
	rerr := sp.Restore(context.Background(), []netresource.ManagedSrPolicy{
		{Color: 100, Endpoint: "fd00:2::1", Segments: []string{"fd00:10::1"}},
		{Color: 200, Endpoint: "fd00:2::2", Segments: []string{"fd00:10::2"}},
	})
	if rerr == nil || len(sp.unrestored) != 1 || len(ctrl.local) != 1 {
		t.Fatalf("expected cap=1 to leave 1 unrestored: err=%v unrestored=%d local=%d", rerr, len(sp.unrestored), len(ctrl.local))
	}
	if resp, err := sp.SrPolicyUpdate(context.Background(), connect.NewRequest(&v1.SrPolicyUpdateRequest{
		Policies: []*v1.SrPolicyDef{{Color: 100, Endpoint: "fd00:2::1", Segments: []string{"fd00:10::9"}}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("SrPolicyUpdate: %v %v", err, resp.Msg.Errors)
	}
	if got := res.RuntimeSrPolicies(); len(got) != 2 {
		t.Fatalf("unrestored SR policy was wiped on unrelated write: got %+v", got)
	}

	// Deleting an unrestored policy succeeds and removes it from state.json.
	if resp, err := sp.SrPolicyDelete(context.Background(), connect.NewRequest(&v1.SrPolicyDeleteRequest{
		Keys: []*v1.SrPolicyKey{{Color: 200, Endpoint: "fd00:2::2"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("delete unrestored SR policy: err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if got := res.RuntimeSrPolicies(); len(got) != 1 || got[0].Color != 100 {
		t.Fatalf("state.json after deleting unrestored policy = %+v, want only color=100", got)
	}

	// SrPolicyDelete failing WithdrawPolicy must keep local policy & state.json record intact.
	withdrawErr := errors.New("gobgp withdraw failed")
	adv.err = withdrawErr
	respDel, err := sp.SrPolicyDelete(context.Background(), connect.NewRequest(&v1.SrPolicyDeleteRequest{
		Keys: []*v1.SrPolicyKey{{Color: 100, Endpoint: "fd00:2::1"}},
	}))
	if err != nil || len(respDel.Msg.Errors) != 1 || !strings.Contains(respDel.Msg.Errors[0].Reason, withdrawErr.Error()) {
		t.Fatalf("expected withdraw failure error, got err=%v opErrs=%v", err, respDel.Msg.Errors)
	}
	if !ctrl.HasLocalSRPolicy(100, netip.MustParseAddr("fd00:2::1")) || len(res.RuntimeSrPolicies()) != 1 {
		t.Fatalf("local SR Policy or record lost on WithdrawPolicy error: inCtrl=%v saved=%d",
			ctrl.HasLocalSRPolicy(100, netip.MustParseAddr("fd00:2::1")), len(res.RuntimeSrPolicies()))
	}

	// BgpRouteServer: canonical RD withdraw + mismatched unicast family guard + cross-service conflict.
	fa := canonicalFakeAdvertiser{fakeAdvertiser: &fakeAdvertiser{}}
	fm := &fakeMUPController{}
	bs := NewBgpRouteServer(fa, nil, nil, fm, nil, nil)
	bs.SetStore(res)
	ms := NewMupServer(fm, "2001:db8:ff::1", 0, nil, nil)
	ms.SetStore(res)
	ms.SetConflictCheck(bs.HasMupRoute)
	bs.SetMupConflictCheck(ms.HasRoute)

	if resp, err := bs.BgpAdvertiseVpn(context.Background(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{Family: "vpnv4", Prefix: "10.0.0.5/24", Rd: "065000:0001", RouteTargets: []string{"65000:1"}, Srv6Sid: "fd00:1:1:10::", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseVpn: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpWithdraw(context.Background(), connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{{Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpWithdraw: %v %v", err, resp.Msg.Errors)
	}
	if got := res.RuntimeBgpRoutes(); got != nil {
		t.Fatalf("canonical RD withdraw left persisted record: %+v", got)
	}

	// Mismatched unicast family withdraw must fail and leave saved IPv6 route untouched.
	if resp, err := bs.BgpAdvertiseUnicast(context.Background(), connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{
		Routes: []*v1.BgpUnicastRoute{{Prefix: "2001:db8:5::/48", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseUnicast: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpWithdraw(context.Background(), connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{{Family: "ipv4_unicast", Prefix: "2001:db8:5::/48"}},
	})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected family mismatch error, got err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if got := res.RuntimeBgpRoutes(); got == nil || len(got.Unicast) != 1 {
		t.Fatalf("mismatched family withdraw deleted saved IPv6 unicast route: %+v", got)
	}

	// Cross-service MUP conflict rejected before touching GoBGP.
	if resp, err := ms.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.50", Srv6Sid: "fd00:1:1:50::"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupCreate: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpAdvertiseMup(context.Background(), connect.NewRequest(&v1.BgpAdvertiseMupRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.50", Srv6Sid: "fd00:1:1:51::", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected cross-service MUP conflict error, got err=%v opErrs=%v", err, resp.Msg.Errors)
	}
}

type canonicalFakeMUPController struct {
	*fakeMUPController
}

func (canonicalFakeMUPController) CanonicalRD(rd string) (string, error) {
	if rd == "065000:0001" {
		return "65000:1", nil
	}
	return rd, nil
}

type withdrawErrSRPolicyAdv struct {
	*fakeSRPolicyAdv
	withdrawErr error
}

func (a *withdrawErrSRPolicyAdv) WithdrawPolicy(ctx context.Context, key bgp.SRPolicyKey) error {
	if a.withdrawErr != nil {
		return a.withdrawErr
	}
	return a.fakeSRPolicyAdv.WithdrawPolicy(ctx, key)
}

func TestCrossServiceAtomicSerializationAndRollbackAndNonCanonicalRDExportRT(t *testing.T) {
	// 1. Concurrent MupCreate vs BgpAdvertiseMup with shared routeMu: exactly one wins.
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	vrfMgr := vrfbgp.NewManager()
	if err := vrfMgr.Bind(vrfbgp.Binding{
		VRFName: "vrf100",
		RD:      "065000:0001",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
		},
	}); err != nil {
		t.Fatalf("vrfMgr.Bind: %v", err)
	}
	mupCtrl := canonicalFakeMUPController{fakeMUPController: &fakeMUPController{}}
	routeMu := &sync.Mutex{}
	ms := NewMupServer(mupCtrl, "2001:db8::1", 0, vrfMgr, nil)
	bs := NewBgpRouteServer(nil, nil, nil, mupCtrl, vrfMgr, nil)
	ms.SetStore(res)
	bs.SetStore(res)
	ms.SetOpMutex(routeMu)
	bs.SetOpMutex(routeMu)
	ms.SetConflictCheck(bs.HasMupRoute)
	bs.SetMupConflictCheck(ms.HasRoute)

	var wg sync.WaitGroup
	var mupOK, bgpOK bool
	wg.Add(2)
	go func() {
		defer wg.Done()
		resp, err := ms.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
			Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "065000:0001", Address: "192.0.2.77", Srv6Sid: "fd00:1:1:77::"}},
		}))
		mupOK = err == nil && len(resp.Msg.Errors) == 0
	}()
	go func() {
		defer wg.Done()
		resp, err := bs.BgpAdvertiseMup(context.Background(), connect.NewRequest(&v1.BgpAdvertiseMupRequest{
			Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "065000:0001", Address: "192.0.2.77", Srv6Sid: "fd00:1:1:77::", NextHop: "2001:db8::1"}},
		}))
		bgpOK = err == nil && len(resp.Msg.Errors) == 0
	}()
	wg.Wait()
	if mupOK == bgpOK {
		t.Fatalf("expected exactly one service to win concurrent MUP race: mupOK=%v bgpOK=%v", mupOK, bgpOK)
	}

	// 2. Non-canonical RD ("065000:0001") still resolves export RTs from vrfbgp binding.
	if len(mupCtrl.pushedDSD) != 1 || len(mupCtrl.pushedDSD[0].RTs) != 1 || mupCtrl.pushedDSD[0].RTs[0] != "65000:100" {
		t.Fatalf("non-canonical RD lost binding export RTs: pushed=%+v", mupCtrl.pushedDSD)
	}

	// 3. SrPolicyCreate rollback withdraw failure is joined with original save error.
	ctrl := newStatefulSRPolicyCtrl()
	adv := &withdrawErrSRPolicyAdv{fakeSRPolicyAdv: &fakeSRPolicyAdv{}, withdrawErr: errors.New("gobgp withdraw down")}
	sp := NewSrPolicyServer(ctrl, adv, "2001:db8::1", 0)
	sp.SetStore(failingSrPolicyStore{err: errors.New("disk full")})
	resp, err := sp.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{Color: 100, Endpoint: "2001:db8::10", Segments: []string{"fc00:1::1"}, Advertise: true}},
	}))
	if err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected 1 op error, got err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	reason := resp.Msg.Errors[0].Reason
	if !strings.Contains(reason, "disk full") || !strings.Contains(reason, "gobgp withdraw down") {
		t.Fatalf("expected joined save + rollback error, got %q", reason)
	}
}

func TestCrossServiceWithdrawGuardsAndEVPNNextHopRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	ctrl := newStatefulSRPolicyCtrl()
	srAdv := &fakeSRPolicyAdv{}
	mupCtrl := &fakeMUPController{}
	evpnCtrl := &fakeEvpnAdv{}
	routeMu := &sync.Mutex{}

	sp := NewSrPolicyServer(ctrl, srAdv, "2001:db8::1", 0)
	ms := NewMupServer(mupCtrl, "2001:db8::1", 0, nil, nil)
	bs := NewBgpRouteServer(nil, srAdv, evpnCtrl, mupCtrl, nil, nil)
	sp.SetStore(res)
	ms.SetStore(res)
	bs.SetStore(res)
	sp.SetOpMutex(routeMu)
	ms.SetOpMutex(routeMu)
	bs.SetOpMutex(routeMu)
	ms.SetConflictCheck(bs.HasMupRoute)
	bs.SetMupConflictCheck(ms.HasRoute)
	sp.SetConflictCheck(bs.HasSrPolicy)
	bs.SetSrPolicyConflictCheck(sp.HasAdvertisedPolicy)

	// 1. MupService-owned route cannot be withdrawn via BgpWithdrawMup.
	if resp, err := ms.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.88", Srv6Sid: "fd00:1:1:88::"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupCreate: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpWithdrawMup(context.Background(), connect.NewRequest(&v1.BgpWithdrawMupRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.88"}},
	})); err != nil || len(resp.Msg.Errors) != 1 || len(mupCtrl.wdDSD) != 0 {
		t.Fatalf("expected BgpWithdrawMup rejected without GoBGP withdraw: err=%v opErrs=%v wd=%d", err, resp.Msg.Errors, len(mupCtrl.wdDSD))
	}

	// 2. BgpRouteService-owned MUP route cannot be deleted via MupDelete.
	if resp, err := bs.BgpAdvertiseMup(context.Background(), connect.NewRequest(&v1.BgpAdvertiseMupRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.89", Srv6Sid: "fd00:1:1:89::", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := ms.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{
		Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.89"}},
	})); err != nil || len(resp.Msg.Errors) != 1 || len(mupCtrl.wdDSD) != 0 {
		t.Fatalf("expected MupDelete rejected without GoBGP withdraw: err=%v opErrs=%v wd=%d", err, resp.Msg.Errors, len(mupCtrl.wdDSD))
	}

	// 3. SrPolicyService-owned advertised policy cannot be withdrawn via BgpWithdrawSrPolicy(dist=0).
	if resp, err := sp.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{Color: 300, Endpoint: "2001:db8::30", Segments: []string{"fc00:1::1"}, Advertise: true}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("SrPolicyCreate: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpWithdrawSrPolicy(context.Background(), connect.NewRequest(&v1.BgpWithdrawSrPolicyRequest{
		Keys: []*v1.BgpSrPolicyKey{{Color: 300, Endpoint: "2001:db8::30", Distinguisher: 0}},
	})); err != nil || len(resp.Msg.Errors) != 1 || len(srAdv.withdrawn) != 0 {
		t.Fatalf("expected BgpWithdrawSrPolicy rejected without GoBGP withdraw: err=%v opErrs=%v wd=%d", err, resp.Msg.Errors, len(srAdv.withdrawn))
	}

	// 4. Non-advertised local SR Policy Create/Delete must not withdraw an independent BgpRouteService dist=0 advertisement.
	if resp, err := bs.BgpAdvertiseSrPolicy(context.Background(), connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{
		Policies: []*v1.BgpSrPolicy{{Color: 400, Endpoint: "2001:db8::40", Distinguisher: 0, Segments: []string{"fc00:1::1"}, NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseSrPolicy: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := sp.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{Color: 400, Endpoint: "2001:db8::40", Segments: []string{"fc00:1::2"}, Advertise: false}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("local SrPolicyCreate(advertise=false): %v %v", err, resp.Msg.Errors)
	}
	if resp, err := sp.SrPolicyDelete(context.Background(), connect.NewRequest(&v1.SrPolicyDeleteRequest{
		Keys: []*v1.SrPolicyKey{{Color: 400, Endpoint: "2001:db8::40"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("local SrPolicyDelete: %v %v", err, resp.Msg.Errors)
	}
	if len(srAdv.withdrawn) != 0 {
		t.Fatalf("non-advertised local SR Policy create/delete withdrew BgpRouteService advertisement: withdrawn=%+v", srAdv.withdrawn)
	}

	// 5. EVPN IMET and ES NextHop-change save failure withdraws new NLRI before re-pushing prev.
	if resp, err := bs.BgpAdvertiseEvpnImet(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnImetRequest{
		Imets: []*v1.BgpEvpnImet{{Rd: "65000:1", EthernetTag: 10, Sid: "fd00:1:1:10::", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("initial IMET: %v %v", err, resp.Msg.Errors)
	}
	if resp, err := bs.BgpAdvertiseEvpnEs(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnEsRequest{
		Segments: []*v1.BgpEvpnEs{{Rd: "65000:1", Esi: "00:11:22:33:44:55:66:77:88:99", EsImportRt: "00:11:22:33:44:55", NextHop: "2001:db8::1"}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("initial ES: %v %v", err, resp.Msg.Errors)
	}
	bs.SetStore(failingBgpRouteStore{err: errors.New("save failed")})
	if resp, err := bs.BgpAdvertiseEvpnImet(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnImetRequest{
		Imets: []*v1.BgpEvpnImet{{Rd: "65000:1", EthernetTag: 10, Sid: "fd00:1:1:10::", NextHop: "2001:db8::2"}},
	})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected IMET save failure, got err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if len(evpnCtrl.mcastWithdrawn) != 1 {
		t.Fatalf("IMET NextHop-change rollback did not withdraw new NLRI before re-pushing prev: mcastWithdrawn=%d", len(evpnCtrl.mcastWithdrawn))
	}
	if resp, err := bs.BgpAdvertiseEvpnEs(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnEsRequest{
		Segments: []*v1.BgpEvpnEs{{Rd: "65000:1", Esi: "00:11:22:33:44:55:66:77:88:99", EsImportRt: "00:11:22:33:44:55", NextHop: "2001:db8::2"}},
	})); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("expected ES save failure, got err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if len(evpnCtrl.esWithdrawn) != 1 {
		t.Fatalf("ES NextHop-change rollback did not withdraw new NLRI before re-pushing prev: esWithdrawn=%d", len(evpnCtrl.esWithdrawn))
	}
}

func BenchmarkMupRoutes1000SaveAndRestore(b *testing.B) {
	const count = 1000
	routes := make([]netresource.ManagedMupRoute, count)
	for i := range count {
		routes[i] = netresource.ManagedMupRoute{
			RouteType: "t1st",
			RD:        "65000:1",
			Prefix:    fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			TEID:      uint32(i + 1),
			Endpoint:  "192.0.2.1",
			SRv6SID:   "fd00:1:1:10::",
			NextHop:   "2001:db8:ff::1",
		}
	}
	b.ResetTimer()
	for range b.N {
		path := filepath.Join(b.TempDir(), "state.json")
		res, err := netresource.NewResourceManager(path, zap.NewNop())
		if err != nil {
			b.Fatal(err)
		}
		if err := res.SaveRuntimeMupRoutes(routes); err != nil {
			b.Fatal(err)
		}
		res2, err := netresource.NewResourceManager(path, zap.NewNop())
		if err != nil {
			b.Fatal(err)
		}
		s := NewMupServer(&fakeMUPController{}, "2001:db8:ff::1", 0, nil, nil)
		s.SetStore(res2)
		if err := s.Restore(context.Background(), res2.RuntimeMupRoutes()); err != nil {
			b.Fatal(err)
		}
	}
}
