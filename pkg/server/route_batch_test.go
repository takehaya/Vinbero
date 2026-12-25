package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// countingRouteStore counts the saves of each route store and keeps the
// last snapshot. err, when set, fails every save.
type countingRouteStore struct {
	mupSaves, bgpSaves, srSaves int
	lastMup                     []netresource.ManagedMupRoute
	lastBgp                     *netresource.ManagedBgpRoutes
	lastSr                      []netresource.ManagedSrPolicy
	err                         error
	onSave                      func()
}

func (c *countingRouteStore) saved() {
	if c.onSave != nil {
		c.onSave()
	}
}

func (c *countingRouteStore) SaveRuntimeMupRoutes(r []netresource.ManagedMupRoute) error {
	c.mupSaves++
	c.saved()
	if c.err != nil {
		return c.err
	}
	c.lastMup = r
	return nil
}

func (c *countingRouteStore) SaveRuntimeBgpRoutes(r *netresource.ManagedBgpRoutes) error {
	c.bgpSaves++
	c.saved()
	if c.err != nil {
		return c.err
	}
	c.lastBgp = r
	return nil
}

func (c *countingRouteStore) SaveRuntimeSrPolicies(p []netresource.ManagedSrPolicy) error {
	c.srSaves++
	c.saved()
	if c.err != nil {
		return c.err
	}
	c.lastSr = p
	return nil
}

const batchRoutes = 30

func batchDSDs(sid string) []*v1.BgpMupRoute {
	out := make([]*v1.BgpMupRoute, batchRoutes)
	for i := range out {
		out[i] = &v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: fmt.Sprintf("192.0.2.%d", i+1), Srv6Sid: sid}
	}
	return out
}

func batchT1STs() []*v1.BgpMupRoute {
	out := make([]*v1.BgpMupRoute, batchRoutes)
	for i := range out {
		out[i] = &v1.BgpMupRoute{RouteType: "t1st", Rd: "65000:1", Prefix: fmt.Sprintf("10.60.0.%d/32", i+1), Endpoint: "192.0.2.1", Teid: uint32(i + 1), Srv6Sid: "fd00:1:1:30::", NextHop: mupTestNH}
	}
	return out
}

func batchVPNs() []*v1.BgpVpnRoute {
	out := make([]*v1.BgpVpnRoute, batchRoutes)
	for i := range out {
		out[i] = &v1.BgpVpnRoute{Family: "vpnv4", Prefix: fmt.Sprintf("10.%d.0.0/24", i+1), Rd: "65000:1", RouteTargets: []string{"65000:1"}, Srv6Sid: "fd00:1:1:10::", NextHop: "2001:db8::1"}
	}
	return out
}

func batchSrPolicies() []*v1.SrPolicyDef {
	out := make([]*v1.SrPolicyDef, batchRoutes)
	for i := range out {
		out[i] = &v1.SrPolicyDef{Color: uint32(100 + i), Endpoint: "fd00:2::1", Segments: []string{"fd00:10::1"}}
	}
	return out
}

func noOpErrors(t *testing.T, what string, err error, opErrs []*v1.OperationError) {
	t.Helper()
	if err != nil || len(opErrs) != 0 {
		t.Fatalf("%s: err=%v opErrs=%v", what, err, opErrs)
	}
}

// A route RPC saves its records once, however many entries it carries: a
// save per entry rewrote and synced the whole state file for every route.
func TestRouteRPCsSaveOncePerRequest(t *testing.T) {
	ctx := context.Background()

	t.Run("MupService", func(t *testing.T) {
		st := &countingRouteStore{}
		adv := &fakeMUPController{}
		s := NewMupServer(adv, mupTestNH, 0, nil, nil)
		s.SetStore(st)
		resp, err := s.MupCreate(ctx, connect.NewRequest(&v1.MupCreateRequest{Routes: batchDSDs("fd00:1:1:10::")}))
		noOpErrors(t, "MupCreate", err, resp.Msg.GetErrors())
		if st.mupSaves != 1 || len(st.lastMup) != batchRoutes {
			t.Fatalf("MupCreate of %d routes: %d saves, last holds %d routes; want 1 save of all", batchRoutes, st.mupSaves, len(st.lastMup))
		}
		st.onSave = func() {
			if len(adv.wdDSD) != 0 {
				t.Errorf("a route was withdrawn before its removal was saved")
			}
		}
		del, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: batchDSDs("fd00:1:1:10::")}))
		noOpErrors(t, "MupDelete", err, del.Msg.GetErrors())
		if st.mupSaves != 2 || len(st.lastMup) != 0 || len(adv.wdDSD) != batchRoutes {
			t.Fatalf("MupDelete: %d saves in all, last holds %d, %d withdrawn; want 2, 0, %d", st.mupSaves, len(st.lastMup), len(adv.wdDSD), batchRoutes)
		}
	})

	t.Run("BgpAdvertiseMup", func(t *testing.T) {
		st := &countingRouteStore{}
		mup := &fakeMUPController{}
		s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, mup, nil, nil)
		s.SetStore(st)
		resp, err := s.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: batchT1STs()}))
		noOpErrors(t, "BgpAdvertiseMup", err, resp.Msg.GetErrors())
		if st.bgpSaves != 1 || len(st.lastBgp.Mup) != batchRoutes {
			t.Fatalf("BgpAdvertiseMup of %d routes: %d saves; want 1", batchRoutes, st.bgpSaves)
		}
		wd, err := s.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: batchT1STs()}))
		noOpErrors(t, "BgpWithdrawMup", err, wd.Msg.GetErrors())
		if st.bgpSaves != 2 || st.lastBgp != nil || len(mup.wdT1ST) != batchRoutes {
			t.Fatalf("BgpWithdrawMup: %d saves in all, last %+v, %d withdrawn; want 2, nil, %d", st.bgpSaves, st.lastBgp, len(mup.wdT1ST), batchRoutes)
		}
	})

	t.Run("BgpAdvertiseVpn", func(t *testing.T) {
		st := &countingRouteStore{}
		fa := &fakeAdvertiser{}
		s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
		s.SetStore(st)
		resp, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: batchVPNs()}))
		noOpErrors(t, "BgpAdvertiseVpn", err, resp.Msg.GetErrors())
		if st.bgpSaves != 1 || len(resp.Msg.GetAdvertised()) != batchRoutes {
			t.Fatalf("BgpAdvertiseVpn of %d routes: %d saves, %d advertised; want 1, %d", batchRoutes, st.bgpSaves, len(resp.Msg.GetAdvertised()), batchRoutes)
		}
		keys := make([]*v1.BgpRouteKey, 0, batchRoutes)
		for _, r := range batchVPNs() {
			keys = append(keys, &v1.BgpRouteKey{Family: r.Family, Prefix: r.Prefix, Rd: r.Rd})
		}
		wd, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: keys}))
		noOpErrors(t, "BgpWithdraw", err, wd.Msg.GetErrors())
		if st.bgpSaves != 2 || st.lastBgp != nil || len(wd.Msg.GetWithdrawn()) != batchRoutes {
			t.Fatalf("BgpWithdraw: %d saves in all, last %+v; want 2, nil", st.bgpSaves, st.lastBgp)
		}
	})

	t.Run("SrPolicyService", func(t *testing.T) {
		st := &countingRouteStore{}
		ctrl := &fakeSRPolicyCtrl{hasLocal: map[srPolicyTestKey]bool{}}
		s := NewSrPolicyServer(ctrl, &fakeSRPolicyAdv{}, mupTestNH, 0)
		s.SetStore(st)
		resp, err := s.SrPolicyCreate(ctx, connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: batchSrPolicies()}))
		noOpErrors(t, "SrPolicyCreate", err, resp.Msg.GetErrors())
		if st.srSaves != 1 || len(st.lastSr) != batchRoutes {
			t.Fatalf("SrPolicyCreate of %d policies: %d saves; want 1", batchRoutes, st.srSaves)
		}
		keys := make([]*v1.SrPolicyKey, 0, batchRoutes)
		for _, p := range batchSrPolicies() {
			ctrl.hasLocal[srPolicyTestKey{p.Color, p.Endpoint}] = true
			keys = append(keys, &v1.SrPolicyKey{Color: p.Color, Endpoint: p.Endpoint})
		}
		del, err := s.SrPolicyDelete(ctx, connect.NewRequest(&v1.SrPolicyDeleteRequest{Keys: keys}))
		noOpErrors(t, "SrPolicyDelete", err, del.Msg.GetErrors())
		if st.srSaves != 2 || len(st.lastSr) != 0 {
			t.Fatalf("SrPolicyDelete: %d saves in all, last holds %d; want 2, 0", st.srSaves, len(st.lastSr))
		}
	})
}

// When the one save of a request fails, every entry of the request reports
// it and is taken back, in memory and in BGP; what was saved before stays.
func TestRouteRPCFailedSaveTakesBackTheWholeRequest(t *testing.T) {
	ctx := context.Background()

	t.Run("MupService", func(t *testing.T) {
		st := &countingRouteStore{}
		adv := &fakeMUPController{}
		s := NewMupServer(adv, mupTestNH, 0, nil, nil)
		s.SetStore(st)
		first := batchDSDs("fd00:1:1:10::")[:1]
		resp, err := s.MupCreate(ctx, connect.NewRequest(&v1.MupCreateRequest{Routes: first}))
		noOpErrors(t, "MupCreate", err, resp.Msg.GetErrors())

		st.err = errors.New("disk full")
		upd, err := s.MupUpdate(ctx, connect.NewRequest(&v1.MupUpdateRequest{Routes: batchDSDs("fd00:1:1:20::")}))
		if err != nil || len(upd.Msg.GetErrors()) != batchRoutes {
			t.Fatalf("MupUpdate with a failing save: err=%v, %d entry errors; want %d", err, len(upd.Msg.GetErrors()), batchRoutes)
		}
		for _, e := range upd.Msg.GetErrors() {
			if !strings.Contains(e.GetReason(), "disk full") {
				t.Fatalf("entry %s: reason %q does not name the failed save", e.GetTriggerPrefix(), e.GetReason())
			}
		}
		got := mupListRoutes(t, s)
		if len(got) != 1 || got[0].GetSrv6Sid() != "fd00:1:1:10::" {
			t.Fatalf("after the failed save MupList = %v, want only the first route with its earlier SID", got)
		}
		if len(adv.wdDSD) != batchRoutes-1 {
			t.Fatalf("%d new routes withdrawn after the failed save, want %d", len(adv.wdDSD), batchRoutes-1)
		}
		if last := adv.pushedDSD[len(adv.pushedDSD)-1]; last.SRv6SID != "fd00:1:1:10::" || last.Address != "192.0.2.1" {
			t.Fatalf("last DSD pushed = %+v, want the first route put back with its earlier SID", last)
		}

		del, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: first}))
		if err != nil || len(del.Msg.GetErrors()) != 1 {
			t.Fatalf("MupDelete with a failing save: err=%v errs=%v; want one entry error", err, del.Msg.GetErrors())
		}
		if len(adv.wdDSD) != batchRoutes-1 || len(mupListRoutes(t, s)) != 1 {
			t.Fatalf("a delete whose save failed withdrew the route or dropped it: withdrawn=%d", len(adv.wdDSD))
		}
	})

	t.Run("BgpAdvertiseVpn", func(t *testing.T) {
		st := &countingRouteStore{err: errors.New("disk full")}
		fa := &fakeAdvertiser{}
		s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
		s.SetStore(st)
		resp, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: batchVPNs()}))
		if err != nil || len(resp.Msg.GetErrors()) != batchRoutes || len(resp.Msg.GetAdvertised()) != 0 {
			t.Fatalf("BgpAdvertiseVpn with a failing save: err=%v, %d errors, %d advertised", err, len(resp.Msg.GetErrors()), len(resp.Msg.GetAdvertised()))
		}
		if st.bgpSaves != 1 || len(fa.withdrawn) != batchRoutes {
			t.Fatalf("%d saves, %d withdrawn; want 1 save and every route withdrawn", st.bgpSaves, len(fa.withdrawn))
		}
		if s.persist.snapshot() != nil {
			t.Fatalf("records left in memory after the failed save: %+v", s.persist.snapshot())
		}
	})
}

// cancellingMUPController ends the request's context at the push of the
// after-th route.
type cancellingMUPController struct {
	fakeMUPController
	after  int
	cancel context.CancelFunc
}

func (c *cancellingMUPController) PushMUPDSD(ctx context.Context, r bgp.MUPRoute) error {
	if err := c.fakeMUPController.PushMUPDSD(ctx, r); err != nil {
		return err
	}
	if len(c.pushedDSD) == c.after {
		c.cancel()
	}
	return nil
}

// A request whose context ends stops: the entries after that report that
// they were not applied, and those applied before are saved.
func TestRouteRPCStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	adv := &cancellingMUPController{after: 2, cancel: cancel}
	st := &countingRouteStore{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	s.SetStore(st)
	resp, err := s.MupCreate(ctx, connect.NewRequest(&v1.MupCreateRequest{Routes: batchDSDs("fd00:1:1:10::")}))
	if err != nil {
		t.Fatal(err)
	}
	if len(adv.pushedDSD) != 2 {
		t.Fatalf("%d routes pushed after the context ended at the second, want 2", len(adv.pushedDSD))
	}
	if len(resp.Msg.GetErrors()) != batchRoutes-2 {
		t.Fatalf("%d entry errors, want %d", len(resp.Msg.GetErrors()), batchRoutes-2)
	}
	for _, e := range resp.Msg.GetErrors() {
		if !strings.Contains(e.GetReason(), context.Canceled.Error()) {
			t.Fatalf("entry %s: reason %q does not say the request ended", e.GetTriggerPrefix(), e.GetReason())
		}
	}
	if st.mupSaves != 1 || len(st.lastMup) != 2 {
		t.Fatalf("%d saves, last holds %d; want the 2 applied routes saved once", st.mupSaves, len(st.lastMup))
	}
}

// A withdraw that fails puts its record back, and the request saves it
// again, while the other entries' removals stay.
func TestRouteRPCWithdrawFailurePutsTheRecordBack(t *testing.T) {
	ctx := context.Background()
	st := &countingRouteStore{}
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, fe, nil, nil, nil)
	s.SetStore(st)
	macs := []*v1.BgpEvpnMac{
		{Rd: "65000:10", RouteTargets: []string{"65000:10"}, Mac: "aa:bb:cc:dd:ee:01", Sid: "fd00:1:1:20::", NextHop: "2001:db8::1"},
		{Rd: "65000:10", RouteTargets: []string{"65000:10"}, Mac: "aa:bb:cc:dd:ee:02", Sid: "fd00:1:1:20::", NextHop: "2001:db8::1"},
	}
	resp, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: macs}))
	noOpErrors(t, "BgpAdvertiseEvpnMac", err, resp.Msg.GetErrors())
	if st.bgpSaves != 1 {
		t.Fatalf("BgpAdvertiseEvpnMac of 2 routes: %d saves, want 1", st.bgpSaves)
	}
	failing := &failSecondMacWithdraw{fakeEvpnAdv: fe}
	s.evpn = failing
	wd, err := s.BgpWithdrawEvpnMac(ctx, connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{
		{Rd: "65000:10", Mac: "aa:bb:cc:dd:ee:01"},
		{Rd: "65000:10", Mac: "aa:bb:cc:dd:ee:02"},
	}}))
	if err != nil || len(wd.Msg.GetErrors()) != 1 || len(wd.Msg.GetWithdrawn()) != 1 {
		t.Fatalf("BgpWithdrawEvpnMac: err=%v withdrawn=%v errors=%v; want one of each", err, wd.Msg.GetWithdrawn(), wd.Msg.GetErrors())
	}
	if st.bgpSaves != 3 || st.lastBgp == nil || len(st.lastBgp.EvpnMac) != 1 || st.lastBgp.EvpnMac[0].MAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("%d saves, last %+v; want the removal saved, then the record whose withdraw failed saved back", st.bgpSaves, st.lastBgp)
	}
}

type failSecondMacWithdraw struct {
	*fakeEvpnAdv
	calls int
}

func (f *failSecondMacWithdraw) WithdrawEVPNMac(ctx context.Context, k bgp.EVPNMACKey) error {
	f.calls++
	if f.calls == 2 {
		return errors.New("session down")
	}
	return f.fakeEvpnAdv.WithdrawEVPNMac(ctx, k)
}

// failFirstMacWithdraw fails the first withdraw of an EVPN MAC route.
type failFirstMacWithdraw struct {
	*fakeEvpnAdv
	calls int
}

func (f *failFirstMacWithdraw) WithdrawEVPNMac(ctx context.Context, k bgp.EVPNMACKey) error {
	f.calls++
	if f.calls == 1 {
		return errors.New("session down")
	}
	return f.fakeEvpnAdv.WithdrawEVPNMac(ctx, k)
}

// A withdraw that names one key twice withdraws it once, and the second
// entry reports the first one's result: a second withdraw after the first
// failed and put the record back would take the route out of BGP while its
// record stays.
func TestRouteRPCRepeatedKeyInAWithdrawFollowsTheFirst(t *testing.T) {
	ctx := context.Background()
	st := &countingRouteStore{}
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, fe, nil, nil, nil)
	s.SetStore(st)
	mac := &v1.BgpEvpnMac{Rd: "65000:10", RouteTargets: []string{"65000:10"}, Mac: "aa:bb:cc:dd:ee:01", Sid: "fd00:1:1:20::", NextHop: "2001:db8::1"}
	resp, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{mac}}))
	noOpErrors(t, "BgpAdvertiseEvpnMac", err, resp.Msg.GetErrors())
	failing := &failFirstMacWithdraw{fakeEvpnAdv: fe}
	s.evpn = failing
	key := &v1.BgpEvpnMacKey{Rd: "65000:10", Mac: "aa:bb:cc:dd:ee:01"}
	wd, err := s.BgpWithdrawEvpnMac(ctx, connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{key, key}}))
	if err != nil {
		t.Fatal(err)
	}
	onDisk := st.lastBgp != nil && len(st.lastBgp.EvpnMac) == 1
	inBGP := len(fe.withdrawn) == 0
	if onDisk != inBGP {
		t.Fatalf("record on disk %v but route in BGP %v (withdraw calls %d)", onDisk, inBGP, failing.calls)
	}
	if failing.calls != 1 || len(wd.Msg.GetErrors()) != 2 || len(wd.Msg.GetWithdrawn()) != 0 {
		t.Fatalf("withdraw calls %d, errors %v, withdrawn %v; want 1 call and both entries failed", failing.calls, wd.Msg.GetErrors(), wd.Msg.GetWithdrawn())
	}
}

// An SrPolicyDelete that names a policy twice deletes it once, and the
// second entry says the policy is gone, as when the deletes came one by one.
func TestSrPolicyDeleteRepeatedKey(t *testing.T) {
	ctx := context.Background()
	st := &countingRouteStore{}
	ctrl := &fakeSRPolicyCtrl{hasLocal: map[srPolicyTestKey]bool{}}
	s := NewSrPolicyServer(ctrl, &fakeSRPolicyAdv{}, mupTestNH, 0)
	s.SetStore(st)
	def := batchSrPolicies()[0]
	resp, err := s.SrPolicyCreate(ctx, connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{def}}))
	noOpErrors(t, "SrPolicyCreate", err, resp.Msg.GetErrors())
	ctrl.hasLocal[srPolicyTestKey{def.Color, def.Endpoint}] = true
	key := &v1.SrPolicyKey{Color: def.Color, Endpoint: def.Endpoint}
	del, err := s.SrPolicyDelete(ctx, connect.NewRequest(&v1.SrPolicyDeleteRequest{Keys: []*v1.SrPolicyKey{key, key}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(del.Msg.GetErrors()) != 1 || !strings.Contains(del.Msg.GetErrors()[0].GetReason(), "no local SR Policy") {
		t.Fatalf("errors %v, want one saying the policy is gone", del.Msg.GetErrors())
	}
	uninstalls := 0
	for _, a := range ctrl.applied {
		if a.withdraw {
			uninstalls++
		}
	}
	if uninstalls != 1 || st.srSaves != 2 || len(st.lastSr) != 0 {
		t.Fatalf("%d uninstalls, %d saves, last %v; want 1, 2, none", uninstalls, st.srSaves, st.lastSr)
	}
}

// A BgpWithdraw that names one key twice reports the first entry's result
// for the second, also when the first removed only an unrestored record:
// the second must not go on to withdraw the live unicast route.
func TestBgpWithdrawRepeatedKeyAfterAnUnrestoredRecord(t *testing.T) {
	ctx := context.Background()
	st := &countingRouteStore{}
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	s.SetStore(st)
	resp, err := s.BgpAdvertiseUnicast(ctx, connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{Routes: []*v1.BgpUnicastRoute{{Prefix: "10.0.0.0/24", NextHop: "192.0.2.1"}}}))
	noOpErrors(t, "BgpAdvertiseUnicast", err, resp.Msg.GetErrors())
	s.persist.unrestored.VPN = []netresource.ManagedBgpVpnRoute{{Family: "ipv4_unicast", Prefix: "10.0.0.0/24", RD: "65000:1"}}
	key := &v1.BgpRouteKey{Family: "ipv4_unicast", Prefix: "10.0.0.0/24", Rd: "65000:1"}
	wd, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{key, key}}))
	noOpErrors(t, "BgpWithdraw", err, wd.Msg.GetErrors())
	if len(fa.withdrawn) != 0 || len(s.persist.unicast) != 1 || len(s.persist.unrestored.VPN) != 0 {
		t.Fatalf("withdrawn %v, unicast %v, unrestored %v; want only the unrestored record removed", fa.withdrawn, s.persist.unicast, s.persist.unrestored.VPN)
	}
}
