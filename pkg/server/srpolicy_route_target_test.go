package server

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

// BgpAdvertiseSrPolicy hands the route targets to the advertiser, sorted and
// without duplicates, stores them, and advertises them again on restore. A
// record without them, as an earlier release stored, is restored without
// them, which the advertiser sends with NO_ADVERTISE.
func TestBgpRoute_AdvertiseSrPolicy_RouteTargetsPersistAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	s.SetStore(res)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(), connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{
		Policies: []*v1.BgpSrPolicy{
			{
				Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:200:0:1::"}, Distinguisher: 1,
				NextHop: "2001:db8::1", RouteTargets: []string{"192.0.2.12", "192.0.2.11", "192.0.2.12"},
			},
			{Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:200:0:1::"}, Distinguisher: 2, NextHop: "2001:db8::1"},
		},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseSrPolicy: err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	want := addrs("192.0.2.11", "192.0.2.12")
	if len(fp.pushed) != 2 || !slices.Equal(fp.pushed[0].Candidates[0].RouteTargets, want) ||
		fp.pushed[1].Candidates[0].RouteTargets != nil {
		t.Fatalf("pushed = %+v, want route targets %v on the first and none on the second", fp.pushed, want)
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fp2 := &fakeSRPolicyAdv{}
	s2 := NewBgpRouteServer(nil, fp2, nil, nil, nil, nil)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeBgpRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	got := map[uint32][]netip.Addr{}
	for _, p := range fp2.pushed {
		got[p.Candidates[0].Distinguisher] = p.Candidates[0].RouteTargets
	}
	if len(fp2.pushed) != 2 || !slices.Equal(got[1], want) || got[2] != nil {
		t.Fatalf("restored route targets = %v, want dist 1 %v and dist 2 none", got, want)
	}
}

func TestBgpRoute_AdvertiseSrPolicy_RejectsBadRouteTarget(t *testing.T) {
	tooMany := make([]string, bgp.MaxSRPolicyRouteTargets+1)
	for i := range tooMany {
		tooMany[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String()
	}
	for _, rts := range [][]string{{"2001:db8::9"}, {"0.0.0.0"}, {"65000:1"}, {"::ffff:192.0.2.1"}, tooMany} {
		rt := rts[0]
		fp := &fakeSRPolicyAdv{}
		s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
		resp, err := s.BgpAdvertiseSrPolicy(context.Background(), connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{
			Policies: []*v1.BgpSrPolicy{{
				Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:200:0:1::"},
				NextHop: "2001:db8::1", RouteTargets: rts,
			}},
		}))
		if err != nil {
			t.Fatalf("%s: BgpAdvertiseSrPolicy: %v", rt, err)
		}
		if len(resp.Msg.Errors) != 1 || len(fp.pushed) != 0 {
			t.Errorf("route target %q: errors=%v pushed=%d, want one error and nothing advertised", rt, resp.Msg.Errors, len(fp.pushed))
		}
	}
}

// A local policy advertises with its route targets, keeps them across a
// restart, and refuses them without advertise: they describe only the
// advertisement.
func TestSrPolicyServer_RouteTargets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv := &fakeSRPolicyAdv{}
	s := NewSrPolicyServer(&fakeSRPolicyCtrl{}, adv, "2001:db8:ff::1", 0)
	s.SetStore(res)
	resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{
			{Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:2::1"}, Advertise: true, RouteTargets: []string{"192.0.2.11"}},
			{Color: 200, Endpoint: "2001:db8::3", Segments: []string{"fd00:3::1"}, RouteTargets: []string{"192.0.2.11"}},
		},
	}))
	if err != nil {
		t.Fatalf("SrPolicyCreate: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || resp.Msg.Errors[0].TriggerPrefix != srPolicyTrigger(200, "2001:db8::3") {
		t.Fatalf("errors = %v, want one for the policy with route targets but no advertise", resp.Msg.Errors)
	}
	want := addrs("192.0.2.11")
	if len(adv.pushed) != 1 || !slices.Equal(adv.pushed[0].Candidates[0].RouteTargets, want) {
		t.Fatalf("pushed = %+v, want one policy with route targets %v", adv.pushed, want)
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv2 := &fakeSRPolicyAdv{}
	s2 := NewSrPolicyServer(&fakeSRPolicyCtrl{}, adv2, "2001:db8:ff::1", 0)
	if err := s2.Restore(context.Background(), res2.RuntimeSrPolicies()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(adv2.pushed) != 1 || !slices.Equal(adv2.pushed[0].Candidates[0].RouteTargets, want) {
		t.Fatalf("restored pushed = %+v, want route targets %v", adv2.pushed, want)
	}
}

// SrPolicyList shows a candidate's route targets and whether it is for
// another headend, which says why such a candidate is never active.
func TestSrPolicyServer_ListShowsCandidateForAnotherHeadend(t *testing.T) {
	ctrl := &fakeSRPolicyCtrl{list: []apply.SRPolicySnapshot{{
		Color: 100, Endpoint: netip.MustParseAddr("2001:db8::2"), PolicyID: 5,
		Candidates: []apply.CandidateSnapshot{{
			Origin: bgp.OriginBGP, Preference: 200, SegmentList: addrs("fd00:2::1"),
			RouteTargets: addrs("192.0.2.11"), NotForThisHeadend: true,
		}},
	}}}
	s := NewSrPolicyServer(ctrl, nil, "", 0)
	resp, err := s.SrPolicyList(context.Background(), connect.NewRequest(&v1.SrPolicyListRequest{}))
	if err != nil {
		t.Fatalf("SrPolicyList: %v", err)
	}
	c := resp.Msg.Entries[0].Candidates[0]
	if !slices.Equal(c.RouteTargets, []string{"192.0.2.11"}) || !c.NotForThisHeadend || c.Active {
		t.Errorf("candidate = %+v, want route targets [192.0.2.11], not for this headend, not active", c)
	}
}

// When an update cannot change the advertisement, BGP keeps the earlier
// one, and the stored record keeps its route targets, so a restart
// advertises what was advertised. The table's local candidate carries no
// route targets: they describe only the advertisement.
func TestSrPolicyServer_FailedAdvertiseKeepsStoredRouteTargets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &fakeSRPolicyCtrl{}
	adv := &fakeSRPolicyAdv{}
	s := NewSrPolicyServer(ctrl, adv, "2001:db8:ff::1", 0)
	s.SetStore(res)
	def := &v1.SrPolicyDef{Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:2::1"}, Advertise: true, RouteTargets: []string{"192.0.2.12"}}
	if resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: []*v1.SrPolicyDef{def}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("SrPolicyCreate: err=%v opErrs=%v", err, resp.Msg.Errors)
	}
	if rts := ctrl.applied[0].p.Candidates[0].RouteTargets; rts != nil {
		t.Errorf("table candidate route targets = %v, want none", rts)
	}

	adv.err = errors.New("gobgp refused")
	for _, upd := range []*v1.SrPolicyDef{
		{Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:2::1"}},
		{Color: 100, Endpoint: "2001:db8::2", Segments: []string{"fd00:2::1"}, Advertise: true, RouteTargets: []string{"192.0.2.13"}},
	} {
		resp, err := s.SrPolicyUpdate(context.Background(), connect.NewRequest(&v1.SrPolicyUpdateRequest{Policies: []*v1.SrPolicyDef{upd}}))
		if err != nil || len(resp.Msg.Errors) != 1 {
			t.Fatalf("SrPolicyUpdate advertise=%v: err=%v opErrs=%v, want one error", upd.Advertise, err, resp.Msg.Errors)
		}
		saved := res.RuntimeSrPolicies()
		if len(saved) != 1 || !saved[0].Advertise || !slices.Equal(saved[0].RouteTargets, []string{"192.0.2.12"}) {
			t.Errorf("after failed update advertise=%v: saved %+v, want advertised with route targets [192.0.2.12]", upd.Advertise, saved)
		}
	}
}
