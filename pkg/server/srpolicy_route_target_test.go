package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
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

// Record what the session accepted, refusing only the middle item of a batch.
type policySession struct {
	*gobgp.Session
	refuse   uint32
	accepted map[uint32]bgp.SRPolicy
}

func (a *policySession) PushPolicy(ctx context.Context, p bgp.SRPolicy) error {
	if p.Color == a.refuse {
		return errors.New("replacement refused")
	}
	if err := a.Session.PushPolicy(ctx, p); err != nil {
		return err
	}
	a.accepted[p.Color] = p
	return nil
}

func (a *policySession) WithdrawPolicy(ctx context.Context, k bgp.SRPolicyKey) error {
	if k.Color == a.refuse {
		return errors.New("withdrawal refused")
	}
	if err := a.Session.WithdrawPolicy(ctx, k); err != nil {
		return err
	}
	delete(a.accepted, k.Color)
	return nil
}

func openPolicySession(t *testing.T, path, nextHop string) (*SrPolicyServer, *statefulSRPolicyCtrl, *policySession) {
	t.Helper()
	ctx := context.Background()
	db, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv := &policySession{Session: gobgp.NewSession(zap.NewNop()), accepted: make(map[uint32]bgp.SRPolicy)}
	if err := adv.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adv.Stop(ctx) })
	ctrl := newStatefulSRPolicyCtrl()
	s := NewSrPolicyServer(ctrl, adv, nextHop, 0)
	s.SetStore(db)
	err = s.Restore(ctx, db.RuntimeSrPolicies())
	if nextHop == "" {
		if err == nil || !strings.Contains(err.Error(), "next_hop") {
			t.Fatalf("restore without next hop: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return s, ctrl, adv
}

func TestSrPolicyServer_FailedChangeReplay(t *testing.T) {
	const nextHop = "2001:db8::1"
	const endpoint = "2001:db8::2"
	ctx := context.Background()
	policies := func(rev uint32) []*v1.SrPolicyDef {
		var defs []*v1.SrPolicyDef
		for _, color := range []uint32{10, 20, 30} {
			defs = append(defs, &v1.SrPolicyDef{
				Color: color, Endpoint: endpoint, Preference: rev * 100, Advertise: true,
				Segments:     []string{fmt.Sprintf("fd00:%d::%d", color, rev)},
				RouteTargets: []string{fmt.Sprintf("192.0.2.%d", 10+rev)},
			})
		}
		return defs
	}
	for _, mode := range []string{"replace", "make local", "weighted", "missing next hop", "save", "delete"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			s, ctrl, adv := openPolicySession(t, path, nextHop)
			create, err := s.SrPolicyCreate(ctx, connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: policies(1)}))
			if err != nil {
				t.Fatal(err)
			}
			noOpErrors(t, "create", nil, create.Msg.Errors)
			previous := adv.accepted[20]
			adv.refuse = 20
			update := policies(2)
			want := map[uint32]uint32{10: 200, 20: 100, 30: 200}
			wantErrors, reason := 1, "refused"
			switch mode {
			case "make local", "weighted":
				update[1].Advertise, update[1].RouteTargets = false, nil
				if mode == "weighted" {
					update[1].Lists = []*v1.SrPolicyTransport{{Segments: update[1].Segments, Weight: 2}, {Segments: []string{"fd00:20::3"}, Weight: 1}}
					update[1].Segments = nil
				}
			case "missing next hop":
				s, ctrl, _ = openPolicySession(t, path, "")
				reason = "next_hop"
				update = update[1:2]
				want[10], want[30] = 100, 100
			case "save":
				adv.refuse = 0
				reason = "save failed"
				s.SetStore(failingSrPolicyStore{err: errors.New("save failed")})
				want[10], want[30], wantErrors = 100, 100, 3
			case "delete":
				want = map[uint32]uint32{20: 100}
			}
			var errs []*v1.OperationError
			if mode == "delete" {
				req := &v1.SrPolicyDeleteRequest{}
				for _, p := range update {
					req.Keys = append(req.Keys, &v1.SrPolicyKey{Color: p.Color, Endpoint: endpoint})
				}
				resp, err := s.SrPolicyDelete(ctx, connect.NewRequest(req))
				if err != nil {
					t.Fatal(err)
				}
				errs = resp.Msg.Errors
			} else {
				resp, err := s.SrPolicyUpdate(ctx, connect.NewRequest(&v1.SrPolicyUpdateRequest{Policies: update}))
				if err != nil {
					t.Fatal(err)
				}
				errs = resp.Msg.Errors
			}
			if len(errs) != wantErrors || (wantErrors == 1 && errs[0].TriggerPrefix != srPolicyTrigger(20, endpoint)) {
				t.Fatalf("operation errors = %v", errs)
			}
			for _, opErr := range errs {
				if !strings.Contains(opErr.Reason, reason) {
					t.Fatalf("got %v, want %q", opErr, reason)
				}
			}
			if len(adv.accepted) != len(want) || !reflect.DeepEqual(adv.accepted[20], previous) {
				t.Fatalf("advertisements after failure = %+v", adv.accepted)
			}
			_, restored, replay := openPolicySession(t, path, nextHop)
			for color, pref := range want {
				p := adv.accepted[color]
				if len(p.Candidates) != 1 || p.Candidates[0].Preference != pref {
					t.Fatalf("color %d: got %+v, want preference %d", color, p, pref)
				}
				key := srPolicyLocalKey{color, p.Endpoint}
				local := localCandidate(p).Candidates
				if !reflect.DeepEqual(ctrl.local[key].Candidates, local) || !reflect.DeepEqual(restored.local[key].Candidates, local) {
					t.Errorf("color %d: local %v, restored %v, want %v", color, ctrl.local[key].Candidates, restored.local[key].Candidates, local)
				}
				if got := replay.accepted[color]; !reflect.DeepEqual(got, p) {
					t.Errorf("color %d: advertised on restart %v, want %v", color, got.Candidates, p.Candidates)
				}
			}
			if len(ctrl.local) != len(want) || len(restored.local) != len(want) || len(replay.accepted) != len(want) {
				t.Errorf("want %d policies, got %d local, %d restored, %d advertised", len(want), len(ctrl.local), len(restored.local), len(replay.accepted))
			}
		})
	}
}
