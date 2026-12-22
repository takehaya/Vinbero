package server

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
)

type fakeSrPolicyStore struct {
	saved []netresource.ManagedSrPolicy
}

func (f *fakeSrPolicyStore) SaveRuntimeSrPolicies(policies []netresource.ManagedSrPolicy) error {
	f.saved = policies
	return nil
}

func TestSrPolicyServer_SegmentMetaLifecycleAndPersistence(t *testing.T) {
	ctrl := &fakeSRPolicyCtrl{}
	adv := &fakeSRPolicyAdv{}
	store := &fakeSrPolicyStore{}
	s := NewSrPolicyServer(ctrl, adv, "2001:db8:ff::1", 0)
	s.SetStore(store)

	meta := []*v1.SrPolicySegmentMeta{
		{EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID), BlockLen: 48, NodeLen: 16, FuncLen: 16, ArgLen: 48},
		{EndpointBehavior: uint32(bgp.BehaviorEndXReplaceCSID), BlockLen: 48, NodeLen: 16, FuncLen: 16, ArgLen: 48},
	}
	resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{
			Color:       100,
			Endpoint:    "2001:db8::2",
			Segments:    []string{"fd00:aabb:ccdd:1111:2222::", "fd00:aabb:ccdd:3333:4444::"},
			SegmentMeta: meta,
			Preference:  200,
			Advertise:   true,
		}},
	}))
	if err != nil {
		t.Fatalf("SrPolicyCreate: %v", err)
	}
	if len(resp.Msg.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", resp.Msg.Errors)
	}
	wantMeta := []bgp.SRPolicySegmentMeta{
		{
			EndpointBehavior: bgp.BehaviorEndReplaceCSID,
			Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
		},
		{
			EndpointBehavior: bgp.BehaviorEndXReplaceCSID,
			Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
		},
	}
	if !slices.Equal(ctrl.applied[0].p.Candidates[0].SegmentMeta, wantMeta) {
		t.Fatalf("applied SegmentMeta = %+v, want %+v", ctrl.applied[0].p.Candidates[0].SegmentMeta, wantMeta)
	}
	if !slices.Equal(adv.pushed[0].Candidates[0].SegmentMeta, wantMeta) {
		t.Fatalf("advertised SegmentMeta = %+v, want %+v", adv.pushed[0].Candidates[0].SegmentMeta, wantMeta)
	}
	if len(store.saved) != 1 || len(store.saved[0].SegmentMeta) != 2 {
		t.Fatalf("persisted record = %+v", store.saved)
	}

	// JSON round-trip + Restore onto a fresh server.
	raw, err := json.Marshal(store.saved[0])
	if err != nil {
		t.Fatalf("Marshal ManagedSrPolicy: %v", err)
	}
	var restored netresource.ManagedSrPolicy
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatalf("Unmarshal ManagedSrPolicy: %v", err)
	}
	ctrl2 := &fakeSRPolicyCtrl{}
	adv2 := &fakeSRPolicyAdv{}
	s2 := NewSrPolicyServer(ctrl2, adv2, "2001:db8:ff::1", 0)
	if err := s2.Restore(context.Background(), []netresource.ManagedSrPolicy{restored}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !slices.Equal(ctrl2.applied[0].p.Candidates[0].SegmentMeta, wantMeta) {
		t.Fatalf("restored SegmentMeta = %+v, want %+v", ctrl2.applied[0].p.Candidates[0].SegmentMeta, wantMeta)
	}

	// Legacy state.json without segment_meta still unmarshals cleanly.
	var legacy netresource.ManagedSrPolicy
	if err := json.Unmarshal([]byte(`{"color":100,"endpoint":"2001:db8::2","segments":["fd00:1::1"]}`), &legacy); err != nil {
		t.Fatalf("legacy unmarshal failed: %v", err)
	}
	if legacy.SegmentMeta != nil {
		t.Errorf("legacy SegmentMeta = %+v, want nil", legacy.SegmentMeta)
	}
	// Unknown field inside segment_meta is rejected strictly.
	var bad netresource.ManagedSrPolicy
	if err := json.Unmarshal([]byte(`{"color":100,"endpoint":"2001:db8::2","segments":["fd00:1::1"],"segment_meta":[{"unknown":1}]}`), &bad); err == nil {
		t.Error("unknown field inside segment_meta must be rejected")
	}

	// SrPolicyList returns SegmentMeta on candidates.
	ctrl.list = []apply.SRPolicySnapshot{{
		Color:    100,
		Endpoint: netip.MustParseAddr("2001:db8::2"),
		PolicyID: 1,
		Candidates: []apply.CandidateSnapshot{{
			Origin:      bgp.OriginLocal,
			Preference:  200,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:aabb:ccdd:1111:2222::"), netip.MustParseAddr("fd00:aabb:ccdd:3333:4444::")},
			SegmentMeta: wantMeta,
			Active:      true,
		}},
	}}
	listResp, err := s.SrPolicyList(context.Background(), connect.NewRequest(&v1.SrPolicyListRequest{}))
	if err != nil {
		t.Fatalf("SrPolicyList: %v", err)
	}
	gotMeta := listResp.Msg.Entries[0].Candidates[0].SegmentMeta
	if len(gotMeta) != 2 || gotMeta[0].EndpointBehavior != uint32(bgp.BehaviorEndReplaceCSID) || gotMeta[1].BlockLen != 48 {
		t.Fatalf("SrPolicyList SegmentMeta = %+v", gotMeta)
	}
}

func TestBgpRouteServer_ReplaceCSIDBehaviorsAndSrPolicyMeta(t *testing.T) {
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name: "rep", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	srAdv := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, srAdv, nil, nil, nil, mgr)

	// buildVPNRoute auto-populates End.DT4 / End.DT6 REPLACE-C-SID behaviors.
	vr4 := s.buildVPNRoute(bgp.FamilyVPNv4, "10.0.0.0/24", "65000:1", []string{"65000:1"}, "fd00:aabb:ccdd:1111:10::", "2001:db8::1", 0)
	if vr4.EndpointBehavior != bgp.BehaviorEndDT4ReplaceCSID {
		t.Errorf("VPNv4 EndpointBehavior = %#04x, want %#04x", vr4.EndpointBehavior, bgp.BehaviorEndDT4ReplaceCSID)
	}
	vr6 := s.buildVPNRoute(bgp.FamilyVPNv6, "2001:db8:1::/48", "65000:1", []string{"65000:1"}, "fd00:aabb:ccdd:1111:11::", "2001:db8::1", 0)
	if vr6.EndpointBehavior != bgp.BehaviorEndDT6ReplaceCSID {
		t.Errorf("VPNv6 EndpointBehavior = %#04x, want %#04x", vr6.EndpointBehavior, bgp.BehaviorEndDT6ReplaceCSID)
	}

	// evpnL2SIDAttrs auto-populates End.DT2U / End.DT2M REPLACE-C-SID behaviors.
	st, beh := s.evpnL2SIDAttrs("fd00:aabb:ccdd:1111:12::", bgp.BehaviorEndDT2UReplaceCSID)
	if beh != bgp.BehaviorEndDT2UReplaceCSID || st.LocatorBlockLen != 48 {
		t.Errorf("evpnL2SIDAttrs = (%+v, %#04x)", st, beh)
	}

	// buildEvpnPrefixRoute auto-populates End.DT4 REPLACE-C-SID when override == 0.
	rt5, err := s.buildEvpnPrefixRoute("65000:1", []string{"65000:1"}, "", 0, "10.1.0.0/24", "", "fd00:aabb:ccdd:1111:13::", "2001:db8::1", 0, "", 0)
	if err != nil {
		t.Fatalf("buildEvpnPrefixRoute: %v", err)
	}
	if rt5.L3EndpointBehavior != bgp.BehaviorEndDT4ReplaceCSID {
		t.Errorf("RT5 L3EndpointBehavior = %#04x, want %#04x", rt5.L3EndpointBehavior, bgp.BehaviorEndDT4ReplaceCSID)
	}

	// BgpAdvertiseSrPolicy threads SegmentMeta into PushPolicy.
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(), connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{
		Policies: []*v1.BgpSrPolicy{{
			Color:         200,
			Endpoint:      "2001:db8::2",
			Segments:      []string{"fd00:aabb:ccdd:1111:2222::"},
			Distinguisher: 1,
			NextHop:       "2001:db8::1",
			SegmentMeta: []*v1.SrPolicySegmentMeta{{
				EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
				BlockLen:         48, NodeLen: 16, FuncLen: 16, ArgLen: 48,
			}},
		}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseSrPolicy: err=%v errors=%v", err, resp.Msg.GetErrors())
	}
	if len(srAdv.pushed) != 1 || len(srAdv.pushed[0].Candidates[0].SegmentMeta) != 1 ||
		srAdv.pushed[0].Candidates[0].SegmentMeta[0].EndpointBehavior != bgp.BehaviorEndReplaceCSID {
		t.Fatalf("pushed policy = %+v", srAdv.pushed)
	}
}

func TestSrPolicyServer_RejectsUnpackableSegmentMeta(t *testing.T) {
	ctrl := &fakeSRPolicyCtrl{}
	store := &fakeSrPolicyStore{}
	s := NewSrPolicyServer(ctrl, nil, "", 0)
	s.SetStore(store)

	validMeta := []*v1.SrPolicySegmentMeta{{
		EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
		BlockLen:         48, NodeLen: 16, FuncLen: 16, ArgLen: 48,
	}}
	resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{
		Policies: []*v1.SrPolicyDef{{
			Color:       100,
			Endpoint:    "2001:db8::2",
			Segments:    []string{"fd00:aabb:ccdd:1111:2222::"},
			SegmentMeta: validMeta,
			Preference:  200,
		}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("seed SrPolicyCreate failed: err=%v errors=%v", err, resp.Msg.GetErrors())
	}
	ctrl.hasLocal = map[srPolicyTestKey]bool{{100, "2001:db8::2"}: true}

	// Build an overflowing 10-segment Classic list and 34-hop 32-bit REPLACE list (1 + 9 containers = 10 > 9).
	overflowSegs := make([]string, 34)
	overflowMeta := make([]*v1.SrPolicySegmentMeta, 34)
	for i := range overflowSegs {
		overflowSegs[i] = netip.AddrFrom16([16]byte{0xfd, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x11, 0x00, byte(i + 1)}).String()
		overflowMeta[i] = &v1.SrPolicySegmentMeta{
			EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
			BlockLen:         48, NodeLen: 16, FuncLen: 16, ArgLen: 48,
		}
	}

	cases := []struct {
		name     string
		segments []string
		meta     []*v1.SrPolicySegmentMeta
	}{
		{
			name:     "non-zero byte-15 index bits",
			segments: []string{"fd00:aabb:ccdd:1111:2222::1"},
			meta:     validMeta,
		},
		{
			name:     "all-zero C-SID",
			segments: []string{"fd00:aabb:ccdd::"},
			meta:     validMeta,
		},
		{
			name:     "non-byte-aligned block_len",
			segments: []string{"fd00:aabb:ccdd:1111:2222::"},
			meta: []*v1.SrPolicySegmentMeta{{
				EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
				BlockLen:         44, NodeLen: 16, FuncLen: 16, ArgLen: 52,
			}},
		},
		{
			name:     "unsupported csid_len 24",
			segments: []string{"fd00:aabb:ccdd:1111:2222::"},
			meta: []*v1.SrPolicySegmentMeta{{
				EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
				BlockLen:         48, NodeLen: 16, FuncLen: 8, ArgLen: 56,
			}},
		},
		{
			name:     "packed entries exceed MaxSegments-1",
			segments: overflowSegs,
			meta:     overflowMeta,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeApplied := len(ctrl.applied)
			updResp, err := s.SrPolicyUpdate(context.Background(), connect.NewRequest(&v1.SrPolicyUpdateRequest{
				Policies: []*v1.SrPolicyDef{{
					Color:       100,
					Endpoint:    "2001:db8::2",
					Segments:    tc.segments,
					SegmentMeta: tc.meta,
					Preference:  200,
				}},
			}))
			if err != nil {
				t.Fatalf("SrPolicyUpdate RPC error: %v", err)
			}
			if len(updResp.Msg.Errors) != 1 {
				t.Fatalf("expected 1 per-item error, got %v", updResp.Msg.Errors)
			}
			if len(ctrl.applied) != beforeApplied {
				t.Fatalf("controller should not be invoked for unpackable update: applied %d -> %d", beforeApplied, len(ctrl.applied))
			}
			if len(store.saved) != 1 || store.saved[0].Segments[0] != "fd00:aabb:ccdd:1111:2222::" {
				t.Fatalf("persisted policy was corrupted: %+v", store.saved)
			}
		})
	}
}

func TestBgpRouteServer_RejectsMalformedSrPolicySegmentMeta(t *testing.T) {
	srAdv := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, srAdv, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(), connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{
		Policies: []*v1.BgpSrPolicy{{
			Color:         200,
			Endpoint:      "2001:db8::2",
			Segments:      []string{"fd00:aabb:ccdd:1111:2222::3"},
			Distinguisher: 1,
			NextHop:       "2001:db8::1",
			SegmentMeta: []*v1.SrPolicySegmentMeta{{
				EndpointBehavior: uint32(bgp.BehaviorEndReplaceCSID),
				BlockLen:         48, NodeLen: 16, FuncLen: 16, ArgLen: 48,
			}},
		}},
	}))
	if err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy RPC error: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(srAdv.pushed) != 0 {
		t.Fatalf("expected 1 per-item error and 0 pushed policies, got errors=%v pushed=%d", resp.Msg.Errors, len(srAdv.pushed))
	}
}
