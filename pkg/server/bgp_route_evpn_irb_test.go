package server

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func TestBgpRoute_DualTLVEvpnMac_AdvertiseWithdrawPersistRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("locator Add: %v", err)
	}

	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, locs)
	s.SetStore(res)
	ctx := context.Background()

	// Advertise 3 distinct RT2s for the same MAC: MAC-only, MAC+IPv4, MAC+IPv6.
	resp, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{
		Macs: []*v1.BgpEvpnMac{
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "AA:BB:CC:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
			},
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "::ffff:10.10.0.10", L3Sid: "fd00:1:1:20::",
				L3RouteTargets: []string{"65000:200"}, RouterMac: "02:00:00:00:01:00",
				L3EndpointBehavior: 19,
			},
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "2001:db8:10::0010", L3Sid: "fd00:1:1:21::",
				L3RouteTargets: []string{"65000:200"}, RouterMac: "02:00:00:00:01:00",
			},
		},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Advertised) != 3 {
		t.Fatalf("BgpAdvertiseEvpnMac: err=%v adv=%d errs=%+v", err, len(resp.Msg.Advertised), resp.Msg.Errors)
	}
	if len(fe.pushed) != 3 {
		t.Fatalf("pushed = %d, want 3", len(fe.pushed))
	}
	gotV4 := fe.pushed[1]
	wantStruct := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if gotV4.IPAddr != "10.10.0.10" || gotV4.L3SRv6SID != "fd00:1:1:20::" ||
		!slices.Equal(gotV4.L3RTs, []string{"65000:200"}) ||
		gotV4.RouterMAC != "02:00:00:00:01:00" || gotV4.L3EndpointBehavior != 19 ||
		gotV4.L3SIDStructure != wantStruct {
		t.Errorf("IPv4 Dual-TLV route mismatch: %+v", gotV4)
	}
	if fe.pushed[2].IPAddr != "2001:db8:10::10" {
		t.Errorf("IPv6 canonicalization mismatch: %q", fe.pushed[2].IPAddr)
	}

	// Reload from disk and verify Restore pushes all 3 entries intact.
	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fe2 := &fakeEvpnAdv{}
	s2 := NewBgpRouteServer(nil, nil, fe2, nil, nil, locs)
	s2.SetStore(res2)
	if err := s2.Restore(ctx, res2.RuntimeBgpRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(fe2.pushed) != 3 {
		t.Fatalf("restored pushed = %d, want 3", len(fe2.pushed))
	}

	// Withdraw ONLY the IPv4 Dual-TLV entry using non-canonical IPv4-mapped spelling.
	wResp, err := s2.BgpWithdrawEvpnMac(ctx, connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{
		Keys: []*v1.BgpEvpnMacKey{{Rd: "65000:100", Mac: "AA:BB:CC:00:00:01", IpAddr: "::ffff:10.10.0.10"}},
	}))
	if err != nil || len(wResp.Msg.Errors) != 0 || len(wResp.Msg.Withdrawn) != 1 {
		t.Fatalf("BgpWithdrawEvpnMac: err=%v wd=%d errs=%+v", err, len(wResp.Msg.Withdrawn), wResp.Msg.Errors)
	}
	if len(fe2.withdrawn) != 1 || fe2.withdrawn[0].IPAddr != "10.10.0.10" {
		t.Errorf("withdrawn key = %+v, want canonical IPAddr 10.10.0.10", fe2.withdrawn)
	}
	// MAC-only and MAC+IPv6 must remain persisted.
	remaining := res2.RuntimeBgpRoutes()
	if remaining == nil || len(remaining.EvpnMac) != 2 {
		t.Fatalf("remaining persisted EvpnMac = %+v, want 2", remaining)
	}
	if remaining.EvpnMac[0].IPAddr != "" || remaining.EvpnMac[1].IPAddr != "2001:db8:10::10" {
		t.Errorf("remaining IPAddrs = [%q, %q], want [\"\", \"2001:db8:10::10\"]",
			remaining.EvpnMac[0].IPAddr, remaining.EvpnMac[1].IPAddr)
	}
}

func TestBgpRoute_DualTLVEvpnMac_ValidationErrors(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	ctx := context.Background()

	cases := []struct {
		name string
		mac  *v1.BgpEvpnMac
	}{
		{
			name: "l3_sid without ip_addr",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				L3Sid: "fd00:1:1:20::",
			},
		},
		{
			name: "unspecified ip_addr",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "::ffff:0.0.0.0",
			},
		},
		{
			name: "multicast router_mac",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.10", L3Sid: "fd00:1:1:20::", RouterMac: "01:00:5e:00:00:01",
			},
		},
		{
			name: "l3_endpoint_behavior overflow",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.10", L3Sid: "fd00:1:1:20::", L3EndpointBehavior: 0x10000,
			},
		},
		{
			name: "l3_endpoint_behavior without l3_sid",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.10", L3EndpointBehavior: 19,
			},
		},
		{
			name: "invalid l3_route_targets",
			mac: &v1.BgpEvpnMac{
				Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:1:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.10", L3Sid: "fd00:1:1:20::", L3RouteTargets: []string{"not-an-rt"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{
				Macs: []*v1.BgpEvpnMac{tc.mac},
			}))
			if err != nil {
				t.Fatalf("unexpected RPC error: %v", err)
			}
			if len(resp.Msg.Errors) != 1 || len(fe.pushed) != 0 {
				t.Errorf("want 1 per-item error and 0 pushed, got errs=%+v pushed=%d", resp.Msg.Errors, len(fe.pushed))
			}
		})
	}
}

func (f *fakeSidFunctions) GetSidFunctionExact(prefix string) (*bpf.SidFunctionEntry, bool, error) {
	e, ok := f.entries[netip.MustParsePrefix(prefix)]
	return &e, ok, nil
}

func TestBgpRoute_DualTLVEvpnMac_ReplaceCSIDAttrsAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC-REP", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("locator Add: %v", err)
	}

	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, locs)
	installed := &fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{
		netip.MustParsePrefix("fd00:aabb:ccdd:1111:10::/80"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)},
		netip.MustParsePrefix("fd00:aabb:ccdd:1111:20::/80"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)},
		netip.MustParsePrefix("fd00:aabb:ccdd:1111:21::/80"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6)},
		netip.MustParsePrefix("fd00:aabb:ccdd:1111:22::/80"): {Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46)},
	}}
	s.SetSidFunctionReader(installed, zap.NewNop())
	s.SetStore(res)
	ctx := context.Background()

	resp, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{
		Macs: []*v1.BgpEvpnMac{
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "aa:bb:cc:00:00:01", Sid: "fd00:aabb:ccdd:1111:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.10", L3Sid: "fd00:aabb:ccdd:1111:20::",
				L3RouteTargets: []string{"65000:200"}, RouterMac: "02:00:00:00:01:00",
			},
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "aa:bb:cc:00:00:01", Sid: "fd00:aabb:ccdd:1111:10::", NextHop: "2001:db8::1",
				IpAddr: "2001:db8:10::10", L3Sid: "fd00:aabb:ccdd:1111:21::",
				L3RouteTargets: []string{"65000:200"}, RouterMac: "02:00:00:00:01:00",
			},
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Mac: "aa:bb:cc:00:00:02", Sid: "fd00:aabb:ccdd:1111:10::", NextHop: "2001:db8::1",
				IpAddr: "10.10.0.11", L3Sid: "fd00:aabb:ccdd:1111:22::",
				L3RouteTargets: []string{"65000:200"}, L3EndpointBehavior: uint32(bgp.BehaviorEndDT46ReplaceCSID),
			},
		},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Advertised) != 3 {
		t.Fatalf("BgpAdvertiseEvpnMac: err=%v adv=%d errs=%+v", err, len(resp.Msg.Advertised), resp.Msg.Errors)
	}

	wantStruct := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48}
	checkPushed := func(label string, pushed []bgp.EVPNRoute) {
		t.Helper()
		if len(pushed) != 3 {
			t.Fatalf("%s: pushed = %d, want 3", label, len(pushed))
		}
		wantL3Behs := []uint16{bgp.BehaviorEndDT4ReplaceCSID, bgp.BehaviorEndDT6ReplaceCSID, bgp.BehaviorEndDT46ReplaceCSID}
		for i, wantL3 := range wantL3Behs {
			got := pushed[i]
			if got.EndpointBehavior != bgp.BehaviorEndDT2UReplaceCSID {
				t.Errorf("%s[%d] EndpointBehavior = %#04x, want %#04x", label, i, got.EndpointBehavior, bgp.BehaviorEndDT2UReplaceCSID)
			}
			if got.L3EndpointBehavior != wantL3 {
				t.Errorf("%s[%d] L3EndpointBehavior = %#04x, want %#04x", label, i, got.L3EndpointBehavior, wantL3)
			}
			if got.SIDStructure != wantStruct || got.L3SIDStructure != wantStruct {
				t.Errorf("%s[%d] structures = (%+v, %+v), want %+v", label, i, got.SIDStructure, got.L3SIDStructure, wantStruct)
			}
		}
	}
	checkPushed("advertise", fe.pushed)

	// Persisted records store raw caller override (0 for auto-derived entries, explicit for entry 2).
	saved := res.RuntimeBgpRoutes()
	if saved == nil || len(saved.EvpnMac) != 3 {
		t.Fatalf("saved EvpnMac = %+v, want 3", saved)
	}
	if saved.EvpnMac[0].L3EndpointBehavior != 0 || saved.EvpnMac[1].L3EndpointBehavior != 0 ||
		saved.EvpnMac[2].L3EndpointBehavior != bgp.BehaviorEndDT46ReplaceCSID {
		t.Errorf("persisted L3EndpointBehavior = [%#04x %#04x %#04x], want [0 0 %#04x]",
			saved.EvpnMac[0].L3EndpointBehavior, saved.EvpnMac[1].L3EndpointBehavior,
			saved.EvpnMac[2].L3EndpointBehavior, bgp.BehaviorEndDT46ReplaceCSID)
	}

	// Restore onto a fresh server re-derives REPLACE-C-SID attributes cleanly.
	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fe2 := &fakeEvpnAdv{}
	s2 := NewBgpRouteServer(nil, nil, fe2, nil, nil, locs)
	s2.SetSidFunctionReader(installed, zap.NewNop())
	s2.SetStore(res2)
	if err := s2.Restore(ctx, res2.RuntimeBgpRoutes()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	checkPushed("restore", fe2.pushed)

	// Only the first MAC uses this L3 SID. A service reinstall must
	// preserve the other TLV and leave the two unrelated MACs alone.
	srv := &Server{bgpRouteSrv: s2, mupSrv: NewMupServer(nil, "", 0, nil, locs)}
	p := netip.MustParsePrefix("fd00:aabb:ccdd:1111:20::/80")
	delete(installed.entries, p)
	srv.FollowServiceSID(p.Addr())
	if len(fe2.pushed) != 4 || fe2.pushed[3].L3SIDStructure.ArgumentLen != 0 || fe2.pushed[3].SIDStructure != wantStruct {
		t.Fatalf("L3 fallback after restore: %+v", fe2.pushed)
	}
	l2 := netip.MustParsePrefix("fd00:aabb:ccdd:1111:10::/80")
	delete(installed.entries, l2)
	srv.FollowServiceSID(l2.Addr())
	if len(fe2.pushed) != 7 {
		t.Fatalf("L2 fallback pushed %d MACs, want 3", len(fe2.pushed)-4)
	}
	for _, r := range fe2.pushed[4:] {
		if r.SIDStructure.ArgumentLen != 0 {
			t.Fatalf("L2 fallback: %+v", r)
		}
	}
}

func TestReplaceServiceOperatorHostShadowsPrefix(t *testing.T) {
	const sid = "fd00:aabb:ccdd:1111:10::"
	loc := locator.Locator{BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorReplaceCSID}
	action := uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
	sids := &fakeSidFunctions{entries: map[netip.Prefix]bpf.SidFunctionEntry{
		netip.MustParsePrefix(sid + "/80"): {Action: action, AuxIndex: 1},
	}}
	for _, index := range []string{"", "1", "3"} {
		host := netip.MustParsePrefix(sid + index + "/128")
		sids.entries[host] = bpf.SidFunctionEntry{Action: action, AuxIndex: 2}
		if st := serviceStructure(sids, loc, sid, bgp.BehaviorEndDT4ReplaceCSID); st.ArgumentLen != 0 {
			t.Fatalf("wrong service at %s could receive compressed traffic: %+v", host, st)
		}
		delete(sids.entries, host)
	}
}
