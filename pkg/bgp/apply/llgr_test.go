package apply

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestLLGR_VPNv4AndVPNv6_StaleExcludedFromECMPAndNoLLGRWithdraws(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	p1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	p2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}

	// Both peers advertise 10.10.0.0/24 -> 2-path ECMP group.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: p1, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:1", SRv6SID: "fd00:1:1:1::",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: p2, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:2", SRv6SID: "fd00:1:1:2::",
	}})
	gid := fh.v4created["10.10.0.0/24"].GroupId
	if len(fh.ecmpGroups[gid]) != 2 {
		t.Fatalf("ECMP paths = %d, want 2", len(fh.ecmpGroups[gid]))
	}

	// p1 becomes LLGR_STALE -> excluded from ECMP while p2 is fresh!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: p1, LLGRStale: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:1", SRv6SID: "fd00:1:1:1::",
	}})
	paths := fh.ecmpGroups[gid]
	if len(paths) != 1 || netip.AddrFrom16(paths[0].Entry.Segments[0]) != netip.MustParseAddr("fd00:1:1:2::") {
		t.Fatalf("ECMP paths with p1 stale = %+v, want only fresh p2", paths)
	}

	// p2 withdraws -> sole LLGR_STALE path p1 stays active!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: p2, IsWithdraw: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:2",
	}})
	paths = fh.ecmpGroups[gid]
	if len(paths) != 1 || netip.AddrFrom16(paths[0].Entry.Segments[0]) != netip.MustParseAddr("fd00:1:1:1::") {
		t.Fatalf("ECMP paths with sole stale p1 = %+v, want p1 retained", paths)
	}

	// Defense-in-depth: NO_LLGR + LLGR_STALE withdraws immediately!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: p1, LLGRStale: true, NoLLGR: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.10.0.0/24", RD: "65000:1", SRv6SID: "fd00:1:1:1::",
	}})
	if fh.v4created["10.10.0.0/24"] != nil {
		t.Fatal("route tagged LLGR_STALE + NO_LLGR was not withdrawn")
	}
}

func TestLLGR_EVPNRT5AndIRB_StaleExcludedFromECMP(t *testing.T) {
	a, fh, _, l3ID := setupIRBApplier(t)
	p1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	p2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}

	// 1. EVPN RT5 ECMP: p1 + p2 -> mark p1 stale -> only p2 in ECMP.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p1, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", Prefix: "10.50.0.0/24",
		RTs: []string{"65000:200"}, L3SRv6SID: "fd00:1:1:51::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p2, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:2", Prefix: "10.50.0.0/24",
		RTs: []string{"65000:200"}, L3SRv6SID: "fd00:1:1:52::", NextHop: "2001:db8::2",
	}})
	rt5Key := fakeHeadendKey(l3ID, "10.50.0.0/24")
	rt5GID := fh.v4created[rt5Key].GroupId
	if len(fh.ecmpGroups[rt5GID]) != 2 {
		t.Fatalf("RT5 ECMP paths = %d, want 2", len(fh.ecmpGroups[rt5GID]))
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p1, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", Prefix: "10.50.0.0/24",
		RTs: []string{"65000:200"}, L3SRv6SID: "fd00:1:1:51::", NextHop: "2001:db8::1",
	}})
	if got := fh.ecmpGroups[rt5GID]; len(got) != 1 || netip.AddrFrom16(got[0].Entry.Segments[0]) != netip.MustParseAddr("fd00:1:1:52::") {
		t.Fatalf("RT5 ECMP paths with p1 stale = %+v, want only fresh p2", got)
	}

	// 2. EVPN RT2 Symmetric IRB /32 host route: p1 + p2 -> mark p1 stale -> only p2 in ECMP.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p1, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: "02:00:00:00:00:61", IPAddr: "10.10.0.61",
		RTs: []string{"65000:100", "65000:200"}, SRv6SID: "fd00:1:1:61::", L3SRv6SID: "fd00:1:1:71::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p2, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: "02:00:00:00:00:61", IPAddr: "10.10.0.61",
		RTs: []string{"65000:100", "65000:200"}, SRv6SID: "fd00:1:1:62::", L3SRv6SID: "fd00:1:1:72::", NextHop: "2001:db8::2",
	}})
	irbKey := fakeHeadendKey(l3ID, "10.10.0.61/32")
	irbGID := fh.v4created[irbKey].GroupId
	if len(fh.ecmpGroups[irbGID]) != 2 {
		t.Fatalf("IRB ECMP paths = %d, want 2", len(fh.ecmpGroups[irbGID]))
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: p1, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: "02:00:00:00:00:61", IPAddr: "10.10.0.61",
		RTs: []string{"65000:100", "65000:200"}, SRv6SID: "fd00:1:1:61::", L3SRv6SID: "fd00:1:1:71::", NextHop: "2001:db8::1",
	}})
	if got := fh.ecmpGroups[irbGID]; len(got) != 1 || netip.AddrFrom16(got[0].Entry.Segments[0]) != netip.MustParseAddr("fd00:1:1:72::") {
		t.Fatalf("IRB ECMP paths with p1 stale = %+v, want only fresh p2", got)
	}
}

func TestLLGR_UnicastPrefersNonStaleNextHop(t *testing.T) {
	fibInj := &fakeFib{}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), fibInj, "LOC1", 65000, zap.NewNop())

	p1 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	p2 := bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}
	nh1 := netip.MustParseAddr("2001:db8::1")
	nh2 := netip.MustParseAddr("2001:db8::2")

	// p1 < p2 so p1 normally wins.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyIPv6Unicast, Source: p1, Unicast: &bgp.UnicastRoute{
		Prefix: "2001:db8:100::/48", NextHop: nh1.String(),
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyIPv6Unicast, Source: p2, Unicast: &bgp.UnicastRoute{
		Prefix: "2001:db8:100::/48", NextHop: nh2.String(),
	}})
	if got := fibInj.added[len(fibInj.added)-1].NextHops[0].Gw; got != nh1 {
		t.Fatalf("initial nexthop = %v, want %v", got, nh1)
	}

	// Mark p1 LLGR_STALE -> fresh p2 MUST win!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyIPv6Unicast, Source: p1, LLGRStale: true, Unicast: &bgp.UnicastRoute{
		Prefix: "2001:db8:100::/48", NextHop: nh1.String(),
	}})
	if got := fibInj.added[len(fibInj.added)-1].NextHops[0].Gw; got != nh2 {
		t.Fatalf("nexthop after p1 stale = %v, want fresh %v", got, nh2)
	}

	// Withdraw p2 -> falls back to sole LLGR_STALE p1!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyIPv6Unicast, Source: p2, IsWithdraw: true, Unicast: &bgp.UnicastRoute{
		Prefix: "2001:db8:100::/48",
	}})
	if got := fibInj.added[len(fibInj.added)-1].NextHops[0].Gw; got != nh1 {
		t.Fatalf("nexthop after p2 withdraw = %v, want sole stale %v", got, nh1)
	}
}

func TestLLGRImportStatsRefreshAndWithdraw(t *testing.T) {
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithImportStats())
	ev := bgp.RouteEvent{Family: bgp.FamilyVPNv6, LLGRStale: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv6, Prefix: "2001:db8:1::/48", RD: "65000:1", SRv6SID: "fd00:1:1:1::",
	}}
	a.Apply(ev)
	a.Apply(ev)
	if got := a.ImportStats(); got != (ImportStats{StaleVPNv6: 1}) {
		t.Fatalf("repeated stale UPDATE: %+v", got)
	}
	ev.LLGRStale = false
	a.Apply(ev)
	if got := a.ImportStats(); got != (ImportStats{}) {
		t.Fatalf("refresh: %+v", got)
	}
	ev.LLGRStale = true
	a.Apply(ev)
	ev.IsWithdraw = true
	a.Apply(ev)
	if got := a.ImportStats(); got != (ImportStats{}) {
		t.Fatalf("withdraw: %+v", got)
	}
}
