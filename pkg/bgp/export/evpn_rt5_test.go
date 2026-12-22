package export

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type fakeEVPNPrefixAdv struct {
	pushed      []bgp.EVPNRoute
	withdrawn   []bgp.EVPNIPPrefixKey
	pushErr     error
	withdrawErr error
}

func (f *fakeEVPNPrefixAdv) PushEVPNIPPrefix(_ context.Context, r bgp.EVPNRoute) error {
	if f.pushErr != nil {
		return f.pushErr
	}
	f.pushed = append(f.pushed, r)
	return nil
}

func (f *fakeEVPNPrefixAdv) WithdrawEVPNIPPrefix(_ context.Context, key bgp.EVPNIPPrefixKey) error {
	if f.withdrawErr != nil {
		return f.withdrawErr
	}
	f.withdrawn = append(f.withdrawn, key)
	return nil
}

func TestExporter_EVPNRT5_AutoAdvertiseAndDT46(t *testing.T) {
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	sidOps := &fakeSidOps{}
	vpnAdv := &fakeAdvertiser{}
	rt5Adv := &fakeEVPNPrefixAdv{}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-rt5":  {ifindex: 10, table: 100},
		"vrf-dt46": {ifindex: 11, table: 101},
	}}

	exp := New(vpnAdv, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	exp.SetEVPNPrefixAdvertiser(rt5Adv)

	// 1. Standard EVPN RT5 (separate End.DT4 / End.DT6 SIDs).
	b1 := vrfbgp.Binding{
		VRFName:        "vrf-rt5",
		VRFID:          1,
		VRFSaved:       true,
		RD:             "65000:10",
		DefaultLocator: "LOC1",
		Redistribute:   []string{"connected"},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
		},
		EVPNRT5: vrfbgp.EVPNRT5Config{Enabled: true, RouterMAC: "02:aa:bb:cc:dd:ee"},
	}
	if _, err := exp.EnableVRF(b1); err != nil {
		t.Fatalf("EnableVRF(vrf-rt5): %v", err)
	}
	exp.OnRoute(100, netip.MustParsePrefix("10.1.0.0/24"), true)
	exp.OnRoute(100, netip.MustParsePrefix("2001:db8:1::/48"), true)
	if len(rt5Adv.pushed) != 2 {
		t.Fatalf("RT5 pushed = %d, want 2", len(rt5Adv.pushed))
	}
	if rt5Adv.pushed[0].L3SRv6SID == rt5Adv.pushed[1].L3SRv6SID {
		t.Fatalf("expected distinct DT4/DT6 SIDs, both were %s", rt5Adv.pushed[0].L3SRv6SID)
	}
	if rt5Adv.pushed[0].RouterMAC != "02:aa:bb:cc:dd:ee" || rt5Adv.pushed[0].L3EndpointBehavior != 0 {
		t.Errorf("pushed[0] = %+v, want RouterMAC=02:aa:bb:cc:dd:ee behavior=0", rt5Adv.pushed[0])
	}

	// Withdraw one prefix.
	exp.OnRoute(100, netip.MustParsePrefix("10.1.0.0/24"), false)
	if len(rt5Adv.withdrawn) != 1 || rt5Adv.withdrawn[0].Prefix != "10.1.0.0/24" {
		t.Fatalf("withdrawn = %+v, want 10.1.0.0/24", rt5Adv.withdrawn)
	}

	// 2. EVPN RT5 with UseDT46: single End.DT46 SID shared for IPv4+IPv6.
	b2 := vrfbgp.Binding{
		VRFName:        "vrf-dt46",
		VRFID:          2,
		VRFSaved:       true,
		RD:             "65000:20",
		DefaultLocator: "LOC1",
		Redistribute:   []string{"static"},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:200", Direction: vrfbgp.DirectionExport}}},
		},
		EVPNRT5: vrfbgp.EVPNRT5Config{Enabled: true, UseDT46: true},
	}
	if _, err := exp.EnableVRF(b2); err != nil {
		t.Fatalf("EnableVRF(vrf-dt46): %v", err)
	}
	exp.OnRoute(101, netip.MustParsePrefix("10.2.0.0/24"), true)
	exp.OnRoute(101, netip.MustParsePrefix("2001:db8:2::/48"), true)
	if len(rt5Adv.pushed) != 4 {
		t.Fatalf("RT5 pushed = %d, want 4", len(rt5Adv.pushed))
	}
	r4, r6 := rt5Adv.pushed[2], rt5Adv.pushed[3]
	if r4.L3SRv6SID != r6.L3SRv6SID {
		t.Fatalf("UseDT46 minted distinct SIDs %s vs %s", r4.L3SRv6SID, r6.L3SRv6SID)
	}
	if r4.L3EndpointBehavior != srv6BehaviorEndDT46 || r6.L3EndpointBehavior != srv6BehaviorEndDT46 {
		t.Errorf("UseDT46 behaviors = %d/%d, want %d", r4.L3EndpointBehavior, r6.L3EndpointBehavior, srv6BehaviorEndDT46)
	}

	// DisableVRF withdraws remaining prefixes and deletes DT46 SID.
	exp.DisableVRF("vrf-dt46")
	if len(rt5Adv.withdrawn) != 3 {
		t.Fatalf("withdrawn after DisableVRF = %d, want 3", len(rt5Adv.withdrawn))
	}
}

func TestExporter_EVPNRT5_SharedMaxPrefixesAcrossVPNAndRT5(t *testing.T) {
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	sidOps := &fakeSidOps{}
	vpnAdv := &fakeAdvertiser{}
	rt5Adv := &fakeEVPNPrefixAdv{}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-cap": {ifindex: 12, table: 102},
	}}

	exp := New(vpnAdv, sidOps, locs, vrfbgp.NewManager(), res, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	exp.SetEVPNPrefixAdvertiser(rt5Adv)

	b := vrfbgp.Binding{
		VRFName:        "vrf-cap",
		VRFID:          3,
		VRFSaved:       true,
		RD:             "65000:30",
		DefaultLocator: "LOC1",
		Redistribute:   []string{"connected"},
		MaxPrefixes:    1,
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN:  {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionExport}}},
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:300", Direction: vrfbgp.DirectionExport}}},
		},
		EVPNRT5: vrfbgp.EVPNRT5Config{Enabled: true},
	}
	if _, err := exp.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}

	// First prefix (IPv6) exports via RT5 and consumes the sole VRF prefix slot.
	exp.OnRoute(102, netip.MustParsePrefix("2001:db8:9::/48"), true)
	if len(rt5Adv.pushed) != 1 || len(vpnAdv.advertised) != 0 {
		t.Fatalf("after 1st prefix: rt5=%d vpn=%d, want 1/0", len(rt5Adv.pushed), len(vpnAdv.advertised))
	}
	// Second distinct prefix (IPv4) must be capped across BOTH RT5 and VPNv4.
	exp.OnRoute(102, netip.MustParsePrefix("10.99.0.0/24"), true)
	if len(rt5Adv.pushed) != 1 || len(vpnAdv.advertised) != 0 {
		t.Fatalf("after 2nd prefix under MaxPrefixes=1: rt5=%d vpn=%d, want 1/0", len(rt5Adv.pushed), len(vpnAdv.advertised))
	}
	// Withdraw first prefix -> frees the VRF slot so IPv4 exports via BOTH RT5 and VPNv4 (still 1 unique prefix).
	exp.OnRoute(102, netip.MustParsePrefix("2001:db8:9::/48"), false)
	exp.OnRoute(102, netip.MustParsePrefix("10.99.0.0/24"), true)
	if len(rt5Adv.pushed) != 2 || len(vpnAdv.advertised) != 1 {
		t.Fatalf("after slot freed: rt5=%d vpn=%d, want 2/1", len(rt5Adv.pushed), len(vpnAdv.advertised))
	}
}

func TestExporter_EVPNRT5_RejectsClaimedEndpointBehavior(t *testing.T) {
	exp := New(&fakeAdvertiser{}, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(), &multiVRFResolver{}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	_, err := exp.EnableVRF(vrfbgp.Binding{
		VRFName:          "vrf-claimed",
		RD:               "65000:300",
		EndpointBehavior: 0x8001,
		EVPNRT5:          vrfbgp.EVPNRT5Config{Enabled: true},
	})
	if err == nil {
		t.Fatal("expected EnableVRF to reject EndpointBehavior != 0 with EVPNRT5.Enabled")
	}
}

func TestExporter_EVPNRT5_RetryAndPendingWithdraw(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	rt5Adv := &fakeEVPNPrefixAdv{}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{
		"vrf-rt5": {ifindex: 10, table: 100},
	}}
	exp := New(&fakeAdvertiser{}, &fakeSidOps{}, locs, vrfbgp.NewManager(), res, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	exp.SetEVPNPrefixAdvertiser(rt5Adv)

	b := vrfbgp.Binding{
		VRFName:        "vrf-rt5",
		VRFID:          1,
		VRFSaved:       true,
		RD:             "65000:10",
		DefaultLocator: "LOC1",
		Redistribute:   []string{"connected"},
		MaxPrefixes:    1,
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
		},
		EVPNRT5: vrfbgp.EVPNRT5Config{Enabled: true},
	}
	if _, err := exp.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}

	// Failed RT5 push retries via timer.
	rt5Adv.pushErr = errors.New("session down")
	exp.OnRoute(100, netip.MustParsePrefix("10.1.0.0/24"), true)
	if len(rt5Adv.pushed) != 0 {
		t.Fatalf("pushed = %d during error, want 0", len(rt5Adv.pushed))
	}
	rt5Adv.pushErr = nil
	arms.fire(t)
	if len(rt5Adv.pushed) != 1 || rt5Adv.pushed[0].Prefix != "10.1.0.0/24" {
		t.Fatalf("pushed after retry = %+v, want 10.1.0.0/24", rt5Adv.pushed)
	}

	// Second prefix waits under MaxPrefixes=1; failed RT5 withdraw retries and refills it.
	exp.OnRoute(100, netip.MustParsePrefix("10.2.0.0/24"), true)
	if len(rt5Adv.pushed) != 1 {
		t.Fatalf("pushed = %d under MaxPrefixes=1, want 1", len(rt5Adv.pushed))
	}
	rt5Adv.withdrawErr = errors.New("session down")
	exp.OnRoute(100, netip.MustParsePrefix("10.1.0.0/24"), false)
	if len(rt5Adv.withdrawn) != 0 || len(rt5Adv.pushed) != 1 {
		t.Fatalf("during failed withdraw: withdrawn=%d pushed=%d, want 0/1", len(rt5Adv.withdrawn), len(rt5Adv.pushed))
	}
	rt5Adv.withdrawErr = nil
	arms.fire(t)
	if len(rt5Adv.withdrawn) != 1 || rt5Adv.withdrawn[0].Prefix != "10.1.0.0/24" {
		t.Fatalf("withdrawn after retry = %+v, want 10.1.0.0/24", rt5Adv.withdrawn)
	}
	if len(rt5Adv.pushed) != 2 || rt5Adv.pushed[1].Prefix != "10.2.0.0/24" {
		t.Fatalf("pushed after withdraw retry refill = %+v, want 10.2.0.0/24", rt5Adv.pushed)
	}

	// Failed RT5 withdraw on DisableVRF queues pending withdraw and retries.
	rt5Adv.withdrawErr = errors.New("session down")
	exp.DisableVRF("vrf-rt5")
	if len(rt5Adv.withdrawn) != 1 {
		t.Fatalf("withdrawn = %d during DisableVRF error, want 1", len(rt5Adv.withdrawn))
	}
	rt5Adv.withdrawErr = nil
	arms.fire(t)
	if len(rt5Adv.withdrawn) != 2 || rt5Adv.withdrawn[1].Prefix != "10.2.0.0/24" {
		t.Fatalf("withdrawn after DisableVRF retry = %+v, want 10.2.0.0/24", rt5Adv.withdrawn)
	}
}
