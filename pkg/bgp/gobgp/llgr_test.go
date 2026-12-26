package gobgp

import (
	"context"
	"net/netip"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestDecodeLLGRCommunities(t *testing.T) {
	cases := []struct {
		name      string
		comms     []uint32
		wantStale bool
		wantNo    bool
	}{
		{"empty", nil, false, false},
		{"normal only", []uint32{0x00010002, 0xffff0001}, false, false},
		{"llgr stale", []uint32{0x00010002, CommunityLLGRStale}, true, false},
		{"no llgr", []uint32{CommunityNoLLGR}, false, true},
		{"both", []uint32{CommunityLLGRStale, CommunityNoLLGR}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var attrs []gobgppkt.PathAttributeInterface
			if tc.comms != nil {
				attrs = append(attrs, gobgppkt.NewPathAttributeCommunities(tc.comms))
			}
			gotStale, gotNo := decodeLLGRCommunities(attrs)
			if gotStale != tc.wantStale || gotNo != tc.wantNo {
				t.Fatalf("decodeLLGRCommunities(%x) = (%v, %v), want (%v, %v)",
					tc.comms, gotStale, gotNo, tc.wantStale, tc.wantNo)
			}
		})
	}
}

func TestGracefulRestartToAPIAndAfiSafis_LLGR(t *testing.T) {
	gr := &bgp.GracefulRestart{
		RestartTimeSec:          90,
		Families:                []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
		Restarting:              true,
		LongLivedEnabled:        true,
		LongLivedRestartTimeSec: 7200,
		LongLivedFamilies:       []bgp.Family{bgp.FamilyEVPN},
	}
	apiGR := gracefulRestartToAPI(gr)
	if apiGR == nil || !apiGR.Enabled || !apiGR.LonglivedEnabled || apiGR.RestartTime != 90 || !apiGR.LocalRestarting {
		t.Fatalf("unexpected apiGR: %+v", apiGR)
	}
	fams := []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN, bgp.FamilyMUPIPv4}
	afiSafis := []*gobgpapi.AfiSafi{
		{Config: &gobgpapi.AfiSafiConfig{Enabled: true}},
		{Config: &gobgpapi.AfiSafiConfig{Enabled: true}},
		{Config: &gobgpapi.AfiSafiConfig{Enabled: true}},
	}
	applyGracefulRestartAfiSafis(afiSafis, fams, gr)

	if afiSafis[0].MpGracefulRestart == nil || !afiSafis[0].MpGracefulRestart.Config.Enabled {
		t.Fatalf("vpnv4 MpGracefulRestart not enabled: %+v", afiSafis[0])
	}
	if afiSafis[0].LongLivedGracefulRestart != nil {
		t.Fatalf("vpnv4 LongLivedGracefulRestart should be nil when not in LongLivedFamilies: %+v", afiSafis[0])
	}
	if afiSafis[1].MpGracefulRestart == nil || !afiSafis[1].MpGracefulRestart.Config.Enabled {
		t.Fatalf("evpn MpGracefulRestart not enabled: %+v", afiSafis[1])
	}
	if afiSafis[1].LongLivedGracefulRestart == nil || !afiSafis[1].LongLivedGracefulRestart.Config.Enabled ||
		afiSafis[1].LongLivedGracefulRestart.Config.RestartTime != 7200 {
		t.Fatalf("evpn LongLivedGracefulRestart = %+v, want enabled 7200", afiSafis[1].LongLivedGracefulRestart)
	}
	if afiSafis[2].MpGracefulRestart != nil || afiSafis[2].LongLivedGracefulRestart != nil {
		t.Fatalf("mup_ipv4 should have neither GR nor LLGR: %+v", afiSafis[2])
	}
}

func TestSession_PeerAndPeerGroupLLGRNegotiationConfig(t *testing.T) {
	ctx := context.Background()
	sess := NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{
		LocalASN:   65001,
		RouterID:   "192.0.2.1",
		ListenPort: -1,
	}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = sess.Stop(ctx) })

	gr := &bgp.GracefulRestart{
		RestartTimeSec:          60,
		Families:                []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
		LongLivedEnabled:        true,
		LongLivedRestartTimeSec: 1800,
		LongLivedFamilies:       []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
	}

	pg, err := (bgp.PeerGroupConfig{
		Name:            "llgr-spines",
		PeerASN:         65002,
		Families:        []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
		GracefulRestart: gr,
	}).Normalize()
	if err != nil {
		t.Fatalf("Normalize PG: %v", err)
	}
	if err := sess.PutPeerGroup(ctx, pg); err != nil {
		t.Fatalf("PutPeerGroup: %v", err)
	}
	if err := sess.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "198.51.100.2",
		PeerASN:         65002,
		Families:        []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyEVPN},
		Passive:         true,
		GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	var foundPeer *gobgpapi.Peer
	if err := sess.server.ListPeer(ctx, &gobgpapi.ListPeerRequest{Address: "198.51.100.2"}, func(p *gobgpapi.Peer) {
		foundPeer = p
	}); err != nil {
		t.Fatalf("ListPeer: %v", err)
	}
	if foundPeer == nil || foundPeer.GracefulRestart == nil || !foundPeer.GracefulRestart.LonglivedEnabled {
		t.Fatalf("peer GracefulRestart = %+v, want LonglivedEnabled=true", foundPeer)
	}
	var llgrFamilies int
	for _, af := range foundPeer.AfiSafis {
		if ll := af.GetLongLivedGracefulRestart().GetConfig(); ll != nil && ll.GetEnabled() && ll.GetRestartTime() == 1800 {
			llgrFamilies++
		}
	}
	if llgrFamilies != 2 {
		t.Fatalf("peer LLGR enabled AfiSafis = %d, want 2", llgrFamilies)
	}

	var foundPG *gobgpapi.PeerGroup
	if err := sess.server.ListPeerGroup(ctx, &gobgpapi.ListPeerGroupRequest{PeerGroupName: "llgr-spines"}, func(g *gobgpapi.PeerGroup) {
		foundPG = g
	}); err != nil {
		t.Fatalf("ListPeerGroup: %v", err)
	}
	if foundPG == nil || foundPG.GracefulRestart == nil || !foundPG.GracefulRestart.LonglivedEnabled {
		t.Fatalf("peer group GracefulRestart = %+v, want LonglivedEnabled=true", foundPG)
	}
	var pgLLGRFamilies int
	for _, af := range foundPG.AfiSafis {
		if ll := af.GetLongLivedGracefulRestart().GetConfig(); ll != nil && ll.GetEnabled() && ll.GetRestartTime() == 1800 {
			pgLLGRFamilies++
		}
	}
	if pgLLGRFamilies != 2 {
		t.Fatalf("peer group LLGR enabled AfiSafis = %d, want 2", pgLLGRFamilies)
	}
}

func TestGroupGracefulRestartOnDefaultFamilies(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	pg := bgp.PeerGroupConfig{Name: "leaves", PeerASN: 65002, EbgpMultihop: 7, GracefulRestart: &bgp.GracefulRestart{
		RestartTimeSec: 90, Families: []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast},
	}}
	if err := s.PutPeerGroup(ctx, pg); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr, prefix string
		family       bgp.Family
	}{
		{"192.0.2.1", "198.51.100.0/24", bgp.FamilyIPv4Unicast},
		{"2001:db8::1", "2001:db8:1::/64", bgp.FamilyIPv6Unicast},
	} {
		if err := s.AddPeer(ctx, bgp.PeerConfig{Neighbor: tc.addr, PeerGroup: pg.Name}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{Prefix: tc.prefix, PeerGroup: pg.Name, AllowOpenImport: true}); err != nil {
			t.Fatal(err)
		}
		check := func(label string, afs []*gobgpapi.AfiSafi) {
			t.Helper()
			if len(afs) != 1 {
				t.Errorf("%s has %d families, want %s", label, len(afs), tc.family)
				return
			}
			f, _ := familyFromAPI(afs[0].GetConfig().GetFamily())
			if f != tc.family || !afs[0].GetMpGracefulRestart().GetConfig().GetEnabled() {
				t.Errorf("%s wants GR on %s, got %v", label, tc.family, afs)
			}
		}
		peer, err := s.lookupAPIPeer(ctx, s.server, tc.addr)
		if err != nil {
			t.Fatal(err)
		}
		check(tc.addr, peer.GetAfiSafis())
		pg.EbgpMultihop++
		if err := s.PutPeerGroup(ctx, pg); err != nil {
			t.Fatal(err)
		}
		name := dynamicGroupName(pg.Name, netip.MustParsePrefix(tc.prefix))
		var dynamic *gobgpapi.PeerGroup
		if err := s.server.ListPeerGroup(ctx, &gobgpapi.ListPeerGroupRequest{PeerGroupName: name}, func(g *gobgpapi.PeerGroup) { dynamic = g }); err != nil {
			t.Fatal(err)
		}
		if dynamic.GetEbgpMultihop().GetMultihopTtl() != uint32(pg.EbgpMultihop) {
			t.Errorf("%s lost the updated group TTL", tc.prefix)
		}
		check(tc.prefix, dynamic.GetAfiSafis())
	}
}
