package apply_test

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/metrics"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// 4,000 destinations with 25 distinct RDs each fit the VPN table bounds.
func BenchmarkRT5Scrape(b *testing.B) {
	dp := apply.NewFakeDataPlane()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:2:2::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}); err != nil {
		b.Fatal(err)
	}
	a := apply.NewApplier(dp, locs, vrfbgp.NewManager(), apply.NewFakeFib(), "LOC2", 65000, zap.NewNop(), apply.WithImportStats())
	for i := range 4000 {
		for j := range 25 {
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeIPPrefix, RD: fmt.Sprintf("65000:%d", j), Prefix: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), L3SRv6SID: "fd00:1:1:10::", NextHop: "fd00::1"}})
		}
	}
	if n := dp.HeadendV4Count(); n != 4000 {
		b.Fatalf("destinations = %d", n)
	}
	s := gobgp.NewSession(zap.NewNop())
	if err := s.Start(b.Context(), bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.0.0.1", ListenPort: -1}); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Stop(b.Context()) }()
	if err := s.AddPeer(b.Context(), bgp.PeerConfig{Neighbor: "192.0.2.1", PeerASN: 65001, Passive: true, Families: []bgp.Family{bgp.FamilyEVPN}}); err != nil {
		b.Fatal(err)
	}
	if n := a.ImportStats().RT5; n != 100000 {
		b.Fatalf("RT5 paths = %d", n)
	}
	h, _ := metrics.NewHandler(metrics.Sources{BGPPeers: s, Imports: a})
	req := httptest.NewRequest("GET", "/metrics", nil)
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			b.Fatal(rec.Body.String())
		}
	}
	runtime.KeepAlive(a)
}
