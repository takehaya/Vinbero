package server

import (
	"context"
	"net/netip"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
)

// The EVPN routes advertised over the API carry the SID Structure of the
// locator that contains their SID, as VPN routes do, so a receiver derives
// the PE's outer source from a /64 locator correctly. End.DT2U and End.DT2M
// take no argument, so ArgumentLen is 0.
func TestBgpAdvertiseEvpn_SIDStructureFromLocator(t *testing.T) {
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name:              "LOC64",
		Prefix:            netip.MustParsePrefix("fd00:1:2:3::/64"),
		BlockLen:          48,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       48,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, locs)
	ctx := context.Background()
	if _, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{
		Rd: "65000:100", Mac: "aa:bb:cc:00:00:01", Sid: "fd00:1:2:3:10::", NextHop: "2001:db8::1",
	}}})); err != nil {
		t.Fatalf("BgpAdvertiseEvpnMac: %v", err)
	}
	if _, err := s.BgpAdvertiseEvpnImet(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnImetRequest{Imets: []*v1.BgpEvpnImet{{
		Rd: "65000:100", Sid: "fd00:1:2:3:11::", NextHop: "2001:db8::1",
	}}})); err != nil {
		t.Fatalf("BgpAdvertiseEvpnImet: %v", err)
	}
	if _, err := s.BgpAdvertiseEvpnAd(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{{
		Rd: "65000:100", Esi: "00:11:22:33:44:55:66:77:88:99", Sid: "fd00:1:2:3:10::", NextHop: "2001:db8::1",
	}}})); err != nil {
		t.Fatalf("BgpAdvertiseEvpnAd: %v", err)
	}
	want := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}
	if len(fe.pushed) != 1 || fe.pushed[0].SIDStructure != want {
		t.Errorf("RT2 = %+v, want structure %+v", fe.pushed, want)
	}
	if len(fe.mcastPushed) != 1 || fe.mcastPushed[0].SIDStructure != want {
		t.Errorf("RT3 = %+v, want structure %+v", fe.mcastPushed, want)
	}
	if len(fe.adPushed) != 1 || fe.adPushed[0].SIDStructure != want {
		t.Errorf("RT1 = %+v, want structure %+v", fe.adPushed, want)
	}
}
