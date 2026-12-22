package server

import (
	"context"
	"net/netip"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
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

// With nested locators the structure is that of the locator the SID was
// allocated from, not of the longer one that also contains it.
func TestSIDStructureFromLocators_PrefersTheAllocatingLocator(t *testing.T) {
	locs := locator.NewManager()
	for _, l := range []locator.Locator{
		{Name: "A", Prefix: netip.MustParsePrefix("fd00:1:2::/48"), BlockLen: 32, NodeLen: 16, ArgumentLen: 64},
		{Name: "B", Prefix: netip.MustParsePrefix("fd00:1:2:10::/64"), BlockLen: 48, NodeLen: 16, ArgumentLen: 48},
	} {
		l.FunctionLen, l.Behavior = 16, locator.BehaviorClassic
		l.FunctionAutoStart, l.FunctionAutoEnd = 0x10, 0xfffe
		if err := locs.Add(&l); err != nil {
			t.Fatalf("add locator %s: %v", l.Name, err)
		}
	}
	if got := sidStructureFromLocators("fd00:1:2:10::", locs); got.LocatorBlockLen != 48 {
		t.Errorf("unallocated SID: structure = %+v, want the longest locator's", got)
	}
	function := uint32(0x10)
	sid, _, err := locs.AllocateSID("A", &function)
	if err != nil {
		t.Fatal(err)
	}
	if got := sidStructureFromLocators(sid.String(), locs); got.LocatorBlockLen != 32 {
		t.Errorf("SID %s allocated from A: structure = %+v, want A's", sid, got)
	}
}

// Restoring persisted EVPN routes and advertising RT5 routes derive the SID
// Structure from the allocating locator, matching the live advertise RPCs.
func TestBgpRouteServer_RestoreAndRT5_SIDStructureFromLocator(t *testing.T) {
	locs := locator.NewManager()
	for _, l := range []locator.Locator{
		{Name: "A", Prefix: netip.MustParsePrefix("fd00:1:2::/48"), BlockLen: 32, NodeLen: 16, ArgumentLen: 64},
		{Name: "B", Prefix: netip.MustParsePrefix("fd00:1:2:10::/64"), BlockLen: 48, NodeLen: 16, ArgumentLen: 48},
	} {
		l.FunctionLen, l.Behavior = 16, locator.BehaviorClassic
		l.FunctionAutoStart, l.FunctionAutoEnd = 0x10, 0xfffe
		if err := locs.Add(&l); err != nil {
			t.Fatalf("add locator %s: %v", l.Name, err)
		}
	}
	fn := uint32(0x10)
	sidA, _, err := locs.AllocateSID("A", &fn)
	if err != nil {
		t.Fatal(err)
	}

	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, locs)
	ctx := context.Background()

	if err := s.Restore(ctx, &netresource.ManagedBgpRoutes{
		EvpnMac: []netresource.ManagedBgpEvpnMac{{
			RD: "65000:100", MAC: "aa:bb:cc:00:00:01", SID: sidA.String(), NextHop: "2001:db8::1",
		}},
		EvpnImet: []netresource.ManagedBgpEvpnImet{{
			RD: "65000:100", SID: sidA.String(), NextHop: "2001:db8::1",
		}},
		EvpnAd: []netresource.ManagedBgpEvpnAd{{
			RD: "65000:100", ESI: "00:11:22:33:44:55:66:77:88:99", SID: sidA.String(), NextHop: "2001:db8::1",
		}},
		EvpnPrefix: []netresource.ManagedBgpEvpnPrefix{{
			RD: "65000:100", Prefix: "10.0.0.0/24", SID: sidA.String(), NextHop: "2001:db8::1",
		}},
	}); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	wantA := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if len(fe.pushed) != 1 || fe.pushed[0].SIDStructure != wantA {
		t.Errorf("restored RT2 = %+v, want structure %+v", fe.pushed, wantA)
	}
	if len(fe.mcastPushed) != 1 || fe.mcastPushed[0].SIDStructure != wantA {
		t.Errorf("restored RT3 = %+v, want structure %+v", fe.mcastPushed, wantA)
	}
	if len(fe.adPushed) != 1 || fe.adPushed[0].SIDStructure != wantA {
		t.Errorf("restored RT1 = %+v, want structure %+v", fe.adPushed, wantA)
	}
	if len(fe.prefixPushed) != 1 || fe.prefixPushed[0].L3SIDStructure != wantA {
		t.Errorf("restored RT5 = %+v, want structure %+v", fe.prefixPushed, wantA)
	}
}

func TestBgpAdvertiseEvpn_USIDFormats(t *testing.T) {
	cases := []struct {
		name string
		loc  locator.Locator
		fn   uint32
		want bgp.SIDStructure
	}{
		{
			name: "F3216",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:b001::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			fn:   0x00d2,
			want: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		},
		{
			name: "F4816",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:bbbb:c001::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			fn:   0x00d2,
			want: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
		},
		{
			name: "F3232",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:b001:c001::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10000, FunctionAutoEnd: 0x1ffff,
			},
			fn:   0x000100d2,
			want: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			locs := locator.NewManager()
			locCopy := tc.loc
			if err := locs.Add(&locCopy); err != nil {
				t.Fatalf("add locator: %v", err)
			}
			fn := tc.fn
			sid, _, err := locs.AllocateSID(tc.loc.Name, &fn)
			if err != nil {
				t.Fatalf("AllocateSID: %v", err)
			}
			fe := &fakeEvpnAdv{}
			s := NewBgpRouteServer(nil, nil, fe, nil, nil, locs)
			ctx := context.Background()
			if _, err := s.BgpAdvertiseEvpnMac(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{
				Rd: "65000:100", Mac: "02:aa:bb:cc:dd:01", Sid: sid.String(), NextHop: "2001:db8::1",
			}}})); err != nil {
				t.Fatalf("BgpAdvertiseEvpnMac: %v", err)
			}
			if _, err := s.BgpAdvertiseEvpnImet(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnImetRequest{Imets: []*v1.BgpEvpnImet{{
				Rd: "65000:100", Sid: sid.String(), NextHop: "2001:db8::1",
			}}})); err != nil {
				t.Fatalf("BgpAdvertiseEvpnImet: %v", err)
			}
			if _, err := s.BgpAdvertiseEvpnAd(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{{
				Rd: "65000:100", Esi: "00:11:22:33:44:55:66:77:88:99", Sid: sid.String(), NextHop: "2001:db8::1",
			}}})); err != nil {
				t.Fatalf("BgpAdvertiseEvpnAd: %v", err)
			}
			if len(fe.pushed) != 1 || fe.pushed[0].SIDStructure != tc.want {
				t.Errorf("RT2 = %+v, want structure %+v", fe.pushed, tc.want)
			}
			if len(fe.mcastPushed) != 1 || fe.mcastPushed[0].SIDStructure != tc.want {
				t.Errorf("RT3 = %+v, want structure %+v", fe.mcastPushed, tc.want)
			}
			if len(fe.adPushed) != 1 || fe.adPushed[0].SIDStructure != tc.want {
				t.Errorf("RT1 = %+v, want structure %+v", fe.adPushed, tc.want)
			}
		})
	}
}
