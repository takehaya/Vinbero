package export

import (
	"net"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func replaceCSIDLocatorManager(t *testing.T, name string) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name:              name,
		Prefix:            netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen:          48,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       48,
		Behavior:          locator.BehaviorReplaceCSID,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}); err != nil {
		t.Fatalf("add replace_csid locator: %v", err)
	}
	return mgr
}

func TestExporterReplaceCSID_VPNAndEVPNRT5(t *testing.T) {
	mgr := replaceCSIDLocatorManager(t, "LOC-REP")
	e := New(&fakeAdvertiser{}, &fakeSidOps{}, mgr, vrfbgp.NewManager(),
		fakeResolver{ifindex: 10, table: testTable}, "2001:db8::1", UnderlayConfig{}, zap.NewNop())

	st := &vrfState{
		binding: vrfbgp.Binding{
			VRFName:        "vrf100",
			RD:             "65000:100",
			ExportRTs:      []string{"65000:100"},
			DefaultLocator: "LOC-REP",
		}.Normalize(),
		v4SID:   netip.MustParseAddr("fd00:aabb:ccdd:1111:10::"),
		v6SID:   netip.MustParseAddr("fd00:aabb:ccdd:1111:11::"),
		dt46SID: netip.MustParseAddr("fd00:aabb:ccdd:1111:12::"),
	}
	wantStruct := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48}

	r4 := e.buildVPNRoute(st, netip.MustParsePrefix("10.1.0.0/24"))
	if r4.EndpointBehavior != bgp.BehaviorEndDT4ReplaceCSID {
		t.Errorf("VPNv4 EndpointBehavior = %#04x, want %#04x", r4.EndpointBehavior, bgp.BehaviorEndDT4ReplaceCSID)
	}
	if r4.SIDStructure != wantStruct {
		t.Errorf("VPNv4 SIDStructure = %+v, want %+v", r4.SIDStructure, wantStruct)
	}

	r6 := e.buildVPNRoute(st, netip.MustParsePrefix("2001:db8:1::/48"))
	if r6.EndpointBehavior != bgp.BehaviorEndDT6ReplaceCSID {
		t.Errorf("VPNv6 EndpointBehavior = %#04x, want %#04x", r6.EndpointBehavior, bgp.BehaviorEndDT6ReplaceCSID)
	}
	if r6.SIDStructure != wantStruct {
		t.Errorf("VPNv6 SIDStructure = %+v, want %+v", r6.SIDStructure, wantStruct)
	}

	rt5v4, _ := e.buildEVPNRT5Route(st, netip.MustParsePrefix("10.1.0.0/24"))
	if rt5v4.L3EndpointBehavior != bgp.BehaviorEndDT4ReplaceCSID {
		t.Errorf("RT5 IPv4 L3EndpointBehavior = %#04x, want %#04x", rt5v4.L3EndpointBehavior, bgp.BehaviorEndDT4ReplaceCSID)
	}
	if rt5v4.L3SIDStructure != wantStruct {
		t.Errorf("RT5 IPv4 L3SIDStructure = %+v, want %+v", rt5v4.L3SIDStructure, wantStruct)
	}

	rt5v6, _ := e.buildEVPNRT5Route(st, netip.MustParsePrefix("2001:db8:1::/48"))
	if rt5v6.L3EndpointBehavior != bgp.BehaviorEndDT6ReplaceCSID {
		t.Errorf("RT5 IPv6 L3EndpointBehavior = %#04x, want %#04x", rt5v6.L3EndpointBehavior, bgp.BehaviorEndDT6ReplaceCSID)
	}

	st.binding.EVPNRT5.UseDT46 = true
	rt5dt46, _ := e.buildEVPNRT5Route(st, netip.MustParsePrefix("10.1.0.0/24"))
	if rt5dt46.L3EndpointBehavior != bgp.BehaviorEndDT46ReplaceCSID {
		t.Errorf("RT5 DT46 L3EndpointBehavior = %#04x, want %#04x", rt5dt46.L3EndpointBehavior, bgp.BehaviorEndDT46ReplaceCSID)
	}
}

func TestEVPNExporterReplaceCSID_RT2AndRT3(t *testing.T) {
	mgr := replaceCSIDLocatorManager(t, "LOC-REP")
	adv := &fakeEVPNAdv{}
	exp := NewEVPNExporter(adv, &fakeSidOps{}, mgr, "2001:db8::1", zap.NewNop())

	b := vrfbgp.Binding{
		VRFName:        "bd100",
		RD:             "65000:200",
		ExportRTs:      []string{"65000:200"},
		DefaultLocator: "LOC-REP",
	}
	if err := exp.EnableBD(b, 100, 42); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if len(adv.pushedMcast) != 1 {
		t.Fatalf("RT3 advertised = %d, want 1", len(adv.pushedMcast))
	}
	if got := adv.pushedMcast[0].EndpointBehavior; got != bgp.BehaviorEndDT2MReplaceCSID {
		t.Errorf("RT3 EndpointBehavior = %#04x, want %#04x", got, bgp.BehaviorEndDT2MReplaceCSID)
	}
	wantStruct := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48}
	if adv.pushedMcast[0].SIDStructure != wantStruct {
		t.Errorf("RT3 SIDStructure = %+v, want %+v", adv.pushedMcast[0].SIDStructure, wantStruct)
	}

	mac, _ := net.ParseMAC("aa:bb:cc:dd:ee:11")
	exp.OnLocalMAC(100, mac, true)
	if len(adv.pushed) != 1 {
		t.Fatalf("RT2 advertised = %d, want 1", len(adv.pushed))
	}
	if got := adv.pushed[0].EndpointBehavior; got != bgp.BehaviorEndDT2UReplaceCSID {
		t.Errorf("RT2 EndpointBehavior = %#04x, want %#04x", got, bgp.BehaviorEndDT2UReplaceCSID)
	}
	if adv.pushed[0].SIDStructure != wantStruct {
		t.Errorf("RT2 SIDStructure = %+v, want %+v", adv.pushed[0].SIDStructure, wantStruct)
	}
}
