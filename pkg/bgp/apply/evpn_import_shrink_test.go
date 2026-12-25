package apply_test

import (
	"context"
	"sync"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// The RT2 and RT3 a PE of the EVPN instance sends, imported by RT 65000:100.
var (
	shrinkRT2 = bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
		MAC: "aa:bb:cc:00:00:01", SRv6SID: "fd00:100:0:d2::",
	}}
	shrinkRT3 = bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"},
		SRv6SID: "fd00:100:0:d3::",
	}}
)

// evpnInstalled sets up the VRF evi-100 with bridge domain 100 and a binding
// that imports 65000:100 over the RPC, and has the PE's RT2 and RT3 installed
// in the bridge domain.
func evpnInstalled(t *testing.T) *vpnLab {
	t.Helper()
	l := newVPNLab(t)
	l.createLocator("fd00:200::/48")
	if _, err := l.bindings.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	resp, err := l.vrfBgp.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi-100", Rd: "65100:100",
			Families: map[string]*v1.VrfBgpFamily{"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{
				{Rt: "65000:100", Direction: "import"}, {Rt: "65000:999", Direction: "import"},
			}}},
		}},
	}))
	if err != nil || len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
	}
	l.replayed()
	l.rib.deliver(shrinkRT2)
	l.rib.deliver(shrinkRT3)
	if !l.dp.HasFdb(100, "aa:bb:cc:00:00:01") || l.dp.BdPeerCount(100) != 2 {
		t.Fatalf("RT2 and RT3 not installed: fdb=%v peers=%d", l.dp.HasFdb(100, "aa:bb:cc:00:00:01"), l.dp.BdPeerCount(100))
	}
	return l
}

// assertEVPNRemoved checks that the bridge domain holds nothing of the RT2
// and RT3 any more.
func assertEVPNRemoved(t *testing.T, l *vpnLab, after string) {
	t.Helper()
	if l.dp.HasFdb(100, "aa:bb:cc:00:00:01") {
		t.Errorf("RT2's FDB entry left after %s", after)
	}
	if n := l.dp.BdPeerCount(100); n != 0 {
		t.Errorf("%d bd_peers (unicast and flood) left after %s", n, after)
	}
}

// Unbinding the VRF takes back the import of its EVPN routes: the loc-rib
// replay the import filter change requests removes what they installed.
func TestEVPNRoutesRemovedOnUnbind(t *testing.T) {
	l := evpnInstalled(t)
	l.unbind("evi-100")
	l.replayed()
	assertEVPNRemoved(t, l, "the unbind")
}

// So does removing the import RT the routes were imported by, while the
// binding stays with another one.
func TestEVPNRoutesRemovedOnImportRTRemoval(t *testing.T) {
	l := evpnInstalled(t)
	if _, err := l.vrfBgp.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "evi-100", Family: "evpn", Rt: "65000:100",
	})); err != nil {
		t.Fatalf("RemoveRouteTarget: %v", err)
	}
	l.replayed()
	assertEVPNRemoved(t, l, "the import RT removal")
}

// Detaching the bridge leaves the binding and its import RTs as they are, so
// the import filter does not change; the detach itself asks for a replay of
// the EVPN loc-rib, and the routes, which have no bridge domain now, are removed, the
// aliasing group with them.
func TestEVPNRoutesRemovedOnBridgeDetach(t *testing.T) {
	l := evpnInstalled(t)
	// An all-active segment of two PEs, aliased in the bridge domain.
	esi := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	for _, pe := range []string{"fd00::2", "fd00::3"} {
		l.rib.deliver(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: "es-" + pe, ESI: esi,
			EthernetTag: bgp.EVPNMaxEthernetTag, NextHop: pe,
		}})
		l.rib.deliver(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: "evi-" + pe, RTs: []string{"65000:100"},
			ESI: esi, NextHop: pe, SRv6SID: "fd00:100:" + pe[len("fd00::"):] + ":ad::",
		}})
	}
	// A MAC behind the segment, whose FDB entry points at the ES peer.
	const segMAC = "aa:bb:cc:00:00:09"
	l.rib.deliver(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "mac-fd00::2", RTs: []string{"65000:100"},
		MAC: segMAC, ESI: esi, NextHop: "fd00::2", SRv6SID: "fd00:100:2:d2::",
	}})
	if n := l.dp.BdPeerCount(100); n != 4 {
		t.Fatalf("bd_peers with the aliasing group = %d, want 4 (two unicast, flood, ES peer)", n)
	}
	if l.rib.a.EVPNEviADCount() != 2 {
		t.Fatalf("per-EVI A-D routes held = %d, want 2", l.rib.a.EVPNEviADCount())
	}
	if !l.dp.HasFdb(100, segMAC) || l.dp.EcmpGroupCount() != 1 {
		t.Fatalf("segment MAC installed = %v, ECMP groups = %d; want true, 1", l.dp.HasFdb(100, segMAC), l.dp.EcmpGroupCount())
	}
	vs := server.NewVrfServer(l.bindings.VRF(), nil, nil, noSIDs{}, l.bindings, bridgeOps{}, fdbRegistrar{}, nil, l.rib.evpnReplay, &sync.Mutex{}, nil)
	// The daemon's replayer runs the replay on its own goroutine.
	vs.SetReplayRequest(func(families []bgp.Family) { go func() { _ = l.rib.replay(families) }() })
	if _, err := vs.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	l.replayed()
	assertEVPNRemoved(t, l, "the bridge detach")
	if l.dp.HasFdb(100, segMAC) {
		t.Error("the segment MAC's FDB entry left after the bridge detach")
	}
	if n := l.dp.EcmpGroupCount(); n != 0 {
		t.Errorf("%d aliasing groups left after the bridge detach", n)
	}
	if n := l.rib.a.EVPNEviADCount(); n != 0 {
		t.Errorf("%d per-EVI A-D routes still held after the bridge detach", n)
	}
}

// noSIDs is a SID table with no SID, so no SID refers to the bridge.
type noSIDs struct{ server.SidLister }

func (noSIDs) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	return map[string]*bpf.SidFunctionEntry{}, nil
}

// bridgeOps deletes bridges without a kernel.
type bridgeOps struct{ vrf.BridgeOps }

func (bridgeOps) DeleteBridge(string) error { return nil }

// RecordedMembers reports no record: the detach syncs the facets with it.
func (bridgeOps) RecordedMembers() (vrfs, bridges map[string][]string) { return nil, nil }

type fdbRegistrar struct{}

func (fdbRegistrar) RegisterBridge(int, uint16)                         {}
func (fdbRegistrar) UnregisterBridge(int)                               {}
func (fdbRegistrar) ForgetBridgeDomain(uint16, func(uint32) bool) error { return nil }
