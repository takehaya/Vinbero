package bpf

import (
	"bytes"
	"net"
	"testing"

	"github.com/cilium/ebpf"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/vishvananda/netlink"
)

// bumOuterEnv is encapVrfEnv with an L2 VPN on the tenant port: VLAN
// bumOuterBDVlan is an AC of bumTestBD, whose one flood peer is behind the
// SID fc00:e00::1, and VLAN bumOuterUnicastVlan is an H.Encaps.L2 circuit to
// the same SID. Both are ACs of the port's VRF in the front door.
type bumOuterEnv struct {
	*encapVrfEnv
	h    *xdpTestHelper
	cpu  int
	sync *BumDevmapSync
	up   uint32 // the uplink to the underlay gateway (main table)
}

const (
	bumOuterBDVlan      = 10
	bumOuterUnicastVlan = 20
	bumOuterSID         = "fc00:e00::1"
)

func newBumOuterEnv(t *testing.T) *bumOuterEnv {
	t.Helper()
	h := newXDPTestHelperWithConstants(t, xdpBumConstants)
	e := &bumOuterEnv{encapVrfEnv: newEncapVrfEnv(t), h: h, cpu: pinCPU(t)}
	up, err := netlink.LinkByName("evrf-up")
	if err != nil {
		t.Fatal(err)
	}
	e.up = uint32(up.Attrs().Index)

	src, _ := ParseIPv6("fc00:e01::1")
	segs, n, _ := ParseSegments([]string{bumOuterSID})
	h.createHeadendL2Entry(e.tenant, bumOuterBDVlan, src, segs, n, bumTestBD)
	h.createHeadendL2Entry(e.tenant, bumOuterUnicastVlan, src, segs, n, 0)
	peer := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: n, SrcAddr: src, Segments: segs,
	}
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, peer, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatalf("CreateBdPeer: %v", err)
	}
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatalf("SetIngressPolicy: %v", err)
	}
	// The uplink resolver is the probe program itself, run in this
	// namespace: the control plane's view of the copies' lookup.
	e.sync = NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, nil, nil)
	return e
}

// setVrf puts both of the tenant port's ACs in vrfID.
func (e *bumOuterEnv) setVrf(t *testing.T, vrfID uint32) {
	t.Helper()
	if err := e.h.mapOps.SetIngressVrf(map[IngressACKey]uint32{
		{Ifindex: e.tenant, VlanId: bumOuterBDVlan}:      vrfID,
		{Ifindex: e.tenant, VlanId: bumOuterUnicastVlan}: vrfID,
	}); err != nil {
		t.Fatalf("SetIngressVrf: %v", err)
	}
}

func (e *bumOuterEnv) frame(t *testing.T, vlan uint16, dst net.HardwareAddr) []byte {
	t.Helper()
	pkt, err := buildVlanTaggedIPv4Packet(vlan, net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	overrideDstMAC(pkt, dst)
	return pkt
}

// unicastGateway runs a unicast frame of the H.Encaps.L2 circuit through
// vinbero_main and returns the MAC its outer header was sent to.
func (e *bumOuterEnv) unicastGateway(t *testing.T) net.HardwareAddr {
	t.Helper()
	ret, out := e.h.runOnIfindex(e.frame(t, bumOuterUnicastVlan, net.HardwareAddr{0x02, 0, 0, 0, 0, 0x99}), e.tenant)
	if ret != XDP_REDIRECT {
		t.Fatalf("unicast H.Encaps.L2: action %d, want XDP_REDIRECT", ret)
	}
	return net.HardwareAddr(slices6(out))
}

// xdpCopyGateway builds the BD's devmaps (the probe resolves the peer's
// uplink), broadcasts a frame from the BD's AC, and runs its remote copy
// through the egress program. It returns the uplink the plan holds and the
// MAC the copy was sent to, or nil when the copy was dropped.
func (e *bumOuterEnv) xdpCopyGateway(t *testing.T) (uint32, net.HardwareAddr) {
	t.Helper()
	if err := e.sync.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	pkt := e.frame(t, bumOuterBDVlan, bcast)
	if ret, _ := e.h.runOnIfindex(pkt, e.tenant); ret != XDP_REDIRECT {
		t.Fatalf("BUM ingress: action %d, want XDP_REDIRECT (devmap broadcast)", ret)
	}
	c := &egressCase{h: e.h, cpu: e.cpu}
	_, plan := c.latestPlan(t)
	if plan.N_uplinks == 0 {
		return 0, nil // the probe found no usable route: the slot was left out
	}
	uplink := plan.Up[0].Ifindex
	ret, out := c.egress(t, e.tenant, uplink, false, pkt)
	if ret != XDP_PASS {
		return uplink, nil
	}
	return uplink, net.HardwareAddr(slices6(out))
}

// tcCopyGateway runs the tc path's encapsulation of the frame's copy to
// the BD's peer (the clone tc_dispatch_bum_clones makes) and returns the MAC
// it was sent to, or nil when the copy was dropped.
func (e *bumOuterEnv) tcCopyGateway(t *testing.T) net.HardwareAddr {
	t.Helper()
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	overrideDstMAC(pkt, bcast) // the stack has moved the VLAN tag out by now
	ctx := skBuffCtx{Ifindex: e.tenant, Cb: [5]uint32{vnbuMarker, uint32(bumTestBD), 0, bumOuterBDVlan}}
	opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1600), Context: ctx, ContextOut: &skBuffCtx{}, Repeat: 1}
	ret, err := e.h.objs.VinberoTcIngress.Run(&opts)
	if err != nil {
		t.Fatalf("tc test run: %v", err)
	}
	if ret != tcActRedirect {
		return nil
	}
	return net.HardwareAddr(slices6(opts.DataOut))
}

// tcActRedirect is TC_ACT_REDIRECT (linux/pkt_cls.h), what bpf_redirect returns.
const tcActRedirect = 7

func slices6(out []byte) []byte { return bytes.Clone(out[0:6]) }

// A BUM copy from a tenant AC on a port enslaved to a VRF device has its
// outer header looked up in main, as a unicast encapsulation from the same
// AC does: the lookup through the port would stop at the VRF table's
// unreachable default. The xdp path's copy, the uplink the control plane
// probes for it, and the tc path's copy all reach the underlay gateway.
func TestBumCopyOuterLookupFromTenantVRF(t *testing.T) {
	e := newBumOuterEnv(t)
	e.setVrf(t, 1)

	if got := e.unicastGateway(t); !bytes.Equal(got, e.gwMAC) {
		t.Fatalf("unicast H.Encaps.L2 sent to %s, want the underlay gateway %s", got, e.gwMAC)
	}
	if up, got := e.xdpCopyGateway(t); up != e.up || !bytes.Equal(got, e.gwMAC) {
		t.Errorf("xdp BUM copy: plan uplink %d, sent to %s; want uplink %d and the underlay gateway %s",
			up, got, e.up, e.gwMAC)
	}
	if got := e.tcCopyGateway(t); !bytes.Equal(got, e.gwMAC) {
		t.Errorf("tc BUM copy sent to %s, want the underlay gateway %s", got, e.gwMAC)
	}
}

// An ip rule before the l3mdev rule that sends the tenant port's lookups to
// another table steers neither a unicast encapsulation nor a BUM copy from
// a tenant AC: both take the main table's path. Only when the front door
// leaves the port's ACs in vrf 0 do both follow the rule. Unicast and BUM
// always take the same outer path.
func TestBumCopyAndUnicastTakeTheSameOuterPathUnderAnIPRule(t *testing.T) {
	e := newBumOuterEnv(t)
	altMAC, _ := net.ParseMAC("02:00:00:00:ec:02")
	alt := linkUp(t, "evrf-alt", "fd00:a::1/64")
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: alt, Family: netlink.FAMILY_V6, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP("fd00:a::2"), HardwareAddr: altMAC,
	}); err != nil {
		t.Fatal(err)
	}
	_, sids, _ := net.ParseCIDR("fc00:e00::/32")
	if err := netlink.RouteAdd(&netlink.Route{Dst: sids, Gw: net.ParseIP("fd00:a::2"), LinkIndex: alt, Table: 300}); err != nil {
		t.Fatalf("route in table 300: %v", err)
	}
	rule := netlink.NewRule()
	rule.Family, rule.Priority, rule.IifName, rule.Table = netlink.FAMILY_V6, 100, "evrf-ten", 300
	if err := netlink.RuleAdd(rule); err != nil {
		t.Fatalf("ip rule: %v", err)
	}

	for _, c := range []struct {
		vrf  uint32
		want net.HardwareAddr
		path string
	}{
		{1, e.gwMAC, "the main table's gateway"},
		{0, altMAC, "the rule's gateway"},
	} {
		e.setVrf(t, c.vrf)
		unicast := e.unicastGateway(t)
		up, xdp := e.xdpCopyGateway(t)
		tc := e.tcCopyGateway(t)
		if !bytes.Equal(unicast, c.want) || !bytes.Equal(xdp, c.want) || !bytes.Equal(tc, c.want) {
			t.Errorf("vrf %d: unicast sent to %s, xdp BUM copy to %s (uplink %d), tc BUM copy to %s; want all to %s (%s)",
				c.vrf, unicast, xdp, up, tc, c.want, c.path)
		}
	}
}
