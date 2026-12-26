package bpf

import (
	"bytes"
	"net"
	"slices"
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
	return e.xdpCopy(t)
}

// xdpCopy is xdpCopyGateway with the devmaps as they are.
func (e *bumOuterEnv) xdpCopy(t *testing.T) (uint32, net.HardwareAddr) {
	t.Helper()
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
// it was sent to, or nil when the copy was dropped. It runs the copy as
// tc_dispatch_bum_clones makes it, on the copy device (another device here)
// with the source AC in cb[4], and as it makes it without a copy device,
// back on the AC; both must take the same path.
func (e *bumOuterEnv) tcCopyGateway(t *testing.T) net.HardwareAddr {
	t.Helper()
	must(t, "name the copy device", e.h.mapOps.SetTCBumCopyDevice(e.up))
	got := e.tcCopyGatewayCtx(t, skBuffCtx{Ifindex: e.up,
		Cb: [5]uint32{tcCopyMarker, uint32(bumTestBD), 0, bumOuterBDVlan, e.tenant}})
	must(t, "unname the copy device", e.h.mapOps.SetTCBumCopyDevice(0))
	onAC := e.tcCopyGatewayCtx(t, skBuffCtx{Ifindex: e.tenant,
		Cb: [5]uint32{tcCopyMarker, uint32(bumTestBD), 0, bumOuterBDVlan, e.tenant}})
	if !bytes.Equal(got, onAC) {
		t.Errorf("tc BUM copy through the copy device sent to %s, the copy back on the AC to %s", got, onAC)
	}
	return got
}

// tcCopyMarker is TC_CB_COPY_MAGIC (src/l2vpn/tc_bum.h).
const tcCopyMarker = uint32(0x564E4243)

func (e *bumOuterEnv) tcCopyGatewayCtx(t *testing.T, ctx skBuffCtx) net.HardwareAddr {
	t.Helper()
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	overrideDstMAC(pkt, bcast) // the stack has moved the VLAN tag out by now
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
	altMAC := e.ruleToAnotherTable(t)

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

// ruleToAnotherTable adds `pref 100 iif evrf-ten lookup 300`, before the
// l3mdev rule, with table 300 routing the SIDs through another gateway on
// another uplink, and returns that gateway's MAC.
func (e *bumOuterEnv) ruleToAnotherTable(t *testing.T) net.HardwareAddr {
	t.Helper()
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
	return altMAC
}

// A change of an AC's VRF in the front door rebuilds the BD's devmaps: the
// copies take the new VRF's outer path without a route event or a dropped
// copy first.
func TestBumDevmapsFollowAnACsVRFChange(t *testing.T) {
	e := newBumOuterEnv(t)
	altMAC := e.ruleToAnotherTable(t)
	e.h.mapOps.SetBumDevmapSync(e.sync)
	t.Cleanup(func() { e.h.mapOps.SetBumDevmapSync(nil) })

	for _, c := range []struct {
		vrf  uint32
		want net.HardwareAddr
	}{{1, e.gwMAC}, {0, altMAC}, {1, e.gwMAC}} {
		e.setVrf(t, c.vrf) // no SyncBD: the map write rebuilds
		if up, got := e.xdpCopy(t); !bytes.Equal(got, c.want) {
			t.Errorf("after the AC moved to vrf %d: copy sent to %s (plan uplink %d), want %s", c.vrf, got, up, c.want)
		}
	}
}

// A copy whose lookup no longer succeeds asks for a resync, so a stale
// devmap is rebuilt even when the new answer is a drop.
func TestBumEgressDropAsksForResync(t *testing.T) {
	e := newBumOuterEnv(t)
	e.setVrf(t, 1)
	if _, got := e.xdpCopyGateway(t); !bytes.Equal(got, e.gwMAC) {
		t.Fatalf("copy sent to %s, want %s", got, e.gwMAC)
	}
	// Behind the sync's back, the BD's AC goes to vrf 0: its lookup now
	// stops at the VRF table's unreachable default.
	k := IngressACKey{Ifindex: e.tenant, VlanId: bumOuterBDVlan}
	if err := e.h.objs.IngressVrfMap.Put(&k, uint32(0)); err != nil {
		t.Fatal(err)
	}
	e.sync.uplinkResyncRose()
	if _, got := e.xdpCopy(t); got != nil {
		t.Fatalf("copy sent to %s, want it dropped", got)
	}
	if !e.sync.uplinkResyncRose() {
		t.Error("the dropped copy did not ask for a resync (bum_uplink_resync)")
	}
}

// The probe asks once for each VRF an AC device's VLANs are in: two VLANs
// of one port in different VRFs look their peers up differently.
func TestBumProbeAsksEachVRFOfADevice(t *testing.T) {
	h := newXDPBumHelper(t)
	var queries []UplinkQuery
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(q UplinkQuery) (BumUplink, error) {
		queries = append(queries, q)
		return BumUplink{Ifindex: 1, Nexthop: net.ParseIP("fd00::1")}, nil
	}, nil)
	src, _ := ParseIPv6("fc00::1")
	segs, n, _ := ParseSegments([]string{"fc00::200"})
	for _, vlan := range []uint16{10, 20, 30} {
		h.createHeadendL2Entry(1, vlan, src, segs, n, bumTestBD)
	}
	if err := h.mapOps.CreateBdPeer(bumTestBD, 0, &HeadendEntry{
		Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), NumSegments: n, SrcAddr: src, Segments: segs,
	}, [ESILen]byte{}, [IPv6AddrLen]byte{}, false); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: 10}: 1, {Ifindex: 1, VlanId: 20}: 0, {Ifindex: 1, VlanId: 30}: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.SyncBD(bumTestBD); err != nil {
		t.Fatal(err)
	}
	want := []UplinkQuery{{AC: 1, VrfID: 1, Src: src, Dst: segs[0]}, {AC: 1, VrfID: 0, Src: src, Dst: segs[0]}}
	if !slices.Equal(queries, want) {
		t.Errorf("queries = %+v, want one per VRF: %+v", queries, want)
	}
}

// tc takes a BUM copy request from skb->cb only on a device the copies are
// cloned into: the copy device, or the source AC that cb[4] names (without
// a copy device, or one named while the copy was on its way), for that
// AC's own circuit. Elsewhere the bytes are a qdisc's, GRO's or a veth
// peer's, and the frame goes on as it is. A request on that device whose slot does
// not fit in the 16-bit key is dropped, not cut to another slot. The copy
// leaves without the request, so a veth peer's tc does not take it again.
func TestTCBumCopyRequestOnlyOnTheCopyDevice(t *testing.T) {
	e := newBumOuterEnv(t)
	e.setVrf(t, 1)
	req := func(ifindex, slot, src uint32) skBuffCtx {
		return skBuffCtx{Ifindex: ifindex, Cb: [5]uint32{tcCopyMarker, uint32(bumTestBD), slot, bumOuterBDVlan, src}}
	}
	// A request on the source AC for another circuit than the AC's own:
	// another BD, or the VLAN of a circuit with no BD.
	otherBD, otherVlan := req(e.tenant, 0, e.tenant), req(e.tenant, 0, e.tenant)
	otherBD.Cb[1] = uint32(bumTestBD) + 1
	otherVlan.Cb[3] = bumOuterUnicastVlan
	run := func(ctx skBuffCtx) (uint32, []byte, skBuffCtx) {
		t.Helper()
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		overrideDstMAC(pkt, bcast)
		var out skBuffCtx
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1600), Context: ctx, ContextOut: &out, Repeat: 1}
		ret, err := e.h.objs.VinberoTcIngress.Run(&opts)
		if err != nil {
			t.Fatalf("tc test run: %v", err)
		}
		return ret, opts.DataOut[:len(pkt)], out
	}
	frame, _ := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
	overrideDstMAC(frame, bcast)

	for _, c := range []struct {
		name    string
		copyDev uint32
		ctx     skBuffCtx
	}{
		{"on a port that is neither the copy device nor the source AC", e.up, req(e.tenant, 0, e.up)},
		{"on a port that is not the source AC, without a copy device", 0, req(e.up, 0, e.tenant)},
		{"on the source AC for another BD", 0, otherBD},
		{"on the source AC for a circuit with no BD", 0, otherVlan},
	} {
		must(t, "name the copy device", e.h.mapOps.SetTCBumCopyDevice(c.copyDev))
		ret, out, _ := run(c.ctx)
		if ret != uint32(TC_ACT_OK) || !bytes.Equal(out, frame) {
			t.Errorf("%s: tc returned %d with the frame changed %v; want TC_ACT_OK and the frame as it is",
				c.name, ret, !bytes.Equal(out, frame))
		}
	}

	must(t, "name the copy device", e.h.mapOps.SetTCBumCopyDevice(e.up))
	if ret, _, _ := run(req(e.tenant, 0, e.tenant)); ret != tcActRedirect {
		t.Errorf("copy back on its source AC while a copy device is named: tc returned %d, want TC_ACT_REDIRECT", ret)
	}
	if ret, _, _ := run(req(e.up, 1<<16, e.tenant)); ret != uint32(TC_ACT_SHOT) {
		t.Errorf("slot 1<<16: tc returned %d, want TC_ACT_SHOT (slot 0 is the BD's peer)", ret)
	}
	ret, _, out := run(req(e.up, 0, e.tenant))
	if ret != tcActRedirect {
		t.Fatalf("copy on the copy device: tc returned %d, want TC_ACT_REDIRECT", ret)
	}
	if out.Cb[0] != 0 {
		t.Errorf("the copy left with cb[0] %#x, want 0", out.Cb[0])
	}
}

// A tc-mode BUM copy that tc drops on the copy device is counted in
// BUM_TC_COPY_DROP: a slot that does not fit the key, a slot with no peer,
// and a slot whose peer the flood leaves out (an RT2 unicast peer, set
// HeadendFlagFloodExclude).
func TestTCBumCopyDropIsCounted(t *testing.T) {
	e := newBumOuterEnv(t)
	e.setVrf(t, 1)
	must(t, "name the copy device", e.h.mapOps.SetTCBumCopyDevice(e.up))
	src, _ := ParseIPv6("fc00:e01::1")
	segs, n, _ := ParseSegments([]string{bumOuterSID})
	unicast := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: n, SrcAddr: src, Segments: segs, Flags: HeadendFlagFloodExclude,
	}
	must(t, "CreateBdPeer", e.h.mapOps.CreateBdPeer(bumTestBD, 4, unicast, [ESILen]byte{}, [IPv6AddrLen]byte{}, false))
	before := readStatPackets(t, e.h)["BUM_TC_COPY_DROP"]
	for _, slot := range []uint32{1 << 16, 3, 4} {
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.98.0.1"), net.ParseIP("10.97.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		ctx := skBuffCtx{Ifindex: e.up, Cb: [5]uint32{tcCopyMarker, uint32(bumTestBD), slot, bumOuterBDVlan, e.tenant}}
		opts := ebpf.RunOptions{Data: pkt, DataOut: make([]byte, 1600), Context: ctx, ContextOut: &skBuffCtx{}, Repeat: 1}
		ret, err := e.h.objs.VinberoTcIngress.Run(&opts)
		if err != nil {
			t.Fatalf("tc test run: %v", err)
		}
		if ret != uint32(TC_ACT_SHOT) {
			t.Errorf("slot %#x: tc returned %d, want TC_ACT_SHOT", slot, ret)
		}
	}
	if got := readStatPackets(t, e.h)["BUM_TC_COPY_DROP"] - before; got != 3 {
		t.Errorf("BUM_TC_COPY_DROP rose by %d, want 3", got)
	}
}
