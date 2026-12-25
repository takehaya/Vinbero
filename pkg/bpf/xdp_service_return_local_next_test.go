package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// svcLocalEnv is one node that holds a service proxy and the SID its chain
// names next. The service hands packets back on IFACE-IN (ifindex 1, a VLAN
// per circuit).
type svcLocalEnv struct {
	t        *testing.T
	h        *xdpTestHelper
	e        *vrfSelectEnv
	cacheSrc [16]byte
	innerSrc net.IP
	innerDst net.IP
}

type svcLocalResult struct {
	ret      uint32
	out      []byte
	endpoint map[uint32]uint64 // endpoint slot -> invocations
	stats    map[string]uint64
}

func newSvcLocalEnv(t *testing.T) *svcLocalEnv {
	t.Helper()
	s := &svcLocalEnv{t: t, h: newXDPTestHelperWithStats(t), innerSrc: net.ParseIP("10.0.0.9"), innerDst: net.ParseIP(vrfSelDst4)}
	// Forwarding on. Main table: fd00:5e:100::/40 via a resolved gateway
	// (macMain). VRF A: 198.51.100.0/24 via a resolved gateway (macA).
	s.e = newVrfSelectEnv(t)
	s.cacheSrc, _ = ParseIPv6("fd00:5e:1a5::100")
	return s
}

func (s *svcLocalEnv) runOn(pkt []byte, onCircuit bool) svcLocalResult {
	s.t.Helper()
	if err := s.h.mapOps.ResetStats(); err != nil {
		s.t.Fatal(err)
	}
	if err := s.h.mapOps.ResetSlotStats(MapTypeEndpoint); err != nil {
		s.t.Fatal(err)
	}
	var ret uint32
	var out []byte
	if onCircuit {
		ret, out = s.h.runOnIfindex(pkt, 1)
	} else {
		ret, out = s.h.run(pkt)
	}
	return svcLocalResult{ret, out, slotCounts(s.t, s.h, MapTypeEndpoint), readStatPackets(s.t, s.h)}
}

// decapsulatedInVRFA: End.DT4 ran once and forwarded the bare IPv4 packet in
// its VRF.
func (s *svcLocalEnv) decapsulatedInVRFA(r svcLocalResult) bool {
	return r.ret == XDP_REDIRECT && len(r.out) >= ethHeaderLen+ipv4HeaderLen &&
		bytes.Equal(r.out[0:6], s.e.macA) &&
		binary.BigEndian.Uint16(r.out[12:14]) == 0x0800 &&
		bytes.Equal(r.out[ethHeaderLen+16:ethHeaderLen+20], s.innerDst.To4()) &&
		r.endpoint[uint32(actionEndDT4)] == 1
}

func (s *svcLocalEnv) describe(r svcLocalResult) string {
	str := fmt.Sprintf("action %d, %d bytes", r.ret, len(r.out))
	if r.ret == XDP_REDIRECT {
		str += ", next hop " + s.e.table(r.ret, r.out)
	}
	return str + fmt.Sprintf(", endpoint slots %v, ENCAP_FIB_DROP %d, LOCAL_HANDOFF_DROP %d",
		r.endpoint, r.stats["ENCAP_FIB_DROP"], r.stats["LOCAL_HANDOFF_DROP"])
}

func (s *svcLocalEnv) bindAS(vlan uint16, mask uint8, segs ...string) {
	s.t.Helper()
	list, n, err := ParseSegments(segs)
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.h.mapOps.CreateServiceIngress(1, vlan, &ServiceIngressEntry{
		Behavior: SvcRetAS, InnerTypeMask: mask,
		Encap: HeadendEntry{Mode: modeHEncaps, NumSegments: n, SrcAddr: s.cacheSrc, Segments: list},
	}); err != nil {
		s.t.Fatalf("create service ingress: %v", err)
	}
}

// bindAD binds an End.AD circuit with the cache row the forward direction
// writes for a chain [End.AD, seg]: outer IPv6 + SRH with the segment list
// advanced, DA = seg.
func (s *svcLocalEnv) bindAD(vlan uint16, seg string) {
	s.t.Helper()
	sid, _ := ParseIPv6(seg)
	if _, err := s.h.mapOps.CreateServiceIngress(1, vlan, &ServiceIngressEntry{
		Behavior: SvcRetAD, InnerTypeMask: SvcInnerIPv4,
	}); err != nil {
		s.t.Fatalf("create service ingress: %v", err)
	}
	ad := AdCacheVal{HdrLen: 64, Valid: 1}
	ad.Hdr[0] = 0x60
	ad.Hdr[6], ad.Hdr[7] = 43, 64
	copy(ad.Hdr[8:24], s.cacheSrc[:])
	copy(ad.Hdr[24:40], sid[:])
	copy(ad.Hdr[40:48], []byte{4, 2, 4, 0, 0, 0, 0, 0}) // IPIP, 2 x 8 bytes, type 4, SL 0
	copy(ad.Hdr[48:64], sid[:])
	if err := s.h.objs.AdCacheMap.Put(&ServiceIngressKey{Ifindex: 1, VlanId: vlan}, &ad); err != nil {
		s.t.Fatal(err)
	}
}

func (s *svcLocalEnv) bindAM(vlan uint16) {
	s.t.Helper()
	if _, err := s.h.mapOps.CreateServiceIngress(1, vlan, &ServiceIngressEntry{
		Behavior: SvcRetAM, InnerTypeMask: SvcInnerIPv6,
	}); err != nil {
		s.t.Fatalf("create service ingress: %v", err)
	}
}

// returnedIPv4 is the inner IPv4 packet the service hands back on an AS or
// AD circuit.
func (s *svcLocalEnv) returnedIPv4(vlan uint16) []byte {
	s.t.Helper()
	pkt, err := buildVlanTaggedIPv4Packet(vlan, s.innerSrc.To4(), s.innerDst.To4())
	if err != nil {
		s.t.Fatal(err)
	}
	return pkt
}

// returnedAM is what an End.AM service hands back for the chain
// [End.AM, sid]: the forward direction left SL 0 and DA = Segment List[0]
// = sid, which de-masquerading keeps.
func (s *svcLocalEnv) returnedAM(vlan uint16, sid string) []byte {
	s.t.Helper()
	pkt, err := buildSRv6PacketWithInnerIPv4(net.ParseIP("fd00:1:1::1"), net.ParseIP(sid),
		[]net.IP{net.ParseIP(sid), net.ParseIP("fd00:77:9::a")}, 0, s.innerSrc, s.innerDst)
	if err != nil {
		s.t.Fatal(err)
	}
	return withVlanTag(pkt, vlan)
}

// The next segment after a service proxy's return is a SID of the same
// node: [End.AS, End.DT4], [End.AD, End.DT4] and [End.AM, End.DT4] on one PE
// run the End.DT4, whatever the FIB holds for the SID.
func TestXDPServiceReturnNextSegmentIsLocalSID(t *testing.T) {
	s := newSvcLocalEnv(t)
	h := s.h

	const (
		sidRouted    = "fd00:5e:1d4::4" // covered by a route with a resolved next hop
		sidNoRoute   = "fd00:77:1::4"   // no route at all
		sidOnLo      = "fd00:77:2::4"   // an address of lo (local table)
		sidBlackhole = "fd00:77:3::4"   // blackhole route for the locator
	)
	for _, sid := range []string{sidRouted, sidNoRoute, sidOnLo, sidBlackhole} {
		h.createSidFunctionWithVRF(sid+"/128", actionEndDT4, s.e.vrfA)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	onLo := &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP(sidOnLo), Mask: net.CIDRMask(128, 128)}, Flags: unix.IFA_F_NODAD}
	if err := netlink.AddrAdd(lo, onLo); err != nil {
		t.Fatalf("add %s to lo: %v", sidOnLo, err)
	}
	t.Cleanup(func() { _ = netlink.AddrDel(lo, onLo) })
	_, bhNet, _ := net.ParseCIDR("fd00:77:3::/64")
	bh := &netlink.Route{Dst: bhNet, Type: unix.RTN_BLACKHOLE}
	if err := netlink.RouteAdd(bh); err != nil {
		t.Fatalf("add blackhole route: %v", err)
	}
	t.Cleanup(func() { _ = netlink.RouteDel(bh) })

	cases := []struct{ name, sid string }{
		{"route via a resolved gateway", sidRouted},
		{"no route", sidNoRoute},
		{"address of lo", sidOnLo},
		{"blackhole route", sidBlackhole},
	}
	proxies := []struct {
		name string
		bind func(vlan uint16, sid string)
		pkt  func(vlan uint16, sid string) []byte
	}{
		{"End.AS", func(vlan uint16, sid string) { s.bindAS(vlan, SvcInnerIPv4, sid) },
			func(vlan uint16, _ string) []byte { return s.returnedIPv4(vlan) }},
		{"End.AD", s.bindAD, func(vlan uint16, _ string) []byte { return s.returnedIPv4(vlan) }},
		{"End.AM", func(vlan uint16, _ string) { s.bindAM(vlan) }, s.returnedAM},
	}
	vlan := uint16(30)
	for _, p := range proxies {
		for _, c := range cases {
			vlan++
			t.Run(p.name+", next SID End.DT4 with "+c.name, func(t *testing.T) {
				p.bind(vlan, c.sid)
				r := s.runOn(p.pkt(vlan, c.sid), true)
				if !s.decapsulatedInVRFA(r) {
					t.Errorf("End.DT4 %s did not run on the returned packet: %s", c.sid, s.describe(r))
				}
			})
		}
	}

	// An Ethernet circuit wraps the whole frame; the next SID is an End of
	// this node, then a segment of another node.
	t.Run("End.AS on an Ethernet circuit, next SID End", func(t *testing.T) {
		const end, remote = "fd00:77:8::e", "fd00:5e:1ee::9"
		h.createSidFunction(end+"/128", actionEnd)
		s.bindAS(60, SvcInnerEthernet, end, remote)
		r := s.runOn(s.returnedIPv4(60), true)
		if r.ret != XDP_REDIRECT || !bytes.Equal(r.out[0:6], s.e.macMain) ||
			!outPktDA(t, r.out).Equal(net.ParseIP(remote)) || r.endpoint[uint32(actionEnd)] != 1 {
			t.Errorf("want End to run and redirect to %s by the main table: %s", remote, s.describe(r))
		}
	})

	// A circuit that is an AC of a tenant VRF reaches no local SID: the
	// return path looks the next SID up in the FIB as before.
	for i, p := range proxies {
		cv := uint16(70 + i)
		t.Run(p.name+" on a tenant circuit keeps the FIB lookup", func(t *testing.T) {
			if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = h.mapOps.SetIngressPolicy(false, false, 0) })
			if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1, VlanId: cv}: 1}); err != nil {
				t.Fatal(err)
			}
			p.bind(cv, sidRouted)
			r := s.runOn(p.pkt(cv, sidRouted), true)
			if r.ret != XDP_REDIRECT || !bytes.Equal(r.out[0:6], s.e.macMain) ||
				!outPktDA(t, r.out).Equal(net.ParseIP(sidRouted)) || len(r.endpoint) != 0 {
				t.Errorf("want the SRv6 packet to %s redirected by the main table and no endpoint slot run: %s",
					sidRouted, s.describe(r))
			}
		})
	}

	// A next SID that cannot run here is dropped and counted.
	const held, empty = "fd00:77:4::4", "fd00:77:5::5"
	if err := h.objs.SidFunctionMap.Put(mustKey(t, held+"/128"), &heldSidEntry); err != nil {
		t.Fatal(err)
	}
	// An action whose slot has no program: the hand-off fails as it does at
	// the tail-call limit.
	if err := h.objs.SidFunctionMap.Put(mustKey(t, empty+"/128"),
		&SidFunctionEntry{Action: uint8(EndpointPluginBase + 7)}); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct{ name, sid string }{{"held", held}, {"with an empty slot", empty}} {
		cv := uint16(80 + i)
		t.Run("End.AS, next SID "+c.name, func(t *testing.T) {
			s.bindAS(cv, SvcInnerIPv4, c.sid)
			r := s.runOn(s.returnedIPv4(cv), true)
			if r.ret != XDP_DROP || r.stats["LOCAL_HANDOFF_DROP"] != 1 || r.stats["ENCAP_FIB_DROP"] != 0 {
				t.Errorf("want XDP_DROP counted as LOCAL_HANDOFF_DROP: %s", s.describe(r))
			}
		})
	}
	t.Run("End, next SID with an empty slot", func(t *testing.T) {
		const end = "fd00:77:8::f"
		h.createSidFunction(end+"/128", actionEnd)
		pkt, err := buildSRv6Packet(net.ParseIP("fd00:1:1::1"), net.ParseIP(end),
			[]net.IP{net.ParseIP(empty), net.ParseIP(end)}, 1)
		if err != nil {
			t.Fatal(err)
		}
		r := s.runOn(pkt, false)
		if r.ret != XDP_DROP || r.stats["LOCAL_HANDOFF_DROP"] != 1 || r.endpoint[uint32(actionEnd)] != 1 {
			t.Errorf("want XDP_DROP counted as LOCAL_HANDOFF_DROP after End ran: %s", s.describe(r))
		}
	})
}
