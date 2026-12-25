package gobgp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const (
	ipProtoEthernet = 143
	evpnUSIDModeRed = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
)

type evpnUSIDPeer struct {
	objs    *bpf.BpfObjects
	mapOps  *bpf.MapOperations
	locMgr  *locator.Manager
	exp     *export.EVPNExporter
	applier *apply.Applier
	session *gobgp.Session
	locBase [16]byte
}

func startEVPNUSIDPeer(
	t *testing.T,
	asn uint32,
	routerID string,
	listenPort int32,
	loc locator.Locator,
	bdID uint16,
	rt string,
	nextHop string,
) *evpnUSIDPeer {
	t.Helper()
	ctx := context.Background()

	objs, err := bpf.ReadCollection(map[string]any{"enable_stats": uint8(1)}, nil)
	if err != nil {
		t.Fatalf("load BPF collection (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mapOps := bpf.NewMapOperations(objs)

	locMgr := locator.NewManager()
	locCopy := loc
	if err := locMgr.Add(&locCopy); err != nil {
		t.Fatalf("locator Add(%s): %v", loc.Name, err)
	}

	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-usid", vrf.Bridge{Name: "br-usid", BdID: bdID, Ifindex: 0}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName:        "evi-usid",
		VRFID:          1,
		VRFSaved:       true,
		RD:             rt,
		DefaultLocator: loc.Name,
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{
				{RT: rt, Direction: vrfbgp.DirectionBoth},
			}},
		},
	}); err != nil {
		t.Fatalf("vrf Bind: %v", err)
	}

	applier := apply.NewApplier(mapOps, locMgr, vm, noFIB{}, loc.Name, asn, zap.NewNop())

	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{
		LocalASN: asn, RouterID: routerID, ListenPort: listenPort,
	}); err != nil {
		t.Fatalf("session Start: %v", err)
	}
	t.Cleanup(func() { _ = sess.Stop(ctx) })
	subscribeE2E(t, sess, func(ev bgp.RouteEvent) {
		if ev.Source.IsLocal() {
			return
		}
		applier.Apply(ev)
	})

	exp := export.NewEVPNExporter(sess, mapOps, locMgr, nextHop, zap.NewNop())
	t.Cleanup(exp.Close)

	return &evpnUSIDPeer{
		objs:    objs,
		mapOps:  mapOps,
		locMgr:  locMgr,
		exp:     exp,
		applier: applier,
		session: sess,
		locBase: loc.Prefix.Masked().Addr().As16(),
	}
}

func waitTwoSessionsEstablished(t *testing.T, s1, s2 *gobgp.Session) {
	t.Helper()
	ctx := context.Background()
	waitFor(t, "both GoBGP sessions ESTABLISHED", 30*time.Second, func() bool {
		p1, err1 := s1.Peers(ctx)
		p2, err2 := s2.Peers(ctx)
		return err1 == nil && err2 == nil &&
			len(p1) == 1 && len(p2) == 1 &&
			p1[0].SessionState == "established" &&
			p2[0].SessionState == "established"
	})
}

func buildVlanTaggedIPv4Frame(t *testing.T, vlanID uint16, srcMAC, dstMAC net.HardwareAddr) []byte {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeDot1Q,
	}
	vlan := &layers.Dot1Q{
		VLANIdentifier: vlanID,
		Type:           layers.EthernetTypeIPv4,
	}
	ip4 := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 64,
		Protocol: layers.IPProtocolICMPv4,
		SrcIP:    net.IPv4(10, 0, 1, 2).To4(),
		DstIP:    net.IPv4(10, 0, 1, 1).To4(),
	}
	icmp := &layers.ICMPv4{
		TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
		Id:       42, Seq: 1,
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, vlan, ip4, icmp, gopacket.Payload(make([]byte, 32))); err != nil {
		t.Fatalf("serialize frame: %v", err)
	}
	return buf.Bytes()
}

// statPackets returns the packets the data plane counted under name.
func statPackets(t *testing.T, m *bpf.MapOperations, name string) uint64 {
	t.Helper()
	stats, err := m.ReadStats()
	if err != nil {
		t.Fatalf("ReadStats: %v", err)
	}
	for _, s := range stats {
		if s.Name == name {
			return s.Packets
		}
	}
	t.Fatalf("no counter %s", name)
	return 0
}

// TestE2E_EVPNUSID_RoundTripAndDataPlane exercises the full EVPN uSID pipeline
// across F3216, F4816, and F3232 with two live in-process GoBGP sessions and
// two live BPF collections:
//  1. PE1 and PE2 allocate End.DT2U/End.DT2M uSIDs via EVPNExporter.ApplyBD and
//     exchange RT1 (per-ES + per-EVI), RT2, and RT3 over real BGP/TCP.
//  2. Both PEs install H_ENCAPS_L2_RED peers, aliasing ECMP groups, and ES
//     triggers in real BPF maps with /48 (F3216) or /64 (F4816/F3232) RemoteSrc.
//  3. BPF_PROG_TEST_RUN on PE2 encapsulates a VLAN frame via H.Encaps.L2.Red
//     (no SRH, outer IPv6 nexthdr == IPPROTO_ETHERNET).
//  4. BPF_PROG_TEST_RUN on PE1 decapsulates via End.DT2 (no SRH), matches
//     bd_peer_reverse_map on PE2's masked locator source, and learns the remote
//     inner source MAC.
//  5. BPF_PROG_TEST_RUN on PE1 verifies End.DT2M (no SRH) split-horizon drops
//     BUM from a shared-ESI peer and lets BUM from an unattached ESI reach the
//     flood.
func TestE2E_EVPNUSID_RoundTripAndDataPlane(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name      string
		pe1Port   int32
		pe2Port   int32
		bdID      uint16
		vlanID    uint16
		rt        string
		loc1      locator.Locator
		loc2      locator.Locator
		structure bgp.SIDStructure
	}{
		{
			name: "F3216", pe1Port: 10271, pe2Port: 10272, bdID: 301, vlanID: 301, rt: "65000:301",
			loc1: locator.Locator{
				Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:aa11:b001::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			loc2: locator.Locator{
				Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:aa22:b002::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		},
		{
			name: "F4816", pe1Port: 10273, pe2Port: 10274, bdID: 302, vlanID: 302, rt: "65000:302",
			loc1: locator.Locator{
				Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:aa11:bbbb:c001::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			loc2: locator.Locator{
				Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:aa22:bbbb:c002::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			structure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
		},
		{
			name: "F3232", pe1Port: 10275, pe2Port: 10276, bdID: 303, vlanID: 303, rt: "65000:303",
			loc1: locator.Locator{
				Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:aa11:b001:c001::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10000, FunctionAutoEnd: 0x1ffff,
			},
			loc2: locator.Locator{
				Name: "LOC2", Prefix: netip.MustParsePrefix("fd00:aa22:b002:c002::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, Behavior: locator.BehaviorUSID,
				FunctionAutoStart: 0x10000, FunctionAutoEnd: 0x1ffff,
			},
			structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pe1 := startEVPNUSIDPeer(t, 65001, "10.0.1.1", tc.pe1Port, tc.loc1, tc.bdID, tc.rt, "2001:db8::1")
			pe2 := startEVPNUSIDPeer(t, 65002, "10.0.1.2", tc.pe2Port, tc.loc2, tc.bdID, tc.rt, "2001:db8::2")

			if err := pe1.session.AddPeer(ctx, bgp.PeerConfig{
				Neighbor: "127.0.0.2", LocalAddress: "127.0.0.1", PeerASN: 65002,
				Passive: true, HoldTimeSec: 90, KeepaliveSec: 30,
				Families: []bgp.Family{bgp.FamilyEVPN},
			}); err != nil {
				t.Fatalf("PE1 AddPeer: %v", err)
			}
			if err := pe2.session.AddPeer(ctx, bgp.PeerConfig{
				Neighbor: "127.0.0.1", LocalAddress: "127.0.0.2", RemotePort: uint16(tc.pe1Port),
				PeerASN: 65001, HoldTimeSec: 90, KeepaliveSec: 30,
				Families: []bgp.Family{bgp.FamilyEVPN},
			}); err != nil {
				t.Fatalf("PE2 AddPeer: %v", err)
			}
			waitTwoSessionsEstablished(t, pe1.session, pe2.session)

			// Enable BD on both PEs: mints real /128 End.DT2U & End.DT2M uSIDs and advertises RT3.
			b1 := vrfbgp.Binding{
				VRFName: "evi-usid", VRFID: 1, VRFSaved: true, RD: "65001:300", DefaultLocator: tc.loc1.Name,
				Families: map[bgp.Family]vrfbgp.FamilyPolicy{
					bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: tc.rt, Direction: vrfbgp.DirectionBoth}}},
				},
			}
			if _, err := pe1.exp.ApplyBD(b1, tc.bdID, 0); err != nil {
				t.Fatalf("PE1 ApplyBD: %v", err)
			}
			b2 := b1
			b2.RD, b2.DefaultLocator = "65002:300", tc.loc2.Name
			if _, err := pe2.exp.ApplyBD(b2, tc.bdID, 0); err != nil {
				t.Fatalf("PE2 ApplyBD: %v", err)
			}

			pe1SIDs := pe1.exp.SIDsForBD(tc.bdID)
			pe2SIDs := pe2.exp.SIDsForBD(tc.bdID)
			pe1DT2U := netip.MustParsePrefix(pe1SIDs[0]).Addr().As16()
			pe1DT2M := netip.MustParsePrefix(pe1SIDs[1]).Addr().As16()
			pe2DT2U := netip.MustParsePrefix(pe2SIDs[0]).Addr().As16()

			// Advertise local MACs (RT2) from both PEs, plus per-ES & per-EVI RT1 from PE1.
			macPE1 := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
			macPE2 := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}
			macLearned := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x99}
			esiAlias := [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x01}

			// Install local FDB entries (as the Linux bridge FDB watcher does) before
			// OnLocalMAC, because MapOperations satisfies localMACChecker.
			if err := pe1.mapOps.CreateFdb(tc.bdID, macPE1, &bpf.FdbEntry{IsRemote: 0, Oif: 1, BdId: tc.bdID}); err != nil {
				t.Fatalf("PE1 CreateFdb local macPE1: %v", err)
			}
			if err := pe2.mapOps.CreateFdb(tc.bdID, macPE2, &bpf.FdbEntry{IsRemote: 0, Oif: 1, BdId: tc.bdID}); err != nil {
				t.Fatalf("PE2 CreateFdb local macPE2: %v", err)
			}
			pe1.exp.OnLocalMAC(tc.bdID, macPE1, true)
			pe2.exp.OnLocalMAC(tc.bdID, macPE2, true)

			if err := pe1.session.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: "65001:301", RTs: []string{tc.rt},
				ESI: esiAlias, EthernetTag: bgp.EVPNMaxEthernetTag, NextHop: "2001:db8::1",
			}); err != nil {
				t.Fatalf("PE1 Push per-ES RT1: %v", err)
			}
			if err := pe1.session.PushEVPNEthernetAD(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeEthernetAD, RD: "65001:301", RTs: []string{tc.rt},
				ESI: esiAlias, EthernetTag: 0, SRv6SID: netip.MustParsePrefix(pe1SIDs[0]).Addr().String(),
				SIDStructure: tc.structure, NextHop: "2001:db8::1",
			}); err != nil {
				t.Fatalf("PE1 Push per-EVI RT1: %v", err)
			}

			// Verify PE2 received RT2 (H_ENCAPS_L2_RED), RT3 (H_ENCAPS_L2_RED), and RT1 aliasing (H_ENCAPS_L2_RED).
			var fdbOnPE2 *bpf.FdbEntry
			waitFor(t, "PE2 installs PE1 MAC in fdb_map", 15*time.Second, func() bool {
				e, err := pe2.mapOps.GetFdb(tc.bdID, macPE1)
				if err != nil {
					return false
				}
				fdbOnPE2 = e
				return true
			})
			peerOnPE2, err := pe2.mapOps.GetBdPeer(tc.bdID, fdbOnPE2.PeerIndex)
			if err != nil {
				t.Fatalf("PE2 GetBdPeer(%d): %v", fdbOnPE2.PeerIndex, err)
			}
			if peerOnPE2.Mode != evpnUSIDModeRed || peerOnPE2.Segments[0] != pe1DT2U || peerOnPE2.SrcAddr != pe2.locBase {
				t.Fatalf("PE2 RT2 peer = {mode:%d seg0:%v src:%v}, want {mode:%d seg0:%v src:%v}",
					peerOnPE2.Mode, peerOnPE2.Segments[0], peerOnPE2.SrcAddr, evpnUSIDModeRed, pe1DT2U, pe2.locBase)
			}

			var floodPeerOnPE2 *bpf.HeadendEntry
			waitFor(t, "PE2 installs PE1 RT3 flood peer", 15*time.Second, func() bool {
				for i := uint16(0); i < bpf.MaxBumNexthops; i++ {
					p, err := pe2.mapOps.GetBdPeer(tc.bdID, i)
					if err == nil && p.Segments[0] == pe1DT2M {
						floodPeerOnPE2 = p
						return true
					}
				}
				return false
			})
			if floodPeerOnPE2.Mode != evpnUSIDModeRed {
				t.Errorf("PE2 RT3 flood peer mode = %d, want H_ENCAPS_L2_RED", floodPeerOnPE2.Mode)
			}

			var esPeerOnPE2 *bpf.HeadendEntry
			waitFor(t, "PE2 installs PE1 RT1 aliasing ES peer", 15*time.Second, func() bool {
				for i := uint16(bpf.EsPeerIndexBase); i < bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd; i++ {
					p, err := pe2.mapOps.GetBdPeer(tc.bdID, i)
					if err == nil && p.GroupId != 0 {
						esPeerOnPE2 = p
						return true
					}
				}
				return false
			})
			if esPeerOnPE2.Mode != evpnUSIDModeRed {
				t.Errorf("PE2 RT1 ES trigger mode = %d, want H_ENCAPS_L2_RED", esPeerOnPE2.Mode)
			}
			esInfo, esPaths, err := pe2.mapOps.GetEcmpGroup(esPeerOnPE2.GroupId)
			if err != nil {
				t.Fatalf("PE2 GetEcmpGroup: %v", err)
			}
			if esInfo == nil || len(esPaths) != 1 || esPaths[0].Mode != evpnUSIDModeRed {
				t.Fatalf("PE2 RT1 ECMP group = %+v paths=%+v, want 1 H_ENCAPS_L2_RED path", esInfo, esPaths)
			}

			// Verify PE1 received PE2's RT2 (populating bd_peer_reverse_map with PE2's /48 or /64 locator base).
			var fdbOnPE1 *bpf.FdbEntry
			waitFor(t, "PE1 installs PE2 MAC in fdb_map", 15*time.Second, func() bool {
				e, err := pe1.mapOps.GetFdb(tc.bdID, macPE2)
				if err != nil {
					return false
				}
				fdbOnPE1 = e
				return true
			})
			pe2PeerIdxOnPE1 := fdbOnPE1.PeerIndex
			peerOnPE1, err := pe1.mapOps.GetBdPeer(tc.bdID, pe2PeerIdxOnPE1)
			if err != nil || peerOnPE1.Mode != evpnUSIDModeRed || peerOnPE1.Segments[0] != pe2DT2U {
				t.Fatalf("PE1 RT2 peer = %+v err=%v, want H_ENCAPS_L2_RED -> %v", peerOnPE1, err, pe2DT2U)
			}

			// Configure PE2's ingress L2 AC so VinberoMain runs l2_headend on our VLAN frame.
			acEntry := &bpf.HeadendEntry{
				Mode: evpnUSIDModeRed, NumSegments: 1, SrcAddr: pe2.locBase, BdId: tc.bdID,
			}
			acEntry.Segments[0] = pe1DT2U
			for _, ifidx := range []uint32{0, 1} {
				if err := pe2.mapOps.CreateHeadendL2(ifidx, tc.vlanID, acEntry, [bpf.ESILen]byte{}); err != nil {
					t.Fatalf("PE2 CreateHeadendL2(%d): %v", ifidx, err)
				}
			}

			// Step 1 (TX H.Encaps.L2.Red): run VLAN frame through PE2's real XDP program.
			innerFrame := buildVlanTaggedIPv4Frame(t, tc.vlanID, macLearned, macPE1)
			txOpts := ebpf.RunOptions{Data: innerFrame, DataOut: make([]byte, 1500), Repeat: 1}
			txRet, err := pe2.objs.VinberoMain.Run(&txOpts)
			if err != nil {
				t.Fatalf("PE2 BPF_PROG_TEST_RUN: %v", err)
			}
			if txRet != bpf.XDP_DROP && txRet != bpf.XDP_REDIRECT {
				t.Fatalf("PE2 encap action = %d, want XDP_DROP or XDP_REDIRECT", txRet)
			}
			encapPkt := txOpts.DataOut
			if len(encapPkt) != ethHeaderLen+ipv6HeaderLen+len(innerFrame) {
				t.Fatalf("H.Encaps.L2.Red no-SRH len = %d, want %d", len(encapPkt), ethHeaderLen+ipv6HeaderLen+len(innerFrame))
			}
			if et := binary.BigEndian.Uint16(encapPkt[12:14]); et != 0x86DD {
				t.Fatalf("outer EtherType = %#04x, want 0x86DD", et)
			}
			if nh := encapPkt[ethHeaderLen+6]; nh != ipProtoEthernet {
				t.Fatalf("outer IPv6 nexthdr = %d, want %d (IPPROTO_ETHERNET, no SRH)", nh, ipProtoEthernet)
			}
			if !bytes.Equal(encapPkt[ethHeaderLen+8:ethHeaderLen+24], pe2.locBase[:]) {
				t.Errorf("outer IPv6 src = %x, want PE2 locator base %x", encapPkt[ethHeaderLen+8:ethHeaderLen+24], pe2.locBase)
			}
			if !bytes.Equal(encapPkt[ethHeaderLen+24:ethHeaderLen+40], pe1DT2U[:]) {
				t.Errorf("outer IPv6 dst = %x, want PE1 End.DT2U uSID %x", encapPkt[ethHeaderLen+24:ethHeaderLen+40], pe1DT2U)
			}

			// Step 2 (RX End.DT2 no-SRH decap + bd_peer_reverse_map MAC learning): feed PE2's
			// encapsulated no-SRH packet into PE1's real XDP program.
			rxOpts := ebpf.RunOptions{Data: encapPkt, DataOut: make([]byte, 1500), Repeat: 1}
			rxRet, err := pe1.objs.VinberoMain.Run(&rxOpts)
			if err != nil {
				t.Fatalf("PE1 End.DT2 BPF_PROG_TEST_RUN: %v", err)
			}
			if rxRet != bpf.XDP_REDIRECT {
				t.Fatalf("PE1 End.DT2 action = %d, want XDP_REDIRECT", rxRet)
			}
			if !bytes.Equal(rxOpts.DataOut, innerFrame) {
				t.Errorf("PE1 End.DT2 decapsulated frame does not match original inner Ethernet frame")
			}
			learnedFdb, err := pe1.mapOps.GetFdb(tc.bdID, macLearned)
			if err != nil {
				t.Fatalf("PE1 did not learn remote MAC via bd_peer_reverse_map (RemoteSrc mismatch?): %v", err)
			}
			if learnedFdb.IsRemote != 1 || learnedFdb.PeerIndex != pe2PeerIdxOnPE1 {
				t.Errorf("learned FDB = %+v, want IsRemote=1 PeerIndex=%d", learnedFdb, pe2PeerIdxOnPE1)
			}

			// Step 3 (RX End.DT2M no-SRH forward vs split-horizon drop):
			// Build a no-SRH BUM packet toward PE1's End.DT2M uSID from PE2's locator base.
			bumFrame := buildVlanTaggedIPv4Frame(t, tc.vlanID, macPE2, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			bumEncap := make([]byte, ethHeaderLen+ipv6HeaderLen+len(bumFrame))
			copy(bumEncap[:ethHeaderLen+ipv6HeaderLen], encapPkt[:ethHeaderLen+ipv6HeaderLen])
			copy(bumEncap[ethHeaderLen+24:ethHeaderLen+40], pe1DT2M[:])
			binary.BigEndian.PutUint16(bumEncap[ethHeaderLen+4:ethHeaderLen+6], uint16(len(bumFrame)))
			copy(bumEncap[ethHeaderLen+ipv6HeaderLen:], bumFrame)

			// Before local ES attachment: End.DT2M decapsulates and floods. The BD has
			// neither a bridge nor a port map here, so the flood itself drops the frame
			// (L2_NO_FLOOD_DROP), not the split-horizon filter in front of it.
			bumFloodOpts := ebpf.RunOptions{Data: bumEncap, DataOut: make([]byte, 1500), Repeat: 1}
			bumFloodRet, err := pe1.objs.VinberoMain.Run(&bumFloodOpts)
			if err != nil {
				t.Fatalf("PE1 End.DT2M flood BPF_PROG_TEST_RUN: %v", err)
			}
			flooded, filtered := statPackets(t, pe1.mapOps, "L2_NO_FLOOD_DROP"), statPackets(t, pe1.mapOps, "SPLIT_HORIZON_RX")
			if bumFloodRet != bpf.XDP_DROP || flooded != 1 || filtered != 0 {
				t.Fatalf("PE1 End.DT2M (single-homed) action = %d, flooded %d, split-horizon %d; want XDP_DROP at the flood (1, 0)",
					bumFloodRet, flooded, filtered)
			}
			if !bytes.Equal(bumFloodOpts.DataOut, bumFrame) {
				t.Errorf("PE1 End.DT2M decapsulated BUM frame does not match original")
			}

			// Attach esiSH locally on PE1 and advertise an RT2 from PE2 with esiSH so PE1's
			// bd_peer_reverse_map[{bdID, pe2.locBase}] carries esiSH -> split-horizon drops BUM.
			esiSH := [bpf.ESILen]byte{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x01}
			if err := pe1.mapOps.CreateEsi(esiSH, bpf.NewEsiEntry(bpf.EsiConfig{LocalAttached: true})); err != nil {
				t.Fatalf("PE1 CreateEsi: %v", err)
			}
			macSH := net.HardwareAddr{0x02, 0xcc, 0x00, 0x00, 0x00, 0x03}
			if err := pe2.session.PushEVPNMac(ctx, bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: "65002:305", RTs: []string{tc.rt},
				ESI: esiSH, MAC: macSH.String(),
				SRv6SID: netip.MustParsePrefix(pe2SIDs[0]).Addr().String(), SIDStructure: tc.structure,
				NextHop: "2001:db8::2",
			}); err != nil {
				t.Fatalf("PE2 PushEVPNMac(esiSH): %v", err)
			}
			waitFor(t, "PE1 installs PE2 ESI RT2 into fdb_map & reverse map", 15*time.Second, func() bool {
				e, err := pe1.mapOps.GetFdb(tc.bdID, macSH)
				return err == nil && e.Esi == esiSH
			})

			bumDropOpts := ebpf.RunOptions{Data: bumEncap, DataOut: make([]byte, 1500), Repeat: 1}
			bumDropRet, err := pe1.objs.VinberoMain.Run(&bumDropOpts)
			if err != nil {
				t.Fatalf("PE1 End.DT2M split-horizon BPF_PROG_TEST_RUN: %v", err)
			}
			flooded, filtered = statPackets(t, pe1.mapOps, "L2_NO_FLOOD_DROP"), statPackets(t, pe1.mapOps, "SPLIT_HORIZON_RX")
			if bumDropRet != bpf.XDP_DROP || flooded != 1 || filtered != 1 {
				t.Errorf("PE1 End.DT2M split-horizon action = %d, flooded %d, split-horizon %d; want XDP_DROP before the flood (1, 1)",
					bumDropRet, flooded, filtered)
			}
		})
	}
}
