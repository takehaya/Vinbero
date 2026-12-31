package bpf

import (
	"bytes"
	"encoding/binary"
	"net"
	"slices"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

const circuitVlanSID = "fd00:1:100::10"

// encapInnerFrame wraps the Ethernet frame inner in the outer Ethernet,
// IPv6 and SRH (one segment, SL 0) of an L2 frame a remote PE sends to sid.
func encapInnerFrame(tb testing.TB, src, sid string, inner []byte) []byte {
	tb.Helper()
	eth := newTestEthernet(layers.EthernetTypeIPv6)
	ip6 := &layers.IPv6{
		Version: 6, SrcIP: net.ParseIP(src), DstIP: net.ParseIP(sid),
		NextHeader: layers.IPProtocol(43), HopLimit: 64,
	}
	srh := []byte{143, 2, 4, 0, 0, 0, 0, 0}
	srh = append(srh, net.ParseIP(sid).To16()...)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true}
	payload := append(srh, inner...)
	if err := gopacket.SerializeLayers(buf, opts, eth, ip6, gopacket.Payload(payload)); err != nil {
		tb.Fatalf("serialize: %v", err)
	}
	return buf.Bytes()
}

// innerFrame is an IPv4 frame from 02:00:00:00:00:01 to dst, with an
// 802.1Q tag of vlan when tagged.
func innerFrame(tb testing.TB, dst net.HardwareAddr, tagged bool, vlan uint16) []byte {
	tb.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: dst, EthernetType: layers.EthernetTypeIPv4}
	ls := []gopacket.SerializableLayer{eth}
	if tagged {
		eth.EthernetType = layers.EthernetTypeDot1Q
		ls = append(ls, &layers.Dot1Q{VLANIdentifier: vlan, Type: layers.EthernetTypeIPv4})
	}
	ip4 := &layers.IPv4{
		Version: 4, IHL: 5, TTL: 63, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("10.10.0.10").To4(), DstIP: net.ParseIP("10.20.0.20").To4(),
	}
	udp := &layers.UDP{SrcPort: 1000, DstPort: 2000}
	if err := udp.SetNetworkLayerForChecksum(ip4); err != nil {
		tb.Fatalf("checksum layer: %v", err)
	}
	ls = append(ls, ip4, udp, gopacket.Payload(newTestPayload(64)))
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ls...); err != nil {
		tb.Fatalf("serialize: %v", err)
	}
	return buf.Bytes()
}

// BenchmarkEndDT2ULocalHit: End.DT2U to a MAC behind a local port, whose
// circuit is untagged or VLAN 200, with the inner frame tagged or not.
func BenchmarkEndDT2ULocalHit(b *testing.B) {
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	for _, tc := range []struct {
		name   string
		vlan   uint16
		tagged bool
	}{
		{"untagged circuit", 0, false},
		{"tagged frame, VLAN circuit", 200, true},
		{"untagged frame, VLAN circuit", 200, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			h := newXDPTestHelper(b)
			h.createSidFunctionWithBD(circuitVlanSID+"/128", actionEndDT2, benchBdID)
			peer, _ := benchL2Peer(b)
			peer.BdId = benchBdID
			if err := h.mapOps.CreateHeadendL2(21, tc.vlan, peer, [ESILen]byte{}); err != nil {
				b.Fatalf("CreateHeadendL2: %v", err)
			}
			h.createFdbEntry(benchBdID, dst, 21)
			pkt := encapInnerFrame(b, benchPeerIPv6, circuitVlanSID, innerFrame(b, dst, tc.tagged, tc.vlan))
			if ret, _ := h.run(pkt); ret != XDP_REDIRECT {
				b.Fatalf("action %d, want XDP_REDIRECT", ret)
			}
			// Decapsulation changes the packet. Give every test run a
			// fresh outer header and report the kernel's time per frame.
			var total float64
			b.ResetTimer()
			for range b.N {
				ret, d, err := h.objs.VinberoMain.Benchmark(pkt, 1, nil)
				if err != nil || ret != XDP_REDIRECT {
					b.Fatalf("DT2U: action %d, error %v", ret, err)
				}
				total += float64(d.Nanoseconds())
			}
			b.StopTimer()
			b.ReportMetric(total/float64(b.N), "ns/pkt")
		})
	}
}

// withTag is frame with an 802.1Q tag of vlan (priority 0) behind its MACs.
func withTag(frame []byte, vlan uint16) []byte {
	out := append([]byte{}, frame[:12]...)
	out = append(out, 0x81, 0x00, byte(vlan>>8), byte(vlan))
	return append(out, frame[12:]...)
}

func fdbVlan(t *testing.T, h *xdpTestHelper, bd uint16, mac net.HardwareAddr) (oif uint32, vlan uint16) {
	t.Helper()
	e, err := h.mapOps.GetFdb(bd, mac)
	must(t, "GetFdb", err)
	if e.IsRemote != 0 {
		t.Fatalf("FDB entry of %s in bd %d is remote, want local", mac, bd)
	}
	return e.Oif, e.PeerIndex
}

// A static entry takes the VLAN of the one circuit its port has in the BD,
// and 0 when it has none or several; the answer follows the circuits as they
// are created, moved and deleted. The bridge watcher uses the same rule
// when learning, moving or replaying a MAC.
func TestFdbLocalEntriesTakeTheCircuitVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	src, _ := ParseIPv6("fd00:1:1::1")
	segs, n, _ := ParseSegments([]string{"fd00:2::1"})
	circuit := func(ifindex uint32, vlan, bd uint16) { h.createHeadendL2Entry(ifindex, vlan, src, segs, n, bd) }
	circuit(21, 200, 10)
	circuit(22, 300, 10)
	circuit(22, 301, 10)
	circuit(23, 0, 10)
	circuit(24, 400, 20)
	must(t, "put", h.objs.HeadendL2Map.Put(buildHeadendL2Key(26, 5000), &HeadendEntry{BdId: 10})) // an earlier version's
	mac := func(i byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 1, i} }
	static := func(i byte, oif uint32, bd uint16) uint16 {
		t.Helper()
		must(t, "CreateFdb", h.mapOps.CreateFdb(bd, mac(i), &FdbEntry{Oif: oif, IsStatic: 1}))
		_, vlan := fdbVlan(t, h, bd, mac(i))
		return vlan
	}
	for _, tc := range []struct {
		name string
		oif  uint32
		want uint16
	}{
		{"one circuit", 21, 200},
		{"several circuits", 22, 0},
		{"an untagged circuit", 23, 0},
		{"a circuit in another BD only", 24, 0},
		{"no circuit", 25, 0},
		{"a circuit with no VLAN ID", 26, 0},
	} {
		if got := static(byte(tc.oif), tc.oif, 10); got != tc.want {
			t.Errorf("%s: VLAN %d, want %d", tc.name, got, tc.want)
		}
	}

	must(t, "DeleteHeadendL2", h.mapOps.DeleteHeadendL2(21, 200))
	if got := static(3, 21, 10); got != 0 {
		t.Errorf("circuit deleted: VLAN %d, want 0", got)
	}
	circuit(21, 250, 10)
	if got := static(4, 21, 10); got != 250 {
		t.Errorf("circuit created: VLAN %d, want 250", got)
	}
	circuit(21, 250, 20) // moves to BD 20
	if got := static(5, 21, 10); got != 0 {
		t.Errorf("circuit moved away: VLAN %d, want 0", got)
	}
	if got := static(5, 21, 20); got != 250 {
		t.Errorf("circuit moved here: VLAN %d, want 250", got)
	}
	if _, err := h.mapOps.DeleteHeadendL2Where(func(ifindex uint32) bool { return ifindex == 22 }); err != nil {
		t.Fatal(err)
	}
	circuit(22, 302, 10)
	if got := static(6, 22, 10); got != 302 {
		t.Errorf("port's other circuits removed: VLAN %d, want 302", got)
	}

	learn := func(i byte, oif uint32) uint16 {
		t.Helper()
		if ok, err := h.mapOps.LearnFdb(10, mac(i), oif, false); err != nil || !ok {
			t.Fatalf("LearnFdb(%s, %d): %v %v", mac(i), oif, ok, err)
		}
		_, vlan := fdbVlan(t, h, 10, mac(i))
		return vlan
	}
	if got := learn(7, 22); got != 302 {
		t.Errorf("new bridge entry: VLAN %d, want 302", got)
	}
	must(t, "put legacy entry", h.objs.FdbMap.Put(buildFdbKey(10, mac(8)), &FdbEntry{Oif: 22, LastSeen: 1}))
	if got := learn(8, 22); got != 302 {
		t.Errorf("replayed entry: VLAN %d, want 302", got)
	}
	circuit(21, 201, 10)
	if got := learn(8, 21); got != 201 {
		t.Errorf("moved to another port: VLAN %d, want 201", got)
	}
	circuit(21, 202, 10)
	if got := learn(8, 21); got != 0 {
		t.Errorf("ambiguous circuit: VLAN %d, want 0", got)
	}
	must(t, "DeleteHeadendL2", h.mapOps.DeleteHeadendL2(22, 302))
	if got := learn(7, 22); got != 0 {
		t.Errorf("no remaining circuit: VLAN %d, want 0", got)
	}
}

// The XDP learner writes the VLAN of the circuit the frame came in on, and
// a host that moves to another circuit of the same port takes the entry
// with it.
func TestXDPLearnerWritesTheCircuitVlan(t *testing.T) {
	h := newXDPTestHelper(t)
	src, _ := ParseIPv6("fd00:1:1::1")
	segs, n, _ := ParseSegments([]string{"fd00:2::1"})
	host := net.HardwareAddr{2, 0, 0, 0, 0, 1}
	for _, vlan := range []uint16{200, 300} {
		h.createHeadendL2Entry(1, vlan, src, segs, n, 10)
	}
	for _, vlan := range []uint16{200, 300, 200} {
		frame := innerFrame(t, net.HardwareAddr{2, 0, 0, 0, 0, 9}, true, vlan)
		if _, _, err := runXDPProg(h.objs.VinberoMain, frame, xdpMdCtx{IngressIfindex: 1}); err != nil {
			t.Fatal(err)
		}
		if oif, got := fdbVlan(t, h, 10, host); oif != 1 || got != vlan {
			t.Fatalf("after a frame on {1, %d}: oif %d VLAN %d", vlan, oif, got)
		}
	}
}

// pe2 is the PE that receives what PE1 sent: SID fc00:2::200 decapsulates
// into BD 200 (action), where host B is behind the circuit {1, vlan}, from
// which it sent a frame. An untagged circuit is {21, 0} instead, as port 1
// is the uplink too, and the bridge's FDB names host B behind it.
func pe2(t *testing.T, consts map[string]any, action uint8, vlan uint16, hostB net.HardwareAddr) *xdpTestHelper {
	t.Helper()
	h := newXDPTestHelperWithConstants(t, consts)
	h.createSidFunctionWithBD("fc00:2::200/128", action, 200)
	src, _ := ParseIPv6("fc00:2::1")
	segs, n, _ := ParseSegments([]string{"fc00:1::1"})
	port := uint32(1)
	if vlan == 0 {
		port = 21
		h.createHeadendL2Entry(port, 0, src, segs, n, 200)
		_, err := h.mapOps.LearnFdb(200, hostB, port, false)
		must(t, "LearnFdb", err)
	} else {
		h.createHeadendL2Entry(port, vlan, src, segs, n, 200)
		learn := buildIRBEthIPv4(t, hostB, net.HardwareAddr{2, 0, 0, 0, 0, 9}, vlan, net.ParseIP("10.20.0.20"), net.ParseIP("10.20.0.9"), 64, 1)
		_, _, err := runXDPProg(h.objs.VinberoMain, learn, xdpMdCtx{IngressIfindex: port})
		must(t, "run", err)
	}
	if oif, got := fdbVlan(t, h, 200, hostB); oif != port || got != vlan {
		t.Fatalf("host B on oif %d VLAN %d, want %d and %d", oif, got, port, vlan)
	}
	return h
}

// A frame PE1 sends to a host of BD 200 behind PE2, through the programs of
// both PEs. PE2 gives an untagged frame the tag of host B's circuit, and
// sends a tagged frame and a frame to an untagged circuit as they are; PE1
// sends a routed frame untagged whatever its own circuits in BD 200 are.
func TestDT2DeliversToTheCircuitsVlan(t *testing.T) {
	env := setupAsymmetricIRBEnv(t, 0, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	const innerOff = ethHeaderLen + ipv6HeaderLen + srhBaseLen + ipv6AddrLen
	pe1 := func(frame []byte) []byte {
		t.Helper()
		ret, out := env.h.runOnIfindex(frame, env.ingressIdx)
		if ret != XDP_REDIRECT || len(out) <= innerOff {
			t.Fatalf("PE1: action %d, %d bytes", ret, len(out))
		}
		return out
	}
	routed := pe1(buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 0, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x1234))
	// PE1 gets a circuit of BD 200 on VLAN 200; a host behind it sends to
	// host B (bridged), and host A's routed frame stays untagged.
	env.h.createHeadendL2Entry(env.ingressIdx, 200, env.srcAddr, env.pe2Segs, 1, 200)
	bridgedIn := buildIRBEthIPv4(t, env.hostDMAC, env.hostBMAC, 200, net.ParseIP("10.20.0.40"), net.ParseIP("10.20.0.20"), 64, 0x4321)
	bridged := pe1(bridgedIn)
	routedPE1Vlan := pe1(buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 0, net.ParseIP("10.10.0.10"), net.ParseIP("10.20.0.20"), 64, 0x1234))
	routedInner := routed[innerOff:]
	if !bytes.Equal(routedPE1Vlan[innerOff:], routedInner) || binary.BigEndian.Uint16(routedInner[12:]) != 0x0800 {
		t.Fatalf("PE1 routed frame %x, with a VLAN circuit in BD 200 %x; want both untagged and equal", routedInner[:18], routedPE1Vlan[innerOff:innerOff+18])
	}

	for _, mode := range []struct {
		name   string
		consts map[string]any
	}{{"tc", nil}, {"xdp", xdpBumConstants}} {
		for _, action := range []struct {
			name string
			id   uint8
		}{{"End.DT2U", actionEndDT2}, {"End.DT2M", actionEndDT2M}} {
			for _, tc := range []struct {
				name string
				pkt  []byte
				vlan uint16 // of host B's circuit on PE2
				want []byte
			}{
				{"routed to a VLAN circuit", routed, 200, withTag(routedInner, 200)},
				{"routed to an untagged circuit", routedPE1Vlan, 0, routedInner},
				{"bridged with a different tag", bridged, 300, bridgedIn},
			} {
				t.Run(mode.name+"/"+action.name+"/"+tc.name, func(t *testing.T) {
					h := pe2(t, mode.consts, action.id, tc.vlan, env.hostBMAC)
					ret, out := h.run(tc.pkt)
					if ret != XDP_REDIRECT || !bytes.Equal(out, tc.want) {
						t.Fatalf("PE2: action %d frame\n%x\nwant XDP_REDIRECT and\n%x", ret, out, tc.want)
					}
				})
			}
		}
		t.Run(mode.name+"/End.DT2M/segment", func(t *testing.T) {
			h := newXDPTestHelperWithConstants(t, mode.consts)
			h.createSidFunctionWithBD("fc00:2::200/128", actionEndDT2M, 200)
			esi := [ESILen]byte{0, 0xe1, 1}
			local, _ := ParseIPv6("fc00:2::1")
			es := NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: local, DfPeSrcAddr: local})
			must(t, "CreateEsi", h.mapOps.CreateEsi(esi, es))
			ac := &HeadendEntry{BdId: 200, Mode: uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), SrcAddr: local, NumSegments: 1}
			must(t, "CreateHeadendL2", h.mapOps.CreateHeadendL2(21, 300, ac, esi))
			if mode.name == "tc" {
				ok, err := h.mapOps.LearnFdb(200, env.hostBMAC, 21, false)
				must(t, "LearnFdb", err)
				if !ok {
					t.Fatal("bridge entry was not installed")
				}
			} else {
				must(t, "CreateFdb", h.mapOps.CreateFdb(200, env.hostBMAC, &FdbEntry{Oif: 21, IsStatic: 1}))
			}
			if ret, out := h.run(routedPE1Vlan); ret != XDP_REDIRECT || !bytes.Equal(out, withTag(routedInner, 300)) {
				t.Fatalf("segment port: action %d frame %x, want redirect with VLAN 300", ret, out)
			}
		})
	}

	// An entry that outlives its circuit gives no tag.
	h := pe2(t, nil, actionEndDT2, 200, env.hostBMAC)
	must(t, "DeleteHeadendL2", h.mapOps.DeleteHeadendL2(1, 200))
	if ret, out := h.run(routed); ret != XDP_REDIRECT || !bytes.Equal(out, routedInner) {
		t.Fatalf("circuit deleted: action %d frame %x, want the frame untagged", ret, out)
	}
}

// End.DT2M to a MAC behind a port of a BD with ports on a segment: the
// frame gets the tag of the port's circuit, and the port the frame's sender
// shares a segment with still gets nothing.
func TestDT2MSegmentPortGetsTheCircuitsVlan(t *testing.T) {
	dst := net.HardwareAddr{2, 0, 0, 0, 0, 2}
	for _, mode := range []struct {
		name   string
		consts map[string]any
	}{{"tc", xdpStatsConstants}, {"xdp", xdpBumConstants}} {
		t.Run(mode.name, func(t *testing.T) {
			h := newXDPTestHelperWithConstants(t, mode.consts)
			c := newEsPortCase(t, h, [ESILen]byte{0, 0xe1, 1}, [ESILen]byte{})
			must(t, "CreateEsiPeer", h.mapOps.CreateEsiPeer(c.es1, c.sender))
			inner := innerFrame(t, dst, false, 0)
			pkt := encapInnerFrame(t, net.IP(c.sender[:]).String(), esPortSID, inner)

			h.createFdbEntry(100, dst, 12)
			ret, frame, err := runXDPProg(h.objs.VinberoMain, pkt, xdpMdCtx{IngressIfindex: 1})
			must(t, "run", err)
			if ret != XDP_REDIRECT || !bytes.Equal(frame, withTag(inner, 100)) {
				t.Fatalf("to the plain port: action %d frame %x, want XDP_REDIRECT with the circuit's tag 100", ret, frame)
			}

			must(t, "DeleteFdb", h.mapOps.DeleteFdb(100, dst))
			h.createFdbEntry(100, dst, 11)
			if ret, _ := c.run(t, pkt); ret != XDP_DROP {
				t.Fatalf("to the segment's port: action %d, want XDP_DROP (split horizon)", ret)
			}
		})
	}
}

// In an xdp mode BD, a host that moves to another circuit of the same port
// takes its entry along without a move report: the advertised MAC is the
// same. A move to another port is reported, as before.
func TestXDPLearnerReportsOnlyAMoveToAnotherPort(t *testing.T) {
	src := net.HardwareAddr{0, 0, 0, 0, 0, 1} // newTestEthernet's source
	h := newXDPBumHelper(t)
	h.bumAC(1)
	installFloodDevmaps(t, h.objs)
	rd := drainFdbEvents(t, h.objs)
	for _, tc := range []struct {
		name   string
		before FdbEntry
		report bool
	}{
		{"another circuit of the port", FdbEntry{Oif: 1, PeerIndex: 300, LastSeen: 1}, false},
		{"another port", FdbEntry{Oif: 9, PeerIndex: 100, LastSeen: 1}, true},
	} {
		must(t, "put", h.objs.FdbMap.Put(buildFdbKey(bumTestBD, src), &tc.before))
		h.run(vlanFrame(t, bcast))
		ev, ok := nextFdbEvent(t, rd)
		if ok != tc.report || ok && (ev.Kind != FdbEventMove || ev.Oif != 1) {
			t.Fatalf("%s: event %+v (%v), want a move report %v", tc.name, ev, ok, tc.report)
		}
		if oif, vlan := fdbVlan(t, h, bumTestBD, src); oif != 1 || vlan != 100 {
			t.Fatalf("%s: entry on oif %d VLAN %d, want 1 and 100", tc.name, oif, vlan)
		}
	}
}

func TestPortSegment(t *testing.T) {
	a, b, none := [ESILen]byte{0, 1}, [ESILen]byte{0, 2}, [ESILen]byte{}
	for _, tc := range []struct {
		esis  [][ESILen]byte
		want  [ESILen]byte
		clear bool
	}{
		{nil, none, true},
		{[][ESILen]byte{a}, a, true},
		{[][ESILen]byte{a, a}, a, true},
		{[][ESILen]byte{none, none}, none, true},
		{[][ESILen]byte{a, none}, none, false},
		{[][ESILen]byte{none, a}, none, false},
		{[][ESILen]byte{a, a, b}, none, false},
	} {
		if got, clear := PortSegment(slices.Values(tc.esis)); got != tc.want || clear != tc.clear {
			t.Errorf("%x: segment %x (clear %t)", tc.esis, got, clear)
		}
	}
}

func TestLearnedOnSegment(t *testing.T) {
	h := newXDPTestHelper(t)
	m := h.mapOps
	mac := net.HardwareAddr{2, 0, 0, 0, 0, 5}
	esi := [ESILen]byte{0, 1}
	must(t, "untagged", m.CreateHeadendL2(7, 0, headendL2TestEntry(100), esi))
	ok, err := m.LearnFdb(100, mac, 7, true)
	if !ok || err != nil || !m.LearnedOnSegment(100, mac, esi) || m.LearnedOnSegment(100, mac, [ESILen]byte{0, 2}) {
		t.Fatalf("unexpected circuit match: %t %v", ok, err)
	}
	other := net.HardwareAddr{2, 0, 0, 0, 0, 6}
	must(t, "row on the tagged circuit", h.objs.FdbMap.Put(buildFdbKey(100, other), &FdbEntry{Oif: 7, PeerIndex: 100}))
	if m.LearnedOnSegment(100, other, esi) {
		t.Fatal("matched a circuit the domain does not have")
	}
	must(t, "circuit of another domain", m.CreateHeadendL2(7, 100, headendL2TestEntry(101), esi))
	if m.LearnedOnSegment(100, other, esi) {
		t.Fatal("matched a circuit of another domain")
	}
	must(t, "delete it", m.DeleteHeadendL2(7, 100))
	must(t, "mixed port", m.CreateHeadendL2(7, 100, headendL2TestEntry(100), [ESILen]byte{}))
	if m.LearnedOnSegment(100, mac, esi) || m.LearnedOnSegment(100, other, esi) {
		t.Fatal("ambiguous port treated as shared")
	}
	must(t, "delete tagged", m.DeleteHeadendL2(7, 100))
	must(t, "both circuits on the segment", m.CreateHeadendL2(7, 100, headendL2TestEntry(100), esi))
	if !m.LearnedOnSegment(100, mac, esi) || !m.LearnedOnSegment(100, other, esi) {
		t.Fatal("a port with all circuits on the segment does not match")
	}
	for name, e := range map[string]FdbEntry{"remote": {IsRemote: 1, Oif: 7}, "static": {IsStatic: 1, Oif: 7}} {
		must(t, name, h.objs.FdbMap.Put(buildFdbKey(100, mac), &e))
		if m.LearnedOnSegment(100, mac, esi) {
			t.Fatalf("%s entry treated as learned", name)
		}
	}
	must(t, "learned again", h.objs.FdbMap.Put(buildFdbKey(100, mac), &FdbEntry{Oif: 7}))
	must(t, "delete untagged", m.DeleteHeadendL2(7, 0))
	must(t, "untagged circuit on no segment", m.CreateHeadendL2(7, 0, headendL2TestEntry(100), [ESILen]byte{}))
	if m.LearnedOnSegment(100, mac, esi) || !m.LearnedOnSegment(100, other, esi) {
		t.Fatal("a row that names its circuit follows the others of the port")
	}
}

// A tc report names a tagged AC even on a mixed port. A local row that
// lost that tag would both advertise zero and take the next core learn.
func TestTCHeldSegmentCircuit(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	es := &EsiEntry{LocalAttached: 1}
	es.SetAutoESIRoutes(true)
	id := [ESILen]byte{0, 1}
	must(t, "segment", m.CreateEsi(id, es))
	must(t, "other circuit", m.CreateHeadendL2(1, 200, headendL2TestEntry(100), [ESILen]byte{}))
	must(t, "segment circuit", m.CreateHeadendL2(1, 100, headendL2TestEntry(100), id))
	peer, _ := ParseIPv6("fd00:1:1::1")
	must(t, "member", m.CreateEsiPeer(id, peer))
	ev := FdbEvent{Kind: FdbEventTCHeld, BdID: 100, Oif: 1, VLAN: 100, MAC: f.mac}
	if ok, err := m.LearnHeldFdb(ev); err != nil || !ok || !m.LearnedOnSegment(100, f.mac, id) {
		t.Fatalf("circuit learn: %t %v", ok, err)
	}
	before, err := m.GetFdb(100, f.mac)
	must(t, "local", err)
	f.h.run(f.remote[0]) // End.DT2U with an SRH
	if got, err := m.GetFdb(100, f.mac); err != nil || *got != *before || got.PeerIndex != 100 {
		t.Fatalf("changed local row: %+v %v", got, err)
	}
	f.h.run(f.remote[1])
	if got, err := m.GetFdb(100, f.mac); err != nil || got.IsRemote == 0 || got.PeerIndex != 1 {
		t.Fatalf("missed move: %+v %v", got, err)
	}
	ev.VLAN = 200
	if ok, err := m.LearnHeldFdb(ev); err != nil || !ok {
		t.Fatalf("plain: %t %v", ok, err)
	}
	if _, vlan := fdbVlan(t, f.h, 100, f.mac); vlan != 0 {
		t.Fatalf("plain multi-AC VLAN %d", vlan)
	}
	ev.BdID = 101
	if ok, err := m.LearnHeldFdb(ev); err != nil || ok {
		t.Fatalf("changed domain: %t %v", ok, err)
	}
}

// A bridge learn on a port with two tagged circuits records VLAN zero.
// The untagged circuit can belong to a different domain and segment.
func TestDT2SharedSourceDomain(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	// Port 1 receives the tunnel packet in BPF_PROG_TEST_RUN.
	const port = 7
	auto, legacy := [ESILen]byte{0, 1}, [ESILen]byte{0, 2}
	es := &EsiEntry{LocalAttached: 1}
	es.SetAutoESIRoutes(true)
	must(t, "automatic segment", m.CreateEsi(auto, es))
	must(t, "legacy segment", m.CreateEsi(legacy, &EsiEntry{LocalAttached: 1}))
	for _, vlan := range []uint16{100, 101} {
		must(t, "tagged", m.CreateHeadendL2(port, vlan, headendL2TestEntry(100), legacy))
	}
	must(t, "untagged", m.CreateHeadendL2(port, 0, headendL2TestEntry(200), auto))
	peer, _ := ParseIPv6("fd00:1:1::1")
	must(t, "member", m.CreateEsiPeer(auto, peer))
	if ok, err := m.LearnFdb(100, f.mac, port, true); err != nil || !ok {
		t.Fatalf("port learn: %t %v", ok, err)
	}
	if _, vlan := fdbVlan(t, f.h, 100, f.mac); vlan != 0 {
		t.Fatalf("ambiguous learn recorded VLAN %d", vlan)
	}
	f.h.run(f.remote[0])
	if got, err := m.GetFdb(100, f.mac); err != nil || got.IsRemote == 0 {
		t.Fatalf("another domain kept a local entry: %+v %v", got, err)
	}
}

// Read the return from the ring, but deliver it only after another learn.
// A later tunnel frame wins even when the peer index has not changed.
func TestCoreHeldSegmentReturn(t *testing.T) {
	for _, mode := range []uint8{BumModeTC, BumModeXDP} {
		f := newFdbAtomicFixture(t)
		m := f.h.mapOps
		rd := drainFdbEvents(t, f.h.objs)
		id := [ESILen]byte{0, 1}
		es := &EsiEntry{LocalAttached: 1}
		es.SetAutoESIRoutes(true)
		must(t, "mode", m.SetBdBumMode(100, mode))
		must(t, "segment", m.CreateEsi(id, es))
		must(t, "segment circuit", m.CreateHeadendL2(1, 100, headendL2TestEntry(100), id))
		f.h.run(f.remote[0])
		f.h.run(f.local)
		f.h.run(f.local)
		ev, ok := nextFdbEvent(t, rd)
		if !ok || !ev.CoreHeld || ev.PeerIndex != 0 || ev.VLAN != 100 || ev.Oif != 1 || ev.BdID != 100 {
			t.Fatalf("mode %d: missing segment return: %+v", mode, ev)
		}
		if extra, ok := nextFdbEvent(t, rd); ok {
			t.Fatalf("unthrottled report: %+v", extra)
		}
		reject := func() {
			t.Helper()
			before, err := m.GetFdb(100, f.mac)
			must(t, "before", err)
			if ok, err := m.LearnHeldFdb(ev); err != nil || ok {
				t.Fatalf("mode %d: stale return over %+v: %t %v", mode, before, ok, err)
			}
			if after, err := m.GetFdb(100, f.mac); err != nil || *after != *before {
				t.Fatalf("stale return changed forwarding: %+v %v", after, err)
			}
		}
		f.h.run(f.remote[0])
		reject()
		f.h.run(f.remote[1])
		reject()
		key := buildFdbKey(100, f.mac)
		other := FdbEntry{IsRemote: 1, IsStatic: 1, Esi: [ESILen]byte{0, 2}}
		must(t, "RT2 on another segment", f.h.objs.FdbMap.Put(key, &other))
		reject()
		must(t, "original peer", f.h.objs.FdbMap.Put(key, &FdbEntry{IsRemote: 1}))
		es.SetAutoESIRoutes(false)
		must(t, "opt out", m.CreateEsi(id, es))
		reject()
		es.SetAutoESIRoutes(true)
		must(t, "opt in", m.CreateEsi(id, es))
		if ok, err := m.LearnHeldFdb(ev); err != nil || !ok {
			t.Fatalf("mode %d: matching return: %t %v", mode, ok, err)
		}
		if _, vlan := fdbVlan(t, f.h, 100, f.mac); vlan != ev.VLAN {
			t.Fatalf("return VLAN %d, want %d", vlan, ev.VLAN)
		}
	}
}

// Two reports for the same MAC can be queued while the reader is busy.
// A later return on another VLAN cannot validate the older one.
func TestCoreHeldQueuedCircuits(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	rd := drainFdbEvents(t, f.h.objs)
	es := &EsiEntry{LocalAttached: 1}
	es.SetAutoESIRoutes(true)
	for _, vid := range []uint16{100, 200} {
		id := [ESILen]byte{0, byte(vid)}
		must(t, "segment", m.CreateEsi(id, es))
		must(t, "circuit", m.CreateHeadendL2(1, vid, headendL2TestEntry(100), id))
		f.h.run(f.remote[0])
		binary.BigEndian.PutUint16(f.local[14:], vid)
		f.h.run(f.local)
		if vid == 100 {
			must(t, "expire report", f.h.objs.FdbHeldEventMap.Delete(buildFdbKey(100, f.mac)))
		}
	}
	for _, vid := range []uint16{100, 200} {
		ev, ok := nextFdbEvent(t, rd)
		if !ok || !ev.CoreHeld || ev.VLAN != vid {
			t.Fatalf("missing VLAN %d return: %+v", vid, ev)
		}
		if ok, err := m.LearnHeldFdb(ev); err != nil || ok != (vid == 200) {
			t.Fatalf("VLAN %d return installed=%t err=%v", vid, ok, err)
		}
	}
}

// The applier releases the matching RT2 before it calls LearnHeldFdb.
// If the circuit changed while the report was queued, it must put it back.
func TestTCHeldSegmentChanged(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	rd := drainFdbEvents(t, f.h.objs)
	id, other := [ESILen]byte{0, 1}, [ESILen]byte{0, 2}
	es := &EsiEntry{LocalAttached: 1}
	es.SetAutoESIRoutes(true)
	must(t, "segment", m.CreateEsi(id, es))
	must(t, "second segment", m.CreateEsi(other, es))
	must(t, "circuit", m.CreateHeadendL2(1, 100, headendL2TestEntry(100), id))
	key := buildFdbKey(100, f.mac)
	must(t, "RT2", f.h.objs.FdbMap.Put(key, &FdbEntry{IsRemote: 1, IsStatic: 1, Esi: id}))
	f.h.run(f.local)
	ev, ok := nextFdbEvent(t, rd)
	if !ok || ev.Kind != FdbEventTCHeld {
		t.Fatalf("missing tc report: %+v", ev)
	}
	must(t, "release", f.h.objs.FdbMap.Delete(key))
	es.SetAutoESIRoutes(false)
	must(t, "opt out", m.CreateEsi(id, es))
	if ok, err := m.LearnHeldFdb(ev); err != nil || ok {
		t.Errorf("installed after opt-out: %t %v", ok, err)
	}
	must(t, "rebind", m.CreateHeadendL2(1, 100, headendL2TestEntry(100), other))
	if ok, err := m.LearnHeldFdb(ev); err != nil || ok {
		t.Errorf("installed on another segment: %t %v", ok, err)
	}
}

// A replacement can keep its peer index when the host moves to another
// segment on the same PE, even between bridge admission and RT2 release.
func TestTCHeldRouteReplacement(t *testing.T) {
	f := newFdbAtomicFixture(t)
	m := f.h.mapOps
	rd := drainFdbEvents(t, f.h.objs)
	id := [ESILen]byte{0, 1}
	es := &EsiEntry{LocalAttached: 1}
	es.SetAutoESIRoutes(true)
	must(t, "segment", m.CreateEsi(id, es))
	must(t, "circuit", m.CreateHeadendL2(1, 100, headendL2TestEntry(100), id))
	owner := OwnerBGPEVPN(65000)
	row := FdbEntry{IsRemote: 1, PeerIndex: 64, BdId: 100, Esi: id}
	must(t, "RT2", m.CreateFdbOwned(100, f.mac, &row, owner))
	f.h.run(f.local)
	ev, ok := nextFdbEvent(t, rd)
	if !ok || !ev.Segment || ev.Kind != FdbEventTCHeld {
		t.Fatalf("missing tc segment report: %+v", ev)
	}
	row.Esi[1]++
	must(t, "move", m.CreateFdbOwned(100, f.mac, &row, owner))
	must(t, "release", m.DeleteFdbOwned(100, f.mac, owner))
	var last BpfFdbHeldReport
	must(t, "retain throttle", f.h.objs.FdbHeldEventMap.Lookup(buildFdbKey(100, f.mac), &last))
	if last.At == 0 {
		t.Fatal("release reset the held budget")
	}
	if ok, err := m.LearnHeldFdb(ev); err != nil || ok {
		t.Fatalf("took over a replacement RT2: %t %v", ok, err)
	}
}
