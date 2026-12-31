package bpf

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// bouncePlace is a routing situation of a SID in bounceEnv: how the frame
// arrives, and whether it only bounces (srv6_fib_bounce_verdict): the port's
// route sends it back out of the port, to the MAC address it came from.
type bouncePlace struct {
	name     string
	prefix   string // the first 48 bits of the SID
	in       uint32
	dst, src string // MAC addresses of the frame
	tags     []int  // indexes of gtpTagCases
	bounces  bool
}

func (p bouncePlace) sid() string { return p.prefix + "::d6" }

// frame is pkt as it arrives at p, with the tags of gtpTagCases[tags].
func (p bouncePlace) frame(t *testing.T, pkt []byte, tags int) []byte {
	t.Helper()
	dst, err := net.ParseMAC(p.dst)
	must(t, "parse "+p.dst, err)
	src, err := net.ParseMAC(p.src)
	must(t, "parse "+p.src, err)
	pkt = bytes.Clone(pkt)
	copy(pkt, append(dst, src...))
	return gtpTagCases[tags].tag(pkt)
}

// bounceEnv is slotEmptyEnv with a SID in each of these situations. The main
// table routes the SIDs that a VRF owns back to the peer, too.
func bounceEnv(t *testing.T) (uint32, []bouncePlace) {
	t.Helper()
	port := slotEmptyEnv(t) // routes fd00:5e:5e::/48 to fd00:5e::2
	const peerMAC, otherMAC, routerMAC = "02:00:00:00:ec:01", "02:00:00:00:ec:09", "02:00:00:00:5e:01"
	run := func(cmds ...string) {
		t.Helper()
		for _, c := range cmds {
			ipCmd(t, strings.Fields(c)...)
		}
	}
	index := func(name string) uint32 {
		t.Helper()
		l, err := netlink.LinkByName(name)
		must(t, "find "+name, err)
		return uint32(l.Attrs().Index)
	}
	run(
		"link set slot-port address "+routerMAC, // removes the neighbour entries
		"-6 neigh add fd00:5e::2 lladdr "+peerMAC+" dev slot-port nud permanent",
		// ::/1 also covers what a tagged frame holds where an untagged one
		// has its DA.
		"-6 route add ::/1 via fd00:5e::2 dev slot-port",
		"-6 route add fd00:aa::/32 via fd00:5e::2 dev slot-port",
		"-6 route add fd00:ba::/32 via fd00:5e::2 dev slot-port",
		"-6 route add fd00:bc::/32 via fd00:5e::2 dev slot-port",
		"-6 route add fd00:5e:9::/48 via fd00:5e::9 dev slot-port", // no neighbour entry
		"-6 route add blackhole fd00:5e:b1::/48",
		// A second link to the same peer, with the same addresses on it.
		"link add slot-up2 address "+routerMAC+" type dummy",
		"link set slot-up2 up",
		"-6 addr add fd00:6e::1/64 dev slot-up2 nodad",
		"-6 neigh add fd00:6e::2 lladdr "+peerMAC+" dev slot-up2 nud permanent",
		"-6 route add fd00:5e:6e::/48 via fd00:6e::2 dev slot-up2",
	)
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "slot-vrf"}, Table: 100}); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("kernel lacks the vrf module: %v", err)
		}
		t.Fatalf("add VRF: %v", err)
	}
	run(
		"link set slot-vrf up",
		// The VRF owns SIDs on the port's VLAN device, on a bridge above
		// another port, and on a port of its own.
		"link add link slot-port name slot-port.100 type vlan id 100",
		"link set slot-port.100 master slot-vrf up",
		"link add slot-br type bridge",
		"link set slot-br master slot-vrf up",
		"link add slot-member type dummy",
		"link set slot-member master slot-br up",
		"link add slot-vport address "+routerMAC+" type dummy",
		"link set slot-vport master slot-vrf up",
		"-6 addr add fd00:ba::1/64 dev slot-vport nodad",
		"-6 neigh add fd00:ba::2 lladdr "+peerMAC+" dev slot-vport nud permanent",
		"-6 route add fd00:ba:5e::/48 via fd00:ba::2 dev slot-vport vrf slot-vrf",
	)
	// Every form of SID the tests use (sidForm).
	for prefix, dev := range map[string]string{
		"fd00:5e:a": "slot-port", "fd00:aa:a": "slot-port.100", "fd00:bc:a": "slot-br", "fd00:ba:a": "slot-vport",
	} {
		for _, f := range []sidForm{fullSID, csid48, csid64, csid80} {
			run("-6 addr add " + prefix + f.suffix + "/128 dev " + dev + " nodad")
		}
	}
	return port, []bouncePlace{
		{"routed back to the sender", "fd00:5e:5e", port, routerMAC, peerMAC, []int{0}, true},
		{"routed back to the sender, tagged", "fd00:5e:5e", port, routerMAC, peerMAC, []int{1, 2}, false},
		{"routed to another node on the link", "fd00:5e:5e", port, routerMAC, otherMAC, []int{0}, false},
		{"sent to another MAC address, as a macvlan device has", "fd00:5e:5e", port, otherMAC, peerMAC, []int{0}, false},
		{"routed through another link", "fd00:5e:6e", port, routerMAC, peerMAC, []int{0}, false},
		{"routed to an unresolved neighbour", "fd00:5e:9", port, routerMAC, peerMAC, []int{0}, false},
		{"blackhole route", "fd00:5e:b1", port, routerMAC, peerMAC, []int{0}, false},
		{"no route", "fd00:7f:a", port, routerMAC, peerMAC, []int{0}, false},
		{"own address", "fd00:5e:a", port, routerMAC, peerMAC, []int{0}, false},
		{"own address, frame without MAC addresses", "fd00:5e:a", port, "00:00:00:00:00:00", "00:00:00:00:00:00", []int{0}, false},
		{"address of a VLAN device in a VRF", "fd00:aa:a", port, routerMAC, peerMAC, []int{1}, false},
		{"address of a bridge in a VRF, on a member port", "fd00:bc:a", index("slot-member"), routerMAC, peerMAC, []int{0}, false},
		{"address of a port in a VRF", "fd00:ba:a", index("slot-vport"), routerMAC, peerMAC, []int{0}, false},
		{"routed back to the sender in the VRF of the port", "fd00:ba:5e", index("slot-vport"), routerMAC, peerMAC, []int{0}, true},
	}
}

// sidForm completes the 48-bit prefix of a bouncePlace to a SID without a
// segment left to shift, and gives the prefix length of its entry.
type sidForm struct {
	suffix string
	length string
}

var (
	fullSID = sidForm{"::d6", "/128"}
	csid48  = sidForm{"::", "/48"}     // uN, uT, uA
	csid64  = sidForm{":b::", "/64"}   // uB6
	csid80  = sidForm{":1:2::", "/80"} // REPLACE-C-SID, 32-bit C-SID
)

// A tunnel payload (IPv4, IPv6, Ethernet) that a SID does not decapsulate,
// without an SRH or behind a spent one, goes to the kernel, which may serve
// it: RFC 8986 Sec.4.1.1 leaves the upper-layer header to local
// configuration. It is dropped only when it bounces. At the L2 SIDs this
// holds without an SRH, and an IPv4 or IPv6 payload behind one is dropped.
// Any other upper-layer header always goes to the kernel.
func TestXDPProgNotDecapsulatedDropsOnlyBounces(t *testing.T) {
	port, places := bounceEnv(t)
	h := newXDPTestHelperWithStats(t)
	outer := net.ParseIP("2001:db8:1::1")
	in4s, in4d := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2")

	const ipip, ipv6, ethernet, icmpv6 = 4, 41, 143, 58
	noSRH := func(dst net.IP, nh byte) []byte {
		if nh == icmpv6 {
			pkt, err := buildUsidIPv6Packet(outer, dst, 64)
			must(t, "build ICMPv6", err)
			return pkt
		}
		pkt, err := buildEncapsulatedPacketNoSRH(outer, dst, in4s, in4d, innerTypeIPv4)
		must(t, "build the packet", err)
		pkt[ethHeaderLen+6] = nh
		return pkt
	}
	spentSRH := func(dst net.IP, nh byte) []byte {
		var pkt []byte
		var err error
		switch nh {
		case ipip, ipv6:
			pkt, _, _ = decapPacket(t, dst, nh == ipip, false)
		case ethernet:
			pkt, err = buildL2EncapsulatedPacket(outer, dst, []net.IP{dst}, 0, 100, in4s, in4d, true)
		default:
			pkt, err = buildSRv6Packet(outer, dst, []net.IP{dst}, 0)
		}
		must(t, "build the packet", err)
		return pkt
	}

	var adj [16]byte
	copy(adj[:], net.ParseIP("fd00:5e::2").To16())
	policySrc, _ := ParseIPv6(bindingSrc)
	policy, policyN, _ := ParseSegments([]string{bindingFirst})
	hInsert := uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT)
	b6 := func(action, mode uint8) func(string) {
		return func(s string) { h.createSidFunctionB6(s, action, mode, policySrc, policy, policyN) }
	}
	uB6 := func(kind uint8) func(string) {
		return func(s string) { installBinding(t, h, s, B6CSID{kind, 4, 2}, modeHEncaps, 1) }
	}
	plain := func(action uint8, aux *SidAuxEntry) func(string) {
		return func(s string) {
			must(t, "create "+s, h.mapOps.CreateSidFunction(s, &SidFunctionEntry{Action: action}, aux, OwnerRPC))
		}
	}
	all, frameOnly, l3Only := []byte{ipip, ipv6, ethernet}, []byte{ethernet}, []byte{ipip, ipv6}
	for _, c := range []struct {
		name     string
		form     sidForm
		create   func(sid string)
		payloads []byte // the tunnel payloads the SID does not decapsulate
		srh      bool   // also behind a spent SRH
	}{
		{"End", fullSID, func(s string) { h.createSidFunction(s, actionEnd) }, all, true},
		{"End USD", fullSID, func(s string) { h.createSidFunctionWithFlavor(s, actionEnd, flavorUSD) }, frameOnly, true},
		{"End.AN", fullSID, func(s string) { h.createSidFunction(s, uint8(vinberov1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN)) }, all, true},
		{"End.T", fullSID, func(s string) { h.createSidFunctionWithVRF(s, actionEndT, 0) }, all, true},
		{"End.X", fullSID, func(s string) { h.createSidFunctionWithNexthop(s, actionEndX, adj) }, all, true},
		{"uN", csid48, func(s string) { h.createSidFunctionUsid(s, actionEndUn, 0, [16]byte{}, usidBlockLenBytes) }, all, true},
		{"uT", csid48, func(s string) { h.createSidFunctionUsidVrf(s, 0, 0, usidBlockLenBytes) }, all, true},
		{"uA", csid48, func(s string) { h.createSidFunctionUsid(s, actionEndUa, 0, adj, usidBlockLenBytes) }, all, true},
		{"End(REPLACE)", csid80, func(s string) { h.createSidFunctionReplace(s, actionEndReplace, 0, [16]byte{}, 4) }, all, true},
		{"End.X(REPLACE)", csid80, func(s string) { h.createSidFunctionReplace(s, actionEndXReplace, 0, adj, 4) }, all, true},
		{"End.B6", fullSID, b6(actionEndB6, hInsert), all, true},
		{"End.B6.Encaps", fullSID, b6(actionEndB6Encaps, modeHEncaps), all, true},
		{"uB6 NEXT", csid64, uB6(B6Next), all, true},
		{"uB6 REPLACE", csid64, uB6(B6Replace), all, true},
		{"End.M.GTP6.D", fullSID, plain(actionEndMGTP6D, NewSidAuxGtp6d(8)), all, true},
		{"End.M.GTP6.D bound to a policy", fullSID, plain(actionEndMGTP6D, NewSidAuxGtp6dPolicy(8, policySrc, policy, policyN)), all, true},
		{"End.M.GTP6.D.Di", fullSID, plain(actionEndMGTP6DDI, nil), all, true},
		{"End.DT2", fullSID, func(s string) { h.createSidFunctionWithBD(s, actionEndDT2, 100) }, l3Only, false},
		{"End.DT2M", fullSID, func(s string) { h.createSidFunctionWithBD(s, actionEndDT2M, 100) }, l3Only, false},
		{"End.DX2V", fullSID, func(s string) { h.createSidFunctionWithTableID(s, actionEndDX2V, 10) }, l3Only, false},
		{"End.DX2", fullSID, func(s string) { h.createSidFunctionWithOIF(s, actionEndDX2, 1) }, l3Only, false},
	} {
		for _, at := range places {
			// Not subtests: the namespace belongs to this goroutine's thread.
			address := at.prefix + c.form.suffix
			dst := net.ParseIP(address)
			c.create(address + c.form.length)
			check := func(form string, nh byte, pkt []byte, drop bool) {
				t.Helper()
				want, drops := uint32(XDP_PASS), uint64(0)
				if drop {
					want, drops = XDP_DROP, 1
				}
				for _, tags := range at.tags {
					in := at.frame(t, pkt, tags)
					delta := statDelta(t, h)
					ret, out := h.runOnIfindex(in, at.in)
					if ret != want || delta("DECAP_PROTO_DROP") != drops || delta("DROP") != drops || !bytes.Equal(out, in) {
						t.Errorf("%s, %s, %s, Next Header %d, %s: action %d, DECAP_PROTO_DROP +%d, DROP +%d, changed %v; want %d, +%d, +%d, unchanged",
							c.name, at.name, form, nh, gtpTagCases[tags].name, ret, delta("DECAP_PROTO_DROP"), delta("DROP"), !bytes.Equal(out, in), want, drops, drops)
					}
				}
			}
			for _, nh := range c.payloads {
				check("no SRH", nh, noSRH(dst, nh), at.bounces)
				if c.srh {
					check("Segments Left 0", nh, spentSRH(dst, nh), at.bounces)
				}
			}
			check("no SRH", icmpv6, noSRH(dst, icmpv6), false)
			if c.srh {
				check("Segments Left 0", icmpv6, spentSRH(dst, icmpv6), false)
			}
			must(t, "delete "+address, h.mapOps.DeleteSidFunction(address+c.form.length, OwnerRPC))
		}
	}

	// GTP-U without an SRH to an End.M.GTP6.D SID with a policy is still translated.
	gtp := places[0]
	plain(actionEndMGTP6D, NewSidAuxGtp6dPolicy(8, policySrc, policy, policyN))(gtp.sid() + "/128")
	in, err := buildGTPUv6Packet(outer, net.ParseIP(gtp.sid()), 0x12345678, 9, in4s.To4(), in4d.To4())
	must(t, "build GTP-U", err)
	delta := statDelta(t, h)
	ret, out := h.runOnIfindex(bytes.Clone(in), port)
	verifyGTPHeadendOutput(t, ret, in, out, 1)
	if got := delta("DECAP_PROTO_DROP"); got != 0 {
		t.Errorf("GTP-U at End.M.GTP6.D: DECAP_PROTO_DROP +%d, want 0", got)
	}
}

// Even on a BD that would discard every Ethernet frame, an IP payload
// without an SRH only goes through the bounce check. A tag prevents a
// bounce. An Ethernet payload still has to pass the ES filter.
func TestXDPProgEndDT2MNoSRHFilter(t *testing.T) {
	_, places := bounceEnv(t)
	at := places[0] // routed back to the sender
	h := newXDPTestHelperWithStats(t)
	const bd = 100
	h.createSidFunctionWithBD(at.sid()+"/128", actionEndDT2M, bd)
	esi, _ := ParseESI("aa:aa:aa:aa:aa:aa:aa:aa:aa:01")
	local, _ := ParseIPv6("fd00:a::1")
	df, _ := ParseIPv6("fd00:b::1")
	peer, _ := ParseIPv6("fd00:1:1::1")
	must(t, "non-DF", h.mapOps.CreateEsi(esi, NewEsiEntry(EsiConfig{LocalAttached: true, LocalPeSrcAddr: local, DfPeSrcAddr: df})))
	const mode = uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	ac := &HeadendEntry{Mode: mode, NumSegments: 1, SrcAddr: local, BdId: bd}
	must(t, "local port", h.mapOps.CreateHeadendL2(1, 100, ac, esi))
	remote := &HeadendEntry{Mode: mode, NumSegments: 1, SrcAddr: peer}
	must(t, "remote peer", h.mapOps.CreateBdPeer(bd, 0, remote, [ESILen]byte{}, peer, true))

	check := func(pkt []byte, tags int, reason string) {
		t.Helper()
		in := at.frame(t, pkt, tags)
		delta := statDelta(t, h)
		ret, out := h.runOnIfindex(in, at.in)
		want, action := uint32(XDP_PASS), "PASS"
		if reason != "" {
			want, action = XDP_DROP, "DROP"
		}
		if ret != want || !bytes.Equal(in, out) {
			t.Errorf("NH %d, tags %d: action %d, changed %v, want %s unchanged", pkt[ethHeaderLen+6], tags, ret, !bytes.Equal(in, out), action)
		}
		for _, name := range []string{"DROP", "PASS", "DECAP_PROTO_DROP", "SPLIT_HORIZON_RX", "NON_DF_DROP", "L2_NO_FLOOD_DROP"} {
			var count uint64
			if name == reason || name == action {
				count = 1
			}
			if got := delta(name); got != count {
				t.Errorf("NH %d, tags %d: %s +%d, want +%d", pkt[ethHeaderLen+6], tags, name, got, count)
			}
		}
	}
	dst := net.ParseIP(at.sid())
	frame, err := buildL2EncapsulatedPacketNoSRH(peer[:], dst, 100, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), true)
	must(t, "build Ethernet payload", err)
	for _, reason := range []string{"NON_DF_DROP", "SPLIT_HORIZON_RX"} {
		if reason == "SPLIT_HORIZON_RX" {
			must(t, "shared ES", h.mapOps.CreateEsiPeer(esi, peer))
		}
		for _, v4 := range []bool{true, false} {
			ip, _, _ := decapPacket(t, dst, v4, true)
			check(ip, 0, "DECAP_PROTO_DROP")
			check(ip, 1, "")
		}
		check(frame, 0, reason)
	}
	fdb, err := h.mapOps.ListFdb()
	must(t, "read FDB", err)
	if len(fdb) != 0 {
		t.Errorf("learned from a rejected frame or an IP payload: %v", fdb)
	}
}
