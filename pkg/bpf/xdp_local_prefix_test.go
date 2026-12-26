package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	vinberov1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/config"
)

// createLocalEntry writes what vinberod's watcher writes for a connected
// prefix or an own address of vrfID.
func (h *xdpTestHelper) createLocalEntry(vrfID uint32, prefix string) {
	h.t.Helper()
	if err := h.mapOps.PutLocalPrefix(vrfID, netip.MustParsePrefix(prefix)); err != nil {
		h.t.Fatalf("put local prefix %s in vrf %d: %v", prefix, vrfID, err)
	}
}

// putHeadend writes an H.Encaps entry for prefix in vrfID with flags and an
// ECMP group (0 = none).
func (h *xdpTestHelper) putHeadend(vrfID uint32, prefix string, src [16]byte, segs [MaxSegments][16]byte, flags uint8, group uint32) {
	h.t.Helper()
	entry := &HeadendEntry{
		Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
		NumSegments: 1, SrcAddr: src, Segments: segs, Flags: flags, GroupId: group,
	}
	var err error
	if netip.MustParsePrefix(prefix).Addr().Is4() {
		err = h.mapOps.CreateHeadendV4In(vrfID, prefix, entry, OwnerRPC)
	} else {
		err = h.mapOps.CreateHeadendV6In(vrfID, prefix, entry, OwnerRPC)
	}
	if err != nil {
		h.t.Fatalf("create headend %s in vrf %d: %v", prefix, vrfID, err)
	}
}

// A packet for a connected prefix or an own address of its VRF (a local
// prefix) is handed to the kernel unchanged under a default route,
// from the global VRF and from a tenant AC alike; a longer
// imported entry inside the local prefix and a destination outside it are
// still encapsulated.
func TestXDPProgLocalPrefixPassesUnderCoveringEntry(t *testing.T) {
	srcAddr, _ := ParseIPv6("fc00::1")
	segments, numSegments, _ := ParseSegments([]string{"fc00::200"})
	v4pkt := func(t *testing.T, dst string) []byte {
		t.Helper()
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("192.0.2.1").To4(), net.ParseIP(dst).To4())
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	v6pkt := func(t *testing.T, dst string) []byte {
		t.Helper()
		return buildICMPv6To(t, dst, icmp6EchoRequest)
	}
	cases := []struct {
		name string
		pkt  func(*testing.T, string) []byte
		dst  string
		pass bool
	}{
		{"own IPv4 address", v4pkt, "10.99.0.1", true},
		{"host of a connected IPv4 subnet", v4pkt, "10.99.0.7", true},
		{"IPv4 directed broadcast", v4pkt, "10.99.0.255", true},
		{"host route imported inside the subnet", v4pkt, "10.99.0.50", false},
		{"IPv4 destination outside", v4pkt, "198.51.100.1", false},
		{"own IPv6 address", v6pkt, "2001:db8:99::1", true},
		{"host of a connected IPv6 prefix", v6pkt, "2001:db8:99::7", true},
		{"IPv6 destination outside", v6pkt, "2001:db8:aa::1", false},
	}
	for _, vrf := range []uint32{0, 1} {
		t.Run(fmt.Sprintf("vrf %d", vrf), func(t *testing.T) {
			h := newXDPTestHelper(t)
			if vrf != 0 {
				if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
					t.Fatalf("SetIngressPolicy: %v", err)
				}
				if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: 1}: vrf}); err != nil {
					t.Fatalf("SetIngressVrf: %v", err)
				}
				h.headendVRFs = []uint32{vrf}
			}
			h.createHeadendEntry("0.0.0.0/0", srcAddr, [16]byte{}, segments, numSegments, true)
			h.createHeadendEntry("10.99.0.50/32", srcAddr, [16]byte{}, segments, numSegments, true)
			h.createHeadendEntry("::/0", srcAddr, [16]byte{}, segments, numSegments, false)
			for _, p := range []string{"10.99.0.0/24", "10.99.0.1/32", "10.99.0.255/32"} {
				h.createLocalEntry(vrf, p)
			}
			for _, p := range []string{"2001:db8:99::/64", "2001:db8:99::1/128"} {
				h.createLocalEntry(vrf, p)
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					pkt := c.pkt(t, c.dst)
					ret, out := h.run(pkt)
					if ret != XDP_PASS {
						t.Fatalf("expected XDP_PASS, got %d", ret)
					}
					if c.pass {
						if !bytes.Equal(out[:len(pkt)], pkt) {
							t.Fatalf("the packet for %s was encapsulated", c.dst)
						}
						return
					}
					if !verifyOuterIPv6Header(t, out, srcAddr, segments[0]) {
						t.Fatalf("the packet for %s was not encapsulated", c.dst)
					}
				})
			}
		})
	}
}

// A frame to an IRB anycast gateway MAC whose destination this PE serves
// itself -- the gateway's address, or a host of another local bridge domain
// -- is handed to the kernel unchanged, in both gateway modes, although
// another PE's route in the L3 VRF covers it (a default route, an
// aggregate). The local prefixes of the L3 VRF, its SVIs' connected
// subnets and addresses, decide that. In symmetric mode, a remote host's RT2
// route inside a local subnet still encapsulates.
//
// The environment is setupAsymmetricIRBEnv: L3 VRF 7 with the SVIs br100
// (10.10.0.1/24, BD 100) and br200 (10.20.0.1/24, BD 200), host C
// (10.20.0.30) local in BD 200.
func TestXDPProgIRBLocalPrefixOverCoveringRoute(t *testing.T) {
	cases := []struct {
		name      string
		prefix    string
		dst       string
		pass      bool
		symmetric bool // the case is for the symmetric mode only
	}{
		{"gateway address, default route", "0.0.0.0/0", "10.10.0.1", true, false},
		{"gateway address, aggregate", "10.0.0.0/8", "10.10.0.1", true, false},
		{"host of another local BD, default route", "0.0.0.0/0", "10.20.0.30", true, false},
		{"host of another local BD, aggregate", "10.0.0.0/8", "10.20.0.30", true, false},
		{"remote host's RT2 route inside a local subnet", "10.20.0.99/32", "10.20.0.99", false, true},
	}
	for _, mode := range []struct {
		name string
		asym uint8
	}{
		{"asymmetric", 1},
		{"symmetric", 0},
	} {
		for _, c := range cases {
			if c.symmetric && mode.asym != 0 {
				continue
			}
			t.Run(mode.name+"/"+c.name, func(t *testing.T) {
				env := setupAsymmetricIRBEnv(t, 0, vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
				var gw100, gw200 BdIrbGwKey
				gw100.BdId = 100
				copy(gw100.Mac[:], env.bd100GW)
				gw200.BdId = 200
				copy(gw200.Mac[:], env.bd200GW)
				if err := env.h.mapOps.SetIrbGateways(map[BdIrbGwKey]BdIrbGwVal{
					gw100: {L3VrfId: 7, SviIfindex: env.br100Idx, L3VrfIfindex: env.vrfIdx, Asymmetric: mode.asym},
					gw200: {L3VrfId: 7, SviIfindex: env.br200Idx, L3VrfIfindex: env.vrfIdx, Asymmetric: mode.asym},
				}); err != nil {
					t.Fatalf("SetIrbGateways: %v", err)
				}
				env.h.headendVRFs = []uint32{7}
				env.h.createHeadendEntry(c.prefix, env.srcAddr, [16]byte{}, env.rt5Segs, 1, true)
				for _, p := range []string{"10.10.0.0/24", "10.10.0.1/32", "10.10.0.255/32", "10.20.0.0/24", "10.20.0.1/32", "10.20.0.255/32"} {
					env.h.createLocalEntry(7, p)
				}

				pkt := buildIRBEthIPv4(t, env.hostAMAC, env.bd100GW, 0, net.ParseIP("10.10.0.10"), net.ParseIP(c.dst), 64, 0x4242)
				ret, out := env.h.runOnIfindex(pkt, env.ingressIdx)
				passed := ret == XDP_PASS && len(out) >= len(pkt) && bytes.Equal(out[:len(pkt)], pkt)
				if passed == c.pass {
					return
				}
				et := binary.BigEndian.Uint16(out[12:14])
				if et == 0x86DD && len(out) >= ethHeaderLen+ipv6HeaderLen {
					t.Fatalf("frame to gateway MAC for %s with headend %s in the L3 VRF: ret=%d, encapsulated to %s (want handed to the kernel: %v)",
						c.dst, c.prefix, ret, net.IP(out[ethHeaderLen+24:ethHeaderLen+40]), c.pass)
				}
				t.Fatalf("frame to gateway MAC for %s with headend %s in the L3 VRF: ret=%d ethertype=0x%04x (want handed to the kernel: %v)",
					c.dst, c.prefix, ret, et, c.pass)
			})
		}
	}
}

// On the same prefix as a local prefix, an entry without
// HeadendFlagYieldsLocal (an operator's, a plugin's, a MUP gate) still
// encapsulates, while one with it (a route BGP imported) hands the packet to
// the kernel. The flag is read from the headend map's entry, also when that
// entry is an ECMP trigger whose paths do not carry it. A longer local
// prefix inside the entry wins either way.
func TestXDPProgLocalPrefixTie(t *testing.T) {
	src, _ := ParseIPv6("fc00::1")
	segs, _, _ := ParseSegments([]string{"fc00::200"})
	pathSegs, _, _ := ParseSegments([]string{"fc00::300"})
	v4 := func(t *testing.T, dst string) []byte {
		t.Helper()
		pkt, err := buildSimpleIPv4Packet(net.ParseIP("192.0.2.1").To4(), net.ParseIP(dst).To4())
		if err != nil {
			t.Fatal(err)
		}
		return pkt
	}
	cases := []struct {
		name   string
		prefix string
		flags  uint8
		group  bool
		dst    string
		pass   bool
	}{
		{"operator entry, same prefix", "10.99.0.0/24", 0, false, "10.99.0.7", false},
		{"operator entry, longer local prefix inside", "10.99.0.0/24", 0, false, "10.99.0.1", true},
		{"imported entry, same prefix", "10.99.0.0/24", HeadendFlagYieldsLocal, false, "10.99.0.7", true},
		{"imported ECMP trigger, same prefix", "10.99.0.0/24", HeadendFlagYieldsLocal, true, "10.99.0.7", true},
		{"operator ECMP trigger, same prefix", "10.99.0.0/24", 0, true, "10.99.0.7", false},
		{"imported host route, same prefix as an own address", "10.99.0.1/32", HeadendFlagYieldsLocal, false, "10.99.0.1", true},
		{"operator host route, same prefix as an own address", "10.99.0.1/32", 0, false, "10.99.0.1", false},
		{"imported IPv6 entry, same prefix", "2001:db8:99::/64", HeadendFlagYieldsLocal, false, "2001:db8:99::7", true},
		{"operator IPv6 entry, same prefix", "2001:db8:99::/64", 0, false, "2001:db8:99::7", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			var group uint32
			if c.group {
				group = 9
				if err := h.mapOps.PutEcmpGroup(group, []EcmpPath{{Entry: &HeadendEntry{
					Mode:        uint8(vinberov1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
					NumSegments: 1, SrcAddr: src, Segments: pathSegs,
				}, Weight: 1}}, OwnerRPC); err != nil {
					t.Fatal(err)
				}
			}
			h.putHeadend(0, "0.0.0.0/0", src, segs, 0, 0)
			h.putHeadend(0, c.prefix, src, segs, c.flags, group)
			for _, p := range []string{"10.99.0.0/24", "10.99.0.1/32", "2001:db8:99::/64"} {
				h.createLocalEntry(0, p)
			}
			var pkt []byte
			if netip.MustParseAddr(c.dst).Is4() {
				pkt = v4(t, c.dst)
			} else {
				pkt = buildICMPv6To(t, c.dst, icmp6EchoRequest)
			}
			ret, out := h.run(pkt)
			if ret != XDP_PASS {
				t.Fatalf("expected XDP_PASS, got %d", ret)
			}
			passed := bytes.Equal(out[:len(pkt)], pkt)
			if passed != c.pass {
				t.Fatalf("handed to the kernel unchanged: %v, want %v", passed, c.pass)
			}
			if !c.pass {
				want := segs[0]
				if c.group {
					want = pathSegs[0]
				}
				if !verifyOuterIPv6Header(t, out, src, want) {
					t.Fatal("not encapsulated by the entry")
				}
			}
		})
	}
}

// Filling a local trie must leave all the route slots available.
func TestLocalPrefixCapacityIndependentOfHeadend(t *testing.T) {
	cfg := &config.Config{}
	cfg.Setting.Entries.LocalPrefix.Capacity = 2
	cfg.Setting.Entries.Headendv4.Capacity = 2
	objs, err := ReadCollection(nil, cfg)
	if err != nil {
		if !canRunBPF() {
			t.Skipf("load BPF collection: %v", err)
		}
		t.Fatal(err)
	}
	defer func() { _ = objs.Close() }()
	m := NewMapOperations(objs)
	for _, p := range []string{"10.0.0.1/32", "10.0.0.2/32"} {
		if err := m.PutLocalPrefix(0, netip.MustParsePrefix(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.PutLocalPrefix(0, netip.MustParsePrefix("10.0.0.3/32")); !errors.Is(err, ErrLocalPrefixFull) {
		t.Fatalf("third local prefix: %v, want ErrLocalPrefixFull", err)
	}
	for _, p := range []string{"0.0.0.0/0", "10.0.0.1/32"} {
		if err := m.CreateHeadendV4(p, &HeadendEntry{Mode: 2, NumSegments: 1}, OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
}
