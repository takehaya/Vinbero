package bpf

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func weightedPacket(t testing.TB, h *xdpTestHelper, v6 bool) []byte {
	e := &HeadendEntry{PolicyId: 5, Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), NumSegments: 1}
	e.SrcAddr = netip.MustParseAddr("fc00::1").As16()
	e.Segments[0] = netip.MustParseAddr("fd00:5fc::1").As16()
	var pkt []byte
	var err error
	if v6 {
		if err = h.mapOps.CreateHeadendV6("2001:db8:1::/48", e, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		pkt, err = buildSimpleIPv6Packet(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8:1::100"))
	} else {
		if err = h.mapOps.CreateHeadendV4("192.0.2.0/24", e, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		pkt, err = buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	}
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func BenchmarkWeightedPolicy(b *testing.B) {
	for _, n := range []int{1, 4} {
		for _, family := range []int{4, 6} {
			b.Run(fmt.Sprintf("IPv%d/%d", family, n), func(b *testing.B) {
				h := newXDPTestHelper(b)
				pkt := weightedPacket(b, h, family == 6)
				lists := make([]PolicyList, n)
				for i := range lists {
					lists[i] = PolicyList{Segments: []netip.Addr{netip.MustParseAddr(fmt.Sprintf("fd00:7::%d", i+1))}, Weight: uint32(i + 1)}
				}
				if err := h.mapOps.UpsertSRPolicyLists(5, lists); err != nil {
					b.Fatal(err)
				}
				if _, out := h.run(pkt); len(out) < 78 || out[53] < 1 || int(out[53]) > n || out[41] != 7 {
					b.Fatalf("no transport: %x", out)
				}
				for b.Loop() {
					h.runRepeat(pkt, 1)
				}
			})
		}
	}
}

func weightedLists() []PolicyList {
	return []PolicyList{{Segments: []netip.Addr{netip.MustParseAddr("fd00:7::1")}}, {Weight: 3, Segments: []netip.Addr{netip.MustParseAddr("fd00:7::2"), netip.MustParseAddr("fd00:7::3")}}}
}

func TestWeightedPolicyMTU(t *testing.T) {
	inNewNetns(t)
	in := linkUp(t, "wp-in", "fd00:9::1/64")
	up := linkUp(t, "wp-up", "fd00:7::4/64")
	neighAdd(t, up, "fd00:7::1")
	neighAdd(t, up, "fd00:7::2")
	ipCmd(t, "link", "set", "wp-up", "mtu", "1500")
	h := newXDPTestHelper(t)
	pkt := weightedPacket(t, h, false)
	pkt = append(pkt, make([]byte, 14+1420-len(pkt))...)
	binary.BigEndian.PutUint16(pkt[16:], 1420)
	if err := h.mapOps.UpsertSRPolicyLists(5, weightedLists()); err != nil {
		t.Fatal(err)
	}
	seen := map[byte]bool{}
	for i := 1; i < 128 && len(seen) < 2; i++ {
		pkt[29] = byte(i)
		action, out := h.runOnIfindex(pkt, uint32(in))
		sid := out[53]
		want := uint32(XDP_REDIRECT)
		if sid == 2 {
			want = XDP_PASS
		}
		if (sid != 1 && sid != 2) || action != want || len(out) != 14+1500+16*(int(sid)-1) {
			t.Fatalf("list %d action %d want %d, size %d", sid, action, want, len(out)-14)
		}
		seen[sid] = true
	}
	if len(seen) != 2 {
		t.Fatal(seen)
	}
}

func TestWeightedPolicyFlows(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		h := newXDPTestHelper(t)
		pkt := weightedPacket(t, h, v6)
		lists := weightedLists()
		if err := h.mapOps.UpsertSRPolicyLists(5, lists); err != nil {
			t.Fatal(err)
		}
		offset := 28
		if v6 {
			offset = 36
		}
		var count int
		for i := 1; i <= 10000; i++ {
			binary.BigEndian.PutUint16(pkt[offset:], uint16(i))
			_, out := h.run(pkt)
			if len(out) < 94 || out[77] != 1 || out[53] < 1 || out[53] > 2 {
				t.Fatalf("bad composition: %x", out)
			}
			if out[53] == 1 {
				count++
			}
			if i%50 == 0 {
				if err := h.mapOps.UpsertSRPolicyLists(5, lists); err != nil {
					t.Fatal(err)
				}
				if _, again := h.run(pkt); !bytes.Equal(again, out) {
					t.Fatalf("flow %d moved", i)
				}
			}
		}
		t.Logf("v6=%t first list %d/10000", v6, count)
		if count < 2300 || count > 2700 {
			t.Fatalf("1:3 split: %d", count)
		}
	}
}

func TestWeightedPolicyReplace(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt := weightedPacket(t, h, false)
	a, b := weightedLists(), weightedLists()
	b[0].Weight = ^uint32(0)
	b[1].Weight = 1
	b[0].Segments = []netip.Addr{netip.MustParseAddr("fd00:8::1"), netip.MustParseAddr("fd00:8::2")}
	b[1].Segments = []netip.Addr{netip.MustParseAddr("fd00:8::3")}
	oracle := func(l []PolicyList) [][]byte {
		if err := h.mapOps.UpsertSRPolicyLists(5, l); err != nil {
			t.Fatal(err)
		}
		frames := make([][]byte, 64)
		for i := range frames {
			pkt[29] = byte(i + 1)
			_, frames[i] = h.run(pkt)
		}
		return frames
	}
	old, next := oracle(a), oracle(b)
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := h.mapOps.UpsertSRPolicyLists(5, [][]PolicyList{a, b}[i%2]); err != nil {
				done <- err
				return
			}
		}
	}()
	defer func() {
		close(stop)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	var seen [2]int
	for n := range 10000 {
		i := n % len(old)
		pkt[29] = byte(i + 1)
		_, out := h.run(pkt)
		switch {
		case bytes.Equal(out, old[i]):
			seen[0]++
		case bytes.Equal(out, next[i]):
			seen[1]++
		default:
			t.Fatalf("mixed policy %x", out)
		}
	}
	if seen[0]*seen[1] == 0 {
		t.Fatal(seen)
	}
}

func TestWeightedPolicyGroups(t *testing.T) {
	h := newXDPTestHelper(t)
	paths := make([]EcmpPath, 2)
	for i := range paths {
		e := foldRoute(fmt.Sprintf("fd00:5::%d", i+1), 0, 0)
		e.Mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
		e.PolicyId = uint32(i + 1)
		paths[i] = EcmpPath{Entry: &e, Weight: 1}
		lists := weightedLists()
		lists[1].Weight = 1
		for j := range lists {
			lists[j].Segments[0] = netip.MustParseAddr(fmt.Sprintf("fd00:%d::%d", i+1, j+1))
		}
		if err := h.mapOps.UpsertSRPolicyLists(e.PolicyId, lists); err != nil {
			t.Fatal(err)
		}
	}
	const group = 42
	if err := h.mapOps.PutEcmpGroup(group, paths, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.CreateHeadendV4(foldPrefix, &HeadendEntry{GroupId: group, Mode: paths[0].Entry.Mode}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	pkt := foldPacket(t)
	for _, mask := range []uint32{3, 2, 1} {
		if err := h.mapOps.SetEcmpLive(group, uint64(mask)); err != nil {
			t.Fatal(err)
		}
		seen := map[[2]byte]bool{}
		for i := 1; i < 255; i++ {
			pkt[29] = byte(i)
			_, out := h.run(pkt)
			if len(out) < 94 || out[41] != out[77] || mask&(1<<(out[77]-1)) == 0 {
				t.Fatalf("wrong service or dead path: %x", out)
			}
			seen[[2]byte{out[77], out[53]}] = true
		}
		if len(seen) != 2*bits.OnesCount32(mask) {
			t.Fatalf("mask %d: %v", mask, seen)
		}
	}
}

func TestWeightedPolicyFold(t *testing.T) {
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	if err := h.mapOps.CreateHeadendV4(foldPrefix, &e, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	lists := weightedLists()
	lists[1] = PolicyList{Segments: []netip.Addr{netip.MustParseAddr("fd00:1:1:2::")}, Fold: PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}}
	if err := h.mapOps.UpsertSRPolicyLists(e.PolicyId, lists); err != nil {
		t.Fatal(err)
	}
	pkt := foldPacket(t)
	seen := map[byte]bool{}
	for i := 1; i < 100; i++ {
		pkt[29] = byte(i)
		_, out := h.run(pkt)
		seen[out[41]] = true
		if out[41] == 1 && (out[20] == 43 || outerIPv6DA(t, out) != netip.MustParseAddr("fd00:1:1:2:3:4::").As16()) {
			t.Fatalf("fold: %x", out)
		}
		if out[41] == 7 && out[20] != 43 {
			t.Fatalf("classic: %x", out)
		}
	}
	if !seen[1] || !seen[7] {
		t.Fatal(seen)
	}
}

func TestWeightedPolicyCutoffs(t *testing.T) {
	h := newXDPTestHelper(t)
	const high = ^uint32(0)
	for _, weights := range [][]uint32{{high, 1}, {high, 1, 1}, {1, high, high}, {high, high, high}, make([]uint32, MaxPolicyLists)} {
		lists := make([]PolicyList, len(weights))
		for i, w := range weights {
			lists[i] = PolicyList{Weight: w, Segments: []netip.Addr{netip.MustParseAddr(fmt.Sprintf("fd00::%x", i+1))}}
		}
		if err := h.mapOps.UpsertSRPolicyLists(5, lists); err != nil {
			t.Fatal(err)
		}
		var set BpfSrPolicyValue
		if err := h.objs.SrPolicyMap.Lookup(policyMapKey(5), &set); err != nil {
			t.Fatal(err)
		}
		var prev uint32
		for i, c := range set.Cutoff {
			if i+1 < len(weights) {
				if c <= prev || c == high {
					t.Errorf("unreachable list in %v: %v", weights, set.Cutoff)
					break
				}
			} else if c != high {
				t.Fatal(set.Cutoff)
			}
			prev = c
		}
	}
}

func TestWeightedPolicyTenantMTU(t *testing.T) {
	h := newXDPTestHelper(t)
	env := newEncapVrfEnv(t)
	ipCmd(t, "link", "set", "evrf-up", "mtu", "1500")
	// A kernel ingress lookup in the tenant table must not receive the
	// outer header when the main-table lookup reports an MTU failure.
	ipCmd(t, "-6", "route", "add", "table", "100", "fc00:e00::/32", "dev", "evrf-ten")
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: env.tenant}: 1}); err != nil {
		t.Fatal(err)
	}
	entry := &HeadendEntry{PolicyId: 5, Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS), NumSegments: 1}
	entry.SrcAddr = netip.MustParseAddr("fc00:e01::1").As16()
	entry.Segments[0] = netip.MustParseAddr("fc00:e00::3").As16()
	if err := h.mapOps.CreateHeadendV4In(1, "192.0.2.0/24", entry, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	ls := weightedLists()
	ls[0].Segments[0] = netip.MustParseAddr("fc00:e00::1")
	ls[1].Segments[0] = netip.MustParseAddr("fc00:e00::2")
	if err := h.mapOps.UpsertSRPolicyLists(5, ls); err != nil {
		t.Fatal(err)
	}
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatal(err)
	}
	pkt = append(pkt, make([]byte, 14+1420-len(pkt))...)
	binary.BigEndian.PutUint16(pkt[16:], 1420)
	seen := map[byte]bool{}
	for i := 1; i < 128 && len(seen) < 2; i++ {
		pkt[29] = byte(i)
		action, out := h.runOnIfindex(pkt, env.tenant)
		sid := out[53]
		if (sid == 1 && !env.redirectedToGateway(action, out)) || (sid == 2 && action != XDP_DROP) || (sid != 1 && sid != 2) {
			t.Fatalf("tenant list %d action %d, size %d", sid, action, len(out)-14)
		}
		seen[sid] = true
	}
	if len(seen) != 2 {
		t.Fatal(seen)
	}
}
