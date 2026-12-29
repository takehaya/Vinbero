package bpf

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

const foldPrefix = "192.0.2.0/24"

func foldRoute(service string, kind, slots uint8) HeadendEntry {
	e := HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED),
		NumSegments: 1, PolicyId: 1, FoldCsidLen: kind, FoldSlots: slots, SrcAddr: netip.MustParseAddr("fc00::1").As16()}
	e.Segments[0] = netip.MustParseAddr(service).As16()
	return e
}

func foldPacket(t *testing.T) []byte {
	t.Helper()
	pkt, err := buildSimpleIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func installFold(t *testing.T, h *xdpTestHelper, e HeadendEntry, f PolicyFold, transport ...string) {
	t.Helper()
	var list []netip.Addr
	for _, s := range transport {
		list = append(list, netip.MustParseAddr(s))
	}
	if err := h.mapOps.UpsertSRPolicyWithFold(e.PolicyId, list, f); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.CreateHeadendV4(foldPrefix, &e, OwnerRPC); err != nil {
		t.Fatal(err)
	}
}

func foldDA(t *testing.T, pkt []byte) netip.Addr {
	t.Helper()
	if len(pkt) < 54 || pkt[14]>>4 != 6 {
		t.Fatalf("not encapsulated: %x", pkt)
	}
	return netip.AddrFrom16([16]byte(pkt[38:54]))
}

// Install just the endpoint for the current hop. The next address must
// appear on the wire, even if the following hop is in the same container.
func TestServiceFoldWalk(t *testing.T) {
	for _, replace := range []bool{false, true} {
		for _, red := range []bool{false, true} {
			t.Run(fmt.Sprintf("replace=%t/red=%t", replace, red), func(t *testing.T) {
				var inner []byte
				for _, fold := range []bool{false, true} {
					h := newXDPTestHelper(t)
					e := foldRoute("fd00:1:3:4::", 2, 0x42)
					f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
					tr := []string{"fd00:1:1:2::"}
					hops := []string{"fd00:1:1::/48", "fd00:1:2::/48", "fd00:1:3:4::/64"}
					if replace {
						e = foldRoute("fd00:aabb:ccdd:3:4::", 0x84, 0x61)
						f = PolicyFold{Offset: 12, KindCSID: 0x84, BlockLen: 6}
						tr = []string{"fd00:aabb:ccdd:1:1::", "::2:2"}
						hops = []string{"fd00:aabb:ccdd:1:1::/80", "fd00:aabb:ccdd:2:2::/80", "fd00:aabb:ccdd:3:4::/80"}
					}
					if !red {
						e.Mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS)
					}
					if !fold {
						e.FoldSlots = 0
					}
					installFold(t, h, e, f, tr...)
					_, out := h.run(foldPacket(t))
					if (out[20] != 43) != (red && fold && !replace) {
						t.Fatalf("unexpected SRH: %x", out)
					}
					if fold && replace && !bytes.Equal(out[62:78], net.ParseIP("::3:4:2:2").To16()) {
						t.Fatalf("packed slot: %x", out)
					}
					for i, hop := range hops {
						if da := foldDA(t, out); !netip.MustParsePrefix(hop).Contains(da) {
							t.Fatalf("fold=%t hop %d got %s want %s", fold, i, da, hop)
						}
						if i == 2 {
							h.createSidFunctionWithVRF(hop, actionEndDT4, 0)
						} else if replace {
							h.createSidFunctionReplace(hop, actionEndReplace, 0, [16]byte{}, 4)
						} else {
							h.createSidFunctionUsid(hop, actionEndUn, 0, [16]byte{}, 4)
						}
						_, out = h.run(out)
					}
					if len(out) != len(foldPacket(t)) || out[14]>>4 != 4 {
						t.Fatalf("no decap: %x", out)
					}
					if !fold {
						inner = out[14:]
					} else if !bytes.Equal(inner, out[14:]) {
						t.Fatalf("inner changed: %x vs %x", inner, out[14:])
					}
				}
			})
		}
	}
}

// Compare the entire frame with an explicitly composed segment list,
// including the SRH order, payload length and the original inner packet.
func TestServiceFoldPackets(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt := foldPacket(t)
	for _, tc := range []struct {
		name, service string
		kind, slots   uint8
		f             PolicyFold
		transport     []string
		want          string // empty means append the full service as before
	}{
		{"argument", "fd00:1:3:4:beef::", 2, 0x43, PolicyFold{Offset: 10, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2:3::"}, "fd00:1:1:2:3:3:4:beef"},
		{"next32", "fd00:1:3:4:5:6::", 4, 0x42, PolicyFold{Offset: 8, KindCSID: 4, BlockLen: 4}, []string{"fd00:1:1:2::"}, "fd00:1:1:2:3:4:5:6"},
		{"several", "fd00:1:3:4::", 2, 0x42, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:2::1", "fd00:1:1:2::"}, "fd00:1:1:2:3:4::"},
		{"terminal zero", "fd00:1:3:4::", 0x84, 0x41, PolicyFold{Offset: 16, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::", "::"}, "::3:4"},
		{"mixed replace16", "fd00:1:3::", 0x82, 0x41, PolicyFold{Offset: 14, KindCSID: 0x82, BlockLen: 4, BlockIndex: 1}, []string{"fd00:2::1", "fd00:1:1::", "::2"}, "::3:2"},
		{"full replace container", "fd00:1:3:4::", 0x84, 0x41, PolicyFold{Offset: 12, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::", "1:2:3:4:5:6:7:8", "::2:2"}, "::3:4:2:2"},
		{"replace argument", "fd00:1:3:4::", 0x84, 0x41, PolicyFold{Offset: 12, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::4", "::2:2"}, ""},
		{"old route", "fd00:1:3:4::", 0, 0, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
		{"old policy", "fd00:1:3:4::", 2, 0x42, PolicyFold{}, []string{"fd00:1:1:2::"}, ""},
		{"wrong width", "fd00:1:3:4::", 4, 0x41, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
		{"wrong block", "fd00:2:3:4::", 2, 0x42, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
		{"wrong block length", "fd00:1:1:4::", 2, 0x61, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
		{"wrong replace block", "fd00:2:3:4::", 0x84, 0x41, PolicyFold{Offset: 12, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::", "::2:2"}, ""},
		{"gap next", "fd00:1:3:4::", 2, 0x42, PolicyFold{Offset: 12, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
		{"gap replace", "fd00:1:3:4::", 0x84, 0x41, PolicyFold{Offset: 8, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::", "::2:2"}, ""},
		{"occupied next", "fd00:1:3:4::", 2, 0x42, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::1"}, ""},
		{"occupied replace", "fd00:1:3:4::", 0x84, 0x41, PolicyFold{Offset: 12, KindCSID: 0x84, BlockLen: 4}, []string{"fd00:1:1:2::", "::1:2:2"}, ""},
		{"no space", "fd00:1:3:4::", 2, 0x42, PolicyFold{Offset: 14, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2:3:4:5::"}, ""},
		{"plugin bytes", "fd00:1:3:4::", 255, 255, PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}, []string{"fd00:1:1:2::"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := foldRoute(tc.service, tc.kind, tc.slots)
			installFold(t, h, e, tc.f, tc.transport...)
			_, got := h.run(pkt)
			list := append([]string{}, tc.transport...)
			if tc.want == "" {
				list = append(list, tc.service)
			} else {
				list[len(list)-1] = tc.want
			}
			e.PolicyId = 0
			var err error
			e.Segments, e.NumSegments, err = ParseSegments(list)
			if err != nil {
				t.Fatal(err)
			}
			if err = h.mapOps.CreateHeadendV4(foldPrefix, &e, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			_, want := h.run(pkt)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x, want %x", got, want)
			}
		})
	}
}

// Fold every combination of C-SID width, block length, slot count and offset
// that fits, and compare the container with one composed byte by byte.
func TestServiceFoldCombinations(t *testing.T) {
	h := newXDPTestHelper(t)
	pkt := foldPacket(t)
	n := 0
	// fold writes size bytes of the service, from the end of its block on,
	// to offset at of the last segment.
	fold := func(kind, block, slots, off, at uint8, transport ...[16]byte) {
		t.Helper()
		n++
		size := slots * (kind & 0x7f)
		var service [16]byte
		for i := range block + size {
			service[i] = 0xf0 + i // the block, as in the transport
			if i >= block {
				service[i] = 0x20 + i
			}
		}
		want := transport[len(transport)-1]
		copy(want[at:at+size], service[block:])
		var list []netip.Addr
		for _, s := range transport {
			list = append(list, netip.AddrFrom16(s))
		}
		if err := h.mapOps.UpsertSRPolicyWithFold(1, list, PolicyFold{Offset: off, KindCSID: kind, BlockLen: block}); err != nil {
			t.Fatal(err)
		}
		e := foldRoute(netip.AddrFrom16(service).String(), kind, block<<4|slots)
		if err := h.mapOps.CreateHeadendV4(foldPrefix, &e, OwnerRPC); err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		// One segment is the destination address, without an SRH. Of two,
		// the last is the first entry of the SRH.
		pos, next := 38, byte(4)
		if len(transport) == 2 {
			pos, next = 62, 43
		}
		if len(out) != pos+16+len(pkt)-14 || out[20] != next || [16]byte(out[pos:pos+16]) != want {
			t.Errorf("kind %#x block %d slots %d offset %d: got %x, want %x at %d", kind, block, slots, off, out, want, pos)
		}
	}
	for _, width := range []uint8{2, 4} {
		for block := uint8(1); block+width < 16; block++ {
			var first [16]byte
			for i := range block + width {
				first[i] = 0xf0 + i
				if i >= block {
					first[i] = 0x40 + i
				}
			}
			for off := block + width; off+width <= 16; off += width {
				last := first
				for i := block; i < off; i++ {
					last[i] = 0x80 + i
				}
				for slots := uint8(1); off+slots*width <= 16; slots++ {
					fold(width, block, slots, off, off, last)
				}
			}
			for off := width; off <= 16; off += width {
				var last [16]byte
				for i := off; i < 16; i++ {
					last[i] = 0x80 + i
				}
				fold(0x80|width, block, 1, off, off-width, first, last)
			}
		}
	}
	if n != 276 {
		t.Errorf("folded %d combinations, want 276", n)
	}
}

func TestServiceFoldFamilies(t *testing.T) {
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	installFold(t, h, e, f, "fd00:1:1:2::")
	pkt, err := buildSimpleIPv6Packet(net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2"))
	if err != nil {
		t.Fatal(err)
	}
	if err = h.mapOps.CreateHeadendV6("2001:db8::2/128", &e, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	_, out := h.run(pkt)
	want := netip.MustParseAddr("fd00:1:1:2:3:4::")
	if foldDA(t, out) != want || out[20] != 41 || len(out) != len(pkt)+40 {
		t.Fatalf("IPv6: %x", out)
	}
	l2, err := buildVlanTaggedIPv4Packet(100, net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4())
	if err != nil {
		t.Fatal(err)
	}
	e.Mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
	// L2 ignores even a matching policy and nonzero padding.
	if err = h.mapOps.CreateHeadendL2(1, 100, &e, [ESILen]byte{}); err != nil {
		t.Fatal(err)
	}
	_, out = h.run(l2)
	if foldDA(t, out) != netip.AddrFrom16(e.Segments[0]) || out[20] != 143 || !bytes.Equal(out[54:], l2) {
		t.Fatalf("L2: %x", out)
	}
}

func TestServiceFoldECMP(t *testing.T) {
	h := newXDPTestHelper(t)
	a := foldRoute("fd00:1:3:4::", 2, 0x42)
	b := foldRoute("fd00:2:4:5::", 2, 0x42)
	b.PolicyId = 2
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	installFold(t, h, a, f, "fd00:1:1:2::")
	installFold(t, h, b, f, "fd00:3:1:2::")
	if err := h.mapOps.PutEcmpGroup(17, []EcmpPath{{Entry: &a, Weight: 1}, {Entry: &b, Weight: 1}}, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	a.GroupId = 17
	if err := h.mapOps.CreateHeadendV4(foldPrefix, &a, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i := 1; i <= 128; i++ {
		pkt, err := buildUDPIPv4Packet(net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), uint16(i), 80)
		if err != nil {
			t.Fatal(err)
		}
		_, out := h.run(pkt)
		da := foldDA(t, out).String()
		switch da {
		case "fd00:1:1:2:3:4::":
			if out[20] != 4 {
				t.Fatalf("unexpected SRH: %x", out)
			}
		case "fd00:3:1:2::":
			if out[20] != 43 || !bytes.Equal(out[62:78], b.Segments[0][:]) {
				t.Fatalf("wrong service: %x", out)
			}
		default:
			t.Fatalf("unexpected DA %s", da)
		}
		seen[da] = true
	}
	if len(seen) != 2 {
		t.Fatalf("members: %v", seen)
	}
}

// Pinned policies written before the publication number was introduced
// still steer traffic, even when the new route already has fold metadata.
func TestServiceFoldPinnedPolicy(t *testing.T) {
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	installFold(t, h, e, f, "fd00:1:1:2::")
	var pol BpfSrPolicyValue
	if err := h.objs.SrPolicyMap.Lookup(e.PolicyId, &pol); err != nil {
		t.Fatal(err)
	}
	pol.Segs[MaxSegments-1] = [16]byte{}
	if err := h.objs.SrPolicyMap.Put(e.PolicyId, &pol); err != nil {
		t.Fatal(err)
	}
	_, got := h.run(foldPacket(t))
	if got[20] != 43 || !bytes.Equal(got[62:78], e.Segments[0][:]) {
		t.Fatalf("legacy NEXT policy: %x", got)
	}
}

// TestServiceFoldPolicyReuse checks that every frame is one that some published
// policy encodes while a writer replaces the policy. It passes without the
// publication check too: the window that check closes needs two complete map
// updates between the read of the descriptor and the copy of the list, which a
// write loop does not reach.
func TestServiceFoldPolicyReuse(t *testing.T) {
	// Change one byte so even a torn transport is a known address. A
	// stale NEXT descriptor could fold into the classic End (third SID)
	// despite matching block, adjacent slot and free space.
	addrs := []string{"fd00:1:1:2::", "fd00:1:1:2:5::", "fd00:1:1:2:6::"}
	folds := []PolicyFold{{Offset: 8, KindCSID: 2, BlockLen: 4}, {Offset: 10, KindCSID: 2, BlockLen: 4}, {}}
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	pkt := foldPacket(t)
	var transports [][]netip.Addr
	var frames [][]byte
	for i, addr := range addrs {
		transports = append(transports, []netip.Addr{netip.MustParseAddr(addr)})
		installFold(t, h, e, PolicyFold{}, addr)
		_, plain := h.run(pkt)
		frames = append(frames, plain)
		if folds[i].Offset != 0 {
			installFold(t, h, e, folds[i], addr)
			_, folded := h.run(pkt)
			if folded[20] != 4 {
				t.Fatalf("not folded: %x", folded)
			}
			frames = append(frames, folded)
		}
	}
	started := make(chan struct{})
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		// Write each version twice so a CPU alternating between two
		// hash elements also changes the contents of each element.
		for i := 0; ; i++ {
			if i == 2*len(addrs) {
				close(started)
			}
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			j := (i / 2) % len(addrs)
			if err := h.mapOps.UpsertSRPolicyWithFold(e.PolicyId, transports[j], folds[j]); err != nil {
				done <- err
				return
			}
		}
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	}
	defer func() {
		close(stop)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	for range 2000 {
		action, out := h.run(pkt)
		if action != XDP_PASS || !slices.ContainsFunc(frames, func(frame []byte) bool { return bytes.Equal(out, frame) }) {
			t.Fatalf("mixed policy: action %d, %x", action, out)
		}
	}
}

func TestServiceFoldRequiresOneService(t *testing.T) {
	h := newXDPTestHelper(t)
	e := foldRoute("fd00:1:3:4::", 2, 0x42)
	e.NumSegments = 2
	e.Segments[1] = netip.MustParseAddr("fd00:1:5:6::").As16()
	f := PolicyFold{Offset: 8, KindCSID: 2, BlockLen: 4}
	installFold(t, h, e, f, "fd00:1:1:2::")
	pkt := foldPacket(t)
	_, out := h.run(pkt)
	if foldDA(t, out).String() != "fd00:1:1:2::" || out[20] != 43 || out[57] != 2 ||
		!bytes.Equal(out[62:78], e.Segments[1][:]) || !bytes.Equal(out[78:94], e.Segments[0][:]) {
		t.Fatalf("changed multi-service list: %x", out)
	}
}
