package bpf

import (
	"bytes"
	"testing"
)

// The example plugins plugin-end and plugin-h-encaps cannot redirect, so a
// packet whose next hop the FIB resolves goes to the kernel to be forwarded.
// In TestPluginSlotEquivalence the FIB never resolves; here it does, through
// the main table of newEncapVrfEnv (fc00:e00::/32 via a gateway with a
// permanent neighbour entry).

// checkPluginPassesResolved runs the built-in arm and the plugin arm of s on
// ifindex. The built-in must redirect to the gateway, which shows the lookup
// resolved. The plugin must hand the kernel the built-in's packet with the
// frame's own MAC addresses: with the gateway's, the kernel takes the frame
// for another host (PACKET_OTHERHOST) and drops it. hopLimit is the offset
// of the hop limit the plugin gives back for the kernel's forwarding, or -1.
func checkPluginPassesResolved(t *testing.T, h *xdpTestHelper, e *encapVrfEnv, s *slotScenario, ifindex uint32, hopLimit int) {
	t.Helper()
	arms := s.arms()
	arms[0].apply(t)
	wantRet, builtin := h.runOnIfindex(s.frame, ifindex)
	if !e.redirectedToGateway(wantRet, builtin) {
		t.Fatalf("%s: ret %d dst MAC %x, want XDP_REDIRECT to the gateway %s", arms[0].name, wantRet, builtin[0:6], e.gwMAC)
	}
	want := append([]byte{}, builtin...)
	copy(want[0:12], s.frame[0:12])
	if hopLimit >= 0 {
		want[hopLimit] = s.frame[hopLimit]
	}
	plugin := arms[2]
	plugin.apply(t)
	ret, got := h.runOnIfindex(s.frame, ifindex)
	if ret != XDP_PASS || !bytes.Equal(got, want) {
		t.Errorf("%s with a resolved next hop: action %d, want XDP_PASS (%d)\n got %x\nwant %x",
			plugin.name, ret, XDP_PASS, got, want)
	}
}

// A resolved next hop: the plugins hand the kernel a frame still addressed
// to this node. No subtests: they would run on another thread, outside the
// namespace.
func TestPluginSlotPassesResolvedFrameUnaddressed(t *testing.T) {
	requireBPF(t)
	h := newXDPTestHelper(t)
	endPlugin := loadSlotPlugin(t, h, slotPluginEndObject, slotPluginEndProgram, nil, false)
	encapsPlugin := loadSlotPlugin(t, h, slotPluginEncapsObject, slotPluginEncapsProgram, nil, false)
	e := newEncapVrfEnv(t)

	end := newSlotEndScenario(t, h, endPlugin, slotEndFrame(t, []string{"fc00:e00::3", slotBenchSID}, 1))
	checkPluginPassesResolved(t, h, e, end, e.global, ethHeaderLen+7)

	encaps := newSlotEncapsScenario(t, h, encapsPlugin, slotEncapsFrame(t), []string{"fc00:e00::1"})
	checkPluginPassesResolved(t, h, e, encaps, e.global, -1)
}

// plugin-h-encaps drops a packet from a tenant AC. Handed to the kernel, its
// outer header would be routed in the VRF table of the port it came in on,
// which ends in an unreachable default, not in the main table the built-in
// looks it up in.
func TestPluginHEncapsDropsTenantPacket(t *testing.T) {
	requireBPF(t)
	h := newXDPTestHelper(t)
	encapsPlugin := loadSlotPlugin(t, h, slotPluginEncapsObject, slotPluginEncapsProgram, nil, false)
	e := newEncapVrfEnv(t)

	const vrf = 1
	s := newSlotEncapsScenario(t, h, encapsPlugin, slotEncapsFrame(t), []string{"fc00:e00::1"})
	src, err := ParseIPv6("fc00::1")
	if err != nil {
		t.Fatal(err)
	}
	segs, n, err := ParseSegments([]string{"fc00:e00::1"})
	if err != nil {
		t.Fatal(err)
	}
	s.point = func(slot uint32) {
		entry := &HeadendEntry{Mode: uint8(slot), NumSegments: n, SrcAddr: src, Segments: segs}
		if err := h.mapOps.CreateHeadendV4In(vrf, slotBenchTrigger, entry, OwnerRPC); err != nil {
			t.Fatalf("point the tenant headend entry at slot %d: %v", slot, err)
		}
	}
	if err := h.mapOps.SetIngressPolicy(true, false, 0); err != nil {
		t.Fatal(err)
	}
	if err := h.mapOps.SetIngressVrf(map[IngressACKey]uint32{{Ifindex: e.tenant}: vrf}); err != nil {
		t.Fatal(err)
	}

	arms := s.arms()
	arms[0].apply(t)
	if ret, out := h.runOnIfindex(s.frame, e.tenant); !e.redirectedToGateway(ret, out) {
		t.Fatalf("%s from the tenant AC: ret %d dst MAC %x, want XDP_REDIRECT to the gateway %s",
			arms[0].name, ret, out[0:6], e.gwMAC)
	}
	arms[2].apply(t)
	if ret, _ := h.runOnIfindex(s.frame, e.tenant); ret != XDP_DROP {
		t.Errorf("%s from the tenant AC: action %d, want XDP_DROP (%d)", arms[2].name, ret, XDP_DROP)
	}
}
