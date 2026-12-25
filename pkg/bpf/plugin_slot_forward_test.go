package bpf

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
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

// plugin-h-encaps hands a packet from a tenant AC to the built-in H.Encaps,
// which looks the outer header up in the main table and redirects it.
// Handed to the kernel, the outer header would be routed in the VRF table
// of the ingress port, which is enslaved to the VRF device here and ends in
// an unreachable default.
func TestPluginHEncapsHandsTenantPacketToBuiltin(t *testing.T) {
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
	wantRet, want := h.runOnIfindex(s.frame, e.tenant)
	if !e.redirectedToGateway(wantRet, want) {
		t.Fatalf("%s from the tenant AC: ret %d dst MAC %x, want XDP_REDIRECT to the gateway %s",
			arms[0].name, wantRet, want[0:6], e.gwMAC)
	}
	arms[2].apply(t)
	if ret, got := h.runOnIfindex(s.frame, e.tenant); ret != wantRet || !bytes.Equal(got, want) {
		t.Errorf("%s from the tenant AC: action %d, want the built-in's XDP_REDIRECT (%d)\n got %x\nwant %x",
			arms[2].name, ret, wantRet, got, want)
	}
}

const (
	slotPluginACLObject      = "../../sdk/examples/plugin-acl-prefix/plugin.o"
	slotPluginACLProgram     = "plugin_acl_prefix"
	slotPluginCounterObject  = "../../sdk/examples/plugin-counter/plugin.o"
	slotPluginCounterProgram = "plugin_counter"
	slotSimpleACLObject      = "../../sdk/examples/simple-acl/plugin.o"
	slotSimpleACLProgram     = "simple_acl"
)

// slotPluginMap returns the map named name that prog uses.
func slotPluginMap(t *testing.T, prog *ebpf.Program, name string) *ebpf.Map {
	t.Helper()
	info, err := prog.Info()
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := info.MapIDs()
	for _, id := range ids {
		m, err := ebpf.NewMapFromID(id)
		if err != nil {
			t.Fatal(err)
		}
		if mi, err := m.Info(); err == nil && mi.Name == name {
			t.Cleanup(func() { _ = m.Close() })
			return m
		}
		_ = m.Close()
	}
	t.Fatalf("%s does not use a map named %s", prog, name)
	return nil
}

// slotACLAux is plugin_acl_prefix_aux: deny_src (vinbero_ipv6_prefix_t:
// prefix_len, 7 bytes of padding, the address) and action, little endian.
func slotACLAux(t *testing.T, prefix string, action uint32) *SidAuxEntry {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	raw := []byte{byte(p.Bits()), 0, 0, 0, 0, 0, 0, 0}
	addr := p.Addr().As16()
	raw = append(raw, addr[:]...)
	raw = binary.LittleEndian.AppendUint32(raw, action)
	return NewSidAuxPluginRaw(raw)
}

// plugin-acl-prefix, simple-acl and plugin-counter hand every packet they
// let through to the built-in End, so a SID on any of them is an End with
// an ACL or a counter in front. Passing it to the kernel instead leaves the SID as the
// destination, which the kernel does not own, and the segment list never
// advances.
func TestPluginExamplesHandAllowedPacketsToEnd(t *testing.T) {
	requireBPF(t)
	h := newXDPTestHelper(t)
	acl := loadSlotPlugin(t, h, slotPluginACLObject, slotPluginACLProgram, nil, false)
	counter := loadSlotPlugin(t, h, slotPluginCounterObject, slotPluginCounterProgram, nil, false)
	simpleACL := loadSlotPlugin(t, h, slotSimpleACLObject, slotSimpleACLProgram, nil, false)
	two := []string{"fd00:1:100::3", slotBenchSID}

	for _, tc := range []struct {
		name   string
		plugin *ebpf.Program
		frame  []byte
	}{
		{"acl SL=1", acl, slotEndFrame(t, two, 1)},
		{"acl SL=1 VLAN", acl, slotTagged(slotEndFrame(t, two, 1), 100)},
		{"acl SL=0", acl, slotEndFrame(t, two, 0)},
		{"counter SL=1", counter, slotEndFrame(t, two, 1)},
		{"counter SL=1 QinQ", counter, slotTagged(slotTagged(slotEndFrame(t, two, 1), 100), 200)},
		{"simple-acl SL=1", simpleACL, slotEndFrame(t, two, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSlotEndScenario(t, h, tc.plugin, tc.frame)
			checkSlotArms(t, h, s, !strings.HasSuffix(tc.name, "SL=0"))
		})
	}

	// The rule: fd00:1:1::1, the frames' source, is in fd00:1:1::/64 and not
	// in fd00:99::/64.
	frame := slotEndFrame(t, two, 1)
	s := newSlotEndScenario(t, h, acl, frame)
	s.arms()[0].apply(t)
	wantRet, want := h.run(frame)
	for _, tc := range []struct {
		name    string
		aux     *SidAuxEntry
		dropped bool
	}{
		{"matching deny rule", slotACLAux(t, "fd00:1:1::/64", 1), true},
		{"matching rule with action 0", slotACLAux(t, "fd00:1:1::/64", 0), false},
		{"deny rule that does not match", slotACLAux(t, "fd00:99::/64", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.progs.Update(slotEndpointPlugin, acl, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			entry := &SidFunctionEntry{Action: uint8(slotEndpointPlugin)}
			if err := h.mapOps.CreateSidFunction(slotBenchSID+"/128", entry, tc.aux, OwnerRPC); err != nil {
				t.Fatal(err)
			}
			ret, got := h.run(frame)
			switch {
			case tc.dropped && ret != XDP_DROP:
				t.Errorf("action %d, want XDP_DROP (%d)", ret, XDP_DROP)
			case !tc.dropped && (ret != wantRet || !bytes.Equal(got, want)):
				t.Errorf("action %d, %d bytes; built-in End: action %d, %d bytes\n got %x\nwant %x",
					ret, len(got), wantRet, len(want), got, want)
			}
		})
	}

	// simple-acl still drops a source in its deny map.
	deny := slotPluginMap(t, simpleACL, "acl_deny_map")
	src := netip.MustParseAddr("fd00:1:1::1").As16()
	if err := deny.Put(src, uint8(1)); err != nil {
		t.Fatal(err)
	}
	newSlotEndScenario(t, h, simpleACL, frame).arms()[2].apply(t)
	if ret, _ := h.run(frame); ret != XDP_DROP {
		t.Errorf("simple-acl with the source denied: action %d, want XDP_DROP (%d)", ret, XDP_DROP)
	}
}
