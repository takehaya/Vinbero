package bpf

import (
	"bytes"
	"net"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

func TestPluginNextCSIDPackets(t *testing.T) {
	h := newXDPTestHelperWithStats(t)
	const slot = 33
	prog := loadSlotPlugin(t, h, "../../sdk/examples/plugin-custom-behavior/plugin.o", "plugin_custom_behavior", map[string]any{"enable_stats": uint8(1)}, false)
	if err := h.objs.SidEndpointProgs.Update(uint32(slot), prog, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(uint32(slot)) })
	for _, tc := range []struct {
		name, prefix, container, shifted string
		format                           byte
	}{
		{"F3216", "fc00:1:2:e001::/64", "fc00:1:2:e001:3:4:5:6", "fc00:1:3:4:5:6::", 1},
		{"F4816", "fc00:2:3:4:e002::/80", "fc00:2:3:4:e002:5:6:7", "fc00:2:3:5:6:7::", 2},
		{"F3232", "fc00:3:4:5:6:7::/96", "fc00:3:4:5:6:7:8:9", "fc00:3:8:9::", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := &SidFunctionEntry{Action: slot}
			if err := h.mapOps.CreateSidFunction(tc.prefix, entry, NewSidAuxPluginRaw([]byte{tc.format}), OwnerRPC); err != nil {
				t.Fatal(err)
			}
			h.grantPluginEndtVrf(uint32(entry.AuxIndex), 1)
			packet := func(dst string) []byte {
				pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("2001:db8::1"), net.ParseIP(dst), net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
				if err != nil {
					t.Fatal(err)
				}
				return pkt
			}
			before := slotStatPackets(t, h.mapOps, MapTypeEndpoint, slot)
			ret, out := h.run(packet(tc.container))
			if ret != XDP_PASS || !bytes.Equal(out, packet(tc.shifted)) {
				t.Fatalf("action %d, packet %x, want XDP_PASS with only the destination changed to %s", ret, out, tc.shifted)
			}
			if slotStatPackets(t, h.mapOps, MapTypeEndpoint, slot) != before+1 {
				t.Fatal("expected one plugin invocation")
			}

			// Argument zero must reach the granted End.DT4, not the FIB with
			// the bare locator block as destination.
			terminal := packet(netip.MustParsePrefix(tc.prefix).Addr().String())
			_, out = h.run(terminal)
			if len(out) != len(terminal)-40 || !bytes.Equal(out[14:16], terminal[54:56]) {
				t.Fatalf("expected decapsulated IPv4 packet, got %x", out)
			}
		})
	}
}
