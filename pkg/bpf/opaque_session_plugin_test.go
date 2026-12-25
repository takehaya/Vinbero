package bpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

const opaqueSessionProgram = "plugin_opaque_session"

// opaqueSessionMaxArgs is OPAQUE_SESSION_MAX_ARGS in the plugin.
const opaqueSessionMaxArgs = 63

func opaqueSessionSpec(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	const object = "../../sdk/examples/plugin-opaque-session/plugin.o"
	spec, err := ebpf.LoadCollectionSpec(object)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the packet fixture: make -C sdk/examples/plugin-opaque-session")
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePluginCollection(spec, opaqueSessionProgram, SharedReadOnlyMapNamesSet()); err != nil {
		t.Fatalf("production plugin validation: %v", err)
	}
	return spec
}

func TestOpaqueSessionAuxLayout(t *testing.T) {
	spec := opaqueSessionSpec(t)
	var aux *btf.Struct
	if err := spec.Types.TypeByName(opaqueSessionProgram+"_aux", &aux); err != nil {
		t.Fatal(err)
	}
	if aux.Size != 4+4*opaqueSessionMaxArgs || len(aux.Members) != 5 || aux.Members[4].Offset.Bytes() != 4 {
		t.Fatalf("unexpected aux layout: %+v", aux)
	}
	if aux.Size > SidAuxPluginRawMax {
		t.Fatalf("aux of %d bytes does not fit plugin_raw", aux.Size)
	}
}

func loadOpaqueSession(t *testing.T, h *xdpTestHelper) *ebpf.Collection {
	t.Helper()
	spec := opaqueSessionSpec(t)
	replacements := map[string]*ebpf.Map{}
	for _, shared := range []map[string]*ebpf.Map{h.mapOps.GetSharedReadOnlyMaps(), h.mapOps.GetSharedReadWriteMaps()} {
		for name, m := range shared {
			if _, declared := spec.Maps[name]; declared {
				replacements[name] = m
			}
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{MapReplacements: replacements})
	if err != nil {
		t.Fatalf("load the real endpoint: %+v", err)
	}
	t.Cleanup(coll.Close)
	if err := h.objs.SidEndpointProgs.Update(uint32(32), coll.Programs[opaqueSessionProgram], ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.objs.SidEndpointProgs.Delete(uint32(32)) })
	return coll
}

// opaqueSessionAux is what cplane-opaque-session's EncodeAux writes.
func opaqueSessionAux(schema, minVer, agreedVer uint8, args ...uint32) []byte {
	raw := []byte{schema, minVer, agreedVer, byte(len(args))}
	for _, arg := range args {
		raw = binary.BigEndian.AppendUint32(raw, arg)
	}
	return raw
}

func opaqueSessionCounters(t *testing.T, coll *ebpf.Collection, allowed, denied uint64) {
	t.Helper()
	for key, want := range []uint64{allowed, denied} {
		var counts []uint64
		if err := coll.Maps["opaque_session_stats"].Lookup(uint32(key), &counts); err != nil {
			t.Fatal(err)
		}
		var sum uint64
		for _, count := range counts {
			sum += count
		}
		if sum != want {
			t.Fatalf("decision counter %d = %d, want %d", key, sum, want)
		}
	}
}

// One parameterized SID serves every local session, so the endpoint accepts
// the argument of each session listed in its aux and nothing else.
func TestOpaqueSessionArguments(t *testing.T) {
	opaqueSessionSpec(t)
	many := make([]uint32, opaqueSessionMaxArgs)
	for i := range many {
		many[i] = uint32(0x1000 + i)
	}
	tests := []struct {
		name  string
		aux   []byte
		arg   uint32
		allow bool
	}{
		{"first session", opaqueSessionAux(2, 1, 2, 0x1001, 0x2002), 0x1001, true},
		{"second session", opaqueSessionAux(2, 1, 2, 0x1001, 0x2002), 0x2002, true},
		{"no session", opaqueSessionAux(2, 1, 2, 0x1001, 0x2002), 0x3003, false},
		{"last of a full list", opaqueSessionAux(2, 1, 2, many...), many[len(many)-1], true},
		{"argument past the count", append(opaqueSessionAux(2, 1, 2, 0x1001), 0, 0, 0x20, 0x02), 0x2002, false},
		{"no arguments", opaqueSessionAux(2, 1, 2), 0, false},
		{"count beyond the list", append([]byte{2, 1, 2, opaqueSessionMaxArgs + 1}, opaqueSessionAux(0, 0, 0, many...)[4:]...), 0x1000, false},
		{"earlier schema", []byte{1, 1, 2, 0, 0, 0, 0x10, 0x01, 0, 0, 0, 0}, 0x1001, false},
		{"version not agreed", opaqueSessionAux(2, 1, 0, 0x1001), 0x1001, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newXDPTestHelper(t)
			coll := loadOpaqueSession(t, h)
			entry := &SidFunctionEntry{Action: 32}
			if err := h.mapOps.CreateSidFunction("fd00:1:700:10::/64", entry, NewSidAuxPluginRaw(tc.aux), OwnerRPC); err != nil {
				t.Fatal(err)
			}
			h.grantPluginEndtVrf(uint32(entry.AuxIndex), 1)
			dst := net.ParseIP("fd00:1:700:10::")
			binary.BigEndian.PutUint32(dst[8:12], tc.arg)
			pkt, err := buildEncapsulatedPacketNoSRH(net.ParseIP("2001:db8:ff::1"), dst,
				net.ParseIP("10.0.0.1").To4(), net.ParseIP("192.0.2.100").To4(), innerTypeIPv4)
			if err != nil {
				t.Fatal(err)
			}
			ret, out := h.run(pkt)
			if tc.allow {
				if len(out) >= len(pkt) {
					t.Fatalf("allowed packet never reached End.DT4 decapsulation: ret=%d", ret)
				}
				opaqueSessionCounters(t, coll, 1, 0)
				return
			}
			if ret != XDP_DROP || !bytes.Equal(out, pkt) {
				t.Fatalf("rejected packet was modified: ret=%d", ret)
			}
			opaqueSessionCounters(t, coll, 0, 1)
		})
	}
}
