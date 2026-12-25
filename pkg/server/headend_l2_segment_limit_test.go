package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// H.Encaps.L2 puts 14 + 40 + 8 + 16 per segment bytes in front of a frame,
// and bpf_xdp_adjust_head leaves 216 on a driver with 256 bytes of headroom
// and in generic XDP: 10 segments (222 bytes) drop every frame. A circuit, a
// BD peer and an End.AS Ethernet return circuit that send with H.Encaps.L2
// are refused with 10; H.Encaps.L2.Red carries one fewer in the SRH and
// takes 10, and so does a circuit in a bridge domain, which sends with its
// peers' segments.
func TestL2EncapsSegmentLimit(t *testing.T) {
	nine := segs(strings.Join(strings.Fields(tenSegments)[:9], " "))
	ten := segs(tenSegments)
	for _, tc := range []struct {
		name string
		hl2  *v1.HeadendL2
		ok   bool
	}{
		{"H.Encaps.L2 with 9", &v1.HeadendL2{Mode: hEncapsL2, SrcAddr: "fc00::9", Segments: nine}, true},
		{"H.Encaps.L2 with 10", &v1.HeadendL2{Mode: hEncapsL2, SrcAddr: "fc00::9", Segments: ten}, false},
		{"default mode with 10", &v1.HeadendL2{SrcAddr: "fc00::9", Segments: ten}, false},
		{"H.Encaps.L2.Red with 10", &v1.HeadendL2{Mode: hEncapsL2R, SrcAddr: "fc00::9", Segments: ten}, true},
		{"BD circuit with 10", &v1.HeadendL2{BdId: 100, SrcAddr: "fc00::9", Segments: ten}, true},
	} {
		if _, err := circuitEntry(tc.hl2); (err == nil) != tc.ok {
			t.Errorf("circuit %s: circuitEntry = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	for _, tc := range []struct {
		name string
		peer *v1.BdPeer
		ok   bool
	}{
		{"H.Encaps.L2 with 9", &v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: nine}, true},
		{"H.Encaps.L2 with 10", &v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: ten}, false},
		{"H.Encaps.L2.Red with 10", &v1.BdPeer{BdId: 100, Mode: hEncapsL2R, SrcAddr: "fc00::9", Segments: ten}, true},
	} {
		if _, err := bdPeerEntry(tc.peer); (err == nil) != tc.ok {
			t.Errorf("BD peer %s: bdPeerEntry = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	s := &SidFunctionServer{}
	for _, tc := range []struct {
		name  string
		inner v1.Srv6ProxyInnerType
		segs  []string
		ok    bool
	}{
		{"Ethernet with 9", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, nine, true},
		{"Ethernet with 10", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET, ten, false},
		{"IPv6 with 10", v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6, ten, true},
	} {
		f := endASFunction("fc00:2::90/128", 15, "fc00:3::9")
		f.InnerType, f.Segments = tc.inner, tc.segs
		if _, err := s.buildServiceIngress(f); (err == nil) != tc.ok {
			t.Errorf("End.AS %s: buildServiceIngress = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
