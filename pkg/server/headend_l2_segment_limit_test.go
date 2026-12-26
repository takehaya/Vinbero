package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// Direct H.Encaps.L2 and Ethernet End.AS require 222 bytes for ten
// segments. BD peers can still use tc, and H.Encaps.L2.Red omits one
// address from the SRH, so both keep accepting ten.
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
		{"H.Encaps.L2 with 10", &v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: ten}, true},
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

func TestBdPeerTenSegmentsWarns(t *testing.T) {
	s := NewBdPeerServer(headendRPCMapOps(t))
	core, logs := observer.New(zap.WarnLevel)
	s.logger = zap.New(core)
	peer := &v1.BdPeer{BdId: 100, SrcAddr: "fc00::9", Segments: segs(tenSegments)}
	if err := s.createPeer(peer); err != nil {
		t.Fatal(err)
	}
	if logs.FilterField(zap.Int("limit", 9)).Len() != 1 {
		t.Fatalf("want one warning about XDP headroom, got %v", logs.All())
	}
	peer.Mode = hEncapsL2R
	peer.SrcAddr = "fc00::a"
	if err := s.createPeer(peer); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 1 {
		t.Errorf("unexpected warning for H.Encaps.L2.Red: %v", logs.All())
	}
	peer.Mode = pluginSlot
	peer.SrcAddr = "fc00::b"
	if err := s.createPeer(peer); err != nil {
		t.Fatal(err)
	}
	if logs.Len() != 2 || !strings.Contains(logs.All()[1].Message, "flood") || strings.Contains(logs.All()[1].Message, "unicast") {
		t.Errorf("want a warning about XDP flood copies only for a plugin slot, got %v", logs.All())
	}
}
