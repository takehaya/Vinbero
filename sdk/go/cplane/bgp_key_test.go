package cplane_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func TestBGPKeyRequiresThePinnedCodecAndFullIdentity(t *testing.T) {
	path := &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, RouteKey: []byte{0x18, 0x0a}}
	route := cplane.Route{Family: "vpnv4", Peer: "192.0.2.1", PathID: 9, BGPPath: path}
	want := cplane.BGPPathKey{
		Codec:       cplane.BGPPathCodec,
		AFI:         1,
		SAFI:        128,
		Destination: string([]byte{0x18, 0x0a}),
		Peer:        "192.0.2.1",
		PathID:      9,
	}
	if got, ok := route.BGPKey(); !ok || got != want {
		t.Fatalf("BGPKey() = %+v, %v; want %+v", got, ok, want)
	}
	// A peer address is canonicalized, so the same peer written differently
	// identifies the same path.
	same := route
	same.Peer = "2001:db8::1"
	v6 := route
	v6.Peer = "2001:0db8:0:0::1"
	a, okA := same.BGPKey()
	b, okB := v6.BGPKey()
	if !okA || !okB || a.Peer != "2001:db8::1" || a.Peer != b.Peer {
		t.Fatalf("peer canonicalization: %+v %+v", a, b)
	}

	for _, tc := range []struct {
		name  string
		alter func(*cplane.Route)
	}{
		{"no BGP path", func(r *cplane.Route) { r.BGPPath = nil }},
		{"another codec", func(r *cplane.Route) {
			r.BGPPath = &cplane.BGPPath{Codec: "other", AFI: 1, SAFI: 128, RouteKey: []byte{1}}
		}},
		{"AFI zero", func(r *cplane.Route) {
			r.BGPPath = &cplane.BGPPath{Codec: cplane.BGPPathCodec, SAFI: 128, RouteKey: []byte{1}}
		}},
		{"SAFI zero", func(r *cplane.Route) {
			r.BGPPath = &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, RouteKey: []byte{1}}
		}},
		{"empty route key", func(r *cplane.Route) { r.BGPPath = &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128} }},
		{"unparsable peer", func(r *cplane.Route) { r.Peer = "192.0.2.001" }},
		{"empty peer", func(r *cplane.Route) { r.Peer = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := route
			tc.alter(&altered)
			if got, ok := altered.BGPKey(); ok {
				t.Fatalf("BGPKey() = %+v, want no identity", got)
			}
		})
	}
}
