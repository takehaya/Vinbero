package cplane_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func TestOpaqueRouteViewLifecycle(t *testing.T) {
	v := cplane.NewOpaqueRouteView()
	rk := []byte{0x01, 0x00, 0x01, 0x0a, 0xc8, 0x01, 0x00}
	nlri1 := append(append([]byte(nil), rk...), 0x05, 0x11, 0x11, 0x22, 0x22)
	nlri2 := append(append([]byte(nil), rk...), 0x09, 0x33, 0x33, 0x44, 0x44)

	if !v.Apply([]cplane.Event{
		{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource},
		{Kind: cplane.EventRoute, Route: cplane.Route{
			Family:         "slice_session_v4",
			Peer:           "127.0.0.1",
			OpaqueNLRI:     nlri1,
			OpaqueRouteKey: rk,
		}},
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
	}) {
		t.Fatal("expected view to report change")
	}
	if !v.Replayed() {
		t.Fatal("expected Replayed() == true")
	}
	routes := v.Routes()
	if len(routes) != 1 || !bytes.Equal(routes[0].OpaqueNLRI, nlri1) {
		t.Fatalf("routes after initial insert = %+v", routes)
	}

	// Non-key update with identical OpaqueRouteKey replaces in-place (count stays 1).
	v.Apply([]cplane.Event{
		{Kind: cplane.EventRoute, Route: cplane.Route{
			Family:         "slice_session_v4",
			Peer:           "127.0.0.1",
			OpaqueNLRI:     nlri2,
			OpaqueRouteKey: rk,
		}},
	})
	routes = v.Routes()
	if len(routes) != 1 || !bytes.Equal(routes[0].OpaqueNLRI, nlri2) {
		t.Fatalf("routes after in-place update = %+v", routes)
	}

	// Withdraw removes the route.
	v.Apply([]cplane.Event{
		{Kind: cplane.EventRoute, Route: cplane.Route{
			Family:         "slice_session_v4",
			Peer:           "127.0.0.1",
			Withdraw:       true,
			OpaqueRouteKey: rk,
		}},
	})
	if len(v.Routes()) != 0 {
		t.Fatalf("expected 0 routes after withdraw, got %d", len(v.Routes()))
	}
}

func TestClientRefusesOpaqueNLRIWithoutFeature(t *testing.T) {
	rec := &recordingHost{}
	cli := &cplane.Client{Host: featureRecordingHost{
		recordingHost: rec,
		features:      cplane.FeatureScopedBGPMetadata,
	}}
	err := cli.ApplyAdvertise([]cplane.AdvertisedRoute{{
		Family:     "slice_session_v4",
		VRF:        "blue",
		NextHop:    "fd00:1::1",
		OpaqueNLRI: []byte{1, 2, 3, 4},
	}})
	if !errors.Is(err, cplane.ErrNoOpaqueFamilies) {
		t.Fatalf("err = %v, want ErrNoOpaqueFamilies", err)
	}
	if rec.begins != 0 {
		t.Fatalf("expected fail-closed refusal before Begin, got %d begins", rec.begins)
	}
}
