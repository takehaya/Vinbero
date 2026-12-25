package server

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// A bridge attach that completes an EVPN import surface asks the replayer for
// the EVPN replay and returns without waiting for it: the replay of the whole
// EVPN loc-rib runs off the RPC and outside the VRF mutation lock, which the
// other VRF and binding RPCs share, and a replay that fails is tried again.
func TestBridgeAttachEVPNReplayRunsOffTheRPC(t *testing.T) {
	release := make(chan struct{})
	replayed := make(chan []bgp.Family, 4)
	var calls atomic.Int32
	s := NewServer(&config.Config{}, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil,
		func(f []bgp.Family) error {
			<-release
			replayed <- f
			if calls.Add(1) == 1 {
				return errors.New("loc-rib not readable")
			}
			return nil
		}, zap.NewNop())
	s.replayer.retryMin, s.replayer.retryMax = time.Millisecond, time.Millisecond
	defer s.replayer.stop()
	vs, _, _, bindings, _ := newTestVrfServerBridge(nil)
	vs.evpnReplay = s.evpnReplayRequest()
	bindings.bindings["evi-100"] = vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}

	done := make(chan error, 1)
	go func() {
		_, err := vs.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}}))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("VrfBridgeAttach: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("VrfBridgeAttach waited for the EVPN replay")
	}
	close(release)
	for i := range 2 {
		select {
		case got := <-replayed:
			if !slices.Equal(got, []bgp.Family{bgp.FamilyEVPN}) {
				t.Fatalf("replay %d of %v, want evpn", i, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("replay %d did not run (the failed one is retried)", i)
		}
	}
}

// Setup hands the VRF service the hooks that ask the server's replayer for a
// replay (the EVPN replay of a bridge or IRB attach and the family replay of
// an L3 surface change), and the binding manager the import filter hook: each
// one reaches the replayer the daemon runs.
func TestSetupWiresTheReplaysToTheReplayer(t *testing.T) {
	replayed := make(chan []bgp.Family, 4)
	cfg := &config.Config{}
	cfg.InternalConfig.Server.BindAddress = lifecycleAddr
	s := NewServer(cfg, nil, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil,
		func(f []bgp.Family) error { replayed <- f; return nil }, zap.NewNop())
	defer s.replayer.stop()
	s.Setup()
	if s.vrfSrv == nil {
		t.Fatal("Setup built no VRF service")
	}
	expect := func(what string, ask func()) {
		t.Helper()
		ask()
		select {
		case got := <-replayed:
			if !slices.Contains(got, bgp.FamilyEVPN) {
				t.Errorf("%s replayed %v, want evpn", what, got)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not reach the replayer", what)
		}
		waitReplayerIdle(t, s.replayer)
	}
	if s.vrfSrv.evpnReplay == nil {
		t.Fatal("Setup did not install the VRF service's EVPN replay")
	}
	expect("the attach's EVPN replay", s.vrfSrv.evpnReplay)
	if s.vrfSrv.requestReplay == nil {
		t.Fatal("Setup did not install the VRF service's replay request")
	}
	expect("the VRF service's replay request", func() { s.vrfSrv.requestReplay([]bgp.Family{bgp.FamilyEVPN}) })
	expect("a binding's new import RT", func() {
		if err := s.vrfBgpMgr.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	})
}
