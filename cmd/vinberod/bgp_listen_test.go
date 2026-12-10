package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/config"
)

// freeLoopbackPort returns a TCP port on 127.0.0.1 nothing listens on.
func freeLoopbackPort(t *testing.T) int32 {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := int32(l.Addr().(*net.TCPAddr).Port)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// startDialingNeighbor runs a plain gobgp neighbor that dials the speaker on
// port every second, with graceful restart for VPNv4, as a neighbor with a
// short connect retry timer does.
func startDialingNeighbor(t *testing.T, port int32) *gobgpsrv.BgpServer {
	t.Helper()
	ctx := context.Background()
	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	t.Cleanup(s.Stop)
	if err := s.StartBgp(ctx, &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{Asn: 65001, RouterId: "10.0.0.1", ListenPort: -1},
	}); err != nil {
		t.Fatalf("neighbor StartBgp: %v", err)
	}
	vpnv4 := &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}
	if err := s.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65002},
		Transport: &gobgpapi.Transport{
			RemoteAddress: "127.0.0.1", RemotePort: uint32(port), LocalAddress: "127.0.0.1",
		},
		Timers:          &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1, HoldTime: 30, KeepaliveInterval: 10}},
		GracefulRestart: &gobgpapi.GracefulRestart{Enabled: true, RestartTime: 120},
		AfiSafis: []*gobgpapi.AfiSafi{{
			Config:            &gobgpapi.AfiSafiConfig{Family: vpnv4, Enabled: true},
			MpGracefulRestart: &gobgpapi.MpGracefulRestart{Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true}},
		}},
	}}); err != nil {
		t.Fatalf("neighbor AddPeer: %v", err)
	}
	return s
}

func neighborEstablished(s *gobgpsrv.BgpServer) bool {
	up := false
	_ = s.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		up = p.GetState().GetSessionState() == gobgpapi.PeerState_SESSION_STATE_ESTABLISHED
	})
	return up
}

// waitNeighborEstablished returns how long the neighbor took to establish,
// or fails the test after timeout.
func waitNeighborEstablished(t *testing.T, s *gobgpsrv.BgpServer, timeout time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < timeout {
		if neighborEstablished(s) {
			return time.Since(start)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the neighbor did not establish within %s", timeout)
	return 0
}

func speakerBGPConfig(port int32) config.BGPConfig {
	var cfg config.BGPConfig
	cfg.Global.LocalASN = 65002
	cfg.Global.RouterID = "10.0.0.2"
	cfg.Global.ListenPort = port
	return cfg
}

func speakerPeers(restarting bool) []bgp.PeerConfig {
	return []bgp.PeerConfig{{
		Neighbor: "127.0.0.1", PeerASN: 65001, HoldTimeSec: 30, KeepaliveSec: 10,
		Families: []bgp.Family{bgp.FamilyVPNv4}, Passive: true,
		GracefulRestart: &bgp.GracefulRestart{RestartTimeSec: 120, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: restarting},
	}}
}

// A restarted speaker takes a while to bring its local state back before it
// adds its neighbors (startPluginsAutoAdvertiseThenPeers), and a neighbor
// that retries every second connects in that time. The speaker's port stays
// closed until the neighbors are added: the kernel refuses the connection,
// and the neighbor's next try after the neighbors are added is taken. With
// the port open from the start, the connection would be accepted and closed
// as one from an unknown neighbor, after which some speakers (FRR among
// them) wait about 30 seconds before they try again; the plain gobgp
// neighbor here does not, so the test checks the refusal itself.
func TestRestartedSpeakerListensOnlyAfterItsNeighbors(t *testing.T) {
	ctx := context.Background()
	port := freeLoopbackPort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	neighbor := startDialingNeighbor(t, port)

	first := gobgp.NewSession(zap.NewNop())
	if err := startBGPSpeaker(ctx, first, speakerBGPConfig(port)); err != nil {
		t.Fatalf("startBGPSpeaker: %v", err)
	}
	if err := addBGPPeersThenListen(ctx, first, speakerPeers(false)); err != nil {
		t.Fatalf("addBGPPeersThenListen: %v", err)
	}
	waitNeighborEstablished(t, neighbor, 15*time.Second)
	if err := first.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	restarted := gobgp.NewSession(zap.NewNop())
	t.Cleanup(func() { _ = restarted.Stop(context.Background()) })
	if err := startBGPSpeaker(ctx, restarted, speakerBGPConfig(port)); err != nil {
		t.Fatalf("startBGPSpeaker after restart: %v", err)
	}
	// The local state coming back: longer than the neighbor's retry timer.
	time.Sleep(2500 * time.Millisecond)
	if _, err := net.DialTimeout("tcp", addr, time.Second); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("a connection before the neighbors are added: got %v, want it refused", err)
	}
	if neighborEstablished(neighbor) {
		t.Fatal("the neighbor established before the restarted speaker added it")
	}
	if err := addBGPPeersThenListen(ctx, restarted, speakerPeers(true)); err != nil {
		t.Fatalf("addBGPPeersThenListen after restart: %v", err)
	}
	took := waitNeighborEstablished(t, neighbor, 10*time.Second)
	t.Logf("the neighbor established %s after the restarted speaker added it", took)
	if took > 3*time.Second {
		t.Errorf("the neighbor took %s to establish after the speaker added it, want about its retry timer (1s)", took)
	}
}
