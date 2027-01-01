package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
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

// GoBGP listens on all addresses, and takes a port number rather than a listener.
func candidateBGPPort(t *testing.T) int32 {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := int32(l.Addr().(*net.TCPAddr).Port)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

var errEarlyListener = errors.New("connection before the neighbors were added succeeded, want it refused")

// A port can be taken after the probe closes or while a speaker restarts.
// Retry the whole attempt, including any neighbor configured with that port.
// A nonzero first port lets a test force the collision.
func withBGPListenPort(t *testing.T, port int32, run func(int32) error) int32 {
	t.Helper()
	const attempts = 10
	for i := range attempts {
		if port == 0 || i > 0 {
			port = candidateBGPPort(t)
		}
		err := run(port)
		if err == nil {
			return port
		}
		retry := errors.Is(err, syscall.EADDRINUSE) || errors.Is(err, errEarlyListener)
		if !retry || i == attempts-1 {
			t.Fatalf("BGP listen attempt %d: %v", i+1, err)
		}
		t.Logf("retrying BGP on another port: %v", err)
	}
	return 0
}

func TestDeferredBGPListenRetriesBusyPort(t *testing.T) {
	held, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	busy := int32(held.Addr().(*net.TCPAddr).Port)
	got := withBGPListenPort(t, busy, func(port int32) error {
		s := gobgp.NewSession(zap.NewNop())
		if err := startBGPSpeaker(t.Context(), s, speakerBGPConfig(port)); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Stop(context.Background()) }()
		return addBGPPeersThenListen(t.Context(), s, nil)
	})
	if got == busy {
		t.Fatalf("speaker used occupied port %d", got)
	}
}

// startDialingNeighbor runs a plain gobgp neighbor that dials the speaker on
// port every second, with graceful restart for VPNv4, as a neighbor with a
// short connect retry timer does.
func startDialingNeighbor(t *testing.T, s *gobgpsrv.BgpServer, port int32) {
	t.Helper()
	ctx := context.Background()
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
	withBGPListenPort(t, 0, func(port int32) error {
		return checkSpeakerRestart(t, port)
	})
}

func checkSpeakerRestart(t *testing.T, port int32) error {
	t.Helper()
	ctx := context.Background()
	first := gobgp.NewSession(zap.NewNop())
	if err := startBGPSpeaker(ctx, first, speakerBGPConfig(port)); err != nil {
		t.Fatalf("startBGPSpeaker: %v", err)
	}
	stopFirst := sync.OnceValue(func() error { return first.Stop(ctx) })
	defer func() { _ = stopFirst() }()
	if err := addBGPPeersThenListen(ctx, first, speakerPeers(false)); err != nil {
		return err
	}

	// StartBgp waits for Serve. A failed bind before StartBgp could
	// otherwise call Stop before the neighbor starts serving.
	neighbor := gobgpsrv.NewBgpServer()
	go neighbor.Serve()
	defer neighbor.Stop()
	startDialingNeighbor(t, neighbor, port)
	waitNeighborEstablished(t, neighbor, 15*time.Second)
	if err := stopFirst(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	restarted := gobgp.NewSession(zap.NewNop())
	defer func() { _ = restarted.Stop(ctx) }()
	if err := startBGPSpeaker(ctx, restarted, speakerBGPConfig(port)); err != nil {
		t.Fatalf("startBGPSpeaker after restart: %v", err)
	}
	// The local state coming back: longer than the neighbor's retry timer.
	time.Sleep(2500 * time.Millisecond)
	conn, dialErr := net.DialTimeout("tcp", addr, time.Second)
	if conn != nil {
		_ = conn.Close()
	}
	if neighborEstablished(neighbor) {
		t.Fatal("the neighbor established before the restarted speaker added it")
	}
	// Another test's probe can accept the handshake and close before
	// our next bind. Require a refusal on a fresh port in that case.
	if dialErr == nil {
		return errEarlyListener
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) {
		t.Fatalf("a connection before the neighbors are added: got %v, want it refused", dialErr)
	}
	if err := addBGPPeersThenListen(ctx, restarted, speakerPeers(true)); err != nil {
		return err
	}
	took := waitNeighborEstablished(t, neighbor, 10*time.Second)
	t.Logf("the neighbor established %s after the restarted speaker added it", took)
	if took > 3*time.Second {
		t.Errorf("the neighbor took %s to establish after the speaker added it, want about its retry timer (1s)", took)
	}
	return nil
}
