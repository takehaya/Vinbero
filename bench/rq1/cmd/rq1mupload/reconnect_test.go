//go:build bench

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// scriptedPeers reports one session state per Peers call, holding the last.
type scriptedPeers struct {
	mu      sync.Mutex
	states  []string
	deletes []string
	adds    []bgp.PeerConfig
	addErr  error
}

func (s *scriptedPeers) Peers(context.Context) ([]bgp.PeerState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.states[0]
	if len(s.states) > 1 {
		s.states = s.states[1:]
	}
	return []bgp.PeerState{{Neighbor: "fd00:1::1", PeerASN: 65100, SessionState: state}}, nil
}

func (s *scriptedPeers) AddPeer(_ context.Context, p bgp.PeerConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.adds = append(s.adds, p)
	return s.addErr
}

func (s *scriptedPeers) DeletePeer(_ context.Context, neighbor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes = append(s.deletes, neighbor)
	return nil
}

func events(t *testing.T, buf *bytes.Buffer) []event {
	t.Helper()
	var out []event
	dec := json.NewDecoder(buf)
	for dec.More() {
		var e event
		if err := dec.Decode(&e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func runWatch(t *testing.T, peers *scriptedPeers, peer bgp.PeerConfig, d time.Duration) ([]event, error) {
	t.Helper()
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	err := watchSession(ctx, peers, peer, &recorder{enc: json.NewEncoder(&buf)})
	return events(t, &buf), err
}

func TestWatchSessionReaddsAfterAnEstablishedSessionDrops(t *testing.T) {
	peer := bgp.PeerConfig{Neighbor: "fd00:1::1", PeerASN: 65100, GracefulRestart: &bgp.GracefulRestart{RestartTimeSec: 120}}
	peers := &scriptedPeers{states: []string{"active", "established", "established", "idle", "active", "established"}}
	got, err := runWatch(t, peers, peer, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	var trail []string
	for _, e := range got {
		if e.Kind == "session" {
			trail = append(trail, e.State)
		} else {
			trail = append(trail, e.Kind)
		}
		if e.StartNS == 0 || e.EndNS < e.StartNS || e.Prefix != "fd00:1::1" {
			t.Fatalf("event without times or neighbor: %+v", e)
		}
	}
	want := "active established idle reconnect active established"
	if strings.Join(trail, " ") != want {
		t.Fatalf("log %q, want %q", strings.Join(trail, " "), want)
	}
	if len(peers.deletes) != 1 || len(peers.adds) != 1 || peers.adds[0].GracefulRestart == nil || peers.adds[0].GracefulRestart.RestartTimeSec != 120 {
		t.Fatalf("the neighbor must be re-added once with its own config: deletes %v adds %+v", peers.deletes, peers.adds)
	}
}

func TestWatchSessionDoesNotReaddBeforeTheFirstEstablishment(t *testing.T) {
	peers := &scriptedPeers{states: []string{"active", "connect", "active", "idle", "active"}}
	if _, err := runWatch(t, peers, bgp.PeerConfig{Neighbor: "fd00:1::1"}, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if len(peers.deletes)+len(peers.adds) != 0 {
		t.Fatalf("a session that never came up is gobgp's to retry: deletes %v adds %v", peers.deletes, peers.adds)
	}
}

func TestWatchSessionReportsAFailedReadd(t *testing.T) {
	peers := &scriptedPeers{states: []string{"established", "idle"}, addErr: errors.New("refused")}
	got, err := runWatch(t, peers, bgp.PeerConfig{Neighbor: "fd00:1::1"}, time.Second)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("want the add error, got %v", err)
	}
	if last := got[len(got)-1]; last.Kind != "reconnect" || last.Error != "refused" {
		t.Fatalf("the failed reconnect must be logged: %+v", last)
	}
}

func TestGracefulRestartBounds(t *testing.T) {
	base := config{family: familyVPNv4, prefixes: 8, rate: 10, sentinel: true, sentinelPrefix: "10.0.2.0/24",
		duration: time.Second, hold: time.Second, readyTimeout: time.Second}
	for _, gr := range []int{-1, maxRestartTime + 1} {
		c := base
		c.gracefulRestart = gr
		if _, err := loadSlots(c); err == nil {
			t.Fatalf("graceful-restart %d must be refused", gr)
		}
	}
	for _, gr := range []int{0, 1, maxRestartTime} {
		c := base
		c.gracefulRestart = gr
		if _, err := loadSlots(c); err != nil {
			t.Fatalf("graceful-restart %d: %v", gr, err)
		}
	}
}

// TestReceiverRestartOverRealSessions stops the receiving speaker and starts
// a new one; the watch must see the drop, re-add the neighbor, and the new
// receiver must get the route the source advertised before the drop.
func TestReceiverRestartOverRealSessions(t *testing.T) {
	ctx := context.Background()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	source := gobgp.NewSession(zap.NewNop())
	if err := source.Start(ctx, bgp.GlobalConfig{LocalASN: 65100, RouterID: "10.255.0.2", ListenPort: int32(port)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = source.Stop(ctx) })
	peer := bgp.PeerConfig{Neighbor: "127.0.0.1", PeerASN: 65100, Passive: true, Families: []bgp.Family{bgp.FamilyVPNv4},
		GracefulRestart: &bgp.GracefulRestart{RestartTimeSec: 30, Families: []bgp.Family{bgp.FamilyVPNv4}}}
	if err := source.AddPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if err := source.Advertise(ctx, vpnRoute("10.1.0.1/32", sidA, "127.0.0.1", 0)); err != nil {
		t.Fatal(err)
	}
	var buf syncBuffer
	watchCtx, stopWatch := context.WithCancel(ctx)
	watchDone := make(chan error, 1)
	go func() { watchDone <- watchSession(watchCtx, source, peer, &recorder{enc: json.NewEncoder(&buf)}) }()

	family := &gobgpapi.AfiSafi{Config: &gobgpapi.AfiSafiConfig{Family: &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}}}
	receiver := func() *gobgpsrv.BgpServer {
		sink := gobgpsrv.NewBgpServer()
		go sink.Serve()
		if err := sink.StartBgp(ctx, &gobgpapi.StartBgpRequest{Global: &gobgpapi.Global{Asn: 65100, RouterId: "10.255.0.1", ListenPort: -1}}); err != nil {
			t.Fatal(err)
		}
		if err := sink.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{Conf: &gobgpapi.PeerConf{NeighborAddress: "127.0.0.1", PeerAsn: 65100},
			Transport: &gobgpapi.Transport{RemoteAddress: "127.0.0.1", RemotePort: uint32(port), LocalAddress: "127.0.0.1"},
			Timers:    &gobgpapi.Timers{Config: &gobgpapi.TimersConfig{ConnectRetry: 1}},
			AfiSafis:  []*gobgpapi.AfiSafi{family}}}); err != nil {
			t.Fatal(err)
		}
		return sink
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s; log so far:\n%s", what, buf.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// The watch logs a state only when it next reads it, sessionPoll after
	// the change at most. A session that holds the route is therefore not
	// yet a logged "established": wait for the record itself before the
	// session is ended, or the watch may never see it up.
	logged := func(n int) func() bool {
		return func() bool {
			seen := 0
			for _, e := range events(t, bytes.NewBufferString(buf.String())) {
				if e.Kind == "session" && e.State == "established" {
					seen++
				}
			}
			return seen >= n
		}
	}
	hasRoute := func(sink *gobgpsrv.BgpServer) bool {
		n := 0
		_ = sink.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: gobgppkt.RF_IPv4_VPN},
			func(gobgppkt.NLRI, []*apiutil.Path) { n++ })
		return n == 1
	}

	first := receiver()
	waitFor("the first session", func() bool { return hasRoute(first) })
	waitFor("the first session in the log", logged(1))
	first.Stop()
	waitFor("the reconnect", func() bool { return strings.Contains(buf.String(), `"kind":"reconnect"`) })
	second := receiver()
	t.Cleanup(second.Stop)
	waitFor("the route on the new receiver", func() bool { return hasRoute(second) })
	waitFor("the second session in the log", logged(2))
	stopWatch()
	if err := <-watchDone; err != nil {
		t.Fatal(err)
	}
	var trail []string
	for _, e := range events(t, bytes.NewBufferString(buf.String())) {
		if e.Kind == "reconnect" {
			if e.Error != "" {
				t.Fatalf("reconnect failed: %+v", e)
			}
			trail = append(trail, "reconnect")
		} else if e.State == "established" {
			trail = append(trail, "established")
		}
	}
	if got := strings.Join(trail, " "); got != "established reconnect established" {
		t.Fatalf("session trail %q", got)
	}
}

// syncBuffer is a bytes.Buffer safe for the watch goroutine and the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
