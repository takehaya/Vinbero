// Package gobgp is the GoBGP-backed implementation of the pkg/bgp
// interfaces. It embeds an in-process gobgp BgpServer; nothing here
// starts a gRPC listener, so the BGP speaker is driven purely through
// the Go API.
//
// Phase 1c implements bgp.Session (peer lifecycle) only. The route
// exchange interfaces (RouteAdvertiser / RouteSubscriber /
// SRPolicyController) land in Phase 1d / 1e.
package gobgp

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// Session is the GoBGP-backed bgp.Session. A zero Session is not
// usable; construct one with NewSession. Start / Stop are not safe for
// concurrent use -- the daemon drives them from a single goroutine.
//
// It also satisfies bgp.RouteAdvertiser; advertised tracks the gobgp
// path UUID for each advertised route so Withdraw can delete the exact
// path. advMu guards that map since advertise / withdraw can be driven
// from concurrent RPC handlers.
//
// srvMu guards the server handle itself: Start / Stop publish and clear
// it while RPC handlers read it, so the pointer must not be touched
// without the lock. Read it through bgpServer().
type Session struct {
	logger *zap.Logger

	srvMu  sync.RWMutex
	server *gobgpsrv.BgpServer
	// serveDone closes after Serve has published all of its shutdown state.
	serveDone <-chan struct{}
	// deferredListenPort is the port StartListening opens, while Start
	// deferred it (bgp.GlobalConfig.DeferListen); zero otherwise. Guarded
	// by srvMu.
	deferredListenPort int32

	advMu      sync.Mutex
	advertised map[bgp.RouteKey]uuid.UUID
	// producers records who advertised each key, for the keys advertised
	// by someone that named itself.
	//
	// gobgp keeps one local path per NLRI, so the session keeps one UUID
	// per key -- and everything that originates through this session
	// shares it. Without knowing who put a key there, one producer's
	// withdraw deletes another's live route and the producer that lost it
	// still believes it is advertising.
	//
	// The empty producer is vinbero's own machinery: the auto-advertise
	// exporter and the operator's RPC both hold the bare session, so they
	// are one producer here and can still take each other's keys. That is
	// the behavior they have always had, and separating them is a change
	// to their contract rather than to this one. What the naming settles
	// is the boundary that is new: a plugin cannot touch what vinbero
	// itself advertises, or the reverse.
	producers map[bgp.RouteKey]string
}

// bgpServer returns the running BgpServer, or nil when the session is
// not started. The pointer is snapshotted under srvMu so a concurrent
// Stop cannot race the read.
func (s *Session) bgpServer() *gobgpsrv.BgpServer {
	s.srvMu.RLock()
	defer s.srvMu.RUnlock()
	return s.server
}

// compile-time assertions for the interfaces *Session satisfies.
var (
	_ bgp.Session         = (*Session)(nil)
	_ bgp.RouteAdvertiser = (*Session)(nil)
)

// NewSession returns an unstarted Session.
func NewSession(logger *zap.Logger) *Session {
	return &Session{
		logger:     logger.Named("bgp.gobgp"),
		advertised: make(map[bgp.RouteKey]uuid.UUID),
		producers:  make(map[bgp.RouteKey]string),
	}
}

// Start brings up the in-process BgpServer and runs the OPEN handshake
// for the configured global identity. Calling Start on an already-
// started Session is an error so a double-wire bug surfaces loudly.
func (s *Session) Start(ctx context.Context, cfg bgp.GlobalConfig) error {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.server != nil {
		return bgp.ErrSessionAlreadyStarted
	}
	if err := registerOpaqueFamilies(cfg.OpaqueFamilies); err != nil {
		return err
	}
	// gobgp discards all of its own logs unless given a logger. Wire one at
	// info level so peer up/down and notifications surface in the daemon log
	// (FSM and per-update lines stay at debug and are suppressed).
	gobgpLevel := new(slog.LevelVar)
	gobgpLevel.Set(slog.LevelInfo)
	gobgpLogger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: gobgpLevel}))
	srv := gobgpsrv.NewBgpServer(gobgpsrv.LoggerOption(gobgpLogger, gobgpLevel))
	// Serve() is the blocking API event loop; it must run in its own
	// goroutine for the duration of the session.
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		srv.Serve()
	}()
	listenPort, deferred := startListenPort(cfg)
	req := &gobgpapi.StartBgpRequest{
		Global: &gobgpapi.Global{
			Asn:        cfg.LocalASN,
			RouterId:   cfg.RouterID,
			ListenPort: listenPort,
		},
	}
	if err := srv.StartBgp(ctx, req); err != nil {
		srv.Stop()
		return fmt.Errorf("start bgp (asn=%d router_id=%s): %w", cfg.LocalASN, cfg.RouterID, err)
	}
	s.server = srv
	s.serveDone = serveDone
	s.deferredListenPort = deferred
	s.logger.Info("BGP session started",
		zap.Uint32("local_asn", cfg.LocalASN),
		zap.String("router_id", cfg.RouterID),
		zap.Int32("listen_port", cfg.ListenPort),
		zap.Bool("listen_deferred", deferred != 0),
	)
	return nil
}

// startListenPort is the listen port Start passes to gobgp, and the port it
// leaves for StartListening (zero when it defers none). gobgp reads 0 as its
// default port and a negative port as no listener.
func startListenPort(cfg bgp.GlobalConfig) (listen, deferred int32) {
	if !cfg.DeferListen || cfg.ListenPort < 0 {
		return cfg.ListenPort, 0
	}
	deferred = cfg.ListenPort
	if deferred == 0 {
		deferred = gobgppkt.BGP_PORT
	}
	return -1, deferred
}

// StartListening opens the listen port Start deferred
// (bgp.GlobalConfig.DeferListen), with the TCP-MD5 keys of the neighbors
// added so far. Before it, a connection to the port is refused by the
// kernel, and the remote speaker tries again on its connect retry timer.
// It does nothing when Start deferred no port or the port is open already.
func (s *Session) StartListening(ctx context.Context) error {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.server == nil {
		return bgp.ErrSessionNotStarted
	}
	port := s.deferredListenPort
	if port == 0 {
		return nil
	}
	if err := s.server.StartListening(ctx, port); err != nil {
		return fmt.Errorf("listen on BGP port %d: %w", port, err)
	}
	s.deferredListenPort = 0
	s.logger.Info("BGP listener started", zap.Int32("listen_port", port))
	return nil
}

// stopTimeout bounds the graceful gobgp teardown. gobgp's StopBgp and Stop both
// funnel through a single management channel served by one goroutine, and the
// caller blocks on an unbuffered channel receive with no ctx escape
// (mgmtOperation). If that goroutine is wedged -- e.g. a shutdown race where the
// Serve loop is mid-delivery of a peer-down/withdraw event to a watcher whose
// reader has just been canceled -- the call never returns. This timeout keeps a
// deferred Stop() (in tests and in daemon shutdown) from hanging the caller
// indefinitely; the wedged gobgp goroutine is abandoned, which is acceptable on
// the one-shot shutdown path where the process exits and reaps it.
const stopTimeout = 10 * time.Second

// Stop tears the session down. It is safe to call on a Session that was never
// started (no-op) so callers can defer it unconditionally, and it always clears
// the handle so the Session does not wedge. The graceful gobgp teardown is
// bounded by stopTimeout (and by ctx) after acquiring the session handle:
// if gobgp does not return in time, Stop abandons it and returns an error.
func (s *Session) Stop(ctx context.Context) error {
	s.srvMu.Lock()
	srv := s.server
	serveDone := s.serveDone
	s.server = nil
	s.serveDone = nil
	s.srvMu.Unlock()
	if srv == nil {
		return nil
	}

	// Run the graceful stop off the caller's goroutine so a wedged gobgp
	// management loop cannot hang us. StopBgp may return before Serve clears
	// isServing; wait for Serve itself before Stop calls StopBgp again, or
	// that call can enqueue into a management channel with no reader.
	//
	// AllowGracefulRestart closes the sessions that negotiated Graceful
	// Restart without a NOTIFICATION, so those neighbors keep this node's
	// routes as stale for the Restart Time (RFC 4724 Section 4.2) instead of
	// removing them. A session without the capability still gets its Cease,
	// as it did before the capability could be configured.
	done := make(chan error, 1)
	go func() {
		err := srv.StopBgp(ctx, &gobgpapi.StopBgpRequest{AllowGracefulRestart: true})
		<-serveDone
		srv.Stop()
		done <- err
	}()

	select {
	case stopErr := <-done:
		s.logger.Info("BGP session stopped")
		if stopErr != nil {
			return fmt.Errorf("stop bgp: %w", stopErr)
		}
		return nil
	case <-ctx.Done():
		s.logger.Warn("BGP session stop canceled by context; abandoning gobgp teardown",
			zap.Error(ctx.Err()))
		return fmt.Errorf("stop bgp: %w", ctx.Err())
	case <-time.After(stopTimeout):
		s.logger.Warn("BGP session stop timed out; abandoning gobgp teardown",
			zap.Duration("timeout", stopTimeout))
		return fmt.Errorf("stop bgp: timed out after %s", stopTimeout)
	}
}

// AddPeer configures a neighbor. The peer starts the FSM immediately;
// reaching ESTABLISHED is asynchronous and observed via Peers.
func (s *Session) AddPeer(ctx context.Context, p bgp.PeerConfig) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	afiSafis, err := familiesToAfiSafis(p.Families, p.AddPathsReceive)
	if err != nil {
		return fmt.Errorf("add peer %s: %w", p.Neighbor, err)
	}
	peer := &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{
			NeighborAddress: p.Neighbor,
			PeerAsn:         p.PeerASN,
		},
		Timers: &gobgpapi.Timers{
			Config: &gobgpapi.TimersConfig{
				HoldTime:          uint64(p.HoldTimeSec),
				KeepaliveInterval: uint64(p.KeepaliveSec),
				// gobgp defaults ConnectRetry to 120s; the daemon passes a few
				// seconds (see config) so a neighbor unreachable at startup --
				// e.g. the underlay next-hop not yet up -- reconnects quickly
				// instead of stalling for two minutes after the first failed dial.
				ConnectRetry: uint64(p.ConnectRetrySec),
			},
		},
		// Transport carries only PassiveMode. In an iBGP full mesh both ends of
		// a pair would otherwise dial at once and the connection collision
		// can flap or stall the session, so one end is marked passive
		// (accept-only). gobgp fills the rest of Transport -- local address
		// from the neighbor family and remote port 179 -- in
		// SetDefaultNeighborConfigValues on the AddPeer path, so nothing else
		// is set here.
		Transport: &gobgpapi.Transport{
			PassiveMode: p.Passive,
		},
		AfiSafis: afiSafis,
	}
	if gr := p.GracefulRestart; gr != nil {
		peer.GracefulRestart = gracefulRestartToAPI(gr)
		enableGracefulRestartFamilies(afiSafis, p.Families, gr.Families)
	}
	if err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer}); err != nil {
		return fmt.Errorf("add peer %s: %w", p.Neighbor, err)
	}
	s.logger.Info("BGP peer added", zap.String("neighbor", p.Neighbor), zap.Uint32("peer_asn", p.PeerASN))
	return nil
}

// DeletePeer removes a neighbor.
func (s *Session) DeletePeer(ctx context.Context, neighbor string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: neighbor}); err != nil {
		return fmt.Errorf("delete peer %s: %w", neighbor, err)
	}
	s.logger.Info("BGP peer deleted", zap.String("neighbor", neighbor))
	return nil
}

// Peers returns a snapshot of every configured neighbor's session state.
func (s *Session) Peers(ctx context.Context) ([]bgp.PeerState, error) {
	srv := s.bgpServer()
	if srv == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	// Small initial cap: peer counts are typically single digits to low
	// dozens, so one allocation covers the common case.
	out := make([]bgp.PeerState, 0, 16)
	err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		st := bgp.PeerState{}
		if c := p.GetConf(); c != nil {
			st.Neighbor = c.GetNeighborAddress()
			st.PeerASN = c.GetPeerAsn()
		}
		if ps := p.GetState(); ps != nil {
			st.SessionState = sessionStateString(ps.GetSessionState())
		}
		out = append(out, st)
	})
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	return out, nil
}

// familyToAPI maps a Vinbero Family to a gobgp AFI/SAFI pair.
func familyToAPI(f bgp.Family) (*gobgpapi.Family, error) {
	switch f {
	case bgp.FamilyVPNv4:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, nil
	case bgp.FamilyVPNv6:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, nil
	case bgp.FamilyIPv4Unicast:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_UNICAST}, nil
	case bgp.FamilyIPv6Unicast:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_UNICAST}, nil
	case bgp.FamilySRPolicyIPv6:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_SR_POLICY}, nil
	case bgp.FamilyEVPN:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_L2VPN, Safi: gobgpapi.Family_SAFI_EVPN}, nil
	case bgp.FamilyMUPIPv4:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MUP}, nil
	case bgp.FamilyMUPIPv6:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_MUP}, nil
	default:
		if spec, ok := bgp.LookupOpaqueFamily(f); ok {
			return &gobgpapi.Family{
				Afi:  gobgpapi.Family_Afi(spec.AFI),
				Safi: gobgpapi.Family_Safi(spec.SAFI),
			}, nil
		}
		return nil, fmt.Errorf("unknown BGP family %q", f)
	}
}

// familiesToAfiSafis builds the per-family capability set for a neighbor.
// addPathsReceive applies to every family: ADD-PATH is negotiated per
// AFI/SAFI, and a peer that reflects multiple paths for one family
// generally does so for all of them, so Vinbero does not expose a
// per-family knob for it.
//
// Only the receive direction is enabled. SendMax is left 0 (send
// disabled): Vinbero originates one path per NLRI, so advertising ADD-PATH
// send would negotiate a capability it never exercises.
func familiesToAfiSafis(fs []bgp.Family, addPathsReceive bool) ([]*gobgpapi.AfiSafi, error) {
	out := make([]*gobgpapi.AfiSafi, 0, len(fs))
	for _, f := range fs {
		fam, err := familyToAPI(f)
		if err != nil {
			return nil, err
		}
		as := &gobgpapi.AfiSafi{
			Config: &gobgpapi.AfiSafiConfig{Family: fam, Enabled: true},
		}
		if addPathsReceive {
			as.AddPaths = &gobgpapi.AddPaths{
				Config: &gobgpapi.AddPathsConfig{Receive: true},
			}
		}
		out = append(out, as)
	}
	return out, nil
}

// gracefulRestartToAPI builds the neighbor's graceful restart settings. The
// selection deferral of a restart is bounded by the Restart Time too: a
// restarted speaker waits that long at most for its neighbors' End-of-RIB
// markers before it advertises its own routes.
func gracefulRestartToAPI(gr *bgp.GracefulRestart) *gobgpapi.GracefulRestart {
	return &gobgpapi.GracefulRestart{
		Enabled:         true,
		RestartTime:     gr.RestartTimeSec,
		DeferralTime:    gr.RestartTimeSec,
		LocalRestarting: gr.Restarting,
	}
}

// enableGracefulRestartFamilies lists the families whose forwarding state is
// kept in the capability. afiSafis is in the order of families.
func enableGracefulRestartFamilies(afiSafis []*gobgpapi.AfiSafi, families, kept []bgp.Family) {
	for i, f := range families {
		if slices.Contains(kept, f) {
			afiSafis[i].MpGracefulRestart = &gobgpapi.MpGracefulRestart{
				Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true},
			}
		}
	}
}

// sessionStateString normalizes the gobgp enum (e.g.
// "SESSION_STATE_ESTABLISHED") to the lowercase form Vinbero surfaces
// ("established").
func sessionStateString(s gobgpapi.PeerState_SessionState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "SESSION_STATE_"))
}
