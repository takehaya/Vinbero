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
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

// Session is the GoBGP-backed bgp.Session. A zero Session is not
// usable; construct one with NewSession. Start / Stop are not safe for
// concurrent use -- the daemon drives them from a single goroutine.
//
// It also satisfies bgp.RouteAdvertiser; advertised tracks each advertised
// route (with the gobgp path UUID AddPath returned) and withdrawals the
// path Withdraw deletes it by. advMu guards those maps since advertise /
// withdraw can be driven from concurrent RPC handlers.
//
// srvMu guards the server handle itself: Start / Stop publish and clear
// it while RPC handlers read it, so the pointer must not be touched
// without the lock. Read it through bgpServer().
type Session struct {
	peerObserver atomic.Pointer[peerObserver]
	logger       *zap.Logger

	srvMu  sync.RWMutex
	server *gobgpsrv.BgpServer
	// serveDone closes after Serve has published all of its shutdown state.
	serveDone <-chan struct{}
	// deferredListenPort is the port StartListening opens, while Start
	// deferred it (bgp.GlobalConfig.DeferListen); zero otherwise. Guarded
	// by srvMu.
	deferredListenPort int32
	// routerID is the BGP Identifier Start gave the speaker; the zero Addr
	// when it is not an IPv4 address. Guarded by srvMu.
	routerID netip.Addr

	advMu      sync.Mutex
	advertised map[bgp.RouteKey]uuid.UUID
	producers  map[bgp.RouteKey]string
	// withdrawals holds, for each key, the withdrawal of the NLRI the
	// key's path was advertised with, which is how the session withdraws
	// it. The key does not always name the whole NLRI (an RT3 or RT4 key
	// leaves out the originating router), so the session keeps what it
	// sent. Guarded by advMu.
	withdrawals map[bgp.RouteKey]*apiutil.Path
	// paths is the key each local path in withdrawals is recorded under.
	// Guarded by advMu.
	paths map[pathID]bgp.RouteKey

	// descMu guards per-peer operator descriptions. GoBGP's
	// NeighborConfig.Equal includes Description, so passing Description into
	// GoBGP causes UpdatePeer to send Cease/6 and tear down an ESTABLISHED
	// session on a description-only edit. Description never goes on the BGP
	// wire, so Session keeps it out-of-band to guarantee hitless updates.
	descMu       sync.RWMutex
	descriptions map[string]string

	keyHashMu sync.Mutex
	keyHashes map[string]map[tcpAoKeyID][32]byte

	// adminMu serializes peer lifecycle and admin-state transitions so an
	// async GoBGP FSM adminStateCh operation converges before a subsequent
	// UpdatePeer/EnablePeer/DisablePeer observes or overrides it.
	// Lock order when multiple mutexes are held: adminMu -> policyMu -> dynMu -> srvMu.
	adminMu sync.Mutex

	policyMu            sync.Mutex
	definedSets         map[bgp.DefinedSetKey]bgp.DefinedSet
	policies            map[string]bgp.RoutePolicy
	assignments         map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment
	peerAssignmentCount atomic.Int32

	dynMu                sync.Mutex
	peerGroups           map[string]bgp.PeerGroupConfig
	dynamicGroups        map[string]bool // GoBGP templates, protected by dynMu
	dynamicRanges        map[dynamicRangeKey]dynamicRangeEntry
	staticPeers          map[string]struct{}
	unnumberedAddrs      map[string]string
	pendingUnnumbered    map[string]bgp.PeerConfig
	pendingRetries       map[string]pendingRetry
	peerGroupMembers     map[string]bgp.PeerConfig
	admittedDynamic      map[dynamicRangeKey]map[string]struct{}
	pendingDynamicPolicy map[string]struct{}

	watchMu                 sync.Mutex
	watchCancel             context.CancelFunc
	watchDone               chan struct{}
	evictCh                 chan dynamicEvictReq
	policyWake              chan struct{}
	pendingWake             chan struct{}
	unnumberedRetryInterval time.Duration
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
	_ bgp.Session          = (*Session)(nil)
	_ bgp.PeerManager      = (*Session)(nil)
	_ bgp.PolicyController = (*Session)(nil)
	_ bgp.RouteAdvertiser  = (*Session)(nil)
)

// NewSession returns an unstarted Session.
func NewSession(logger *zap.Logger) *Session {
	return &Session{
		logger:               logger.Named("bgp.gobgp"),
		advertised:           make(map[bgp.RouteKey]uuid.UUID),
		producers:            make(map[bgp.RouteKey]string),
		withdrawals:          make(map[bgp.RouteKey]*apiutil.Path),
		paths:                make(map[pathID]bgp.RouteKey),
		descriptions:         make(map[string]string),
		keyHashes:            make(map[string]map[tcpAoKeyID][32]byte),
		definedSets:          make(map[bgp.DefinedSetKey]bgp.DefinedSet),
		policies:             make(map[string]bgp.RoutePolicy),
		assignments:          make(map[bgp.PolicyAssignmentKey]bgp.PolicyAssignment),
		peerGroups:           make(map[string]bgp.PeerGroupConfig),
		dynamicGroups:        make(map[string]bool),
		dynamicRanges:        make(map[dynamicRangeKey]dynamicRangeEntry),
		staticPeers:          make(map[string]struct{}),
		unnumberedAddrs:      make(map[string]string),
		pendingUnnumbered:    make(map[string]bgp.PeerConfig),
		pendingRetries:       make(map[string]pendingRetry),
		peerGroupMembers:     make(map[string]bgp.PeerConfig),
		admittedDynamic:      make(map[dynamicRangeKey]map[string]struct{}),
		pendingDynamicPolicy: make(map[string]struct{}),
	}
}

// StopBgp allows graceful restart, but only Stop shuts down BFD and gRPC.
// Stop calls StopBgp again and logs the closed management loop as an error.
// Ignore just that diagnostic once this server's Serve has returned.
type serverLogHandler struct {
	slog.Handler
	serveDone <-chan struct{}
}

func (h serverLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level == slog.LevelError && r.Message == "failed to stop BGP server" {
		select {
		case <-h.serveDone:
			if isStoppedServerError(r) {
				return nil
			}
		default:
		}
	}
	return h.Handler.Handle(ctx, r)
}

func isStoppedServerError(r slog.Record) bool {
	var server, stopped bool
	r.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case "Topic":
			server = a.Value.String() == "BgpServer"
		case "Error":
			err, ok := a.Value.Any().(error)
			stopped = ok && err.Error() == "server stopped"
		}
		return true
	})
	return server && stopped
}

// Start brings up the in-process BgpServer and runs the OPEN handshake
// for the configured global identity. Calling Start on an already-
// started Session is an error so a double-wire bug surfaces loudly.
func (s *Session) Start(ctx context.Context, cfg bgp.GlobalConfig) error {
	return s.start(ctx, cfg, os.Stderr)
}

func (s *Session) start(ctx context.Context, cfg bgp.GlobalConfig, logOutput io.Writer) error {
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
	serveDone := make(chan struct{})
	handler := slog.NewTextHandler(logOutput, &slog.HandlerOptions{Level: gobgpLevel})
	gobgpLogger := slog.New(serverLogHandler{Handler: handler, serveDone: serveDone})
	srv := gobgpsrv.NewBgpServer(gobgpsrv.LoggerOption(gobgpLogger, gobgpLevel))
	// Serve() is the blocking API event loop; it must run in its own
	// goroutine for the duration of the session.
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
	stop := func() {
		_ = srv.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{})
		<-serveDone
		srv.Stop()
	}
	if err := srv.AddPolicy(ctx, &gobgpapi.AddPolicyRequest{Policy: acceptLocalPolicy()}); err != nil {
		stop()
		return fmt.Errorf("install local route policy: %w", err)
	}
	if err := s.startDynamicPeerWatcher(srv); err != nil {
		stop()
		return fmt.Errorf("start bgp dynamic peer watcher: %w", err)
	}
	s.server = srv
	s.serveDone = serveDone
	s.deferredListenPort = deferred
	s.routerID = parseRouterID(cfg.RouterID)
	s.logger.Info("BGP session started",
		zap.Uint32("local_asn", cfg.LocalASN),
		zap.String("router_id", cfg.RouterID),
		zap.Int32("listen_port", cfg.ListenPort),
		zap.Bool("listen_deferred", deferred != 0),
	)
	return nil
}

// parseRouterID returns the BGP Identifier id names, or the zero Addr when
// it is not an IPv4 address.
func parseRouterID(id string) netip.Addr {
	a, err := netip.ParseAddr(id)
	if err != nil || !a.Is4() {
		return netip.Addr{}
	}
	return a
}

// localRouterID is the speaker's BGP Identifier, the address a received SR
// Policy's route targets have to name (RFC 9830 Section 4.2.2).
func (s *Session) localRouterID() netip.Addr {
	s.srvMu.RLock()
	defer s.srvMu.RUnlock()
	return s.routerID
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
	watchDone := s.stopDynamicPeerWatcher()
	s.srvMu.Lock()
	srv := s.server
	serveDone := s.serveDone
	s.server = nil
	s.serveDone = nil
	s.srvMu.Unlock()
	s.keyHashMu.Lock()
	clear(s.keyHashes)
	s.keyHashMu.Unlock()
	s.policyMu.Lock()
	clear(s.definedSets)
	clear(s.policies)
	clear(s.assignments)
	s.peerAssignmentCount.Store(0)
	s.policyMu.Unlock()
	s.dynMu.Lock()
	clear(s.peerGroups)
	clear(s.dynamicGroups)
	clear(s.dynamicRanges)
	clear(s.staticPeers)
	clear(s.unnumberedAddrs)
	clear(s.pendingUnnumbered)
	clear(s.pendingRetries)
	clear(s.peerGroupMembers)
	clear(s.admittedDynamic)
	clear(s.pendingDynamicPolicy)
	s.dynMu.Unlock()
	if srv == nil {
		return nil
	}

	// Run the graceful stop off the caller's goroutine so a wedged gobgp
	// management loop cannot hang us. Wait for Serve to close the management
	// loop before Stop calls StopBgp again during BFD and gRPC cleanup.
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
		if watchDone != nil {
			<-watchDone
		}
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

// GoBGP fills zero API fields from the group. Resolve these settings here
// and leave the transport defaults out of its static group so explicit
// false and 0 survive that merge. ADD-PATH is part of each AFI/SAFI.
func inheritMemberSettings(p bgp.PeerConfig, pg *bgp.PeerGroupConfig) bgp.PeerConfig {
	if pg == nil {
		return p
	}
	if !p.PassiveSet && !p.Passive {
		p.Passive = pg.Passive
	}
	if !p.EbgpMultihopSet && p.EbgpMultihop == 0 {
		p.EbgpMultihop = pg.EbgpMultihop
	}
	if !p.AddPathsSet && !p.AddPathsReceive {
		p.AddPathsReceive = pg.AddPathsReceive
	}
	return p
}

func withAPIPeer(p bgp.PeerConfig, pg *bgp.PeerGroupConfig, fn func(*gobgpapi.Peer) error) error {
	p.Neighbor = canonicalPeerAddr(p.Neighbor)
	p.NeighborInterface = strings.TrimSpace(p.NeighborInterface)
	p.PeerGroup = strings.TrimSpace(p.PeerGroup)
	if (p.Neighbor == "") == (p.NeighborInterface == "") {
		return fmt.Errorf("exactly one of neighbor or neighbor_interface must be set")
	}
	if p.NeighborInterface != "" {
		if err := bgp.ValidateInterfaceName(p.NeighborInterface); err != nil {
			return err
		}
	}
	if p.HoldTimeSec != 0 && (p.HoldTimeSec < 3 || p.HoldTimeSec > math.MaxUint16) {
		return fmt.Errorf("hold_time_sec %d out of range (must be 0 or 3..65535)", p.HoldTimeSec)
	}
	families := defaultPeerFamilies(p, pg)
	p = inheritMemberSettings(p, pg)
	afiSafis, err := familiesToAfiSafis(families, p.AddPathsReceive)
	if err != nil {
		return err
	}
	bfdCfg, err := bfdConfigToAPI(p.Bfd)
	if err != nil {
		return err
	}
	peer := &gobgpapi.Peer{
		Conf: &gobgpapi.PeerConf{
			NeighborAddress:   p.Neighbor,
			NeighborInterface: p.NeighborInterface,
			PeerGroup:         p.PeerGroup,
			PeerAsn:           p.PeerASN,
			AdminDown:         p.AdminDown,
		},
		Timers: &gobgpapi.Timers{
			Config: &gobgpapi.TimersConfig{
				HoldTime:          uint64(p.HoldTimeSec),
				KeepaliveInterval: uint64(p.KeepaliveSec),
				ConnectRetry:      uint64(p.ConnectRetrySec),
			},
		},
		Transport: &gobgpapi.Transport{
			LocalAddress: p.LocalAddress,
			PassiveMode:  p.Passive,
			RemotePort:   uint32(p.RemotePort),
		},
		AfiSafis: afiSafis,
		Bfd:      bfdCfg,
	}
	if p.EbgpMultihop > 0 {
		peer.EbgpMultihop = &gobgpapi.EbgpMultihop{
			Enabled:     true,
			MultihopTtl: uint32(p.EbgpMultihop),
		}
	}
	if gr := p.GracefulRestart; gr != nil {
		peer.GracefulRestart = gracefulRestartToAPI(gr)
		applyGracefulRestartAfiSafis(afiSafis, families, gr)
	} else if pg != nil && pg.GracefulRestart != nil && len(afiSafis) > 0 {
		applyGracefulRestartAfiSafis(afiSafis, families, pg.GracefulRestart)
	}
	sec, err := applyPeerAuth(peer, p)
	if err != nil {
		return err
	}
	defer sec.Zero()
	return fn(peer)
}

func defaultPeerFamilies(p bgp.PeerConfig, pg *bgp.PeerGroupConfig) []bgp.Family {
	if len(p.Families) > 0 {
		return p.Families
	}
	if pg != nil {
		if p.GracefulRestart != nil || p.AddPathsSet || p.AddPathsReceive || (len(pg.Families) == 0 && (pg.AddPathsReceive || pg.GracefulRestart != nil)) {
			if len(pg.Families) > 0 {
				return pg.Families
			}
			return fallbackTransportFamilies(p)
		}
		if len(pg.Families) == 0 && p.NeighborInterface != "" {
			return []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
		}
		return nil
	}
	if p.NeighborInterface != "" {
		return []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
	}
	if p.AddPathsReceive || p.GracefulRestart != nil {
		return fallbackTransportFamilies(p)
	}
	return nil
}

func effectivePeerFamilies(p bgp.PeerConfig, pg *bgp.PeerGroupConfig) []bgp.Family {
	if fams := defaultPeerFamilies(p, pg); len(fams) > 0 {
		return fams
	}
	if pg != nil && len(pg.Families) > 0 {
		return pg.Families
	}
	return fallbackTransportFamilies(p)
}

func fallbackTransportFamilies(p bgp.PeerConfig) []bgp.Family {
	if p.NeighborInterface != "" {
		return []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
	}
	if addr, err := netip.ParseAddr(p.Neighbor); err == nil && addr.Unmap().Is4() {
		return []bgp.Family{bgp.FamilyIPv4Unicast}
	}
	return []bgp.Family{bgp.FamilyIPv6Unicast}
}

func (s *Session) lookupPeerGroupCopy(name string) (*bgp.PeerGroupConfig, bool) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, true
	}
	s.dynMu.Lock()
	pg, ok := s.peerGroups[trimmed]
	s.dynMu.Unlock()
	if !ok {
		return nil, false
	}
	cp := pg.Clone()
	return &cp, true
}

// AddPeer configures a neighbor. The peer starts the FSM immediately;
// reaching ESTABLISHED is asynchronous and observed via Peers.
// For an unnumbered peer whose interface is down or has no IPv6 link-local
// neighbor yet, AddPeer queues the peer as pending and retries in the
// background so boot and operator workflows are not blocked by a down link.
// An unnumbered peer whose interface has more than one link-local neighbor
// is refused: GoBGP supports only point-to-point links.
func (s *Session) AddPeer(ctx context.Context, p bgp.PeerConfig) error {
	return s.addPeer(ctx, p, false)
}

// AddBootPeer is AddPeer for a neighbor vinberod restores when it starts,
// from the configuration or the state file. It also queues as pending an
// unnumbered peer whose interface has more than one link-local neighbor
// (isUnnumberedNeighborAmbiguousErr), with the reason in its status, so that
// the neighbour table of one link does not keep the daemon from starting. A
// configuration that is wrong without looking at the neighbour table still
// fails as with AddPeer.
func (s *Session) AddBootPeer(ctx context.Context, p bgp.PeerConfig) error {
	return s.addPeer(ctx, p, true)
}

func (s *Session) addPeer(ctx context.Context, p bgp.PeerConfig, queueAmbiguous bool) error {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	pgPtr, ok := s.lookupPeerGroupCopy(p.PeerGroup)
	if !ok {
		return fmt.Errorf("%w: %s", bgp.ErrPeerGroupNotFound, strings.TrimSpace(p.PeerGroup))
	}
	key := p.Key()
	s.ignoreUnusedSendID(&p.Auth, zap.String("neighbor", key))
	if pgPtr != nil {
		if err := auth.ValidateMemberGroupAuth(key, p.Auth, pgPtr.Auth); err != nil {
			return fmt.Errorf("add peer %s: %w", key, err)
		}
	}
	numbered := p.NeighborInterface == ""
	if !numbered && s.hasUnnumberedPeer(key) {
		return fmt.Errorf("add peer %s: peer already exists", key)
	}
	insertedStatic := false
	if numbered && key != "" {
		s.dynMu.Lock()
		if _, exists := s.staticPeers[key]; !exists {
			s.staticPeers[key] = struct{}{}
			insertedStatic = true
		}
		s.dynMu.Unlock()
	}
	if err := withAPIPeer(p, pgPtr, func(peer *gobgpapi.Peer) error {
		if numbered {
			peer.ApplyPolicy = s.buildPeerApplyPolicy(key)
			return srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: peer})
		}
		return addUnnumberedPeerWithPrime(ctx, srv, peer, p.NeighborInterface)
	}); err != nil {
		if !numbered && (isUnnumberedPendingErr(err) || queueAmbiguous && isUnnumberedNeighborAmbiguousErr(err)) {
			s.queuePendingUnnumbered(key, p, err)
			return nil
		}
		if insertedStatic {
			s.dynMu.Lock()
			delete(s.staticPeers, key)
			s.dynMu.Unlock()
		}
		return fmt.Errorf("add peer %s: %w", key, err)
	}
	resolved := s.recordAddedPeer(ctx, srv, key, numbered)
	s.trackPeerGroupMember(key, p)
	if err := s.reconcilePeerPolicyOverrides(ctx, srv, pgPtr, resolved); err != nil {
		return s.removeHalfAddedPeerLocked(ctx, srv, key, fmt.Errorf("add peer %s policy: %w", key, err))
	}
	if p.AdminDown {
		if err := s.waitPeerAdminState(ctx, srv, resolved, true); err != nil {
			return s.removeHalfAddedPeerLocked(ctx, srv, key, fmt.Errorf("add peer %s admin state: %w", key, err))
		}
		// An administratively down peer may never change state.
		s.notePeer(resolved)
	}
	s.setPeerDescription(key, p.Description)
	s.logger.Info("BGP peer added",
		zap.String("neighbor", resolved),
		zap.String("neighbor_interface", p.NeighborInterface),
		zap.String("peer_group", p.PeerGroup),
		zap.Uint32("peer_asn", p.PeerASN),
		zap.String("auth_mode", string(p.Auth.Mode.Normalized())),
		zap.Bool("bfd_enabled", p.Bfd != nil && p.Bfd.Enabled),
	)
	return nil
}

// removeHalfAddedPeerLocked deletes a peer that GoBGP accepted but whose
// policy overrides or admin state AddPeer could not finish, so that a failed
// AddPeer leaves no peer behind: the caller records nothing, and a live peer
// it does not know of could be neither deleted nor added again. The deletion
// ignores ctx's cancellation, which may be what failed the add. Callers hold
// adminMu.
func (s *Session) removeHalfAddedPeerLocked(ctx context.Context, srv *gobgpsrv.BgpServer, key string, cause error) error {
	err := s.deleteLivePeerLocked(context.WithoutCancel(ctx), srv, key)
	if err != nil && !errors.Is(err, bgp.ErrPeerNotFound) {
		s.logger.Error("BGP peer left in GoBGP after a failed add",
			zap.String("neighbor", key), zap.NamedError("add_error", cause), zap.Error(err))
		return fmt.Errorf("%w (removing the peer again failed: %w)", cause, err)
	}
	// What recordAddedPeer and trackPeerGroupMember wrote, also under the
	// interface name it used when it could not resolve an unnumbered peer.
	s.dynMu.Lock()
	delete(s.staticPeers, key)
	if resolved, ok := s.unnumberedAddrs[key]; ok {
		delete(s.staticPeers, resolved)
	}
	delete(s.unnumberedAddrs, key)
	delete(s.peerGroupMembers, key)
	s.dynMu.Unlock()
	return cause
}

func (s *Session) hasUnnumberedPeer(iface string) bool {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	if _, pending := s.pendingUnnumbered[iface]; pending {
		return true
	}
	_, live := s.unnumberedAddrs[iface]
	return live
}

func (s *Session) queuePendingUnnumbered(iface string, p bgp.PeerConfig, cause error) {
	s.dynMu.Lock()
	s.setPendingUnnumberedLocked(iface, p, cause)
	s.dynMu.Unlock()
	s.setPeerDescription(iface, p.Description)
	s.wakePendingUnnumbered()
	s.logger.Warn("BGP unnumbered peer neighbor not determined; queued for retry",
		zap.String("neighbor_interface", iface),
		zap.String("peer_group", p.PeerGroup),
		zap.Error(cause),
	)
}

func (s *Session) recordAddedPeer(ctx context.Context, srv *gobgpsrv.BgpServer, key string, numbered bool) string {
	if numbered {
		return key
	}
	resolved := key
	if _, r, lerr := s.resolveLivePeer(ctx, srv, key, false); lerr == nil && r != "" {
		resolved = canonicalPeerAddr(r)
	}
	s.dynMu.Lock()
	s.unnumberedAddrs[key] = resolved
	if resolved != "" {
		s.staticPeers[resolved] = struct{}{}
	}
	s.dynMu.Unlock()
	return resolved
}

func (s *Session) lookupAPIPeer(ctx context.Context, srv *gobgpsrv.BgpServer, key string) (*gobgpapi.Peer, error) {
	found, _, err := s.resolveLivePeer(ctx, srv, key, false)
	return found, err
}

// UpdatePeer updates an existing neighbor's configuration. Non-disruptive
// fields (description, timers, BFD, TCP-AO preferred send key) apply in place
// without dropping the TCP session.
func (s *Session) UpdatePeer(ctx context.Context, p bgp.PeerConfig, doSoftResetIn bool) (bgp.UpdatePeerResult, error) {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	srv := s.bgpServer()
	if srv == nil {
		return bgp.UpdatePeerResult{}, bgp.ErrSessionNotStarted
	}
	pgPtr, ok := s.lookupPeerGroupCopy(p.PeerGroup)
	if !ok {
		return bgp.UpdatePeerResult{}, fmt.Errorf("%w: %s", bgp.ErrPeerGroupNotFound, strings.TrimSpace(p.PeerGroup))
	}
	key := p.Key()
	s.ignoreUnusedSendID(&p.Auth, zap.String("neighbor", key))
	if pgPtr != nil {
		if err := auth.ValidateMemberGroupAuth(key, p.Auth, pgPtr.Auth); err != nil {
			return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s: %w", key, err)
		}
	}
	if err := s.validatePeerGroupTcpAoKeychain(ctx, srv, p.Auth); err != nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s: %w", key, err)
	}
	if updated, err := s.updatePendingUnnumbered(key, p, pgPtr); updated || err != nil {
		return bgp.UpdatePeerResult{}, err
	}
	existing, resolved, err := s.resolveLivePeer(ctx, srv, key, false)
	if err != nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("lookup peer %s: %w", key, err)
	}
	if existing == nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, key)
	}
	resolvedAddr := resolved
	if resolved == "" {
		resolved = key
	}

	var resp *gobgpapi.UpdatePeerResponse
	if err := withAPIPeer(p, pgPtr, func(peer *gobgpapi.Peer) error {
		// GoBGP's EnablePeer/DisablePeer mutate FSM admin state without
		// updating Conf.AdminDown, so passing the desired AdminDown into
		// UpdatePeer can trigger a false-positive session teardown when
		// Conf.AdminDown differs from live FSM state. Keep Conf.AdminDown
		// equal to GoBGP's stored config during UpdatePeer and reconcile any
		// live admin-state delta via EnablePeer/DisablePeer below.
		if existing.GetConf() != nil {
			peer.Conf.AdminDown = existing.GetConf().GetAdminDown()
		}
		peer.ApplyPolicy = s.buildPeerApplyPolicy(resolved)
		var uerr error
		resp, uerr = srv.UpdatePeer(ctx, &gobgpapi.UpdatePeerRequest{
			Peer:          peer,
			DoSoftResetIn: doSoftResetIn,
		})
		return uerr
	}); err != nil {
		if p.NeighborInterface != "" && isUnnumberedPendingErr(err) && !unnumberedSessionHoldsLink(existing, key) {
			if derr := s.demoteLiveUnnumberedLocked(ctx, srv, key, resolvedAddr, p, err); derr != nil {
				return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s: %w", key, derr)
			}
			return bgp.UpdatePeerResult{}, nil
		}
		return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s: %w", key, err)
	}
	after, afterAddr, err := s.resolveLivePeer(ctx, srv, key, false)
	if err != nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("lookup updated peer %s: %w", key, err)
	}
	if afterAddr == "" {
		afterAddr = resolved
	}
	if err := s.reconcilePeerAdminState(ctx, srv, afterAddr, after, p.AdminDown); err != nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s admin state: %w", key, err)
	}
	if err := s.reconcilePeerPolicyOverrides(ctx, srv, pgPtr, afterAddr); err != nil {
		return bgp.UpdatePeerResult{}, fmt.Errorf("update peer %s policy: %w", key, err)
	}
	s.trackPeerGroupMember(key, p)
	s.setPeerDescription(key, p.Description)
	s.notePeer(afterAddr) // a family change on an idle session need not cause a transition
	s.logger.Info("BGP peer updated",
		zap.String("neighbor", afterAddr),
		zap.String("neighbor_interface", p.NeighborInterface),
		zap.Uint32("peer_asn", p.PeerASN),
		zap.Bool("needs_soft_reset_in", resp.GetNeedsSoftResetIn()),
	)
	return s.softResetInAfterUpdate(ctx, srv, afterAddr, resp.GetNeedsSoftResetIn(), doSoftResetIn)
}

// softResetInAfterUpdate does the inbound soft reset that an update asked for
// and GoBGP says it needs (the peer's policy differs from the one GoBGP
// stored at the peer's last add or update). GoBGP's UpdatePeer only reports the need and never reads
// DoSoftResetIn, so the reset is done here. The result says whether a reset
// is still needed; a failed reset wraps bgp.ErrPeerSoftResetFailed, because
// the update itself is in effect.
func (s *Session) softResetInAfterUpdate(ctx context.Context, srv *gobgpsrv.BgpServer, addr string, needed, asked bool) (bgp.UpdatePeerResult, error) {
	if !needed || !asked {
		return bgp.UpdatePeerResult{NeedsSoftResetIn: needed}, nil
	}
	if err := srv.ResetPeer(ctx, &gobgpapi.ResetPeerRequest{
		Address:   addr,
		Soft:      true,
		Direction: gobgpapi.ResetPeerRequest_DIRECTION_IN,
	}); err != nil {
		return bgp.UpdatePeerResult{NeedsSoftResetIn: true},
			fmt.Errorf("%w: soft-reset in (%s): %w", bgp.ErrPeerSoftResetFailed, addr, err)
	}
	s.logger.Info("BGP peer soft-reset in after update", zap.String("neighbor", addr))
	return bgp.UpdatePeerResult{}, nil
}

func (s *Session) updatePendingUnnumbered(key string, p bgp.PeerConfig, pgPtr *bgp.PeerGroupConfig) (bool, error) {
	s.dynMu.Lock()
	_, isPending := s.pendingUnnumbered[key]
	s.dynMu.Unlock()
	if !isPending {
		return false, nil
	}
	if err := withAPIPeer(p, pgPtr, func(*gobgpapi.Peer) error { return nil }); err != nil {
		return true, fmt.Errorf("update peer %s: %w", key, err)
	}
	s.dynMu.Lock()
	s.pendingUnnumbered[key] = clonePeerConfig(p)
	s.retryPendingNowLocked(key)
	s.dynMu.Unlock()
	s.setPeerDescription(key, p.Description)
	s.wakePendingUnnumbered()
	return true, nil
}

func isPeerAdminDown(p *gobgpapi.Peer) bool {
	if p == nil || p.GetState() == nil {
		return false
	}
	st := p.GetState().GetAdminState()
	return st == gobgpapi.PeerState_ADMIN_STATE_DOWN || st == gobgpapi.PeerState_ADMIN_STATE_PFX_CT
}

const adminStateConvergeTimeout = 2 * time.Second

func (s *Session) waitPeerAdminState(ctx context.Context, srv *gobgpsrv.BgpServer, canon string, wantDown bool) error {
	deadline := time.Now().Add(adminStateConvergeTimeout)
	for {
		peer, err := s.lookupAPIPeer(ctx, srv, canon)
		if err != nil {
			return err
		}
		if peer == nil || isPeerAdminDown(peer) == wantDown {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for peer %s admin_down=%v", canon, wantDown)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (s *Session) reconcilePeerAdminState(ctx context.Context, srv *gobgpsrv.BgpServer, canon string, existing *gobgpapi.Peer, wantDown bool) error {
	if existing == nil || existing.GetState() == nil {
		return nil
	}
	liveDown := isPeerAdminDown(existing)
	if wantDown && !liveDown {
		if err := srv.DisablePeer(ctx, &gobgpapi.DisablePeerRequest{Address: canon}); err != nil {
			return err
		}
		return s.waitPeerAdminState(ctx, srv, canon, true)
	}
	if !wantDown && liveDown {
		if err := srv.EnablePeer(ctx, &gobgpapi.EnablePeerRequest{Address: canon}); err != nil {
			return err
		}
		return s.waitPeerAdminState(ctx, srv, canon, false)
	}
	return nil
}

func (s *Session) ResetPeer(ctx context.Context, neighbor string, dir bgp.ResetDirection, communication string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	found, resolved, err := s.resolveLivePeer(ctx, srv, neighbor, false)
	if err != nil {
		return fmt.Errorf("reset peer %s: %w", neighbor, err)
	}
	if found == nil || resolved == "" {
		if _, pending := s.getPendingUnnumbered(neighbor); pending {
			if dir == bgp.ResetHard {
				// adminMu waits out a worker try in progress, which
				// would otherwise record its failure after this and
				// push the next try back again.
				s.adminMu.Lock()
				s.dynMu.Lock()
				s.retryPendingNowLocked(strings.TrimSpace(neighbor))
				s.dynMu.Unlock()
				s.adminMu.Unlock()
				s.wakePendingUnnumbered()
			}
			return nil
		}
		return fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, neighbor)
	}
	req := &gobgpapi.ResetPeerRequest{
		Address:       resolved,
		Communication: communication,
	}
	switch dir {
	case bgp.ResetHard:
		req.Soft = false
	case bgp.ResetSoftIn:
		req.Soft = true
		req.Direction = gobgpapi.ResetPeerRequest_DIRECTION_IN
	case bgp.ResetSoftOut:
		req.Soft = true
		req.Direction = gobgpapi.ResetPeerRequest_DIRECTION_OUT
	case bgp.ResetSoftBoth:
		req.Soft = true
		req.Direction = gobgpapi.ResetPeerRequest_DIRECTION_BOTH
	default:
		return fmt.Errorf("reset peer %s: unknown reset direction %d", neighbor, dir)
	}
	if err := srv.ResetPeer(ctx, req); err != nil {
		return fmt.Errorf("reset peer %s: %w", neighbor, err)
	}
	s.logger.Info("BGP peer reset", zap.String("neighbor", resolved), zap.Bool("soft", req.Soft))
	return nil
}

func (s *Session) EnablePeer(ctx context.Context, neighbor string) error {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if s.setPendingUnnumberedAdminDown(neighbor, false) {
		return nil
	}
	found, resolved, err := s.resolveLivePeer(ctx, srv, neighbor, false)
	if err != nil {
		return fmt.Errorf("enable peer %s: %w", neighbor, err)
	}
	if found == nil || resolved == "" {
		return fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, neighbor)
	}
	if err := srv.EnablePeer(ctx, &gobgpapi.EnablePeerRequest{Address: resolved}); err != nil {
		return fmt.Errorf("enable peer %s: %w", neighbor, err)
	}
	if err := s.waitPeerAdminState(ctx, srv, resolved, false); err != nil {
		return fmt.Errorf("enable peer %s: %w", neighbor, err)
	}
	s.logger.Info("BGP peer enabled", zap.String("neighbor", resolved))
	return nil
}

// DisablePeer administratively disables a neighbor with an optional shutdown
// communication message (RFC 8203).
func (s *Session) DisablePeer(ctx context.Context, neighbor, communication string) error {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if s.setPendingUnnumberedAdminDown(neighbor, true) {
		return nil
	}
	found, resolved, err := s.resolveLivePeer(ctx, srv, neighbor, false)
	if err != nil {
		return fmt.Errorf("disable peer %s: %w", neighbor, err)
	}
	if found == nil || resolved == "" {
		return fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, neighbor)
	}
	if err := srv.DisablePeer(ctx, &gobgpapi.DisablePeerRequest{
		Address:       resolved,
		Communication: communication,
	}); err != nil {
		return fmt.Errorf("disable peer %s: %w", neighbor, err)
	}
	if err := s.waitPeerAdminState(ctx, srv, resolved, true); err != nil {
		return fmt.Errorf("disable peer %s: %w", neighbor, err)
	}
	s.logger.Info("BGP peer disabled", zap.String("neighbor", resolved))
	return nil
}

// DeletePeer removes a neighbor safely by resolving its live GoBGP neighbor
// address (and passing Interface: "") so unnumbered peers can be deleted even
// when their link is down without triggering GoBGP's MustParseAddr("") panic.
func (s *Session) DeletePeer(ctx context.Context, neighbor string) error {
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if s.deletePendingUnnumbered(neighbor) {
		s.logger.Info("BGP pending unnumbered peer deleted", zap.String("neighbor_interface", strings.TrimSpace(neighbor)))
		return nil
	}
	return s.deleteLivePeerLocked(ctx, srv, neighbor)
}

// deleteLivePeerLocked removes a peer that is in GoBGP and forgets what the
// session tracks for it. Callers hold adminMu.
func (s *Session) deleteLivePeerLocked(ctx context.Context, srv *gobgpsrv.BgpServer, neighbor string) error {
	found, resolved, err := s.resolveLivePeer(ctx, srv, neighbor, false)
	if err != nil {
		return fmt.Errorf("delete peer %s: %w", neighbor, err)
	}
	if found == nil || resolved == "" {
		return fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, neighbor)
	}
	if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{
		Address:   resolved,
		Interface: "",
	}); err != nil {
		return fmt.Errorf("delete peer %s: %w", neighbor, err)
	}
	canonResolved := canonicalPeerAddr(resolved)
	iface := found.GetConf().GetNeighborInterface()
	s.dynMu.Lock()
	delete(s.staticPeers, canonResolved)
	delete(s.peerGroupMembers, canonResolved)
	if iface != "" {
		delete(s.unnumberedAddrs, iface)
		delete(s.peerGroupMembers, iface)
	}
	s.forgetDynamicPeerLocked(canonResolved)
	s.dynMu.Unlock()
	s.deletePeerDescription(neighbor)
	s.notePeer(canonResolved)
	s.deletePeerDescription(canonResolved)
	if iface != "" {
		s.deletePeerDescription(iface)
	}
	s.logger.Info("BGP peer deleted", zap.String("neighbor", canonResolved), zap.String("neighbor_interface", iface))
	return nil
}

func (s *Session) getPendingUnnumbered(key string) (bgp.PeerConfig, bool) {
	raw := strings.TrimSpace(key)
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	p, ok := s.pendingUnnumbered[raw]
	if !ok {
		return bgp.PeerConfig{}, false
	}
	return clonePeerConfig(p), true
}

func (s *Session) setPendingUnnumberedAdminDown(key string, down bool) bool {
	raw := strings.TrimSpace(key)
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	p, ok := s.pendingUnnumbered[raw]
	if !ok {
		return false
	}
	p.AdminDown = down
	s.pendingUnnumbered[raw] = p
	return true
}

func (s *Session) trackPeerGroupMember(key string, p bgp.PeerConfig) {
	s.dynMu.Lock()
	defer s.dynMu.Unlock()
	if strings.TrimSpace(p.PeerGroup) != "" {
		s.peerGroupMembers[key] = clonePeerConfig(p)
		return
	}
	delete(s.peerGroupMembers, key)
}

func (s *Session) deletePendingUnnumbered(key string) bool {
	raw := strings.TrimSpace(key)
	s.dynMu.Lock()
	_, ok := s.pendingUnnumbered[raw]
	if ok {
		delete(s.pendingUnnumbered, raw)
		delete(s.pendingRetries, raw)
		delete(s.peerGroupMembers, raw)
	}
	s.dynMu.Unlock()
	if ok {
		s.deletePeerDescription(raw)
	}
	return ok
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
	seenIfaces := make(map[string]struct{})
	err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		st := bgp.PeerState{
			Neighbor: canonicalPeerAddr(resolvedAPIPeerAddr(p)),
		}
		if c := p.GetConf(); c != nil {
			st.PeerASN = c.GetPeerAsn()
			if iface := c.GetNeighborInterface(); iface != "" {
				seenIfaces[iface] = struct{}{}
			}
		}
		if ps := p.GetState(); ps != nil {
			if st.PeerASN == 0 {
				st.PeerASN = ps.GetPeerAsn()
			}
			st.SessionState = sessionStateString(ps.GetSessionState())
			if p.GetBfd().GetEnabled() {
				st.Bfd = bfdStateFromAPI(st.Neighbor, ps.GetBfdState())
			}
		}
		st.Families = peerFamilyStates(p)
		out = append(out, st)
	})
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	for _, p := range s.pendingUnnumberedSnapshot() {
		if _, seen := seenIfaces[p.NeighborInterface]; seen {
			continue
		}
		state := "active"
		if p.AdminDown {
			state = "idle"
		}
		out = append(out, bgp.PeerState{
			Neighbor:     p.NeighborInterface,
			PeerASN:      p.PeerASN,
			SessionState: state,
		})
	}
	return out, nil
}

// ListPeer already reads Adj-RIB-In totals and the helper's GR phase.
// Accepted is counted before import policy and cannot measure its rejects.
func peerFamilyStates(p *gobgpapi.Peer) []bgp.PeerFamilyState {
	out := make([]bgp.PeerFamilyState, 0, len(p.GetAfiSafis()))
	seen := make(map[bgp.Family]bool)
	for _, af := range p.GetAfiSafis() {
		f, ok := familyFromAPI(af.GetConfig().GetFamily())
		if !ok || seen[f] || !af.GetConfig().GetEnabled() {
			continue
		}
		// ListPeer fills the first matching entry when a family repeats.
		seen[f] = true
		phase := "idle"
		if af.GetLongLivedGracefulRestart().GetState().GetRunning() {
			phase = "llgr_stale"
		} else if af.GetMpGracefulRestart().GetState().GetRunning() {
			phase = "stale"
		}
		out = append(out, bgp.PeerFamilyState{Family: f, Received: af.GetState().GetReceived(), RestartPhase: phase})
	}
	return out
}

func (s *Session) GetPeer(ctx context.Context, neighbor string) (bgp.PeerStatus, error) {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.PeerStatus{}, bgp.ErrSessionNotStarted
	}
	found, _, err := s.resolveLivePeer(ctx, srv, neighbor, true)
	if err != nil {
		return bgp.PeerStatus{}, fmt.Errorf("get peer %s: %w", neighbor, err)
	}
	if found == nil {
		if p, ok := s.getPendingUnnumbered(neighbor); ok {
			return s.pendingPeerStatus(p), nil
		}
		return bgp.PeerStatus{}, fmt.Errorf("%w: %s", bgp.ErrPeerNotFound, neighbor)
	}
	status := peerStatusFromAPI(found)
	s.applyPeerDescription(&status)
	return status, nil
}

func (s *Session) PeerStatuses(ctx context.Context) ([]bgp.PeerStatus, error) {
	srv := s.bgpServer()
	if srv == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	out := make([]bgp.PeerStatus, 0, 16)
	seenIfaces := make(map[string]struct{})
	err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{EnableAdvertised: true}, func(p *gobgpapi.Peer) {
		st := peerStatusFromAPI(p)
		s.applyPeerDescription(&st)
		if st.NeighborInterface != "" {
			seenIfaces[st.NeighborInterface] = struct{}{}
		}
		out = append(out, st)
	})
	if err != nil {
		return nil, fmt.Errorf("list peer statuses: %w", err)
	}
	for _, p := range s.pendingUnnumberedSnapshot() {
		if _, seen := seenIfaces[p.NeighborInterface]; seen {
			continue
		}
		out = append(out, s.pendingPeerStatus(p))
	}
	return out, nil
}

func (s *Session) applyPeerDescription(st *bgp.PeerStatus) {
	if st.NeighborInterface != "" {
		if desc, ok := s.getPeerDescription(st.NeighborInterface); ok {
			st.Description = desc
			return
		}
	}
	if desc, ok := s.getPeerDescription(st.Neighbor); ok {
		st.Description = desc
	}
}

func peerStatusFromAPI(p *gobgpapi.Peer) bgp.PeerStatus {
	st := bgp.PeerStatus{AuthMode: auth.AuthModeNone}
	populatePeerConfStatus(&st, p)
	populatePeerStateStatus(&st, p)
	populatePeerFamilyCounts(&st, p.GetAfiSafis())
	return st
}

func populatePeerConfStatus(st *bgp.PeerStatus, p *gobgpapi.Peer) {
	if c := p.GetConf(); c != nil {
		st.Neighbor = canonicalPeerAddr(c.GetNeighborAddress())
		st.NeighborInterface = c.GetNeighborInterface()
		st.PeerGroup = peerGroupNameOfAPI(p)
		st.Dynamic = c.GetNeighborAddress() == "" && c.GetNeighborInterface() == ""
		st.PeerASN = c.GetPeerAsn()
		st.LocalASN = c.GetLocalAsn()
		st.Description = c.GetDescription()
		st.AdminDown = c.GetAdminDown()
		if c.GetAuthPassword() != "" {
			st.AuthMode = auth.AuthModeMD5
			st.AuthConfigured = true
		}
	}
	if ao := p.GetTcpAo(); ao != nil && ao.GetKeychain() != "" {
		st.AuthMode = auth.AuthModeTCPAO
		st.AuthConfigured = true
		st.TcpAoKeychain = ao.GetKeychain()
		st.TcpAoSendID = uint8(ao.GetSendId())
	}
	if tr := p.GetTransport(); tr != nil {
		st.LocalAddress = tr.GetLocalAddress()
		st.Passive = tr.GetPassiveMode()
		st.RemotePort = uint16(tr.GetRemotePort())
	}
	if mh := p.GetEbgpMultihop(); mh != nil && mh.GetEnabled() {
		st.EbgpMultihop = uint8(mh.GetMultihopTtl())
	}
	if tm := p.GetTimers().GetConfig(); tm != nil {
		st.HoldTimeSec = uint32(tm.GetHoldTime())
		st.KeepaliveSec = uint32(tm.GetKeepaliveInterval())
		st.ConnectRetrySec = uint32(tm.GetConnectRetry())
	}
	if bfd := bfdConfigFromAPI(p.GetBfd()); bfd != nil {
		st.BfdEnabled = true
		st.Bfd = bfd
	}
}

func populatePeerStateStatus(st *bgp.PeerStatus, p *gobgpapi.Peer) {
	if ps := p.GetState(); ps != nil {
		if st.Neighbor == "" && ps.GetNeighborAddress() != "" {
			st.Neighbor = canonicalPeerAddr(ps.GetNeighborAddress())
		}
		if st.PeerGroup == "" && ps.GetPeerGroup() != "" {
			st.PeerGroup = peerGroupNameOfAPI(p)
		}
		if st.PeerASN == 0 && ps.GetPeerAsn() != 0 {
			st.PeerASN = ps.GetPeerAsn()
		}
		st.SessionState = sessionStateString(ps.GetSessionState())
		st.AdminState = adminStateString(ps.GetAdminState())
		switch ps.GetAdminState() {
		case gobgpapi.PeerState_ADMIN_STATE_DOWN, gobgpapi.PeerState_ADMIN_STATE_PFX_CT:
			st.AdminDown = true
		case gobgpapi.PeerState_ADMIN_STATE_UP:
			st.AdminDown = false
		}
		st.RouterID = ps.GetRouterId()
		st.Flops = ps.GetFlops()
		if st.LocalASN == 0 {
			st.LocalASN = ps.GetLocalAsn()
		}
		if ps.GetAuthPassword() != "" && st.AuthMode == auth.AuthModeNone {
			st.AuthMode = auth.AuthModeMD5
			st.AuthConfigured = true
		}
		if st.BfdEnabled {
			st.BfdState = bfdStateFromAPI(st.Neighbor, ps.GetBfdState())
		}
	}
	if ts := p.GetTimers().GetState(); ts != nil {
		if u := ts.GetUptime(); u != nil && u.IsValid() && u.GetSeconds() > 0 {
			st.UptimeUnixSec = u.GetSeconds()
		}
		if d := ts.GetDowntime(); d != nil && d.IsValid() && d.GetSeconds() > 0 {
			st.DowntimeUnixSec = d.GetSeconds()
		}
	}
}

func populatePeerFamilyCounts(st *bgp.PeerStatus, afiSafis []*gobgpapi.AfiSafi) {
	for _, as := range afiSafis {
		apiFam := as.GetConfig().GetFamily()
		if apiFam == nil {
			apiFam = as.GetState().GetFamily()
		}
		if as.GetAddPaths().GetConfig().GetReceive() {
			st.AddPathsReceive = true
		}
		fam, ok := familyFromAPI(apiFam)
		if !ok {
			continue
		}
		st.Families = append(st.Families, fam)
		if asState := as.GetState(); asState != nil {
			st.FamilyCounts = append(st.FamilyCounts, bgp.PeerFamilyCount{
				Family:     fam,
				Received:   asState.GetReceived(),
				Accepted:   asState.GetAccepted(),
				Advertised: asState.GetAdvertised(),
			})
		}
	}
}

func familyFromAPI(f *gobgpapi.Family) (bgp.Family, bool) {
	if f == nil {
		return "", false
	}
	switch {
	case f.GetAfi() == gobgpapi.Family_AFI_IP && f.GetSafi() == gobgpapi.Family_SAFI_MPLS_VPN:
		return bgp.FamilyVPNv4, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP6 && f.GetSafi() == gobgpapi.Family_SAFI_MPLS_VPN:
		return bgp.FamilyVPNv6, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP && f.GetSafi() == gobgpapi.Family_SAFI_UNICAST:
		return bgp.FamilyIPv4Unicast, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP6 && f.GetSafi() == gobgpapi.Family_SAFI_UNICAST:
		return bgp.FamilyIPv6Unicast, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP6 && f.GetSafi() == gobgpapi.Family_SAFI_SR_POLICY:
		return bgp.FamilySRPolicyIPv6, true
	case f.GetAfi() == gobgpapi.Family_AFI_L2VPN && f.GetSafi() == gobgpapi.Family_SAFI_EVPN:
		return bgp.FamilyEVPN, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP && f.GetSafi() == gobgpapi.Family_SAFI_MUP:
		return bgp.FamilyMUPIPv4, true
	case f.GetAfi() == gobgpapi.Family_AFI_IP6 && f.GetSafi() == gobgpapi.Family_SAFI_MUP:
		return bgp.FamilyMUPIPv6, true
	case f.GetAfi() == gobgpapi.Family_AFI_LS && f.GetSafi() == gobgpapi.Family_SAFI_LS:
		return bgp.FamilyLS, true
	default:
		if spec, ok := bgp.LookupOpaqueFamilyCode(uint16(f.GetAfi()), uint8(f.GetSafi())); ok {
			return spec.Name, true
		}
		return "", false
	}
}

func adminStateString(a gobgpapi.PeerState_AdminState) string {
	return strings.ToLower(strings.TrimPrefix(a.String(), "ADMIN_STATE_"))
}

func (s *Session) setPeerDescription(neighbor, desc string) {
	key := canonicalPeerAddr(neighbor)
	s.descMu.Lock()
	s.descriptions[key] = desc
	s.descMu.Unlock()
}

func (s *Session) getPeerDescription(neighbor string) (string, bool) {
	key := canonicalPeerAddr(neighbor)
	s.descMu.RLock()
	desc, ok := s.descriptions[key]
	s.descMu.RUnlock()
	return desc, ok
}

func (s *Session) deletePeerDescription(neighbor string) {
	key := canonicalPeerAddr(neighbor)
	s.descMu.Lock()
	delete(s.descriptions, key)
	s.descMu.Unlock()
}

func (s *Session) setKeychainHashes(name string, hashes map[tcpAoKeyID][32]byte) {
	cp := make(map[tcpAoKeyID][32]byte, len(hashes))
	for k, v := range hashes {
		cp[k] = v
	}
	s.keyHashMu.Lock()
	s.keyHashes[name] = cp
	s.keyHashMu.Unlock()
}

func (s *Session) getKeychainHashes(name string) map[tcpAoKeyID][32]byte {
	s.keyHashMu.Lock()
	defer s.keyHashMu.Unlock()
	src := s.keyHashes[name]
	if len(src) == 0 {
		return nil
	}
	cp := make(map[tcpAoKeyID][32]byte, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

func (s *Session) deleteKeychainHashes(name string) {
	s.keyHashMu.Lock()
	delete(s.keyHashes, name)
	s.keyHashMu.Unlock()
}

func canonicalPeerAddr(raw string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
		return addr.Unmap().String()
	}
	return strings.TrimSpace(raw)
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
	case bgp.FamilyLS:
		return &gobgpapi.Family{Afi: gobgpapi.Family_AFI_LS, Safi: gobgpapi.Family_SAFI_LS}, nil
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

// sessionStateString normalizes the gobgp enum (e.g.
// "SESSION_STATE_ESTABLISHED") to the lowercase form Vinbero surfaces
// ("established").
func sessionStateString(s gobgpapi.PeerState_SessionState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "SESSION_STATE_"))
}
