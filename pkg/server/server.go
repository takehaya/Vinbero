package server

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/metrics"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// Server represents the Connect RPC server
type Server struct {
	cfg    *config.Config
	mapOps *bpf.MapOperations
	// cplaneMgr runs the control-plane (WebAssembly) plugins. Nil when
	// they are not enabled, in which case those RPCs report Unimplemented.
	cplaneMgr CplaneManager
	// plugins is the plugin service (pluginService, SetPluginServer).
	plugins      *PluginServer
	resMgr       *netresource.ResourceManager
	fdbWatcher   *netlinkwatch.FDBWatcher
	neighWatcher *netlinkwatch.NeighWatcher
	locatorMgr   *locator.Manager
	vrfBgpMgr    *vrfbgp.Manager
	advertiser   bgp.RouteAdvertiser
	srPolicyAdv  bgp.SRPolicyController
	evpnAdv      bgp.EVPNController
	mupAdv       bgp.MUPController
	srPolicyCtrl srPolicyController
	vrfExporter  VrfExporter      // runtime auto-advertise hook; nil when off
	evpnCoord    *EvpnCoordinator // EVPN RT2/RT3 BD lifecycle (device + binding axes); nil when off
	evpnES       EvpnEsHook       // EVPN RT4 auto-advertise ES hook; nil when off
	dfController dfController
	esReElectDF  func(esi [bpf.ESILen]byte) // applier DF re-election; nil when BGP is off
	mupSrc       MupBindingReconciler       // MUP binding-state reconcile hook; nil when BGP is off
	irbNeigh     IRBNeighborSyncer          // SVI permanent neighbor sync/clear hook; nil when BGP is off
	tracked      TrackedReconciler          // writes tracked routes after the source locator is registered; nil when BGP is off
	vpnReplay    func([]bgp.Family) error   // loc-rib replay (VPN import filter changed, EVPN after the source locator); nil when BGP is off
	logger       *zap.Logger
	mux          *http.ServeMux
	// esWrite and esDFWrite run es create / delete and es df-set /
	// df-clear through the applier (Applier.WriteOperatorES,
	// WriteOperatorDF); nil when BGP is off.
	esWrite   func(esi [bpf.ESILen]byte, write func() error) error
	esDFWrite func(esi [bpf.ESILen]byte, write func() error) error

	// lifecycleMu serializes listening and request admission with shutdown.
	lifecycleMu sync.Mutex
	server      *http.Server // nil until the server listens
	listener    net.Listener
	stopped     bool // no new listener or handler
	handlers    int
	drained     chan struct{} // closed by the last handler after shutdown starts

	// replayer runs vpnReplay and the retries; nil when BGP is off.
	// NewServer makes it, so a Shutdown that comes before or during Setup
	// stops it too.
	replayer *vpnReplayer
	// unicastReplayer retries the kernel routes of unicast prefixes, with a
	// budget and a cool-down of its own: a next hop can stay unreachable
	// for as long as a peer announces it.
	unicastReplayer *vpnReplayer

	// Prober status surface (nil when the prober is disabled) and its
	// config echo for the status RPC.
	proberSrc        ProberStatusSource
	proberIntervalMs uint32
	proberMultiplier uint32
	// devices attaches interfaces at runtime (DeviceService); nil makes
	// those RPCs report Unimplemented.
	devices DeviceAttacher
	// l2Circuits keeps the L2 headend circuits in the state file; nil keeps
	// them in the map only.
	l2Circuits *vinbero.L2Circuits
	// segments keeps the Ethernet Segments in esi_map and the state file;
	// nil writes the map only.
	segments *vinbero.EthernetSegments
	// locatorStore and vrfPolicyStore save the locators and the VRF policy
	// set over the API; nil saves nothing.
	locatorStore   LocatorStore
	vrfPolicyStore func(vrf.Policy) error
	onClaimedSID   func(netip.Addr)

	// Optional read-only observability sources exposed on /metrics.
	importsSrc    metrics.ImportSource
	bgpPeersSrc   metrics.BGPPeerSource
	l3ExportSrc   metrics.L3ExportSource
	evpnExportSrc metrics.EVPNExportSource

	bgpRouteSrv  *BgpRouteServer
	bgpPeerSrv   *BgpPeerServer
	bgpPolicySrv *BgpPolicyServer
	srPolicySrv  *SrPolicyServer
	mupSrv       *MupServer
	vrfSrv       *VrfServer // set by Setup
	peerMgr      bgp.PeerManager
	policyCtrl   bgp.PolicyController
}

// SetOnClaimedSID registers a callback invoked when LocatorCreate binds a
// pre-existing SID entry in sid_function_map. Call before Setup.
func (s *Server) SetOnClaimedSID(fn func(netip.Addr)) {
	s.onClaimedSID = fn
}

// SetRuntimeStores hands the server what saves the locators, the Ethernet
// Segments and the VRF policy made over the API. Call before Setup.
func (s *Server) SetRuntimeStores(locators LocatorStore, segments *vinbero.EthernetSegments, vrfPolicy func(vrf.Policy) error) {
	s.locatorStore = locators
	s.segments = segments
	s.vrfPolicyStore = vrfPolicy
}

// NewServer creates a new Server instance. locatorMgr and vrfBgpMgr are
// shared with the BGP route applier so RPC-created locators / VRF
// bindings and the BGP receive path see the same state; pass fresh
// managers when BGP is disabled. advertiser is nil when BGP is
// disabled, in which case BgpRouteService RPCs fail with
// FailedPrecondition.
// srPolicyApplier is *apply.Applier when the in-process BGP speaker is
// enabled, or nil otherwise. Taking the concrete type (not the interface)
// keeps a typed-nil from leaking into srPolicyCtrl, so the FailedPrecondition
// guard in SrPolicyServer works.
func NewServer(cfg *config.Config, mapOps *bpf.MapOperations, resMgr *netresource.ResourceManager, fdbWatcher *netlinkwatch.FDBWatcher, locatorMgr *locator.Manager, vrfBgpMgr *vrfbgp.Manager, advertiser bgp.RouteAdvertiser, srPolicyAdv bgp.SRPolicyController, evpnAdv bgp.EVPNController, mupAdv bgp.MUPController, srPolicyApplier *apply.Applier, vrfExporter VrfExporter, evpnCoord *EvpnCoordinator, evpnES EvpnEsHook, vpnReplay func([]bgp.Family) error, logger *zap.Logger) *Server {
	s := &Server{
		cfg:         cfg,
		mapOps:      mapOps,
		resMgr:      resMgr,
		fdbWatcher:  fdbWatcher,
		locatorMgr:  locatorMgr,
		vrfBgpMgr:   vrfBgpMgr,
		advertiser:  advertiser,
		srPolicyAdv: srPolicyAdv,
		evpnAdv:     evpnAdv,
		mupAdv:      mupAdv,
		vrfExporter: vrfExporter,
		evpnCoord:   evpnCoord,
		evpnES:      evpnES,
		vpnReplay:   vpnReplay,
		logger:      logger,
		mux:         http.NewServeMux(),
	}
	if srPolicyApplier != nil {
		s.srPolicyCtrl = srPolicyApplier
		s.dfController = srPolicyApplier
		s.esReElectDF = srPolicyApplier.ReelectDF
		s.esWrite = srPolicyApplier.WriteOperatorES
		s.esDFWrite = srPolicyApplier.WriteOperatorDF
		s.mupSrc = srPolicyApplier
		s.irbNeigh = srPolicyApplier
		s.tracked = srPolicyApplier
	}
	s.buildReplayers()
	s.initBGPRuntimeServers()
	return s
}

func (s *Server) initBGPRuntimeServers() {
	var nextHop string
	var maxPolicies, maxMupRoutes uint32
	if s.cfg != nil {
		nextHop = s.cfg.BGP.Global.NextHop
		maxPolicies = s.cfg.BGP.Global.SrPolicyMaxPolicies
		maxMupRoutes = s.cfg.BGP.Global.MupMaxRoutes
	}
	var peerStore BgpPeerStore
	var policyStore BgpPolicyStore
	if s.resMgr != nil {
		peerStore = s.resMgr
		policyStore = s.resMgr
	}
	s.bgpRouteSrv = NewBgpRouteServer(s.advertiser, s.srPolicyAdv, s.evpnAdv, s.mupAdv, s.vrfBgpMgr, s.locatorMgr)
	s.bgpPeerSrv = NewBgpPeerServer(s.peerMgr, peerStore, s.logger)
	s.bgpPolicySrv = NewBgpPolicyServer(s.policyCtrl, policyStore, s.logger)
	s.srPolicySrv = NewSrPolicyServer(s.srPolicyCtrl, s.srPolicyAdv, nextHop, maxPolicies)
	s.srPolicySrv.logger = s.logger
	s.mupSrv = NewMupServer(s.mupAdv, nextHop, maxMupRoutes, s.vrfBgpMgr, s.locatorMgr)
	if s.mapOps != nil && s.logger != nil {
		s.bgpRouteSrv.SetSidFunctionReader(s.mapOps, s.logger.Named("bgp_route"))
		s.mupSrv.SetSidFunctionReader(s.mapOps, s.logger.Named("mup"))
	}
	if s.resMgr != nil {
		s.bgpRouteSrv.SetStore(s.resMgr)
		s.srPolicySrv.SetStore(s.resMgr)
		s.mupSrv.SetStore(s.resMgr)
	}
	routeMu := &sync.Mutex{}
	s.bgpRouteSrv.SetOpMutex(routeMu)
	s.srPolicySrv.SetOpMutex(routeMu)
	s.mupSrv.SetOpMutex(routeMu)
	s.mupSrv.SetConflictCheck(s.bgpRouteSrv.HasMupRoute)
	s.bgpRouteSrv.SetMupConflictCheck(s.mupSrv.HasRoute)
	s.srPolicySrv.SetConflictCheck(s.bgpRouteSrv.HasSrPolicy)
	s.bgpRouteSrv.SetSrPolicyConflictCheck(s.srPolicySrv.HasAdvertisedPolicy)
}

// VrfManager returns the first-class VRF manager (ingress facet) so the daemon
// can load config VRFs into it and reconcile them at boot, before serving. It
// is owned by the vrfbgp manager so the BGP facet and the VRF object share one
// identity space.
func (s *Server) VrfManager() *vrf.Manager {
	return s.vrfBgpMgr.VRF()
}

// SetProber hands the server the prober's status surface. Call before
// Setup; a nil source keeps the ProberService reporting disabled.
func (s *Server) SetProber(source ProberStatusSource, intervalMs, multiplier uint32) {
	s.proberSrc = source
	s.proberIntervalMs = intervalMs
	s.proberMultiplier = multiplier
}

// SetNeighWatcher hands the server the IRB SVI neighbor watcher. Call before Setup.
func (s *Server) SetNeighWatcher(w *netlinkwatch.NeighWatcher) {
	s.neighWatcher = w
}

// SetDeviceAttacher hands the server the data-plane device attach surface.
// Call before Setup.
func (s *Server) SetDeviceAttacher(a DeviceAttacher) {
	s.devices = a
}

// SetL2Circuits hands the server the L2 headend circuit book the link
// watcher shares. Call before Setup.
func (s *Server) SetL2Circuits(c *vinbero.L2Circuits) {
	s.l2Circuits = c
}

// SetCplaneManager installs the control-plane plugin manager. Like
// SetProber, it is an optional dependency injected after construction and
// before Setup: a daemon without BGP has no event source to give a plugin,
// so the manager is only built where it can actually work.
func (s *Server) SetCplaneManager(m CplaneManager) {
	s.cplaneMgr = m
}

// SetImportMetricsSource connects the route applier before Setup.
func (s *Server) SetImportMetricsSource(src metrics.ImportSource) { s.importsSrc = src }

// SetBGPMetricsSources hands the server optional read-only BGP and exporter
// sources exposed on the Prometheus /metrics endpoint. Call before Setup.
func (s *Server) SetBGPMetricsSources(peers metrics.BGPPeerSource, l3 metrics.L3ExportSource, evpn metrics.EVPNExportSource) {
	s.bgpPeersSrc = peers
	s.l3ExportSrc = l3
	s.evpnExportSrc = evpn
}

// SetPeerManager wires the dynamic BGP peer manager for BgpPeerService.
// Call before Setup.
func (s *Server) SetPeerManager(mgr bgp.PeerManager) {
	s.peerMgr = mgr
	var peerStore BgpPeerStore
	if s.resMgr != nil {
		peerStore = s.resMgr
	}
	s.bgpPeerSrv = NewBgpPeerServer(mgr, peerStore, s.logger)
}

func (s *Server) BgpPeerServer() *BgpPeerServer {
	return s.bgpPeerSrv
}

// SetPolicyController wires the BGP route policy controller for BgpPolicyService.
// Call before Setup.
func (s *Server) SetPolicyController(ctrl bgp.PolicyController) {
	s.policyCtrl = ctrl
	var policyStore BgpPolicyStore
	if s.resMgr != nil {
		policyStore = s.resMgr
	}
	s.bgpPolicySrv = NewBgpPolicyServer(ctrl, policyStore, s.logger)
}

func (s *Server) BgpPolicyServer() *BgpPolicyServer {
	return s.bgpPolicySrv
}

// pluginService returns the plugin server: the one the start built and set
// (SetPluginServer), or one built now from the config.
func (s *Server) pluginService() *PluginServer {
	if s.plugins == nil {
		s.plugins = NewPluginServerFromConfig(s.cfg, s.mapOps, s.logger)
	}
	return s.plugins
}

// RestoreBGPRuntimeState re-installs saved local SR Policies, local MUP
// routes, and operator BGP advertisements from the resource manager before BGP
// neighbors connect. A no-op when no resource manager is wired.
func (s *Server) RestoreBGPRuntimeState(ctx context.Context) error {
	if s.resMgr == nil {
		return nil
	}
	return errors.Join(
		s.srPolicySrv.Restore(ctx, s.resMgr.RuntimeSrPolicies()),
		s.mupSrv.Restore(ctx, s.resMgr.RuntimeMupRoutes()),
		s.bgpRouteSrv.Restore(ctx, s.resMgr.RuntimeBgpRoutes()),
		settleRestoredMupOwners(s.mupSrv, s.bgpRouteSrv),
	)
}

// PluginMaps supplies the map registry shared with XDP registration.
func (s *Server) PluginMaps() *PluginServer { return s.pluginService() }

// SetPluginServer makes the server serve p, which the start built early to
// load the recorded XDP plugins before the devices are attached. Call it
// before the server is set up.
func (s *Server) SetPluginServer(p *PluginServer) {
	s.plugins = p
}

// NewPluginServerFromConfig builds the plugin server with the constants and
// the RO-write enforcement mode the config sets.
//
// roEnforce gates the asm-level RO-write check. An invalid config string
// falls back to warn-only so a typo in vinbero.yaml can't accidentally lock
// out previously-working plugins; the parse failure is surfaced via the
// audit log instead.
func NewPluginServerFromConfig(cfg *config.Config, mapOps *bpf.MapOperations, logger *zap.Logger) *PluginServer {
	roEnforce, err := bpf.ParseROEnforceMode(cfg.Setting.Validate.RoEnforce)
	if err != nil {
		logger.Warn("invalid settings.validate.ro_enforce; defaulting to warn",
			zap.String("value", cfg.Setting.Validate.RoEnforce),
			zap.Error(err),
		)
		roEnforce = bpf.ROEnforceWarn
	}
	logger.Info("plugin RO-write enforcement",
		zap.String("mode", roEnforce.String()),
	)
	return NewPluginServer(mapOps, cfg.BpfConstants(), roEnforce, logger)
}

// requestMaxBytes bounds one request message, both before and after decompression.
// connect reads a message into memory before it calls the handler, so without
// a limit a small compressed request could exhaust the daemon's memory. It
// leaves room for a batch of tens of thousands of entries.
const requestMaxBytes = 16 << 20

// pluginRequestMaxBytes is the limit for PluginService, whose requests carry a
// BPF object, or a WASM module with its configuration: 64 MiB, or twice what
// the daemon admits for the latter two (max_module_bytes and
// max_buffer_bytes, set or default) when that is more. A JSON request carries
// them in base64, a third larger.
func pluginRequestMaxBytes(cfg *config.Config) int {
	limits, defaults := cfg.Setting.CplanePlugins.Limits, wasm.DefaultLimits()
	module := cmp.Or(max(limits.MaxModuleBytes, 0), defaults.MaxModuleBytes)
	blob := cmp.Or(max(limits.MaxBufferBytes, 0), defaults.MaxBufferBytes)
	if module > math.MaxInt/2-blob {
		return math.MaxInt
	}
	return max(64<<20, 2*(module+blob))
}

// Setup registers all service handlers
func (s *Server) Setup() {
	// Plugin service is constructed first so SidFunctionServer can resolve
	// per-slot aux BTF types when callers use plugin_aux_json. The actual
	// handler registration happens further down with the other services.
	// The start may have built it already, to load the recorded plugins
	// (SetPluginServer).
	pluginServer := s.pluginService()
	// Installed before the handler is mounted so the RPCs never see a
	// half-built server.
	pluginServer.SetCplaneManager(s.cplaneMgr)

	// Every handler takes a limit; PluginService has its own below.
	limit := connect.WithReadMaxBytes(requestMaxBytes)

	// VrfBgp service (VRF <-> BGP route-target bindings).
	// One mutation mutex shared by VrfBgpService and VrfService: their
	// facet<->binding cross-checks are check-then-act across two managers.
	vrfMu := s.vrfBgpMgr.VRF().MutationLock()
	evpnReplay := s.evpnReplayRequest()
	vrfBgpServer := NewVrfBgpServer(s.vrfBgpMgr, s.vrfExporter, s.evpnCoord, s.mupSrc, vrfMu)
	// One replayer, and so one retry, serves every trigger: binding changes,
	// the source locator registration, and tracked writes the applier saw
	// fail outside a pass of its own. Only the kernel routes have another.
	s.wireRetries()
	var requestReplay func([]bgp.Family)
	if s.replayer != nil {
		requestReplay = s.replayer.request
		// An EVPN route whose bridge domain had no free peer index left in
		// the range it needs is not retried on its own: freeing an index of
		// that range replays the EVPN routes, which installs it.
		if s.mapOps != nil {
			s.mapOps.SetBdPeerFreedHook(bdPeerFreedReplay(requestReplay))
		}
		// The manager reports every binding mutation that changed what the
		// import-RT filter accepts, whichever path made it.
		s.vrfBgpMgr.SetImportFilterHook(vpnImportFilterHook(requestReplay, s.logger, s.vrfBgpMgr))
	}
	vrfBgpServer.SetCplaneManager(s.cplaneMgr)
	vrfBgpServer.SetMupRouteTargetFollowers(s.mupSrv, s.bgpRouteSrv)
	vrfBgpPath, vrfBgpHandler := vinberov1connect.NewVrfBgpServiceHandler(vrfBgpServer, limit)
	s.mux.Handle(vrfBgpPath, vrfBgpHandler)
	s.logger.Info("Registered VrfBgpService", zap.String("path", vrfBgpPath))

	bgpRoutePath, bgpRouteHandler := vinberov1connect.NewBgpRouteServiceHandler(s.bgpRouteSrv, limit)
	s.mux.Handle(bgpRoutePath, bgpRouteHandler)
	s.logger.Info("Registered BgpRouteService", zap.String("path", bgpRoutePath))

	bgpPeerPath, bgpPeerHandler := vinberov1connect.NewBgpPeerServiceHandler(s.bgpPeerSrv, limit)
	s.mux.Handle(bgpPeerPath, bgpPeerHandler)
	s.logger.Info("Registered BgpPeerService", zap.String("path", bgpPeerPath))

	bgpPolicyPath, bgpPolicyHandler := vinberov1connect.NewBgpPolicyServiceHandler(s.bgpPolicySrv, limit)
	s.mux.Handle(bgpPolicyPath, bgpPolicyHandler)
	s.logger.Info("Registered BgpPolicyService", zap.String("path", bgpPolicyPath))

	srPolicyPath, srPolicyHandler := vinberov1connect.NewSrPolicyServiceHandler(s.srPolicySrv, limit)
	s.mux.Handle(srPolicyPath, srPolicyHandler)
	s.logger.Info("Registered SrPolicyService", zap.String("path", srPolicyPath))

	mupServer := s.mupSrv
	proberServer := NewProberServer(s.proberSrc, s.proberIntervalMs, s.proberMultiplier)
	proberPath, proberHandler := vinberov1connect.NewProberServiceHandler(proberServer, limit)
	s.mux.Handle(proberPath, proberHandler)
	s.logger.Info("Registered ProberService", zap.String("path", proberPath))

	mupPath, mupHandler := vinberov1connect.NewMupServiceHandler(mupServer, limit)
	s.mux.Handle(mupPath, mupHandler)
	s.logger.Info("Registered MupService", zap.String("path", mupPath))

	// Locator service (SRv6 locator manager). Registered before
	// SidFunctionService so the latter can receive the manager and
	// honor locator_ref in SidFunctionCreate.
	// SidFunction service. Built first so the locator handler can hand it
	// newly added locators to reconcile uA claims against.
	sidFunctionServer := NewSidFunctionServer(s.mapOps, pluginServer, s.locatorMgr, s.logger.Named("sid_function"))
	if s.locatorStore != nil {
		sidFunctionServer.SetLocatorStore(s.locatorStore)
	}
	if s.onClaimedSID != nil {
		sidFunctionServer.SetOnClaimedSID(s.onClaimedSID)
	}
	sidFunctionServer.vrfMu = vrfMu
	sidFunctionServer.SetSidFunctionFollowers(s)
	if s.vrfBgpMgr != nil {
		vrfMgr := s.vrfBgpMgr.VRF()
		// Under the VRF servers' lock, so the check sees no AC or policy
		// change that a failed reconcile then rolls back.
		sidFunctionServer.SetVRFPortCheck(vrfPortCheck(vrfMgr, vrfMu, vrf.SnapshotLinks, s.logger))
	}

	addLocator, delLocator := s.sourceLocatorHooks(sidFunctionServer.AddLocatorAndClaim, sidFunctionServer.DeleteLocatorGuarded, requestReplay)
	locatorServer := NewLocatorServer(s.locatorMgr, addLocator, delLocator)
	if s.cplaneMgr != nil {
		if guard, ok := s.cplaneMgr.(interface {
			WithLocator(netip.Prefix, func() error) error
			WithLocatorRemoval(func() error) error
		}); ok {
			locatorServer.withRemoval = guard.WithLocatorRemoval
			locatorServer.add = func(l *locator.Locator) error {
				return guard.WithLocator(l.Prefix, func() error { return addLocator(l) })
			}
		}
		locatorServer.changed = func(name string) { s.cplaneMgr.ReconcileLocator(context.Background(), name) }
	}
	path, handler := vinberov1connect.NewLocatorServiceHandler(locatorServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered LocatorService", zap.String("path", path))

	path, handler = vinberov1connect.NewSidFunctionServiceHandler(sidFunctionServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered SidFunctionService", zap.String("path", path))

	// Headendv4 service
	headendv4Server := NewHeadendv4Server(s.mapOps, s.vrfBgpMgr.VRF())
	path, handler = vinberov1connect.NewHeadendv4ServiceHandler(headendv4Server, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered Headendv4Service", zap.String("path", path))

	// Headendv6 service
	headendv6Server := NewHeadendv6Server(s.mapOps, s.vrfBgpMgr.VRF())
	path, handler = vinberov1connect.NewHeadendv6ServiceHandler(headendv6Server, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered Headendv6Service", zap.String("path", path))

	// HeadendGroup service (read-only view of the ECMP path groups)
	headendGroupServer := NewHeadendGroupServer(s.mapOps, s.vrfBgpMgr.VRF().NameOf)
	path, handler = vinberov1connect.NewHeadendGroupServiceHandler(headendGroupServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered HeadendGroupService", zap.String("path", path))

	// HeadendL2 service
	headendL2Server := NewHeadendL2Server(s.mapOps)
	headendL2Server.logger = s.logger.Named("headend_l2")
	if s.l2Circuits != nil {
		headendL2Server.SetCircuits(s.l2Circuits)
	}
	headendL2Server.SetClosedVRFCheck(func(ifindex uint32) (string, bool, error) {
		links, err := vrf.SnapshotLinks()
		if err != nil {
			return "", false, err
		}
		name, closed := s.vrfBgpMgr.VRF().ClosedVRFOfPort(links, ifindex)
		return name, closed, nil
	}, vrfMu)
	path, handler = vinberov1connect.NewHeadendL2ServiceHandler(headendL2Server, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered HeadendL2Service", zap.String("path", path))

	// BdPeer service (for P2MP BUM flooding)
	bdPeerServer := NewBdPeerServer(s.mapOps)
	bdPeerServer.logger = s.logger
	path, handler = vinberov1connect.NewBdPeerServiceHandler(bdPeerServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered BdPeerService", zap.String("path", path))

	// Ethernet Segment service (RFC 7432 ESI master table)
	esServer := NewEthernetSegmentServer(s.mapOps, s.esReElectDF, s.evpnES, s.logger)
	if s.segments != nil {
		esServer.SetSegments(s.segments)
	}
	esServer.df = s.dfController
	// Serialize circuit validation and insertion with a switch to RFC mode.
	headendL2Server.dfMu = &esServer.opMu
	esServer.SetOperatorWrite(s.esWrite)
	esServer.SetOperatorDFWrite(s.esDFWrite)
	path, handler = vinberov1connect.NewEthernetSegmentServiceHandler(esServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered EthernetSegmentService", zap.String("path", path))

	// FDB service (list, create/delete static entries)
	fdbServer := NewFdbServer(s.mapOps)
	fdbServer.logger = s.logger
	path, handler = vinberov1connect.NewFdbServiceHandler(fdbServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered FdbService", zap.String("path", path))

	// VlanTable service (VLAN cross-connect for End.DX2V)
	vlanTableServer := NewVlanTableServer(s.mapOps)
	path, handler = vinberov1connect.NewVlanTableServiceHandler(vlanTableServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered VlanTableService", zap.String("path", path))

	// Vrf service (the single VRF surface: kernel device + bridge domain + AC
	// membership + default-deny policy). The device and bridge mechanics/
	// persistence come from the resource manager, the SID reference checks and
	// the ingress maps from mapOps, the binding lookups from the vrf-bgp
	// manager, and the bridge attach lifecycle drives the FDB watcher and (when
	// auto-advertise is on) the EVPN coordinator.
	// The grant lease is the cplane manager's: VrfDelete and a plugin's decap-
	// grant install take the same lock so a grant can never outlive its VRF.
	// Nil when control-plane plugins are disabled: no install can race the
	// delete then, and the grant-reference check (which runs regardless of the
	// lease) still refuses a delete while a grant in this run's map is live
	// (the grant map is not pinned).
	var grantLease *sync.Mutex
	if s.cplaneMgr != nil {
		grantLease = s.cplaneMgr.EndtVRFGrantLease()
	}
	s.vrfBgpMgr.VRF().SetLogger(s.logger)
	vrfServer := NewVrfServer(s.vrfBgpMgr.VRF(), s.mapOps, s.resMgr, s.mapOps, s.vrfBgpMgr, s.resMgr, s.fdbWatcher, s.evpnCoord, evpnReplay, vrfMu, grantLease)
	vrfServer.SetIRBOps(s.resMgr)
	if s.resMgr != nil {
		vrfServer.SetDroppedMembers(s.resMgr.DroppedMembers)
		s.resMgr.SetACLookup(s.vrfBgpMgr.VRF().TenantsOf)
	}
	if s.vrfExporter != nil {
		vrfServer.SetExporter(s.vrfExporter)
	}
	if s.replayer != nil {
		vrfServer.SetReplayRequest(s.replayer.request)
	}
	if s.neighWatcher != nil {
		vrfServer.SetNeighWatcher(s.neighWatcher)
	}
	if s.irbNeigh != nil {
		vrfServer.SetIRBNeighborSyncer(s.irbNeigh)
	}
	vrfServer.SetLogger(s.logger)
	vrfServer.SetL2CircuitPorts(s.mapOps.HeadendL2Ports)
	if s.l2Circuits != nil {
		vrfServer.SetBridgeMemberCheck(s.l2Circuits.CheckBridgeMembers)
	}
	if checker, ok := s.devices.(interface{ AttachedIfindex(string) (uint32, bool) }); ok {
		vrfServer.SetDeviceAttached(checker.AttachedIfindex)
	}
	vrfBgpServer.SetVrfRefCheck(vrfServer.checkHeadendRefs)
	if s.vrfPolicyStore != nil {
		vrfServer.SetPolicyStore(s.vrfPolicyStore)
	}
	s.vrfSrv = vrfServer
	path, handler = vinberov1connect.NewVrfServiceHandler(vrfServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered VrfService", zap.String("path", path))

	// Device service (attach interfaces to the data plane at runtime)
	path, handler = vinberov1connect.NewDeviceServiceHandler(NewDeviceServer(s.devices), limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered DeviceService", zap.String("path", path))

	// Plugin service (dynamic BPF plugin registration). pluginServer was
	// created at the top of Setup() so SidFunctionServer could hold a
	// reference for plugin_aux_json encoding.
	path, handler = vinberov1connect.NewPluginServiceHandler(pluginServer, connect.WithReadMaxBytes(pluginRequestMaxBytes(s.cfg)))
	s.mux.Handle(path, handler)
	s.logger.Info("Registered PluginService", zap.String("path", path))

	// Stats service (read-only, for observability). Depends on pluginServer
	// for resolving per-slot stat labels to plugin program names.
	statsServer := NewStatsServer(s.mapOps, pluginServer)
	path, handler = vinberov1connect.NewStatsServiceHandler(statsServer, limit)
	s.mux.Handle(path, handler)
	s.logger.Info("Registered StatsService", zap.String("path", path))

	// Health check endpoint
	s.mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	metricsHandler, _ := metrics.NewHandler(s.metricsSources(pluginServer))
	s.mux.Handle("/metrics", metricsHandler)
	s.logger.Info("Registered Prometheus metrics endpoint", zap.String("path", "/metrics"))
}

func (s *Server) metricsSources(pluginServer *PluginServer) metrics.Sources {
	src := metrics.Sources{
		StatsEnabled: s.cfg != nil && s.cfg.Setting.EnableStats,
		Imports:      s.importsSrc,
		BGPPeers:     s.bgpPeersSrc,
		L3Export:     s.l3ExportSrc,
		EVPNExport:   s.evpnExportSrc,
		Prober:       s.proberSrc,
		Cplane:       s.cplaneMgr,
	}
	if pluginServer != nil {
		src.Plugins = pluginServer
	}
	if s.mapOps != nil {
		src.Dataplane = s.mapOps
	}
	return src
}

// Start listens and serves until Shutdown, after a Setup by the caller. Like http.Server.ListenAndServe it
// always returns an error, http.ErrServerClosed after Shutdown. After any other
// error Shutdown still has to end the retries Setup wired.
func (s *Server) Start() error {
	srv, ln, err := s.listen()
	if err != nil {
		return err
	}
	return srv.Serve(ln)
}

// listen opens the listener, unless Shutdown came first
// (http.ErrServerClosed) or the server was started before.
func (s *Server) listen() (*http.Server, net.Listener, error) {
	srv, ln, err := s.openListener()
	if err != nil {
		return nil, nil, err
	}
	s.logger.Info("Connect RPC server is listening", zap.Stringer("address", ln.Addr()))
	return srv, ln, nil
}

func (s *Server) openListener() (*http.Server, net.Listener, error) {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.stopped {
		return nil, nil, http.ErrServerClosed
	}
	if s.server != nil {
		return nil, nil, errors.New("the RPC server was already started")
	}
	addr := s.cfg.InternalConfig.Server.BindAddress
	if addr == "" {
		addr = ":http" // as http.Server does; net.Listen would pick a port
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	s.server, s.listener = newHTTPServer(addr, http.HandlerFunc(s.serveRequest)), &onceCloseListener{Listener: ln}
	return s.server, s.listener, nil
}

// A request can reach the handler after shutdown closed its connection.
// Admit it under the same lock that stops admission before the wait.
func (s *Server) serveRequest(w http.ResponseWriter, r *http.Request) {
	s.lifecycleMu.Lock()
	if s.stopped {
		s.lifecycleMu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.handlers++
	s.lifecycleMu.Unlock()
	defer func() {
		s.lifecycleMu.Lock()
		s.handlers--
		if s.handlers == 0 && s.drained != nil {
			close(s.drained)
		}
		s.lifecycleMu.Unlock()
	}()
	if r.URL.Path == vinberov1connect.PluginServiceCplanePluginPublicationsProcedure {
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Minute)); err != nil {
			http.Error(w, "cannot set publication write deadline", http.StatusInternalServerError)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

// onceCloseListener makes every Close wait until the socket is closed. A
// second Close of a net.Listener returns at once, also while the first is
// still closing it.
type onceCloseListener struct {
	net.Listener
	once sync.Once
	err  error
}

func (l *onceCloseListener) Close() error {
	l.once.Do(func() { l.err = l.Listener.Close() })
	return l.err
}

// A client that stops sending does not hold its connection for ever. These
// bound neither how long a handler runs nor how long a client takes to read
// the answer.
const (
	readHeaderTimeout = 10 * time.Second
	// readTimeout covers the body too: 64 MiB, the default limit of
	// PluginService, in 5 minutes needs 1.8 Mbit/s.
	readTimeout = 5 * time.Minute
	// idleTimeout also ends an HTTP/2 connection whose request headers never
	// complete, once no other request runs on it. Go's default HTTP client
	// drops an idle connection after 90 seconds; waiting longer keeps it from
	// reusing one being closed here.
	idleTimeout = 2 * time.Minute
)

// newHTTPServer serves HTTP/1.1 and HTTP/2 without TLS. gRPC clients use
// HTTP/2 with prior knowledge; Connect clients may use either.
func newHTTPServer(addr string, h http.Handler) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Addr: addr, Handler: h, Protocols: protocols,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
	}
	srv.ConnState = closeSilentConns(srv, time.AfterFunc)
	return srv
}

// closeSilentConns returns a ConnState hook for srv that closes a connection
// still new after srv.ReadHeaderTimeout. Older Go versions (1.25 among them) wait without a deadline
// for the first bytes, which tell HTTP/2 from HTTP/1.1. A read deadline set
// here would not do: they go on with the connection after it, its context
// canceled.
func closeSilentConns(srv *http.Server, afterFunc func(time.Duration, func()) *time.Timer) func(net.Conn, http.ConnState) {
	var silent sync.Map // net.Conn to the *time.Timer that closes it
	return func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			timer := afterFunc(math.MaxInt64, func() {
				// Not once the connection left the new state: a timer
				// that fired as it did is too late to stop.
				if _, ok := silent.LoadAndDelete(c); ok {
					_ = c.Close()
				}
			})
			// Stored before it is set, so that it finds itself.
			silent.Store(c, timer)
			timer.Reset(srv.ReadHeaderTimeout)
			return
		}
		// Headers read, an HTTP/2 preface read, or closed.
		if timer, ok := silent.LoadAndDelete(c); ok {
			timer.(*time.Timer).Stop()
		}
	}
}

// Shutdown gracefully shuts down the server, and ends the retries of failed
// writes. Once it returns, also with an error, the server does not listen, and
// a start that has not reached its listen yet fails with http.ErrServerClosed.
// It waits for active replays even past the HTTP deadline set by ctx.
// After closing connections it gives handlers up to 5 more seconds to
// finish writing routes or maps, then warns and returns even if some
// handlers are still running.
func (s *Server) Shutdown(ctx context.Context) error {
	s.lifecycleMu.Lock()
	s.stopped = true
	if s.handlers > 0 && s.drained == nil {
		s.drained = make(chan struct{})
	}
	drained := s.drained
	srv, ln := s.server, s.listener
	s.lifecycleMu.Unlock()
	for _, r := range []*vpnReplayer{s.replayer, s.unicastReplayer} {
		if r != nil {
			r.stop()
		}
	}
	if srv == nil {
		return nil
	}
	s.logger.Info("Shutting down Connect RPC server")
	err := srv.Shutdown(ctx)
	// srv closes only a listener that Serve has taken over. Serve refuses
	// one it gets from now on, but until then it would stay open.
	_ = ln.Close()
	if err != nil {
		_ = srv.Close()
	}
	if drained != nil {
		const handlerGracePeriod = 5 * time.Second
		select {
		case <-drained:
		case <-time.After(handlerGracePeriod):
			s.lifecycleMu.Lock()
			running := s.handlers
			s.lifecycleMu.Unlock()
			if running > 0 {
				s.logger.Warn("continuing shutdown with handlers still running", zap.Int("handlers", running))
			}
		}
	}
	return err
}

// ListenAndServe listens, sets the server up and serves until Shutdown. Its
// error is that of Start.
func (s *Server) ListenAndServe() error {
	srv, ln, err := s.listen()
	if err != nil {
		return err
	}
	s.Setup()
	return srv.Serve(ln)
}

// Mux returns the underlying http.ServeMux for custom handler registration
func (s *Server) Mux() *http.ServeMux {
	return s.mux
}

// StartAsync listens, sets the server up, and serves in the background. It
// listens first, so when it returns an error (the address cannot be listened
// on, or http.ErrServerClosed after Shutdown) Setup has wired nothing that
// would have to be undone. Connections that arrive during Setup wait for it. A
// server that stops serving later for any reason but Shutdown logs the error.
func (s *Server) StartAsync() error {
	srv, ln, err := s.listen()
	if err != nil {
		return err
	}
	s.Setup()
	go func() {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("Connect RPC server stopped serving; it accepts no new connection until the daemon restarts", zap.Error(err))
		}
	}()
	return nil
}

// vrfPortCheck returns the check a SID add runs: one read of the links,
// under the VRF servers' lock, for the VRF member ports local SIDs take
// packets from. It also warns about a VRF whose device is not found by
// name but sits renamed at its recorded ifindex (DevicesNotFoundByName).
func vrfPortCheck(mgr *vrf.Manager, mu sync.Locker, read func() (vrf.Links, error), lg *zap.Logger) func() ([]vrf.SIDPort, error) {
	return func() ([]vrf.SIDPort, error) {
		mu.Lock()
		defer mu.Unlock()
		links, err := read()
		if err != nil {
			return nil, err
		}
		mgr.WarnDevicesNotFoundByName(links, "", lg)
		return mgr.SIDPortsWithoutAC(links), nil
	}
}
