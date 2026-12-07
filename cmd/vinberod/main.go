package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/logger"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/prober"
	"github.com/takehaya/vinbero/pkg/server"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"github.com/urfave/cli/v2"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
	builtBy = "unknown"
)

func main() {
	app := newApp()
	if err := app.Run(os.Args); err != nil {
		log.Fatalf("%+v", err)
	}
}

func newApp() *cli.App {
	return &cli.App{
		Name:    "vinberod",
		Version: fmt.Sprintf("%s, %s, %s, %s", version, commit, date, builtBy),
		Usage:   "High Performance SRv6 Function Subset",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "config",
				Aliases: []string{"c"},
				Value:   "/etc/vinbero/vinbero.yaml",
				Usage:   "config file path",
			},
			&cli.BoolFlag{
				Name:  "bgp-enabled",
				Usage: "Enable BGP EVPN control plane",
			},
		},
		Action:                 run,
		EnableBashCompletion:   true,
		UseShortOptionHandling: true,
	}
}

type bgpComponents struct {
	session      *gobgp.Session
	advertiser   bgp.RouteAdvertiser
	srPolicyAdv  bgp.SRPolicyController
	evpnAdv      bgp.EVPNController
	mupAdv       bgp.MUPController
	applier      *apply.Applier
	exporter     *export.Exporter
	evpnExporter *export.EVPNExporter
	vrfExp       server.VrfExporter
	evpnCoord    *server.EvpnCoordinator
	evpnES       server.EvpnEsHook
}

func startDaemonWatchers(ctx context.Context, vin *vinbero.Vinbero, vrfBgpMgr *vrfbgp.Manager) error {
	if err := vin.WatchDevices(); err != nil {
		return fmt.Errorf("watch devices: %w", err)
	}
	if err := vin.StartFDBWatcher(ctx, func(w *netlinkwatch.FDBWatcher) error {
		return watchBridgeFacets(vrfBgpMgr.VRF(), w)
	}); err != nil {
		return fmt.Errorf("start FDB watcher: %w", err)
	}
	if err := vin.StartBumRouteWatch(ctx); err != nil {
		return fmt.Errorf("start xdp BUM route watch: %w", err)
	}
	if err := vin.StartEncapNeighKeeper(ctx); err != nil {
		return fmt.Errorf("start the encapsulation next-hop keeper: %w", err)
	}
	if err := vin.StartFibLookupMode(ctx); err != nil {
		return fmt.Errorf("start the global FIB lookup mode: %w", err)
	}
	return nil
}

func openCplaneStore(cfg *config.Config, locatorMgr *locator.Manager, bgpEnabled bool, lg *zap.Logger) (*cplane.Store, error) {
	if !cfg.Setting.CplanePlugins.Enabled {
		return nil, nil
	}
	store, err := cplane.NewStore(cfg.Setting.CplanePlugins.Path)
	if err != nil {
		return nil, fmt.Errorf("open control-plane plugin store: %w", err)
	}
	if err := cplane.ReserveStoredLocalSIDs(store, locatorMgr); err != nil {
		return nil, fmt.Errorf("reserve stored local SIDs: %w", err)
	}
	if !bgpEnabled {
		lg.Info("control-plane SID reservations retained; BGP is disabled so plugins are not restored")
	}
	return store, nil
}

func initBGPControlPlane(
	cfg *config.Config,
	bgpEnabled bool,
	vin *vinbero.Vinbero,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	headendReconciler *headend.Reconciler,
	restoredLocators []locator.Locator,
	configLocators []string,
	lg *zap.Logger,
) (*bgpComponents, error) {
	bc := &bgpComponents{}
	if bgpEnabled {
		for _, lc := range cfg.BGP.Locators {
			loc, err := configToLocator(lc)
			if err != nil {
				return nil, fmt.Errorf("bgp.locators %q: %w", lc.Name, err)
			}
			if err := locatorMgr.Add(loc); err != nil {
				return nil, fmt.Errorf("bgp.locators %q: %w", lc.Name, err)
			}
		}
	}
	if err := restoreLocators(locatorMgr, restoredLocators, configLocators, vin.GetResourceManager(), lg); err != nil {
		return nil, fmt.Errorf("locators: %w", err)
	}
	if !bgpEnabled {
		return bc, nil
	}
	for _, b := range cfg.BGP.VrfBindings {
		binding, err := configToBinding(b)
		if err != nil {
			return nil, fmt.Errorf("bgp.vrf_bindings %q: %w", b.VRFName, err)
		}
		if err := vrfBgpMgr.Bind(binding); err != nil {
			return nil, fmt.Errorf("bgp.vrf_bindings %q: %w", b.VRFName, err)
		}
	}
	vrfBgpMgr.WarnBindingsWithoutAC(nil, lg)

	bc.session = gobgp.NewSession(lg)
	bc.advertiser = bc.session.AsProducer(gobgp.ProducerOperator)
	bc.srPolicyAdv = bc.session
	bc.evpnAdv = bc.session
	bc.mupAdv = bc.session
	bc.applier = apply.NewApplier(
		vin.GetMapOperations(),
		locatorMgr,
		vrfBgpMgr,
		fib.NewKernelInjector(),
		cfg.BGP.Global.SourceLocator,
		cfg.BGP.Global.LocalASN,
		lg,
		apply.WithHeadendWriter(headendReconciler),
	)
	bc.applier.SetMUPDefaultAllow(cfg.BGP.Global.MupDefaultAllow)
	bc.applier.ReconcileMUPUplinkInstances()

	if cfg.BGP.Global.AutoAdvertise {
		bc.exporter = export.New(
			bc.session.AsProducer(gobgp.ProducerExport),
			vin.GetMapOperations(),
			locatorMgr,
			vrfBgpMgr,
			export.NetlinkVRFResolver{},
			cfg.BGP.Global.NextHop,
			export.UnderlayConfig{
				Redistribute: cfg.BGP.Global.UnderlayRedistribute,
				MaxPrefixes:  cfg.BGP.Global.UnderlayMaxPrefixes,
			},
			lg,
		)
		bc.vrfExp = bc.exporter
	}
	if cfg.BGP.Global.EVPNAutoAdvertise {
		bc.evpnExporter = export.NewEVPNExporter(
			bc.session,
			vin.GetMapOperations(),
			locatorMgr,
			cfg.BGP.Global.NextHop,
			lg,
		)
		bc.evpnCoord = server.NewEvpnCoordinator(
			bc.evpnExporter,
			func(vrfName string) (vrf.Bridge, bool) {
				v, ok := vrfBgpMgr.VRF().Get(vrfName)
				if !ok || v.Bridge == nil {
					return vrf.Bridge{}, false
				}
				return *v.Bridge, true
			},
			vin.GetFDBWatcher().DumpBridge,
			lg,
		)
		bc.evpnES = bc.evpnExporter
	}
	return bc, nil
}

func startOptionalProber(cfg *config.Config, vin *vinbero.Vinbero, applier *apply.Applier, lg *zap.Logger) (*prober.Prober, uint32, uint32) {
	intervalMs := cfg.Prober.IntervalMs
	if intervalMs == 0 {
		intervalMs = 100
	}
	multiplier := cfg.Prober.Multiplier
	if multiplier == 0 {
		multiplier = 3
	}
	if !cfg.Prober.Enable {
		return nil, intervalMs, multiplier
	}
	if applier == nil {
		lg.Warn("prober.enable requires --bgp-enabled; prober stays off")
		return nil, intervalMs, multiplier
	}
	src, perr := proberSource(cfg, applier)
	if perr != nil {
		lg.Warn("prober disabled: cannot resolve probe source", zap.Error(perr))
		return nil, intervalMs, multiplier
	}
	p, perr := prober.New(vin.GetMapOperations(), src, prober.Config{
		Interval:   time.Duration(intervalMs) * time.Millisecond,
		Multiplier: int(multiplier),
	}, lg)
	if perr != nil {
		lg.Warn("prober disabled", zap.Error(perr))
		return nil, intervalMs, multiplier
	}
	applier.SetProber(p)
	p.Start()
	lg.Info("prober started",
		zap.Stringer("source", src),
		zap.Uint32("interval_ms", intervalMs),
		zap.Uint32("multiplier", multiplier))
	return p, intervalMs, multiplier
}

func buildDaemonCplaneManager(
	cfg *config.Config,
	vin *vinbero.Vinbero,
	bc *bgpComponents,
	routeDemux *demux.Demux,
	claimRegistry *demux.ClaimRegistry,
	headendReconciler *headend.Reconciler,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	cplaneStore *cplane.Store,
	lg *zap.Logger,
) (*cplane.Manager, error) {
	return cplane.NewManager(cplane.ManagerConfig{
		AllowNative:            cfg.Setting.CplanePlugins.NativeEnabled,
		Source:                 routeDemux,
		RetryForwardingCleanup: bc.applier.RetryMUPOwnedCleanup,
		ResolveInputTarget: func(ev bgp.RouteEvent) (string, uint16, bool) {
			if ev.EVPN != nil {
				return vrfBgpMgr.MatchImportForFamily(ev.EVPN.RTs, ev.Family)
			}
			if ev.MUP != nil {
				name, _, ok := vrfBgpMgr.MatchImportForFamily(ev.MUP.RTs, ev.Family)
				if ok {
					return name, 0, true
				}
				if cfg.BGP.Global.MupDefaultAllow || vrfBgpMgr.EmptyForFamily(ev.Family) {
					return "", 0, true
				}
			}
			return "", 0, false
		},
		ForwardingMaps: vin.GetMapOperations(),
		VRFs:           vrfBgpMgr.VRF(),
		ResolveMUPInstance: func(name string) (uint32, error) {
			if name == "" {
				return 0, nil
			}
			id, ok := vrfBgpMgr.VRF().IDForName(name)
			if !ok {
				return 0, fmt.Errorf("MUP VRF %q missing", name)
			}
			return id, nil
		},
		Claims:            claimRegistry,
		HeadendReconciler: headendReconciler,
		Advertiser:        bc.session,
		AdvertiserFor: func(producer string) cplane.Advertiser {
			return bc.session.AsProducer(producer)
		},
		Locators:      locatorMgr,
		SIDFunctions:  vin.GetMapOperations(),
		EndtVRFGrants: vin.GetMapOperations(),
		ResolveVRF: func(vrfName string) (uint32, error) {
			v, ok := vrfBgpMgr.VRF().Get(vrfName)
			if !ok || v.Device == nil || v.Device.Ifindex == 0 {
				return 0, fmt.Errorf("vrf %q has no L3 device ifindex", vrfName)
			}
			kernelIdx, err := vrf.ResolveByName(vrfName)
			if err != nil {
				return 0, fmt.Errorf("vrf %q: kernel device lookup: %w", vrfName, err)
			}
			if kernelIdx != v.Device.Ifindex {
				return 0, fmt.Errorf("vrf %q: kernel ifindex %d does not match managed ifindex %d",
					vrfName, kernelIdx, v.Device.Ifindex)
			}
			return v.Device.Ifindex, nil
		},
		EncapSource: bc.applier.EncapSourceAddr,
		Store:       cplaneStore,
		LocatorInfo: locatorMgr,
		VRFBindings: vrfBgpMgr,
		Quotas: cplane.Quotas{
			MaxHeadendEntries:   cfg.Setting.CplanePlugins.Quotas.MaxHeadendEntries,
			MaxAdvertisedRoutes: cfg.Setting.CplanePlugins.Quotas.MaxAdvertisedRoutes,
			MaxLocalSIDs:        cfg.Setting.CplanePlugins.Quotas.MaxLocalSIDs,
		},
		DefaultLimits: wasm.Limits{
			MaxModuleBytes: cfg.Setting.CplanePlugins.Limits.MaxModuleBytes,
			MaxMemoryPages: cfg.Setting.CplanePlugins.Limits.MaxMemoryPages,
			CallTimeout: time.Duration(cfg.Setting.CplanePlugins.Limits.CallTimeoutMs) *
				time.Millisecond,
			MaxBufferBytes: cfg.Setting.CplanePlugins.Limits.MaxBufferBytes,
		},
		Logger: lg.Named("cplane"),
	})
}

func run(cliCtx *cli.Context) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := loadConfig(cliCtx.String("config"))
	if err != nil {
		return err
	}

	lg, cleanup, err := logger.NewLogger(cfg.InternalConfig.Logger)
	if err != nil {
		return fmt.Errorf("initialize logger: %w", err)
	}
	defer func() {
		if err := cleanup(context.Background()); err != nil {
			lg.Warn("failed to cleanup logger", zap.Error(err))
		}
	}()

	vin, err := vinbero.NewVinbero(cfg, lg)
	if err != nil {
		return fmt.Errorf("initialize vinbero: %w", err)
	}
	defer func() { _ = vin.Close() }()

	if err := vin.InitResourceManager(); err != nil {
		return fmt.Errorf("init resource manager: %w", err)
	}
	vrfBgpMgr := vrfbgp.NewManager()
	vrfBgpMgr.VRF().SetLogger(lg)
	vrfBgpMgr.VRF().SetTablesClosed(vin.FibLookupTBID())
	vrfBgpMgr.VRF().SetTablesHeldOpen(vin.GetResourceManager().TablesHeldOpen)
	bindingVRFs := make([]string, 0, len(cfg.BGP.VrfBindings))
	for _, b := range cfg.BGP.VrfBindings {
		bindingVRFs = append(bindingVRFs, b.VRFName)
	}
	restoredBindings, err := savedBindings(vin.GetResourceManager())
	if err != nil {
		return fmt.Errorf("vrf bindings: %w (repair the state file, settings.state_path, and restart)", err)
	}
	restoredLocators, err := savedLocators(vin.GetResourceManager())
	if err != nil {
		return fmt.Errorf("locators: %w (repair the state file, settings.state_path, and restart)", err)
	}
	configLocators := make([]string, 0, len(cfg.BGP.Locators))
	for _, lc := range cfg.BGP.Locators {
		configLocators = append(configLocators, lc.Name)
	}
	bgpEnabled := cliCtx.Bool("bgp-enabled")
	if err := bringUpDaemonDataPlane(cfg, bgpEnabled, vin, vrfBgpMgr, bindingVRFs, lg); err != nil {
		return err
	}
	vin.GetResourceManager().FinishBoot()
	if err := restoreBindings(vrfBgpMgr, restoredBindings, bindingVRFs, bindingStateStore{res: vin.GetResourceManager()}, lg); err != nil {
		return fmt.Errorf("vrf bindings: %w", err)
	}
	warnVRFPorts(vrfBgpMgr.VRF(), vin.GetMapOperations(), lg)
	if err := startDaemonWatchers(ctx, vin, vrfBgpMgr); err != nil {
		return err
	}

	locatorMgr := locator.NewManager()
	cplaneStore, err := openCplaneStore(cfg, locatorMgr, bgpEnabled, lg)
	if err != nil {
		return err
	}
	headendReconciler, err := headend.NewReconciler(vin.GetMapOperations(), nil)
	if err != nil {
		return err
	}
	bc, err := initBGPControlPlane(cfg, bgpEnabled, vin, locatorMgr, vrfBgpMgr, headendReconciler, restoredLocators, configLocators, lg)
	if err != nil {
		return err
	}

	var routeDemux *demux.Demux
	evpnReplay, vpnReplay := makeBGPReplayHooks(bc, &routeDemux, lg)

	liveProber, proberIntervalMs, proberMultiplier := startOptionalProber(cfg, vin, bc.applier, lg)
	if liveProber != nil {
		defer liveProber.Stop()
	}

	srv := server.NewServer(cfg, vin.GetMapOperations(), vin.GetResourceManager(), vin.GetFDBWatcher(), locatorMgr, vrfBgpMgr, bc.advertiser, bc.srPolicyAdv, bc.evpnAdv, bc.mupAdv, bc.applier, bc.vrfExp, bc.evpnCoord, bc.evpnES, evpnReplay, vpnReplay, lg)
	srv.SetDeviceAttacher(vin)
	srv.SetL2Circuits(vin.L2Circuits())
	srv.SetRuntimeStores(locatorStateStore{res: vin.GetResourceManager(), configNames: configLocators},
		vin.EthernetSegments(), vrfPolicyStore(vin.GetResourceManager(), cfg.VRFs))
	if liveProber != nil {
		srv.SetProber(liveProber, proberIntervalMs, proberMultiplier)
	}

	if bc.session != nil {
		bgpCleanup, err := startBGPRuntime(ctx, cfg, vin, bc, srv, headendReconciler, locatorMgr, vrfBgpMgr, cplaneStore, &routeDemux, lg)
		if err != nil {
			return err
		}
		defer bgpCleanup()
	}

	if err := srv.StartAsync(); err != nil {
		return fmt.Errorf("start server: %w", err)
	}
	defer func() {
		if err := shutdown(srv, lg); err != nil {
			lg.Error("server shutdown error", zap.Error(err))
		}
	}()

	lg.Info("Vinbero started successfully")

	<-ctx.Done()
	lg.Info("Received shutdown signal, cleaning up...")
	return nil
}

func bringUpDaemonDataPlane(
	cfg *config.Config,
	bgpEnabled bool,
	vin *vinbero.Vinbero,
	vrfBgpMgr *vrfbgp.Manager,
	bindingVRFs []string,
	lg *zap.Logger,
) error {
	return bringUpDataPlane(func() error {
		if err := restoreVRFs(cfg.VRFs, bindingVRFs, bgpEnabled, vrfBgpMgr.VRF(), vin.GetMapOperations(), vin.GetMapOperations(), vin.GetResourceManager(), lg); err != nil {
			return err
		}
		if bgpEnabled {
			if err := purgeBGPHeadends(vin.GetMapOperations(), cfg.BGP.Global.LocalASN, lg); err != nil {
				return err
			}
			if err := purgeBGPEVPN(vin.GetMapOperations(), cfg.BGP.Global.LocalASN, lg); err != nil {
				return err
			}
		}
		return vin.GetMapOperations().CheckBdPeerLayout()
	}, func() error {
		if err := vin.AttachConfigDevices(); err != nil {
			return fmt.Errorf("attach devices: %w", err)
		}
		lg.Info("Vinbero XDP and TC programs attached to internal.devices")
		if err := vin.ReconcileDevices(); err != nil {
			return fmt.Errorf("reconcile devices: %w", err)
		}
		return nil
	})
}

func makeBGPReplayHooks(bc *bgpComponents, routeDemux **demux.Demux, lg *zap.Logger) (func(), func([]bgp.Family) error) {
	if bc.session == nil {
		return nil, nil
	}
	evpnReplay := func() {
		if err := (*routeDemux).ReplayBuiltin("applier", []bgp.Family{bgp.FamilyEVPN}); err != nil {
			lg.Warn("EVPN loc-rib replay", zap.Error(err))
		}
	}
	vpnReplay := func(families []bgp.Family) error {
		return bc.applier.ReplayAndReconcile(func(scope apply.ReplayScope) error {
			return (*routeDemux).ReplayBuiltinScoped("applier", families, scope)
		})
	}
	return evpnReplay, vpnReplay
}

func startBGPRuntime(
	ctx context.Context,
	cfg *config.Config,
	vin *vinbero.Vinbero,
	bc *bgpComponents,
	srv *server.Server,
	headendReconciler *headend.Reconciler,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	cplaneStore *cplane.Store,
	routeDemuxOut **demux.Demux,
	lg *zap.Logger,
) (func(), error) {
	var cleanups []func()
	runCleanups := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}
	cleanups = append(cleanups, func() {
		if err := bc.session.Stop(context.Background()); err != nil {
			lg.Warn("BGP session stop failed", zap.Error(err))
		}
	})
	if err := startBGPSession(ctx, bc.session, cfg.BGP); err != nil {
		runCleanups()
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	cleanups = append(cleanups, func() {
		if err := bc.applier.CleanupFIB(); err != nil {
			lg.Warn("BGP FIB cleanup failed", zap.Error(err))
		}
	})

	routeDemux := demux.New(bc.session, bc.session, lg)
	*routeDemuxOut = routeDemux
	claimRegistry := demux.NewClaimRegistry(gobgp.BuiltinEndpointBehaviors())
	routeDemux.SetClaimRegistry(claimRegistry)
	routeDemux.SetVPNImportResolver(bc.applier.ImportVRFs)
	if _, err := routeDemux.RegisterBuiltin("applier", nil, bc.applier.Apply); err != nil {
		runCleanups()
		return nil, fmt.Errorf("register BGP applier: %w", err)
	}
	if cplaneStore != nil {
		if err := cplane.ReserveStoredClaims(cplaneStore, claimRegistry, lg.Named("cplane")); err != nil {
			lg.Warn("reserving the behaviors of stored control-plane plugins", zap.Error(err))
		}
	}
	cplaneMgr, err := buildDaemonCplaneManager(cfg, vin, bc, routeDemux, claimRegistry, headendReconciler, locatorMgr, vrfBgpMgr, cplaneStore, lg)
	if err != nil {
		runCleanups()
		return nil, fmt.Errorf("build control-plane plugin manager: %w", err)
	}
	if err := routeDemux.Start(); err != nil {
		runCleanups()
		return nil, fmt.Errorf("subscribe BGP routes: %w", err)
	}
	cleanups = append(cleanups, routeDemux.Stop, func() { cplaneMgr.Close(context.Background()) })
	srv.SetCplaneManager(cplaneMgr)

	if err := cplaneMgr.Restore(ctx); err != nil {
		lg.Warn("restoring control-plane plugins", zap.Error(err))
	}
	expCleanups, err := startBGPExporters(ctx, vin, vrfBgpMgr, bc, lg)
	if err != nil {
		runCleanups()
		return nil, err
	}
	cleanups = append(cleanups, expCleanups...)
	return runCleanups, nil
}

func startBGPExporters(
	ctx context.Context,
	vin *vinbero.Vinbero,
	vrfBgpMgr *vrfbgp.Manager,
	bc *bgpComponents,
	lg *zap.Logger,
) ([]func(), error) {
	var cleanups []func()
	if bc.exporter != nil {
		if err := bc.exporter.Start(ctx); err != nil {
			return nil, fmt.Errorf("start auto-advertise: %w", err)
		}
		cleanups = append(cleanups, bc.exporter.Stop)
	}
	if bc.evpnExporter != nil {
		vin.GetFDBWatcher().SetMACSink(bc.evpnExporter)
		cleanups = append(cleanups, func() {
			vin.GetFDBWatcher().SetMACSink(nil)
			bc.evpnExporter.Close()
		})
		for _, b := range vrfBgpMgr.List() {
			if len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
				bc.evpnCoord.Enable(b)
			}
		}
	}
	var enableES func([bpf.ESILen]byte, string) error
	if bc.evpnExporter != nil {
		enableES = bc.evpnExporter.EnableES
	}
	resumeSegments(vin.GetResourceManager().EthernetSegments(), bc.applier.ReelectDF, enableES, lg)
	return cleanups, nil
}

// startBGPSession brings up the in-process BGP speaker and registers
// every neighbor from the config. Peer FSMs run asynchronously; this
// function returns once they are configured, not once they reach
// ESTABLISHED.
func startBGPSession(ctx context.Context, session bgp.Session, cfg config.BGPConfig) error {
	if err := session.Start(ctx, bgp.GlobalConfig{
		LocalASN:   cfg.Global.LocalASN,
		RouterID:   cfg.Global.RouterID,
		ListenPort: cfg.Global.ListenPort,
	}); err != nil {
		return err
	}
	for _, p := range cfg.Peers {
		families := make([]bgp.Family, 0, len(p.Families))
		for _, f := range p.Families {
			fam, err := bgp.ParseFamily(f)
			if err != nil {
				return fmt.Errorf("peer %s: %w", p.Neighbor, err)
			}
			families = append(families, fam)
		}
		if err := session.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:        p.Neighbor,
			PeerASN:         p.PeerASN,
			HoldTimeSec:     p.HoldTimeSec,
			KeepaliveSec:    p.KeepaliveSec,
			Families:        families,
			Passive:         p.Passive,
			ConnectRetrySec: p.ConnectRetrySec,
			AddPathsReceive: p.AddPathsReceive,
		}); err != nil {
			return err
		}
	}
	return nil
}

// bringUpDataPlane programs the ingress classification, then attaches the
// devices. A device attached first would classify its traffic against an empty
// ingress_vrf_map: a pod would count as global VRF, or be dropped under
// default-deny, until the map was written.
func bringUpDataPlane(classify, attach func() error) error {
	if err := classify(); err != nil {
		return err
	}
	return attach()
}

// restoreVRFs brings the VRF objects back, saves them, and programs
// ingress_vrf_map.
//
// Ids: the saved identities and runtime ACs come first, so nothing allocates
// an id a previous run gave out. A VRF without a saved id then allocates in
// the order the daemon has always used: the config's bgp.vrf_bindings (when
// BGP is enabled), the kernel devices and bridges the resource manager
// reconciled from the state file, then vrfs.entries (adopt-idempotent over
// the seed). A state file written before the ids were saved therefore gets
// the ids the previous run had. The VRFs of the bindings saved from the API
// come between the config's bindings and the devices; they have saved ids
// unless that save failed. A VRF the boot-time load created that the config
// no longer declares, and that holds nothing, is not restored
// (vrf.Manager.FinishRestore); a saved binding counts as holding its VRF.
//
// Policy: loadVRFs sets the config's, then the one set over the API comes
// back unless the config states it (restoreVRFPolicy), before the data plane
// is programmed.
//
// Saving: the state is written before ingress_vrf_map, so an id reaches the
// data plane only after it is on disk. A failed write is a warning, so a
// daemon without a writable state directory still starts.
//
// Pinned state keyed by a vrf_id: the allocator starts above every vrf_id
// the pinned maps still key state by, so a state file that was lost or never
// saved cannot hand such an id to a new VRF. Once the VRF objects are back,
// the headend entries and owner records of every vrf_id no VRF holds are
// removed, whoever owns them: a VRF the config dropped here, or one the
// state file forgot. Both run before the BGP applier or a plugin can write.
// pinned may be nil (no maps to read).
//
// Failures are fatal: a config-declared AC, device or bridge that cannot
// materialize is a misconfiguration the operator should see at startup, and a
// state file that contradicts itself is not guessed around.
func restoreVRFs(cfg config.VRFsConfig, bindingVRFs []string, bgpEnabled bool, mgr *vrf.Manager, prog vrf.Programmer, pinned vrfKeyedMaps, resMgr *netresource.ResourceManager, lg *zap.Logger) error {
	store := vrfStateStore{res: resMgr}
	if err := mgr.Restore(store.load()); err != nil {
		return fmt.Errorf("vrf: %w (repair the state file, settings.state_path, and restart)", err)
	}
	if pinned != nil {
		highest, err := pinned.HighestVRFIDInUse()
		if err != nil {
			return fmt.Errorf("vrf: read the vrf_ids the pinned maps hold: %w", err)
		}
		if err := mgr.ReserveIDsThrough(highest); err != nil {
			return fmt.Errorf("vrf: %w", err)
		}
	}
	declared := make([]string, 0, len(bindingVRFs)+len(cfg.Entries))
	for _, name := range bindingVRFs {
		declared = append(declared, name)
		// vrfbgp.Manager.Bind ensures the same name later and refuses an
		// empty one.
		if bgpEnabled && name != "" {
			if _, err := mgr.Ensure(name); err != nil {
				return fmt.Errorf("bgp.vrf_bindings %q: %w", name, err)
			}
		}
	}
	// The bindings saved from the API keep their VRFs, with the ids they
	// had, without making them config VRFs.
	held := savedBindingVRFs(resMgr)
	for _, name := range held {
		if _, err := mgr.Ensure(name); err != nil {
			return fmt.Errorf("runtime_vrf_bindings %q: %w", name, err)
		}
	}
	for _, v := range cfg.Entries {
		declared = append(declared, v.Name)
	}
	if err := seedVrfDevices(resMgr, mgr); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := seedVrfBridges(resMgr, mgr, cfg, lg); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := loadVRFs(cfg, mgr, resMgr, resMgr, lg); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := restoreVRFPolicy(cfg, mgr, resMgr, lg); err != nil {
		return err
	}
	before := map[uint32]string{}
	for _, v := range mgr.List() {
		before[v.ID] = v.Name
	}
	for _, name := range mgr.FinishRestore(declared, held) {
		lg.Info("VRF not restored: the config no longer declares it and it has no AC, device or bridge; its vrf_id stays retired",
			zap.String("vrf", name))
	}
	if pinned != nil {
		if err := purgeOrphanHeadends(mgr, pinned, before, lg); err != nil {
			return err
		}
	}
	mgr.SetStore(store)
	if err := mgr.Save(); err != nil {
		lg.Warn("VRF state not saved; vrf_ids and runtime ACs will not survive a restart until a save succeeds", zap.Error(err))
	}
	if err := mgr.Reconcile(vrf.ResolveByName, prog); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	lg.Info("VRF ingress classification programmed", zap.Int("vrfs", len(mgr.List())))
	return nil
}

// purgeBGPHeadends removes, before the data plane is attached, every headend
// entry the BGP applier of localASN wrote in an earlier run, in every VRF
// (apply.PurgeBuiltinHeadends). With pinned maps such an entry may sit in a
// VRF its route is no longer imported into -- the global VRF of a run that
// placed every route there, or a VRF whose binding changed while the
// daemon was down -- and would forward that VRF's packets to another
// tenant's PE until the route is received again. The routes are rebuilt as
// BGP delivers them. A failure is fatal for the same reason.
func purgeBGPHeadends(ops apply.HeadendPurgeOps, localASN uint32, lg *zap.Logger) error {
	n, err := apply.PurgeBuiltinHeadends(ops, localASN)
	if err != nil {
		return fmt.Errorf("remove the headend entries an earlier run's BGP applier wrote: %w", err)
	}
	if n > 0 {
		lg.Info("removed the headend entries an earlier run's BGP applier wrote; BGP installs them again as routes arrive",
			zap.Int("entries", n))
	}
	return nil
}

// purgeBGPEVPN removes, before the data plane is attached, the EVPN state
// the BGP applier of localASN wrote in an earlier run (apply.PurgeBuiltinEVPN):
// with pinned maps a remote MAC or peer written for a route the peer has
// since withdrawn, or under a binding that changed while the daemon was
// down, would forward until the route is received again. A failure is fatal.
func purgeBGPEVPN(ops apply.EVPNPurgeOps, localASN uint32, lg *zap.Logger) error {
	n, err := apply.PurgeBuiltinEVPN(ops, localASN, lg)
	if err != nil {
		return err
	}
	if n > 0 {
		lg.Info("removed the EVPN entries an earlier run's BGP applier wrote; BGP installs them again as routes arrive",
			zap.Int("entries", n))
	}
	return nil
}

// warnVRFPorts names, once XDP runs on the devices, what the VRF tables'
// unreachable default drops: member ports the data plane classifies to the
// global VRF (no AC in their VRF), and L2 headend circuits on a port of such
// a VRF (enslaved outside Vinbero, which refuses it itself). An existing
// configuration then does not black-hole silently.
func warnVRFPorts(mgr *vrf.Manager, mapOps *bpf.MapOperations, lg *zap.Logger) {
	if !mgr.TablesClosed() {
		return
	}
	links, err := vrf.SnapshotLinks()
	if err != nil {
		lg.Warn("cannot check the VRF ports", zap.Error(err))
		return
	}
	mgr.WarnMembersWithoutAC(links, "", lg)
	ports, err := mapOps.HeadendL2Ports()
	if err != nil {
		lg.Warn("cannot list the L2 headend circuits", zap.Error(err))
		return
	}
	mgr.WarnL2CircuitsOnClosedVRFs(links, ports, lg)
}

// vrfKeyedMaps is what the VRF restore reads and cleans in the pinned maps
// keyed by a vrf_id. *bpf.MapOperations satisfies it.
type vrfKeyedMaps interface {
	HighestVRFIDInUse() (uint32, error)
	PurgeHeadendVRFs(keep func(vrfID uint32) bool) (map[uint32]int, error)
}

// purgeOrphanHeadends removes the headend entries and owner records of
// every vrf_id no restored VRF holds, and logs one line per id. names are
// the VRFs before FinishRestore, to name the ones it dropped.
func purgeOrphanHeadends(mgr *vrf.Manager, pinned vrfKeyedMaps, names map[uint32]string, lg *zap.Logger) error {
	removed, err := pinned.PurgeHeadendVRFs(func(id uint32) bool {
		_, ok := mgr.NameOf(id)
		return ok
	})
	ids := make([]uint32, 0, len(removed))
	for id := range removed {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if name, ok := names[id]; ok {
			lg.Info("headend entries of a VRF that is not restored removed",
				zap.String("vrf", name), zap.Uint32("vrf_id", id), zap.Int("removed", removed[id]))
		} else {
			lg.Warn("headend entries of a vrf_id no VRF holds removed (the state file did not record it)",
				zap.Uint32("vrf_id", id), zap.Int("removed", removed[id]))
		}
	}
	if err != nil {
		return fmt.Errorf("vrf: remove the headend entries of VRFs that do not exist: %w", err)
	}
	return nil
}

// bridgeRegistrar is the FDB-watcher surface watchBridgeFacets needs.
type bridgeRegistrar interface {
	RegisterBridge(ifindex int, bdID uint16)
}

// watchBridgeFacets registers every bridge facet with the FDB watcher, for
// MAC learning and RT2. The watcher also registers the bridges of the state
// file when it starts; this covers every facet, the config's included, and
// refuses to run before restoreVRFs has created them, so a reorder of the
// boot sequence fails the start instead of leaving bridges unwatched.
// RegisterBridge is a pure map update, so registering a bridge twice is
// harmless.
func watchBridgeFacets(mgr *vrf.Manager, fdb bridgeRegistrar) error {
	if !mgr.RestoreDone() {
		return errors.New("vrf: the FDB watcher registration ran before the VRF objects were restored")
	}
	for _, v := range mgr.List() {
		if v.Bridge != nil {
			fdb.RegisterBridge(int(v.Bridge.Ifindex), v.Bridge.BdID)
		}
	}
	return nil
}

// loadVRFs applies the config's vrfs: at boot: it sets the global policy and
// creates (or adopts) each VRF's kernel device and bridge and registers its
// access circuits. restoreVRFs programs the data-plane maps afterwards, where
// a config-declared interface that does not resolve is fatal (surfaced at
// startup, not silently dropped).
func loadVRFEntry(v config.VRFConfig, mgr *vrf.Manager, dev vrf.DeviceOps, br vrf.BridgeOps, lg *zap.Logger) error {
	if v.TableID != 0 {
		if _, err := mgr.CreateDevice(v.Name, vrf.Device{
			TableID:              v.TableID,
			Members:              v.Members,
			EnableL3mdevRule:     v.EnableL3mdevRule,
			NoUnreachableDefault: v.NoUnreachableDefault,
		}, dev); err != nil {
			return err
		}
	} else if len(v.Members) > 0 || v.EnableL3mdevRule || v.NoUnreachableDefault {
		return fmt.Errorf("vrf %q: members / enable_l3mdev_rule / no_unreachable_default require table_id (they configure the kernel device)", v.Name)
	}
	if v.Bridge != nil {
		if v.Bridge.BdID == 0 || v.Bridge.BdID > math.MaxUint16 {
			return fmt.Errorf("vrf %q: bridge bd_id %d out of range (1..%d)", v.Name, v.Bridge.BdID, math.MaxUint16)
		}
		if _, err := mgr.AttachBridge(v.Name, vrf.Bridge{
			Name:    v.Bridge.Name,
			BdID:    uint16(v.Bridge.BdID),
			Members: v.Bridge.Members,
		}, br); err != nil {
			return err
		}
		if err := mgr.SetConfigBridgeMembers(v.Name, v.Bridge.Name, v.Bridge.Members); err != nil {
			return err
		}
	}
	for _, ac := range v.ACs {
		declared := vrf.AC{Interface: ac.Interface, VLAN: ac.VLAN}
		if owner, released := mgr.ReleaseRuntimeAC(declared); released && owner != v.Name {
			lg.Warn("config moves a runtime AC to another VRF",
				zap.String("interface", ac.Interface), zap.Uint16("vlan", ac.VLAN),
				zap.String("from", owner), zap.String("to", v.Name))
		}
		if _, err := mgr.AddAC(v.Name, declared); err != nil {
			return err
		}
	}
	return nil
}

func loadVRFs(cfg config.VRFsConfig, mgr *vrf.Manager, dev vrf.DeviceOps, br vrf.BridgeOps, lg *zap.Logger) error {
	var action uint8
	switch cfg.DenyAction {
	case "", "drop":
		action = vrf.DenyActionDrop
	case "pass":
		action = vrf.DenyActionPass
	default:
		return fmt.Errorf("deny_action %q: want \"drop\" or \"pass\"", cfg.DenyAction)
	}
	mgr.SetPolicy(vrf.Policy{DefaultDeny: cfg.DefaultDeny, DenyAction: action})
	for _, v := range cfg.Entries {
		if err := loadVRFEntry(v, mgr, dev, br, lg); err != nil {
			return err
		}
	}
	if cfg.DefaultDeny {
		lg.Warn("VRF default-deny enabled: unmapped ACs are dropped at XDP ingress; map every forwarding interface (underlay/control included) to a VRF or host-bound BGP/NDP is black-holed")
	}
	return nil
}

// seedVrfDevices mirrors the kernel VRF devices the resource manager holds in
// its persisted state into the VRF objects, attaching each as a device facet.
// restoreVRFs runs it after Restore, so a seeded VRF keeps its saved id, and
// before loadVRFs, so a config entry for the same name adopts rather than
// recreates. A persisted VRF named "global" is a fatal misconfiguration: the
// reserved global VRF is the main table and can never carry a device.
func seedVrfDevices(resMgr *netresource.ResourceManager, mgr *vrf.Manager) error {
	for _, mv := range resMgr.ListVrfs() {
		if _, err := mgr.SetDevice(mv.Name, vrf.Device{
			TableID:              mv.TableID,
			Members:              mv.Members,
			EnableL3mdevRule:     mv.EnableL3mdevRule,
			NoUnreachableDefault: mv.OptedOut(),
			Ifindex:              mv.Ifindex,
		}); err != nil {
			return fmt.Errorf("seed vrf %q from state: %w (remove the entry from the netresource state file, settings.state_path, and restart)", mv.Name, err)
		}
	}
	return nil
}

// seedVrfBridges mirrors the persisted bridges into the VRF objects as L2
// facets. A record from before the facet existed carries no owning VRF; it
// seeds under the bridge's own name as a synthetic VRF (to move it under its
// real VRF, stop the daemon, set the record's "vrf" field in the state file,
// and restart — detaching instead would delete the kernel bridge). Records
// with bd_id 0 or a duplicated bd_id are skipped with a warning: the facet
// model requires a unique non-zero bd_id, and the pre-facet lookup failed
// closed on duplicates, so skipping every claimant preserves that.
func seedVrfBridges(resMgr *netresource.ResourceManager, mgr *vrf.Manager, cfgVRFs config.VRFsConfig, lg *zap.Logger) error {
	// A config entry that declares this bridge names its intended owner: use
	// it for legacy ownerless records so an upgrade with a persisted bridge
	// plus a new config bridge: block does not seed a synthetic VRF that the
	// config attach would then collide with (a boot crash loop).
	configOwner := make(map[string]string)
	for _, v := range cfgVRFs.Entries {
		if v.Bridge != nil {
			configOwner[v.Bridge.Name] = v.Name
		}
	}
	bridges := resMgr.ListBridges()
	counts := make(map[uint16]int, len(bridges))
	for _, mb := range bridges {
		counts[mb.BdID]++
	}
	for _, mb := range bridges {
		if mb.BdID == 0 {
			lg.Warn("skipping persisted bridge with bd_id 0 (not seedable as a VRF facet; fix the state file)",
				zap.String("bridge", mb.Name))
			continue
		}
		if counts[mb.BdID] > 1 {
			lg.Warn("skipping persisted bridges with a duplicated bd_id (fail closed; fix the state file)",
				zap.String("bridge", mb.Name), zap.Uint16("bd_id", mb.BdID))
			continue
		}
		owner := mb.VRF
		if owner == "" {
			owner = configOwner[mb.Name]
		}
		if owner == "" {
			owner = mb.Name
		}
		if _, err := mgr.SetBridge(owner, vrf.Bridge{
			Name:    mb.Name,
			BdID:    mb.BdID,
			Members: append(slices.Clone(mb.Members), mb.RuntimeMembers...),
			Ifindex: mb.Ifindex,
		}); err != nil {
			return fmt.Errorf("seed bridge %q from state: %w (fix the entry in the netresource state file, settings.state_path, and restart)", mb.Name, err)
		}
	}
	return nil
}

// configToBinding converts a config VRF binding into the runtime vrfbgp
// Binding. vrfbgp.Binding.Normalize (called from Manager.Bind) expands the
// legacy ImportRTs / ExportRTs into the L3VPN families when Families is
// empty, so a vinbero.yml written before the rt-afi-safi schema keeps
// working unchanged; an EVPN policy must be declared under families.
func configToBinding(b config.VrfBindingConfig) (vrfbgp.Binding, error) {
	fams, err := configFamilies(b.Families)
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	mupSrc, err := vrfbgp.ParseMUPGTP4SourcePrefix(b.MupGTP4SourcePrefix, b.RD)
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	return vrfbgp.Binding{
		VRFName:             b.VRFName,
		RD:                  b.RD,
		ImportRTs:           b.ImportRTs,
		ExportRTs:           b.ExportRTs,
		Redistribute:        b.Redistribute,
		MaxPrefixes:         b.MaxPrefixes,
		DefaultLocator:      b.DefaultLocator,
		Families:            fams,
		MupGTP4SourcePrefix: mupSrc,
	}, nil
}

// configFamilies converts the YAML families map into the runtime
// representation. Returns nil when no families are declared so
// vrfbgp.Binding.Normalize takes the legacy-expansion path.
//
// config.Validate normally rejects unknown direction strings at Load time,
// but if the two recognized-direction lists ever drift the daemon must
// surface the mismatch loudly rather than silently fall back to Direction(0)
// (which would match no RT).
func configFamilies(in map[string]config.FamilyConfig) (map[bgp.Family]vrfbgp.FamilyPolicy, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[bgp.Family]vrfbgp.FamilyPolicy, len(in))
	for famStr, fc := range in {
		rts := make([]vrfbgp.RouteTarget, 0, len(fc.RouteTargets))
		for _, rt := range fc.RouteTargets {
			dir, err := vrfbgp.ParseDirection(rt.Direction)
			if err != nil {
				return nil, fmt.Errorf("family %q rt %q: %w", famStr, rt.RT, err)
			}
			rts = append(rts, vrfbgp.RouteTarget{RT: rt.RT, Direction: dir})
		}
		out[bgp.Family(famStr)] = vrfbgp.FamilyPolicy{RouteTargets: rts}
	}
	return out, nil
}

// configToLocator converts a config locator declaration into a locator.Locator.
func configToLocator(lc config.LocatorConfig) (*locator.Locator, error) {
	prefix, err := netip.ParsePrefix(lc.Prefix)
	if err != nil {
		return nil, fmt.Errorf("invalid prefix %q: %w", lc.Prefix, err)
	}
	var behavior locator.Behavior
	switch lc.Behavior {
	case "", "classic":
		behavior = locator.BehaviorClassic
	case "usid":
		behavior = locator.BehaviorUSID
	default:
		return nil, fmt.Errorf("unknown behavior %q (want classic|usid)", lc.Behavior)
	}
	return &locator.Locator{
		Name:              lc.Name,
		Prefix:            prefix,
		BlockLen:          lc.BlockLen,
		NodeLen:           lc.NodeLen,
		FunctionLen:       lc.FunctionLen,
		ArgumentLen:       lc.ArgumentLen,
		Behavior:          behavior,
		FunctionAutoStart: lc.FunctionAutoStart,
		FunctionAutoEnd:   lc.FunctionAutoEnd,
	}, nil
}

func loadConfig(path string) (*config.Config, error) {
	if !config.FileExists(path) {
		return nil, fmt.Errorf("config file not found: %s", path)
	}
	cfg, err := config.LoadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}
	return cfg, nil
}

func shutdown(srv *server.Server, lg *zap.Logger) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		lg.Error("Shutdown error", zap.Error(err))
		return err
	}
	lg.Info("Shutdown completed")
	return nil
}

// proberSource picks the address probe packets originate from. Echo
// replies come back to it natively (no SRv6), so it must be an address the
// kernel actually owns and delivers locally. bgp.global.next_hop is
// exactly that -- the loopback the PE advertises as its BGP next hop --
// while the encap source (the locator base) is usually not assigned to any
// interface and would silently blackhole every reply, judging all paths
// down. The locator base remains the fallback for setups without next_hop.
func proberSource(cfg *config.Config, applier *apply.Applier) (netip.Addr, error) {
	var candidate netip.Addr
	if nh := cfg.BGP.Global.NextHop; nh != "" {
		addr, err := netip.ParseAddr(nh)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, fmt.Errorf("bgp.global.next_hop %q is not a usable IPv6 address", nh)
		}
		candidate = addr
	} else {
		addr, err := applier.EncapSourceAddr()
		if err != nil {
			return netip.Addr{}, err
		}
		candidate = addr
	}
	// The candidate must actually be assigned to an interface: replies come
	// back as plain IPv6 addressed to it, and an unowned source (the
	// locator base often is) would silently blackhole every reply and take
	// every healthy path down. Better no prober than a lying one.
	owned, err := localAddrOwned(candidate)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("enumerate local addresses: %w", err)
	}
	if !owned {
		return netip.Addr{}, fmt.Errorf("probe source %s is not assigned to any interface; assign it (or set bgp.global.next_hop to an owned loopback)", candidate)
	}
	return candidate, nil
}

// localAddrOwned reports whether the kernel owns addr on some interface.
func localAddrOwned(addr netip.Addr) (bool, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false, err
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		got, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		if got.Unmap() == addr {
			return true, nil
		}
	}
	return false, nil
}
