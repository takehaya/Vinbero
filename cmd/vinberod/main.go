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
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cliargs"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/logger"
	"github.com/takehaya/vinbero/pkg/metrics"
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
	app := &cli.App{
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
	cliargs.RefuseStray(app)
	return app
}

// bgpComponents holds the BGP control-plane objects constructed before the RPC
// server starts. Interface fields (advertiser, srPolicyAdv, evpnAdv, mupAdv,
// vrfExp, evpnES) stay nil unless their concrete backing is non-nil so no
// typed nil leaks into an interface and server handlers' nil checks hold when
// BGP or auto-advertise is disabled.
type bgpComponents struct {
	pathProber   *prober.Prober
	hostFeed     *cplane.HostFeed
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
	// retainedSIDs are the auto-advertise service SIDs an earlier run
	// installed, under graceful restart; nil otherwise. Built whether or
	// not this run advertises, so they are reserved and swept either way.
	retainedSIDs *export.RetainedSIDs
	// sweepRetry tries the earlier run's SIDs the sweep could not remove
	// again: the restart sweep's under graceful restart, the start's
	// without it (nil while that one left none).
	sweepRetry *export.SweepRetrier
	// serviceSIDRecords persists the VRF or bridge domain each auto-advertise
	// service SID (End.DT4 / DT6 / DT2 / DT2M) was minted for; nil with BGP off.
	serviceSIDRecords *export.ServiceSIDRecords
	// installedSIDs keeps the functions of the SIDs installed in the pinned
	// map at start from new allocations (MarkInstalledSIDs); its stale
	// exporter SIDs are swept with the retained ones, or at start without
	// graceful restart.
	installedSIDs *export.InstalledSIDs
}

func (bc *bgpComponents) connectHostFeed(feed *cplane.HostFeed) {
	if bc.session == nil {
		return
	}
	bc.hostFeed = feed
	feed.ReadPeers = bc.session.ObservedPeers
	feed.WatchPeers = bc.session.SetPeerObserver
}

func wireBGPMetrics(srv *server.Server, bc *bgpComponents) {
	if bc == nil {
		return
	}
	var peers metrics.BGPPeerSource
	var l3 metrics.L3ExportSource
	var evpn metrics.EVPNExportSource
	if bc.session != nil {
		peers = bc.session
	}
	if bc.exporter != nil {
		l3 = bc.exporter
	}
	if bc.evpnExporter != nil {
		evpn = bc.evpnExporter
	}
	if bc.applier != nil {
		srv.SetImportMetricsSource(bc.applier)
	}
	srv.SetBGPMetricsSources(peers, l3, evpn)
}

func startDaemonWatchers(ctx context.Context, vin *vinbero.Vinbero, vrfBgpMgr *vrfbgp.Manager) error {
	// A runtime AC follows the rename of its attached interface, so the
	// next start finds its port in its VRF.
	vin.SetACRenamer(vrfBgpMgr.VRF().RenameRuntimeACsLater)
	// An AC on a renamed interface keeps its port only while vinberod's
	// XDP is on it, not on another interface that took its ifindex.
	vrfBgpMgr.VRF().SetPortCheck(vin.HoldsPort)
	// Forget runtime attachments whose interface is deleted.
	if err := vin.WatchDevices(); err != nil {
		return fmt.Errorf("watch devices: %w", err)
	}
	// Hand redirects to devices native XDP cannot send to over to tc.
	if err := vin.WatchRedirectTargets(); err != nil {
		return fmt.Errorf("watch redirect targets: %w", err)
	}
	// Every bridge facet is registered before the watcher starts, so its
	// dump of the existing FDB reaches them.
	if err := vin.StartFDBWatcher(ctx, func(w *netlinkwatch.FDBWatcher) error {
		return watchBridgeFacets(vrfBgpMgr.VRF(), w)
	}); err != nil {
		return fmt.Errorf("start FDB watcher: %w", err)
	}
	// Every IRB SVI facet is registered before the neighbor watcher starts.
	if err := vin.StartNeighWatcher(ctx, func(w *netlinkwatch.NeighWatcher) error {
		return watchIRBFacets(vrfBgpMgr.VRF(), w)
	}); err != nil {
		return fmt.Errorf("start Neigh watcher: %w", err)
	}
	if err := vin.StartBumRouteWatch(ctx); err != nil {
		return fmt.Errorf("start xdp BUM route watch: %w", err)
	}
	if err := vin.StartEncapNeighKeeper(ctx); err != nil {
		return fmt.Errorf("start the encapsulation next-hop keeper: %w", err)
	}
	if err := vin.StartSidHoldSweep(ctx); err != nil {
		return fmt.Errorf("start the SID hold sweep: %w", err)
	}
	vin.StartAuxRelease(ctx)
	// A closed VRF table whose unreachable default was removed by hand gets
	// it back, instead of sending tenant packets to the main table.
	vin.StartUnreachableDefaultKeeper(ctx)
	// internal.bpf.fib_lookup_global "auto": the global VRF's lookups take
	// the direct lookup while the namespace allows it.
	if err := vin.StartFibLookupMode(ctx); err != nil {
		return fmt.Errorf("start the global FIB lookup mode: %w", err)
	}
	return nil
}

// openCplaneStore opens the control-plane plugin store and reserves durable SID
// identities before config locators or exporters can allocate. This also
// protects their addresses when BGP is disabled.
//
// A store directory that does not exist and cannot be created holds no
// plugin, so it does not stop the start: the daemon runs without a store,
// restores nothing, and storeOff gets the reason, which the plugin RPCs
// then answer with instead of registering plugins a restart would lose.
// A store that exists and cannot be read stays fatal.
func openCplaneStore(cfg *config.Config, locatorMgr *locator.Manager, bgpEnabled bool, storeOff func(error), lg *zap.Logger) (*cplane.Store, error) {
	if !cfg.Setting.CplanePlugins.Enabled {
		return nil, nil
	}
	store, err := cplane.NewStore(cfg.Setting.CplanePlugins.Path)
	if errors.Is(err, cplane.ErrStoreNotCreated) {
		lg.Warn("running without the control-plane plugin store: plugins cannot be registered",
			zap.String("path", cfg.Setting.CplanePlugins.Path), zap.Error(err))
		storeOff(err)
		return nil, nil
	}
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

type vrfBridgeResolver struct {
	export.NetlinkVRFResolver
	vrfs *vrf.Manager
}

func (r vrfBridgeResolver) ResolveBridge(bdID uint16) (uint32, bool) {
	if r.vrfs == nil {
		return 0, false
	}
	for _, v := range r.vrfs.List() {
		if v.Bridge != nil && v.Bridge.BdID == bdID && v.Bridge.Ifindex != 0 {
			return v.Bridge.Ifindex, true
		}
	}
	return 0, false
}

func initBGPControlPlane(
	cfg *config.Config,
	bgpEnabled bool,
	restarted bool,
	vin *vinbero.Vinbero,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	headendReconciler *headend.Reconciler,
	restoredLocators []locator.Locator,
	configLocators []string,
	lg *zap.Logger,
) (_ *bgpComponents, err error) {
	bc := &bgpComponents{}
	// The start's sweep retrier (markInstalledSIDs) deletes SIDs: a failed
	// start stops it before the maps close.
	defer func() {
		if err != nil {
			bc.sweepRetry.Stop()
		}
	}()
	// Register config-declared locators before VRF bindings: the
	// auto-advertise exporter resolves each binding's default_locator at
	// EnableVRF time, and EnableVRF runs at startup before any RPC arrives.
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
	// Then the ones registered over the API: after the SID reservations and
	// the config's, before anything that resolves a locator runs (the
	// exporters, the applier's encapsulation source, the plugins, the RPCs).
	if err := restoreLocators(locatorMgr, restoredLocators, configLocators, vin.GetResourceManager(), lg); err != nil {
		return nil, fmt.Errorf("locators: %w", err)
	}
	// Under graceful restart with surviving pinned maps, retain the earlier
	// run's L3 service SIDs now before anything allocates from the locators.
	// On a cold start (empty bpffs, e.g. after host reboot) skip RetainSIDs so
	// saved records remain intact for reserveSavedServiceSIDs to reuse.
	gracefulRestart := bgpEnabled && cfg.Setting.GracefulRestart.Enabled
	if bgpEnabled {
		bc.serviceSIDRecords = export.NewServiceSIDRecords(
			serviceSIDStateStore{res: vin.GetResourceManager(), logger: lg}, lg.Named("bgp.export"))
	}
	if bgpEnabled && (restarted || !gracefulRestart) {
		retain := export.RetainSIDs
		if !gracefulRestart {
			retain = export.RetainRecordedReplaceSIDs
		}
		bc.retainedSIDs = retain(vin.GetMapOperations(), locatorMgr, bc.serviceSIDRecords,
			vrfBridgeResolver{vrfs: vrfBgpMgr.VRF()}, lg.Named("bgp.export"))
	}
	// Then every other installed SID's function, so no allocation hands out
	// the address of an entry that is still installed.
	if ops := vin.GetMapOperations(); ops != nil {
		bc.installedSIDs, bc.sweepRetry = markInstalledSIDs(ops, locatorMgr, bgpEnabled, gracefulRestart, lg.Named("bgp.export"))
	}
	if !bgpEnabled {
		return bc, nil
	}
	// Load config-time VRF <-> route-target bindings before the BGP session
	// starts receiving. EVPN routes require a bridge-domain binding to be
	// installed; applying bindings here (rather than via VrfBgpBind after
	// boot) means a route that arrives early is not dropped for lack of one.
	for _, b := range cfg.BGP.VrfBindings {
		binding, err := configToBinding(b)
		if err != nil {
			return nil, fmt.Errorf("bgp.vrf_bindings %q: %w", b.VRFName, err)
		}
		if err := vrfBgpMgr.Bind(binding); err != nil {
			return nil, fmt.Errorf("bgp.vrf_bindings %q: %w", b.VRFName, err)
		}
	}
	// A binding imports routes into its VRF, but only packets that enter on
	// one of the VRF's ACs are looked up there. No AC is made for it: which
	// port belongs to a tenant is the operator's choice.
	vrfBgpMgr.WarnBindingsWithoutAC(nil, lg)

	// The BGP session is constructed (unstarted) before the RPC server so
	// the server can hold it as a RouteAdvertiser for BgpRouteService.
	// Interface fields on bc are assigned only inside this enabled branch so
	// no typed nil leaks into an interface when BGP is disabled.
	bc.session = gobgp.NewSession(lg)
	// The operator's own advertisements, made over RPC, originate under a
	// producer name of their own, VPN and EVPN alike: the exporters write
	// the same NLRIs under ProducerExport. The SR Policy and MUP controllers
	// stay on the bare session: their RPC services are their only writers
	// and refuse each other's routes themselves.
	bc.advertiser = bc.session.AsProducer(gobgp.ProducerOperator)
	bc.srPolicyAdv = bc.session
	bc.evpnAdv = bc.session.AsEVPNProducer(gobgp.ProducerOperator)
	bc.mupAdv = bc.session
	// applier holds the SR Policy table SrPolicyService also drives, so it is
	// shared via NewServer below: BGP-received and operator-defined policies
	// must share one table or collide on policy_id. nil when BGP is disabled
	// -> SrPolicyService RPCs return FailedPrecondition.
	bc.applier = apply.NewApplier(
		vin.GetMapOperations(),
		locatorMgr,
		vrfBgpMgr,
		fib.NewKernelInjector(),
		cfg.BGP.Global.SourceLocator,
		cfg.BGP.Global.LocalASN,
		lg,
		applierOptions(cfg, headendReconciler, vin.GetResourceManager())...,
	)
	bc.applier.SetMUPDefaultAllow(cfg.BGP.Global.MupDefaultAllow)
	// DF election writes through the Ethernet Segment book, under the lock
	// its creates and deletes take. A segment whose RT4 this PE advertises
	// takes part in the election from its first RT4 on. Under graceful
	// restart the earlier run's DF and Ethernet Segment members stay until
	// the first End-of-RIB for EVPN or the restart sweep; set before any
	// RT4 is received.
	if es := vin.EthernetSegments(); es != nil {
		es.SetRT4AutoAdvertise(cfg.BGP.Global.EVPNAutoAdvertise)
		bc.applier.SetESBook(es)
		bc.applier.KeepEarlierDF(es.KeptDF())
	}
	// The config vrf_bindings were registered before the applier existed,
	// so program the uplink instance state (ifindex map) once here; later
	// runtime mutations re-drive it through the VrfBgpService hook.
	bc.applier.ReconcileMUPUplinkInstances()

	// Auto-advertise (VRF export) is opt-in via bgp.global.auto_advertise.
	// The exporter shares the locator manager, VRF bindings, and BGP
	// advertiser with the rest of the daemon and owns its route watcher.
	if cfg.BGP.Global.AutoAdvertise {
		// Under its own producer name. The exporter follows the routing table
		// and the operator's RPC is what an operator asked for; sharing one
		// name makes them one producer, and gobgp keeps a single local path
		// per NLRI, so whichever spoke last would silently replace the
		// other's route and then withdraw it out from under them.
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
		// Under graceful restart each VRF takes back the SIDs the earlier
		// run advertised for it.
		if bc.retainedSIDs != nil {
			bc.exporter.SetRetainedSIDs(bc.retainedSIDs)
		}
		bc.exporter.SetServiceSIDRecords(bc.serviceSIDRecords)
		bc.exporter.SetEVPNPrefixAdvertiser(bc.session.AsProducer(gobgp.ProducerExport))
		// Assign server.VrfExporter only when exporter is non-nil so no typed
		// nil leaks into the interface and VrfBgpServer's nil check holds.
		bc.vrfExp = bc.exporter
	}
	initEVPNExporter(cfg, vin, locatorMgr, vrfBgpMgr, bc, lg)
	reserveSavedServiceSIDs(cfg, vrfBgpMgr, locatorMgr, bc.serviceSIDRecords, bc.retainedSIDs)
	return bc, nil
}

func initEVPNExporter(
	cfg *config.Config,
	vin *vinbero.Vinbero,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	bc *bgpComponents,
	lg *zap.Logger,
) {
	// EVPN auto-advertise (RT1 through RT4) is opt-in via
	// bgp.global.evpn_auto_advertise. Both evpnCoord and evpnES stay nil
	// unless EVPN auto-advertise is on, avoiding a typed nil in
	// server.EvpnEsHook so handlers' nil checks hold.
	if !cfg.BGP.Global.EVPNAutoAdvertise {
		return
	}
	// Under its own producer name, for the reason the VRF exporter has one:
	// an operator's RT1, RT2, RT3 or RT4 for the same NLRI is refused rather than
	// silently replaced, and an operator withdraw does not remove the
	// exporter's route.
	bc.evpnExporter = export.NewEVPNExporter(
		bc.session.AsEVPNProducer(gobgp.ProducerExport),
		vin.GetMapOperations(),
		locatorMgr,
		cfg.BGP.Global.NextHop,
		lg,
	)
	bc.evpnExporter.SetSourceLocator(cfg.BGP.Global.SourceLocator)
	bc.evpnExporter.SetServiceSIDRecords(bc.serviceSIDRecords)
	if bc.retainedSIDs != nil {
		bc.evpnExporter.SetRetainedSIDs(bc.retainedSIDs)
	}
	bc.evpnCoord = server.NewEvpnCoordinator(
		bc.evpnExporter,
		// The coordinator resolves a binding's bridge domain through the
		// VRF object's bridge facet, by VRF name.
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
	var l3Provider server.IRBL3SIDProvider
	if bc.exporter != nil {
		l3Provider = bc.exporter
	}
	var neighReg server.NeighRegistrar
	if nw := vin.GetNeighWatcher(); nw != nil {
		neighReg = nw
	}
	bc.evpnCoord.SetIRB(vrfBgpMgr.VRF(), vrfBgpMgr, l3Provider, neighReg)
	bc.evpnES = bc.evpnExporter
}

// applierOptions are the route applier's options: it shares the headend
// writer with the plugins, persists SR Policy IDs via resMgr, and under
// graceful restart keeps the earlier run's forwarding state.
func applierOptions(cfg *config.Config, headendReconciler *headend.Reconciler, resMgr *netresource.ResourceManager) []apply.Option {
	opts := []apply.Option{
		apply.WithImportStats(),
		apply.WithEVPNDFWait(cfg.BGP.Global.EVPNDFWait),
		apply.WithHeadendWriter(headendReconciler),
		// A plugin's claimed behaviors never reach the applier, so the
		// behaviors it recognizes are Vinbero's own and the NEXT-CSID
		// service behaviors a uSID PE advertises.
		apply.WithBuiltinEndpointBehaviors(gobgp.RecognizedEndpointBehaviors()),
	}
	if resMgr != nil {
		opts = append(opts, apply.WithSRPolicyIDStore(resMgr))
	}
	if cfg.Setting.GracefulRestart.Enabled {
		opts = append(opts, apply.WithGracefulRestart())
	}
	return opts
}

// startOptionalProber starts the SRv6 liveness prober when enabled. It probes
// every ECMP group member over its actual segment list and masks dead paths in
// ecmp_live_map ahead of BGP convergence.
func startOptionalProber(cfg *config.Config, vin *vinbero.Vinbero, applier *apply.Applier, lg *zap.Logger) (*prober.Prober, uint32, uint32) {
	// Effective values, normalized once so New, the log line, and the status
	// RPC all report the same thing (New would otherwise correct a zero
	// internally while the RPC echoed the raw config).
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

// buildDaemonCplaneManager constructs the control-plane plugin manager.
// Plugins are only built where BGP is running: a plugin with no event source
// could declare state but never react to anything, which is not a mode worth
// supporting quietly.
//
// The encap source is resolved when a plugin actually declares an entry, not
// here: locators are registered over RPC after the daemon starts, so an
// address captured now is usually the one that did not exist yet, and an entry
// written with a zero source blackholes without saying so.
// maxHoldTimeSec is the largest Hold Time a BGP OPEN can carry: the field
// is 16 bits (RFC 4271 Section 4.2).
const maxHoldTimeSec = 65535

// peerRoutesHeldUntil is when no BGP peer can still hold a route this node
// advertised before it started. If the earlier run restarted gracefully, a
// peer sees its session go down at most a Hold Time after it did, which was
// before start, and keeps the routes as stale for the Restart Time that run
// advertised (RFC 4724). Neither value of the earlier run, nor whether it
// restarted gracefully, is known here -- each can change with the
// configuration -- so the largest each can be is used. It holds whether or
// not the earlier run's maps survived: its drains come back from the
// inventory either way, and removing one gives its address back.
//
// With long-lived graceful restart a peer keeps the routes as LLGR-stale for
// the Long-Lived Stale Time after the Restart Time (RFC 9494), so a SID they
// name must not go to another use before that is over either. Its largest
// value, about 194 days, would hold a drained SID back for that long at
// every start, so the stale time configured now is added: an earlier run
// with a longer one is not covered.
func peerRoutesHeldUntil(start time.Time, gr config.GracefulRestartConfig) time.Time {
	held := time.Duration(maxHoldTimeSec+config.MaxRestartTimeSec) * time.Second
	if gr.Enabled && gr.LongLived.Enabled {
		held += time.Duration(gr.LongLived.RestartTimeSec) * time.Second
	}
	return start.Add(held)
}

func buildDaemonCplaneManager(
	pluginMaps cplane.MapRegistry,
	cfg *config.Config,
	vin *vinbero.Vinbero,
	bc *bgpComponents,
	routeDemux *demux.Demux,
	claimRegistry *demux.ClaimRegistry,
	headendReconciler *headend.Reconciler,
	locatorMgr *locator.Manager,
	vrfBgpMgr *vrfbgp.Manager,
	cplaneStore *cplane.Store,
	peerRoutesUntil time.Time,
	evpnEntriesRemoved func(),
	lg *zap.Logger,
) (*cplane.Manager, error) {
	managerConfig := cplane.ManagerConfig{
		HostFeed:   bc.hostFeed,
		Maps:       pluginMaps,
		SRPolicies: bc.applier, SRPolicyPool: cfg.Setting.CplanePlugins.SRPolicyPool,
		AllowNative:          cfg.Setting.CplanePlugins.NativeEnabled,
		EVPNEntriesRemoved:   evpnEntriesRemoved,
		PeerRoutesHeldUntil:  peerRoutesUntil,
		Source:               routeDemux,
		SIDHoldTime:          time.Duration(cfg.Setting.SidHoldTimeSec) * time.Second,
		AwaitRestartDecision: cfg.Setting.GracefulRestart.Enabled,
		ResolveInputTarget: func(ev bgp.RouteEvent) (string, uint16, bool) {
			if ev.EVPN != nil {
				if ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
					return resolveEVPNL3InputTarget(vrfBgpMgr, ev)
				}
				if name, bdID, ok := vrfBgpMgr.MatchImportForFamily(ev.EVPN.RTs, ev.Family); ok {
					return name, bdID, true
				}
				if ev.EVPN.Type == bgp.EVPNRouteTypeMACIP && ev.EVPN.IPAddr != "" && ev.EVPN.L3SRv6SID != "" {
					return resolveEVPNL3InputTarget(vrfBgpMgr, ev)
				}
				return "", 0, false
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
		// Headend declarations name VRFs; *vrf.Manager resolves them without
		// creating one and holds them against deletion.
		VRFs: vrfBgpMgr.VRF(),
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
		PathMaps:          vin.GetMapOperations(),
		Advertiser:        bc.session,
		// Each plugin originates under its own name, so the session can tell
		// their routes apart -- from each other and from vinbero's own. gobgp
		// keeps one local path per NLRI, and without distinct names the
		// withdraw of whichever producer declared it last would delete a route
		// another one still wants, leaving that producer sure it is
		// advertising.
		AdvertiserFor: func(producer string) cplane.Advertiser {
			return bc.session.AsProducer(producer)
		},
		Locators:      locatorMgr,
		SIDFunctions:  vin.GetMapOperations(),
		EndtVRFGrants: vin.GetMapOperations(),
		// A plugin-dispatched End.DT4/DT6/DT46 decaps into the VRF's kernel
		// device, so the grant records that device's ifindex; the SID's
		// identity records the vrf_id of the same VRF object, or is Unknown
		// while that id is not on disk. A VRF with only
		// ingress ACs and no L3 device cannot be a decap target; resolving
		// fails and the declaration is retried or refused, the same as a
		// locator that is not registered yet.
		ResolveVRF: func(vrfName string) (cplane.DecapVRF, error) {
			v, ok := vrfBgpMgr.VRF().Get(vrfName)
			if !ok || v.Device == nil || v.Device.Ifindex == 0 {
				return cplane.DecapVRF{}, fmt.Errorf("vrf %q has no L3 device ifindex", vrfName)
			}
			// The manager can be momentarily ahead of the kernel: a VrfDelete
			// whose netlink teardown succeeded but whose state persist failed
			// keeps the manager entry while the ifindex is already freed. This
			// resolve runs under the decap-grant lease, after any such
			// teardown completed, so reading the kernel here is what keeps a
			// grant from being minted against that stale record: the name no
			// longer resolves, or resolves to a different (recreated) ifindex,
			// and either way the install is refused rather than granted a dead
			// number.
			kernelIdx, err := vrf.ResolveByName(vrfName)
			if err != nil {
				return cplane.DecapVRF{}, fmt.Errorf("vrf %q: kernel device lookup: %w", vrfName, err)
			}
			if kernelIdx != v.Device.Ifindex {
				return cplane.DecapVRF{}, fmt.Errorf("vrf %q: kernel ifindex %d does not match managed ifindex %d",
					vrfName, kernelIdx, v.Device.Ifindex)
			}
			return cplane.DecapVRF{Ifindex: v.Device.Ifindex, ID: v.ID, Saved: vrfBgpMgr.VRF().Saved(v.ID)}, nil
		},
		EncapSource: bc.applier.EncapSourceAddr,
		// A VRF binding may name a plugin's endpoint behavior; auto-advertise
		// then originates the VRF's prefixes with that plugin's SID, and has
		// to hear when the SID or the claim changes.
		OnClaimedSIDChange: claimedSIDChangeHook(bc),
		// The error-returning form: a failed slot read must reach the exporter
		// as a retryable error, not as "no program loaded".
		EndpointSlotReadyChecked: vin.GetMapOperations().EndpointPluginReady,
		Store:                    cplaneStore,
		// What a plugin's scope is stated in terms of. Both are consulted when
		// a declaration is applied rather than now, because an operator
		// registers locators and VRF bindings over RPC after the daemon is up.
		LocatorInfo: locatorMgr,
		VRFBindings: vrfBgpMgr,
		// What one plugin may hold and what it may cost to run, from the
		// operator's config. Without these the daemon ran on the built-in
		// defaults whatever the file said, and reported the configured value
		// back as though it were in force.
		Quotas: cplane.Quotas{
			MaxMapEntries:         cfg.Setting.CplanePlugins.Quotas.MaxMapEntries,
			MaxPublications:       cfg.Setting.CplanePlugins.Quotas.MaxPublications,
			MaxSRPolicyCandidates: cfg.Setting.CplanePlugins.Quotas.MaxSRPolicyCandidates,
			MaxHeadendEntries:     cfg.Setting.CplanePlugins.Quotas.MaxHeadendEntries,
			MaxAdvertisedRoutes:   cfg.Setting.CplanePlugins.Quotas.MaxAdvertisedRoutes,
			MaxLocalSIDs:          cfg.Setting.CplanePlugins.Quotas.MaxLocalSIDs,
			MaxECMPGroups:         cfg.Setting.CplanePlugins.Quotas.MaxECMPGroups,
			MaxProbeTargets:       cfg.Setting.CplanePlugins.Quotas.MaxProbeTargets,
			MaxObservedKeys:       cfg.Setting.CplanePlugins.Quotas.MaxObservedKeys,
		},
		DefaultLimits: wasm.Limits{
			MaxModuleBytes: cfg.Setting.CplanePlugins.Limits.MaxModuleBytes,
			MaxMemoryPages: cfg.Setting.CplanePlugins.Limits.MaxMemoryPages,
			CallTimeout: time.Duration(cfg.Setting.CplanePlugins.Limits.CallTimeoutMs) *
				time.Millisecond,
			MaxBufferBytes: cfg.Setting.CplanePlugins.Limits.MaxBufferBytes,
		},
		Logger: lg.Named("cplane"),
	}
	if bc.pathProber != nil {
		managerConfig.PathProber = bc.pathProber
	}
	return cplane.NewManager(managerConfig)
}

// claimedSIDChangeHook is what the plugin manager calls when a plugin's local
// SIDs or a behavior claim change: auto-advertise reconciles the VRFs bound
// to a claimed endpoint behavior. Nil when auto-advertise is off.
func claimedSIDChangeHook(bc *bgpComponents) func(vrfName string, behaviors []uint16) error {
	if bc.exporter == nil {
		return nil
	}
	return bc.exporter.ReconcileClaimedVRFsFor
}

// claimedExportMaps is the part of *bpf.MapOperations wireClaimedExport sets
// its hooks on.
type claimedExportMaps interface {
	SetEndpointSlotHooks(onChange func(uint32), preUnregister func(uint32) error)
}

// claimedSIDSource is the part of *cplane.Manager that serves auto-advertise
// for VRFs bound to a claimed endpoint behavior.
type claimedSIDSource interface {
	export.ClaimedSIDResolver
	DecapVRFsForSlot(slot uint32) []string
}

// wireClaimedExport connects auto-advertise to the plugin SIDs it advertises
// VRFs bound to a claimed endpoint behavior with, before the plugins are
// restored or registered. The exporter asks the plugin manager for a VRF's
// SID; the removal of an endpoint program first withdraws the routes naming a
// SID that dispatches to it, and a program loaded into a slot (or kept after
// an aborted removal) reconciles the VRFs whose SIDs dispatch to it. SID and
// claim changes reach the exporter through OnClaimedSIDChange. Nothing is
// wired when auto-advertise is off (exporter nil).
func wireClaimedExport(maps claimedExportMaps, sids claimedSIDSource, exporter *export.Exporter) {
	if exporter == nil {
		return
	}
	exporter.SetClaimedSIDResolver(sids)
	maps.SetEndpointSlotHooks(
		func(slot uint32) {
			vrfs := sids.DecapVRFsForSlot(slot)
			if len(vrfs) == 0 {
				exporter.RefreshClaimedVRFs()
				return
			}
			for _, vrfName := range vrfs {
				_ = exporter.ReconcileClaimedVRFsFor(vrfName, nil)
			}
		},
		func(slot uint32) error {
			for _, vrfName := range sids.DecapVRFsForSlot(slot) {
				if err := exporter.ReconcileClaimedVRFsFor(vrfName, nil); err != nil {
					return err
				}
			}
			return nil
		},
	)
}

// unwireClaimedExport removes what wireClaimedExport set.
func unwireClaimedExport(maps claimedExportMaps) {
	maps.SetEndpointSlotHooks(nil, nil)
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

	// Before anything reads or changes what the state file and the pin
	// directory hold: a second vinberod given the same paths stops here
	// instead of detaching, purging and restoring what the running one owns.
	// Released last, after the data plane is closed.
	lock, err := vinbero.LockInstance(cfg, lg)
	if err != nil {
		return err
	}
	defer lock.Release()

	// Whether an earlier run left its forwarding state for a graceful restart
	// to keep. Read before NewVinbero, which pins the maps it creates.
	restarted := cfg.Setting.GracefulRestart.Enabled && bpf.PinnedStateExists(cfg)
	// Whether or not this run restarts gracefully, an earlier one may have,
	// and its drains come back from the inventory even when its maps did not.
	peerRoutesUntil := peerRoutesHeldUntil(time.Now(), cfg.Setting.GracefulRestart)
	bgpEnabled := cliCtx.Bool("bgp-enabled")
	var startOpts []vinbero.StartOption
	if !bgpEnabled {
		// Without BGP nothing would elect the Ethernet Segments' DF again or
		// update their members, so a graceful restart does not keep them.
		startOpts = append(startOpts, vinbero.ForgetEarlierSegments())
	}
	vin, err := vinbero.NewVinbero(cfg, lg, startOpts...)
	if err != nil {
		return fmt.Errorf("initialize vinbero: %w", err)
	}
	defer func() {
		if err := vin.Close(); err != nil {
			lg.Warn("closing the data plane", zap.Error(err))
		}
	}()

	if err := initRuntimeState(vin, bgpEnabled, cfg.BGP.Global.EVPNAutoAdvertise); err != nil {
		return fmt.Errorf("init resource manager: %w", err)
	}
	// Register configured opaque families before loading saved or config VRF
	// bindings so vrfbgp.ValidateFamily recognizes RD-bearing opaque families.
	if err := registerConfigOpaqueFamilies(cfg.BGP.Global.OpaqueFamilies, bgpEnabled, lg); err != nil {
		return fmt.Errorf("bgp.global.opaque_families: %w", err)
	}
	vrfBgpMgr := vrfbgp.NewManager()
	vrfBgpMgr.VRF().SetLogger(lg)
	// An AC whose interface still has the ifindex and the (primary) name
	// the last reconcile found is not asked for again over netlink on
	// every AC change (vrf.IfindexNamed). One named by an altname is.
	vrfBgpMgr.VRF().CacheResolved(vrf.IfindexNamed)
	vrfBgpMgr.VRF().SetTablesClosed(vin.FibLookupTBID())
	vrfBgpMgr.VRF().SetTablesHeldOpen(vin.GetResourceManager().TablesHeldOpen)
	bindingVRFs := make([]string, 0, len(cfg.BGP.VrfBindings))
	for _, b := range cfg.BGP.VrfBindings {
		bindingVRFs = append(bindingVRFs, b.VRFName)
	}
	// Decode persisted bindings before restoreVRFs keeps a VRF for each.
	restoredBindings, err := savedBindings(vin.GetResourceManager())
	if err != nil {
		return fmt.Errorf("vrf bindings: %w (repair the state file, settings.state_path, and restart)", err)
	}
	// The locators registered over the API, decoded as early for the same
	// reason; they are registered after the config's, further down.
	restoredLocators, err := savedLocators(vin.GetResourceManager())
	if err != nil {
		return fmt.Errorf("locators: %w (repair the state file, settings.state_path, and restart)", err)
	}
	configLocators := make([]string, 0, len(cfg.BGP.Locators))
	for _, lc := range cfg.BGP.Locators {
		configLocators = append(configLocators, lc.Name)
	}
	// The XDP plugins registered before this start go back into their slots
	// first: the slots of a new load are empty, and a pinned SID or headend
	// entry that dispatches to one drops its packets while it is. This is
	// before the devices are attached, before the control-plane plugins
	// (whose SIDs dispatch to these slots) are restored, and before a
	// graceful restart takes the links over.
	xdpPlugins := server.NewPluginServerFromConfig(cfg, vin.GetMapOperations(), lg)
	defer xdpPlugins.CloseMaps()
	if err := xdpPlugins.OpenMapPins(bpf.PinPath(cfg), cfg.Setting.PinMaps.Enabled); err != nil {
		return fmt.Errorf("open controller map pins: %w", err)
	}
	xdpPlugins.SetRecordDir(xdpPluginRecordDir(vin.GetResourceManager().StatePath()))
	if n := xdpPlugins.RestoreRecorded(); n > 0 {
		lg.Info("loaded the XDP plugins registered before this start", zap.Int("plugins", n))
	}
	// Stopped before vin.Close above closes the maps it writes.
	stopLocalPrefixes := func() {}
	defer func() { stopLocalPrefixes() }()
	feed := cplane.NewHostFeed(vrfBgpMgr.VRF())
	startLocal := func() error {
		stop, err := startLocalPrefixes(ctx, vrfBgpMgr.VRF(), vin.GetMapOperations(), feed, lg)
		if err != nil {
			return err
		}
		stopLocalPrefixes = stop
		return nil
	}
	if err := bringUpDaemonDataPlane(cfg, bgpEnabled, vin, vrfBgpMgr, bindingVRFs, startLocal, lg); err != nil {
		return err
	}
	// The boot's creates and adopts are done: from here on a create that
	// would close a table under an L2 headend circuit is refused.
	vin.GetResourceManager().FinishBoot()
	// Before BGP is set up below: the route applier, the exporters and the
	// plugins see the restored bindings from their first route on.
	if err := restoreBindings(vrfBgpMgr, restoredBindings, bindingVRFs, bindingStateStore{res: vin.GetResourceManager()}, lg); err != nil {
		return fmt.Errorf("vrf bindings: %w", err)
	}
	warnVRFPorts(vrfBgpMgr.VRF(), vin.GetMapOperations(), lg)
	// Cancelled before vin.Close above closes the maps the watchers write, also
	// when the start fails without a signal. stop is not called for that: it
	// would let a second signal kill the daemon during the close.
	watchCtx, endWatchers := context.WithCancel(ctx)
	defer endWatchers()
	if err := startDaemonWatchers(watchCtx, vin, vrfBgpMgr); err != nil {
		return err
	}

	// The locator.Manager and vrfbgp.Manager are shared between the RPC
	// server and the BGP route applier, so locators / VRF bindings created
	// over RPC are visible to the BGP receive path.
	locatorMgr := locator.NewManager()
	locatorMgr.SetLogger(lg)
	cplaneStore, err := openCplaneStore(cfg, locatorMgr, bgpEnabled, xdpPlugins.SetCplaneStoreUnavailable, lg)
	if err != nil {
		return err
	}
	// Construct once, before any BGP delivery. Built-in incremental writes and
	// plugin desired sets must share owner serialization and leases.
	headendReconciler, err := headend.NewReconciler(vin.GetMapOperations(), nil)
	if err != nil {
		return err
	}
	bc, err := initBGPControlPlane(cfg, bgpEnabled, restarted, vin, locatorMgr, vrfBgpMgr, headendReconciler, restoredLocators, configLocators, lg)
	if err != nil {
		return err
	}
	// The start's sweep retrier, without graceful restart (with it,
	// bc.sweepRetry is still nil here: the BGP runtime builds and stops its
	// own). It deletes SIDs, so it stops before the maps close.
	defer bc.sweepRetry.Stop()
	bc.connectHostFeed(feed)

	var routeDemux *demux.Demux
	vpnReplay := makeBGPReplayHook(bc, &routeDemux)

	liveProber, proberIntervalMs, proberMultiplier := startOptionalProber(cfg, vin, bc.applier, lg)
	bc.pathProber = liveProber
	if liveProber != nil {
		defer liveProber.Stop()
	}

	srv := server.NewServer(cfg, vin.GetMapOperations(), vin.GetResourceManager(), vin.GetFDBWatcher(), locatorMgr, vrfBgpMgr, bc.advertiser, bc.srPolicyAdv, bc.evpnAdv, bc.mupAdv, bc.applier, bc.vrfExp, bc.evpnCoord, bc.evpnES, vpnReplay, lg)
	srv.SetNeighWatcher(vin.GetNeighWatcher())
	srv.SetDeviceAttacher(vin)
	// The local MUP routes take attributes from the SID function covering
	// their SID, which the end of a hold over a longer prefix can change.
	vin.SetSidHoldsEndedHook(func(prefixes []string) { srv.FollowSidFunctionPrefixes(ctx, prefixes...) })
	srv.SetL2Circuits(vin.L2Circuits())
	srv.SetRuntimeStores(locatorStateStore{res: vin.GetResourceManager(), configNames: configLocators},
		vin.EthernetSegments(), vrfPolicyStore(vin.GetResourceManager(), cfg.VRFs))
	if bc.retainedSIDs != nil {
		srv.SetOnClaimedSID(bc.retainedSIDs.ClaimOrphan)
	}
	if liveProber != nil {
		srv.SetProber(liveProber, proberIntervalMs, proberMultiplier)
	}
	srv.SetPluginServer(xdpPlugins)
	if bc.session != nil {
		srv.SetPeerManager(bc.session)
		srv.SetPolicyController(bc.session)
	}
	wireBGPMetrics(srv, bc)

	if bc.session != nil {
		bgpCleanup, err := startBGPRuntime(ctx, cfg, restarted, peerRoutesUntil, vin, bc, srv, headendReconciler, locatorMgr, vrfBgpMgr, cplaneStore, &routeDemux, lg)
		if err != nil {
			return err
		}
		defer bgpCleanup()
	}

	// Under graceful restart the devices taken over from the earlier process
	// still run its programs, with the maps it loaded. Everything this
	// process's programs read is written by now -- the classification before
	// the attach, the BGP runtime, the plugins and the exporters above -- so
	// its programs take their place here, in one atomic replace per link,
	// before the RPC server accepts a change. A device that could not be
	// taken over is logged, not fatal: it is attached anew or left off.
	if err := vin.TakeOverPrograms(); err != nil {
		lg.Error("graceful restart: taking over the devices", zap.Error(err))
	}

	// Start the RPC server only after the exporter is watching, so a
	// VrfBgpBind that arrives drives an already-running auto-advertise path
	// rather than registering a table the watcher has not started yet. The
	// deferred shutdown runs first on teardown (LIFO). After connections
	// close, RPCs have up to 5 more seconds before the exporter withdraws
	// (under graceful restart: detaches) and the BGP session drops.
	// If the listener cannot bind, fail startup so the daemon cannot
	// run without an API to change its configuration.
	if err := srv.StartAsync(); err != nil {
		return fmt.Errorf("start server: %w", err)
	}
	vin.GetResourceManager().StartComplete()
	// With pin_maps off, the pins an earlier run left go once the start is
	// complete: a start that failed before here changed nothing they hold.
	vin.RemoveStaleControlPins()
	if err := xdpPlugins.RemoveDisabledMapPins(bpf.PinPath(cfg)); err != nil {
		lg.Warn("could not remove stale controller map pins", zap.Error(err))
	}
	defer func() {
		if err := shutdown(srv, lg); err != nil {
			lg.Error("server shutdown error", zap.Error(err))
		}
	}()

	lg.Info("Vinbero started successfully")

	// Wait for shutdown signal; cleanup runs via the deferred shutdown
	// (RPC server) and bgpCleanup above.
	<-ctx.Done()
	lg.Info("Received shutdown signal, cleaning up...")
	return nil
}

// xdpPluginRecordDir is where the plugin service records each XDP plugin
// registration so the next start loads it again: next to the state file.
func xdpPluginRecordDir(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "xdp-plugins")
}

// bringUpDaemonDataPlane restores the VRFs and what the start removes of an
// earlier run, runs startLocal (the local prefix maps, which are not pinned,
// are filled then), and attaches the devices. Under a graceful restart the
// devices are taken over later still (TakeOverPrograms).
func bringUpDaemonDataPlane(
	cfg *config.Config,
	bgpEnabled bool,
	vin *vinbero.Vinbero,
	vrfBgpMgr *vrfbgp.Manager,
	bindingVRFs []string,
	startLocal func() error,
	lg *zap.Logger,
) error {
	return bringUpDataPlane(func() error {
		if err := restoreVRFs(cfg.VRFs, bindingVRFs, bgpEnabled, vrfBgpMgr.VRF(), vin.GetMapOperations(), vin.GetMapOperations(), vin.GetResourceManager(), lg); err != nil {
			return err
		}
		// The bridges of the state file and of the config are there now,
		// with their members: warn about the bridge-domain setups the data
		// plane cannot serve.
		if l2 := vin.L2Circuits(); l2 != nil {
			l2.CheckSetups()
		}
		if err := purgeEarlierBGPState(vin.GetMapOperations(), bgpEnabled, cfg.BGP.Global.LocalASN, cfg.Setting.GracefulRestart.Enabled, lg); err != nil {
			return err
		}
		purgeEarlierSVINeighbors(apply.NewNetlinkSVINeighPurgeOps(), vrfBgpMgr.VRF().List(), bgpEnabled, cfg.Setting.GracefulRestart.Enabled, lg)
		// After the EVPN sweep, which removes what the applier wrote under
		// the earlier peer index layout: what is left there stops the start.
		if err := vin.GetMapOperations().CheckBdPeerLayout(); err != nil {
			return err
		}
		return startLocal()
	}, func() error {
		vin.SetDeviceVRFs(vrfBgpMgr.VRF())
		if err := vin.AttachConfigDevices(); err != nil {
			return fmt.Errorf("attach devices: %w", err)
		}
		lg.Info("Vinbero XDP and TC programs attached to internal.devices")
		// Re-attach the devices that were attached at runtime (DeviceAttach)
		// before the restart, from the state the resource manager loaded.
		if err := vin.ReconcileDevices(); err != nil {
			return fmt.Errorf("reconcile devices: %w", err)
		}
		return nil
	})
}

// makeBGPReplayHook builds the loc-rib replay callback wired into the RPC
// server, whose replayer runs it off the RPCs and retries it. routeDemux is
// populated later in startBGPRuntime; the closure reads it through the
// pointer when invoked, by which time it is set.
func makeBGPReplayHook(bc *bgpComponents, routeDemux **demux.Demux) func([]bgp.Family) error {
	if bc.session == nil {
		return nil
	}
	// Re-evaluates the loc-rib of families after a runtime binding change
	// alters what the L3VPN import-RT filter accepts (a CNI ADD binding a VRF
	// after the peer's routes were already in the loc-rib, an RT or binding
	// removed), EVPN after the source locator is registered, and EVPN after
	// an import surface (binding + bridge facet) widens, which rescues the
	// routes that arrived before it existed; independent of
	// evpn_auto_advertise, since a receive-only PE imports without
	// advertising. The scope runs the delivery under the view lock, so the
	// applier counts only the replay's own failed writes.
	return func(families []bgp.Family) error {
		return bc.applier.ReplayFamiliesAndReconcile(families, func(scope apply.ReplayScope) error {
			return (*routeDemux).ReplayBuiltinScoped("applier", families, scope)
		})
	}
}

func startBGPRuntime(
	ctx context.Context,
	cfg *config.Config,
	restarted bool,
	peerRoutesUntil time.Time,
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
	committed := false
	// Armed immediately so an early error return or a panic anywhere later in
	// startup (e.g. plugin restore or exporter start) unwinds whatever has
	// already been registered (CleanupFIB, session.Stop, etc.) in LIFO order.
	// Once startBGPRuntime returns nil, run()'s defer takes over.
	defer func() {
		if !committed {
			runCleanups()
		}
	}()

	if err := registerConfigOpaqueFamilies(cfg.BGP.Global.OpaqueFamilies, true, lg); err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	policyPlan, err := prepareBootBGPPolicies(cfg, vin.GetResourceManager(), lg)
	if err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	peerPlan, err := prepareBootBGPPeers(cfg, restarted, vin.GetResourceManager(), policyPlan, defaultBootAuthProber{}, lg)
	if err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	peers := peerPlan.allPeers
	warnPassiveGracefulRestart(peers, peerPlan.allPeerGroups, peerPlan.allDynamicNeighbors, lg)
	// Registered before the Start attempt so a partial failure (global up,
	// peers half-added) still gets torn down. Under graceful restart the
	// sessions close without a NOTIFICATION (gobgp.Session.Stop), so the
	// peers keep this node's routes until it is back.
	cleanups = append(cleanups, func() {
		if err := bc.session.Stop(context.Background()); err != nil {
			lg.Warn("BGP session stop failed", zap.Error(err))
		}
	})
	if err := startBGPSpeaker(ctx, bc.session, cfg.BGP); err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	if err := applyBootBGPPolicies(ctx, bc.session, policyPlan); err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	// Drop BGP-learned kernel FIB routes and EVPN IRB SVI permanent learned
	// neighbors on shutdown so they do not outlive the process. Runs after
	// routeDemux.Stop (appended below, so executed earlier in LIFO order) has
	// drained subscription callbacks, so they cannot re-install entries. Under
	// graceful restart they stay: the restarted daemon keeps them until BGP
	// delivers their routes again (apply.Applier.SweepRetained).
	if !cfg.Setting.GracefulRestart.Enabled {
		cleanups = append(cleanups, func() {
			if err := bc.applier.CleanupFIB(); err != nil {
				lg.Warn("BGP FIB cleanup failed", zap.Error(err))
			}
		})
	}
	// Flush persisted SR Policy IDs on shutdown after the route demux has
	// drained in-flight route callbacks (LIFO).
	cleanups = append(cleanups, bc.applier.Close)

	// Writes a unicast route again when the kernel dropped it, and keeps the
	// copy of the main table a unicast next hop is resolved over. Started
	// unconditionally whenever BGP is enabled so peers added or updated
	// dynamically via BgpPeerService with ipv6_unicast are covered too, before
	// any route arrives, and stopped before CleanupFIB above.
	stopWatch, err := bc.applier.WatchKernelRoutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("start BGP: %w", err)
	}
	cleanups = append(cleanups, stopWatch)

	// One subscription per daemon, fanned out by the demux. The applier is
	// consumer zero; later consumers (plugins) register with the same demux
	// rather than opening their own watch. The demux drops local-origin paths
	// on both the replay and the live stream, so this node's own
	// advertisements never reach the applier.
	routeDemux := demux.New(bc.session, bc.session, lg)
	*routeDemuxOut = routeDemux
	// Register routeDemux.Stop early so LIFO teardown ordering remains
	// cplaneMgr.Close -> routeDemux.Stop -> CleanupFIB -> session.Stop even if
	// a later startup step fails after cplaneMgr is created.
	cleanups = append(cleanups, routeDemux.Stop)
	// Behaviors a plugin claims are withheld from the built-in applier, which
	// would otherwise read an unrecognized codepoint as an ordinary service
	// SID. Vinbero's own behaviors are not claimable.
	claimRegistry := demux.NewClaimRegistry(gobgp.BuiltinEndpointBehaviors())
	routeDemux.SetClaimRegistry(claimRegistry)
	// A claimed codepoint on a SID the demux does not divert on (the L3 SID
	// of an IRB RT2) is the plugin's, not the IANA behavior of that value.
	bc.applier.SetClaimedEndpointBehaviors(claimRegistry.IsClaimed)
	// A claimed VPN path takes its prefix from the applier only in the VRFs
	// that import it; another tenant's route for the same prefix is still the
	// applier's.
	routeDemux.SetVPNImportResolver(bc.applier.ImportVRFs)
	routeDemux.SetEVPNL3ImportResolver(bc.applier.ImportVRFsForEVPNL3)
	if _, err := routeDemux.RegisterBuiltin("applier", nil, bc.applier.Apply); err != nil {
		return nil, fmt.Errorf("register BGP applier: %w", err)
	}
	// Plugins are kept across a restart unless the operator turned it off.
	// Their behaviors are claimed before the first route moves: starting the
	// demux replays everything already in the rib, so a route carrying a
	// stored plugin's codepoint would otherwise reach the built-in appliers
	// first and be installed as an ordinary service SID, under their owner.
	if cplaneStore != nil {
		if err := cplane.ReserveStoredClaims(cplaneStore, claimRegistry, lg.Named("cplane")); err != nil {
			lg.Warn("reserving the behaviors of stored control-plane plugins", zap.Error(err))
		}
	}
	// The applier, the plugins and the operator's peer deletes ask for the
	// bridge FDB to be run through the RT2 path again when they removed
	// remote FDB entries no route rewrote: entries of the earlier run, and
	// MACs learned behind a removed peer.
	bridgeReplay := newBridgeReplayer(evpnBridgeReplay(vrfBgpMgr.List, bc.evpnCoord))
	cleanups = append(cleanups, bridgeReplay.Stop)
	bc.applier.SetEarlierFDBRemoved(bridgeReplay.Request)
	if ops := vin.GetMapOperations(); ops != nil {
		ops.SetLearnedRemovedHook(bridgeReplay.Request)
	}
	cplaneMgr, err := buildDaemonCplaneManager(srv.PluginMaps(), cfg, vin, bc, routeDemux, claimRegistry, headendReconciler, locatorMgr, vrfBgpMgr, cplaneStore,
		peerRoutesUntil, bridgeReplay.Request, lg)
	if err != nil {
		return nil, fmt.Errorf("build control-plane plugin manager: %w", err)
	}
	cleanups = append(cleanups, func() { cplaneMgr.Close(context.Background()) })
	wireClaimedExport(vin.GetMapOperations(), cplaneMgr, bc.exporter)
	cleanups = append(cleanups, func() { unwireClaimedExport(vin.GetMapOperations()) })
	// Under graceful restart the End-of-RIB markers decide when the earlier
	// run's forwarding state goes; the demux hands them over in stream order,
	// after the routes they end. The exact wait set is configured right after
	// AddPeer resolves unnumbered link-local addresses, while any early
	// End-of-RIB markers arriving in between are buffered by RestartSync.
	// Nil without graceful restart.
	restartSync := newRestartSync(cfg, bc, cplaneMgr.RestartDecided, lg)
	if restartSync != nil {
		routeDemux.SetEndOfRIBHandler(func(peer netip.Addr, family bgp.Family) {
			// The first one ends the hold on the earlier run's EVPN DF.
			if family == bgp.FamilyEVPN {
				bc.applier.EVPNEndOfRIB()
			}
			restartSync.EndOfRIB(peer, family)
		})
	}
	// Plugins are stopped, not flushed, on shutdown: the daemon going away is
	// not the operator taking a plugin away, and its entries should still be
	// there when it comes back. Appending routeDemux.Stop before
	// cplaneMgr.Close preserves LIFO teardown order (Close -> Stop ->
	// CleanupFIB -> session.Stop; no CleanupFIB under graceful restart).
	if err := routeDemux.Start(); err != nil {
		return nil, fmt.Errorf("subscribe BGP routes: %w", err)
	}
	srv.SetCplaneManager(cplaneMgr)
	// The neighbors are added only now that the demux is subscribed, so every
	// route and End-of-RIB marker reaches it live, in the order gobgp
	// processed them. Subscribing to a rib that already held routes would
	// replay them, and gobgp queues the End-of-RIB markers it has already
	// received ahead of that replay: a restarted daemon would then remove the
	// earlier run's state before the routes that keep it were applied. With
	// no neighbor yet the rib is empty, so the subscription replays nothing
	// and each route reaches the applier once, live. (The demux drops the
	// local paths auto-advertise adds first.)
	//
	// The stored plugins are restored first and auto-advertise starts after
	// them, and the neighbors are added once both have put their routes in
	// the rib: see startPluginsAutoAdvertiseThenPeers. Its Stop (or Detach)
	// is appended here, so on shutdown it still runs before cplaneMgr.Close
	// and the session stop.
	var autoAdvertise autoAdvertiser
	if bc.exporter != nil {
		autoAdvertise = bc.exporter
	}
	var expCleanups []func()
	stopAutoAdvertise, err := startPluginsAutoAdvertiseThenPeers(ctx, cplaneMgr, autoAdvertise,
		cfg.Setting.GracefulRestart.Enabled, autoAdvertiseReplayBound,
		func() error {
			// Run EVPN boot export before adding BGP peers so retained L2
			// service SIDs are adopted and local RT1/RT2/RT3/RT4 are in GoBGP's RIB
			// before peers connect and receive End-of-RIB.
			var expErr error
			startAutoDF := bc.evpnExporter.DeferAutoDF()
			release := bc.evpnExporter.ReserveSegmentRoutes(vin.GetResourceManager().RuntimeBgpRoutes())
			expCleanups, expErr = startBGPExporters(ctx, cfg, vin, vrfBgpMgr, bc, lg)
			if expErr != nil {
				release()
				return expErr
			}
			if rerr := srv.RestoreBGPRuntimeState(ctx); rerr != nil {
				lg.Warn("restoring persisted operator BGP routes / MUP routes / SR policies", zap.Error(rerr))
			}
			release()
			if err := applyBootBGPPeersThenListen(ctx, bc.session, peerPlan, srv.BgpPeerServer(), buildBootGR(cfg, restarted), lg); err != nil {
				return err
			}
			startAutoDF()
			seedBootBGPPolicyServer(srv.BgpPolicyServer(), policyPlan, srv.BgpPeerServer())
			return nil
		}, lg)
	if stopAutoAdvertise != nil {
		cleanups = append(cleanups, stopAutoAdvertise)
	}
	cleanups = append(cleanups, expCleanups...)
	// Stopped before the exporters: a run under way advertises through them.
	cleanups = append(cleanups, bridgeReplay.Stop)
	if err != nil {
		return nil, err
	}
	if restartSync == nil && bc.retainedSIDs != nil {
		// Only saved REPLACE SIDs waited for adoption. No GR timer
		// protects the ones that boot export did not take back.
		r := bc.retainedSIDs
		r.Sweep()
		if pending := r.Pending(); pending != 0 {
			retry := export.NewSweepRetrier(func() (int, int) { return r.Sweep(), r.Pending() }, lg)
			retry.Pending(pending)
			cleanups = append(cleanups, retry.Stop)
		}
	}
	finishBootServiceSIDs(bc, locatorMgr)
	if restartSync != nil {
		waits, holdUntilTimeout := resolveRestartWaits(ctx, peerPlan.allPeers, peerPlan.allPeerGroups, bc.session, lg)
		restartSync.Configure(waits, holdUntilTimeout)
		// Stopped first on shutdown, so no sweep runs while the daemon
		// tears down: what is left is the next run's to sweep. Armed only
		// now that the exporter has taken back the SIDs it keeps, since the
		// sweep removes the others.
		cleanups = append(cleanups, restartSync.Stop, bc.sweepRetry.Stop)
		restartSync.Arm()
	}
	committed = true
	return runCleanups, nil
}

// markInstalledSIDs keeps the installed SIDs' functions from new
// allocations. Without graceful restart every stale exporter SID is swept at
// once, and the ones that could not be removed are tried again by the
// returned retrier (nil when none are left), which the caller stops; with
// graceful restart both stale L3 and stale L2 service SIDs wait for
// newRestartSync's sweep after End-of-RIB. An exporter SID outside every
// registered locator is swept only with BGP on and graceful restart off:
// under graceful restart RetainSIDs' sweep removes it, and without BGP the
// config's locators are not registered, so it may be one of theirs.
func markInstalledSIDs(ops export.InstalledSIDOps, locs *locator.Manager, bgpEnabled, gracefulRestart bool, lg *zap.Logger) (*export.InstalledSIDs, *export.SweepRetrier) {
	installed := export.MarkInstalledSIDs(ops, locs, lg)
	if !bgpEnabled || gracefulRestart {
		installed.KeepUnbound()
	}
	if gracefulRestart {
		return installed, nil
	}
	installed.SweepStale()
	pending := installed.Pending()
	if pending == 0 {
		return installed, nil
	}
	retry := export.NewSweepRetrier(func() (int, int) { return installed.SweepStale(), installed.Pending() }, lg)
	retry.Pending(pending)
	return installed, retry
}

// newRestartSync builds what removes the forwarding state the earlier run
// left, under graceful restart: the applier's and the exporter's, once every
// neighbor sent the End-of-RIB marker of each graceful restart family it is
// configured with, or settings.graceful_restart.restart_time_sec after the
// start is complete (Arm). It then calls decided, for the control-plane
// plugins' restored headends.
// Nil without graceful restart.
func newRestartSync(cfg *config.Config, bc *bgpComponents, decided func(), lg *zap.Logger) *apply.RestartSync {
	gr := cfg.Setting.GracefulRestart
	if !gr.Enabled {
		return nil
	}
	bc.sweepRetry = export.NewSweepRetrier(func() (int, int) { return sweepEarlierSIDs(bc) }, lg)
	sweep := func(reason string, elapsed time.Duration) {
		res, err := bc.applier.SweepRetained()
		sids, pending := sweepEarlierSIDs(bc)
		lg.Info("graceful restart: removed the forwarding state of the earlier run that BGP did not deliver again",
			zap.String("reason", reason), zap.Duration("after", elapsed),
			zap.Int("vpn_triggers", res.Triggers), zap.Int("vpn_groups", res.Groups),
			zap.Int("evpn_fdb", res.EVPNFDB), zap.Int("evpn_peers", res.EVPNPeers),
			zap.Int("evpn_groups", res.EVPNGroups), zap.Int("evpn_segments_held", res.EVPNSegments),
			zap.Int("sr_policies", res.SRPolicies),
			zap.Int("mup_downlinks", res.MUPDownlinks), zap.Int("mup_uplinks", res.MUPUplinks),
			zap.Int("svi_neighbors", res.SVINeighbors),
			zap.Int("unicast_routes", res.Unicast), zap.Int("service_sids", sids),
			zap.Int("service_sids_pending", pending), zap.Int("failed", res.Failed))
		bc.sweepRetry.Pending(pending)
		if err != nil {
			lg.Warn("graceful restart: some of the earlier run's forwarding state could not be removed", zap.Error(err))
		}
		// The plugins' restored headends go at the replay this owes them,
		// or 5 s from now.
		decided()
	}
	return apply.NewDeferredRestartSync(time.Duration(gr.RestartTimeSec)*time.Second, sweep, lg)
}

// sweepEarlierSIDs removes the earlier run's service SIDs nothing took back,
// and reports how many it removed and how many are left to try again.
func sweepEarlierSIDs(bc *bgpComponents) (removed, pending int) {
	removed = bc.retainedSIDs.Sweep() + bc.installedSIDs.SweepStale()
	return removed, bc.retainedSIDs.Pending() + bc.installedSIDs.Pending()
}

type peerStatusLister interface {
	PeerStatuses(ctx context.Context) ([]bgp.PeerStatus, error)
}

func resolveRestartWaits(
	ctx context.Context,
	peers []bgp.PeerConfig,
	peerGroups []bgp.PeerGroupConfig,
	lister peerStatusLister,
	lg *zap.Logger,
) ([]apply.RestartPeer, bool) {
	resolvedByIface := make(map[string]string)
	if lister != nil && hasUnnumberedPeerConfig(peers) {
		statuses, err := lister.PeerStatuses(ctx)
		if err != nil {
			lg.Warn("graceful restart: list resolved unnumbered peers failed; holding retained state until restart timer expires",
				zap.Error(err))
		} else {
			for _, st := range statuses {
				if st.NeighborInterface != "" && st.Neighbor != "" {
					resolvedByIface[st.NeighborInterface] = st.Neighbor
				}
			}
		}
	}
	return restartWaits(peers, peerGroups, func(iface string) string {
		return resolvedByIface[iface]
	}, lg)
}

func hasUnnumberedPeerConfig(peers []bgp.PeerConfig) bool {
	for _, p := range peers {
		if p.NeighborInterface != "" {
			return true
		}
	}
	return false
}

// restartWaits returns, for each neighbor, the graceful restart families it is
// configured with (inheriting PeerGroup families or transport defaults when
// omitted), plus holdUntilTimeout when any GR-capable peer could not be
// resolved to a concrete peer address yet (e.g. a pending unnumbered peer
// whose link is down at boot). A neighbor with no GR families, or one shut
// down by admin_down, is skipped so it cannot hold the sweep back: it opens
// no session and sends no End-of-RIB.
func restartWaits(
	peers []bgp.PeerConfig,
	peerGroups []bgp.PeerGroupConfig,
	resolveUnnumbered func(iface string) string,
	lg *zap.Logger,
) ([]apply.RestartPeer, bool) {
	pgIndex := make(map[string]bgp.PeerGroupConfig, len(peerGroups))
	for _, pg := range peerGroups {
		pgIndex[pg.Name] = pg
	}
	var waits []apply.RestartPeer
	holdUntilTimeout := false
	for _, p := range peers {
		if p.AdminDown {
			continue
		}
		fams := effectiveRestartFamilies(p, pgIndex)
		if len(fams) == 0 {
			continue
		}
		rawAddr := p.Neighbor
		if p.NeighborInterface != "" {
			if resolveUnnumbered != nil {
				rawAddr = resolveUnnumbered(p.NeighborInterface)
			}
			if rawAddr == "" {
				lg.Info("graceful restart: unnumbered peer neighbor not resolved yet; holding retained state until restart timer expires",
					zap.String("neighbor_interface", p.NeighborInterface))
				holdUntilTimeout = true
				continue
			}
		}
		addr, err := netip.ParseAddr(rawAddr)
		if err != nil {
			lg.Warn("graceful restart: neighbor address does not parse; holding retained state until restart timer expires",
				zap.String("neighbor", rawAddr), zap.String("neighbor_interface", p.NeighborInterface), zap.Error(err))
			holdUntilTimeout = true
			continue
		}
		waits = append(waits, apply.RestartPeer{Peer: addr, Families: fams})
	}
	return waits, holdUntilTimeout
}

func effectiveRestartFamilies(p bgp.PeerConfig, pgIndex map[string]bgp.PeerGroupConfig) []bgp.Family {
	grFams := apply.GracefulRestartFamilies
	if p.GracefulRestart != nil && len(p.GracefulRestart.Families) > 0 {
		grFams = p.GracefulRestart.Families
	}
	peerFams := effectivePeerConfigFamilies(p, pgIndex)
	var fams []bgp.Family
	for _, f := range peerFams {
		if slices.Contains(grFams, f) && !slices.Contains(fams, f) {
			fams = append(fams, f)
		}
	}
	return fams
}

func effectivePeerConfigFamilies(p bgp.PeerConfig, pgIndex map[string]bgp.PeerGroupConfig) []bgp.Family {
	if len(p.Families) > 0 {
		return p.Families
	}
	if p.PeerGroup != "" {
		if pg, ok := pgIndex[p.PeerGroup]; ok && len(pg.Families) > 0 {
			return pg.Families
		}
	}
	if p.NeighborInterface != "" {
		return []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast}
	}
	if addr, err := netip.ParseAddr(p.Neighbor); err == nil && addr.Unmap().Is4() {
		return []bgp.Family{bgp.FamilyIPv4Unicast}
	}
	return []bgp.Family{bgp.FamilyIPv6Unicast}
}

func startBGPExporters(
	ctx context.Context,
	cfg *config.Config,
	vin *vinbero.Vinbero,
	vrfBgpMgr *vrfbgp.Manager,
	bc *bgpComponents,
	lg *zap.Logger,
) ([]func(), error) {
	var cleanups []func()
	// MAC Mobility: a MAC the FDB watcher sees on a local port takes the
	// place of the entry a received RT2 installed for it, and the EVPN
	// exporter advertises it with the sequence number the applier raised.
	// The cleanups run in reverse, so the claimer is detached before the
	// applier closes (its Close was appended earlier).
	if bc.applier != nil {
		vin.GetFDBWatcher().SetLocalMACClaimer(bc.applier)
		cleanups = append(cleanups, func() { vin.GetFDBWatcher().SetLocalMACClaimer(nil) })
		if bc.evpnExporter != nil {
			bc.evpnExporter.SetMACMobility(bc.applier)
		}
	}
	// Auto-advertise (VPN and underlay) started before the neighbors were
	// added (startAutoAdvertiseThenPeers).
	// EVPN RT2 auto-advertise: feed the FDBWatcher's local MAC events to the
	// EVPN exporter. The sink is set here, after the FDBWatcher has already
	// started (StartFDBWatcher, above), so MACs present at that boot replay
	// of the existing FDB are NOT captured; VrfBridgeAttach / VrfBgpBind and
	// the boot pass below replay the existing FDB via the coordinator.
	if bc.evpnExporter != nil {
		automatic, ordinary, err := startEVPNExporterInputs(bc.evpnExporter,
			vin.GetResourceManager().EthernetSegments(),
			func() error { return vin.L2Circuits().SetCircuitSink(bc.evpnExporter) })
		if err != nil {
			return cleanups, err
		}
		vin.GetFDBWatcher().SetMACSink(bc.evpnExporter)
		if nw := vin.GetNeighWatcher(); nw != nil {
			nw.SetNeighSink(bc.evpnExporter)
		}
		// Teardown ordering: detach both sinks BEFORE Close so an in-flight FDB
		// or neighbor event cannot re-advertise a MAC/host after Close has
		// withdrawn it. Close also empties the BD table, so any callback that
		// still races in is a no-op (unknown BD); the detach makes that the
		// common case rather than relying on it. Close (withdraw RT1 through RT4 +
		// release SIDs) runs before the BGP session drops, like exporter.Stop
		// above (LIFO).
		gracefulRestart := cfg.Setting.GracefulRestart.Enabled
		cleanups = append(cleanups, func() {
			_ = vin.L2Circuits().SetCircuitSink(nil)
			vin.GetFDBWatcher().SetMACSink(nil)
			if nw := vin.GetNeighWatcher(); nw != nil {
				nw.SetNeighSink(nil)
			}
			if gracefulRestart {
				bc.evpnExporter.Detach()
				return
			}
			bc.evpnExporter.Close()
		})
		// EVPN auto-advertise for boot-provisioned bridge domains: the runtime
		// paths (VrfBridgeAttach / commitBinding) never ran for facets that
		// came from the state file or the config, so enable them here. This
		// must run after startBGPSpeaker (the RT3 push needs a started session;
		// one that fails waits for the next bind) and after SetMACSink above (the FDB
		// replay reaches the exporter only once the sink is wired).
		var exporting []vrfbgp.Binding
		for _, b := range vrfBgpMgr.List() {
			if len(b.ExportRTsForFamily(bgp.FamilyEVPN)) > 0 {
				exporting = append(exporting, b)
			}
		}
		bc.resumeEthernetSegments(automatic, lg)
		bc.evpnCoord.EnableOrWarn(exporting...)
		// Both kinds defer their RFC wait until peers start.
		bc.resumeEthernetSegments(ordinary, lg)
		// LIFO: join before detaching sinks or stopping the speaker.
		cleanups = append(cleanups, bc.evpnExporter.StartMACRepair(ctx), bc.evpnExporter.StartRT4Retry(ctx))
	} else {
		bc.resumeEthernetSegments(vin.GetResourceManager().EthernetSegments(), lg)
	}
	return cleanups, nil
}

func startEVPNExporterInputs(
	e *export.EVPNExporter,
	recs []netresource.ManagedEthernetSegment,
	circuits func() error,
) (automatic, ordinary []netresource.ManagedEthernetSegment, err error) {
	for _, r := range recs {
		if r.AutoESIRoutes {
			automatic = append(automatic, r)
		} else {
			ordinary = append(ordinary, r)
		}
	}
	// A missing snapshot leaves RT4 configuration-driven until retry. An
	// existing automatic segment has no A-D coverage without known ACs.
	return automatic, ordinary, e.StartSegmentInputs(false, circuits)
}

// exporterStopper is the shutdown surface of the auto-advertise exporter.
type exporterStopper interface {
	Stop()
	Detach()
}

// autoAdvertiser is the auto-advertise exporter as startAutoAdvertiseThenPeers
// uses it. *export.Exporter satisfies it.
type autoAdvertiser interface {
	Start(ctx context.Context) error
	WaitInitialReplay(ctx context.Context, bound time.Duration) bool
	exporterStopper
}

// autoAdvertiseReplayBound bounds the wait for auto-advertise's first
// advertisement of the VRF-local routes before the neighbors are added. It
// normally takes milliseconds: a listing of the VRF tables and one AddPath
// per route.
const autoAdvertiseReplayBound = 5 * time.Second

// pluginRestorer is the part of *cplane.Manager the start restores the
// stored control-plane plugins through.
type pluginRestorer interface {
	Restore(ctx context.Context) error
	WaitRestored(ctx context.Context, bound time.Duration) bool
}

// startPluginsAutoAdvertiseThenPeers brings back the control-plane plugins
// an earlier run was running, waits at most bound until each has applied
// its first declaration, and only then starts auto-advertise and adds the
// neighbors (startAutoAdvertiseThenPeers). A VRF bound to a plugin's
// endpoint behavior is advertised only once the plugin serves its SID, so
// with the plugins restored after the neighbors, a neighbor could get this
// node's End-of-RIB before that route and drop it until it came back. A
// plugin that fails to restore is logged and skipped inside Restore:
// refusing to finish starting because one plugin is broken would turn a
// plugin problem into an outage. A plugin slower than bound is logged and
// the start goes on; its routes then follow the End-of-RIB.
func startPluginsAutoAdvertiseThenPeers(ctx context.Context, r pluginRestorer, e autoAdvertiser, gracefulRestart bool,
	bound time.Duration, addPeers func() error, lg *zap.Logger) (func(), error) {
	if err := r.Restore(ctx); err != nil {
		lg.Warn("restoring control-plane plugins", zap.Error(err))
	}
	if !r.WaitRestored(ctx, bound) {
		lg.Warn("restored control-plane plugins have not applied their declarations yet; going on with the start",
			zap.Duration("waited", bound))
	}
	return startAutoAdvertiseThenPeers(ctx, e, gracefulRestart, bound, addPeers, lg)
}

// startAutoAdvertiseThenPeers starts auto-advertise (e, nil when it is off),
// waits until it has advertised the VRF-local and underlay routes there are
// now, at most bound, and only then adds the neighbors (addPeers). A
// neighbor that connected first could get this speaker's initial update
// without them, and under graceful restart its End-of-RIB right after: a
// helper then removes the routes it held stale for this node until they
// arrive, and traffic to them is lost meanwhile (RFC 4724 §4.1: the
// restarting speaker sends End-of-RIB once its initial update is done). The
// local paths go into the rib with no neighbor yet, and the demux, already
// subscribed, drops them as local. The returned cleanup stops e (Detach
// under graceful restart, which leaves its routes and SIDs to the next run);
// it is returned with an addPeers error too, for the caller to unwind.
func startAutoAdvertiseThenPeers(ctx context.Context, e autoAdvertiser, gracefulRestart bool, bound time.Duration,
	addPeers func() error, lg *zap.Logger) (func(), error) {
	var cleanup func()
	if e != nil {
		if err := e.Start(ctx); err != nil {
			return nil, fmt.Errorf("start auto-advertise: %w", err)
		}
		cleanup = exporterShutdown(e, gracefulRestart)
		if !e.WaitInitialReplay(ctx, bound) {
			lg.Warn("auto-advertise has not advertised the VRF-local routes yet; adding the BGP neighbors anyway",
				zap.Duration("waited", bound))
		}
	}
	if err := addPeers(); err != nil {
		return cleanup, fmt.Errorf("start BGP: %w", err)
	}
	return cleanup, nil
}

// exporterShutdown is the exporter's step of the BGP teardown: Stop
// withdraws its routes and removes their SIDs, as it always has; under
// graceful restart Detach leaves both for the restarted daemon.
func exporterShutdown(e exporterStopper, gracefulRestart bool) func() {
	if gracefulRestart {
		return e.Detach
	}
	return e.Stop
}

// startBGPSpeaker brings up the in-process BGP speaker, without neighbors
// and without its listener (addBGPPeersThenListen).
func startBGPSpeaker(ctx context.Context, session bgp.Session, cfg config.BGPConfig) error {
	return session.Start(ctx, bgp.GlobalConfig{
		LocalASN:       cfg.Global.LocalASN,
		RouterID:       cfg.Global.RouterID,
		ListenPort:     cfg.Global.ListenPort,
		DeferListen:    true,
		OpaqueFamilies: opaqueFamilySpecs(cfg.Global.OpaqueFamilies),
	})
}

func opaqueFamilySpecs(in []config.BGPOpaqueFamilyConfig) []bgp.OpaqueFamilySpec {
	if len(in) == 0 {
		return nil
	}
	out := make([]bgp.OpaqueFamilySpec, 0, len(in))
	for _, f := range in {
		out = append(out, bgp.OpaqueFamilySpec{
			Name:            bgp.Family(f.Name),
			AFI:             f.AFI,
			SAFI:            f.SAFI,
			FixedLen:        f.FixedLen,
			HeaderBeforeLen: f.HeaderBeforeLen,
			LengthFieldLen:  f.LengthFieldLen,
			KeyBytes:        f.KeyBytes,
			HasRD:           f.HasRD,
			RDOffset:        f.RDOffset,
		})
	}
	return out
}

func registerConfigOpaqueFamilies(in []config.BGPOpaqueFamilyConfig, bgpEnabled bool, lg *zap.Logger) error {
	warned := false
	for _, spec := range opaqueFamilySpecs(in) {
		// Before BGP-LS support a daemon without a speaker accepted this
		// name. Keep the declaration inactive across upgrades.
		if !bgpEnabled && spec.Name == bgp.FamilyLS {
			if !warned {
				lg.Warn("ignoring opaque family ls while BGP is disabled. Rename it before enabling BGP because ls names BGP-LS")
				warned = true
			}
			continue
		}
		if err := bgp.RegisterOpaqueFamily(spec); err != nil {
			return err
		}
	}
	return nil
}

// gracefulRestartFamilies returns the families enabled for Graceful Restart:
// cfg.Setting.GracefulRestart.Families when explicitly configured, otherwise
// all built-in GracefulRestartFamilies plus any configured opaque BGP families.
func gracefulRestartFamilies(cfg *config.Config) []bgp.Family {
	if len(cfg.Setting.GracefulRestart.Families) > 0 {
		out := make([]bgp.Family, 0, len(cfg.Setting.GracefulRestart.Families))
		for _, raw := range cfg.Setting.GracefulRestart.Families {
			fam := bgp.Family(strings.TrimSpace(raw))
			if parsed, err := bgp.ParseFamily(raw); err == nil {
				fam = parsed
			}
			if fam != "" && !slices.Contains(out, fam) {
				out = append(out, fam)
			}
		}
		return out
	}
	out := slices.Clone(apply.GracefulRestartFamilies)
	for _, spec := range cfg.BGP.Global.OpaqueFamilies {
		fam := bgp.Family(spec.Name)
		if fam != "" && !slices.Contains(out, fam) {
			out = append(out, fam)
		}
	}
	return out
}

// longLivedGRFamilies returns the families enabled for RFC 9494 LLGR:
// cfg.Setting.GracefulRestart.LongLived.Families when configured (intersected
// with grFams), otherwise all grFams.
func longLivedGRFamilies(cfg *config.Config, grFams []bgp.Family) []bgp.Family {
	llgr := cfg.Setting.GracefulRestart.LongLived
	if !llgr.Enabled {
		return nil
	}
	if len(llgr.Families) == 0 {
		return slices.Clone(grFams)
	}
	out := make([]bgp.Family, 0, len(llgr.Families))
	for _, raw := range llgr.Families {
		fam := bgp.Family(strings.TrimSpace(raw))
		if parsed, err := bgp.ParseFamily(raw); err == nil {
			fam = parsed
		}
		if fam != "" && slices.Contains(grFams, fam) && !slices.Contains(out, fam) {
			out = append(out, fam)
		}
	}
	return out
}

// bgpPeerConfigs reads the neighbors of the config. Under graceful restart
// each negotiates it for apply.GracefulRestartFamilies and any configured
// opaque families, and restarted sets the Restart State and Forwarding State
// bits: the pinned maps an earlier run left were found, so the forwarding
// state survived.
func bgpPeerConfigs(cfg *config.Config, restarted bool, lg *zap.Logger) ([]bgp.PeerConfig, error) {
	gr := buildBootGR(cfg, restarted)
	peers := make([]bgp.PeerConfig, 0, len(cfg.BGP.Peers))
	for _, p := range cfg.BGP.Peers {
		label := p.Neighbor
		if label == "" {
			label = p.NeighborInterface
		}
		if (strings.TrimSpace(p.Neighbor) == "") == (strings.TrimSpace(p.NeighborInterface) == "") {
			return nil, fmt.Errorf("peer %q: exactly one of neighbor or neighbor_interface must be set", label)
		}
		families := make([]bgp.Family, 0, len(p.Families))
		for _, f := range p.Families {
			fam, err := bgp.ParseFamily(f)
			if err != nil {
				return nil, fmt.Errorf("peer %s: %w", label, err)
			}
			families = append(families, fam)
		}
		peerAuth, err := configPeerAuth(p.Auth, lg, zap.String("neighbor", label))
		if err != nil {
			return nil, fmt.Errorf("peer %s auth: %w", label, err)
		}
		neighbor := ""
		iface := strings.TrimSpace(p.NeighborInterface)
		if iface == "" {
			neighbor = canonicalBootAddr(p.Neighbor)
		} else if err := bgp.ValidateInterfaceName(iface); err != nil {
			return nil, fmt.Errorf("peer %s: %w", label, err)
		}
		peers = append(peers, bgp.PeerConfig{
			Neighbor:          neighbor,
			NeighborInterface: iface,
			PeerGroup:         strings.TrimSpace(p.PeerGroup),
			PeerASN:           p.PeerASN,
			Description:       p.Description,
			LocalAddress:      p.LocalAddress,
			RemotePort:        uint16(p.RemotePort),
			HoldTimeSec:       p.HoldTimeSec,
			KeepaliveSec:      p.KeepaliveSec,
			Families:          families,
			Passive:           p.Passive,
			PassiveSet:        p.PassiveSet,
			EbgpMultihopSet:   p.EbgpMultihopSet,
			AddPathsSet:       p.AddPathsSet,
			ConnectRetrySec:   p.ConnectRetrySec,
			AddPathsReceive:   p.AddPathsReceive,
			EbgpMultihop:      uint8(p.EbgpMultihop),
			AdminDown:         p.AdminDown,
			GracefulRestart:   gr,
			Auth:              peerAuth,
			Bfd:               configPeerBfd(p.Bfd),
		})
	}
	return peers, nil
}

// peerListener is the part of the speaker addBGPPeersThenListen drives.
// *gobgp.Session satisfies it.
type peerListener interface {
	AddPeer(ctx context.Context, p bgp.PeerConfig) error
	StartListening(ctx context.Context) error
}

// warnPassiveGracefulRestart logs one warning for each neighbor that is
// passive and negotiates graceful restart for at least one of its families
// (the families whose forwarding state the neighbor keeps for this node, as
// the capability lists them), and for each dynamic neighbor range whose
// peer group does: this node never connects to a range neighbor. passive
// and the families count as the neighbor gets them, from its peer group or
// by default. After a restart such a session comes back only when the
// neighbor (the helper) connects, and some helpers do not connect while
// they wait for a restarting peer: the session then stays down until their
// wait, the Restart Time this node advertises, is over, and by then this
// node may have removed the earlier run's state for the neighbor's routes
// (settings.graceful_restart.restart_time_sec).
func warnPassiveGracefulRestart(peers []bgp.PeerConfig, peerGroups []bgp.PeerGroupConfig, ranges []bgp.DynamicNeighborConfig, lg *zap.Logger) {
	pgIndex := make(map[string]bgp.PeerGroupConfig, len(peerGroups))
	for _, pg := range peerGroups {
		pgIndex[pg.Name] = pg
	}
	for _, p := range peers {
		if !p.Passive && (p.PassiveSet || !pgIndex[p.PeerGroup].Passive) {
			continue
		}
		warnPassiveGRNeighbor(p, pgIndex, zap.String("neighbor", p.Key()), lg)
	}
	for _, dn := range ranges {
		// With no group families, the range supplies the transport
		// address for the same unicast default as a numbered peer.
		pg, ok := pgIndex[dn.PeerGroup]
		prefix, err := netip.ParsePrefix(dn.Prefix)
		if !ok || err != nil {
			continue
		}
		member := bgp.PeerConfig{Neighbor: prefix.Addr().String(), PeerGroup: pg.Name, GracefulRestart: pg.GracefulRestart}
		warnPassiveGRNeighbor(member, pgIndex, zap.String("dynamic_neighbor_prefix", dn.Prefix), lg)
	}
}

// warnPassiveGRNeighbor logs the warning of warnPassiveGracefulRestart for
// p, which this node does not connect to, when it negotiates graceful
// restart for one of its families.
func warnPassiveGRNeighbor(p bgp.PeerConfig, pgIndex map[string]bgp.PeerGroupConfig, who zap.Field, lg *zap.Logger) {
	if p.GracefulRestart == nil || len(effectiveRestartFamilies(p, pgIndex)) == 0 {
		return
	}
	lg.Warn("graceful restart with a passive neighbor: after a restart this node waits for the neighbor to connect, "+
		"and some helpers do not connect while they wait for a restarting peer, so the session can stay down "+
		"until the Restart Time is over",
		who,
		zap.Uint32("restart_time_sec", p.GracefulRestart.RestartTimeSec))
}

// addBGPPeersThenListen registers every neighbor with the started speaker,
// and only then opens its listen port, which startBGPSpeaker left closed.
// A neighbor that connects earlier is refused by the kernel and tries again
// on its connect retry timer. An open port would accept the connection of a
// neighbor not added yet and close it, and some speakers (FRR among them)
// wait about 30 seconds before they connect again after that. Under
// graceful restart that can outlast the wait for their routes
// (settings.graceful_restart.restart_time_sec): this node then removes the
// forwarding state the earlier run learned from them just before they send
// it again, and traffic to those routes stops until it is back. Peer FSMs run
// asynchronously; this returns once they are configured, not once they
// reach ESTABLISHED.
func addBGPPeersThenListen(ctx context.Context, session peerListener, peers []bgp.PeerConfig) error {
	for _, p := range peers {
		if err := session.AddPeer(ctx, p); err != nil {
			return err
		}
	}
	return session.StartListening(ctx)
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
	if err := reservePinnedVRFIDs(pinned, mgr); err != nil {
		return err
	}
	declared, held, err := ensureRestoredBindingVRFs(cfg, bindingVRFs, bgpEnabled, mgr, resMgr)
	if err != nil {
		return err
	}
	if err := seedAndLoadVRFs(cfg, mgr, resMgr, lg); err != nil {
		return err
	}
	return finalizeRestoredVRFs(declared, held, mgr, prog, pinned, resMgr, store, lg)
}

func reservePinnedVRFIDs(pinned vrfKeyedMaps, mgr *vrf.Manager) error {
	if pinned == nil {
		return nil
	}
	highest, err := pinned.HighestVRFIDInUse()
	if err != nil {
		return fmt.Errorf("vrf: read the vrf_ids the pinned maps hold: %w", err)
	}
	if err := mgr.ReserveIDsThrough(highest); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	return nil
}

func ensureRestoredBindingVRFs(cfg config.VRFsConfig, bindingVRFs []string, bgpEnabled bool, mgr *vrf.Manager, resMgr *netresource.ResourceManager) ([]string, []string, error) {
	declared := make([]string, 0, len(bindingVRFs)+len(cfg.Entries))
	for _, name := range bindingVRFs {
		declared = append(declared, name)
		// vrfbgp.Manager.Bind ensures the same name later and refuses an
		// empty one.
		if bgpEnabled && name != "" {
			if _, err := mgr.Ensure(name); err != nil {
				return nil, nil, fmt.Errorf("bgp.vrf_bindings %q: %w", name, err)
			}
		}
	}
	// The bindings saved from the API keep their VRFs, with the ids they
	// had, without making them config VRFs.
	held := savedBindingVRFs(resMgr)
	for _, name := range held {
		if _, err := mgr.Ensure(name); err != nil {
			return nil, nil, fmt.Errorf("runtime_vrf_bindings %q: %w", name, err)
		}
	}
	for _, v := range cfg.Entries {
		declared = append(declared, v.Name)
	}
	return declared, held, nil
}

func seedAndLoadVRFs(cfg config.VRFsConfig, mgr *vrf.Manager, resMgr *netresource.ResourceManager, lg *zap.Logger) error {
	if err := seedVrfDevices(resMgr, mgr); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := seedVrfBridges(resMgr, mgr, cfg, lg); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := seedVrfIRBs(resMgr, mgr); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if err := loadVRFs(cfg, mgr, resMgr, resMgr, netresource.BootIRBOps{ResourceManager: resMgr}, lg); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	return restoreVRFPolicy(cfg, mgr, resMgr, lg)
}

func finalizeRestoredVRFs(declared, held []string, mgr *vrf.Manager, prog vrf.Programmer, pinned vrfKeyedMaps, resMgr *netresource.ResourceManager, store vrfStateStore, lg *zap.Logger) error {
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
	if resMgr != nil {
		// Every reconcile from here on, this first one included, keeps the
		// l3mdev ip rule for the VRFs with ACs.
		mgr.SetL3mdevRuleKeeper(resMgr)
	}
	if err := mgr.Reconcile(vrf.ResolveByName, prog); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	lg.Info("VRF ingress classification programmed", zap.Int("vrfs", len(mgr.List())))
	return nil
}

// purgeEarlierBGPState removes, before the data plane is attached, what an
// earlier run's BGP applier left in the pinned maps. First the entries of
// every ASN a BGP applier's owner records that no applier of this run
// sweeps (purgeEarlierBGPASNs): every ASN when BGP is disabled, the others
// than localASN when local_asn changed. They would keep forwarding with no
// session to withdraw them, the operator's commands cannot remove them, and
// they refuse this run's writes and removals for the same prefix, MAC or
// peer. Then, with BGP enabled and graceful restart off, those of localASN
// (purgeBGPHeadends, purgeBGPEVPN); with graceful restart on, localASN's
// current-layout entries stay for the restarted applier to adopt and sweep
// after End-of-RIB, while earlier-layout flood-range ES peers of localASN
// and unowned ES peers of either layout (and their FDB pointers) go before
// CheckBdPeerLayout; with BGP disabled, the learned MACs that point at a
// removed peer (purgeDanglingLearnedFDB).
func purgeEarlierBGPState(ops apply.PurgeOps, bgpEnabled bool, localASN uint32, gracefulRestart bool, lg *zap.Logger) error {
	if err := purgeEarlierBGPASNs(ops, bgpEnabled, localASN, lg); err != nil {
		return err
	}
	if !bgpEnabled {
		return purgeDanglingLearnedFDB(ops, lg)
	}
	if gracefulRestart {
		return purgeESPeersBeforeRestart(ops, localASN, lg)
	}
	if err := purgeBGPHeadends(ops, localASN, false, lg); err != nil {
		return err
	}
	return purgeBGPEVPN(ops, localASN, lg)
}

// purgeEarlierSVINeighbors removes, before the BGP session starts, the SVI
// neighbours an earlier run's applier wrote for remote RT2 MAC+IP routes
// (apply.PurgeEarlierRunSVINeighbors) on the bridge of every VRF: the
// bridges of the state file and of the config, the only devices the
// applier writes them on. Nothing else removes them once the bridge has no
// IRB, or once BGP is disabled. With BGP enabled and graceful restart, a
// bridge with an IRB keeps them: the applier, made with the same two
// settings, inventories them and removes those not received again
// (Applier.SweepRetained). A failure is a warning: the neighbours left
// answer ARP and ND for hosts that may have gone, and the next start
// removes them.
func purgeEarlierSVINeighbors(ops apply.SVINeighPurgeOps, vrfs []vrf.VRF, bgpEnabled, gracefulRestart bool, lg *zap.Logger) {
	n, err := apply.PurgeEarlierRunSVINeighbors(ops, earlierRunSVIs(vrfs, bgpEnabled && gracefulRestart))
	if err != nil {
		lg.Warn("an earlier run's SVI neighbours were not all removed; the next start removes them", zap.Error(err))
	}
	if n > 0 {
		lg.Info("removed the SVI neighbours an earlier run installed for remote RT2 MAC+IP routes", zap.Int("entries", n))
	}
}

// earlierRunSVIs returns the ifindexes of the VRF bridges, without those
// with an IRB when keepIRB is set. A bridge is the facet of one VRF only.
func earlierRunSVIs(vrfs []vrf.VRF, keepIRB bool) []int {
	var out []int
	for _, v := range vrfs {
		if v.Bridge == nil || v.Bridge.Ifindex == 0 || (keepIRB && v.IRB != nil) {
			continue
		}
		out = append(out, int(v.Bridge.Ifindex))
	}
	return out
}

func purgeESPeersBeforeRestart(ops apply.EVPNPurgeOps, localASN uint32, lg *zap.Logger) error {
	n, err := apply.PurgeLegacyFloodRangeESPeers(ops, localASN, lg)
	if err != nil {
		return err
	}
	if n > 0 {
		lg.Info("removed obsolete Ethernet Segment peers and FDB entries before graceful restart",
			zap.Int("entries", n))
	}
	return nil
}

// purgeDanglingLearnedFDB removes, on a start with BGP disabled, the
// learned MACs that point at a peer no longer installed
// (apply.PurgeDanglingLearnedFDB), as the EVPN purge of a start with BGP
// does every time: if an earlier start removed the BGP applier's peers and
// then failed, no applier's owner is left to have purgeEarlierBGPASNs do
// it, and such a MAC would send known unicast to the next peer given the
// index. A failure is fatal.
func purgeDanglingLearnedFDB(ops apply.PurgeOps, lg *zap.Logger) error {
	n, err := apply.PurgeDanglingLearnedFDB(ops, lg)
	if err != nil {
		return err
	}
	if n > 0 {
		lg.Info("removed the learned MACs that point at a peer no longer installed", zap.Int("entries", n))
	}
	return nil
}

// purgeEarlierBGPASNs removes everything the BGP applier of each ASN wrote
// that this run's applier does not sweep (apply.PurgeBuiltinASN): with BGP
// enabled every ASN but localASN, with it disabled every ASN. It logs each
// ASN it removed entries of. Without graceful restart's exception: no
// applier of this run would sweep what is not delivered again. A failure
// is fatal.
func purgeEarlierBGPASNs(ops apply.PurgeOps, bgpEnabled bool, localASN uint32, lg *zap.Logger) error {
	asns, err := apply.BuiltinOwnerASNs(ops)
	if err != nil {
		return fmt.Errorf("find the entries of an earlier run's BGP applier: %w", err)
	}
	for _, asn := range asns {
		if bgpEnabled && asn == localASN {
			continue
		}
		n, err := apply.PurgeBuiltinASN(ops, asn, lg)
		if err != nil {
			return err
		}
		switch {
		case n == 0:
		case !bgpEnabled:
			lg.Info("removed the entries an earlier run's BGP applier wrote: BGP is disabled, so nothing would update or withdraw them",
				zap.Uint32("earlier_asn", asn), zap.Int("entries", n))
		default:
			lg.Info("removed the entries an earlier run's BGP applier wrote under another ASN; BGP installs them again as routes arrive",
				zap.Uint32("earlier_asn", asn), zap.Uint32("local_asn", localASN), zap.Int("entries", n))
		}
	}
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
//
// Under graceful restart (keepVPN) the VPN triggers stay and forward until
// BGP has delivered their routes again: the applier keeps them as the
// earlier run's state and sweeps what is not delivered again
// (apply.WithGracefulRestart). A binding changed while the daemon was down
// takes effect at that sweep. The MUP entries go as before
// (apply.PurgeBuiltinMUPHeadends).
func purgeBGPHeadends(ops apply.HeadendPurgeOps, localASN uint32, keepVPN bool, lg *zap.Logger) error {
	purge := apply.PurgeBuiltinHeadends
	if keepVPN {
		purge = apply.PurgeBuiltinMUPHeadends
	}
	n, err := purge(ops, localASN)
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
// configuration then does not black-hole silently. It also names the other
// member ports whose packets local SIDs take: their lookups then depend on
// the host's rules.
func warnVRFPorts(mgr *vrf.Manager, mapOps *bpf.MapOperations, lg *zap.Logger) {
	links, err := vrf.SnapshotLinks()
	if err != nil {
		lg.Warn("cannot check the VRF ports", zap.Error(err))
		return
	}
	warnVRFPortsOf(mgr, links, mapOps.HeadendL2Ports, lg)
}

// warnVRFPortsOf is warnVRFPorts on one snapshot of the links.
func warnVRFPortsOf(mgr *vrf.Manager, links vrf.Links, l2Ports func() ([]uint32, error), lg *zap.Logger) {
	mgr.WarnDevicesNotFoundByName(links, "", lg)
	mgr.WarnSIDPorts(links, lg)
	if !mgr.TablesClosed() {
		return
	}
	mgr.WarnMembersWithoutAC(links, "", lg)
	ports, err := l2Ports()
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

type neighSVIRegistrar interface {
	RegisterSVI(sviIfindex int, bdID uint16, ignoreIPs []netip.Addr, ignoreMAC net.HardwareAddr)
}

func watchIRBFacets(mgr *vrf.Manager, nw neighSVIRegistrar) error {
	if !mgr.RestoreDone() {
		return errors.New("vrf: the Neigh watcher registration ran before the VRF objects were restored")
	}
	for _, v := range mgr.List() {
		if v.Bridge == nil || v.IRB == nil {
			continue
		}
		var ignoreIPs []netip.Addr
		if v.IRB.AnycastIPv4 != "" {
			if p, err := netip.ParsePrefix(v.IRB.AnycastIPv4); err == nil {
				ignoreIPs = append(ignoreIPs, p.Addr().Unmap())
			}
		}
		if v.IRB.AnycastIPv6 != "" {
			if p, err := netip.ParsePrefix(v.IRB.AnycastIPv6); err == nil {
				ignoreIPs = append(ignoreIPs, p.Addr().Unmap())
			}
		}
		ignoreMAC, _ := net.ParseMAC(v.IRB.AnycastMAC)
		nw.RegisterSVI(int(v.Bridge.Ifindex), v.Bridge.BdID, ignoreIPs, ignoreMAC)
	}
	return nil
}

func resolveEVPNL3InputTarget(vrfBgpMgr *vrfbgp.Manager, ev bgp.RouteEvent) (string, uint16, bool) {
	hostFam := vrfbgp.EVPNL3HostFamily(ev.EVPN)
	targets, defaultAllow := vrfBgpMgr.ImportTargetsForEVPNL3(ev.EVPN.RTs, hostFam)
	if defaultAllow {
		return "", 0, true
	}
	// The applier installs a host route in no bridge-only VRF; an RT5 goes
	// to every VRF that imports it.
	for _, t := range targets {
		if hostFam == "" || !vrfBgpMgr.VRF().IsBridgeOnly(t.Name) {
			return t.Name, 0, true
		}
	}
	return "", 0, false
}

func loadVRFEntry(v config.VRFConfig, mgr *vrf.Manager, dev vrf.DeviceOps, br vrf.BridgeOps, lg *zap.Logger) error {
	if v.TableID != 0 {
		if _, err := mgr.CreateDevice(v.Name, vrf.Device{
			TableID:              v.TableID,
			Members:              v.Members,
			EnableL3mdevRule:     v.EnableL3mdevRule != nil && *v.EnableL3mdevRule,
			L3mdevRuleOptOut:     v.EnableL3mdevRule != nil && !*v.EnableL3mdevRule,
			NoUnreachableDefault: v.NoUnreachableDefault,
		}, dev); err != nil {
			return err
		}
	} else if len(v.Members) > 0 || v.EnableL3mdevRule != nil || v.NoUnreachableDefault {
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

// loadVRFs applies the config's vrfs: at boot: it sets the global policy and
// creates (or adopts) each VRF's kernel device and bridge and registers its
// access circuits. restoreVRFs programs the data-plane maps afterwards, where
// a config-declared interface that does not resolve is fatal (surfaced at
// startup, not silently dropped).
func loadVRFs(cfg config.VRFsConfig, mgr *vrf.Manager, dev vrf.DeviceOps, br vrf.BridgeOps, irbOps vrf.IRBOps, lg *zap.Logger) error {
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
	for _, s := range cfg.SharedMembers(vrf.ResolveByName) {
		lg.Warn("interface is in the members of more than one device in the config; it has one master, so the last of these lists takes it and the others lose it",
			zap.Strings("interface_names", s.Names), zap.Strings("members_lists", s.Lists))
	}
	for _, v := range cfg.Entries {
		if err := loadVRFEntry(v, mgr, dev, br, lg); err != nil {
			return err
		}
	}
	// Attach config IRB facets in a second pass after all VRF devices and bridges
	// exist so YAML entry ordering (e.g. EVI before its L3 VRF) does not matter.
	for _, v := range cfg.Entries {
		if v.IRB == nil {
			continue
		}
		if _, err := mgr.AttachIRB(v.Name, vrf.IRB{
			L3VRF:            v.IRB.L3VRF,
			AnycastMAC:       v.IRB.AnycastMAC,
			AnycastIPv4:      v.IRB.AnycastIPv4,
			AnycastIPv6:      v.IRB.AnycastIPv6,
			Mode:             v.IRB.Mode,
			ArpNdSuppression: v.IRB.ArpNdSuppression,
		}, irbOps); err != nil {
			if errors.Is(err, netresource.ErrIRBBridgeClosed) {
				// The bridge cannot be a gateway (a CNI L2 network
				// has it, or IPv6 is off on it; the error says
				// which): the rest of the node can still start.
				msg := "Not attaching the configured IRB: its bridge cannot carry a gateway (see the error)"
				if cur, ok := mgr.Get(v.Name); ok && cur.IRB != nil {
					msg = "The recorded IRB is not on its bridge, which cannot carry a gateway (see the error); fix the bridge or detach the IRB (vinbero vrf irb-detach)"
				}
				lg.Error(msg, zap.String("vrf", v.Name), zap.Error(err))
				continue
			}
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
			L3mdevRuleOptOut:     mv.L3mdevRuleOptOut,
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
// with bd_id 0 or a duplicated bd_id cannot seed a facet. Warn once per
// bridge here. The FDB watcher still registers every nonzero bd_id.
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
			lg.Warn("cannot restore a VRF bridge facet for bd_id 0. The FDB watcher skips this bridge and EVPN cannot advertise its MACs. Fix the state file",
				zap.String("bridge", mb.Name))
			continue
		}
		if counts[mb.BdID] > 1 {
			lg.Warn("multiple bridges share a bridge domain in the state file. All are watched in tc mode, with one link lookup per learned MAC deletion in this domain. "+
				"Skipping this VRF bridge facet prevents EVPN from advertising its MACs unless a facet is configured separately. Fix the state file",
				zap.String("bridge", mb.Name), zap.Uint16("bd_id", mb.BdID), zap.Int("bridge_count", counts[mb.BdID]))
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

// seedVrfIRBs mirrors persisted ManagedIRB records into the VRF manager after
// both VRF devices and bridges have been seeded.
func seedVrfIRBs(resMgr *netresource.ResourceManager, mgr *vrf.Manager) error {
	if resMgr == nil {
		return nil
	}
	bridgeOwner := make(map[string]string)
	for _, v := range mgr.List() {
		if v.Bridge != nil {
			bridgeOwner[v.Bridge.Name] = v.Name
		}
	}
	for _, mirb := range resMgr.ListIRBs() {
		owner := mirb.OwnerVRF
		if owner == "" {
			owner = bridgeOwner[mirb.BridgeName]
		}
		if _, err := mgr.SetIRB(owner, vrf.IRB{
			L3VRF:            mirb.L3VRF,
			AnycastMAC:       mirb.AnycastMAC,
			AnycastIPv4:      mirb.AnycastIPv4,
			AnycastIPv6:      mirb.AnycastIPv6,
			Mode:             mirb.Mode,
			ArpNdSuppression: mirb.ArpNdSuppression,
		}); err != nil {
			return fmt.Errorf("seed irb for bridge %q from state: %w (fix the entry in the netresource state file, settings.state_path, and restart)", mirb.BridgeName, err)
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
	behavior, err := vrfbgp.ParseEndpointBehavior(uint32(b.EndpointBehavior))
	if err != nil {
		return vrfbgp.Binding{}, err
	}
	var evpnRT5 vrfbgp.EVPNRT5Config
	if b.EVPNRT5 != nil {
		evpnRT5, err = vrfbgp.ParseEVPNRT5Config(vrfbgp.EVPNRT5Config{
			Enabled:   b.EVPNRT5.Enabled,
			UseDT46:   b.EVPNRT5.UseDT46,
			RouterMAC: b.EVPNRT5.RouterMAC,
		})
		if err != nil {
			return vrfbgp.Binding{}, err
		}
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
		EndpointBehavior:    behavior,
		EVPNRT5:             evpnRT5,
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
	behavior := locator.BehaviorClassic
	if lc.Behavior != "" {
		behavior, err = locator.ParseBehavior(lc.Behavior)
		if err != nil {
			return nil, err
		}
	}
	start, end := configFunctionAutoRange(lc, behavior)
	return &locator.Locator{
		Name:              lc.Name,
		Prefix:            prefix,
		BlockLen:          lc.BlockLen,
		NodeLen:           lc.NodeLen,
		FunctionLen:       lc.FunctionLen,
		ArgumentLen:       lc.ArgumentLen,
		Behavior:          behavior,
		FunctionAutoStart: start,
		FunctionAutoEnd:   end,
	}, nil
}

// configFunctionAutoRange returns the automatic range of a config locator:
// the default of its behavior when neither bound is written, no automatic
// allocation for 0 and 0 written out, and otherwise the bounds written. An
// unwritten bound, or one written as 0, takes 16 or 65534: earlier versions
// read a written 0 as unwritten, so a locator that names a bound keeps the
// range it had.
func configFunctionAutoRange(lc config.LocatorConfig, behavior locator.Behavior) (uint32, uint32) {
	s, e := lc.FunctionAutoStart, lc.FunctionAutoEnd
	if s == nil && e == nil {
		return locator.DefaultFunctionAutoRange(behavior, lc.FunctionLen)
	}
	if s != nil && e != nil && *s == 0 && *e == 0 {
		return 0, 0
	}
	start, end := locator.ClassicFunctionAutoStart, locator.ClassicFunctionAutoEnd
	if s != nil && *s != 0 {
		start = *s
	}
	if e != nil && *e != 0 {
		end = *e
	}
	return start, end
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
