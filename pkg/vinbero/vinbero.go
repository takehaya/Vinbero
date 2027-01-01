package vinbero

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/fibmode"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/netresource"
	"go.uber.org/zap"
)

type Vinbero struct {
	// stopSweep stops the SID hold sweep and waits for it (nil: none runs).
	stopSweep func()
	// sidHoldsEnded runs after a sweep ended a hold (SetSidHoldsEndedHook).
	sidHoldsEnded atomic.Pointer[func([]string)]
	// stopAuxRelease does the same for the aux index release.
	stopAuxRelease func()
	// stopBumRoutes and stopEncapNeigh stop the xdp BUM route watch and the
	// encapsulation next-hop keeper and wait for a rebuild or pass in
	// progress (nil: none runs).
	stopBumRoutes  func()
	stopEncapNeigh func()
	// stopFibMode stops the global FIB lookup mode watcher and waits for its
	// last write, the full lookup (nil: none runs).
	stopFibMode func()
	// stopUnreachableKeep stops the check of the VRF tables' unreachable
	// defaults and waits for it (nil: none runs).
	stopUnreachableKeep func()

	cfg      *config.Config
	obj      *bpf.BpfObjects
	mapOps   *bpf.MapOperations
	devices  []net.Interface // internal.devices, resolved at startup
	devMu    sync.Mutex      // guards attached and byIfindex
	attached map[string]*deviceAttachment
	// byIfindex holds the same attachments by the ifindex of their
	// interface, which a rename does not change (putAttachedLocked).
	byIfindex map[int]*deviceAttachment
	// formerNames holds attachments by the names their interfaces had
	// before renames vinberod followed, for AttachedIfindex; a name goes
	// once an attachment has it again or the attachment goes.
	formerNames map[string]*deviceAttachment
	devOps      deviceLinkOps // nil = the kernel; tests replace it
	stopWatch   func()        // stops WatchDevices; guarded by devMu
	// stopRedirectWatch stops WatchRedirectTargets; guarded by devMu.
	stopRedirectWatch func()
	// renameACs renames the runtime ACs of the devices whose renames
	// vinberod follows (SetACRenamer); nil renames none. Guarded by devMu.
	renameACs acRenamer
	ingress   *deviceIngress // set before the first attachment
	// bumDev is the device the tc BUM copies are cloned into; nil without
	// one (bum_copy_dev.go). Guarded by devMu.
	bumDev *bumCopyDev
	// bumNamed is the ifindex last written to tc_bum_copy_dev_map (0: the
	// copies go back into their AC). Guarded by devMu.
	bumNamed uint32
	// unsaved names the detached devices whose state write failed, so a
	// retried detach writes the state again instead of NOT_FOUND. Guarded
	// by devMu.
	unsaved map[string]bool
	// uncertainAttach records devices whose XDP link may still be attached
	// in the kernel after a failed detach, rollback, or reconcile (name ->
	// last known ifindex, or 0 if unknown). Guarded by devMu.
	uncertainAttach map[string]uint32
	fdbWatcher      *netlinkwatch.FDBWatcher
	neighWatcher    *netlinkwatch.NeighWatcher
	resMgr          *netresource.ResourceManager
	l2              *L2Circuits        // set by InitResourceManager
	es              *EthernetSegments  // set by InitResourceManager
	bumSync         *bpf.BumDevmapSync // nil unless a BD runs in xdp BUM mode

	// portFDB holds fdbWatcher once it runs, read by the link watcher,
	// which starts first. Tests replace it.
	portFDB atomic.Pointer[portMACs]
	// lostPorts holds the attached ports whose MACs were forgotten since
	// they stopped running (device_watch.go); stoppedPorts and gonePorts
	// the stopped and the deleted ones whose MACs are still to be
	// forgotten. Used only by the link watcher's goroutine.
	lostPorts    map[uint32]struct{}
	stoppedPorts map[uint32]struct{}
	gonePorts    map[uint32]struct{}
	flushFailed  bool // the last flush failed: only the sweep tries again

	// pins keeps the device links pinned under settings.graceful_restart;
	// nil otherwise. linkPinDir is where they are pinned, under the pin_maps
	// path; it is set whether or not pin_maps is on, so a start without
	// graceful restart detaches the links an earlier run left there.
	pins       linkPins
	linkPinDir string
	// gen names this load when it pinned objects of its own
	// (pinGeneration); "" otherwise.
	gen string
	// keepSegments is true when esi_map and esi_peer_map hold what the
	// earlier run's programs, still attached, forward with: the DF it
	// elected and the RT4 members it learned are kept until BGP has
	// delivered the RT4s again (EthernetSegments.KeptDF).
	keepSegments bool

	// rxOps is the kernel surface of the RX VLAN offload handling (nil:
	// the kernel; tests replace it). rxBook is what vinberod turned off
	// (rx_vlan.go); guarded by devMu.
	rxOps  rxVlanOps
	rxBook *rxVlanBook

	logger *zap.Logger
}

func NewVinbero(cfg *config.Config, logger *zap.Logger, opts ...StartOption) (*Vinbero, error) {
	var so startOptions
	for _, o := range opts {
		o(&so)
	}
	linkPinDir := filepath.Join(bpf.PinPath(cfg), "links")
	if !cfg.Setting.GracefulRestart.Enabled {
		// What a graceful restart run left attached goes first: a start
		// that fails later (a bad state file, a load error) must not leave
		// the earlier programs forwarding with nobody updating their maps.
		(&Vinbero{linkPinDir: linkPinDir, logger: logger}).detachLeftoverLinksLocked()
	}
	warnIgnoredSettings(cfg, logger)
	if err := configureStartupBumXDP(cfg, logger); err != nil {
		return nil, err
	}
	if err := resolveFibLookupTBID(&cfg.InternalConfig.BpfOptions, bpf.ProbeFibLookupTBID, logger); err != nil {
		return nil, err
	}
	if err := resolveFibLookupGlobal(&cfg.InternalConfig.BpfOptions, logger); err != nil {
		return nil, err
	}
	devices, err := resolveStartupDevices(cfg.InternalConfig.Devices)
	if err != nil {
		return nil, err
	}
	if err := migrateStartupPins(cfg, logger); err != nil {
		return nil, err
	}
	keepSegments, err := prepareSegmentPins(cfg, linkPinDir, so.forgetSegments, logger)
	if err != nil {
		return nil, err
	}

	obj, err := bpf.ReadCollection(dataPlaneConstants(cfg, logger), cfg)
	if err != nil {
		return nil, fmt.Errorf("fail to bpf load: %w", err)
	}
	mapOps, bumSync, err := recoverPinnedCollectionState(cfg, obj, logger)
	if err != nil {
		_ = obj.Close()
		return nil, err
	}

	v := &Vinbero{
		cfg:          cfg,
		obj:          obj,
		mapOps:       mapOps,
		devices:      devices,
		bumSync:      bumSync,
		linkPinDir:   linkPinDir,
		keepSegments: keepSegments,
		logger:       logger,
	}
	v.rxOps = openRxVlanOps()
	gr := cfg.Setting.GracefulRestart.Enabled
	if gr {
		v.dropUnusedGenerations()
	}
	// Links pinned without their tail-call tables would keep a program
	// attached whose tail calls all fail once the process is gone: worse
	// than detaching. Without the tables, nothing is pinned.
	pinned := v.pinGeneration(gr, cfg.Setting.PinMaps.Enabled)
	switch {
	case gr && pinned:
		v.pins = bpffsLinkPins{dir: v.linkPinDir, logger: logger}
	case gr:
		logger.Warn("graceful restart: the data plane detaches when vinberod stops")
	}
	v.startBumFlood(pinned)
	return v, nil
}

// warnIgnoredSettings warns about a setting that is read and has no
// effect. settings.entries.max_segments is one: a segment list holds
// bpf.MaxSegments segments, fixed when the data plane is built. A config
// that sets it to another value still starts, as it always did.
func warnIgnoredSettings(cfg *config.Config, logger *zap.Logger) {
	if n := cfg.Setting.Entries.MaxSegments; n != bpf.MaxSegments {
		logger.Warn("settings.entries.max_segments has no effect: a segment list holds at most the number of segments the data plane is built with",
			zap.Int("max_segments", n), zap.Int("in_effect", bpf.MaxSegments))
	}
}

func configureStartupBumXDP(cfg *config.Config, logger *zap.Logger) error {
	l2 := &cfg.Setting.L2
	if !l2.ConfiguresXDP() {
		return nil
	}
	if err := checkBumXDPKernel(kernelRealtimePath); err != nil {
		return err
	}
	// Only generic XDP copies a broadcast as skb clones; native XDP
	// copies every frame (xdpf_clone).
	if cfg.InternalConfig.BpfOptions.DeviceMode != "generic" {
		return nil
	}
	if reason := bumXDPUnavailable(probeGenericBroadcastCopies); reason != "" {
		l2.DisableXDP(reason)
		logger.Warn("xdp BUM replication unavailable on this kernel: bridge domains configured with "+
			"bum_mode xdp replicate BUM in tc instead (counted as BUM_XDP_FALLBACK)",
			zap.String("reason", reason))
	}
	return nil
}

// resolveStartupDevices resolves devices before anything is loaded: an error
// return after setupBumXDP would leave its flood devmaps' reference cycle
// behind (bpf.ReleaseBumFlood).
func resolveStartupDevices(names []string) ([]net.Interface, error) {
	devices := make([]net.Interface, 0, len(names))
	for _, deviceName := range names {
		iface, err := net.InterfaceByName(deviceName)
		if err != nil {
			return nil, fmt.Errorf("failed to get interface %s: %w", deviceName, err)
		}
		devices = append(devices, *iface)
	}
	return devices, nil
}

func recoverPinnedCollectionState(cfg *config.Config, obj *bpf.BpfObjects, logger *zap.Logger) (*bpf.MapOperations, *bpf.BumDevmapSync, error) {
	// Create map operations and recover aux index state from existing entries
	mapOps := bpf.NewMapOperations(obj)
	// An allocator started without the owners of the pinned entries' aux
	// indices would hand those indices out again, so the start stops here.
	if err := mapOps.RecoverAuxIndices(); err != nil {
		if errors.Is(err, bpf.ErrAuxOwnersMissing) {
			pinPath := bpf.PinPath(cfg)
			return nil, nil, fmt.Errorf("pinned maps in %s are not usable by this build: "+
				"rebuilding pins requires a planned forwarding interruption (see %s): %w",
				pinPath, bpf.PinRebuildGuide, err)
		}
		return nil, nil, fmt.Errorf("recover the aux index owners: %w", err)
	}
	if err := mapOps.RecoverEntryOwners(logger); err != nil {
		return nil, nil, fmt.Errorf("recover entry owners: %w", err)
	}
	if err := openSidIdentities(cfg, mapOps, logger); err != nil {
		return nil, nil, err
	}
	// A stop or a failure between allocating a SID's aux index and switching
	// to it (or releasing the one it replaced) leaves an index nothing uses.
	if n, err := mapOps.CollectUnreferencedBuiltinAux(); err != nil {
		logger.Warn("collecting unreferenced SID aux indices", zap.Error(err))
	} else if n > 0 {
		logger.Info("freed SID aux indices no entry refers to", zap.Int("aux_indices", n))
	}
	if err := mapOps.RecoverBdFloodSlots(); err != nil {
		_ = mapOps.CloseSidIdentities()
		return nil, nil, fmt.Errorf("recover the flood slots of the bridge domains: %w", err)
	}
	if err := mapOps.SetFdbLearnCaps(cfg.Setting.L2.FdbLearnCaps()); err != nil {
		_ = mapOps.CloseSidIdentities()
		return nil, nil, fmt.Errorf("set the FDB learning caps: %w", err)
	}
	var bumSync *bpf.BumDevmapSync
	if l2 := &cfg.Setting.L2; l2.ConfiguresXDP() {
		native := cfg.InternalConfig.BpfOptions.DeviceMode == "driver"
		var err error
		if bumSync, err = setupBumXDP(obj, mapOps, l2, native, logger); err != nil {
			_ = mapOps.CloseSidIdentities()
			return nil, nil, err
		}
	}
	return mapOps, bumSync, nil
}

// StartOption changes how NewVinbero starts.
type StartOption func(*startOptions)

type startOptions struct {
	forgetSegments bool
}

// ForgetEarlierSegments makes the start elect the Ethernet Segments' DF and
// learn their members anew even under graceful restart: vinberod passes it
// when BGP is off, as nothing would elect again or update the members.
func ForgetEarlierSegments() StartOption {
	return func(o *startOptions) { o.forgetSegments = true }
}

// prepareSegmentPins decides whether this start keeps what esi_map and
// esi_peer_map hold, before the load opens their pins: only a graceful
// restart whose earlier programs, still attached, forward with these very
// maps does. Any other start removes their pins, so the load creates them
// empty and the earlier programs keep theirs untouched until they are
// replaced; the members are learned again, as when the maps were not
// pinned.
func prepareSegmentPins(cfg *config.Config, linkPinDir string, forget bool, logger *zap.Logger) (bool, error) {
	if !cfg.Setting.PinMaps.Enabled {
		return false, nil
	}
	if cfg.Setting.GracefulRestart.Enabled && !forget && segmentPinsLive(linkPinDir, bpf.PinPath(cfg), logger) {
		return true, nil
	}
	dropped, err := bpf.DropRebuiltPins(cfg)
	if err != nil {
		return false, fmt.Errorf("fail to remove the pinned Ethernet Segment maps of an earlier run: %w", err)
	}
	if len(dropped) > 0 {
		logger.Info("the Ethernet Segment maps an earlier run pinned are not kept; this start builds them again",
			zap.Strings("maps", dropped))
	}
	return false, nil
}

// startBumFlood builds the xdp BUM flood devmaps. They close the reference
// cycle, so they are built only once bum_flood_map is pinned with its
// generation (pinned; true without pin_maps, where nothing is pinned): a
// crash before would leave a set nothing names. When the pin failed, none is
// built at all, and the bridge domains in xdp mode keep the tc path
// (counted as BUM_XDP_FALLBACK).
func (v *Vinbero) startBumFlood(pinned bool) {
	if v.bumSync == nil {
		return
	}
	if !pinned {
		v.logger.Warn("xdp BUM: bum_flood_map is not pinned with its load, so no flood devmap is built; " +
			"bridge domains in xdp mode replicate BUM in tc (counted as BUM_XDP_FALLBACK)")
		if err := v.bumSync.Release(); err != nil {
			v.logger.Warn("xdp BUM: release the flood devmaps", zap.Error(err))
		}
		return
	}
	if err := v.bumSync.SyncAll(); err != nil {
		v.logger.Warn("xdp BUM: initial devmap build incomplete", zap.Error(err))
	}
}

// setupBumXDP writes the per-BD mode overrides and sets up the sync that
// builds the xdp-mode devmaps from whatever headend_l2 / bd_peer state the
// maps already hold (pinned maps after a restart); NewVinbero runs its
// first build, and every later mutation rebuilds its BD. When xdp mode is
// unavailable only the overrides are written, and no BD gets a devmap.
func setupBumXDP(obj *bpf.BpfObjects, mapOps *bpf.MapOperations, l2 *config.L2Config, native bool, logger *zap.Logger) (*bpf.BumDevmapSync, error) {
	for bd, mode := range l2.BumModeOverrides() {
		if err := mapOps.SetBdBumMode(bd, mode); err != nil {
			return nil, fmt.Errorf("write BUM mode of bd %d: %w", bd, err)
		}
	}
	if !l2.AnyXDP() {
		return nil, nil
	}
	bs := bpf.NewBumDevmapSync(obj, l2.EffectiveBumMode, nil, logger)
	bs.SetNeighKeeper(bpf.KeepNeighResolved)
	bs.SetNativeXDP(native)
	mapOps.SetBumDevmapSync(bs)
	logger.Info("BUM replication in XDP enabled",
		zap.String("default_mode", l2.BumMode), zap.Int("bd_overrides", len(l2.BridgeDomains)),
		zap.Bool("native_xdp", native))
	return bs, nil
}

// probeGenericBroadcastCopies is the startup check of bumXDPUnavailable.
var probeGenericBroadcastCopies = bpf.ProbeGenericBroadcastCopies

// bumProbeTimeout bounds the wait for the probe's frames; they normally
// come back within a millisecond.
const bumProbeTimeout = time.Second

// bumXDPUnavailable returns why this host cannot run xdp-mode BUM
// replication, or "". xdp mode writes a different encapsulation into each
// copy of a generic-XDP broadcast, which needs every copy on a buffer of its
// own; the probe tries exactly that in a throwaway network namespace. A
// probe that cannot run counts as unavailable: tc mode works everywhere.
func bumXDPUnavailable(probe func(time.Duration) (bool, error)) string {
	private, err := probe(bumProbeTimeout)
	if err != nil {
		return "the generic XDP broadcast check could not run: " + err.Error()
	}
	if !private {
		return "the copies of a generic XDP broadcast share one packet buffer on this kernel " +
			"(it lacks \"bpf: Run generic devmap egress prog on private skb\")"
	}
	return ""
}

// resolveFibLookupTBID decides, before the programs load, how the outer
// header of a tenant AC's encapsulation is looked up (FibLookupTBIDOff
// sets the program's fib_lookup_tbid). With BPF_FIB_LOOKUP_TBID (Linux 6.5,
// or a stable kernel with it) the lookup goes to the main table directly and
// the VRF tables are closed with an unreachable default. Without it, or with
// internal.bpf.fib_lookup_tbid "off", every packet takes the ingress-device
// lookup and the tables stay open, so an encapsulation from an enslaved port
// still reaches the underlay through the main table; that is logged once
// here.
func resolveFibLookupTBID(opts *config.BpfConfig, probe func() (bool, error), logger *zap.Logger) error {
	switch opts.FibLookupTBID {
	case "", "auto":
	case "off":
		opts.FibLookupTBIDOff = true
		logger.Warn("internal.bpf.fib_lookup_tbid is off: tenant encapsulations look the outer header up on the ingress device, and VRF tables are not closed with an unreachable default")
		return nil
	default:
		return fmt.Errorf(`internal.bpf.fib_lookup_tbid %q: want "auto" or "off"`, opts.FibLookupTBID)
	}
	ok, err := probe()
	switch {
	case err != nil:
		opts.FibLookupTBIDOff = true
		logger.Warn("cannot check whether bpf_fib_lookup accepts BPF_FIB_LOOKUP_TBID; tenant encapsulations look the outer header up on the ingress device, and VRF tables are not closed with an unreachable default", zap.Error(err))
	case !ok:
		opts.FibLookupTBIDOff = true
		logger.Warn("this kernel's bpf_fib_lookup does not accept BPF_FIB_LOOKUP_TBID (Linux 6.5): tenant encapsulations look the outer header up on the ingress device, and VRF tables are not closed with an unreachable default (a closed table would drop the encapsulations from enslaved ports)")
	}
	return nil
}

// resolveFibLookupGlobal decides, after resolveFibLookupTBID and before the
// programs load, whether the global VRF's lookups may run as direct lookups
// (FibLookupGlobalAuto sets the program's fib_lookup_global_auto). "auto"
// needs the table-ID lookups: without them the VRF tables are not closed,
// and a lookup on a VRF device or an enslaved port would have to go on to
// the main table, which a direct lookup does not do. It then stays "rules",
// logged once here.
func resolveFibLookupGlobal(opts *config.BpfConfig, logger *zap.Logger) error {
	switch opts.FibLookupGlobal {
	case "", "rules":
		return nil
	case "auto":
	default:
		return fmt.Errorf(`internal.bpf.fib_lookup_global %q: want "rules" or "auto"`, opts.FibLookupGlobal)
	}
	if opts.FibLookupTBIDOff {
		logger.Warn(`internal.bpf.fib_lookup_global is "auto" but table-ID FIB lookups are off (see the fib_lookup_tbid line above): the global VRF keeps the full lookup ("rules")`)
		return nil
	}
	opts.FibLookupGlobalAuto = true
	return nil
}

// FibLookupGlobalAuto reports whether the data plane may run the global
// VRF's lookups as direct lookups (pkg/fibmode decides when).
func (v *Vinbero) FibLookupGlobalAuto() bool {
	return v.cfg.InternalConfig.BpfOptions.FibLookupGlobalAuto
}

// FibLookupTBID reports whether tenant encapsulations look the outer header
// up in the main table directly, which is what lets VRF tables be closed.
func (v *Vinbero) FibLookupTBID() bool {
	return !v.cfg.InternalConfig.BpfOptions.FibLookupTBIDOff
}

// kernelRealtimePath reads "1" on a PREEMPT_RT kernel.
const kernelRealtimePath = "/sys/kernel/realtime"

// checkBumXDPKernel refuses xdp BUM mode on PREEMPT_RT. The devmap egress
// program finds a copy's replication plan as the latest one of its CPU,
// which holds because a BH-disabled section is never interleaved with
// another one on the same CPU. PREEMPT_RT kernels without
// CONFIG_PREEMPT_RT_NEEDS_BH_LOCK let one preempt another, so a second
// frame could be planned on that CPU before the first frame's copies run.
func checkBumXDPKernel(realtimePath string) error {
	b, err := os.ReadFile(realtimePath)
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		return nil
	}
	return errors.New("settings.l2: bum_mode \"xdp\" is not supported on a PREEMPT_RT kernel " +
		"(BH sections are preemptible there, and the per-CPU replication plan could belong to another frame); use bum_mode \"tc\"")
}

// StartBumRouteWatch rebuilds the xdp-mode devmaps on routing changes, so a
// flood slot follows its peer's uplink, until ctx is done or Close stops it;
// Close waits for a rebuild in progress before it closes the maps. A second
// call replaces the watch the first one started. A no-op without xdp-mode
// BDs.
func (v *Vinbero) StartBumRouteWatch(ctx context.Context) error {
	if v.bumSync == nil {
		return nil
	}
	stop, err := v.bumSync.WatchRoutes(ctx, bumRouteDebounce)
	if err != nil {
		return err // the watch running, if any, goes on
	}
	stopIfRunning(&v.stopBumRoutes)
	v.stopBumRoutes = stop
	return nil
}

// stopIfRunning calls *stop unless it is nil, and clears it.
func stopIfRunning(stop *func()) {
	if *stop != nil {
		(*stop)()
		*stop = nil
	}
}

const bumRouteDebounce = 200 * time.Millisecond

// StartSidHoldSweep ends each SID hold once its time has passed, checking
// every sidHoldSweepInterval, until ctx is done or Close stops it (Close
// waits for a sweep in progress before it closes the maps). A no-op with no
// hold time.
func (v *Vinbero) StartSidHoldSweep(ctx context.Context) error {
	hold := v.mapOps.SidHoldTime()
	if hold == 0 {
		return nil
	}
	v.stopSweep = runSweep(ctx, sidHoldSweepInterval(hold), func() {
		ended, err := v.mapOps.EndExpiredSidHoldPrefixes()
		if err != nil {
			v.logger.Warn("SID holds not all ended cleanly; a hold still held is tried again at the next sweep, a leftover identity row goes before the next create at its key or at the next start", zap.Int("ended", len(ended)), zap.Error(err))
		} else if len(ended) > 0 {
			v.logger.Info("SID holds ended", zap.Int("ended", len(ended)))
		}
		if fn := v.sidHoldsEnded.Load(); fn != nil && len(ended) > 0 {
			(*fn)(ended)
		}
	})
	return nil
}

// SetSidHoldsEndedHook installs fn, which the SID hold sweep calls with the
// prefixes of the holds it ended: a held address hides the shorter SID
// functions that cover it, so the end of a hold can change the function
// covering an advertised SID. May be called while the sweep runs.
func (v *Vinbero) SetSidHoldsEndedHook(fn func(prefixes []string)) {
	v.sidHoldsEnded.Store(&fn)
}

// StartAuxRelease runs bpf.MapOperations.ReleaseDueAux every
// bpf.AuxReleaseTick until ctx is done or Close stops it: the old aux index
// of an in-place change is freed once its grace period has passed, and a
// failed release is tried again. Close leaves what is queued to the next
// start, so that an in-place change keeps its grace period while the
// programs stay attached. A second call replaces the release it started,
// with ctx in place of the first call's. The caller does not run it
// concurrently with itself or with Close, as with StartSidHoldSweep.
func (v *Vinbero) StartAuxRelease(ctx context.Context) {
	if v.stopAuxRelease != nil {
		v.stopAuxRelease()
	}
	v.stopAuxRelease = runSweep(ctx, bpf.AuxReleaseTick(), func() { v.mapOps.ReleaseDueAux() })
}

// unreachableKeepInterval is how often StartUnreachableDefaultKeeper checks
// the VRF tables' unreachable defaults.
var unreachableKeepInterval = 10 * time.Second

// keepUnreachableDefaults is the check; tests replace it.
var keepUnreachableDefaults = func(m *netresource.ResourceManager) { m.KeepUnreachableDefaults() }

// StartUnreachableDefaultKeeper checks, every unreachableKeepInterval until
// ctx is done or Close stops it, that the closed VRF tables still end in the
// unreachable defaults Vinbero added, and puts back one that is gone
// (netresource.ResourceManager.KeepUnreachableDefaults). Call it after
// InitResourceManager, once, as StartSidHoldSweep.
func (v *Vinbero) StartUnreachableDefaultKeeper(ctx context.Context) {
	if v.resMgr == nil {
		return
	}
	v.stopUnreachableKeep = runSweep(ctx, unreachableKeepInterval, func() { keepUnreachableDefaults(v.resMgr) })
}

// runSweep calls sweep every interval until ctx is done or the
// returned stop is called. stop returns only once no sweep runs or will.
func runSweep(ctx context.Context, interval time.Duration, sweep func()) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t := time.NewTicker(interval)
	go func() {
		defer close(done)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if ctx.Err() != nil {
				return
			}
			sweep()
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// sidHoldSweepInterval is a tenth of the hold time, within 1s..1m: a hold
// lasts at most that much longer than set.
func sidHoldSweepInterval(hold time.Duration) time.Duration {
	return min(max(hold/10, time.Second), time.Minute)
}

// StartEncapNeighKeeper keeps the underlay next hop of every encapsulation a
// managed neighbour (bpf.EncapNeighKeeper), so an encapsulation never waits
// for other traffic to resolve it. It sweeps once before returning and keeps
// following map writes, route changes and deleted neighbour entries until
// ctx is done or Close stops it; Close waits for a pass in progress before
// it closes the maps. A second call replaces the keeper the first one
// started.
func (v *Vinbero) StartEncapNeighKeeper(ctx context.Context) error {
	k := bpf.NewEncapNeighKeeper(v.mapOps, v.logger)
	v.mapOps.SetEncapChangeHook(k.Notify)
	stop, err := k.Run(ctx)
	if err != nil {
		return err
	}
	stopIfRunning(&v.stopEncapNeigh)
	v.stopEncapNeigh = stop
	return nil
}

// StartFibLookupMode follows the network namespace and switches each address
// family of the global VRF's lookups between the full and the direct lookup
// (pkg/fibmode). A no-op unless internal.bpf.fib_lookup_global is "auto"
// and the kernel has table-ID lookups. It follows until ctx is done or
// Close stops it; Close waits for the watcher to write the full lookup
// before it closes the maps. A second call replaces the watcher the first
// one started.
func (v *Vinbero) StartFibLookupMode(ctx context.Context) error {
	if !v.FibLookupGlobalAuto() {
		return nil
	}
	if v.stopFibMode != nil {
		v.stopFibMode()
		v.stopFibMode = nil
	}
	stop, err := fibmode.New(v.mapOps, v.logger).Start(ctx)
	if err != nil {
		return err
	}
	v.stopFibMode = stop
	return nil
}

const defaultStatePath = "/var/lib/vinbero/state.json"

// configNoUnreachableDefault is the config's no_unreachable_default for each
// VRF it declares with a kernel device (table_id), by name.
func configNoUnreachableDefault(cfg *config.Config) map[string]bool {
	out := make(map[string]bool)
	for _, e := range cfg.VRFs.Entries {
		if e.TableID != 0 {
			out[e.Name] = e.NoUnreachableDefault
		}
	}
	return out
}

// configVrfDevices returns the config's VRF devices: their members count
// for their table's L2 circuit check from the start of the boot.
func configVrfDevices(cfg *config.Config) []netresource.ConfigVrfDevice {
	var out []netresource.ConfigVrfDevice
	for _, e := range cfg.VRFs.Entries {
		if e.TableID != 0 {
			out = append(out, netresource.ConfigVrfDevice{Name: e.Name, TableID: e.TableID, Members: e.Members})
		}
	}
	return out
}

// configPorts returns the config's members, ACs and IRBs, which tell the start
// where a recorded port belongs.
func configPorts(cfg *config.Config) netresource.ConfigPorts {
	out := netresource.ConfigPorts{Members: map[string][]string{}}
	for _, e := range cfg.VRFs.Entries {
		if e.TableID != 0 {
			out.Members[e.Name] = e.Members
		}
		if e.Bridge != nil {
			out.Members[e.Bridge.Name] = e.Bridge.Members
		}
		if e.Bridge != nil && e.IRB != nil {
			out.IRBs = append(out.IRBs, netresource.ConfigIRB{Bridge: e.Bridge.Name, Owner: e.Name, L3VRF: e.IRB.L3VRF})
		}
		for _, ac := range e.ACs {
			out.ACs = append(out.ACs, netresource.ConfigAC{VRF: e.Name, Interface: ac.Interface, VLAN: ac.VLAN})
		}
	}
	return out
}

// InitResourceManager initializes the resource manager and reconciles state.
func (v *Vinbero) InitResourceManager() error {
	resMgr, err := netresource.NewResourceManager(StatePath(v.cfg), v.logger)
	if err != nil {
		return fmt.Errorf("init resource manager: %w", err)
	}

	// The config's no_unreachable_default wins over the state file's, from
	// the first start after it is set: Reconcile applies it before it adds
	// any route.
	resMgr.SetConfigUnreachableDefault(configNoUnreachableDefault(v.cfg))
	// Without the main-table lookup a closed table would drop the
	// encapsulations from enslaved ports, so the tables stay open.
	resMgr.SetTablesClosed(v.FibLookupTBID())
	// No unreachable default cuts off an L2 headend circuit: the boot holds
	// such a table open, and after it the create is refused.
	resMgr.SetTableCloseGuard(v.tableCloseGuard)
	resMgr.SetConfigVrfDevices(configVrfDevices(v.cfg))
	resMgr.SetConfigPorts(configPorts(v.cfg))

	// The L2 headend circuits saved from the API go back into headend_l2
	// before the reconcile: the table-close guard reads the map, so a table
	// with a circuit on a port of its VRF stays open whether or not the map
	// is pinned.
	// The Ethernet Segments go back first: they name no interface, and the
	// circuits restored next may carry their ESIs.
	var l2 *L2Circuits
	var es *EthernetSegments
	if v.mapOps != nil {
		es = NewEthernetSegments(v.mapOps, resMgr, v.logger)
		es.keepEarlierDF = v.keepSegments
		if err := es.restore(); err != nil {
			return fmt.Errorf("%w (repair the state file, settings.state_path, and restart)", err)
		}
		l2 = NewL2Circuits(v.mapOps, resMgr, v.logger)
		if err := l2.restore(); err != nil {
			return fmt.Errorf("%w (repair the state file, settings.state_path, and restart)", err)
		}
	}

	// Fail-closed: a state entry that cannot be materialized aborts the boot
	// (the error carries a repair hint). Continuing with a phantom entry
	// would hand its stale ifindex to the FDB watcher, the EVPN machinery
	// and the SID-reference delete guards, which then silently mis-key.
	if err := resMgr.Reconcile(); err != nil {
		return fmt.Errorf("reconcile managed resources: %w", err)
	}

	v.resMgr = resMgr
	v.l2 = l2
	v.es = es
	return nil
}

// L2Circuits returns the L2 headend circuit book InitResourceManager set up.
func (v *Vinbero) L2Circuits() *L2Circuits {
	return v.l2
}

// EthernetSegments returns the Ethernet Segment book InitResourceManager set
// up.
func (v *Vinbero) EthernetSegments() *EthernetSegments {
	return v.es
}

// StartFDBWatcher registers persisted bridges with unique nonzero BD IDs
// and the bridges register adds before the watcher's initial FDB dump.
func (v *Vinbero) StartFDBWatcher(ctx context.Context, register func(*netlinkwatch.FDBWatcher) error) error {
	v.fdbWatcher = netlinkwatch.NewFDBWatcher(v.mapOps, v.logger)
	v.fdbWatcher.SetAgingSeconds(v.cfg.Setting.FdbAgingSeconds)
	if l2 := &v.cfg.Setting.L2; l2.AnyXDP() {
		def, overrides := l2.DefaultBumMode(), l2.BumModeOverrides()
		v.fdbWatcher.SetXDPLearnedBDs(func(bd uint16) bool {
			mode, ok := overrides[bd]
			if !ok {
				mode = def
			}
			return mode == config.BumModeValueXDP
		})
	}
	v.registerPersistedBridges()
	if register != nil {
		if err := register(v.fdbWatcher); err != nil {
			return err
		}
	}
	// A tc bridge silently refreshes a returning source on the same
	// port. Its held reports need the reader even without XDP devmaps.
	events, err := v.mapOps.NewFdbEventReader()
	if err != nil {
		return err
	}
	if err := v.fdbWatcher.Start(ctx); err != nil {
		_ = events.Close()
		return fmt.Errorf("failed to start FDB watcher: %w", err)
	}
	if err := v.fdbWatcher.StartXDPEvents(events); err != nil {
		_ = events.Close()
		v.fdbWatcher.Stop()
		return fmt.Errorf("start FDB event reader: %w", err)
	}
	v.portFDB.Store(&portMACs{v.fdbWatcher})

	v.logger.Info("FDB watcher started")
	return nil
}

// Match seedVrfBridges in vinberod, which warns and skips every claimant
// of a duplicate BD. Registering both here would leave the watcher treating
// them as a bridge replacement for the lifetime of the daemon.
func (v *Vinbero) registerPersistedBridges() {
	if v.resMgr == nil {
		return
	}
	bridges := v.resMgr.ListBridges()
	counts := make(map[uint16]int, len(bridges))
	for _, br := range bridges {
		counts[br.BdID]++
	}
	for _, br := range bridges {
		if br.BdID != 0 && counts[br.BdID] == 1 {
			v.fdbWatcher.RegisterBridge(int(br.Ifindex), br.BdID)
		}
	}
}

// GetResourceManager returns the resource manager instance
func (v *Vinbero) GetResourceManager() *netresource.ResourceManager {
	return v.resMgr
}

// StartNeighWatcher starts the IRB SVI neighbor watcher. Any IRB facets
// registered by register are added before Start so the initial dump covers them.
func (v *Vinbero) StartNeighWatcher(ctx context.Context, register func(*netlinkwatch.NeighWatcher) error) error {
	v.neighWatcher = netlinkwatch.NewNeighWatcher(v.logger)
	if register != nil {
		if err := register(v.neighWatcher); err != nil {
			return err
		}
	}
	if err := v.neighWatcher.Start(ctx); err != nil {
		return fmt.Errorf("failed to start Neigh watcher: %w", err)
	}
	v.logger.Info("Neigh watcher started")
	return nil
}

// GetFDBWatcher returns the FDB watcher instance
func (v *Vinbero) GetFDBWatcher() *netlinkwatch.FDBWatcher {
	return v.fdbWatcher
}

// GetNeighWatcher returns the IRB neighbor watcher instance
func (v *Vinbero) GetNeighWatcher() *netlinkwatch.NeighWatcher {
	return v.neighWatcher
}

// GetMapOperations returns the map operations instance
func (v *Vinbero) GetMapOperations() *bpf.MapOperations {
	return v.mapOps
}

// releaseGeneration breaks, when the daemon stops for good, the reference
// cycle of the xdp BUM flood devmaps (bpf.BumDevmapSync.Release), and
// removes what this load pinned of its own. Under graceful restart both
// stay: the programs stay attached and still flood through the devmaps, and
// the next process releases them once it has replaced the programs.
func (v *Vinbero) releaseGeneration() error {
	if v.pins != nil {
		return nil
	}
	if v.bumSync != nil {
		if err := v.bumSync.Release(); err != nil {
			// The pins stay: the next start empties the map and removes them.
			return fmt.Errorf("release the xdp BUM flood devmaps: %w", err)
		}
	}
	if v.gen != "" {
		return os.RemoveAll(filepath.Join(v.linkPinDir, progArrayDir, v.gen))
	}
	return nil
}

// GetConfig returns the configuration
func (v *Vinbero) GetConfig() *config.Config {
	return v.cfg
}

func (v *Vinbero) Close() error {
	var errs []error

	// Before the maps close: the watches that read and write them stop, a
	// rebuild, pass or sweep in progress finishes first, and the FIB lookup
	// mode watcher writes the full lookup, which pinned programs keep until
	// the next start.
	stopIfRunning(&v.stopBumRoutes)
	stopIfRunning(&v.stopEncapNeigh)
	stopIfRunning(&v.stopFibMode)
	if v.stopSweep != nil {
		v.stopSweep()
		v.stopSweep = nil
	}
	if v.stopAuxRelease != nil {
		v.stopAuxRelease()
		v.stopAuxRelease = nil
	}
	if v.stopUnreachableKeep != nil {
		v.stopUnreachableKeep()
		v.stopUnreachableKeep = nil
	}

	if v.fdbWatcher != nil {
		// The link watcher, stopped below, starts no flush through it any
		// more; one already running finishes while the maps are open.
		v.portFDB.Store(nil)
		v.fdbWatcher.Stop()
	}
	if v.neighWatcher != nil {
		v.neighWatcher.Stop()
	}
	v.devMu.Lock()
	stop, stopRedirect := v.stopWatch, v.stopRedirectWatch
	v.stopWatch, v.stopRedirectWatch = nil, nil
	v.devMu.Unlock()
	if stop != nil {
		stop()
	}
	if stopRedirect != nil {
		stopRedirect()
	}
	if err := v.closeAllDevices(); err != nil {
		errs = append(errs, err)
	}
	// After the devices, whose offload the close turns back on.
	v.closeRxVlanOps()
	if err := v.releaseGeneration(); err != nil {
		errs = append(errs, err)
	}
	if err := v.mapOps.CloseSidIdentities(); err != nil {
		errs = append(errs, fmt.Errorf("failed to close the SID identity rows: %w", err))
	}
	if err := v.obj.Close(); err != nil {
		errs = append(errs, fmt.Errorf("failed to close bpf objects: %w", err))
	}
	return errors.Join(errs...)
}

// openSidIdentities opens the SID identity rows, pinned with the other maps
// under pin_maps, and clears what a crash left in them before anything
// installs a SID.
func openSidIdentities(cfg *config.Config, mapOps *bpf.MapOperations, logger *zap.Logger) error {
	pinDir := ""
	if cfg.Setting.PinMaps.Enabled {
		pinDir = bpf.PinPath(cfg)
	}
	// Before RecoverSidHolds: a start with 0 ends the holds it finds.
	mapOps.SetSidHoldTime(time.Duration(cfg.Setting.SidHoldTimeSec) * time.Second)
	warnHoldsWithoutPins(cfg, logger)
	if err := mapOps.OpenSidIdentities(pinDir, logger); err != nil {
		return fmt.Errorf("open the SID identity rows: %w", err)
	}
	holds, stale, err := mapOps.RecoverSidHolds()
	if err != nil {
		_ = mapOps.CloseSidIdentities()
		return fmt.Errorf("recover the held SID addresses: %w", err)
	}
	if holds+stale > 0 {
		logger.Info("SID rows checked at start", zap.Int("held", holds), zap.Int("stale_rows_deleted", stale))
	}
	return nil
}

// RemoveStaleControlPins removes, with pin_maps off, the control maps an
// earlier run with pin_maps on left pinned (bpf.RemoveControlPins): nothing
// this run changes reaches them, so a later start with pin_maps on must
// begin empty instead of taking back the state of two runs ago. Call it once
// the start is complete (the RPC server listens): a start that fails before
// then changed nothing, and going back to pin_maps on after it keeps the
// pinned state. A pin that cannot be removed does not stop the daemon,
// which does not use it; the warning names what such a later start would
// take back. Nothing with pin_maps on.
func (v *Vinbero) RemoveStaleControlPins() {
	cfg, logger := v.cfg, v.logger
	removed, err := bpf.RemoveControlPins(cfg)
	if len(removed) > 0 {
		logger.Info("pin_maps is off: removed the control maps an earlier run left pinned",
			zap.String("path", bpf.PinPath(cfg)), zap.Strings("maps", removed))
	}
	if err != nil {
		logger.Warn("pin_maps is off, and some control maps an earlier run left pinned could not be removed; "+
			"a later start with pin_maps on takes their entries back unless the pins are removed",
			zap.String("path", bpf.PinPath(cfg)), zap.Error(err))
	}
}

// warnHoldsWithoutPins says at start that, without pin_maps, the SID holds
// end with the process: the held keys and their identity rows are in maps
// nobody pins, and the next start finds none. Within the hold time after a
// restart, an address deleted before it can then be allocated to another
// VRF or plugin while remote nodes still send to it.
func warnHoldsWithoutPins(cfg *config.Config, logger *zap.Logger) {
	if cfg.Setting.SidHoldTimeSec == 0 || cfg.Setting.PinMaps.Enabled {
		return
	}
	logger.Warn("settings.sid_hold_time_sec is set but settings.pin_maps is off: SID holds end when vinberod stops, "+
		"and the next start may give a just deleted SID's address to another VRF or plugin; enable pin_maps to keep holds through a restart",
		zap.Uint32("sid_hold_time_sec", cfg.Setting.SidHoldTimeSec))
}

// migrateStartupPins runs in-place pin migrations before ReadCollection:
// first growing undersized control-plane-only pins (such as
// sid_function_owner_map from a pre-resize build), then recreating pins left
// by an earlier build without BPF_F_RDONLY_PROG.
func migrateStartupPins(cfg *config.Config, logger *zap.Logger) error {
	dropped, err := bpf.DropIncompatibleRebuiltPins(cfg)
	if err != nil {
		return fmt.Errorf("fail to migrate pinned maps: %w", err)
	}
	if len(dropped) > 0 {
		logger.Warn("removed pinned maps of another layout that every start builds again; "+
			"the Ethernet Segments' DF is elected again and their members are learned from RT4s again",
			zap.Strings("maps", dropped))
	}
	grown, err := bpf.MigrateControlOnlyPins(cfg)
	if err != nil {
		return fmt.Errorf("fail to migrate pinned maps: %w", err)
	}
	if len(grown) > 0 {
		logger.Info("grew control-plane pinned maps to configured capacity, keeping their entries",
			zap.Strings("maps", grown))
	}
	migrated, err := bpf.MigrateReadOnlyPins(cfg)
	if err != nil {
		return fmt.Errorf("fail to migrate pinned maps: %w", err)
	}
	if len(migrated) > 0 {
		logger.Info("recreated maps an earlier build pinned with BPF_F_RDONLY_PROG, keeping their entries",
			zap.Strings("maps", migrated))
	}
	return nil
}
