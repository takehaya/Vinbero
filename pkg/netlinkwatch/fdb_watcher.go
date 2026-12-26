package netlinkwatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// MACSink consumes local bridge FDB MAC changes the FDBWatcher observes, for
// EVPN RT2 auto-advertise. Adds are delivered only when the BPF map accepts
// local forwarding; kernel observations cannot overwrite managed remote MACs.
// Deletes withdraw local advertisements even if forwarding has since changed
// owner. A nil sink means no auto-advertise.
type MACSink interface {
	OnLocalMAC(bdID uint16, mac net.HardwareAddr, added bool)
}

// MACReconciler is a MACSink that can also withdraw what it advertised for
// MACs that are no longer local entries of fdb_map. A local entry becomes a
// remote one without an event the watcher could report (the data plane
// learns the MAC from a frame that came through the core, or a received
// route writes over it), so each reconciliation pass asks the sinks that
// implement it to look.
type MACReconciler interface {
	WithdrawGoneMACs()
}

// LocalMACClaimer is the route applier's side of MAC Mobility (RFC 7432
// Sec. 15): a MAC seen on a local port takes the place of the entry a
// received RT2 installed for it. ClaimLocalMAC removes that entry and calls
// learn to write the local one in its place, with nothing written in
// between; it reports whether both happened, and refuses for a sticky or
// duplicate MAC. ReleaseLocalMAC tells it a local entry is gone, so
// an RT2 that stood aside for it is installed again. ReleaseGoneLocalMACs,
// called from each reconciliation pass, does that for the MACs whose local
// entry the data plane turned remote without an event.
type LocalMACClaimer interface {
	ClaimLocalMAC(bdID uint16, mac net.HardwareAddr, learn func() bool) bool
	ReleaseLocalMAC(bdID uint16, mac net.HardwareAddr)
	ReleaseGoneLocalMACs()
}

// macSinkEntry is one registered sink and the id its removal is keyed by.
type macSinkEntry struct {
	id   uint64
	sink MACSink
}

// fdbMapOps is the subset of *bpf.MapOperations the FDBWatcher needs, narrowed
// to an interface so the watcher is unit-testable without a live BPF map.
type fdbMapOps interface {
	ListHeadendL2() (map[bpf.HeadendL2Key]*bpf.HeadendEntry, error)
	LearnFdb(bdID uint16, mac net.HardwareAddr, oif uint32, moved bool) (bool, error)
	DeleteLearnedFdb(bdID uint16, mac net.HardwareAddr, oif uint32) error
	AgeFdbEntries(maxAgeNs uint64, keep func(k bpf.FdbKey, oif uint32) bool) ([]bpf.AgedFdbEntry, error)
	AgeLocalFdbEntries(maxAgeNs uint64, inBD func(bdID uint16) bool, keep func(k bpf.FdbKey, oif uint32) bool) ([]bpf.AgedFdbEntry, error)
	LocalFdbSeen(bdID uint16, mac net.HardwareAddr, withinNs uint64) bool
	ListLocalDynamicFdb(bdID uint16) (map[uint16][]net.HardwareAddr, error)
	FindLearnedFdbOnPorts(lost func(oif uint32) bool, keep func(k bpf.FdbKey, oif uint32) bool) ([]bpf.FdbKey, error)
	DeleteLearnedFdbOnPorts(found []bpf.FdbKey, lost func(oif uint32) bool, keep func(k bpf.FdbKey, oif uint32) bool, beforeNs uint64) ([]bpf.FdbKey, error)
	RecountLearnedFdb() ([]uint16, error)
	FdbLearnFull(bdID uint16) bool
	FdbMapUsage() (entries, capacity int, refusalSeq uint64)
}

// FdbEventSource yields the local MACs the XDP learner installs in
// xdp-mode bridge domains (*bpf.FdbEventReader). Close must unblock Read.
type FdbEventSource interface {
	Read() (bpf.FdbEvent, error)
	Close() error
}

// FDBWatcher watches Linux bridge FDB updates via Netlink and syncs them to BPF fdb_map.
// Also runs a periodic aging timer to delete stale dynamic entries.
type FDBWatcher struct {
	mapOps  fdbMapOps
	logger  *zap.Logger
	mu      sync.RWMutex
	allowed map[int]uint16 // bridge ifindex → bd_id (for O(1) filter)
	// macSinks receives every local MAC change, in registration order.
	// Empty unless EVPN auto-advertise is on or a consumer added itself.
	macSinks []macSinkEntry
	// primarySinkID identifies the sink installed through SetMACSink, so a
	// later SetMACSink replaces it rather than stacking another consumer.
	// Zero means none is installed.
	primarySinkID uint64
	nextSinkID    uint64
	// neighList lists kernel neighbor entries (defaults to netlink.NeighList);
	// overridable in tests so DumpBridge's filter + sync path needs no live bridge.
	neighList func(linkIndex, family int) ([]netlink.Neigh, error)
	// subscribe opens the FDB event stream (netlink.NeighSubscribeWithOptions);
	// tests replace it.
	subscribe func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, options netlink.NeighSubscribeOptions) error
	// subSt follows the subscription and logs its state changes.
	subSt *netlinksub.State
	// rcvbufUnforced is set once the kernel refused to force the
	// subscription's receive buffer (subscribeFDB).
	rcvbufUnforced atomic.Bool
	// started is set once Start subscribed. Guarded by mu.
	started      bool
	done         chan struct{}
	wg           sync.WaitGroup
	agingSeconds int // 0=disabled
	// xdpLearned reports whether a BD runs in xdp BUM mode. Such a BD's
	// frames never reach the kernel bridge, so its local MACs come from the
	// XDP learner (StartXDPEvents) and fdb_map, and the bridge's own FDB
	// events are ignored: an idle bridge entry aging out must not delete an
	// entry the data plane keeps fresh, nor withdraw its RT2. Nil: none.
	xdpLearned func(bdID uint16) bool
	// deviceAddr returns a device's hardware address. Tests replace it; the
	// zero value is the kernel.
	deviceAddr func(ifindex int) (net.HardwareAddr, error)
	// applyMu orders a replay of the bridge FDB (the listing and its
	// adds) and the bridge's notifications: a removal the kernel reports
	// during a replay that listed the entry is applied after the replay's
	// add, not before it, so the add cannot bring back a MAC the bridge has
	// just removed. NeighWatcher.DumpSVI holds notifyMu for the same reason.
	applyMu sync.Mutex
	// localMu keeps a reconcile re-announcement from landing after the
	// withdrawal of the MAC it read, and a bridge's FDB entry from being
	// learned after the bridge domain's local MACs were flushed
	// (ForgetBridgeDomain).
	localMu sync.Mutex
	// claimer lets a local MAC take the place of a route's entry. Nil:
	// a route's entry always stays. Guarded by mu.
	claimer LocalMACClaimer
	// fdbFullMu guards fdbFull, whether the last look at fdb_map found it
	// full, so that filling and room coming back are each logged once
	// rather than per MAC or per ageing pass.
	fdbFullMu     sync.Mutex
	fdbFull       bool
	fdbRefusalSeq uint64
	// circuitMu guards goneCircuits, the removed L2 circuits whose MACs
	// wait for runCircuitForget, and circuitWake, which wakes it.
	circuitMu    sync.Mutex
	goneCircuits map[CircuitPort]struct{}
	circuitWake  chan struct{}
}

// NewFDBWatcher creates a new FDB watcher
func NewFDBWatcher(mapOps *bpf.MapOperations, logger *zap.Logger) *FDBWatcher {
	return &FDBWatcher{
		mapOps:     mapOps,
		logger:     logger,
		allowed:    make(map[int]uint16),
		neighList:  netlink.NeighList,
		subscribe:  netlink.NeighSubscribeWithOptions,
		subSt:      netlinksub.New(logger, "FDB"),
		deviceAddr: linkHardwareAddr,
		done:       make(chan struct{}),
	}
}

// RegisterBridge adds a bridge to the FDB watch list. Register the bridges
// that exist at boot before Start: its dump of the existing FDB is filtered
// by the list. A bridge registered after Start has its existing FDB synced
// to fdb_map here instead (the EVPN coordinator advertises it, DumpBridge).
func (w *FDBWatcher) RegisterBridge(ifindex int, bdID uint16) {
	w.mu.Lock()
	prev, had := w.allowed[ifindex]
	w.allowed[ifindex] = bdID
	replay := w.started && (!had || prev != bdID) && !w.isXDPLearnedLocked(bdID)
	w.mu.Unlock()
	w.logger.Info("Registered bridge for FDB watching",
		zap.Int("ifindex", ifindex),
		zap.Uint16("bd_id", bdID))
	if replay {
		w.syncBridge(ifindex, bdID)
	}
}

// syncBridge syncs a bridge's existing FDB to fdb_map, the way the dump at
// Start does for the bridges registered by then.
func (w *FDBWatcher) syncBridge(ifindex int, bdID uint16) {
	w.applyMu.Lock()
	defer w.applyMu.Unlock()
	neighs, err := w.neighList(0, unix.AF_BRIDGE)
	if err != nil {
		w.logger.Warn("list the FDB of a newly watched bridge; its MACs reach fdb_map as the bridge learns them again",
			zap.Int("ifindex", ifindex), zap.Error(err))
		return
	}
	for i := range neighs {
		n := &neighs[i]
		if n.MasterIndex == ifindex && isUnicastMAC(n.HardwareAddr) {
			w.learnFromBridge(nil, bdID, n, false)
		}
	}
}

// UnregisterBridge removes a bridge from the FDB watch list. The MACs it
// learned stay in fdb_map: the bridge domain may go on under another bridge.
// A bridge domain that goes away has them removed by ForgetBridgeDomain.
func (w *FDBWatcher) UnregisterBridge(ifindex int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.allowed, ifindex)
}

// ForgetBridgeDomain removes from fdb_map the MACs of bdID learned on the
// ports onPort accepts (nil: any port), the ports of its bridge, and tells
// the MAC sinks and the claimer they are gone, as a bridge's RTM_DELNEIGH
// would. The MACs learned on the bridge domain's other ports, such as an
// L2 circuit that is no bridge port, stay, and so do remote, static and
// owned entries. On an error, those removed before it are reported gone
// too.
//
// Call it after every bridge of the bridge domain is unregistered: once
// nothing watches the bridge, its removal sends no event the watcher
// takes, so the entries would go only by the fdb_aging_seconds pass, and
// in a tc-mode bridge domain never without one (ageLocal passes it by once
// it has no bridge). Meanwhile a bridge attached again with the same bd_id
// would forward to the old bridge's ports, and EVPN would advertise their
// MACs again. A replay of the bridge's FDB that read it before the
// unregistration learns nothing afterwards (learnFromBridge). The scan of
// fdb_map runs under localMu, unlike that of ForgetPortMACs: a learnFromBridge
// that read the registration before the unregistration must have written its
// entry before the scan reads fdb_map.
func (w *FDBWatcher) ForgetBridgeDomain(bdID uint16, onPort func(oif uint32) bool) error {
	if onPort == nil {
		onPort = func(uint32) bool { return true }
	}
	keep := func(k bpf.FdbKey, _ uint32) bool { return k.BdId != bdID }
	w.localMu.Lock()
	defer w.localMu.Unlock()
	gone, err := w.mapOps.FindLearnedFdbOnPorts(onPort, keep)
	if err == nil {
		gone, err = w.mapOps.DeleteLearnedFdbOnPorts(gone, onPort, keep, 0)
	}
	w.mu.RLock()
	sinks := w.snapshotMACSinks()
	w.mu.RUnlock()
	for _, k := range gone {
		mac := net.HardwareAddr(append([]byte(nil), k.Mac[:]...))
		w.notifyMAC(sinks, bdID, mac, false)
		w.releaseLocal(bdID, mac)
	}
	if err != nil {
		return fmt.Errorf("flush the local MACs of bridge domain %d: %w", bdID, err)
	}
	return nil
}

// Start begins watching FDB updates in the calling thread's network
// namespace. It subscribes, then replays the bridges' existing FDB as adds
// before it returns; the updates that arrived meanwhile are applied after
// the replay, so the latest state wins. A subscription that ends (e.g. a
// receive buffer overflow) is subscribed again (netlinksub), and the FDB is
// replayed again, so a MAC learned or moved in between still arrives. A MAC
// the bridge removed in between stays in fdb_map until an aging pass removes
// it (fdb_aging_seconds, or the local aging that runs for xdp-mode BDs,
// tc-mode bridges, MAC sinks and a LocalMACClaimer).
func (w *FDBWatcher) Start(ctx context.Context) error {
	if w.subSt == nil {
		w.subSt = netlinksub.New(w.logger, "FDB")
	}
	ns, err := netns.Get()
	if err != nil {
		return fmt.Errorf("FDB watcher: %w", err)
	}
	updates, stop, err := w.subscribeFDB()
	if err != nil {
		_ = ns.Close()
		return err
	}
	listing := netlinksub.NewListing(w.logger, "FDB")
	again := listing.Result(w.replayFDB())
	w.mu.Lock()
	w.started = true
	w.mu.Unlock()

	w.wg.Go(func() {
		defer func() { _ = ns.Close() }()
		w.follow(ctx, ns, updates, stop, listing, again)
	})

	w.wg.Go(func() {
		w.runLearnCapRecount(ctx)
	})

	w.wg.Go(func() {
		w.runCircuitForget(ctx)
	})

	// Start aging timer if configured
	if w.agingSeconds > 0 {
		w.wg.Go(func() {
			w.runAging(ctx)
		})
	} else {
		w.wg.Go(func() {
			w.runLocalAging(ctx)
		})
	}

	return nil
}

// subscribeFDB subscribes to neighbour updates in the calling thread's
// network namespace. Closing stop ends the subscription.
//
// The receive buffer is 1 MiB, so that a burst of learning does not overflow
// it. It is forced past net.core.rmem_max, which would otherwise cap it at
// twice that limit (416 KiB with the default); where forcing is not
// permitted (no CAP_NET_ADMIN), the watcher subscribes with the size
// rmem_max allows, and does so from then on.
func (w *FDBWatcher) subscribeFDB() (<-chan netlink.NeighUpdate, chan struct{}, error) {
	updates := make(chan netlink.NeighUpdate, 256)
	stop := make(chan struct{})
	opts := netlink.NeighSubscribeOptions{
		ErrorCallback:          w.subSt.OnError,
		ReceiveBufferSize:      1 << 20,
		ReceiveBufferForceSize: !w.rcvbufUnforced.Load(),
	}
	err := w.subscribe(updates, stop, opts)
	if err != nil && opts.ReceiveBufferForceSize && errors.Is(err, unix.EPERM) {
		w.rcvbufUnforced.Store(true)
		w.logger.Info("FDB watcher: the receive buffer cannot be forced to 1 MiB; net.core.rmem_max limits it", zap.Error(err))
		opts.ReceiveBufferForceSize = false
		err = w.subscribe(updates, stop, opts)
	}
	if err != nil {
		close(stop)
		return nil, nil, fmt.Errorf("subscribe to FDB updates: %w", err)
	}
	return updates, stop, nil
}

// replayFDB delivers the existing FDB entries of the registered bridges as
// adds. It lists them with a request of its own: the library's ListExisting
// would send the request to every other subscriber of the neighbour group
// (netlinksub). What an interrupted dump returned is delivered too, and the
// error is returned for a retry.
func (w *FDBWatcher) replayFDB() error {
	w.applyMu.Lock()
	defer w.applyMu.Unlock()
	neighs, err := w.neighList(0, unix.AF_BRIDGE)
	for i := range neighs {
		w.applyNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: neighs[i]}, false)
	}
	if err != nil {
		return fmt.Errorf("list the existing FDB: %w", err)
	}
	return nil
}

// follow applies the subscription's updates until the watcher stops. It
// subscribes again in ns each time the subscription ends and replays the FDB
// then, and repeats a replay that failed when again fires.
func (w *FDBWatcher) follow(ctx context.Context, ns netns.NsHandle, updates <-chan netlink.NeighUpdate, stop chan struct{}, listing *netlinksub.Listing, again <-chan time.Time) {
	if err := enterNetns(ns); err != nil {
		w.logger.Warn("FDB watcher: cannot enter the network namespace it watches; a resubscribe may watch another", zap.Error(err))
	}
	quit := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-w.done:
		}
		close(quit)
	}()
	for {
		select {
		case <-quit:
			close(stop)
			go drain(updates)
			return
		case <-again:
			again = listing.Result(w.replayFDB())
		case update, ok := <-updates:
			if ok {
				w.handleNeighUpdate(update)
				continue
			}
			close(stop)
			if !w.subSt.Again(quit, func() error {
				var err error
				updates, stop, err = w.subscribeFDB()
				return err
			}) {
				return
			}
			again = listing.Result(w.replayFDB())
		}
	}
}

// SetXDPLearnedBDs installs the predicate that marks xdp-mode BDs. Call
// before Start.
func (w *FDBWatcher) SetXDPLearnedBDs(isXDP func(bdID uint16) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.xdpLearned = isXDP
}

func (w *FDBWatcher) isXDPLearnedLocked(bdID uint16) bool {
	return w.xdpLearned != nil && w.xdpLearned(bdID)
}

// SetLocalMACClaimer installs the route applier's side of MAC Mobility. A nil
// claimer leaves every route's entry in place, as before MAC Mobility.
func (w *FDBWatcher) SetLocalMACClaimer(c LocalMACClaimer) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.claimer = c
}

func (w *FDBWatcher) localMACClaimer() LocalMACClaimer {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.claimer
}

// releaseLocal tells the claimer that the local entry of a MAC is gone.
func (w *FDBWatcher) releaseLocal(bdID uint16, mac net.HardwareAddr) {
	if c := w.localMACClaimer(); c != nil {
		c.ReleaseLocalMAC(bdID, mac)
	}
}

// learnLocal writes the local entry of a MAC seen on a port, as LearnFdb does.
// When claim is set and a route's entry is in the way, the claimer is asked to
// give it up first (MAC Mobility). Only a live observation claims: a replay of
// the bridge FDB may hold an entry for a host that has since moved away.
func (w *FDBWatcher) learnLocal(bdID uint16, mac net.HardwareAddr, oif uint32, claim bool) (bool, error) {
	local, err := w.mapOps.LearnFdb(bdID, mac, oif, claim)
	if err != nil || local || !claim {
		return local, err
	}
	// At its learning cap the BD writes no new entry, so the route's entry
	// would only be removed and written back.
	if w.mapOps.FdbLearnFull(bdID) {
		return false, nil
	}
	c := w.localMACClaimer()
	if c == nil {
		return false, nil
	}
	var learnErr error
	claimed := c.ClaimLocalMAC(bdID, mac, func() bool {
		local, learnErr = w.mapOps.LearnFdb(bdID, mac, oif, true)
		return local
	})
	return claimed && local, learnErr
}

// xdpEventRetryWait is how long StartXDPEvents waits after a failed read
// before it reads again.
var xdpEventRetryWait = 100 * time.Millisecond

// StartXDPEvents delivers XDP-learned local MACs to the MAC sinks as adds.
// For an add or a move the data plane already wrote the fdb_map entry, so
// nothing is synced; for FdbEventRemoteHeld the local entry is written here
// once the remote one gives way. Aging withdraws them through the usual
// ageAndWithdraw path. A failed read is tried again after xdpEventRetryWait.
// The source is closed on Stop.
func (w *FDBWatcher) StartXDPEvents(src FdbEventSource) {
	w.wg.Go(func() {
		<-w.done
		_ = src.Close()
	})
	w.wg.Go(func() {
		for {
			ev, err := src.Read()
			if err != nil {
				if errors.Is(err, bpf.ErrFdbEventsClosed) {
					return
				}
				w.logger.Debug("XDP FDB event read failed", zap.Error(err))
				// A failure that lasts must not spin a core.
				select {
				case <-w.done:
					return
				case <-time.After(xdpEventRetryWait):
				}
				continue
			}
			if ev.BdID == 0 || !isUnicastMAC(ev.MAC) {
				continue
			}
			w.logger.Debug("XDP learned local MAC",
				zap.Uint16("bd_id", ev.BdID), zap.String("mac", ev.MAC.String()),
				zap.Uint32("oif", ev.Oif), zap.Uint8("kind", ev.Kind))
			w.mu.RLock()
			sinks := w.snapshotMACSinks()
			w.mu.RUnlock()
			if ev.Kind == bpf.FdbEventRemoteHeld {
				// The data plane could not write the entry: write it here,
				// after the route's entry gave way.
				w.syncAndNotify(sinks, ev.BdID, ev.MAC, int(ev.Oif), true)
				continue
			}
			w.notifyMAC(sinks, ev.BdID, ev.MAC, true)
		}
	})
}

// reconcileLocalMACs re-announces the local MACs in fdb_map. A full ring
// buffer drops xdp-mode events, and in a tc-mode BD no event follows when
// XDP learns back a MAC the bridge has aged; the sinks dedup, so this pass
// only fills in what was lost. The addresses of bridge ports and of the bridge
// itself are not re-announced.
func (w *FDBWatcher) reconcileLocalMACs(kernel *bridgeFDB) {
	w.mu.RLock()
	sinks := w.snapshotMACSinks()
	w.mu.RUnlock()
	if c := w.localMACClaimer(); c != nil {
		defer c.ReleaseGoneLocalMACs()
	}
	if len(sinks) == 0 {
		return
	}
	defer withdrawGoneMACs(sinks)
	byBD, err := w.mapOps.ListLocalDynamicFdb(0)
	if err != nil {
		w.logger.Warn("FDB reconciliation failed", zap.Error(err))
		return
	}
	for bdID, macs := range byBD {
		w.mu.RLock()
		xdp := w.isXDPLearnedLocked(bdID)
		w.mu.RUnlock()
		for _, mac := range macs {
			if xdp || kernel.mayAdvertise(bdID, mac) {
				w.announceIfLocal(sinks, bdID, mac)
			}
		}
	}
}

// withdrawGoneMACs has every sink that implements MACReconciler withdraw
// what it advertised for MACs that are no longer local entries.
func withdrawGoneMACs(sinks []MACSink) {
	for _, sink := range sinks {
		if r, ok := sink.(MACReconciler); ok {
			r.WithdrawGoneMACs()
		}
	}
}

// announceIfLocal re-announces a MAC only if it is still in fdb_map, so a MAC
// the list above read before its withdrawal does not come back. Holding
// localMu makes the check and the announcement atomic against a withdrawal.
func (w *FDBWatcher) announceIfLocal(sinks []MACSink, bdID uint16, mac net.HardwareAddr) {
	w.localMu.Lock()
	defer w.localMu.Unlock()
	if w.mapOps.LocalFdbSeen(bdID, mac, 0) {
		w.notifyMAC(sinks, bdID, mac, true)
	}
}

// bridgeFDB is one dump of the kernel FDB of the bridges in tc-mode BDs.
// unknown means the dump failed: nothing is known about those bridges.
type bridgeFDB struct {
	bds     map[uint16]struct{}     // BDs with a registered bridge
	held    map[bpf.FdbKey][]uint32 // every MAC the bridges hold, with the ports they hold it on
	devices map[bpf.FdbKey]struct{} // the MACs that are a port's or a bridge's own address
	unknown bool
}

// holds reports whether the bridge still has an entry for k on port oif, the
// port of the fdb_map entry, or might have. A MAC it holds only on another
// port is not held there: XDP has seen the host on oif since, or the host
// left oif for a port XDP does not watch, and the bridge sends no
// notification that would remove the entry on oif.
func (f *bridgeFDB) holds(k bpf.FdbKey, oif uint32) bool {
	if f.unknown {
		_, ok := f.bds[k.BdId]
		return ok
	}
	return slices.Contains(f.held[k], oif)
}

// mayAdvertise reports whether a local MAC of the BD may be advertised: the BD
// has a registered bridge and the MAC is not a device's own address.
func (f *bridgeFDB) mayAdvertise(bd uint16, mac net.HardwareAddr) bool {
	if _, ok := f.bds[bd]; !ok || f.unknown {
		return false
	}
	_, device := f.devices[bpf.FdbKey{BdId: bd, Mac: [6]byte(mac)}]
	return !device
}

// dumpBridgeFDB returns the kernel FDB of the tc-mode bridges. A failed dump
// is logged and reported through unknown, so aging and reconciliation that do
// not depend on it can continue.
func (w *FDBWatcher) dumpBridgeFDB() *bridgeFDB {
	bdOf := w.tcBridges()
	if len(bdOf) == 0 {
		return w.bridgeFDBOf(bdOf, nil)
	}
	neighs, err := w.neighList(0, unix.AF_BRIDGE)
	if err != nil {
		w.logger.Warn("FDB aging: dump the bridge FDB", zap.Error(err))
		f := w.bridgeFDBOf(bdOf, nil)
		f.unknown = true
		return f
	}
	return w.bridgeFDBOf(bdOf, neighs)
}

// tcBridges returns the BD of each registered bridge of a tc-mode BD, by the
// bridge's ifindex.
func (w *FDBWatcher) tcBridges() map[int]uint16 {
	w.mu.RLock()
	defer w.mu.RUnlock()
	bdOf := make(map[int]uint16, len(w.allowed))
	for ifindex, bd := range w.allowed {
		if !w.isXDPLearnedLocked(bd) {
			bdOf[ifindex] = bd
		}
	}
	return bdOf
}

// bridgeFDBOf sorts a listing of the bridge FDB by the bridges of bdOf.
func (w *FDBWatcher) bridgeFDBOf(bdOf map[int]uint16, neighs []netlink.Neigh) *bridgeFDB {
	f := &bridgeFDB{
		bds:     make(map[uint16]struct{}, len(bdOf)),
		held:    make(map[bpf.FdbKey][]uint32),
		devices: make(map[bpf.FdbKey]struct{}),
	}
	for _, bd := range bdOf {
		f.bds[bd] = struct{}{}
	}
	for i := range neighs {
		n := &neighs[i]
		bd, ok := bdOf[n.MasterIndex]
		if !ok || !isUnicastMAC(n.HardwareAddr) {
			continue
		}
		k := bpf.FdbKey{BdId: bd, Mac: [6]byte(n.HardwareAddr)}
		f.held[k] = append(f.held[k], uint32(n.LinkIndex))
		if w.isDeviceAddress(n) {
			f.devices[k] = struct{}{}
		}
	}
	return f
}

// SetAgingSeconds configures the FDB aging timeout.
func (w *FDBWatcher) SetAgingSeconds(seconds int) {
	w.agingSeconds = seconds
}

// SetMACSink installs the primary sink for local MAC add/delete events, used
// by EVPN RT2 auto-advertise. A second call replaces it, and a nil sink
// removes it, leaving any sink added through AddMACSink in place. It is safe
// to call at any time (guarded by w.mu), but setting it after Start means the
// boot-time replay of the existing FDB has already run, so MACs present at that point
// are not delivered to the sink.
func (w *FDBWatcher) SetMACSink(sink MACSink) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.primarySinkID != 0 {
		w.removeMACSinkLocked(w.primarySinkID)
		w.primarySinkID = 0
	}
	if sink == nil {
		return
	}
	w.primarySinkID = w.addMACSinkLocked(sink)
}

// AddMACSink registers an additional sink alongside the primary one and
// returns a remove func that is safe to call more than once. Sinks are
// notified in registration order; each gets its own copy of the MAC, so one
// consumer cannot corrupt another's.
func (w *FDBWatcher) AddMACSink(sink MACSink) func() {
	if sink == nil {
		return func() {}
	}
	w.mu.Lock()
	id := w.addMACSinkLocked(sink)
	w.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.removeMACSinkLocked(id)
			if w.primarySinkID == id {
				w.primarySinkID = 0
			}
		})
	}
}

// addMACSinkLocked appends sink and returns its id. Caller holds w.mu.
func (w *FDBWatcher) addMACSinkLocked(sink MACSink) uint64 {
	w.nextSinkID++
	id := w.nextSinkID
	w.macSinks = append(w.macSinks, macSinkEntry{id: id, sink: sink})
	return id
}

// removeMACSinkLocked drops the sink registered under id. Caller holds w.mu.
func (w *FDBWatcher) removeMACSinkLocked(id uint64) {
	for i, e := range w.macSinks {
		if e.id == id {
			w.macSinks = append(w.macSinks[:i], w.macSinks[i+1:]...)
			return
		}
	}
}

// snapshotMACSinks copies the current sink list so delivery runs without
// holding w.mu (a sink may call back into the watcher).
func (w *FDBWatcher) snapshotMACSinks() []MACSink {
	if len(w.macSinks) == 0 {
		return nil
	}
	out := make([]MACSink, 0, len(w.macSinks))
	for _, e := range w.macSinks {
		out = append(out, e.sink)
	}
	return out
}

func (w *FDBWatcher) runAging(ctx context.Context) {
	interval := time.Duration(w.agingSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-ticker.C:
			w.ageAndWithdraw(uint64(w.agingSeconds) * 1e9)
		}
	}
}

// Without fdb_aging_seconds, the kernel bridge still ages the local MACs it
// holds in a tc-mode BD, and its RTM_DELNEIGH withdraws them. Nothing else
// would age the local MACs of an xdp-mode BD, whose frames never reach the
// bridge, or those of a tc-mode BD that XDP has learned with no bridge entry
// behind them, so they are aged here at the bridge's default ageing time. The
// pass also re-announces what the data plane learned but no event reported.
const (
	localAgingDefault  = 300 * time.Second
	localAgingInterval = 30 * time.Second
	// recentlySeen is how recently XDP must have seen a MAC for an expiry in
	// the bridge not to count as the host being gone.
	recentlySeen = uint64(30 * time.Second)
)

func (w *FDBWatcher) runLocalAging(ctx context.Context) {
	ticker := time.NewTicker(localAgingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-ticker.C:
			w.ageLocal(uint64(localAgingDefault))
		}
	}
}

// runLearnCapRecount recounts the dynamic entries of the BDs with a
// learning cap every localAgingInterval, so the entries removed since (by
// ageing, a bridge notification or a lost port) free their place within that
// time. It logs a BD that reaches its cap, once until it falls below it.
func (w *FDBWatcher) runLearnCapRecount(ctx context.Context) {
	ticker := time.NewTicker(localAgingInterval)
	defer ticker.Stop()
	full := map[uint16]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-ticker.C:
			full = w.recountLearnCaps(full)
		}
	}
}

// recountLearnCaps runs one recount and returns the BDs now at their cap,
// logging those that were not before.
func (w *FDBWatcher) recountLearnCaps(before map[uint16]bool) map[uint16]bool {
	bds, err := w.mapOps.RecountLearnedFdb()
	if err != nil {
		w.logger.Warn("FDB learning cap: recount failed", zap.Error(err))
		return before
	}
	now := make(map[uint16]bool, len(bds))
	for _, bd := range bds {
		now[bd] = true
		if !before[bd] {
			w.logger.Warn("FDB learning cap reached: new MACs of the bridge domain are flooded, not learned",
				zap.Uint16("bd_id", bd))
		}
	}
	return now
}

// ageLocal runs one pass of the above. It does nothing when no BD runs in xdp
// mode, no bridge of a tc-mode BD is registered, nobody consumes local MACs
// and no route applier waits on local MACs going away (LocalMACClaimer). A
// tc-mode BD alone keeps it going: a MAC whose bridge entry expired while XDP
// still saw it is left to this pass (handleNeighUpdate), with or without BGP.
func (w *FDBWatcher) ageLocal(maxAgeNs uint64) {
	w.mu.RLock()
	idle := w.xdpLearned == nil && len(w.allowed) == 0 && len(w.macSinks) == 0 && w.claimer == nil
	w.mu.RUnlock()
	if idle {
		return
	}
	kernel := w.dumpBridgeFDB()
	defer w.reconcileLocalMACs(kernel)
	aged, err := w.mapOps.AgeLocalFdbEntries(maxAgeNs, func(bdID uint16) bool {
		if _, tc := kernel.bds[bdID]; tc {
			return true
		}
		w.mu.RLock()
		defer w.mu.RUnlock()
		return w.isXDPLearnedLocked(bdID)
	}, kernel.holds)
	if err != nil {
		w.logger.Warn("FDB aging error", zap.Error(err))
		return
	}
	w.noteFdbMapUsage()
	w.withdrawAged(aged)
}

// ageAndWithdraw runs one BPF aging pass and withdraws the RT2 for each aged
// locally-learned MAC. A MAC the bridge of a tc-mode BD still holds on the
// port of its entry stays: the kernel owns its lifetime, ages it on its own
// clock and reports the removal, and it sends no event that could put back an
// entry removed here. Entries that XDP learned without a bridge entry behind
// them on their port still age here, so they cannot stay advertised with no
// data-plane entry behind them.
func (w *FDBWatcher) ageAndWithdraw(maxAgeNs uint64) {
	kernel := w.dumpBridgeFDB()
	defer w.reconcileLocalMACs(kernel)
	aged, err := w.mapOps.AgeFdbEntries(maxAgeNs, kernel.holds)
	if err != nil {
		w.logger.Warn("FDB aging error", zap.Error(err))
		return
	}
	w.noteFdbMapUsage()
	w.withdrawAged(aged)
}

// Read the latest observation inside the logging lock. An ageing pass
// returning late must not announce room after a newer refused insert.
func (w *FDBWatcher) noteFdbMapUsage() {
	w.fdbFullMu.Lock()
	defer w.fdbFullMu.Unlock()
	entries, capacity, seq := w.mapOps.FdbMapUsage()
	if capacity <= 0 {
		return
	}
	if seq != w.fdbRefusalSeq {
		w.fdbRefusalSeq = seq
		w.logFdbUsageLocked(-1, capacity)
	}
	if entries >= 0 {
		w.logFdbUsageLocked(entries, capacity)
	}
}

func (w *FDBWatcher) logFdbUsageLocked(entries, capacity int) {
	full := entries < 0 || entries >= capacity
	if full == w.fdbFull {
		return
	}
	w.fdbFull = full
	fields := []zap.Field{zap.Int("capacity", capacity)}
	if entries >= 0 {
		fields = append(fields, zap.Int("entries", entries))
	}
	if full {
		w.logger.Warn("FDB map is full: new MACs cannot be learned or advertised. To make room, free unused entries. "+
			"Increasing settings.entries.fdb.capacity on pinned maps requires a planned rebuild and state restoration (see "+bpf.PinRebuildGuide+")", fields...)
		return
	}
	w.logger.Info("FDB map has room again", fields...)
}

// withdrawAged reports each aged MAC to the sinks as removed. A remote entry
// is reported too: it may have been a local MAC this PE advertised until the
// data plane learned it from a frame that came through the core (the host
// moved to another PE), which sends no event. The sinks withdraw only what
// they advertised. The claimer hears of each, so an RT2 that stood aside
// for a local MAC is installed again.
func (w *FDBWatcher) withdrawAged(aged []bpf.AgedFdbEntry) {
	if len(aged) == 0 {
		return
	}
	w.mu.RLock()
	sinks := w.snapshotMACSinks()
	w.mu.RUnlock()
	for _, a := range aged {
		w.notifyMAC(sinks, a.BDID, a.MAC, false)
		w.releaseLocal(a.BDID, a.MAC)
	}
	w.logger.Info("FDB aging: deleted stale entries", zap.Int("count", len(aged)))
}

// ForgetPortMACs removes from fdb_map the MACs learned on the ports lost
// selects, attachment circuits that went down or away, and withdraws them,
// as the kernel bridge's flush of a port does in a tc-mode BD. Nothing else
// flushes a port in an xdp-mode BD, or the MACs of a tc-mode BD that XDP
// learned without the bridge: remote PEs would send to the dead port until
// ageing. A route's or an operator's entry stays, and so does one the
// bridge of a tc-mode BD still holds on a lost port: the bridge keeps its
// static entries over a loss of carrier and sends no notification that would
// write them back, and it reports the removal of a dynamic one itself. One it
// holds on another port goes: the host moved to the lost port without the
// bridge seeing it, and the bridge's removal from the old port leaves the
// entry and its RT2 (forgetFromBridge). It returns how
// many MACs it removed; on an error, those removed before it are withdrawn
// too. When the dump of the bridges failed, the MACs of tc-mode BDs all stay
// and the error asks the caller to try again. The scan of fdb_map runs
// without localMu, so a port that flaps does not hold up learning for a scan
// each time; the removal checks each key it found again, under localMu.
func (w *FDBWatcher) ForgetPortMACs(lost func(oif uint32) bool) (int, error) {
	return w.forgetLearned(lost, nil, 0)
}

// CircuitPort is the port and the bridge domain of an L2 circuit, which the
// MACs learned on it carry in fdb_map.
type CircuitPort struct {
	Ifindex uint32
	BdID    uint16
}

// ForgetCircuitMACs queues for removal the MACs of the given circuits, L2
// circuits removed while their interface stays, and returns at once. A
// goroutine of the watcher removes and withdraws them as ForgetPortMACs does,
// in one scan of fdb_map for every circuit queued until it gets to them, so
// a request that removes many circuits does not cost a scan each. The MACs
// the port learned for its other circuits' bridge domains stay. What is
// queued before Start is removed once Start runs; after Stop nothing removes
// them, and they are left to ageing.
func (w *FDBWatcher) ForgetCircuitMACs(circuits ...CircuitPort) {
	w.circuitMu.Lock()
	defer w.circuitMu.Unlock()
	if w.goneCircuits == nil {
		w.goneCircuits = make(map[CircuitPort]struct{}, len(circuits))
	}
	for _, c := range circuits {
		w.goneCircuits[c] = struct{}{}
	}
	select {
	case w.circuitWakeLocked() <- struct{}{}:
	default: // a pass is due already
	}
}

// circuitWakeLocked returns the channel that wakes runCircuitForget. The
// caller holds circuitMu.
func (w *FDBWatcher) circuitWakeLocked() chan struct{} {
	if w.circuitWake == nil {
		w.circuitWake = make(chan struct{}, 1)
	}
	return w.circuitWake
}

// runCircuitForget removes the MACs of the queued circuits each time
// ForgetCircuitMACs wakes it.
func (w *FDBWatcher) runCircuitForget(ctx context.Context) {
	w.circuitMu.Lock()
	wake := w.circuitWakeLocked()
	w.circuitMu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.done:
			return
		case <-wake:
			w.forgetQueuedCircuits()
		}
	}
}

// forgetQueuedCircuits removes, in one pass, the MACs of the circuits
// queued so far. A failure is logged: the MACs it did not remove are left
// to ageing.
func (w *FDBWatcher) forgetQueuedCircuits() {
	w.circuitMu.Lock()
	gone := w.goneCircuits
	w.goneCircuits = nil
	w.circuitMu.Unlock()
	if len(gone) == 0 {
		return
	}
	// A pinned circuit without a state record may still serve the port,
	// or the circuit may have been recreated while queued. Check once per
	// batch. A circuit created during or after this listing can also learn
	// on that port, so keep entries refreshed since the listing began.
	beforeNs := bpf.CurrentKtimeNs()
	live, err := w.mapOps.ListHeadendL2()
	if err != nil {
		w.logger.Warn("list L2 circuits before removing learned MACs; leaving them to ageing", zap.Error(err))
		return
	}
	for k, e := range live {
		delete(gone, CircuitPort{Ifindex: k.Ifindex, BdID: e.BdId})
	}
	if len(gone) == 0 {
		return
	}
	n, err := w.forgetLearned(func(uint32) bool { return true }, gone, beforeNs)
	if err != nil {
		w.logger.Warn("forget the MACs learned on removed L2 circuits; those left stay until ageing", zap.Error(err))
	}
	if n > 0 {
		w.logger.Info("Forgot the MACs learned on removed L2 circuits", zap.Int("count", n), zap.Int("circuits", len(gone)))
	}
}

// forgetLearned removes dynamic local MACs on the selected ports that the
// bridge no longer holds there. For removed circuits, restrict the pass to
// their bridge domains and to MACs last seen before the circuit listing.
func (w *FDBWatcher) forgetLearned(lost func(oif uint32) bool, circuits map[CircuitPort]struct{}, beforeNs uint64) (int, error) {
	kernel := w.dumpBridgeFDB()
	keep := kernel.holds
	if circuits != nil {
		keep = func(k bpf.FdbKey, oif uint32) bool {
			_, removed := circuits[CircuitPort{Ifindex: oif, BdID: k.BdId}]
			return !removed || kernel.holds(k, oif)
		}
	}
	found, err := w.mapOps.FindLearnedFdbOnPorts(lost, keep)
	if err != nil {
		return 0, err
	}
	w.localMu.Lock()
	defer w.localMu.Unlock()
	gone, err := w.mapOps.DeleteLearnedFdbOnPorts(found, lost, keep, beforeNs)
	if err == nil && kernel.unknown {
		err = errors.New("the bridge FDB could not be read: the MACs of tc-mode bridge domains stay for now")
	}
	if len(gone) > 0 {
		w.mu.RLock()
		sinks := w.snapshotMACSinks()
		w.mu.RUnlock()
		for _, k := range gone {
			mac := net.HardwareAddr(append([]byte(nil), k.Mac[:]...))
			w.notifyMAC(sinks, k.BdId, mac, false)
			w.releaseLocal(k.BdId, mac)
		}
	}
	return len(gone), err
}

func (w *FDBWatcher) handleNeighUpdate(update netlink.NeighUpdate) {
	w.applyMu.Lock()
	defer w.applyMu.Unlock()
	w.applyNeighUpdate(update, true)
}

// applyNeighUpdate applies one bridge FDB update; live is false for the
// entries of a replay, which do not claim a route's entry (learnLocal).
func (w *FDBWatcher) applyNeighUpdate(update netlink.NeighUpdate, live bool) {
	neigh := update.Neigh

	if neigh.Family != unix.AF_BRIDGE {
		return
	}

	// Filter: only process FDB entries from registered bridges
	w.mu.RLock()
	bdID, ok := w.allowed[neigh.MasterIndex]
	sinks := w.snapshotMACSinks()
	xdp := ok && w.isXDPLearnedLocked(bdID)
	w.mu.RUnlock()
	if !ok || xdp {
		return
	}

	mac := neigh.HardwareAddr
	if !isUnicastMAC(mac) {
		return
	}

	switch update.Type {
	case unix.RTM_NEWNEIGH:
		w.learnFromBridge(sinks, bdID, &neigh, live)

	case unix.RTM_DELNEIGH:
		w.forgetFromBridge(sinks, bdID, &neigh)
	}
}

// forgetFromBridge applies the bridge's removal of one FDB entry: it removes
// the local entry the bridge's port had and withdraws the MAC. An expiry of a
// MAC XDP is still seeing only means the bridge lost sight of it (the host
// sends to remote MACs, which XDP encapsulates past the bridge). Keep it; the
// aging pass removes it once XDP stops seeing it too. A local entry that
// DeleteLearnedFdb keeps (on another port, static or owned) keeps its RT2
// too: on another port, the host moved there and XDP learned it while the
// bridge still held the old port. A failed delete still withdraws: the bridge
// says the MAC is gone. The claimer hears of every removal; it keeps its
// claim while a dynamic local entry is left.
func (w *FDBWatcher) forgetFromBridge(sinks []MACSink, bdID uint16, neigh *netlink.Neigh) {
	mac := neigh.HardwareAddr
	if neigh.State&netlink.NUD_STALE != 0 && w.mapOps.LocalFdbSeen(bdID, mac, recentlySeen) {
		return
	}
	w.localMu.Lock()
	defer w.localMu.Unlock()
	err := w.mapOps.DeleteLearnedFdb(bdID, net.HardwareAddr(mac), uint32(neigh.LinkIndex))
	if err != nil {
		w.logger.Debug("Failed to delete FDB entry from BPF map",
			zap.String("mac", mac.String()),
			zap.Uint16("bd_id", bdID),
			zap.Error(err))
	}
	if err != nil || !w.mapOps.LocalFdbSeen(bdID, mac, 0) {
		w.notifyMAC(sinks, bdID, mac, false)
	}
	w.releaseLocal(bdID, mac)
}

// learnFromBridge applies one bridge FDB entry. The address of a bridge port
// or of the bridge itself is synced to fdb_map, so frames to it are not
// flooded, but is not advertised: a frame decapsulated for it cannot reach the
// host through the bridge's transmit path, and advertising it would spend a
// route on every PE for each port. It is withdrawn in case it was advertised
// before the bridge took it over. A live entry (claim) may take the place of
// a route's entry (learnLocal); a device address never does.
//
// It learns only while the bridge is still registered under bdID, checked
// under localMu: a caller read the registration before it listed or
// received the entry, and a detach in between (ForgetBridgeDomain) must
// not have an entry of the gone bridge written after its flush.
func (w *FDBWatcher) learnFromBridge(sinks []MACSink, bdID uint16, n *netlink.Neigh, claim bool) {
	w.localMu.Lock()
	defer w.localMu.Unlock()
	w.mu.RLock()
	registered, ok := w.allowed[n.MasterIndex]
	w.mu.RUnlock()
	if !ok || registered != bdID {
		return
	}
	if w.isDeviceAddress(n) {
		w.syncAndNotify(nil, bdID, n.HardwareAddr, n.LinkIndex, false)
		w.notifyMAC(sinks, bdID, n.HardwareAddr, false)
		return
	}
	w.syncAndNotify(sinks, bdID, n.HardwareAddr, n.LinkIndex, claim)
}

// isDeviceAddress reports whether a bridge entry is the address of the device
// it is on, or sits on the bridge device itself. Local entries also include
// the ones an operator pins on a port (`bridge fdb add MAC dev tap0 master` is
// permanent by default), which reach a workload through fdb_map and are
// advertised like any other. A device that no longer exists counts: it is
// about to go away. Any other lookup failure says nothing, so the entry stays
// advertised.
func (w *FDBWatcher) isDeviceAddress(n *netlink.Neigh) bool {
	if n.State&netlink.NUD_PERMANENT == 0 {
		return false
	}
	if n.LinkIndex == n.MasterIndex {
		return true
	}
	addr, err := w.lookupDeviceAddr(n.LinkIndex)
	if err != nil {
		return errors.As(err, &netlink.LinkNotFoundError{})
	}
	return bytes.Equal(addr, n.HardwareAddr)
}

func (w *FDBWatcher) lookupDeviceAddr(ifindex int) (net.HardwareAddr, error) {
	if w.deviceAddr != nil {
		return w.deviceAddr(ifindex)
	}
	return linkHardwareAddr(ifindex)
}

func linkHardwareAddr(ifindex int) (net.HardwareAddr, error) {
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return nil, err
	}
	return l.Attrs().HardwareAddr, nil
}

// syncAndNotify installs a locally-learned MAC into the BPF fdb_map and, only on
// acceptance, forwards it to the EVPN auto-advertise sink as an add. Gating the
// sink on the data-plane write means RT2 is never advertised for a MAC the data
// plane cannot decap to (which would blackhole remote traffic). Shared by the
// live update path (handleNeighUpdate) and the replay path (DumpBridge), so the
// two cannot drift on this safety rule. The caller has already filtered to a
// registered bridge and a unicast MAC.
func (w *FDBWatcher) syncAndNotify(sinks []MACSink, bdID uint16, mac net.HardwareAddr, linkIndex int, claim bool) {
	local, err := w.learnLocal(bdID, mac, uint32(linkIndex), claim)
	if err != nil {
		if errors.Is(err, unix.E2BIG) {
			w.noteFdbMapUsage()
		}
		w.logger.Debug("Failed to sync FDB entry to BPF map",
			zap.String("mac", mac.String()), zap.Uint16("bd_id", bdID), zap.Error(err))
		return
	}
	if local {
		w.notifyMAC(sinks, bdID, mac, true)
	}
}

// notifyMAC forwards a local MAC change to every registered sink. Each gets its
// own copy: the netlink-supplied slice may be reused, and one sink retaining or
// mutating the MAC must not affect the next.
func (w *FDBWatcher) notifyMAC(sinks []MACSink, bdID uint16, mac net.HardwareAddr, added bool) {
	for _, sink := range sinks {
		sink.OnLocalMAC(bdID, append(net.HardwareAddr(nil), mac...), added)
	}
}

// isUnicastMAC reports whether mac is a 6-byte unicast address (the only FDB
// entries the watcher forwards: broadcast/multicast are skipped).
func isUnicastMAC(mac net.HardwareAddr) bool {
	return len(mac) == 6 && mac[0]&0x01 == 0
}

// DumpBridge replays the existing kernel FDB of registered bridges through the
// same sync-then-advertise path as a live add, for EVPN RT2 auto-advertise. The
// boot-time replay of the existing FDB in Start only reaches the sink if it was set
// before Start; a bridge registered later (or whose sink is wired after Start)
// needs this to pick up MACs already learned. Each MAC is re-synced into the BPF
// fdb_map (idempotent, and a backstop for a failed Start-time Put) and advertised
// only on success; the sink dedups, so a replay is idempotent. In a tc-mode BD
// the local MACs only fdb_map holds are announced too, as the reconciliation
// pass announces them (reconcileLocalMACs); in an xdp-mode BD fdb_map holds
// them all. One call lists the bridge FDB and fdb_map once for all the bridges
// it is given, so a replay of every bridge domain costs one listing of each,
// not one per bridge domain. A bridge that is not registered, or a failed
// listing, is reported in the error; the other bridges are still replayed. A
// no-op when no sink is set.
func (w *FDBWatcher) DumpBridge(ifindexes ...int) error {
	sinks, tc, xdp, errs := w.replayTargets(ifindexes)
	if len(sinks) == 0 || len(tc) == 0 && len(xdp) == 0 {
		return errors.Join(errs...)
	}
	neighs, err := w.replayBridges(sinks, tc)
	if err != nil {
		errs = append(errs, err)
		clear(tc)
	}
	tcBDs := make(map[uint16]struct{}, len(tc))
	for _, bdID := range tc {
		tcBDs[bdID] = struct{}{}
	}
	if err := w.replayFdbMap(sinks, tcBDs, xdp, neighs); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// replayBridges lists the bridge FDB once and syncs the entries of the
// tc-mode bridges tc names to fdb_map, advertising each, and returns the
// listing. It holds applyMu, which keeps the bridge's notifications back
// until the adds are written; the fdb_map pass of the replay after it needs
// no such order, as announceIfLocal reads fdb_map again under localMu, and
// a replay of xdp-mode BDs alone does not take it.
func (w *FDBWatcher) replayBridges(sinks []MACSink, tc map[int]uint16) ([]netlink.Neigh, error) {
	if len(tc) == 0 {
		return nil, nil
	}
	w.applyMu.Lock()
	defer w.applyMu.Unlock()
	neighs, err := w.neighList(0, unix.AF_BRIDGE)
	if err != nil {
		return nil, fmt.Errorf("list bridge FDB: %w", err)
	}
	for i := range neighs {
		n := &neighs[i]
		bdID, ok := tc[n.MasterIndex]
		if !ok || !isUnicastMAC(n.HardwareAddr) {
			continue
		}
		// Same path as a live add: re-sync the BPF fdb_map (idempotent for entries
		// already present, and a backstop if a Start-time Put had failed) and only
		// then advertise RT2, so a MAC missing from the data plane is not advertised.
		w.learnFromBridge(sinks, bdID, n, false)
	}
	return neighs, nil
}

// replayTargets sorts the bridges a DumpBridge is given into those of tc-mode
// BDs (by ifindex) and the xdp-mode BDs, and reports the ones not
// registered.
func (w *FDBWatcher) replayTargets(ifindexes []int) (sinks []MACSink, tc map[int]uint16, xdp map[uint16]struct{}, errs []error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	sinks = w.snapshotMACSinks()
	tc = make(map[int]uint16, len(ifindexes))
	xdp = make(map[uint16]struct{})
	for _, ifindex := range ifindexes {
		bdID, ok := w.allowed[ifindex]
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("bridge ifindex %d is not registered", ifindex))
		case w.isXDPLearnedLocked(bdID):
			xdp[bdID] = struct{}{}
		default:
			tc[ifindex] = bdID
		}
	}
	return sinks, tc, xdp, errs
}

// replayFdbMap announces, from one listing of fdb_map, the local MACs of the
// xdp-mode BDs xdp names, whose bridge never learned them, and those of the
// tc-mode BDs tc names that only fdb_map holds (XDP learned them, and the
// bridge aged them while XDP still saw them), as the reconciliation pass
// announces them. neighs is the listing of the bridge FDB the replay used.
func (w *FDBWatcher) replayFdbMap(sinks []MACSink, tc, xdp map[uint16]struct{}, neighs []netlink.Neigh) error {
	if len(tc)+len(xdp) == 0 {
		return nil
	}
	var only uint16 // the one BD of the replay, or 0: every BD
	if len(tc)+len(xdp) == 1 {
		for bd := range tc {
			only = bd
		}
		for bd := range xdp {
			only = bd
		}
	}
	byBD, err := w.mapOps.ListLocalDynamicFdb(only)
	if err != nil {
		return fmt.Errorf("list the local MACs of fdb_map: %w", err)
	}
	bridges := w.tcBridges()
	maps.DeleteFunc(bridges, func(_ int, bd uint16) bool { _, ok := tc[bd]; return !ok })
	kernel := w.bridgeFDBOf(bridges, neighs)
	for bdID, macs := range byBD {
		if _, ok := xdp[bdID]; ok {
			for _, mac := range macs {
				w.announceIfLocal(sinks, bdID, mac)
			}
			continue
		}
		if _, ok := tc[bdID]; !ok {
			continue
		}
		for _, mac := range macs {
			if _, held := kernel.held[bpf.FdbKey{BdId: bdID, Mac: [6]byte(mac)}]; !held && kernel.mayAdvertise(bdID, mac) {
				w.announceIfLocal(sinks, bdID, mac)
			}
		}
	}
	return nil
}

// Stop stops the FDB watcher and waits for cleanup
func (w *FDBWatcher) Stop() {
	select {
	case <-w.done:
	default:
		close(w.done)
	}
	w.wg.Wait()
}
