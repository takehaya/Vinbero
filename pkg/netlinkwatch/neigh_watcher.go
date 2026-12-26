package netlinkwatch

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// NeighSink consumes local SVI ARP/ND neighbor events the NeighWatcher
// observes, for EVPN Symmetric IRB Dual-TLV RT2 auto-advertisement.
type NeighSink interface {
	OnLocalNeigh(bdID uint16, mac net.HardwareAddr, ip netip.Addr, added bool)
}

type neighKey struct {
	sviIfindex int
	ip         netip.Addr
}

type learnedNeigh struct {
	mac       net.HardwareAddr
	delivered bool
}

type sviWatchEntry struct {
	bdID      uint16
	ignoreIPs map[netip.Addr]struct{}
	ignoreMAC [6]byte
	hasIgnMAC bool
}

const (
	neighActiveStates   = netlink.NUD_REACHABLE | netlink.NUD_STALE | netlink.NUD_DELAY | netlink.NUD_PROBE
	neighInactiveStates = netlink.NUD_FAILED | netlink.NUD_INCOMPLETE
	neighStaticStates   = netlink.NUD_PERMANENT | netlink.NUD_NOARP
)

// NeighWatcher watches Linux IPv4 ARP and IPv6 ND neighbor updates on
// registered IRB SVI bridge interfaces and forwards local host bindings to
// NeighSink. Static/suppressed entries (NUD_PERMANENT / NUD_NOARP), link-local
// addresses, multicast/loopback/unspecified addresses, and configured Anycast
// gateway IPs/MAC are filtered out so remote/static entries cannot loop back
// into BGP origination.
type NeighWatcher struct {
	logger *zap.Logger
	// notifyMu serializes neighbor event processing and sink callbacks (including
	// RegisterSVI ignore-set withdrawals, UnregisterSVI, SetNeighSink, and DumpSVI)
	// so updates cannot reorder delete-then-add transitions. Acquired strictly outside mu.
	notifyMu  sync.Mutex
	mu        sync.RWMutex
	svis      map[int]sviWatchEntry
	learned   map[neighKey]learnedNeigh
	sink      NeighSink
	neighList func(linkIndex, family int) ([]netlink.Neigh, error)
	subscribe func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, options netlink.NeighSubscribeOptions) error
	subSt     *netlinksub.State
	done      chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

// NewNeighWatcher constructs a NeighWatcher with default kernel netlink hooks.
func NewNeighWatcher(logger *zap.Logger) *NeighWatcher {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &NeighWatcher{
		logger:    logger.Named("neigh_watcher"),
		svis:      make(map[int]sviWatchEntry),
		learned:   make(map[neighKey]learnedNeigh),
		neighList: netlink.NeighList,
		subscribe: netlink.NeighSubscribeWithOptions,
		subSt:     netlinksub.New(logger, "Neigh"),
		done:      make(chan struct{}),
	}
}

// RegisterSVI registers (or updates) an SVI bridge interface for ARP/ND watching.
// ignoreIPs (Anycast GW IPs) and ignoreMAC (Anycast GW MAC) are excluded from
// sink notifications.
func (w *NeighWatcher) RegisterSVI(sviIfindex int, bdID uint16, ignoreIPs []netip.Addr, ignoreMAC net.HardwareAddr) {
	entry := sviWatchEntry{
		bdID:      bdID,
		ignoreIPs: make(map[netip.Addr]struct{}, len(ignoreIPs)),
	}
	for _, ip := range ignoreIPs {
		if ip = ip.Unmap(); ip.IsValid() {
			entry.ignoreIPs[ip] = struct{}{}
		}
	}
	if len(ignoreMAC) == 6 {
		copy(entry.ignoreMAC[:], ignoreMAC)
		entry.hasIgnMAC = true
	}

	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()

	w.mu.Lock()
	prev, hadPrev := w.svis[sviIfindex]
	w.svis[sviIfindex] = entry
	toWithdraw := w.pruneLearnedOnRegisterLocked(sviIfindex, prev, hadPrev, entry)
	sink := w.sink
	w.mu.Unlock()

	if sink != nil {
		for _, wd := range toWithdraw {
			sink.OnLocalNeigh(wd.bdID, wd.mac, wd.ip, false)
		}
	}
	w.logger.Info("Registered SVI for neighbor watching",
		zap.Int("svi_ifindex", sviIfindex), zap.Uint16("bd_id", bdID))
}

type neighWithdraw struct {
	bdID uint16
	mac  net.HardwareAddr
	ip   netip.Addr
}

func (w *NeighWatcher) pruneLearnedOnRegisterLocked(sviIfindex int, prev sviWatchEntry, hadPrev bool, next sviWatchEntry) []neighWithdraw {
	bdChanged := hadPrev && prev.bdID != next.bdID
	var out []neighWithdraw
	for k, rec := range w.learned {
		if k.sviIfindex != sviIfindex {
			continue
		}
		if !bdChanged && !next.ignores(k.ip, rec.mac) {
			continue
		}
		delete(w.learned, k)
		if !rec.delivered || len(rec.mac) != 6 {
			continue
		}
		wdBD := next.bdID
		if bdChanged {
			wdBD = prev.bdID
		}
		out = append(out, neighWithdraw{
			bdID: wdBD,
			mac:  append(net.HardwareAddr(nil), rec.mac...),
			ip:   k.ip,
		})
	}
	slices.SortFunc(out, func(a, b neighWithdraw) int {
		return cmp.Or(cmp.Compare(a.bdID, b.bdID), a.ip.Compare(b.ip))
	})
	return out
}

// UnregisterSVI removes an SVI from the watch list and clears its tracked
// entries. Holding notifyMu guarantees any in-flight sink callback for this
// SVI has finished before UnregisterSVI returns.
func (w *NeighWatcher) UnregisterSVI(sviIfindex int) {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()
	w.mu.Lock()
	delete(w.svis, sviIfindex)
	w.clearLearnedSVILocked(sviIfindex)
	w.mu.Unlock()
}

func (w *NeighWatcher) clearLearnedSVILocked(sviIfindex int) {
	for k := range w.learned {
		if k.sviIfindex == sviIfindex {
			delete(w.learned, k)
		}
	}
}

// SetNeighSink installs or clears the sink receiving local SVI neighbor events.
// Holding notifyMu ensures a sink cleared on shutdown receives no further
// callbacks after SetNeighSink(nil) returns.
func (w *NeighWatcher) SetNeighSink(sink NeighSink) {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()
	w.mu.Lock()
	w.sink = sink
	for k, rec := range w.learned {
		rec.delivered = false
		w.learned[k] = rec
	}
	w.mu.Unlock()
}

// Start begins watching kernel neighbor events in the calling thread's network
// namespace, replaying existing IPv4/IPv6 neighbors on registered SVIs before
// returning.
func (w *NeighWatcher) Start(ctx context.Context) error {
	if w.subSt == nil {
		w.subSt = netlinksub.New(w.logger, "Neigh")
	}
	ns, err := netns.Get()
	if err != nil {
		return fmt.Errorf("neigh watcher: %w", err)
	}
	updates, stop, err := w.subscribeNeigh()
	if err != nil {
		_ = ns.Close()
		return err
	}
	listing := netlinksub.NewListing(w.logger, "Neigh")
	again := listing.Result(w.replayAll())

	w.wg.Go(func() {
		defer func() { _ = ns.Close() }()
		w.follow(ctx, ns, updates, stop, listing, again)
	})
	return nil
}

// Stop stops the neighbor watcher and waits for its goroutines to finish.
func (w *NeighWatcher) Stop() {
	w.stopOnce.Do(func() {
		close(w.done)
	})
	w.wg.Wait()
}

func (w *NeighWatcher) subscribeNeigh() (<-chan netlink.NeighUpdate, chan struct{}, error) {
	updates := make(chan netlink.NeighUpdate, 256)
	stop := make(chan struct{})
	if err := netlinksub.Subscribe(func(force bool) error {
		return w.subscribe(updates, stop, netlink.NeighSubscribeOptions{
			ErrorCallback:          w.subSt.OnError,
			ReceiveBufferSize:      1 << 20,
			ReceiveBufferForceSize: force,
		})
	}); err != nil {
		close(stop)
		return nil, nil, fmt.Errorf("subscribe to neighbor updates: %w", err)
	}
	return updates, stop, nil
}

func (w *NeighWatcher) replayAll() error {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()
	var firstErr error
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		neighs, err := w.neighList(0, fam)
		seen := make(map[neighKey]struct{}, len(neighs))
		for i := range neighs {
			n := neighs[i]
			if n.Family == 0 {
				n.Family = fam
			}
			if ip, ok := parseWatchableNeighIP(n.IP); ok {
				seen[neighKey{sviIfindex: n.LinkIndex, ip: ip}] = struct{}{}
			}
			w.processNeighUpdateLocked(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: n}, false)
		}
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("list existing neighbors (family=%d): %w", fam, err)
			}
			continue
		}
		w.pruneMissingLocked(0, fam, seen)
	}
	return firstErr
}

func (w *NeighWatcher) follow(
	ctx context.Context,
	ns netns.NsHandle,
	updates <-chan netlink.NeighUpdate,
	stop chan struct{},
	listing *netlinksub.Listing,
	again <-chan time.Time,
) {
	if err := enterNetns(ns); err != nil {
		w.logger.Warn("neigh watcher: cannot enter target network namespace", zap.Error(err))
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
			again = listing.Result(w.replayAll())
		case update, ok := <-updates:
			if ok {
				w.handleNeighUpdate(update)
				continue
			}
			close(stop)
			if !w.subSt.Again(quit, func() error {
				var err error
				updates, stop, err = w.subscribeNeigh()
				return err
			}) {
				return
			}
			again = listing.Result(w.replayAll())
		}
	}
}

// DumpSVI replays existing IPv4 and IPv6 neighbors on a registered SVI to the
// current sink. A no-op when no sink is set. Holding notifyMu across both the
// kernel dump and replay serializes DumpSVI against concurrent live updates so
// a delete arriving during the dump cannot be overwritten by a stale snapshot.
func (w *NeighWatcher) DumpSVI(sviIfindex int) error {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()

	w.mu.RLock()
	_, ok := w.svis[sviIfindex]
	sink := w.sink
	w.mu.RUnlock()
	if !ok {
		return fmt.Errorf("SVI ifindex %d is not registered", sviIfindex)
	}
	if sink == nil {
		return nil
	}
	for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
		neighs, err := w.neighList(sviIfindex, fam)
		if err != nil {
			return fmt.Errorf("list SVI %d neighbors (family=%d): %w", sviIfindex, fam, err)
		}
		seen := make(map[neighKey]struct{}, len(neighs))
		for i := range neighs {
			n := neighs[i]
			if n.LinkIndex != sviIfindex {
				continue
			}
			if n.Family == 0 {
				n.Family = fam
			}
			if ip, ok := parseWatchableNeighIP(n.IP); ok {
				seen[neighKey{sviIfindex: sviIfindex, ip: ip}] = struct{}{}
			}
			w.processNeighUpdateLocked(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: n}, true)
		}
		w.pruneMissingLocked(sviIfindex, fam, seen)
	}
	return nil
}

// pruneMissingLocked withdraws learned entries for the given family (and SVI
// when sviFilter != 0) that were absent from a successful kernel neighbor dump,
// recovering from missed RTM_DELNEIGH events (e.g. ENOBUFS). Caller holds
// w.notifyMu.
func (w *NeighWatcher) pruneMissingLocked(sviFilter, family int, seen map[neighKey]struct{}) {
	var missing []neighKey
	w.mu.RLock()
	for nk := range w.learned {
		if sviFilter != 0 && nk.sviIfindex != sviFilter {
			continue
		}
		if (family == unix.AF_INET && !nk.ip.Is4()) || (family == unix.AF_INET6 && !nk.ip.Is6()) {
			continue
		}
		if _, ok := seen[nk]; !ok {
			missing = append(missing, nk)
		}
	}
	w.mu.RUnlock()
	for _, nk := range missing {
		w.handleNeighDeleteLocked(nk.sviIfindex, nk.ip)
	}
}

func (w *NeighWatcher) handleNeighUpdate(update netlink.NeighUpdate) {
	w.processNeighUpdate(update, false)
}

func (w *NeighWatcher) processNeighUpdate(update netlink.NeighUpdate, forceNotify bool) {
	w.notifyMu.Lock()
	defer w.notifyMu.Unlock()
	w.processNeighUpdateLocked(update, forceNotify)
}

func (w *NeighWatcher) processNeighUpdateLocked(update netlink.NeighUpdate, forceNotify bool) {
	n := update.Neigh
	if n.Family != unix.AF_INET && n.Family != unix.AF_INET6 {
		return
	}
	ip, ok := parseWatchableNeighIP(n.IP)
	if !ok {
		return
	}
	// Static / NOARP neighbors must never originate EVPN RT2 (loop prevention).
	// Apply the filter on the add path only: RTM_DELNEIGH (including kernel
	// neigh_flush_dev deletes marked NUD_NOARP) and dynamic->static
	// transitions (e.g. ip neigh replace ... nud permanent) still run delete
	// so previously learned dynamic hosts are withdrawn instead of stranded.
	isStatic := n.State&neighStaticStates != 0
	isInactive := n.State&neighInactiveStates != 0 && n.State&neighActiveStates == 0
	if update.Type == unix.RTM_DELNEIGH || isStatic || (update.Type == unix.RTM_NEWNEIGH && isInactive) {
		w.handleNeighDeleteLocked(n.LinkIndex, ip)
		return
	}
	if update.Type == unix.RTM_NEWNEIGH && n.State&neighActiveStates != 0 {
		w.handleNeighAddLocked(n.LinkIndex, ip, n.HardwareAddr, forceNotify)
	}
}

func (w *NeighWatcher) handleNeighDeleteLocked(sviIfindex int, ip netip.Addr) {
	nk := neighKey{sviIfindex: sviIfindex, ip: ip}
	w.mu.Lock()
	svi, ok := w.svis[sviIfindex]
	if !ok {
		w.mu.Unlock()
		return
	}
	prev, had := w.learned[nk]
	if !had {
		w.mu.Unlock()
		return
	}
	delete(w.learned, nk)
	sink := w.sink
	w.mu.Unlock()

	if sink != nil && len(prev.mac) == 6 {
		sink.OnLocalNeigh(svi.bdID, append(net.HardwareAddr(nil), prev.mac...), ip, false)
	}
}

func (w *NeighWatcher) handleNeighAddLocked(sviIfindex int, ip netip.Addr, mac net.HardwareAddr, forceNotify bool) {
	if !isUsableHostMAC(mac) {
		return
	}
	nk := neighKey{sviIfindex: sviIfindex, ip: ip}
	w.mu.Lock()
	svi, ok := w.svis[sviIfindex]
	if !ok || svi.ignores(ip, mac) {
		w.mu.Unlock()
		return
	}
	prev, had := w.learned[nk]
	sink := w.sink
	sameMAC := had && bytes.Equal(prev.mac, mac)
	if sameMAC && prev.delivered && !forceNotify {
		w.mu.Unlock()
		return
	}
	var oldMAC net.HardwareAddr
	if had && !sameMAC {
		oldMAC = append(net.HardwareAddr(nil), prev.mac...)
	}
	w.learned[nk] = learnedNeigh{
		mac:       append(net.HardwareAddr(nil), mac...),
		delivered: sink != nil,
	}
	w.mu.Unlock()

	if sink == nil {
		return
	}
	if len(oldMAC) == 6 {
		sink.OnLocalNeigh(svi.bdID, oldMAC, ip, false)
	}
	sink.OnLocalNeigh(svi.bdID, append(net.HardwareAddr(nil), mac...), ip, true)
}

func (s sviWatchEntry) ignores(ip netip.Addr, mac net.HardwareAddr) bool {
	if _, ignIP := s.ignoreIPs[ip]; ignIP {
		return true
	}
	return s.hasIgnMAC && len(mac) == 6 && [6]byte(mac) == s.ignoreMAC
}

func parseWatchableNeighIP(raw net.IP) (netip.Addr, bool) {
	ip, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() ||
		ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	if ip.Is4() && ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, false
	}
	return ip, true
}

func isUsableHostMAC(mac net.HardwareAddr) bool {
	if !isUnicastMAC(mac) {
		return false
	}
	return (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}
