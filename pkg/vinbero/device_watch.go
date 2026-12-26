package vinbero

import (
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// linkSweepInterval is how often the link watcher re-checks its state against
// the interfaces that exist. Tests shorten it.
var linkSweepInterval = time.Minute

// WatchDevices subscribes to link deletions and forgets an attachment as
// soon as its interface is deleted, removing it from the state file, so a
// pod veth deleted without a detach does not linger. An attached interface
// that is renamed stays attached, and its attachment and state record take
// the new name (device_rename.go). The headend_l2 entries
// of a deleted interface go with it: they are keyed by an ifindex nothing
// can name any more, so no RPC could remove them, and their saved circuits
// with them, and so do the static FDB entries the RPC wrote on its ifindex,
// which learning would never replace. A rename or a new hardware address of
// an interface with saved circuits is recorded, so the next start still
// restores them. A device that goes down or comes up, or changes its MTU, is
// handed to the xdp BUM devmap sync (bumMembersChanged). It watches the
// network namespace of the calling thread. A subscription that ends (e.g. a
// receive buffer overflow) is opened again after a wait that grows with each
// failed attempt (netlinksub), and every (re)subscription starts with a
// sweep over the current interfaces, so a deletion missed in between is
// still caught; the same sweep runs periodically and retries a removal that
// failed. Close stops it.
func (v *Vinbero) WatchDevices() error {
	ns, err := netns.Get()
	if err != nil {
		return fmt.Errorf("watch devices: %w", err)
	}
	// Only the route family: a handle opened with no family list opens a
	// socket of every family the library knows, and opening an XFRM socket
	// makes the kernel load xfrm_user.
	h, err := netlink.NewHandleAt(ns, unix.NETLINK_ROUTE)
	if err != nil {
		_ = ns.Close()
		return fmt.Errorf("watch devices: %w", err)
	}
	st := netlinksub.New(v.logger, "device watch: links")
	done := make(chan struct{})
	stopped := make(chan struct{})
	v.devMu.Lock()
	v.stopWatch = func() { close(done); <-stopped }
	v.devMu.Unlock()
	go func() {
		defer close(stopped)
		defer func() { h.Close(); _ = ns.Close() }()
		updates, sub, err := subscribeLinks(ns, st)
		for {
			var d time.Duration
			if err == nil {
				if !v.watchOnce(h, updates, sub, done) {
					return
				}
				d = st.Ended()
			} else {
				d = st.Failed(err)
			}
			if !netlinksub.Wait(done, d) {
				return
			}
			if updates, sub, err = subscribeLinks(ns, st); err == nil {
				st.Restored()
			}
		}
	}()
	return nil
}

// subscribeLinks subscribes to link events in ns. Closing sub ends the
// subscription.
func subscribeLinks(ns netns.NsHandle, st *netlinksub.State) (<-chan netlink.LinkUpdate, chan struct{}, error) {
	updates := make(chan netlink.LinkUpdate, 256)
	sub := make(chan struct{})
	err := netlink.LinkSubscribeWithOptions(updates, sub, netlink.LinkSubscribeOptions{
		Namespace:         &ns,
		ReceiveBufferSize: 1 << 20,
		ErrorCallback:     st.OnError,
	})
	if err != nil {
		close(sub)
		return nil, nil, fmt.Errorf("subscribe to link events: %w", err)
	}
	return updates, sub, nil
}

// linkLookup is the netlink.Handle surface the link watcher reads.
// *netlink.Handle satisfies it directly; tests substitute a counting fake.
type linkLookup interface {
	LinkByName(name string) (netlink.Link, error)
	LinkByIndex(index int) (netlink.Link, error)
	LinkList() ([]netlink.Link, error)
}

// watchOnce runs one subscription until it ends (true) or done is closed
// (false), and closes it.
func (v *Vinbero) watchOnce(h linkLookup, updates <-chan netlink.LinkUpdate, sub chan struct{}, done <-chan struct{}) bool {
	defer func() {
		close(sub)
		// The subscription's reader may block on a full channel; drained,
		// it sees the closed socket and ends.
		go func() {
			for range updates {
			}
		}()
	}()
	v.resubscribed(h)
	sweep := time.NewTicker(linkSweepInterval)
	defer sweep.Stop()
	for {
		select {
		case <-done:
			return false
		case <-sweep.C:
			v.sweepLinks(h)
		case u, ok := <-updates:
			if !ok {
				return true // the subscription ended; subscribe again
			}
			v.handleLinkUpdate(h, u)
			if len(updates) == 0 {
				v.flushLostPorts(h, false)
			}
		}
	}
}

// handleLinkUpdate acts on one link update of the subscription: it follows
// a rename or a new hardware address, and forgets the attachment, the
// headend_l2 entries and the static FDB entries of an interface whose
// deletion it confirms.
func (v *Vinbero) handleLinkUpdate(h linkLookup, u netlink.LinkUpdate) {
	if u.Family == unix.AF_BRIDGE {
		// A port leaving a bridge also sends RTM_DELLINK (family
		// AF_BRIDGE) while the interface lives on.
		return
	}
	if u.Header.Type == unix.RTM_NEWLINK {
		// First, so what follows finds the attachment under its name.
		v.followRename(h, u.Attrs().Index, u.Attrs().Name)
		v.bumMembersChanged(u.Link)
		v.bumCopyDevChanged(u.Link)
		v.bumCopyPeerChanged(h, u.Link)
		// A rename or a new hardware address of an interface
		// with L2 headend circuits.
		if v.l2 != nil {
			a := u.Attrs()
			v.l2.follow(LinkID{Name: a.Name, Ifindex: uint32(a.Index), MAC: a.HardwareAddr})
		}
		// A feature change (ethtool -K) also comes as RTM_NEWLINK.
		v.recheckRxVlan(u.Attrs().Name, u.Attrs().Index)
		// A circuit that lost its carrier or was set down.
		v.portStateChanged(u.Attrs())
		return
	}
	// The deletion is confirmed with a lookup before the
	// attachment goes.
	if u.Header.Type != unix.RTM_DELLINK {
		return
	}
	name, ifindex := u.Attrs().Name, u.Attrs().Index
	v.devMu.Lock()
	v.nameSeenLocked(ifindex, name)
	v.devMu.Unlock()
	if v.bumCopyDevDeleted(ifindex) {
		return
	}
	attached := v.hasAttachment(ifindex)
	hasL2 := v.hasHeadendL2(uint32(ifindex))
	hasFdb := v.mapOps != nil && v.mapOps.MayHaveStaticFdbOif(uint32(ifindex))
	if !attached && !hasL2 && !hasFdb {
		return
	}
	if attached {
		if _, err := h.LinkByIndex(ifindex); err == nil && v.attachmentOn(ifindex) {
			return
		} else if err != nil && !errors.As(err, &netlink.LinkNotFoundError{}) {
			v.logger.Warn("device watch: confirm deletion", zap.String("device", name), zap.Error(err))
			return
		}
		v.linkDeleted(ifindex)
	}
	if !hasL2 && !hasFdb {
		return
	}
	// A new interface can already hold the ifindex; check it before
	// touching its entries.
	if _, err := h.LinkByIndex(ifindex); !errors.As(err, &netlink.LinkNotFoundError{}) {
		return
	}
	match := func(i uint32) bool { return i == uint32(ifindex) }
	if hasL2 {
		v.deleteHeadendL2(match)
	}
	if hasFdb {
		v.deleteStaticFdb(match)
	}
}

// bumMembersChanged hands the state of links to the xdp BUM devmap sync,
// which leaves a device that is down out of its bridge domains' devmaps and
// puts it back once it is up (bpf.BumDevmapSync.LinksChanged).
func (v *Vinbero) bumMembersChanged(links ...netlink.Link) {
	if v.bumSync == nil || len(links) == 0 {
		return
	}
	ms := make([]bpf.MemberLink, 0, len(links))
	for _, l := range links {
		a := l.Attrs()
		ms = append(ms, bpf.MemberLink{Ifindex: uint32(a.Index), Up: a.RawFlags&unix.IFF_UP != 0, MTU: a.MTU})
	}
	v.bumSync.LinksChanged(ms...)
}

// attachmentOn reports whether the attachment of ifindex still has its XDP
// link on it, so that another interface that took the ifindex of a deleted
// one is not taken for it. A failed read keeps the attachment.
func (v *Vinbero) attachmentOn(ifindex int) bool {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	a, ok := v.byIfindex[ifindex]
	if !ok {
		return true
	}
	on, err := v.linkOnLocked(a)
	return on || err != nil
}

func (v *Vinbero) hasAttachment(ifindex int) bool {
	v.devMu.Lock()
	_, ok := v.byIfindex[ifindex]
	v.devMu.Unlock()
	return ok
}

func (v *Vinbero) hasHeadendL2(ifindex uint32) bool {
	if ifindex == 0 {
		return false
	}
	switch {
	case v.l2 != nil:
		return v.l2.hasIfindex(ifindex)
	case v.mapOps != nil:
		has, err := v.mapOps.HasHeadendL2(ifindex)
		return err != nil || has
	default:
		return false
	}
}

// sweepLinks compares the attachments, headend_l2 entries and static FDB
// entries with the interfaces that exist, which catches a deletion the subscription missed and
// retries a removal that failed.
func (v *Vinbero) sweepLinks(h linkLookup) {
	links, err := h.LinkList()
	present, err := linkIndexes(links, err)
	if err != nil {
		v.logger.Warn("device watch: sweep", zap.Error(err))
		return
	}
	v.bumMembersChanged(links...)
	v.pruneDevices(present, watchLookup{h})
	v.forgetStoppedPorts(links)
	v.pruneHeadendL2(h, present)
	if v.mapOps != nil {
		v.deleteStaticFdb(goneIfindex(h, present))
	}
	v.dropReusedGonePorts(present)
	v.flushLostPorts(h, true)
	v.sweepBumCopyDev(h)
	v.recheckAllRxVlan()
}

// linkDeleted forgets the attachment on a deleted interface, whatever name
// it had. An attachment with the same name but another ifindex belongs to a
// newer interface and stays.
func (v *Vinbero) linkDeleted(ifindex int) {
	v.devMu.Lock()
	saved := func() {}
	if a, ok := v.byIfindex[ifindex]; ok {
		saved = v.forgetLocked([]*deviceAttachment{a}, "interface was deleted")
	}
	v.devMu.Unlock()
	saved()
}

// pruneHeadendL2 removes the headend_l2 entries of interfaces that are not
// in present (name to ifindex), which covers a deletion the subscription
// missed and, with pinned maps, one that happened while the daemon was down.
// present may predate an interface created since, so an ifindex missing from
// it is confirmed gone before its entries are removed.
func (v *Vinbero) pruneHeadendL2(h linkLookup, present map[string]int) {
	v.deleteHeadendL2(goneIfindex(h, present))
}

// goneIfindex selects the ifindexes of no interface: those missing from
// present (name to ifindex) that a lookup confirms gone. Each is looked up
// once.
func goneIfindex(h linkLookup, present map[string]int) func(uint32) bool {
	live := make(map[uint32]bool, len(present))
	for _, ifindex := range present {
		live[uint32(ifindex)] = true
	}
	return func(i uint32) bool {
		if i == 0 {
			return false
		}
		if alive, ok := live[i]; ok {
			return !alive
		}
		_, err := h.LinkByIndex(int(i))
		gone := errors.As(err, &netlink.LinkNotFoundError{})
		live[i] = !gone
		return gone
	}
}

// deleteStaticFdb removes the static FDB entries on the interfaces gone
// selects, so learning can take their MACs on a port that exists, and logs
// each one.
func (v *Vinbero) deleteStaticFdb(gone func(oif uint32) bool) {
	removed, err := v.mapOps.DeleteStaticFdbWhere(gone)
	if err != nil {
		v.logger.Warn("device watch: remove static FDB entries of a deleted interface", zap.Error(err))
	}
	for _, r := range removed {
		v.logger.Info("Removed a static FDB entry of a deleted interface",
			zap.Uint16("bd_id", r.BDID), zap.Stringer("mac", r.MAC), zap.Uint32("oif", r.Oif))
	}
}

func (v *Vinbero) deleteHeadendL2(match func(ifindex uint32) bool) {
	// The MACs learned on a deleted circuit's port go too, once per port
	// (flushLostPorts). A port flushed when it stopped running has learned
	// nothing since.
	gone := map[uint32]struct{}{}
	defer func() { v.portsDeleted(gone) }()
	match = recordMatches(match, gone)
	var n int
	var err error
	switch {
	case v.l2 != nil:
		// The saved circuits of the interface go with its entries.
		n, err = v.l2.deleteWhere(match)
	case v.mapOps != nil:
		n, err = v.mapOps.DeleteHeadendL2Where(match)
	default:
		return
	}
	if err != nil {
		v.logger.Warn("device watch: remove headend_l2 entries of a deleted interface", zap.Error(err))
	}
	if n > 0 {
		v.logger.Info("Removed headend_l2 entries of a deleted interface", zap.Int("count", n))
	}
}

// pruneDevices forgets every attachment whose interface is gone, and
// follows the interfaces renamed while attached. present (name to ifindex)
// is older than the lock, so an attachment present does not name is looked
// up by its ifindex under the lock first (with look): it may have been made
// after the dump, or under an altname, or its interface renamed.
func (v *Vinbero) pruneDevices(present map[string]int, look nameLookup) {
	v.devMu.Lock()
	f := newDeviceFollow(look)
	v.followRenamedLocked(present, f)
	saved := v.saveFollowLocked(f)
	v.devMu.Unlock()
	saved()
}

// forgetLocked drops stale attachments and removes the runtime ones from
// the state file. Caller holds v.devMu and calls saved after letting go of
// it, so the write is shared with the attaches and detaches made meanwhile
// (a pod's veth that goes with its network namespace lands here).
func (v *Vinbero) forgetLocked(as []*deviceAttachment, why string) (saved func()) {
	var names []string
	for _, a := range as {
		if !a.Config {
			names = append(names, a.Name)
		}
		v.dropLocked(a, why)
	}
	if len(names) == 0 || v.resMgr == nil {
		return func() {}
	}
	wait := v.resMgr.RemoveDevicesLater(names...)
	return func() {
		if err := wait(); err != nil {
			v.logger.Warn("persist state after dropping vanished devices", zap.Error(err))
		}
	}
}

// recordMatches wraps match so that it asks about each ifindex once and
// adds the ones it selects to picked.
func recordMatches(match func(uint32) bool, picked map[uint32]struct{}) func(uint32) bool {
	seen := map[uint32]bool{}
	return func(i uint32) bool {
		m, ok := seen[i]
		if !ok {
			m = match(i)
			seen[i] = m
			if m {
				picked[i] = struct{}{}
			}
		}
		return m
	}
}

// macForgetter removes the MACs learned on lost ports, or on removed
// circuits, and withdraws them (*netlinkwatch.FDBWatcher).
type macForgetter interface {
	ForgetPortMACs(lost func(oif uint32) bool) (int, error)
	ForgetCircuitMACs(gone func(bdID uint16, oif uint32) bool) (int, error)
}

type portMACs struct{ f macForgetter }

// portRunning reports whether an interface can carry frames: up, with its
// carrier and operational state up (IFF_RUNNING), which the kernel bridge
// also requires of a port it forwards to.
func portRunning(a *netlink.LinkAttrs) bool {
	return a.RawFlags&unix.IFF_RUNNING != 0
}

// portStateChanged marks for flushLostPorts an attached interface (the
// port of attachment circuits) that stopped running, once per loss: the MACs
// learned on it are withdrawn instead of staying advertised, with frames for
// them lost, until ageing. The kernel bridge flushes its port the same way,
// but in an xdp-mode BD no bridge sees the MACs. Only an interface XDP is
// attached to has MACs the learners wrote, and the check is a lookup by
// ifindex. A port that runs again learns its MACs from its next frames.
func (v *Vinbero) portStateChanged(a *netlink.LinkAttrs) {
	ifindex := uint32(a.Index)
	if portRunning(a) {
		delete(v.lostPorts, ifindex)
		delete(v.stoppedPorts, ifindex)
		return
	}
	if _, done := v.lostPorts[ifindex]; done || ifindex == 0 || !v.hasAttachment(a.Index) {
		return
	}
	v.stoppedPorts = addPort(v.stoppedPorts, ifindex)
}

// forgetStoppedPorts does the same for the attached interfaces a sweep
// finds not running, which catches a loss the subscription missed, and
// drops the record of the ones that run again or are gone.
func (v *Vinbero) forgetStoppedPorts(links []netlink.Link) {
	stopped := map[uint32]struct{}{}
	for _, l := range links {
		a := l.Attrs()
		ifindex := uint32(a.Index)
		if portRunning(a) || ifindex == 0 {
			continue
		}
		if _, done := v.lostPorts[ifindex]; done {
			stopped[ifindex] = struct{}{}
		} else if v.hasAttachment(a.Index) {
			v.stoppedPorts = addPort(v.stoppedPorts, ifindex)
		}
	}
	for ifindex := range v.lostPorts {
		if _, still := stopped[ifindex]; !still {
			delete(v.lostPorts, ifindex)
		}
	}
}

// resubscribed starts a subscription with a sweep. The notifications missed
// before it may hide a port that ran again, learned MACs and stopped once
// more, so no port counts as flushed: the sweep flushes every attached port
// that is down.
func (v *Vinbero) resubscribed(h linkLookup) {
	clear(v.lostPorts)
	v.sweepLinks(h)
}

// portsDeleted marks for flushLostPorts the ports of deleted circuits whose
// MACs were not forgotten when they stopped running.
func (v *Vinbero) portsDeleted(ports map[uint32]struct{}) {
	for ifindex := range ports {
		delete(v.stoppedPorts, ifindex)
		if _, done := v.lostPorts[ifindex]; done {
			delete(v.lostPorts, ifindex)
			continue
		}
		v.gonePorts = addPort(v.gonePorts, ifindex)
	}
}

// dropReusedGonePorts forgets the deleted ports whose ifindex an interface
// that exists now has: it is another interface.
func (v *Vinbero) dropReusedGonePorts(present map[string]int) {
	for _, ifindex := range present {
		delete(v.gonePorts, uint32(ifindex))
	}
}

// flushLostPorts removes, in one scan of fdb_map, the MACs learned on the
// ports that stopped running or were deleted since it last ran, and
// withdraws them through the FDB watcher. The link watcher calls it when no
// update waits and after each sweep, so a burst of losses (a switch that
// restarts, a node that drains its pods) costs one scan. A stopped port's
// state is read again first, so a notification that came late does not
// flush what the port learned once it ran again. Stopped ports are recorded
// as done, so one that stays down is not scanned for again. Before the
// watcher runs the ports wait for the next call. After an error only the
// sweep (sweep set) tries again, so a failure that lasts costs one scan a
// minute rather than one per notification; the deleted ports wait in
// gonePorts, and the sweep finds the stopped ones by their state.
func (v *Vinbero) flushLostPorts(h linkLookup, sweep bool) {
	w := v.portFDB.Load()
	if w == nil || v.flushFailed && !sweep {
		return
	}
	stopped := map[uint32]struct{}{}
	for ifindex := range v.stoppedPorts {
		if l, err := h.LinkByIndex(int(ifindex)); err == nil && !portRunning(l.Attrs()) {
			stopped[ifindex] = struct{}{}
		}
	}
	clear(v.stoppedPorts)
	ports := maps.Clone(v.gonePorts)
	if ports == nil {
		ports = map[uint32]struct{}{}
	}
	maps.Copy(ports, stopped)
	if len(ports) == 0 {
		if sweep {
			v.flushFailed = false // nothing left to retry
		}
		return
	}
	n, err := w.f.ForgetPortMACs(func(oif uint32) bool {
		_, ok := ports[oif]
		return ok
	})
	v.flushFailed = err != nil
	if err != nil {
		v.logger.Warn("device watch: forget the MACs learned on a lost circuit", zap.Error(err))
		return
	}
	if n > 0 {
		v.logger.Info("Forgot the MACs learned on lost circuits", zap.Int("count", n), zap.Int("ports", len(ports)))
	}
	clear(v.gonePorts)
	for ifindex := range stopped {
		v.lostPorts = addPort(v.lostPorts, ifindex)
	}
}

// forgetCircuitMACs removes the MACs learned on L2 circuits that a delete
// or a flush removed while their interface stays, in their bridge domains,
// and withdraws them (L2Circuits.forgetMACs). Nothing else would: the port
// keeps running, and frames other PEs send to those MACs would go on being
// sent out of a port no circuit serves until ageing. Before the FDB watcher
// runs, they are left to ageing.
func (v *Vinbero) forgetCircuitMACs(gone map[circuitBD]struct{}) {
	w := v.portFDB.Load()
	if w == nil {
		return
	}
	n, err := w.f.ForgetCircuitMACs(func(bd uint16, oif uint32) bool {
		_, ok := gone[circuitBD{oif, bd}]
		return ok
	})
	if err != nil {
		v.logger.Warn("forget the MACs learned on a removed L2 circuit; they stay until ageing", zap.Error(err))
	}
	if n > 0 {
		v.logger.Info("Forgot the MACs learned on removed L2 circuits", zap.Int("count", n), zap.Int("circuits", len(gone)))
	}
}

func addPort(set map[uint32]struct{}, ifindex uint32) map[uint32]struct{} {
	if set == nil {
		set = map[uint32]struct{}{}
	}
	set[ifindex] = struct{}{}
	return set
}
