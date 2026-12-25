package netlinkwatch

import (
	"maps"
	"net/netip"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A link that loses carrier keeps its routes and sends no route event, but
// what it is sent is lost. linkDown holds since when each link does not
// forward each family (IPv4 needs IFF_UP and IFF_RUNNING or IFF_LOWER_UP,
// IPv6 IFF_UP and IFF_RUNNING, so a dormant port forwards IPv4 only), from
// the link events and from a listing of the links when the watcher and
// each link subscription start. A unicast route out of this host whose
// links all do not forward its family waits a settle delay, keeping an
// advertised prefix and adding none, and is held back after it. The link
// event prunes the link's tables at once and a settle delay later, which
// withdraws. A route found held or waiting notes its table under its links
// in downTables, under the lock of linkDown, so a link that forwards again
// always finds the tables to read again with their adds.

// linkFamily is a link and an address family (unix.AF_INET or AF_INET6).
type linkFamily struct{ link, family int }

// forwarding are the flags of a link that forwards (or is gone).
const forwarding = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP

// linkFlags returns the flags of l to decide from: a bridge counts as
// forwarding, as its carrier says only whether a local port forwards, and
// IRB through it still reaches the remote hosts of its bridge domain.
func linkFlags(l netlink.Link, flags uint32) uint32 {
	if l != nil && l.Type() == "bridge" {
		return forwarding
	}
	return flags
}

// downFamilies reports whether IPv4 and IPv6 do not forward through a link
// of flags (ifi_flags).
func downFamilies(flags uint32) (v4, v6 bool) {
	if flags&unix.IFF_UP == 0 {
		return true, true
	}
	return flags&(unix.IFF_RUNNING|unix.IFF_LOWER_UP) == 0, flags&unix.IFF_RUNNING == 0
}

// holdState is what a route does to its prefix (heldBack).
type holdState int

const (
	holdNone    holdState = iota // a link forwards: like any other route
	holdWaiting                  // keeps an advertised prefix, adds none
	holdHeld                     // neither adds nor keeps its prefix
)

// routeLinks returns the links of a unicast route out of this host, or nil
// (a local, host or blackhole route).
func routeLinks(r *netlink.Route) []int {
	if r.Type != unix.RTN_UNICAST || r.Scope >= netlink.SCOPE_HOST {
		return nil
	}
	if len(r.MultiPath) == 0 {
		if r.LinkIndex <= 0 {
			return nil
		}
		return []int{r.LinkIndex}
	}
	links := make([]int, 0, len(r.MultiPath))
	for _, nh := range r.MultiPath {
		if nh == nil || nh.LinkIndex <= 0 {
			return nil
		}
		links = append(links, nh.LinkIndex)
	}
	return links
}

// heldBack returns what r of table with prefix p does to p, and notes table
// under r's links when r is held or waiting.
func (w *RouteWatcher) heldBack(table uint32, p netip.Prefix, r *netlink.Route) holdState {
	links := routeLinks(r)
	if links == nil {
		return holdNone
	}
	fam := unix.AF_INET6
	if p.Addr().Is4() {
		fam = unix.AF_INET
	}
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	state := holdHeld
	for _, l := range links {
		since, down := w.linkDown[linkFamily{l, fam}]
		if !down {
			return holdNone
		}
		if time.Since(since) < w.settleDelay {
			state = holdWaiting
		}
	}
	if w.downTables == nil {
		w.downTables = make(map[int]map[uint32]struct{})
	}
	for _, l := range links {
		if w.downTables[l] == nil {
			w.downTables[l] = make(map[uint32]struct{})
		}
		w.downTables[l][table] = struct{}{}
	}
	return state
}

// keepsPrefix reports whether a route in state keeps prefix of table.
func (w *RouteWatcher) keepsPrefix(table uint32, prefix netip.Prefix, state holdState) bool {
	switch state {
	case holdNone:
		return true
	case holdWaiting:
		w.mu.RLock()
		defer w.mu.RUnlock()
		_, ok := w.added[table][prefix]
		return ok
	default:
		return false
	}
}

// setLinkFlagsLocked records link's state from its flags and returns its
// tables when a family forwards again. The caller holds w.pendingMu.
func (w *RouteWatcher) setLinkFlagsLocked(link int, flags uint32, now time.Time) (back map[uint32]struct{}, down bool) {
	v4, v6 := downFamilies(flags)
	cameBack := false
	for fam, isDown := range map[int]bool{unix.AF_INET: v4, unix.AF_INET6: v6} {
		k := linkFamily{link, fam}
		_, was := w.linkDown[k]
		switch {
		case isDown && !was:
			if w.linkDown == nil {
				w.linkDown = make(map[linkFamily]time.Time)
			}
			w.linkDown[k] = now
		case !isDown && was:
			delete(w.linkDown, k)
			cameBack = true
		}
	}
	if cameBack {
		back = w.downTables[link]
		delete(w.downTables, link)
	}
	return back, v4 || v6
}

// noteLinkFlags records link's state from an event, has its tables read
// again when it forwards again, and reports whether it is down.
func (w *RouteWatcher) noteLinkFlags(link int, flags uint32) bool {
	w.pendingMu.Lock()
	back, down := w.setLinkFlagsLocked(link, flags, time.Now())
	w.pendingMu.Unlock()
	w.kickAddBack(back)
	return down
}

// listLinks reads every link's state, when the watcher and each link
// subscription start: a link still down keeps its time, a new one gets now,
// and one that forwards again or is gone has its tables read again.
func (w *RouteWatcher) listLinks() {
	if w.linkList == nil {
		return
	}
	links, err := w.linkList()
	if err != nil {
		w.logger.Warn("route watcher: cannot list links; their carrier is taken from their events", zap.Error(err))
		return
	}
	now := time.Now()
	w.pendingMu.Lock()
	seen := make(map[int]struct{}, len(links))
	back := map[uint32]struct{}{}
	for _, l := range links {
		a := l.Attrs()
		seen[a.Index] = struct{}{}
		tables, _ := w.setLinkFlagsLocked(a.Index, linkFlags(l, a.RawFlags), now)
		maps.Copy(back, tables)
	}
	for k := range w.linkDown {
		if _, ok := seen[k.link]; !ok {
			tables, _ := w.setLinkFlagsLocked(k.link, forwarding, now)
			maps.Copy(back, tables)
		}
	}
	w.pendingMu.Unlock()
	w.kickAddBack(back)
}

// forgetDownTable forgets an unwatched table (a walk of the links down).
func (w *RouteWatcher) forgetDownTable(table uint32) {
	w.pendingMu.Lock()
	defer w.pendingMu.Unlock()
	for l, tables := range w.downTables {
		delete(tables, table)
		if len(tables) == 0 {
			delete(w.downTables, l)
		}
	}
}

// kickAddBack asks follow to read tables with their adds.
func (w *RouteWatcher) kickAddBack(tables map[uint32]struct{}) {
	if len(tables) == 0 {
		return
	}
	w.pendingMu.Lock()
	if w.pendingUp == nil {
		w.pendingUp = make(map[uint32]struct{})
	}
	maps.Copy(w.pendingUp, tables)
	w.pendingMu.Unlock()
	w.signalPrune()
}
