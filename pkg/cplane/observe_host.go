package cplane

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
)

type hostKey struct{ topic, key string }
type routeKey struct {
	table  uint32
	prefix netip.Prefix
}

type hostEntry struct {
	hostKey
	vrf string
	routeKey
	index     int
	value     []byte
	observers map[*hostWatch]bool // true until this registration gets its first read
}

type hostWatch struct {
	feed      *HostFeed
	o         *observations
	t         *observationTopic
	keys      hostFilter
	seq       uint64
	remaining int
	stopped   bool
}

// HostFeed shares reads across registrations. Only the reader calls a
// source or an observer, always outside mu. Hints take mu and return.
type HostFeed struct {
	WatchKernel func(*netlinkwatch.KernelObserver)
	WatchPeers  func(func(string))
	ReadPeer    func(context.Context, string) (bgp.PeerStatus, error)
	link        func(string) (netlink.Link, error)
	lookup      func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error)
	dump        func(int, uint32, func(*netlink.Route)) error
	vrfs        *vrf.Manager

	mu               sync.Mutex
	entries          map[hostKey]*hostEntry
	routes           map[routeKey]map[*hostEntry]bool
	links            map[int]*hostEntry
	dirty            map[*hostEntry]bool
	all, allRoutes   bool
	seq, linkVersion uint64
	kernel           atomic.Int32
	peers            int
	cancel           context.CancelFunc
	running          bool
}

func NewHostFeed(v *vrf.Manager) *HostFeed {
	return &HostFeed{vrfs: v, link: netlink.LinkByName, lookup: netlink.RouteGetWithOptions, dump: netlinkwatch.WalkTableRoutes,
		entries: map[hostKey]*hostEntry{}, routes: map[routeKey]map[*hostEntry]bool{}, links: map[int]*hostEntry{}, dirty: map[*hostEntry]bool{}}
}

// The caller holds o.mu. Reserve the initial replay through the first
// successful read of every key, including absent ones.
func (f *HostFeed) subscribe(o *observations, topic string, keys hostFilter) {
	t := &observationTopic{name: topic, current: map[string][]byte{}}
	o.external = append(o.external, t)
	o.worker.reserve()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	w := &hostWatch{feed: f, o: o, t: t, keys: keys, seq: f.seq, remaining: len(keys)}
	t.source = w
	for k := range keys {
		id := hostKey{topic, k}
		e := f.entries[id]
		if e == nil {
			e = &hostEntry{hostKey: id, observers: map[*hostWatch]bool{}}
			if topic == "route" {
				name, raw, _ := strings.Cut(k, ":")
				e.vrf = name
				e.prefix = netip.MustParsePrefix(raw)
			}
			f.entries[id] = e
		}
		e.observers[w] = true
		f.dirty[e] = true
	}
	if topic == "peer" {
		f.peers++
		if f.peers == 1 && f.WatchPeers != nil {
			f.WatchPeers(f.Peer)
		}
	} else if f.kernel.Add(1) == 1 && f.WatchKernel != nil {
		f.WatchKernel(&netlinkwatch.KernelObserver{Link: f.Link, Route: f.Route, Resync: f.Resync, RoutesChanged: f.RoutesChanged})
	}
	f.startLocked()
}

func (w *hostWatch) stop() {
	w.stopped = true
	if w.remaining > 0 {
		w.o.worker.settle()
	}
	f := w.feed
	f.mu.Lock()
	defer f.mu.Unlock()
	for k := range w.keys {
		e := f.entries[hostKey{w.t.name, k}]
		delete(e.observers, w)
		if len(e.observers) == 0 {
			delete(f.entries, e.hostKey)
			delete(f.dirty, e)
			f.setIndexLocked(e, 0)
			f.setTableLocked(e, 0)
		}
	}
	if w.t.name == "peer" {
		f.peers--
		if f.peers == 0 && f.WatchPeers != nil {
			f.WatchPeers(nil)
		}
	} else if f.kernel.Add(-1) == 0 && f.WatchKernel != nil {
		f.WatchKernel(nil)
	}
	if len(f.entries) == 0 && f.cancel != nil {
		f.cancel()
	}
}

func (f *HostFeed) startLocked() {
	if f.running || len(f.entries) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.running, f.cancel = true, cancel
	go f.run(ctx)
}

func (f *HostFeed) run(ctx context.Context) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	nextDump := map[uint32]time.Time{}
	for {
		select {
		case <-ctx.Done():
			f.mu.Lock()
			f.running, f.cancel = false, nil
			f.startLocked() // a new observer may have arrived during cancellation
			f.mu.Unlock()
			return
		case now := <-tick.C:
			f.refresh(ctx, now, nextDump)
		}
	}
}

func (f *HostFeed) Peer(addr string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.entries[hostKey{"peer", addr}]; e != nil {
		f.dirty[e] = true
	}
}

func (f *HostFeed) Link(a netlink.LinkAttrs, removed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.linkVersion++
	if e := f.entries[hostKey{"link", a.Name}]; e != nil {
		f.dirty[e] = true
	}
	if e := f.links[a.Index]; e != nil {
		f.dirty[e] = true
	}
	if removed || a.RawFlags&unix.IFF_UP == 0 || a.RawFlags&unix.IFF_RUNNING == 0 {
		f.allRoutes = true
	}
}

func (f *HostFeed) Route(u netlink.RouteUpdate) {
	id := routeKey{uint32(u.Table), routeNetwork(&u.Route)}
	f.mu.Lock()
	defer f.mu.Unlock()
	for e := range f.routes[id] {
		f.dirty[e] = true
	}
}

func (f *HostFeed) RoutesChanged() {
	f.mu.Lock()
	f.allRoutes = true
	f.mu.Unlock()
}

func (f *HostFeed) Resync() {
	f.mu.Lock()
	f.all = true
	f.mu.Unlock()
}

func (f *HostFeed) TableChanged(name string) {
	if f.kernel.Load() == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.entries {
		if e.vrf == name {
			f.dirty[e] = true
		}
	}
}

func (f *HostFeed) setIndexLocked(e *hostEntry, index int) {
	if f.links[e.index] == e {
		delete(f.links, e.index)
	}
	e.index = index
	if index != 0 {
		f.links[index] = e
	}
}

func (f *HostFeed) setTableLocked(e *hostEntry, table uint32) {
	if e.table == table {
		return
	}
	delete(f.routes[e.routeKey], e)
	if len(f.routes[e.routeKey]) == 0 {
		delete(f.routes, e.routeKey)
	}
	e.table = table
	if table != 0 {
		if f.routes[e.routeKey] == nil {
			f.routes[e.routeKey] = map[*hostEntry]bool{}
		}
		f.routes[e.routeKey][e] = true
	}
}
