package cplane

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// HostFeed receives notifications from the daemon's existing watchers.
// Snapshots run only for topics with subscribers.
type HostFeed struct {
	kernel, peerCount    atomic.Int32
	Links                func() ([]netlink.Link, error)
	Routes               func(int, uint32) ([]netlink.Route, error)
	LinkRoutes           func(uint32, int) ([]netlink.Route, error)
	Table                func(string) uint32
	Peers                func(context.Context, func(bgp.PeerStatus)) error
	links, routes, peers sync.Map // *hostWatch -> struct{}
}

func (f *HostFeed) KernelActive() bool { return f.kernel.Load() > 0 }

func (f *HostFeed) PeerActive() bool { return f.peerCount.Load() > 0 }

func NewHostFeed(v *vrf.Manager) *HostFeed {
	return &HostFeed{Links: netlink.LinkList, Routes: netlinkwatch.ObservedRoutes, LinkRoutes: netlinkwatch.ObservedLinkRoutes, Table: func(name string) uint32 {
		if name == vrf.GlobalVRFName {
			return unix.RT_TABLE_MAIN
		}
		if v == nil {
			return 0
		}
		if x, ok := v.Get(name); ok && x.Device != nil {
			return x.Device.TableID
		}
		return 0
	}}
}

type hostFilter struct {
	keys      map[string]bool
	routes    map[string]map[netip.Prefix]string
	listeners *sync.Map
	count     *atomic.Int32
}

func (f *HostFeed) filters(grants []string, limit int) (map[string]*hostFilter, error) {
	if len(grants) == 0 {
		return nil, nil
	}
	if f == nil {
		return nil, fmt.Errorf("observe: no host observation feed")
	}
	filters := map[string]*hostFilter{}
	for _, g := range grants {
		topic, key, _ := strings.Cut(g, ":")
		a := filters[topic]
		if a == nil {
			a = &hostFilter{keys: map[string]bool{}, routes: map[string]map[netip.Prefix]string{}}
			filters[topic] = a
		}
		switch topic {
		case "link":
			a.listeners, a.count = &f.links, &f.kernel
			if f.Links == nil || !a.expandLink(key, limit) {
				return nil, fmt.Errorf("observe %q: use a link name or narrow [0-9] pattern within max_observed_keys (%d)", g, limit)
			}
		case "peer":
			a.listeners, a.count = &f.peers, &f.peerCount
			addr, err := netip.ParseAddr(key)
			if f.Peers == nil || err != nil || addr.Unmap().String() != key || len(key) > 64 {
				return nil, fmt.Errorf("observe %q: narrow peer to peer:<neighbor-address> on a host with BGP", g)
			}
			a.keys[key] = true
		case "route":
			a.listeners, a.count = &f.routes, &f.kernel
			name, raw, _ := strings.Cut(key, ":")
			p, err := netip.ParsePrefix(raw)
			if f.Routes == nil || f.Table == nil || name == "" || len(name) > 63 || err != nil || p.Addr().Is4In6() || p.Masked().String() != raw {
				return nil, fmt.Errorf("observe %q: use route:<vrf>:<exact-prefix> (global for the main table)", g)
			}
			if a.routes[name] == nil {
				a.routes[name] = map[netip.Prefix]string{}
			}
			a.routes[name][p] = key
			a.keys[key] = true
		default:
			return nil, fmt.Errorf("observe %q: expected link, route or peer", g)
		}
		if len(a.keys) > limit {
			return nil, fmt.Errorf("observe: narrow %s grants to max_observed_keys (%d)", topic, limit)
		}
	}
	return filters, nil
}

// A digit class names exactly ten interfaces. A wildcard of unknown
// cardinality cannot satisfy the registration-time bound.
func (f *hostFilter) expandLink(name string, limit int) bool {
	const digit = "[0-9]"
	n := strings.Count(name, digit)
	if name == "" || len(name)-4*n >= unix.IFNAMSIZ || strings.ContainsAny(strings.ReplaceAll(name, digit, ""), "[]*?/ :\x00") {
		return false
	}
	if n == 0 {
		f.keys[name] = true
		return len(f.keys) <= limit
	}
	for i := range 10 {
		if !f.expandLink(strings.Replace(name, digit, string(rune('0'+i)), 1), limit) {
			return false
		}
	}
	return true
}

// The subscription is online before the first dump. Keep only matching
// notifications during a dump and apply them to it in receive order.
// No lock is held across kernel or GoBGP calls.
type hostWatch struct {
	*hostFilter
	feed   *HostFeed
	o      *observations
	t      *observationTopic
	ctx    context.Context
	cancel context.CancelFunc

	// Under o.mu. A new dump supersedes a partial or overrun one.
	loading, again bool
	touched        map[int]bool
	journal        []func(*hostView)
	view           *hostView
	tables         map[uint32]map[netip.Prefix][]string
}

type hostView struct {
	topic      *observationTopic // nil while building
	values     map[string][]byte
	links      map[int]string
	candidates map[string]map[routeID]*netlink.Route
	byLink     map[int]map[routeMetric]int
	bySource   map[string]map[routeMetric]bool
	owners     map[string]int
	order      int
}

func newHostView() *hostView {
	return &hostView{values: map[string][]byte{}, links: map[int]string{}, owners: map[string]int{},
		candidates: map[string]map[routeID]*netlink.Route{}, byLink: map[int]map[routeMetric]int{}, bySource: map[string]map[routeMetric]bool{}}
}

func (v *hostView) set(key string, msg proto.Message) {
	before := v.values[key]
	var after []byte
	if msg == nil {
		delete(v.values, key)
	} else {
		after, _ = proto.Marshal(msg)
		v.values[key] = after
	}
	if v.topic != nil {
		v.topic.note(key, before, after)
	}
}

func (w *hostWatch) resyncLocked() {
	if w.loading {
		w.again = true
		return
	}
	w.loading = true
	w.t.active, w.t.complete = false, false
	w.o.worker.reserve()
	go w.reload()
}

func (w *hostWatch) reload() {
	defer w.o.worker.settle()
	for w.ctx.Err() == nil {
		w.o.mu.Lock()
		w.journal, w.tables, w.touched = nil, nil, nil
		w.again = false
		w.o.mu.Unlock()
		v := newHostView()
		err := w.snapshot(v)
		w.o.mu.Lock()
		if err == nil && !w.again && w.ctx.Err() == nil {
			for _, apply := range w.journal {
				apply(v)
			}
			for index := range w.touched {
				w.link(v, &netlink.LinkAttrs{Index: index}, true)
				w.again = w.again || len(v.byLink[index]) > 0
			}
		}
		if err == nil && !w.again && w.ctx.Err() == nil {
			w.loading, w.journal, w.touched = false, nil, nil
			w.view, v.topic, w.t.current = v, w.t, v.values
			w.t.reset()
			w.o.signalLocked()
			w.o.mu.Unlock()
			return
		}
		w.o.mu.Unlock()
		if err != nil {
			w.o.worker.logger.Warn("retrying observation snapshot", zap.String("topic", w.t.name), zap.Error(err))
		}
		// Bound retry work even when updates keep outrunning a dump.
		select {
		case <-w.ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (w *hostWatch) applyLocked(change func(*hostView)) {
	if w.loading {
		if len(w.journal) >= observationDepth {
			w.again = true
			return
		}
		w.journal = append(w.journal, change)
		return
	}
	change(w.view)
	w.o.signalLocked()
}

// publishAfterObservations runs at the BGP publication barrier. A second
// barrier can supersede one waiting for observations. Neither may publish
// a replay invalidated by an input drop, a trap or a replacement.
func (m *Manager) publishAfterObservations(p *plugin, inst pluginInstance, epoch uint64) {
	publish := func() {
		if epoch == 0 || p.worker.snapshotCurrent(epoch) {
			m.publish(p, inst)
		}
	}
	if len(p.reg.Scope.Observe) == 0 {
		publish()
		return
	}
	m.mu.Lock()
	live := m.plugins[p.name] == p && p.inst == inst && !p.isDead()
	m.mu.Unlock()
	if !live {
		return
	}
	p.ops.mu.Lock()
	o := p.ops.observations
	p.ops.mu.Unlock()
	if o == nil {
		publish()
		return
	}
	o.mu.Lock()
	if p.worker.stopped() {
		o.mu.Unlock()
		return
	}
	if len(o.external) == 0 {
		filters, err := m.feed.filters(p.reg.Scope.Observe, m.quotas.MaxObservedKeys)
		if err != nil {
			o.mu.Unlock()
			return
		} // checked at registration
		for name, a := range filters {
			t := &observationTopic{name: name}
			ctx, cancel := context.WithCancel(context.Background())
			w := &hostWatch{hostFilter: a, o: o, t: t, feed: m.feed, ctx: ctx, cancel: cancel}
			t.source = w
			o.external = append(o.external, t)
			a.listeners.Store(w, struct{}{})
			w.count.Add(1)
			w.resyncLocked()
		}
	}
	if !o.allCompleteLocked() {
		o.publish = publish
		o.mu.Unlock()
		return
	}
	o.mu.Unlock()
	publish()
}

func (o *observations) allCompleteLocked() bool {
	return !slices.ContainsFunc(o.external, func(t *observationTopic) bool { return !t.complete })
}

func (o *observations) completed(name string) {
	o.mu.Lock()
	for _, t := range o.external {
		if t.name == name && t.active && !t.start {
			t.complete = true
		}
	}
	var publish func()
	if o.allCompleteLocked() {
		publish, o.publish = o.publish, nil
	}
	o.mu.Unlock()
	if publish != nil {
		publish()
	}
}

func (o *observations) stopSourcesLocked() {
	for _, t := range o.external {
		w := t.source
		w.cancel()
		w.listeners.Delete(w)
		w.count.Add(-1)
	}
	o.external, o.publish, o.cursor = nil, nil, 0
}

func eachWatch(listeners *sync.Map, f func(*hostWatch)) {
	listeners.Range(func(k, _ any) bool {
		w := k.(*hostWatch)
		w.o.mu.Lock()
		if w.ctx.Err() == nil {
			f(w)
		}
		w.o.mu.Unlock()
		return true
	})
}

// ResyncKernel follows resubscription. A VRF device change only invalidates routes.
func (f *HostFeed) ResyncKernel(links bool) {
	reload := func(w *hostWatch) { w.resyncLocked() }
	if links {
		eachWatch(&f.links, reload)
	}
	eachWatch(&f.routes, reload)
}
