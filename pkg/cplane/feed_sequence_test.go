package cplane

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	view "github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

// The source model has no feed caches, hints or dirty bits. Compare against
// the guest's decoded wire view, never against the reader's current values.
type feedModelRoute struct {
	table  int
	ip     byte
	metric int
}

type feedModelPath struct {
	kind int
	gw   byte
}

type feedModel struct {
	sourceMu sync.Mutex
	t        *testing.T
	seed     int
	step     int
	f        *HostFeed
	kernel   *netlinkwatch.KernelObserver
	peer     func(string)
	blue     int
	linkName string
	index    int
	up       bool
	paths    map[feedModelRoute]feedModelPath
	states   map[string]string
	broken   [4]int
	clients  [2]*feedModelClient
}

type feedModelClient struct {
	o               *observations
	grants          map[hostKey]bool
	phase           map[string]int
	seen            map[hostKey]any
	slow, published int
	trap            bool
}

func (x *feedModel) fail(format string, args ...any) {
	x.t.Helper()
	x.t.Fatalf("seed=%d step=%d %s", x.seed, x.step, fmt.Sprintf(format, args...))
}

func feedModelAddr(n int) string { return "192.0.2." + strconv.Itoa(n) }

func (k feedModelRoute) route(v feedModelPath) netlink.Route {
	return netlink.Route{Table: k.table, Dst: &net.IPNet{IP: net.IPv4(10, 0, 0, k.ip), Mask: net.CIDRMask(32, 32)},
		Priority: k.metric, Protocol: unix.RTPROT_STATIC, Family: unix.AF_INET, Type: v.kind, Gw: net.IPv4(192, 0, 2, v.gw)}
}

func (x *feedModel) sources() {
	x.f = NewHostFeed(vrf.NewManager())
	f := x.f
	f.WatchKernel = func(o *netlinkwatch.KernelObserver) { x.kernel = o }
	f.WatchPeers = func(p func(string)) { x.peer = p }
	f.vrfs.SetNamedTableObserver(func(name string, _, _ uint32, _ bool) { f.TableChanged(name) })
	f.link = func(name string) (netlink.Link, error) {
		x.sourceMu.Lock()
		defer x.sourceMu.Unlock()
		if x.broken[0] > x.step {
			return nil, unix.EIO
		}
		if name != x.linkName {
			return nil, unix.ENODEV
		}
		oper := netlink.LinkOperState(netlink.OperDown)
		if x.up {
			oper = netlink.OperUp
		}
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: x.index, OperState: oper}}, nil
	}
	f.lookup = func(ip net.IP, opts *netlink.RouteGetOptions) ([]netlink.Route, error) {
		x.sourceMu.Lock()
		defer x.sourceMu.Unlock()
		if x.broken[1] > x.step {
			return nil, unix.EIO
		}
		table := unix.RT_TABLE_MAIN
		if opts.OifIndex != 0 {
			table = x.blue
		}
		for _, m := range []int{10, 30, 70} {
			k := feedModelRoute{table, ip.To4()[3], m}
			if v, ok := x.paths[k]; ok {
				if v.kind != unix.RTN_UNICAST {
					return nil, unix.ENETUNREACH
				}
				return []netlink.Route{k.route(v)}, nil
			}
		}
		return nil, unix.ENETUNREACH
	}
	f.dump = func(af int, table uint32, bits map[uint8]bool, emit func(*netlink.Route)) error {
		x.sourceMu.Lock()
		defer x.sourceMu.Unlock()
		for k, v := range x.paths {
			if uint32(k.table) == table && bits[32] && af != unix.AF_INET6 {
				r := k.route(v)
				emit(&r)
				if x.broken[2] > x.step {
					return unix.EINTR
				}
			}
		}
		if x.broken[2] > x.step {
			return unix.EINTR
		}
		return nil
	}
	f.ReadPeers = func(_ context.Context, req map[string]*bgp.PeerStatus) error {
		x.sourceMu.Lock()
		// Hold some completed reads across later hints or a cancellation.
		delay := x.seed%5 == 0 && x.step < 40
		defer func() {
			x.sourceMu.Unlock()
			if delay {
				time.Sleep(135 * time.Millisecond)
			}
		}()
		for key := range req {
			if state := x.states[key]; state != "" {
				req[key] = &bgp.PeerStatus{Neighbor: key, SessionState: state}
			}
		}
		if x.broken[3] > x.step {
			return unix.EIO
		}
		return nil
	}
}

func (x *feedModel) expected(g map[hostKey]bool) map[hostKey]any {
	out := map[hostKey]any{}
	if x.linkName != "" {
		op := "down"
		if x.up {
			op = "up"
		}
		out[hostKey{"link", x.linkName}] = view.LinkState{Oper: op, Ifindex: uint32(x.index)}
	}
	for addr, state := range x.states {
		out[hostKey{"peer", addr}] = view.PeerState{State: state}
	}
	for k, v := range x.paths {
		if v.kind != unix.RTN_UNICAST {
			continue
		}
		name := "global"
		if k.table != unix.RT_TABLE_MAIN {
			if k.table != x.blue {
				continue
			}
			name = "blue"
		}
		id := hostKey{"route", fmt.Sprintf("%s:10.0.0.%d/32", name, k.ip)}
		old, ok := out[id].(view.KernelRoute)
		if !ok || old.Metric > uint32(k.metric) {
			out[id] = view.KernelRoute{Nexthop: feedModelAddr(int(v.gw)), Protocol: unix.RTPROT_STATIC, Metric: uint32(k.metric)}
		}
	}
	maps.DeleteFunc(out, func(k hostKey, _ any) bool { return !g[k] })
	return out
}

func (x *feedModel) subscribe(c *feedModelClient) {
	c.phase = map[string]int{}
	c.seen = map[hostKey]any{}
	c.published = 0
	var grants []string
	for k := range c.grants {
		grants = append(grants, k.topic+":"+k.key)
	}
	filters, err := x.f.filters(grants, 1024)
	if err != nil {
		x.fail("%v", err)
	}
	o := c.o
	o.mu.Lock()
	defer o.mu.Unlock()
	for topic, keys := range filters {
		x.f.subscribe(o, topic, keys)
	}
	o.publish = func() {
		for _, name := range []string{"link", "route", "peer"} {
			if c.phase[name] != 2 {
				x.fail("published before END of %s", name)
			}
		}
		c.published++
	}
}

func (x *feedModel) newClient(i int) *feedModelClient {
	c := &feedModelClient{o: observeForTest(nil), grants: map[hostKey]bool{}}
	c.o.active = false
	c.o.limit = 1024
	for _, name := range []string{"svc0", "svc" + strconv.Itoa(i+1)} {
		c.grants[hostKey{"link", name}] = true
	}
	for _, name := range []string{"global", "blue"} {
		for _, n := range []int{1, i + 2} {
			c.grants[hostKey{"route", fmt.Sprintf("%s:10.0.0.%d/32", name, n)}] = true
		}
	}
	c.grants[hostKey{"peer", feedModelAddr(1)}] = true
	c.grants[hostKey{"peer", feedModelAddr(i + 2)}] = true
	if x.seed%8 == 0 {
		for n := 4; n <= 12; n++ {
			c.grants[hostKey{"peer", feedModelAddr(n)}] = true
		}
	}
	w := c.o.worker
	w.onStatus = func(*v1.PluginEventStatus) {}
	w.handler = func(_ context.Context, b []byte) ([]byte, error) {
		if c.trap {
			c.trap = false
			return nil, fmt.Errorf("trap")
		}
		events, err := sdk.DecodeEvents(b)
		if err != nil {
			x.fail("%v", err)
		}
		for _, ev := range events {
			x.event(c, ev)
		}
		return nil, nil
	}
	w.onFail = func(error) { x.restart(c) }
	x.subscribe(c)
	return c
}

func (x *feedModel) event(c *feedModelClient, ev sdk.Event) {
	o := ev.Observation
	id := hostKey{o.Topic, o.Key}
	phase := c.phase[o.Topic]
	if ev.Kind != sdk.EventObservation && ev.ReplaySource != o.Topic {
		x.fail("bad replay source %v", ev)
	}
	var err error
	switch ev.Kind {
	case sdk.EventStartOfReplay:
		if phase != 0 {
			x.fail("duplicate start %v", id)
		}
		c.phase[o.Topic] = 1
	case sdk.EventEndOfReplay:
		if phase != 1 {
			x.fail("unpaired END %v", id)
		}
		c.phase[o.Topic] = 2
	case sdk.EventObservation:
		if !c.grants[id] || phase == 0 {
			x.fail("unexpected key %v", id)
		}
		if phase == 1 && (c.seen[id] != nil || o.Removed) {
			x.fail("invalid snapshot %v", ev)
		}
		if o.Removed {
			delete(c.seen, id)
			return
		}
		switch o.Topic {
		case "link":
			c.seen[id], err = view.DecodeLink(o.Value)
		case "peer":
			c.seen[id], err = view.DecodePeer(o.Value)
		case "route":
			c.seen[id], err = view.DecodeRoute(o.Value)
		}
		if err != nil {
			x.fail("decode %v", err)
		}
	default:
		x.fail("wrong event %v", ev)
	}
}

func (x *feedModel) restart(c *feedModelClient) {
	// Same worker and ops on a trap. Re-enter at the observation part of recovery.
	p := &plugin{worker: c.o.worker, ops: &PluginOps{observations: c.o, applyMu: new(sync.Mutex)}}
	(&Manager{}).observeRestart(p, observingInstance{})
	x.subscribe(c)
}

func (x *feedModel) stop(c *feedModelClient) {
	o := c.o
	o.mu.Lock()
	o.stopSourcesLocked()
	o.mu.Unlock()
	o.worker.abandon()
	if !o.worker.idle() {
		x.fail("retired worker still busy submitted=%d processed=%d", o.worker.submitted, o.worker.processed)
	}
}

func (x *feedModel) pump(c *feedModelClient, n int) {
	w := c.o.worker
	for range n {
		select {
		case o := <-w.observe:
			w.deliverObservation(o)
			w.settle()
		default:
			return
		}
	}
}

func (x *feedModel) check() {
	synctest.Wait()
	for i, c := range x.clients {
		x.pump(c, 128)
		if c.trap {
			x.fail("unconsumed fault injection")
		}
		want := x.expected(c.grants)
		if !maps.Equal(c.seen, want) {
			x.fail("client %d got=%v want=%v", i, c.seen, want)
		}
		o := c.o
		if len(c.phase) != 3 || c.published != 1 || !o.worker.idle() || len(o.worker.observe) != 0 || o.publish != nil || len(o.external) != 3 {
			x.fail("incomplete client %d phase=%v publications=%d", i, c.phase, c.published)
		}
		for _, topic := range o.external {
			if topic.ready() || !topic.complete || topic.source.remaining != 0 || c.phase[topic.name] != 2 {
				x.fail("pending %s", topic.name)
			}
		}
	}
	f := x.f
	if len(f.dirty) != 0 || f.all || f.allRoutes || !f.settle.IsZero() {
		x.fail("feed not idle, dirty=%d", len(f.dirty))
	}
}

func (x *feedModel) cleanup() {
	for _, c := range x.clients {
		if c != nil {
			x.stop(c)
		}
	}
	time.Sleep(200 * time.Millisecond)
	synctest.Wait()
	f := x.f
	if f.running || f.cancel != nil || len(f.entries)+len(f.dirty)+len(f.links)+len(f.routes)+f.peers != 0 || f.kernel.Load() != 0 || x.kernel != nil || x.peer != nil {
		x.fail("reader, callback or index survived last stop")
	}
}

// Each step consumes one random word, including the delays and worker budget.
func (x *feedModel) change(step int, r uint64) {
	x.sourceMu.Lock()
	x.step = step
	pick := func(n int) int { v := r % uint64(n); r /= uint64(n); return int(v) }
	op, i := pick(26), pick(2)
	name := "svc" + strconv.Itoa(pick(4))
	table := unix.RT_TABLE_MAIN
	if pick(2) == 1 && x.blue != 0 {
		table = x.blue
	}
	k := feedModelRoute{table, byte(1 + pick(3)), []int{10, 30, 70}[pick(3)]}
	v := feedModelPath{unix.RTN_UNICAST, byte(1 + pick(4))}
	addr := feedModelAddr(1 + pick(4))
	c := x.clients[i]
	switch op {
	case 0, 1, 2, 3, 4:
		if x.linkName == "" {
			x.index++
			x.linkName = name
		}
		if op == 2 || op == 4 {
			x.linkName = name
		}
		if op <= 1 {
			x.up = op == 1
		}
		a := netlink.LinkAttrs{Name: x.linkName, Index: x.index}
		if op == 3 {
			x.linkName = ""
		}
		if op == 4 {
			x.kernel.Resync()
		} else {
			x.kernel.Link(a, op == 3)
		}
	case 5, 6, 7, 8, 9, 10, 11, 12:
		typ, flags := uint16(unix.RTM_NEWROUTE), uint16(0)
		if op == 6 {
			flags = unix.NLM_F_REPLACE
		}
		if op == 8 {
			v.kind = unix.RTN_THROW
		}
		if op == 9 {
			v.kind = unix.RTN_UNREACHABLE
		}
		if op == 10 || op == 11 {
			typ = unix.RTM_DELROUTE
			delete(x.paths, k)
		} else {
			x.paths[k] = v
		}
		if op == 12 {
			x.kernel.Resync()
		} else {
			x.kernel.Route(netlink.RouteUpdate{Type: typ, NlFlags: flags, Route: k.route(v)})
		}
	case 13:
		// Device loss can flush a table without any RTM_DELROUTE.
		maps.DeleteFunc(x.paths, func(key feedModelRoute, _ feedModelPath) bool { return key.table == table })
		if i == 0 {
			x.kernel.Link(netlink.LinkAttrs{Name: "other", Index: 999}, true)
		} else {
			x.kernel.RoutesChanged()
		}
	case 14, 15, 16:
		if op == 15 {
			delete(x.states, addr)
		} else {
			if op == 16 {
				delete(x.states, addr)
				x.peer(addr)
			}
			x.states[addr] = []string{"idle", "active", "established"}[pick(3)]
		}
		x.peer(addr)
	case 17:
		x.blue = 100 + pick(2)
		if _, err := x.f.vrfs.SetDevice("blue", vrf.Device{TableID: uint32(x.blue), Ifindex: 5}); err != nil {
			x.fail("%v", err)
		}
	case 18:
		x.blue = 0
		x.f.vrfs.Delete("blue")
	case 19:
		x.broken[pick(4)] = x.step + 1 + pick(5)
		x.kernel.Resync()
	case 20:
		// Cancel the reader and subscribe before the next tick.
		for _, cl := range x.clients {
			x.stop(cl)
		}
		for j := range x.clients {
			x.clients[j] = x.newClient(j)
		}
	case 21:
		x.clients[i] = x.newClient(i)
		x.stop(c)
	case 22:
		// A wake can become empty if two deltas cancel. Inject the
		// failure on this step, even if there was no guest call to fail.
		c.trap = true
		x.pump(c, 1)
		if c.trap {
			c.trap = false
			x.restart(c)
		}
	case 23:
		c.slow = x.step + 1 + pick(10)
	case 24:
		x.kernel.Resync()
	case 25:
		x.stop(c)
		x.clients[i] = x.newClient(i)
	}
	x.sourceMu.Unlock()
	// No time between some changes; permit others to straddle several reads.
	time.Sleep(time.Duration([]int{0, 20, 90, 110, 220}[pick(5)]) * time.Millisecond)
	synctest.Wait()
	for _, cl := range x.clients {
		if cl.slow <= x.step {
			x.pump(cl, []int{0, 1, 3, 16}[pick(4)])
		}
	}
}

func feedModelSequence(t *testing.T, seed int) {
	x := feedModel{seed: seed, t: t, states: map[string]string{}, paths: map[feedModelRoute]feedModelPath{}, index: 10}
	x.sources()
	defer x.cleanup()
	for i := range x.clients {
		x.clients[i] = x.newClient(i)
	}
	synctest.Wait()
	rng := rand.New(rand.NewPCG(uint64(seed), 734))
	for step := range 40 {
		x.change(step, rng.Uint64())
	}
	x.sourceMu.Lock()
	x.step = 50 // end transient failures, without an unsolicited resync
	x.sourceMu.Unlock()
	time.Sleep(3200 * time.Millisecond)
	x.check()
}

// Exercise two overlapping subscriptions with a real feed ticker in virtual
// time. After the last change, the guest views must converge without a resync.
func TestHostFeedSequences(t *testing.T) {
	run := func(seed int) {
		t.Run(strconv.Itoa(seed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { feedModelSequence(t, seed) })
		})
	}
	run(6113) // A queued wake can be empty when the worker tries to deliver it.
	for seed := 20449; seed < 20449+448; seed++ {
		run(seed)
	}
}
