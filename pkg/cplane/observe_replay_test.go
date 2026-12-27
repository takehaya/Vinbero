package cplane

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	hostview "github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

// Drive the reader synchronously on the test thread, which can own a
// private network namespace. Watcher callbacks still run independently.
func watchHost(t *testing.T, f *HostFeed, grants ...string) *observations {
	t.Helper()
	filters, err := f.filters(grants, 1024)
	if err != nil {
		t.Fatal(err)
	}
	f.running = true
	o := observeForTest(nil)
	o.active = false
	for topic, keys := range filters {
		f.subscribe(o, topic, keys)
	}
	t.Cleanup(func() { o.mu.Lock(); defer o.mu.Unlock(); o.stopSourcesLocked() })
	return o
}

func TestHostObservationDeltas(t *testing.T) {
	f := NewHostFeed(nil)
	_, dst, _ := net.ParseCIDR("192.0.2.0/24")
	r := netlink.Route{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Priority: 100, Protocol: unix.RTPROT_STATIC}
	peer := bgp.PeerStatus{Neighbor: "2001:db8::1", SessionState: "established", Families: []bgp.Family{bgp.FamilyIPv6Unicast}}
	var requests int
	present := true
	f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
		requests++
		if !present {
			return nil, unix.ENETUNREACH
		}
		return []netlink.Route{r}, nil
	}
	f.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error { return nil }
	f.ReadPeers = func(_ context.Context, peers map[string]*bgp.PeerStatus) error {
		if _, ok := peers[peer.Neighbor]; !ok || len(peers) != 1 {
			t.Fatal("unexpected peer read", peers)
		}
		peers[peer.Neighbor] = &peer
		return nil
	}
	o := watchHost(t, f, "peer:"+peer.Neighbor, "route:global:192.0.2.0/24")
	drain := func() (events []sdk.Event) {
		t.Helper()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		for !o.worker.caughtUp() {
			events = append(events, selfBatch(t, o)...)
		}
		return events
	}
	first := drain()
	if len(first) != 6 {
		t.Fatal(first)
	}
	for _, e := range first {
		if e.Kind != sdk.EventObservation && e.Observation.Topic != e.ReplaySource {
			t.Fatal(e)
		}
	}
	f.Peer("2001:db8::2")
	wrong := r
	wrong.Table = 10
	f.Route(netlink.RouteUpdate{Route: wrong})
	if got := drain(); len(got) != 0 || requests != 1 {
		t.Fatal(got, requests)
	}
	best := r
	best.Priority, best.Gw = 1, net.ParseIP("192.0.2.1")
	r = best
	f.Route(netlink.RouteUpdate{Route: best})
	peer.SessionState = "active"
	f.Peer(peer.Neighbor)
	f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
	got := selfBatch(t, o)
	if len(got) != 2 || !o.worker.caughtUp() {
		t.Fatal(got)
	}
	for _, e := range got {
		switch o := e.Observation; o.Topic {
		case "peer":
			s, err := hostview.DecodePeer(o.Value)
			if err != nil || s.State != "active" || !slices.Equal(s.Families, []string{"ipv6_unicast"}) {
				t.Fatal(s, err)
			}
		case "route":
			s, err := hostview.DecodeRoute(o.Value)
			if err != nil || s.Nexthop != "192.0.2.1" || s.Metric != 1 || s.Protocol != unix.RTPROT_STATIC {
				t.Fatal(s, err)
			}
		default:
			t.Fatal(e)
		}
	}
	r.Priority, r.Gw = 100, nil
	f.Route(netlink.RouteUpdate{Route: best, Type: unix.RTM_DELROUTE})
	if got := drain(); len(got) != 1 || got[0].Observation.Removed {
		t.Fatal(got)
	}
	present = false
	f.Link(netlink.LinkAttrs{Index: 8}, true)
	if got := drain(); len(got) != 1 || !got[0].Observation.Removed {
		t.Fatal(got)
	}
	f.Resync()
	if got := drain(); len(got) != 0 || requests != 5 {
		t.Fatal(got, requests)
	}
}

func TestHostFeedUnrelatedLock(t *testing.T) {
	f := NewHostFeed(nil)
	f.ReadPeers = func(context.Context, map[string]*bgp.PeerStatus) error { return nil }
	o := watchHost(t, f, "route:blue:10.0.0.0/8", "peer:192.0.2.1", "link:svc0")
	o.mu.Lock()
	done := make(chan struct{})
	go func() {
		f.Route(netlink.RouteUpdate{Route: netlink.Route{Table: 254, Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}}})
		f.Link(netlink.LinkAttrs{Name: "svc0"}, false)
		f.Peer("192.0.2.1")
		f.RoutesChanged()
		f.Resync()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Error("observer lock blocked a hint")
	}
	o.mu.Unlock()
	<-done
}

func TestHostFeedReplay(t *testing.T) {
	for _, scenario := range []string{"replace_delete", "one_flapping_key", "shared_dump"} {
		t.Run(scenario, func(t *testing.T) {
			f := NewHostFeed(nil)
			_, dst, _ := net.ParseCIDR("0.0.0.0/0")
			route := func(ip byte) netlink.Route {
				return netlink.Route{Family: unix.AF_INET, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_STATIC, Dst: dst, LinkIndex: 5, Gw: net.IPv4(10, 55, 0, ip)}
			}
			var reads, dumps atomic.Int32
			var changed atomic.Bool
			f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
				n := reads.Add(1)
				if !changed.Load() {
					return []netlink.Route{route(1)}, nil
				}
				switch scenario {
				case "replace_delete":
					if n == 2 {
						f.Route(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, NlFlags: unix.NLM_F_REPLACE, Route: route(3)})
						f.Route(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: route(3)})
					}
					return []netlink.Route{route(2)}, nil
				case "one_flapping_key":
					for i := range 257 {
						typ := uint16(unix.RTM_NEWROUTE)
						if i%2 == 0 {
							typ = unix.RTM_DELROUTE
						}
						f.Route(netlink.RouteUpdate{Type: typ, Route: route(1)})
					}
					return nil, unix.ENETUNREACH
				}
				return nil, unix.EINVAL
			}
			f.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error { dumps.Add(1); return nil }
			m, err := NewManager(ManagerConfig{HostFeed: f, Source: newFakeSource(), AllowNative: true, Headend: newFakeHeadendOps(), Advertiser: &fakeAdvertiser{}, LocatorInfo: testLocators(), Store: newTestStore(t)})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(t.Context())
			add := func(name, prefix string) {
				reg := Registration{Name: name, Backend: BackendNative, NativeID: native.Anycast, Config: []byte("2001:db8::1"), Capabilities: wasm.Capabilities{wasm.CapAdvertise: {}}, Scope: Scope{Observe: []string{"route:global:0.0.0.0/0"}, AdvertisePrefixes: []string{prefix}}}
				if err := m.Register(t.Context(), reg); err != nil {
					t.Fatal(err)
				}
				if !m.WaitIdle(name, 3*time.Second) || m.advertise.LiveCount(bpf.OwnerPluginBundle(name)) != 1 {
					t.Fatal("initial replay failed")
				}
			}
			add("health", anycastPrefix)
			if scenario == "shared_dump" {
				add("health2", "2001:db8:10::2/128")
			}
			before := reads.Load()
			changed.Store(true)
			f.Resync()
			live := func(name string) int { return m.advertise.LiveCount(bpf.OwnerPluginBundle(name)) }
			switch scenario {
			case "replace_delete":
				waitFor(t, "second read of surviving alias", func() bool { return reads.Load() >= before+2 })
				adv := m.advertise.adv.(*fakeAdvertiser)
				adv.mu.Lock()
				n := len(adv.withdrawn)
				adv.mu.Unlock()
				if live("health") != 1 || n != 0 {
					t.Fatal("withdrew a healthy service")
				}
			case "one_flapping_key":
				waitFor(t, "withdrawal despite flapping", func() bool { return live("health") == 0 })
				if !m.WaitIdle("health", 3*time.Second) {
					t.Fatal("one key prevents convergence")
				}
			case "shared_dump":
				waitFor(t, "both withdrawals", func() bool { return live("health") == 0 && live("health2") == 0 })
				if dumps.Load() != 1 || reads.Load() != before+1 {
					t.Fatal("duplicate table reads", reads.Load()-before, dumps.Load())
				}
			}
		})
	}
}

func TestHostFeedLinkOwnership(t *testing.T) {
	f := NewHostFeed(nil)
	o := watchHost(t, f, "link:svc0")
	calls := 0
	f.link = func(name string) (netlink.Link, error) {
		calls++
		switch calls {
		case 1:
			f.Link(netlink.LinkAttrs{Name: "other", Index: 5}, false)
			f.Link(netlink.LinkAttrs{Name: "svc0", Index: 6}, false)
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 5}}, nil
		case 2:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: 6}}, nil
		}
		return nil, unix.ENODEV
	}
	pass := func() { f.refresh(t.Context(), time.Now(), map[uint32]time.Time{}) }
	pass()
	pass()
	for i := range 257 {
		f.Link(netlink.LinkAttrs{Index: i + 7, Name: "other", RawFlags: unix.IFF_UP | unix.IFF_RUNNING}, false)
	}
	f.Link(netlink.LinkAttrs{Index: 5, Name: "other"}, true)
	pass()
	s, err := hostview.DecodeLink(o.external[0].current["svc0"])
	if err != nil || s.Ifindex != 6 || calls != 2 {
		t.Fatalf("lost replacement: %+v, %v, reads %d", s, err, calls)
	}
	f.Link(netlink.LinkAttrs{Index: 6, Name: "other"}, false)
	pass()
	if len(o.external[0].current) != 0 {
		t.Fatal("missed rename")
	}
}

func TestHostFeedFirstRead(t *testing.T) {
	f := NewHostFeed(nil)
	o := watchHost(t, f, "link:a", "link:b")
	fail := true
	f.link = func(k string) (netlink.Link, error) {
		if k == "a" && fail {
			return nil, unix.EINTR
		}
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: k, Index: int(k[0])}}, nil
	}
	next := map[uint32]time.Time{}
	f.refresh(t.Context(), time.Now(), next)
	if o.worker.caughtUp() || o.external[0].active {
		t.Fatal("published incomplete topic")
	}
	fail = false
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	f.refresh(stopped, time.Now(), next)
	f.refresh(t.Context(), time.Now(), next)
	if !o.external[0].active || len(o.external[0].current) != 2 {
		t.Fatal("lost first read during restart")
	}
}

func TestHostFeedRouteSelection(t *testing.T) {
	f := NewHostFeed(nil)
	const key = "global:::/0"
	o := watchHost(t, f, "route:"+key)
	_, dst, _ := net.ParseCIDR("::/0")
	r := netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst, Type: unix.RTN_UNICAST, MultiPath: []*netlink.NexthopInfo{
		{Flags: unix.RTNH_F_DEAD, Gw: net.ParseIP("fe80::1")}, {Gw: net.ParseIP("fe80::2")},
	}}
	f.lookup = func(ip net.IP, opt *netlink.RouteGetOptions) ([]netlink.Route, error) {
		if !opt.FIBMatch || !ip.Equal(net.ParseIP("4000::1")) {
			t.Fatal(ip, opt)
		}
		return []netlink.Route{r}, nil
	}
	pass := func(want string) {
		t.Helper()
		f.Route(netlink.RouteUpdate{Route: r})
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		if got := routeGateway(t, o, key); got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
	pass("fe80::2")
	r.MultiPath = nil
	r.Via = &netlink.Via{AddrFamily: unix.AF_INET, Addr: net.ParseIP("10.0.0.1")}
	pass("10.0.0.1")
}

func TestHostFeedFailedDump(t *testing.T) {
	f := NewHostFeed(nil)
	const key = "global:192.0.2.0/24"
	o := watchHost(t, f, "route:"+key)
	_, dst, _ := net.ParseCIDR("192.0.2.0/24")
	r := netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst, Type: unix.RTN_UNICAST, Gw: net.ParseIP("10.0.0.1")}
	f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) { return []netlink.Route{r}, nil }
	next := map[uint32]time.Time{}
	f.refresh(t.Context(), time.Now(), next)
	r.Table = unix.RT_TABLE_LOCAL
	fail := true
	f.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error {
		if fail {
			return netlink.ErrDumpInterrupted
		}
		return nil
	}
	f.RoutesChanged()
	f.refresh(t.Context(), time.Now(), next)
	if routeGateway(t, o, key) != "10.0.0.1" {
		t.Fatal("published partial dump")
	}
	fail = false
	f.refresh(t.Context(), time.Now().Add(2*time.Second), next)
	if len(o.external[0].current) != 0 {
		t.Fatal("ignored retry")
	}
}

// The kernel can still show the old route when it sends the link event.
func TestHostFeedSettledRoute(t *testing.T) {
	f := NewHostFeed(nil)
	const key = "global:192.0.2.1/32"
	o := watchHost(t, f, "route:"+key)
	_, dst, _ := net.ParseCIDR("192.0.2.1/32")
	present := true
	f.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error { return nil }
	f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
		if !present {
			return nil, unix.ENETUNREACH
		}
		return []netlink.Route{{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST}}, nil
	}
	next := map[uint32]time.Time{}
	now := time.Now()
	pass := func(want bool) {
		t.Helper()
		f.refresh(t.Context(), now, next)
		if (o.external[0].current[key] != nil) != want {
			t.Errorf("want route present=%t", want)
		}
		now = now.Add(time.Second)
	}
	pass(true)
	f.Link(netlink.LinkAttrs{Index: 1}, false)
	pass(true)
	present = false
	pass(false)
	present = true
	f.Link(netlink.LinkAttrs{Index: 1, RawFlags: unix.IFF_UP | unix.IFF_RUNNING}, false)
	pass(true)
	present = false
	pass(false)
}

func TestHostFeedDeadMultipath(t *testing.T) {
	f := NewHostFeed(nil)
	const key = "global:192.0.2.0/24"
	o := watchHost(t, f, "route:"+key)
	_, dst, _ := net.ParseCIDR("192.0.2.0/24")
	dead := netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst, Type: unix.RTN_UNICAST, MultiPath: []*netlink.NexthopInfo{{Flags: unix.RTNH_F_DEAD}, {Flags: unix.RTNH_F_DEAD}}}
	backup := netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst, Type: unix.RTN_UNICAST, Priority: 20, Gw: net.ParseIP("10.55.0.2")}
	f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) { return nil, unix.ENETUNREACH }
	var rows []*netlink.Route
	f.dump = func(_ int, _ uint32, _ map[uint8]bool, visit func(*netlink.Route)) error {
		for _, r := range rows {
			visit(r)
		}
		return nil
	}
	check := func(want string, routes ...*netlink.Route) {
		t.Helper()
		rows = routes
		f.Resync()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		if got := routeGateway(t, o, key); got != want {
			t.Errorf("gateway %q, want %q", got, want)
		}
	}
	check("10.55.0.2", &dead, &backup)
	check("10.55.0.2", &backup, &dead)
	check("absent", &dead)
}

func TestHostReplayUnderChurn(t *testing.T) {
	f := NewHostFeed(nil)
	keys := make([]string, 1024)
	for i := range keys {
		keys[i] = fmt.Sprintf("route:global:10.0.%d.%d/32", i/256, i%256)
	}
	metric := 10
	f.lookup = func(ip net.IP, _ *netlink.RouteGetOptions) ([]netlink.Route, error) {
		return []netlink.Route{{Dst: &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Priority: metric}}, nil
	}
	o := watchHost(t, f, keys...)
	published := false
	o.publish = func() { published = true }
	refresh := func() {
		f.RoutesChanged()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
	}
	refresh()
	if batch := selfBatch(t, o); len(batch) != 1 || batch[0].Kind != sdk.EventStartOfReplay {
		t.Fatal(batch)
	}
	for _, metric = range []int{11, 12} {
		refresh()
	}
	snapshot, changes := 0, 0
	for !o.worker.caughtUp() {
		for _, e := range selfBatch(t, o) {
			switch e.Kind {
			case sdk.EventEndOfReplay:
				if published || snapshot != len(keys) {
					t.Fatalf("end after %d values, published=%t", snapshot, published)
				}
				o.completed("route")
			case sdk.EventObservation:
				route, err := hostview.DecodeRoute(e.Observation.Value)
				if err != nil || !published && route.Metric != 10 || published && route.Metric != 12 {
					t.Fatalf("published=%t, route=%v, err=%v", published, route, err)
				}
				if published {
					changes++
				} else {
					snapshot++
				}
			default:
				t.Fatalf("replay restarted with %v", e.Kind)
			}
		}
	}
	if !published || changes != len(keys) {
		t.Fatalf("published=%t, changes=%d", published, changes)
	}
}
