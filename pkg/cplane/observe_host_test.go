package cplane

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	hostview "github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

const anycastPrefix = "2001:db8:10::1/128"

func (f *fakeLocatorSource) List() (out []locator.Locator) {
	for _, l := range f.byName {
		out = append(out, l)
	}
	return out
}

func TestAdvertisePrefixGrant(t *testing.T) {
	for _, bad := range []string{"", "10.1.1.0/24", "::ffff:10.1.1.1/128", "fd00::1/64"} {
		if _, err := ParseScope(ScopeSpec{AdvertisePrefixes: []string{bad}}); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	s := Scope{AdvertisePrefixes: []string{anycastPrefix, "2001:db8:20::/64"}}
	g := NewGuard(s, testLocators(), nil)
	for _, prefix := range []string{"2001:db8:10::/64", "2001:db8:20::2/128", "2001:db8:10::2/128"} {
		if g.checkRouteGrant(&AdvertisedRoute{Family: bgp.FamilyIPv6Unicast, Prefix: prefix}, nil) == nil {
			t.Fatalf("allowed %s", prefix)
		}
	}
	if err := g.checkRouteGrant(&AdvertisedRoute{Family: bgp.FamilyIPv6Unicast, Prefix: anycastPrefix}, nil); err != nil {
		t.Fatal(err)
	}
	m := Manager{locatorInfo: testLocators()}
	if err := m.checkAdvertisementSpace([]string{"fd00:1::1/128"}); !errors.Is(err, ErrGrantHeld) {
		t.Fatalf("locator: %v", err)
	}
	if err := grantsOf("other", s).conflictsWith(Scope{AdvertisePrefixes: []string{"2001:db8::/32"}}); !errors.Is(err, ErrGrantHeld) {
		t.Fatalf("owner: %v", err)
	}
	old, set, b := advertiseOps(t, NewLeases())
	old.guard = NewGuard(s, testLocators(), b)
	if err := declareAdvertise(t, old, &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: anycastPrefix, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("missing route")
	}
	succ := successorOps(t, old, NewGuard(Scope{Locators: []string{"future"}}, testLocators(), b))
	takeOver(t, succ, old)
	if set.LiveCount(ownerA) != 0 || len(succ.advertiseDecl) != 0 {
		t.Fatal("revoked route survived a missing locator")
	}
}

func TestHostObservationLimits(t *testing.T) {
	f := NewHostFeed(nil)
	f.Peers = func(context.Context, func(bgp.PeerStatus)) error { return nil }
	for _, bad := range [][]string{{"link:eth*"}, {"link:eth[0-9]"}, {"peer"}, {"route:blue"}, {"route:blue:2001:db8::1/64"}, {"peer:192.0.2.1", "peer:192.0.2.2"}} {
		if _, err := f.filters(bad, 1); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := f.filters([]string{"link:eth[0-9]", "link:veth0"}, 10); err == nil || !strings.Contains(err.Error(), "max_observed_keys") {
		t.Fatal(err)
	}
	if _, err := f.filters([]string{"link:eth[0-9]", "peer:192.0.2.1", "route:blue:2001:db8::/64"}, 10); err != nil {
		t.Fatal(err)
	}
}

func TestAnycastObservationParity(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			feed := NewHostFeed(nil)
			var calls atomic.Int32
			started, release, restarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
			link := netlink.LinkAttrs{Name: "svc0", Index: 5, OperState: netlink.OperUp, RawFlags: unix.IFF_UP}
			feed.Links = func() ([]netlink.Link, error) {
				switch calls.Add(1) {
				case 4:
					close(restarted)
				case 2:
					close(started)
					select {
					case <-release:
					case <-t.Context().Done():
					}
				}
				return []netlink.Link{&netlink.Dummy{LinkAttrs: link}}, nil
			}
			adv := &fakeAdvertiser{}
			store := newTestStore(t)
			m, err := NewManager(ManagerConfig{HostFeed: feed, Source: newFakeSource(), AllowNative: true, Headend: newFakeHeadendOps(), Advertiser: adv, LocatorInfo: testLocators(), Store: store})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(t.Context())
			reg := Registration{Name: "health", Backend: backend, Config: []byte("2001:db8::1"), Capabilities: wasm.Capabilities{wasm.CapAdvertise: {}}, Scope: Scope{Observe: []string{"link:svc0"}, AdvertisePrefixes: []string{anycastPrefix}}}
			if backend == BackendNative {
				reg.NativeID = native.Anycast
			} else {
				reg.Module, err = os.ReadFile("../../out/cplane-anycast.wasm")
				if err != nil {
					if os.Getenv("VINBERO_CPLANE_PARITY") != "1" {
						t.Skip("make cplane-anycast")
					}
					t.Fatal(err)
				}
			}
			check := func(n int) {
				t.Helper()
				if !m.WaitIdle(reg.Name, 30*time.Second) {
					t.Fatal("anycast replay did not complete")
				}
				p := m.plugins[reg.Name]
				if got := m.advertise.LiveRoutes(p.ops.owner); len(got) != n || n > 0 && got[0].Prefix != anycastPrefix {
					t.Fatalf("want %d routes, got %v", n, got)
				}
			}
			if err = m.Register(t.Context(), reg); err != nil {
				t.Fatal(err)
			}
			check(1)
			saved, err := store.List()
			if err != nil || len(saved) != 1 || !slices.Equal(saved[0].Scope.Observe, reg.Scope.Observe) ||
				!slices.Equal(saved[0].Scope.AdvertisePrefixes, reg.Scope.AdvertisePrefixes) {
				t.Fatalf("lost grants in store: count=%d err=%v", len(saved), err)
			}
			if err := m.WithLocator(netip.MustParsePrefix("2001:db8:10::/64"), func() error { t.Fatal("added overlapping locator"); return nil }); !errors.Is(err, ErrGrantHeld) {
				t.Fatal(err)
			}
			if err = m.Register(t.Context(), reg); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(30 * time.Second):
				t.Fatal("no snapshot")
			}
			p := m.plugins[reg.Name]
			p.ops.mu.Lock()
			published := p.ops.published
			p.ops.mu.Unlock()
			if published || m.advertise.LiveCount(p.ops.owner) != 1 {
				t.Fatal("published before the link snapshot")
			}
			down := link
			down.OperState = netlink.OperDown
			feed.Link(down, false)
			close(release)
			check(0)
			feed.Link(link, false)
			check(1)
			other := link
			other.Name = "different"
			feed.Link(other, false)
			check(0)
			feed.ResyncKernel(true)
			check(1)
			feed.Link(down, false)
			check(0)
			if !p.worker.submitBarrier(func() { m.instanceFailed(p, errors.New("failed callback")) }) {
				t.Fatal("stopped before restart")
			}
			select {
			case <-restarted:
			case <-time.After(30 * time.Second):
				t.Fatal("no replay after restart")
			}
			check(1)
			if calls.Load() != 4 || feed.kernel.Load() != 1 {
				t.Fatalf("after restart: dumps %d, watchers %d", calls.Load(), feed.kernel.Load())
			}
			feed.Routes = func(_ int, _ uint32) ([]netlink.Route, error) { return nil, nil }
			reg.Scope.Observe = []string{"route:global:192.0.2.1/32"}
			if err = m.Register(t.Context(), reg); err != nil {
				t.Fatal(err)
			}
			check(0)
			route := netlink.Route{Dst: &net.IPNet{IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(32, 32)},
				Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Family: unix.AF_INET}
			feed.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_NEWROUTE})
			check(1)
			feed.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_DELROUTE})
			check(0)
			if err := m.Unregister(t.Context(), reg.Name); err != nil {
				t.Fatal(err)
			}
			if feed.KernelActive() {
				t.Fatal("watch survived teardown")
			}
		})
	}
}

func TestHostObservationDeltas(t *testing.T) {
	feed := NewHostFeed(nil)
	var dumps atomic.Int32
	_, dst, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	r := netlink.Route{Dst: dst, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Family: unix.AF_INET, Priority: 100, Protocol: unix.RTPROT_STATIC, LinkIndex: 8}
	feed.Routes = func(_ int, id uint32) ([]netlink.Route, error) { dumps.Add(1); return []netlink.Route{r}, nil }
	peer := bgp.PeerStatus{Neighbor: "2001:db8::1", SessionState: "established", Families: []bgp.Family{bgp.FamilyIPv6Unicast}}
	feed.Peers = func(_ context.Context, visit func(bgp.PeerStatus)) error { visit(peer); return nil }
	o := observeForTest(nil)
	o.active = false
	p := &plugin{worker: o.worker, reg: Registration{Scope: Scope{Observe: []string{"peer:2001:db8::1", "route:global:192.0.2.0/24"}}}, ops: &PluginOps{observations: o}}
	p.inst = observingInstance{}
	m := &Manager{feed: feed, quotas: DefaultQuotas(), plugins: map[string]*plugin{"": p}}
	m.publishAfterObservations(p, p.inst, 0)
	defer func() { o.mu.Lock(); o.stopSourcesLocked(); o.mu.Unlock() }()
	drain := func() (events []sdk.Event) {
		t.Helper()
		until := time.Now().Add(3 * time.Second)
		for !o.worker.caughtUp() {
			if time.Now().After(until) {
				t.Fatal("not idle")
			}
			if len(o.worker.observe) == 0 {
				time.Sleep(time.Millisecond)
				continue
			}
			events = append(events, selfBatch(t, o)...)
		}
		return events
	}
	first := drain()
	if len(first) != 6 {
		t.Fatalf("replay: %v", first)
	}
	for _, e := range first {
		if e.Kind != sdk.EventObservation && e.Observation.Topic != e.ReplaySource {
			t.Fatal(e)
		}
	}
	feed.Peer("2001:db8::2", func() bgp.PeerStatus { t.Fatal("ungranted peer decoded"); return bgp.PeerStatus{} })
	wrong := r
	wrong.Table = 10
	feed.Route(netlink.RouteUpdate{Route: wrong, Type: unix.RTM_DELROUTE})
	if !o.worker.caughtUp() {
		t.Fatal("filtered change woke guest")
	}
	best := r
	best.Priority = 1
	best.Gw = net.ParseIP("192.0.2.1")
	feed.Route(netlink.RouteUpdate{Route: best, Type: unix.RTM_NEWROUTE})
	peer.SessionState = "active"
	feed.Peer(peer.Neighbor, func() bgp.PeerStatus { return peer })
	got := drain()
	if len(got) != 2 {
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
	feed.Route(netlink.RouteUpdate{Route: best, Type: unix.RTM_DELROUTE})
	events := drain()
	if len(events) != 1 || events[0].Observation.Removed {
		t.Fatal("lost fallback")
	}
	feed.Link(netlink.LinkAttrs{Index: 8}, true)
	if events = drain(); len(events) != 1 || !events[0].Observation.Removed || dumps.Load() != 1 {
		t.Fatal(events, dumps.Load())
	}
	feed.ResyncKernel(true)
	if events = drain(); len(events) != 3 || events[0].ReplaySource != "route" || dumps.Load() != 2 {
		t.Fatal(events)
	}
	// While resolving a VRF's new table, an event on its old table
	// cannot bring a removed route back after the new snapshot.
	feed.Table = func(string) uint32 {
		feed.Route(netlink.RouteUpdate{Route: r, Type: unix.RTM_NEWROUTE})
		return 71
	}
	feed.Routes = func(_ int, id uint32) ([]netlink.Route, error) { return nil, nil }
	feed.ResyncKernel(false)
	if events = drain(); len(events) != 2 || events[0].ReplaySource != "route" {
		t.Fatalf("stale key after table change: %v", events)
	}
}

func TestObservationFairReplay(t *testing.T) {
	o := observeForTest(nil)
	a := &observationTopic{name: "link", current: map[string][]byte{}}
	a.reset()
	a.start = false
	o.external = []*observationTopic{a}
	for i := 0; i <= observationDepth; i++ {
		k := fmt.Sprintf("e%d", i)
		a.current[k] = []byte("x")
		a.note(k, nil, a.current[k])
	}
	o.replace(&o.kinds, issues{"advertise": v1.PluginItemStatus_REASON_APPLY})
	if e := selfBatch(t, o)[0]; e.ReplaySource != "link" {
		t.Fatal(e)
	}
	if e := selfBatch(t, o)[0]; e.Observation.Topic != "self" || e.Kind != sdk.EventObservation {
		t.Fatal(e)
	}
	if o.worker.owesReplay() {
		t.Fatal("BGP loss on topic overflow")
	}
}
