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
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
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
	f.ReadPeers = func(context.Context, map[string]*bgp.PeerStatus) error { return nil }
	for _, bad := range [][]string{{"link:eth*"}, {"link:eth[0-9]"}, {"peer"}, {"route:blue"}, {"route:blue:2001:db8::1/64"}, {"peer:192.0.2.1", "peer:192.0.2.2"}, {"link:svc", "peer:192.0.2.1"}} {
		if _, err := f.filters(bad, 1); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := f.filters([]string{"link:eth[0-9]", "link:veth0"}, 10); err == nil || !strings.Contains(err.Error(), "max_observed_keys") {
		t.Fatal(err)
	}
	if _, err := f.filters([]string{"link:eth[0-9]", "peer:192.0.2.1", "route:blue:2001:db8::/64"}, 12); err != nil {
		t.Fatal(err)
	}

	if DefaultQuotas().MaxObservedKeys != 1024 {
		t.Fatal("wrong observed key quota")
	}
	calls := 0
	keys := make([]string, 1024)
	for i := range keys {
		keys[i] = fmt.Sprintf("peer:2001:db8::%x", i+1)
	}
	f.ReadPeers = func(context.Context, map[string]*bgp.PeerStatus) error { calls++; return nil }
	o := watchHost(t, f, keys...)
	f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
	if !o.external[0].active || calls != 1 {
		t.Fatalf("%d reads for a single peer batch", calls)
	}
}

func TestAnycastObservationParity(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			feed := NewHostFeed(nil)
			var calls atomic.Int32
			var current atomic.Pointer[netlink.LinkAttrs]
			var routeUp atomic.Bool
			var restart atomic.Bool
			started, release, restarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
			link := netlink.LinkAttrs{Name: "svc0", Index: 5, OperState: netlink.OperUp, RawFlags: unix.IFF_UP}
			current.Store(&link)
			feed.link = func(string) (netlink.Link, error) {
				if restart.Swap(false) {
					close(restarted)
				}
				switch calls.Add(1) {
				case 2:
					close(started)
					select {
					case <-release:
					case <-t.Context().Done():
					}
				}
				if l := current.Load(); l != nil {
					return &netlink.Dummy{LinkAttrs: *l}, nil
				}
				return nil, unix.ENODEV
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
				waitFor(t, "anycast route count", func() bool { return m.advertise.LiveCount(m.plugins[reg.Name].ops.owner) == n })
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
			current.Store(&down)
			feed.Link(down, false)
			close(release)
			check(0)
			current.Store(&link)
			feed.Link(link, false)
			check(1)
			other := link
			other.Name = "different"
			current.Store(nil)
			feed.Link(other, false)
			check(0)
			current.Store(&link)
			feed.Resync()
			check(1)
			current.Store(&down)
			feed.Link(down, false)
			check(0)
			current.Store(&link)
			restart.Store(true)
			if !p.worker.submitBarrier(func() { m.instanceFailed(p, errors.New("failed callback")) }) {
				t.Fatal("stopped before restart")
			}
			select {
			case <-restarted:
			case <-time.After(30 * time.Second):
				t.Fatal("no replay after restart")
			}
			check(1)
			if feed.kernel.Load() != 1 {
				t.Fatalf("watchers after restart: %d", feed.kernel.Load())
			}
			route := netlink.Route{Dst: &net.IPNet{IP: net.IPv4(192, 0, 2, 1), Mask: net.CIDRMask(32, 32)}, Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST, Family: unix.AF_INET}
			feed.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error { return nil }
			feed.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
				if routeUp.Load() {
					return []netlink.Route{route}, nil
				}
				return nil, unix.ENETUNREACH
			}
			reg.Scope.Observe = []string{"route:global:192.0.2.1/32"}
			if err = m.Register(t.Context(), reg); err != nil {
				t.Fatal(err)
			}
			check(0)
			routeUp.Store(true)
			feed.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_NEWROUTE})
			check(1)
			routeUp.Store(false)
			feed.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_DELROUTE})
			check(0)
			routeUp.Store(true)
			feed.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_NEWROUTE})
			check(1)
			adv.failWithdraw = anycastPrefix
			if err := m.Unregister(t.Context(), reg.Name); err == nil {
				t.Fatal("expected failed withdrawal")
			}
			prefix := netip.MustParsePrefix(anycastPrefix)
			if err := m.WithLocator(prefix, func() error { return nil }); !errors.Is(err, ErrGrantHeld) {
				t.Fatalf("prefix not held after failed unregister: %v", err)
			}
			adv.failWithdraw = ""
			if err := m.Unregister(t.Context(), reg.Name); err != nil {
				t.Fatal(err)
			}
			if err := m.WithLocator(prefix, func() error { return nil }); err != nil {
				t.Fatal(err)
			}
			if feed.kernel.Load() != 0 {
				t.Fatal("watch survived teardown")
			}
		})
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
	if e := selfBatch(t, o)[0]; e.Observation.Topic != "link" || e.Kind != sdk.EventObservation {
		t.Fatal(e)
	}
	if e := selfBatch(t, o)[0]; e.Observation.Topic != "self" || e.Kind != sdk.EventObservation {
		t.Fatal(e)
	}
	if o.worker.owesReplay() {
		t.Fatal("BGP loss while draining link changes")
	}
}

func TestLivePrefixStillHeld(t *testing.T) {
	ops, set, b := advertiseOps(t, NewLeases())
	ops.guard = NewGuard(Scope{AdvertisePrefixes: []string{anycastPrefix}}, testLocators(), b)
	if err := declareAdvertise(t, ops, &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: anycastPrefix, NextHop: "2001:db8::1"}); err != nil {
		t.Fatal(err)
	}
	set.adv.(*fakeAdvertiser).failWithdraw = anycastPrefix
	if set.WithdrawOwner(t.Context(), ownerA) == nil {
		t.Fatal("expected failed withdrawal")
	}
	m := Manager{advertise: set, localSIDs: &LocalSIDSet{}}
	larger := netip.MustParsePrefix("2001:db8:10::/64")
	if err := m.checkGrantsExclusive("other", Scope{AdvertisePrefixes: []string{larger.String()}}); !errors.Is(err, ErrGrantHeld) {
		t.Errorf("allowed overlapping prefix: %v", err)
	}
	if err := m.WithLocator(larger, func() error { return nil }); !errors.Is(err, ErrGrantHeld) {
		t.Errorf("allowed overlapping locator: %v", err)
	}
	set.adv.(*fakeAdvertiser).failWithdraw = ""
	if err := set.WithdrawOwner(t.Context(), ownerA); err != nil {
		t.Fatal(err)
	}
	if err := m.WithLocator(larger, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// The kernel builds the first page of a route dump before the first
// receive. A fresh, unprimed socket can miss even the following route.
func TestObservedLargeFirstRoute(t *testing.T) {
	hostNetns(t)
	l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "obs0"}}
	if err := netlink.LinkAdd(l); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	addr, err := netlink.ParseAddr("10.50.0.1/16")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(l, addr); err != nil {
		t.Fatal(err)
	}
	_, dst, _ := net.ParseCIDR("1.0.0.0/8")
	big := netlink.Route{Table: 100, Dst: dst, Protocol: unix.RTPROT_STATIC}
	for i := range 600 {
		big.MultiPath = append(big.MultiPath, &netlink.NexthopInfo{LinkIndex: l.Index, Gw: net.IPv4(10, 50, byte(i/200+1), byte(i%200+2))})
	}
	if err := netlink.RouteAdd(&big); err != nil {
		t.Fatal(err)
	}
	_, small, _ := net.ParseCIDR("200.0.0.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Table: 100, Dst: small, LinkIndex: l.Index, Protocol: unix.RTPROT_STATIC}); err != nil {
		t.Fatal(err)
	}
	count := 0
	if err := netlinkwatch.WalkTableRoutes(unix.AF_INET, 100, nil, func(*netlink.Route) { count++ }); err != nil || count != 2 {
		t.Fatalf("got %d routes, %v", count, err)
	}
	f := NewHostFeed(nil)
	const key = "global:200.0.0.0/24"
	o := watchHost(t, f, "route:"+key)
	watcher, stop, err := netlinkwatch.StartLocalPrefixWatcher(t.Context(), zap.NewNop(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// Some kernels send DELROUTE for a deleted preferred source.
	// Suppress it here so only a route lookup can remove the route.
	watcher.SetObserver(&netlinkwatch.KernelObserver{
		Link: f.Link, RoutesChanged: f.RoutesChanged,
		Resync: func() { t.Error("unexpected resync") },
		Route: func(u netlink.RouteUpdate) {
			if u.Type != unix.RTM_DELROUTE {
				f.Route(u)
			}
		},
	})
	wait := func(want bool) {
		t.Helper()
		waitFor(t, "route presence", func() bool {
			f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
			return o.external[0].active && (o.external[0].current[key] != nil) == want
		})
	}
	wait(false)
	gw := &netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: small, Gw: net.IPv4(10, 50, 0, 2), LinkIndex: l.Index, Protocol: unix.RTPROT_STATIC}
	if err := netlink.RouteAdd(gw); err != nil {
		t.Fatal(err)
	}
	wait(true)
	other := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "obs1"}}
	if err := netlink.LinkAdd(other); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(other); err != nil {
		t.Fatal(err)
	}
	preferred, err := netlink.ParseAddr("10.77.0.1/24")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrAdd(other, preferred); err != nil {
		t.Fatal(err)
	}
	gw.Src = preferred.IP
	if err := netlink.RouteReplace(gw); err != nil {
		t.Fatal(err)
	}
	if err := netlink.AddrDel(other, preferred); err != nil {
		t.Fatal(err)
	}
	wait(false)
	gw.Src = nil
	if err := netlink.RouteAdd(gw); err != nil {
		t.Fatal(err)
	}
	wait(true)
	if err := netlink.AddrDel(l, addr); err != nil {
		t.Fatal(err)
	}
	wait(false)
}

func TestHostFeedPeerBuffer(t *testing.T) {
	f := NewHostFeed(nil)
	const addr = "192.0.2.14"
	peer := &bgp.PeerStatus{SessionState: "idle"}
	for i := range 20 {
		peer.Families = append(peer.Families, bgp.Family(fmt.Sprintf("site_west_coast_vpn_service_with_opaque_address_family_%02d", i)))
	}
	f.ReadPeers = func(_ context.Context, peers map[string]*bgp.PeerStatus) error {
		peers[addr] = peer
		return nil
	}
	o := watchHost(t, f, "peer:"+addr)
	o.limit, o.worker.logger = 1024, zap.NewNop()
	for _, state := range []string{"idle", "established"} {
		peer.SessionState = state
		f.Peer(addr)
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		var got []string
		for !o.worker.caughtUp() {
			for _, e := range selfBatch(t, o) {
				if e.Kind == sdk.EventObservation {
					p, err := hostview.DecodePeer(e.Observation.Value)
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, p.State)
				}
			}
		}
		if !slices.Equal(got, []string{state}) {
			t.Fatalf("want %s, got %v", state, got)
		}
	}
}

func TestHostFeedPeerReadLimit(t *testing.T) {
	f := NewHostFeed(nil)
	var reads []int
	f.ReadPeers = func(_ context.Context, peers map[string]*bgp.PeerStatus) error {
		reads = append(reads, len(peers))
		return nil
	}
	keys := make([]string, 9)
	for i := range keys {
		keys[i] = fmt.Sprintf("peer:192.0.2.%d", i+1)
	}
	watchHost(t, f, keys...)
	now := time.Now()
	pass := func(n int, when time.Time) {
		for _, key := range keys[:n] {
			f.Peer(strings.TrimPrefix(key, "peer:"))
		}
		f.refresh(t.Context(), when, map[uint32]time.Time{})
	}
	pass(9, now)
	pass(8, now.Add(100*time.Millisecond))
	pass(9, now.Add(200*time.Millisecond))
	if !slices.Equal(reads, []int{9, 8}) || len(f.dirty) != 9 {
		t.Fatalf("reads %v, dirty %d", reads, len(f.dirty))
	}
	pass(0, now.Add(2*time.Second))
	if !slices.Equal(reads, []int{9, 8, 9}) || len(f.dirty) != 0 {
		t.Fatalf("reads %v, dirty %d", reads, len(f.dirty))
	}
}

func TestHostFeedParkedRoutes(t *testing.T) {
	f := NewHostFeed(nil)
	lookups, dumps := 0, 0
	f.lookup = func(net.IP, *netlink.RouteGetOptions) ([]netlink.Route, error) {
		lookups++
		return nil, unix.ENETUNREACH
	}
	f.dump = func(int, uint32, map[uint8]bool, func(*netlink.Route)) error { dumps++; return nil }
	watchHost(t, f, "route:global:192.0.2.1/32", "route:global:192.0.2.2/32")
	next := map[uint32]time.Time{}
	now := time.Now()
	f.refresh(t.Context(), now, next)
	f.Link(netlink.LinkAttrs{Name: "other"}, false)
	for i := 1; i < 10; i++ {
		f.refresh(t.Context(), now.Add(time.Duration(i)*100*time.Millisecond), next)
	}
	if lookups != 4 || dumps != 1 {
		t.Fatalf("during cooldown: %d lookups, %d dumps", lookups, dumps)
	}
	_, dst, _ := net.ParseCIDR("192.0.2.1/32")
	f.Route(netlink.RouteUpdate{Route: netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst}})
	f.refresh(t.Context(), next[unix.RT_TABLE_MAIN].Add(-time.Millisecond), next)
	if lookups != 5 {
		t.Fatalf("hint should wake only one key: %d", lookups)
	}
	f.refresh(t.Context(), next[unix.RT_TABLE_MAIN], next)
	if dumps != 2 || len(f.dirty) != 0 {
		t.Fatalf("at deadline: %d dumps, %d dirty", dumps, len(f.dirty))
	}
}
