package cplane

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
	hostview "github.com/takehaya/vinbero/sdk/go/cplane/observe"
)

func hostNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs a private network namespace")
	}
	runtime.LockOSThread()
	old, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		_ = old.Close()
		runtime.UnlockOSThread()
		t.Skip(err)
	}
	t.Cleanup(func() {
		if err := netns.Set(old); err != nil {
			t.Error(err)
		}
		_ = old.Close()
		_ = ns.Close()
		runtime.UnlockOSThread()
	})
}

func hostIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %s %v", args, out, err)
	}
}

func routeGateway(t *testing.T, o *observations, key string) string {
	t.Helper()
	raw := o.external[0].current[key]
	if raw == nil {
		return "absent"
	}
	value, err := hostview.DecodeRoute(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value.Nexthop
}

func TestHostFeedKernel(t *testing.T) {
	hostNetns(t)
	ip := func(args ...string) { t.Helper(); hostIP(t, args...) }
	ip("link", "add", "obs0", "type", "dummy")
	ip("link", "set", "obs0", "up")
	ip("addr", "add", "10.55.0.1/24", "dev", "obs0")
	f := NewHostFeed(nil)
	watcher, stop, err := netlinkwatch.StartLocalPrefixWatcher(t.Context(), zap.NewNop(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	f.WatchKernel = watcher.SetObserver
	const a, b, c = "192.0.2.0/24", "192.0.3.0/24", "192.0.4.0/24"
	o := watchHost(t, f, "route:global:"+a, "route:global:"+b, "route:global:"+c)
	next := map[uint32]time.Time{}
	f.refresh(t.Context(), time.Now(), next)
	check := func(key string) {
		t.Helper()
		want := "absent"
		if err := netlinkwatch.WalkTableRoutes(unix.AF_INET, unix.RT_TABLE_MAIN, nil, func(r *netlink.Route) {
			if r.Dst.String() == key && r.Type == unix.RTN_UNICAST {
				t.Logf("kernel %s via %s, metric %d", key, r.Gw, r.Priority)
				if want == "absent" {
					want = r.Gw.String()
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		waitFor(t, key+" via "+want, func() bool {
			f.refresh(t.Context(), time.Now().Add(2*time.Second), next)
			if routeGateway(t, o, "global:"+key) != want {
				return false
			}
			t.Logf("observed %s via %s", key, want)
			return true
		})
	}
	ip("-6", "route", "add", "2001:db8:1234::/64", "table", "734", "dev", "obs0")
	count := 0
	if err := netlinkwatch.WalkTableRoutes(unix.AF_UNSPEC, 734, nil, func(*netlink.Route) { count++ }); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	ip("route", "add", "blackhole", a)
	ip("route", "append", a, "via", "10.55.0.2")
	check(a)
	ip("route", "replace", a, "via", "10.55.0.3")
	check(a)
	ip("route", "del", a, "via", "10.55.0.3")
	check(a)
	ip("nexthop", "add", "id", "734", "via", "10.55.0.4", "dev", "obs0")
	ip("route", "add", b, "nhid", "734")
	check(b)
	ip("nexthop", "replace", "id", "734", "via", "10.55.0.5", "dev", "obs0")
	check(b)
	ip("route", "del", b)
	check(b)
	ip("route", "add", b, "nhid", "734")
	check(b)
	ip("nexthop", "del", "id", "734")
	check(b)
	ip("route", "add", "blackhole", c)
	check(c)
	ip("route", "replace", c, "via", "10.55.0.6")
	check(c)
}

func TestHostFeedFallback(t *testing.T) {
	hostNetns(t)
	ip := func(args ...string) { t.Helper(); hostIP(t, args...) }
	ip("link", "add", "obs0", "type", "dummy")
	ip("link", "set", "obs0", "up")
	ip("addr", "add", "10.55.0.1/24", "dev", "obs0")
	const a, b = "192.0.2.0/24", "192.0.3.0/24"
	ip("route", "add", a, "via", "10.55.0.2")
	ip("route", "add", "192.0.2.0/25", "via", "10.55.0.3")
	ip("route", "add", "blackhole", b)
	f := NewHostFeed(nil)
	o := watchHost(t, f, "route:global:"+a, "route:global:"+b)
	dumps := 0
	f.dump = func(family int, table uint32, lengths map[uint8]bool, visit func(*netlink.Route)) error {
		dumps++
		if family != unix.AF_INET || table != unix.RT_TABLE_MAIN {
			t.Fatalf("dump of %d %d", family, table)
		}
		return netlinkwatch.WalkTableRoutes(family, table, lengths, visit)
	}
	next := map[uint32]time.Time{}
	now := time.Now()
	f.refresh(t.Context(), now, next)
	if !o.external[0].active || routeGateway(t, o, "global:"+a) != "10.55.0.2" || routeGateway(t, o, "global:"+b) != "absent" || dumps != 1 {
		t.Fatalf("first read %v dumps=%d", o.external[0].current, dumps)
	}
	ip("route", "replace", b, "via", "10.55.0.4")
	f.Resync()
	f.refresh(t.Context(), now.Add(100*time.Millisecond), next)
	if routeGateway(t, o, "global:"+b) != "10.55.0.4" || dumps != 1 || len(f.dirty) != 1 {
		t.Fatal("did not defer just the ambiguous key", dumps, len(f.dirty))
	}
	f.refresh(t.Context(), now.Add(2*time.Second), next)
	if dumps != 2 || len(f.dirty) != 0 {
		t.Fatal("did not retry ambiguous lookup", dumps, len(f.dirty))
	}

	// A throw route can terminate the lookup before it reaches a covering unicast.
	ip("route", "replace", "throw", "192.0.2.0/25")
	rs, err := netlink.RouteGetWithOptions(net.ParseIP("192.0.2.0"), &netlink.RouteGetOptions{FIBMatch: true})
	t.Logf("FIB match with more-specific throw: %v, %v", rs, err)
	f.Resync()
	f.refresh(t.Context(), time.Now().Add(4*time.Second), next)
	if got := routeGateway(t, o, "global:"+a); got != "10.55.0.2" {
		t.Errorf("throw hid the unicast route: %s", got)
	}
}

func TestHostFeedVRF(t *testing.T) {
	hostNetns(t)
	m := vrf.NewManager()
	f := NewHostFeed(m)
	m.SetNamedTableObserver(func(name string, _, _ uint32, _ bool) { f.TableChanged(name) })
	const key = "blue:192.0.2.0/24"
	o := watchHost(t, f, "route:"+key)
	ip := func(args ...string) { t.Helper(); hostIP(t, args...) }
	ip("link", "add", "svc0", "type", "dummy")
	create := func(table uint32, gw string) {
		ip("link", "add", "blue", "type", "vrf", "table", fmt.Sprint(table))
		ip("link", "set", "blue", "up")
		ip("link", "set", "svc0", "master", "blue")
		ip("link", "set", "svc0", "up")
		ip("addr", "replace", "10.55.0.1/24", "dev", "svc0")
		ip("route", "add", "table", fmt.Sprint(table), "192.0.2.0/24", "via", gw, "dev", "svc0")
		l, err := netlink.LinkByName("blue")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.SetDevice("blue", vrf.Device{TableID: table, Ifindex: uint32(l.Attrs().Index)}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		if got := routeGateway(t, o, key); got != want {
			t.Fatalf("VRF route %s, want %s", got, want)
		}
	}
	create(100, "10.55.0.2")
	check("10.55.0.2")
	m.Delete("blue")
	ip("link", "del", "blue")
	check("absent")
	create(200, "10.55.0.3")
	check("10.55.0.3")
	if len(f.routes) != 1 {
		t.Fatal("stale table index")
	}
	ip("link", "add", "mgmt0", "type", "dummy")
	ip("link", "set", "mgmt0", "up")
	ip("route", "add", "default", "dev", "mgmt0")
	ip("route", "add", "table", "200", "throw", "192.0.2.0/25")
	l, err := netlink.LinkByName("blue")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := netlink.RouteGetWithOptions(net.ParseIP("192.0.2.0"), &netlink.RouteGetOptions{OifIndex: l.Attrs().Index, FIBMatch: true})
	t.Logf("VRF with throw: %v, %v", rs, err)
	f.Resync()
	check("10.55.0.3")
}

func TestHostFeedSharedDefault(t *testing.T) {
	hostNetns(t)
	hostIP(t, "link", "add", "obs0", "type", "dummy")
	hostIP(t, "link", "set", "obs0", "up")
	var input bytes.Buffer
	for i := range 100000 {
		fmt.Fprintf(&input, "route add 10.%d.%d.%d/32 dev obs0\n", i>>16, (i>>8)&255, i&255)
	}
	cmd := exec.Command("ip", "-batch", "-")
	cmd.Stdin = &input
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("populate: %s %v", b, err)
	}
	hostIP(t, "route", "add", "default", "dev", "obs0")
	const key = "global:0.0.0.0/0"
	f := NewHostFeed(nil)
	requests, dumps := 0, 0
	f.lookup = func(ip net.IP, opt *netlink.RouteGetOptions) ([]netlink.Route, error) {
		requests++
		if !ip.Equal(net.IPv4(240, 0, 0, 1)) || !opt.FIBMatch {
			t.Fatal(ip, opt)
		}
		return netlink.RouteGetWithOptions(ip, opt)
	}
	f.dump = func(family int, table uint32, lengths map[uint8]bool, visit func(*netlink.Route)) error {
		dumps++
		return netlinkwatch.WalkTableRoutes(family, table, lengths, visit)
	}
	a, b := watchHost(t, f, "route:"+key), watchHost(t, f, "route:"+key)
	next := map[uint32]time.Time{}
	now := time.Now()
	read := func(want bool) {
		// Separate measured flaps by more than the dump cooldown.
		now = now.Add(2 * time.Second)
		f.refresh(t.Context(), now, next)
		for _, o := range []*observations{a, b} {
			if !o.external[0].active || (o.external[0].current[key] != nil) != want {
				t.Fatalf("want present=%t, requests=%d, dumps=%d", want, requests, dumps)
			}
			for !o.worker.caughtUp() {
				selfBatch(t, o)
			}
		}
	}
	read(true)
	if requests != 1 || dumps != 0 {
		t.Fatal(requests, dumps)
	}
	l, err := netlink.LinkByName("obs0")
	if err != nil {
		t.Fatal(err)
	}
	_, dst, _ := net.ParseCIDR("0.0.0.0/0")
	route := netlink.Route{Table: unix.RT_TABLE_MAIN, LinkIndex: l.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}
	flap := func(sampleDeletion bool) {
		if err := netlink.RouteDel(&route); err != nil {
			t.Fatal(err)
		}
		f.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_DELROUTE})
		if sampleDeletion {
			read(false)
		}
		if err := netlink.RouteAdd(&route); err != nil {
			t.Fatal(err)
		}
		f.Route(netlink.RouteUpdate{Route: route, Type: unix.RTM_NEWROUTE})
		read(true)
	}
	for _, split := range []bool{false, true} {
		requests, dumps = 0, 0
		allocs := testing.AllocsPerRun(1, func() { flap(split) }) // one warmup and one measured flap
		wantReads, wantDumps := 1, 0
		if split {
			wantReads, wantDumps = 2, 1
		}
		if requests != 2*wantReads || dumps != 2*wantDumps {
			t.Fatal(split, requests, dumps)
		}
		t.Logf("100000 routes, two observers, sampled deletion=%t: %d lookups/flap, %d dumps/flap, %.0f allocations/flap including writes and deliveries", split, requests/2, dumps/2, allocs)
	}
}

// A throw covering the probe looks like a missing default in a FIB lookup.
func TestHostFeedDefaultThrow(t *testing.T) {
	hostNetns(t)
	hostIP(t, "link", "add", "obs0", "type", "dummy")
	hostIP(t, "link", "set", "obs0", "up")
	hostIP(t, "route", "add", "default", "dev", "obs0")
	hostIP(t, "route", "add", "throw", "240.0.0.0/8")
	const key = "global:0.0.0.0/0"
	f := NewHostFeed(nil)
	o := watchHost(t, f, "route:"+key)
	read := func(want bool) {
		t.Helper()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		if (o.external[0].current[key] != nil) != want {
			t.Errorf("want default present=%t", want)
		}
	}
	read(true)
	hostIP(t, "route", "del", "throw", "240.0.0.0/8")
	f.Resync()
	read(true)
	hostIP(t, "route", "add", "throw", "240.0.0.0/8")
	_, cover, _ := net.ParseCIDR("240.0.0.0/8")
	f.Route(netlink.RouteUpdate{Route: netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: cover, Type: unix.RTN_THROW}})
	f.Route(netlink.RouteUpdate{Route: netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}}})
	read(true)
	hostIP(t, "route", "del", "default")
	f.Resync()
	read(false)
}

func TestHostFeedHostThrow(t *testing.T) {
	hostNetns(t)
	hostIP(t, "link", "add", "obs0", "type", "dummy")
	hostIP(t, "link", "set", "obs0", "up")
	hostIP(t, "addr", "add", "10.55.0.1/24", "dev", "obs0")
	const prefix = "192.0.2.1/32"
	hostIP(t, "route", "add", "throw", prefix, "metric", "10")
	hostIP(t, "route", "add", prefix, "via", "10.55.0.2", "metric", "20")
	f := NewHostFeed(nil)
	o := watchHost(t, f, "route:global:"+prefix)
	f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
	if got := routeGateway(t, o, "global:"+prefix); got != "10.55.0.2" {
		t.Errorf("throw hid same-prefix unicast: %s", got)
	}
}

func TestHostFeedDefaultAliases(t *testing.T) {
	hostNetns(t)
	hostIP(t, "link", "add", "obs0", "type", "dummy")
	hostIP(t, "link", "set", "obs0", "up")
	hostIP(t, "addr", "add", "10.55.0.1/24", "dev", "obs0")
	hostIP(t, "route", "add", "default", "via", "10.55.0.2", "metric", "10")
	hostIP(t, "route", "add", "throw", "default", "metric", "20")
	hostIP(t, "route", "add", "default", "via", "10.55.0.3", "metric", "30")
	const key = "global:0.0.0.0/0"
	f := NewHostFeed(nil)
	o := watchHost(t, f, "route:"+key)
	next := map[uint32]time.Time{}
	f.refresh(t.Context(), time.Now(), next)
	if got := routeGateway(t, o, key); got != "10.55.0.2" {
		t.Fatal(got)
	}
	hostIP(t, "route", "del", "default", "via", "10.55.0.2", "metric", "10")
	_, dst, _ := net.ParseCIDR("0.0.0.0/0")
	f.Route(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: dst, Priority: 10}})
	f.refresh(t.Context(), time.Now(), next)
	if got := routeGateway(t, o, key); got != "10.55.0.3" {
		t.Errorf("hidden surviving default: %s", got)
	}
}

func TestHostFeedRouteSelectors(t *testing.T) {
	hostNetns(t)
	hostIP(t, "link", "add", "obs0", "type", "dummy")
	hostIP(t, "link", "set", "obs0", "up")
	hostIP(t, "addr", "add", "10.55.0.1/24", "dev", "obs0")
	hostIP(t, "route", "add", "192.0.2.0/24", "tos", "0x10", "via", "10.55.0.2")
	hostIP(t, "-6", "route", "add", "2001:db8:13::/64", "from", "2001:db8:12::/64", "dev", "obs0")
	const v4 = "global:192.0.2.0/24"
	const v6 = "global:2001:db8:13::/64"
	f := NewHostFeed(nil)
	o := watchHost(t, f, "route:"+v4, "route:"+v6)
	read := func() {
		f.Resync()
		f.refresh(t.Context(), time.Now(), map[uint32]time.Time{})
		if !o.external[0].active {
			t.Fatal("incomplete read")
		}
	}
	read()
	for _, k := range []string{v4, v6} {
		if o.external[0].current[k] != nil {
			t.Errorf("selector-only route %s present", k)
		}
	}
	hostIP(t, "route", "add", "192.0.2.0/24", "via", "10.55.0.3", "metric", "20")
	hostIP(t, "route", "add", "192.0.2.0/25", "via", "10.55.0.4")
	read()
	if got := routeGateway(t, o, v4); got != "10.55.0.3" {
		t.Errorf("generic route hidden by TOS: %s", got)
	}
}
