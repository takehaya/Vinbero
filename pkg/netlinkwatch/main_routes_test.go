package netlinkwatch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// Only a removed BGP route and an added route without a gateway, of the IPv4
// and IPv6 main table, are changes.
func TestMainRouteChange(t *testing.T) {
	p := netip.MustParsePrefix("2001:db8:9::/64")
	gw := net.ParseIP("fd00:1::2")
	p4 := netip.MustParsePrefix("10.9.0.0/24")
	gw4 := net.ParseIP("192.0.2.2")
	route := func(typ uint16, proto int, edit func(*netlink.Route)) netlink.RouteUpdate {
		r := newRoute(unix.RT_TABLE_MAIN, proto, mustIPNet(t, p.String()))
		r.Family, r.Type = unix.AF_INET6, unix.RTN_UNICAST
		if edit != nil {
			edit(&r)
		}
		return netlink.RouteUpdate{Type: typ, Route: r}
	}
	route4 := func(typ uint16, proto int, edit func(*netlink.Route)) netlink.RouteUpdate {
		r := newRoute(unix.RT_TABLE_MAIN, proto, mustIPNet(t, p4.String()))
		r.Family, r.Type = unix.AF_INET, unix.RTN_UNICAST
		if edit != nil {
			edit(&r)
		}
		return netlink.RouteUpdate{Type: typ, Route: r}
	}
	const gone, connected = "gone", "connected"
	for name, tc := range map[string]struct {
		u      netlink.RouteUpdate
		want   string
		prefix netip.Prefix
	}{
		"BGP route removed":              {route(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Gw = gw; r.Priority = fib.RouteMetric }), gone, p},
		"other daemon BGP route removed": {route(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Gw = gw; r.Priority = 20 }), "", p},
		"default-metric BGP removed":     {route(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Gw = gw }), "", p},
		"other route removed":            {route(unix.RTM_DELROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.Priority = fib.RouteMetric }), "", p},
		"connected route added":          {route(unix.RTM_NEWROUTE, unix.RTPROT_KERNEL, nil), connected, p},
		"of any protocol":                {route(unix.RTM_NEWROUTE, 99, nil), connected, p},
		"added over a gateway":           {route(unix.RTM_NEWROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.Gw = gw }), "", p},
		"multipath over gateways":        {route(unix.RTM_NEWROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.MultiPath = []*netlink.NexthopInfo{{Gw: gw}, {Gw: gw}} }), "", p},
		"one next hop on link":           {route(unix.RTM_NEWROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.MultiPath = []*netlink.NexthopInfo{{Gw: gw}, {}} }), connected, p},
		"blackhole added":                {route(unix.RTM_NEWROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.Type = unix.RTN_BLACKHOLE }), "", p},
		"another table":                  {route(unix.RTM_NEWROUTE, unix.RTPROT_KERNEL, func(r *netlink.Route) { r.Table = 100 }), "", p},
		"IPv4 BGP route removed":         {route4(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Gw = gw4; r.Priority = fib.RouteMetric }), gone, p4},
		"IPv4 RTA_VIA BGP route removed": {route4(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) {
			r.Via = &netlink.Via{AddrFamily: unix.AF_INET6, Addr: gw}
			r.Priority = fib.RouteMetric
		}), gone, p4},
		"IPv4 other metric BGP removed":   {route4(unix.RTM_DELROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Gw = gw4; r.Priority = 20 }), "", p4},
		"IPv4 connected route added":      {route4(unix.RTM_NEWROUTE, unix.RTPROT_KERNEL, nil), connected, p4},
		"IPv4 added over gateway":         {route4(unix.RTM_NEWROUTE, unix.RTPROT_STATIC, func(r *netlink.Route) { r.Gw = gw4 }), "", p4},
		"IPv4 added over RTA_VIA gateway": {route4(unix.RTM_NEWROUTE, unix.RTPROT_BGP, func(r *netlink.Route) { r.Via = &netlink.Via{AddrFamily: unix.AF_INET6, Addr: gw} }), "", p4},
		"other address family":            {route(unix.RTM_NEWROUTE, unix.RTPROT_KERNEL, func(r *netlink.Route) { r.Family = unix.AF_MPLS }), "", p},
	} {
		var want MainRouteChanges
		switch tc.want {
		case gone:
			want.Gone = []netip.Prefix{tc.prefix}
		case connected:
			want.Connected = []netip.Prefix{tc.prefix}
		}
		if got := mainRouteChange(tc.u); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: change = %+v, want %+v", name, got, want)
		}
	}
	ll := route(unix.RTM_NEWROUTE, unix.RTPROT_KERNEL, func(r *netlink.Route) { r.Dst, r.LinkIndex = mustIPNet(t, "fe80::/64"), 4 })
	want := MainRouteChanges{Connected: []netip.Prefix{netip.MustParsePrefix("fe80::/64")}, LinkLocal: []int{4}}
	if got := mainRouteChange(ll); !reflect.DeepEqual(got, want) {
		t.Errorf("link-local network connected: change = %+v, want %+v", got, want)
	}
}

func byAddr(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) }

// What changes while handle runs is merged for its next call, and a call that
// fails is made up for after a wait.
func TestWatchMainRoutesHandles(t *testing.T) {
	inTestNetns(t)
	defer func(d time.Duration) { netlinksub.MinDelay = d }(netlinksub.MinDelay)
	netlinksub.MinDelay = 300 * time.Millisecond

	calls, release := make(chan MainRouteChanges), make(chan error)
	stop, err := WatchMainRoutes(t.Context(), zap.NewNop(), nil, func(c MainRouteChanges) error {
		calls <- c
		return <-release
	})
	if err != nil {
		t.Fatal(err)
	}
	next := func() MainRouteChanges {
		t.Helper()
		select {
		case c := <-calls:
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("handle was not called")
			return MainRouteChanges{}
		}
	}
	dev := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mr0"}}
	if err := netlink.LinkAdd(dev); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		t.Fatal(err)
	}
	next() // the link-local network; handle is running from here on

	addConnected := func(prefix string) {
		t.Helper()
		r := &netlink.Route{LinkIndex: dev.Index, Dst: mustIPNet(t, prefix), Protocol: unix.RTPROT_STATIC}
		if err := netlink.RouteAdd(r); err != nil {
			t.Fatal(err)
		}
	}
	var want []netip.Prefix
	for _, s := range []string{"10.5.0.0/24", "fd00:5::/64", "fd00:6::/64", "fd00:7::/64"} {
		addConnected(s)
		want = append(want, netip.MustParsePrefix(s))
	}
	bgp4 := &netlink.Route{LinkIndex: dev.Index, Dst: mustIPNet(t, "10.8.0.0/24"), Protocol: unix.RTPROT_BGP, Priority: fib.RouteMetric}
	if err := netlink.RouteAdd(bgp4); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteDel(bgp4); err != nil {
		t.Fatal(err)
	}
	bgp := &netlink.Route{LinkIndex: dev.Index, Dst: mustIPNet(t, "fd00:8::/64"), Protocol: unix.RTPROT_BGP, Priority: fib.RouteMetric}
	if err := netlink.RouteAdd(bgp); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteDel(bgp); err != nil {
		t.Fatal(err)
	}
	otherBGP := &netlink.Route{LinkIndex: dev.Index, Dst: mustIPNet(t, "fd00:9::/64"), Protocol: unix.RTPROT_BGP, Priority: 20}
	if err := netlink.RouteAdd(otherBGP); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteDel(otherBGP); err != nil {
		t.Fatal(err)
	}
	want = append(want, netip.MustParsePrefix("10.8.0.0/24"), netip.MustParsePrefix("fd00:8::/64"), netip.MustParsePrefix("fd00:9::/64"))
	slices.SortFunc(want, byAddr)
	wantGone := []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24"), netip.MustParsePrefix("fd00:8::/64")}
	slices.SortFunc(wantGone, byAddr)
	time.Sleep(200 * time.Millisecond) // the events are read meanwhile
	release <- nil
	c := next()
	slices.SortFunc(c.Connected, byAddr)
	slices.SortFunc(c.Gone, byAddr)
	if !slices.Equal(c.Connected, want) || !slices.Equal(c.Gone, wantGone) || c.Missed {
		t.Errorf("changes during the first call = %+v, want %v connected and %v gone", c, want, wantGone)
	}

	// A change that arrives after a failed call does not bring forward the call
	// that makes up for it.
	failed := time.Now()
	release <- errors.New("listing failed")
	addConnected("fd00:a::/64")
	if c := next(); !slices.Equal(c.Connected, []netip.Prefix{netip.MustParsePrefix("fd00:a::/64")}) || c.Missed {
		t.Errorf("changes after the failed call = %+v, want only the new network", c)
	}
	release <- nil
	if c := next(); !c.Missed {
		t.Errorf("changes of the repeated call = %+v, want missed ones", c)
	}
	if d := time.Since(failed); d < netlinksub.MinDelay {
		t.Errorf("the failed call was repeated after %v, want at least %v", d, netlinksub.MinDelay)
	}
	close(release)
	stop()
}

// A subscription that ends is opened again, and reports that changes may have
// been missed.
func TestWatchMainRoutesSubscribesAgain(t *testing.T) {
	inTestNetns(t)
	defer func(d time.Duration) { netlinksub.MinDelay = d }(netlinksub.MinDelay)
	netlinksub.MinDelay = 10 * time.Millisecond
	ns, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ns.Close() }()

	w := newMainRouteWatch(ns, zap.NewNop(), nil)
	ended := make(chan netlink.RouteUpdate)
	close(ended)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.follow(ctx, ended, make(chan struct{}))
	}()
	waitWake := func() MainRouteChanges {
		t.Helper()
		select {
		case <-w.wake:
			c, _, _ := w.take()
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("no change reported")
			return MainRouteChanges{}
		}
	}
	if c := waitWake(); !c.Missed {
		t.Errorf("changes after the subscription ended = %+v, want missed ones", c)
	}
	dev := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "mr1"}}
	if err := netlink.LinkAdd(dev); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		t.Fatal(err)
	}
	if c := waitWake(); len(c.Connected) == 0 || c.Missed {
		t.Errorf("changes of the new subscription = %+v, want the link-local network connected", c)
	}
	cancel()
	<-done
}
