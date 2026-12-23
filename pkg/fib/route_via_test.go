package fib

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

func TestToNetlinkRoute_RTAViaAndLinkLocal(t *testing.T) {
	stubResolve := func(name string) (int, error) {
		switch name {
		case "veth0":
			return 11, nil
		case "veth1":
			return 12, nil
		default:
			return 0, errors.New("no such interface")
		}
	}

	t.Run("IPv4 over IPv6 global single hop encodes RTA_VIA", func(t *testing.T) {
		r := Route{
			Prefix:   netip.MustParsePrefix("10.10.0.0/24"),
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b::2")}},
		}
		nl, err := toNetlinkRouteWithResolver(r, stubResolve)
		if err != nil {
			t.Fatalf("toNetlinkRouteWithResolver: %v", err)
		}
		if nl.Gw != nil {
			t.Fatalf("nl.Gw = %v, want nil when using RTA_VIA", nl.Gw)
		}
		via, ok := nl.Via.(*netlink.Via)
		if !ok || via == nil {
			t.Fatalf("nl.Via = %T (%v), want *netlink.Via", nl.Via, nl.Via)
		}
		if via.AddrFamily != unix.AF_INET6 || !via.Addr.Equal(net.ParseIP("fd00:f1b::2")) {
			t.Fatalf("nl.Via = {family=%d addr=%s}, want AF_INET6 fd00:f1b::2", via.AddrFamily, via.Addr)
		}
		rt, ok := fromNetlinkRoute(nl)
		if !ok || rt.Prefix != r.Prefix || len(rt.NextHops) != 1 || rt.NextHops[0].Gw != r.NextHops[0].Gw {
			t.Fatalf("fromNetlinkRoute round-trip = (%+v, %v), want %+v", rt, ok, r)
		}
	})

	t.Run("IPv4 over zoned IPv6 link-local resolves zone to LinkIndex and strips zone", func(t *testing.T) {
		r := Route{
			Prefix:   netip.MustParsePrefix("10.20.0.0/24"),
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::1%veth0")}},
		}
		nl, err := toNetlinkRouteWithResolver(r, stubResolve)
		if err != nil {
			t.Fatalf("toNetlinkRouteWithResolver: %v", err)
		}
		if nl.Gw != nil {
			t.Fatalf("nl.Gw = %v, want nil", nl.Gw)
		}
		if nl.LinkIndex != 11 {
			t.Fatalf("nl.LinkIndex = %d, want 11", nl.LinkIndex)
		}
		via, ok := nl.Via.(*netlink.Via)
		if !ok || via == nil || via.AddrFamily != unix.AF_INET6 || !via.Addr.Equal(net.ParseIP("fe80::1")) {
			t.Fatalf("nl.Via = %+v, want AF_INET6 fe80::1", nl.Via)
		}
		rt, ok := fromNetlinkRoute(nl)
		if !ok || len(rt.NextHops) != 1 || rt.NextHops[0].Gw != netip.MustParseAddr("fe80::1") || rt.NextHops[0].Ifindex != 11 {
			t.Fatalf("fromNetlinkRoute = (%+v, %v)", rt, ok)
		}
	})

	t.Run("IPv6 over zoned link-local uses Gw and LinkIndex", func(t *testing.T) {
		r := Route{
			Prefix:   netip.MustParsePrefix("2001:db8:20::/64"),
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::2%veth1")}},
		}
		nl, err := toNetlinkRouteWithResolver(r, stubResolve)
		if err != nil {
			t.Fatalf("toNetlinkRouteWithResolver: %v", err)
		}
		if nl.Via != nil {
			t.Fatalf("nl.Via = %v, want nil for IPv6->IPv6", nl.Via)
		}
		if !nl.Gw.Equal(net.ParseIP("fe80::2")) || nl.LinkIndex != 12 {
			t.Fatalf("nl.Gw=%v nl.LinkIndex=%d, want fe80::2 / 12", nl.Gw, nl.LinkIndex)
		}
	})

	t.Run("IPv4 multipath over IPv6 link-local encodes info.Via and preserves weights", func(t *testing.T) {
		r := Route{
			Prefix: netip.MustParsePrefix("10.30.0.0/24"),
			NextHops: []NextHop{
				{Gw: netip.MustParseAddr("fe80::1%veth0"), Weight: 1},
				{Gw: netip.MustParseAddr("fe80::2"), Ifindex: 12, Weight: 3},
			},
		}
		nl, err := toNetlinkRouteWithResolver(r, stubResolve)
		if err != nil {
			t.Fatalf("toNetlinkRouteWithResolver: %v", err)
		}
		if len(nl.MultiPath) != 2 {
			t.Fatalf("MultiPath len = %d, want 2", len(nl.MultiPath))
		}
		for i, info := range nl.MultiPath {
			if info.Gw != nil {
				t.Fatalf("hop %d Gw = %v, want nil", i, info.Gw)
			}
			via, ok := info.Via.(*netlink.Via)
			if !ok || via == nil || via.AddrFamily != unix.AF_INET6 {
				t.Fatalf("hop %d Via = %+v, want AF_INET6 *netlink.Via", i, info.Via)
			}
		}
		rt, ok := fromNetlinkRoute(nl)
		if !ok || len(rt.NextHops) != 2 {
			t.Fatalf("fromNetlinkRoute = (%+v, %v)", rt, ok)
		}
		if rt.NextHops[0].Gw != netip.MustParseAddr("fe80::1") || rt.NextHops[0].Ifindex != 11 || rt.NextHops[0].Weight != 1 {
			t.Fatalf("hop 0 round-trip = %+v", rt.NextHops[0])
		}
		if rt.NextHops[1].Gw != netip.MustParseAddr("fe80::2") || rt.NextHops[1].Ifindex != 12 || rt.NextHops[1].Weight != 3 {
			t.Fatalf("hop 1 round-trip = %+v", rt.NextHops[1])
		}
	})

	t.Run("link-local without interface or zone is rejected", func(t *testing.T) {
		for _, pfx := range []string{"10.40.0.0/24", "2001:db8:40::/64"} {
			r := Route{
				Prefix:   netip.MustParsePrefix(pfx),
				NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::9")}},
			}
			if _, err := toNetlinkRouteWithResolver(r, stubResolve); err == nil {
				t.Fatalf("expected error for unzoned link-local gateway on %s", pfx)
			}
		}
	})

	t.Run("IPv4 169.254.0.0/16 link-local gateway installs without interface or zone", func(t *testing.T) {
		r := Route{
			Prefix:   netip.MustParsePrefix("10.60.0.0/24"),
			NextHops: []NextHop{{Gw: netip.MustParseAddr("169.254.10.1")}},
		}
		nl, err := toNetlinkRouteWithResolver(r, stubResolve)
		if err != nil {
			t.Fatalf("toNetlinkRouteWithResolver(169.254.10.1): %v", err)
		}
		if nl.Via != nil || !nl.Gw.Equal(net.ParseIP("169.254.10.1")) {
			t.Fatalf("nl.Gw=%v nl.Via=%v, want Gw=169.254.10.1 Via=nil", nl.Gw, nl.Via)
		}
	})

	t.Run("unknown zone interface returns error", func(t *testing.T) {
		r := Route{
			Prefix:   netip.MustParsePrefix("10.50.0.0/24"),
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::1%missing0")}},
		}
		if _, err := toNetlinkRouteWithResolver(r, stubResolve); err == nil {
			t.Fatal("expected error for missing interface zone")
		}
	})
}

func TestLiveRTAViaKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for Linux netns live kernel test")
	}
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("netns.Get: %v", err)
	}
	ns, err := netns.New()
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatalf("netns.New: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = ns.Close()
		runtime.UnlockOSThread()
	})

	setupDummy := func(name, cidr string) netlink.Link {
		t.Helper()
		d := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(d); err != nil {
			t.Fatalf("LinkAdd %s: %v", name, err)
		}
		if err := netlink.LinkSetUp(d); err != nil {
			t.Fatalf("LinkSetUp %s: %v", name, err)
		}
		addr, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatalf("ParseAddr %s: %v", cidr, err)
		}
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(d, addr); err != nil {
			t.Fatalf("AddrAdd %s %s: %v", name, cidr, err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatalf("LinkByName %s: %v", name, err)
		}
		return link
	}

	link0 := setupDummy("via0", "fd00:f1b:1::1/64")
	link1 := setupDummy("via1", "fd00:f1b:2::1/64")
	idx0 := link0.Attrs().Index
	idx1 := link1.Attrs().Index
	inj := NewKernelInjector()

	findRoute := func(t *testing.T, pfx netip.Prefix) *Route {
		t.Helper()
		routes, err := inj.List()
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		for i := range routes {
			if routes[i].Prefix == pfx {
				return &routes[i]
			}
		}
		return nil
	}

	inTestNS := func(t *testing.T) {
		t.Helper()
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			runtime.UnlockOSThread()
			t.Fatalf("netns.Set: %v", err)
		}
		t.Cleanup(func() {
			_ = netns.Set(orig)
			runtime.UnlockOSThread()
		})
	}

	t.Run("IPv4 over IPv6 link-local single hop", func(t *testing.T) {
		inTestNS(t)
		pfx := netip.MustParsePrefix("10.100.1.0/24")
		if err := inj.Add(Route{
			Prefix:   pfx,
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::200"), Ifindex: idx0}},
		}); err != nil {
			t.Fatalf("Add IPv4-via-LL: %v", err)
		}
		got := findRoute(t, pfx)
		if got == nil || len(got.NextHops) != 1 {
			t.Fatalf("List missing IPv4-via-LL route: %+v", got)
		}
		if got.NextHops[0].Gw != netip.MustParseAddr("fe80::200") || got.NextHops[0].Ifindex != idx0 {
			t.Fatalf("listed hop = %+v, want fe80::200 ifindex=%d", got.NextHops[0], idx0)
		}
		if err := inj.Delete(pfx); err != nil {
			t.Fatalf("Delete IPv4-via-LL: %v", err)
		}
		if got := findRoute(t, pfx); got != nil {
			t.Fatalf("route still present after Delete: %+v", got)
		}
	})

	t.Run("IPv4 over zoned IPv6 link-local resolves interface", func(t *testing.T) {
		inTestNS(t)
		pfx := netip.MustParsePrefix("10.100.2.0/24")
		if err := inj.Add(Route{
			Prefix:   pfx,
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fe80::201%via0")}},
		}); err != nil {
			t.Fatalf("Add zoned IPv4-via-LL: %v", err)
		}
		got := findRoute(t, pfx)
		if got == nil || len(got.NextHops) != 1 || got.NextHops[0].Gw != netip.MustParseAddr("fe80::201") || got.NextHops[0].Ifindex != idx0 {
			t.Fatalf("listed zoned route = %+v, want fe80::201 ifindex=%d", got, idx0)
		}
		if err := inj.Delete(pfx); err != nil {
			t.Fatalf("Delete zoned IPv4-via-LL: %v", err)
		}
	})

	t.Run("IPv4 over IPv6 global single hop", func(t *testing.T) {
		inTestNS(t)
		pfx := netip.MustParsePrefix("10.100.3.0/24")
		if err := inj.Add(Route{
			Prefix:   pfx,
			NextHops: []NextHop{{Gw: netip.MustParseAddr("fd00:f1b:1::2")}},
		}); err != nil {
			t.Fatalf("Add IPv4-via-global: %v", err)
		}
		got := findRoute(t, pfx)
		if got == nil || len(got.NextHops) != 1 || got.NextHops[0].Gw != netip.MustParseAddr("fd00:f1b:1::2") {
			t.Fatalf("listed IPv4-via-global = %+v, want fd00:f1b:1::2", got)
		}
		if err := inj.Delete(pfx); err != nil {
			t.Fatalf("Delete IPv4-via-global: %v", err)
		}
	})

	t.Run("IPv4 multipath over IPv6 link-local", func(t *testing.T) {
		inTestNS(t)
		pfx := netip.MustParsePrefix("10.100.4.0/24")
		if err := inj.Add(Route{
			Prefix: pfx,
			NextHops: []NextHop{
				{Gw: netip.MustParseAddr("fe80::300"), Ifindex: idx0, Weight: 1},
				{Gw: netip.MustParseAddr("fe80::301"), Ifindex: idx1, Weight: 2},
			},
		}); err != nil {
			t.Fatalf("Add multipath IPv4-via-LL: %v", err)
		}
		got := findRoute(t, pfx)
		if got == nil || len(got.NextHops) != 2 {
			t.Fatalf("listed multipath LL = %+v, want 2 hops", got)
		}
		byIdx := map[int]NextHop{}
		for _, nh := range got.NextHops {
			byIdx[nh.Ifindex] = nh
		}
		if nh := byIdx[idx0]; nh.Gw != netip.MustParseAddr("fe80::300") || nh.Weight != 1 {
			t.Fatalf("hop idx0 = %+v, want fe80::300 weight=1", nh)
		}
		if nh := byIdx[idx1]; nh.Gw != netip.MustParseAddr("fe80::301") || nh.Weight != 2 {
			t.Fatalf("hop idx1 = %+v, want fe80::301 weight=2", nh)
		}
		if err := inj.Delete(pfx); err != nil {
			t.Fatalf("Delete multipath IPv4-via-LL: %v", err)
		}
	})

	t.Run("IPv4 multipath over IPv6 global", func(t *testing.T) {
		inTestNS(t)
		pfx := netip.MustParsePrefix("10.100.5.0/24")
		if err := inj.Add(Route{
			Prefix: pfx,
			NextHops: []NextHop{
				{Gw: netip.MustParseAddr("fd00:f1b:1::2"), Weight: 1},
				{Gw: netip.MustParseAddr("fd00:f1b:2::2"), Weight: 3},
			},
		}); err != nil {
			t.Fatalf("Add multipath IPv4-via-global: %v", err)
		}
		got := findRoute(t, pfx)
		if got == nil || len(got.NextHops) != 2 {
			t.Fatalf("listed multipath global = %+v, want 2 hops", got)
		}
		byGw := map[netip.Addr]int{}
		for _, nh := range got.NextHops {
			byGw[nh.Gw] = nh.Weight
		}
		if byGw[netip.MustParseAddr("fd00:f1b:1::2")] != 1 || byGw[netip.MustParseAddr("fd00:f1b:2::2")] != 3 {
			t.Fatalf("listed multipath global weights = %+v, want 1 and 3", byGw)
		}
		if err := inj.Delete(pfx); err != nil {
			t.Fatalf("Delete multipath IPv4-via-global: %v", err)
		}
	})
}
