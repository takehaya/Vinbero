package netlinkwatch

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type fakeSubs[U any, O any] struct {
	mu    sync.Mutex
	chans []chan<- U
}

func (f *fakeSubs[U, O]) subscribe(ch chan<- U, _ <-chan struct{}, _ O) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chans = append(f.chans, ch)
	return nil
}

func (f *fakeSubs[U, O]) last() chan<- U {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.chans) == 0 {
		return nil
	}
	return f.chans[len(f.chans)-1]
}

// The kernel removes routes without an RTM_DELROUTE when a link is set
// down, when an IPv4 address is deleted and when a nexthop object is
// deleted: each of these events makes the watcher read the tables with
// routes that may be gone and remove the prefixes whose route is. A link
// that is up, a new address and an IPv6 address deletion read nothing.
func TestRouteWatcherPrunesOnUnnotifiedRemovals(t *testing.T) {
	shortResubscribe(t)
	const oifA, oifB = 10, 20
	var mu sync.Mutex
	table := []netlink.Route{
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.1.0.0/24"), oifA),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.2.0.0/24"), oifB),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.3.0.0/24"), oifB),
		newRouteWithOif(100, unix.RTPROT_STATIC, mustIPNet(t, "10.4.0.0/24"), oifB),
	}
	lists := 0
	sink := &lockedSink{}
	w := NewRouteWatcher(sink, zap.NewNop())
	pruneDone := make(chan struct{}, 16)
	w.onPruneDone = func() { pruneDone <- struct{}{} }
	w.subscribe = (&fakeRouteSubs{}).subscribe
	links := &fakeSubs[netlink.LinkUpdate, netlink.LinkSubscribeOptions]{}
	addrs := &fakeSubs[netlink.AddrUpdate, netlink.AddrSubscribeOptions]{}
	nexthops := &fakeSubs[nexthopUpdate, subscribeOpts]{}
	w.linkSubscribe, w.addrSubscribe, w.nexthopSubscribe = links.subscribe, addrs.subscribe, nexthops.subscribe
	w.routeListFamily = func(int, uint32) ([]netlink.Route, error) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		return slices.Clone(table), nil
	}
	if err := w.RegisterTable(100, []string{"static"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	<-w.Listed()
	eventually(t, "three subscriptions", func() bool {
		return links.last() != nil && addrs.last() != nil && nexthops.last() != nil
	})
	// Let the prunes of the three subscriptions finish.
	quiet := func() {
		for {
			select {
			case <-pruneDone:
			case <-time.After(100 * time.Millisecond):
				return
			}
		}
	}
	quiet()
	listed := func() int { mu.Lock(); defer mu.Unlock(); return lists }
	drop := func(cidr string) {
		mu.Lock()
		defer mu.Unlock()
		table = slices.DeleteFunc(table, func(r netlink.Route) bool { return r.Dst.String() == cidr })
	}
	removed := func(cidr string) sinkCall {
		return sinkCall{table: 100, prefix: netip.MustParsePrefix(cidr), added: false}
	}
	nothingRead := func(what string, send func()) {
		t.Helper()
		n := listed()
		send()
		time.Sleep(50 * time.Millisecond)
		quiet()
		if listed() != n {
			t.Errorf("%s read the table", what)
		}
	}

	// Events that remove no route.
	nothingRead("a link that is up", func() {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
		u.Index, u.Flags = oifA, unix.IFF_UP
		links.last() <- u
	})
	nothingRead("a new IPv4 address", func() {
		addrs.last() <- netlink.AddrUpdate{LinkIndex: oifA, NewAddr: true, LinkAddress: net.IPNet{IP: net.IPv4(10, 1, 0, 1), Mask: net.CIDRMask(24, 32)}}
	})
	nothingRead("a deleted IPv6 address", func() {
		addrs.last() <- netlink.AddrUpdate{LinkIndex: oifA, LinkAddress: net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)}}
	})
	nothingRead("a link without routes set down", func() {
		u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
		u.Index = 99
		links.last() <- u
	})

	// The link of 10.1.0.0/24 is set down.
	drop("10.1.0.0/24")
	u := netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}}
	u.Index = oifA
	links.last() <- u
	eventually(t, "removal on link down", func() bool { return slices.Contains(sink.get(), removed("10.1.0.0/24")) })

	// An IPv4 address is deleted.
	drop("10.2.0.0/24")
	addrs.last() <- netlink.AddrUpdate{LinkIndex: 99, LinkAddress: net.IPNet{IP: net.IPv4(10, 9, 0, 1), Mask: net.CIDRMask(24, 32)}}
	eventually(t, "removal on address deletion", func() bool { return slices.Contains(sink.get(), removed("10.2.0.0/24")) })

	// A nexthop through the link of 10.3.0.0/24, then a group.
	drop("10.3.0.0/24")
	nexthops.last() <- nexthopUpdate{oif: oifB}
	eventually(t, "removal on nexthop deletion", func() bool { return slices.Contains(sink.get(), removed("10.3.0.0/24")) })
	drop("10.4.0.0/24")
	nexthops.last() <- nexthopUpdate{}
	eventually(t, "removal on nexthop group deletion", func() bool { return slices.Contains(sink.get(), removed("10.4.0.0/24")) })
}

func TestNexthopOif(t *testing.T) {
	attr := func(typ uint16, val []byte) []byte {
		return nl.NewRtAttr(int(typ), val).Serialize()
	}
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	hdr := make([]byte, 8)
	cases := []struct {
		name string
		msg  []byte
		want int
	}{
		{name: "single", msg: slices.Concat(hdr, attr(unix.NHA_ID, u32(7)), attr(unix.NHA_OIF, u32(42))), want: 42},
		{name: "group", msg: slices.Concat(hdr, attr(unix.NHA_ID, u32(8)), attr(unix.NHA_GROUP, make([]byte, 8)))},
		{name: "short", msg: hdr[:4]},
	}
	for _, tc := range cases {
		if got := nexthopOif(tc.msg); got != tc.want {
			t.Errorf("%s: nexthopOif = %d, want %d", tc.name, got, tc.want)
		}
	}
}
