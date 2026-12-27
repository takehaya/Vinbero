package netlinkwatch

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func TestHostFeedSilentMiss(t *testing.T) {
	inTestNetns(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "svc0"}}
	must(netlink.LinkAdd(l))
	must(netlink.LinkSetUp(l))
	addr, e := netlink.ParseAddr("10.55.0.1/24")
	must(e)
	must(netlink.AddrAdd(l, addr))
	const key = "192.0.2.0/24"
	_, dst, _ := net.ParseCIDR(key)
	must(netlink.RouteAdd(&netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: dst, Gw: net.IPv4(10, 55, 0, 2), LinkIndex: l.Index, Protocol: unix.RTPROT_STATIC}))
	present := func() bool {
		rs, e := listTable(unix.AF_UNSPEC, unix.RT_TABLE_MAIN)
		must(e)
		for _, r := range rs {
			if r.Dst.String() == key {
				return true
			}
		}
		return false
	}
	w := &LocalPrefixWatcher{logger: zap.NewNop()}
	s, e := w.subscribe()
	must(e)
	defer s.Close()
	must(unix.SetsockoptTimeval(s.GetFd(), unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}))
	dirty := false
	w.SetObserver(&KernelObserver{Resync: func() { dirty = true }, RoutesChanged: func() { dirty = true }, Link: func(netlink.LinkAttrs, bool) {}, Route: func(u netlink.RouteUpdate) {
		if u.Dst.String() == key {
			dirty = true
		}
	}})
	w.observer.Load().Resync()
	seen := dirty && present()
	dirty = false
	w.missed = true
	if !seen {
		t.Fatal("no route in initial snapshot")
	}
	must(netlink.AddrDel(l, addr))
	must(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "barrier0"}}))
	done := false
	for !done {
		msgs, _, e := s.Receive()
		must(e)
		for _, m := range msgs {
			must(w.record(m.Header.Type, m.Header.Flags, m.Data))
			if m.Header.Type == unix.RTM_NEWLINK {
				link, e := netlink.LinkDeserialize(nil, m.Data)
				must(e)
				if link.Attrs().Name == "barrier0" {
					done = true
				}
			}
		}
	}
	t.Logf("queued %d after reconnect, observer before apply=%t", len(w.queue), seen)
	w.apply(w.queue, w.missed)
	if dirty {
		seen = present()
	}
	if seen || present() {
		t.Fatalf("stale gateway after missed batch: dirty=%t, seen=%t", dirty, seen)
	}
}
