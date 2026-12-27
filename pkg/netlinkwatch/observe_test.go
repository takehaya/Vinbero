package netlinkwatch

import (
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestObserveKernelBeforeLocalFilter(t *testing.T) {
	var w LocalPrefixWatcher
	var links []string
	var routes []netlink.RouteUpdate
	active := false
	w.SetObserver(&KernelObserver{
		Active: func() bool { return active },
		Link: func(l netlink.LinkAttrs, removed bool) {
			if l.Index != 32 || l.OperState != netlink.OperUp || removed {
				t.Errorf("link %v removed=%v", l, removed)
			}
			links = append(links, l.Name)
		},
		Route:  func(u netlink.RouteUpdate) { routes = append(routes, u) },
		Resync: func(bool) { t.Fatal("unexpected resync") },
	})
	l := nl.NewIfInfomsg(unix.AF_UNSPEC)
	l.Index, l.Flags = 32, unix.IFF_UP|unix.IFF_RUNNING
	r := nl.NewRtMsg()
	r.Family, r.Dst_len, r.Table, r.Type, r.Protocol = unix.AF_INET, 24, 40, unix.RTN_UNICAST, unix.RTPROT_STATIC
	for _, active = range []bool{false, true} {
		if err := w.record(unix.RTM_NEWLINK, 0, slices.Concat(l.Serialize(), rtAttr(unix.IFLA_IFNAME, []byte("svc0\x00")), rtAttr(unix.IFLA_OPERSTATE, []byte{byte(netlink.OperUp)}))); err != nil {
			t.Fatal(err)
		}
		if err := w.record(unix.RTM_NEWROUTE, 0, slices.Concat(r.Serialize(), rtAttr(unix.RTA_DST, []byte{192, 0, 2, 0}))); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(links, []string{"svc0"}) || len(routes) != 1 || routes[0].Table != 40 || routes[0].Dst.String() != "192.0.2.0/24" {
		t.Fatalf("links %v, routes %v", links, routes)
	}
}

func TestObserverChecksAddressLoss(t *testing.T) {
	var w LocalPrefixWatcher
	w.SetObserver(&KernelObserver{Active: func() bool { return true }})
	w.apply([]localQueued{{addrGone: 8}, {checkLink: 6}}, false)
	for _, index := range []int{8, 6} {
		if _, ok := w.pendingLinks[index]; !ok {
			t.Errorf("skipped device check for observer on link %d", index)
		}
	}
}
