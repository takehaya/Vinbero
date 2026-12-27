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
	observer := &KernelObserver{
		Link: func(l netlink.LinkAttrs, removed bool) {
			if l.Index != 32 || l.OperState != netlink.OperUp || removed {
				t.Errorf("link %v removed=%v", l, removed)
			}
			links = append(links, l.Name)
		},
		Route:  func(u netlink.RouteUpdate) { routes = append(routes, u) },
		Resync: func() { t.Fatal("unexpected resync") },
	}
	l := nl.NewIfInfomsg(unix.AF_UNSPEC)
	l.Index, l.Flags = 32, unix.IFF_UP|unix.IFF_RUNNING
	r := nl.NewRtMsg()
	r.Family, r.Dst_len, r.Table, r.Type, r.Protocol = unix.AF_INET, 24, 40, unix.RTN_UNICAST, unix.RTPROT_STATIC
	for _, current := range []*KernelObserver{nil, observer, nil} {
		w.SetObserver(current)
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

func TestObservationLeavesLocalChecksAlone(t *testing.T) {
	var w LocalPrefixWatcher
	w.SetObserver(&KernelObserver{})
	w.apply([]localQueued{{addrGone: 8}, {checkLink: 6}}, false)
	if len(w.pendingLinks) != 0 {
		t.Errorf("observer triggered a local device check: %v", w.pendingLinks)
	}
}

func TestObserveAddressRestoresRoutes(t *testing.T) {
	var w LocalPrefixWatcher
	changed := false
	w.SetObserver(&KernelObserver{RoutesChanged: func() { changed = true }})
	a := nl.NewIfAddrmsg(unix.AF_INET)
	if err := w.record(unix.RTM_NEWADDR, 0, a.Serialize()); err != nil || !changed || len(w.queue) != 0 {
		t.Fatal("address recovery hint", changed, len(w.queue), err)
	}
}

// With nexthop compatibility disabled the kernel sends the replacement
// of a nexthop object without a route notification.
func TestObserveNexthopReplacement(t *testing.T) {
	var w LocalPrefixWatcher
	changed := false
	w.SetObserver(&KernelObserver{RoutesChanged: func() { changed = true }})
	if err := w.record(unix.RTM_NEWNEXTHOP, unix.NLM_F_REPLACE, nil); err != nil || !changed || len(w.queue) != 0 {
		t.Fatal("nexthop recovery hint", changed, len(w.queue), err)
	}
}
