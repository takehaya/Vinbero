package netlinkwatch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// The routes whose destination the node serves itself, and those that are
// not: an IPv4-mapped IPv6 destination (no valid prefix), IPv6 link-local
// and multicast (the data plane's already), a route through a gateway, a
// route of another protocol. An IPv4 link-local own address is kept: the
// data plane does not hand 169.254.0.0/16 to the kernel.
func TestLocalRoutePrefix(t *testing.T) {
	route := func(cidr string, typ, proto int, gw string) *netlink.Route {
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		r := &netlink.Route{LinkIndex: 1, Dst: dst, Type: typ, Protocol: netlink.RouteProtocol(proto)}
		if gw != "" {
			r.Gw = net.ParseIP(gw)
		}
		return r
	}
	opaque := route("10.3.0.0/24", unix.RTN_UNICAST, unix.RTPROT_KERNEL, "")
	opaque.LinkIndex = 0
	for _, c := range []struct {
		r    *netlink.Route
		want string
	}{
		{opaque, ""},
		{route("10.0.0.1/32", unix.RTN_LOCAL, unix.RTPROT_KERNEL, ""), "10.0.0.1/32"},
		{route("10.0.0.255/32", unix.RTN_BROADCAST, unix.RTPROT_KERNEL, ""), "10.0.0.255/32"},
		{route("10.0.0.0/24", unix.RTN_UNICAST, unix.RTPROT_KERNEL, ""), "10.0.0.0/24"},
		{route("2001:db8::/64", unix.RTN_ANYCAST, unix.RTPROT_KERNEL, ""), "2001:db8::/64"},
		{route("169.254.20.10/32", unix.RTN_LOCAL, unix.RTPROT_KERNEL, ""), "169.254.20.10/32"},
		{route("::ffff:10.0.0.1/128", unix.RTN_LOCAL, unix.RTPROT_KERNEL, ""), ""},
		{route("::ffff:0:0/96", unix.RTN_UNICAST, unix.RTPROT_KERNEL, ""), ""},
		{route("fe80::1/128", unix.RTN_LOCAL, unix.RTPROT_KERNEL, ""), ""},
		{route("ff00::/8", unix.RTN_MULTICAST, unix.RTPROT_KERNEL, ""), ""},
		{route("10.1.0.0/24", unix.RTN_UNICAST, unix.RTPROT_KERNEL, "10.0.0.2"), ""},
		{route("10.2.0.0/24", unix.RTN_UNICAST, unix.RTPROT_STATIC, ""), ""},
		{route("0.0.0.0/0", unix.RTN_UNICAST, unix.RTPROT_KERNEL, ""), ""},
	} {
		p, ok := localRoutePrefix(c.r)
		got := ""
		if ok {
			got = p.String()
		}
		if got != c.want {
			t.Errorf("%s type %d proto %d gw %v: %q, want %q", c.r.Dst, c.r.Type, c.r.Protocol, c.r.Gw, got, c.want)
		}
	}
}

// fullMaps is a fake of the local prefix maps with a capacity per family
// and a write error to return once per prefix.
type fullMaps struct {
	capacity int
	held     [2]map[netip.Prefix]struct{}
	failOnce map[netip.Prefix]bool
	puts     int
}

func newFullMaps(capacity int) *fullMaps {
	return &fullMaps{capacity: capacity, held: [2]map[netip.Prefix]struct{}{{}, {}}, failOnce: map[netip.Prefix]bool{}}
}

func (m *fullMaps) PutLocalPrefix(_ uint32, p netip.Prefix) error {
	m.puts++
	if m.failOnce[p] {
		delete(m.failOnce, p)
		return errors.New("transient")
	}
	f := localPrefix{prefix: p}.family()
	if _, ok := m.held[f][p]; !ok && len(m.held[f]) >= m.capacity {
		return bpf.ErrLocalPrefixFull
	}
	m.held[f][p] = struct{}{}
	return nil
}

func (m *fullMaps) DeleteLocalPrefix(_ uint32, p netip.Prefix) error {
	delete(m.held[localPrefix{prefix: p}.family()], p)
	return nil
}

func (m *fullMaps) LocalPrefixCapacity() int { return m.capacity }

func newMapWriter(t *testing.T, maps LocalPrefixMaps) (*LocalPrefixWatcher, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zap.InfoLevel)
	w := &LocalPrefixWatcher{
		maps:      maps,
		logger:    zap.New(core),
		written:   map[localPrefix]struct{}{},
		waiting:   [2]map[localPrefix]struct{}{{}, {}},
		unwritten: map[localPrefix]struct{}{},
		undeleted: map[localPrefix]struct{}{},
	}
	w.resetIndex()
	return w, logs
}

// A prefix that does not fit waits, logged once per episode with its name,
// and is written when a removal frees a place; the other family is not
// affected, and a new episode is logged again.
func TestLocalPrefixWatcherFullMap(t *testing.T) {
	maps := newFullMaps(2)
	w, logs := newMapWriter(t, maps)
	lp := func(s string) localPrefix { return localPrefix{vrf: 3, prefix: netip.MustParsePrefix(s)} }
	full := func() int { return logs.FilterMessageSnippet("local prefix map full").Len() }

	w.put(lp("10.0.0.0/24"))
	w.put(lp("10.0.0.1/32"))
	w.put(lp("10.0.1.0/24"))
	w.put(lp("10.0.1.1/32"))
	w.put(lp("2001:db8::/64"))
	if maps.puts != 3 {
		t.Fatalf("got %d map writes, want only the three prefixes that fit", maps.puts)
	}
	if len(maps.held[0]) != 2 || len(w.waiting[0]) != 2 || len(maps.held[1]) != 1 {
		t.Fatalf("held %v, waiting %v", maps.held, w.waiting)
	}
	if n := full(); n != 1 {
		t.Fatalf("%d warnings of a full map, want 1", n)
	}
	if e := logs.FilterMessageSnippet("local prefix map full").All()[0]; e.ContextMap()["prefix"] != "10.0.1.0/24" {
		t.Fatalf("the warning names %v, want the first prefix that did not fit", e.ContextMap())
	}
	if w.failed {
		t.Fatal("a full map is retried on a timer")
	}

	// A waiting prefix no longer local stops waiting without a write.
	puts := maps.puts
	w.del(lp("10.0.1.1/32"))
	if maps.puts != puts || len(w.waiting[0]) != 1 {
		t.Fatalf("%d writes, waiting %v", maps.puts-puts, w.waiting[0])
	}
	// A removal frees a place for the one left: the episode ends.
	w.del(lp("10.0.0.1/32"))
	if _, ok := maps.held[0][netip.MustParsePrefix("10.0.1.0/24")]; !ok || len(w.waiting[0]) != 0 {
		t.Fatalf("held %v, waiting %v", maps.held[0], w.waiting[0])
	}
	if logs.FilterMessageSnippet("fits in its map again").Len() != 1 {
		t.Fatal("the end of the episode is not logged")
	}
	w.put(lp("10.0.2.0/24"))
	if n := full(); n != 2 {
		t.Fatalf("%d warnings of a full map after a new episode, want 2", n)
	}
}

// A write refused for another reason than the capacity is tried again by
// retry, and only while the prefix is still local.
func TestLocalPrefixWatcherRetry(t *testing.T) {
	maps := newFullMaps(16)
	w, _ := newMapWriter(t, maps)
	a := localPrefix{vrf: 1, prefix: netip.MustParsePrefix("10.0.0.0/24")}
	b := localPrefix{vrf: 1, prefix: netip.MustParsePrefix("10.0.1.0/24")}
	maps.failOnce[a.prefix], maps.failOnce[b.prefix] = true, true
	w.index(a, localRouteID{table: 254, oif: 2})
	w.put(a)
	w.put(b) // b's route is not held: no longer local by the retry
	if !w.failed || len(w.unwritten) != 2 {
		t.Fatalf("failed %v, unwritten %v", w.failed, w.unwritten)
	}
	w.retry()
	if _, ok := maps.held[0][a.prefix]; !ok || len(w.unwritten) != 0 || w.failed {
		t.Fatalf("held %v, unwritten %v, failed %v", maps.held[0], w.unwritten, w.failed)
	}
	if _, ok := maps.held[0][b.prefix]; ok {
		t.Fatal("a prefix no longer local was written by the retry")
	}
}

// A prefix the maps keep refusing is warned about once, not at each retry,
// and again after it was written once.
func TestLocalPrefixWatcherRetryWarnsOnce(t *testing.T) {
	maps := newFullMaps(16)
	w, logs := newMapWriter(t, maps)
	a := localPrefix{vrf: 1, prefix: netip.MustParsePrefix("10.0.0.0/24")}
	w.index(a, localRouteID{table: 254, oif: 2})
	warned := func() int { return logs.FilterMessage("local prefix not written; retrying").Len() }
	maps.failOnce[a.prefix] = true
	w.put(a)
	for range 2 {
		maps.failOnce[a.prefix] = true
		w.retry()
	}
	if n := warned(); n != 1 || !w.failed {
		t.Fatalf("%d warnings after three refused writes (failed %v), want 1", n, w.failed)
	}
	w.retry()
	if _, ok := maps.held[0][a.prefix]; !ok || w.failed {
		t.Fatalf("held %v, failed %v", maps.held[0], w.failed)
	}
	w.del(a)
	maps.failOnce[a.prefix] = true
	w.put(a)
	if n := warned(); n != 2 {
		t.Fatalf("%d warnings after a refusal following a write, want 2", n)
	}
}

// Two different prefixes can have identical route metadata on one device.
func TestLocalPrefixRelistKeepsOnlyPresentDestinations(t *testing.T) {
	m := newFullMaps(4)
	w, _ := newMapWriter(t, m)
	a := localPrefix{prefix: netip.MustParsePrefix("10.1.0.0/24")}
	b := localPrefix{prefix: netip.MustParsePrefix("10.2.0.0/24")}
	id := localRouteID{table: 100, oif: 2, typ: unix.RTN_UNICAST}
	other := localRouteID{table: 100, oif: 3, typ: unix.RTN_UNICAST}
	for _, h := range []heldRoute{{a, id}, {b, id}, {b, other}} {
		if w.index(h.lp, h.id) {
			w.put(h.lp)
		}
	}
	w.dropThrough(2, 100, map[heldRoute]struct{}{{a, id}: {}})
	w.dropLink(3)
	if len(w.written) != 1 || len(w.routes[a]) != 1 || len(w.byLink[2][100]) != 1 {
		t.Fatalf("only the first destination should remain, got %v", w.routes)
	}
}

func TestLocalPrefixResyncDropsObsoleteWaitingPrefixes(t *testing.T) {
	m := newFullMaps(1)
	w, _ := newMapWriter(t, m)
	w.put(localPrefix{prefix: netip.MustParsePrefix("10.0.0.0/24")})
	w.put(localPrefix{prefix: netip.MustParsePrefix("10.1.0.0/24")})
	puts := m.puts
	// Both went away while the socket was down.
	if err := w.resync(); err != nil {
		t.Fatal(err)
	}
	if m.puts != puts || len(w.written) != 0 || len(w.waiting[0]) != 0 {
		t.Fatalf("reinstated an obsolete prefix after resync: %d puts, written %v, waiting %v", m.puts, w.written, w.waiting)
	}
}

func TestLocalPrefixSubscribeInCurrentNamespace(t *testing.T) {
	_, stop, err := StartLocalPrefixWatcher(context.Background(), zap.NewNop(), newFullMaps(2), nil)
	if err != nil {
		t.Fatal(err)
	}
	stop()
}

func TestLocalPrefixRecoveryAfterFailedPromotion(t *testing.T) {
	m := newFullMaps(1)
	w, logs := newMapWriter(t, m)
	a := localPrefix{prefix: netip.MustParsePrefix("10.0.0.0/24")}
	b := localPrefix{prefix: netip.MustParsePrefix("10.1.0.0/24")}
	c := localPrefix{prefix: netip.MustParsePrefix("10.2.0.0/24")}
	for _, lp := range []localPrefix{a, b, c} {
		w.index(lp, localRouteID{table: 100})
		w.put(lp)
	}
	m.failOnce[b.prefix], m.failOnce[c.prefix] = true, true
	w.drop(a, localRouteID{table: 100})
	if len(w.unwritten) != 1 {
		t.Fatalf("failed promotions %v", w.unwritten)
	}
	for failed := range w.unwritten {
		w.drop(failed, localRouteID{table: 100})
	}
	clear(m.failOnce)
	w.retry()
	if len(w.written) != 1 || w.full[0] {
		t.Fatalf("written %v, waiting %v", w.written, w.waiting)
	}
	w.put(a)
	if n := logs.FilterMessageSnippet("local prefix map full").Len(); n != 2 {
		t.Fatalf("got %d warnings, want 2", n)
	}
}

func TestLocalPrefixDeletedSourceRechecksOtherDevice(t *testing.T) {
	w, _ := newMapWriter(t, newFullMaps(4))
	route := &netlink.Route{Dst: &net.IPNet{IP: net.IPv4(10, 0, 0, 0), Mask: net.CIDRMask(24, 32)}, LinkIndex: 3, Table: 100, Type: unix.RTN_UNICAST, Protocol: unix.RTPROT_KERNEL, Src: net.IPv4(10, 1, 0, 1)}
	w.add(1, route)
	source := netip.MustParseAddr("10.1.0.1")
	event := []localQueued{{addrGone: 2, source: source}}
	w.apply(event, false)
	if _, ok := w.pendingLinks[3]; !ok {
		t.Fatal("did not check the device using the deleted source")
	}
	clear(w.pendingLinks)
	w.remove(1, route)
	w.apply(event, false)
	if len(w.pendingLinks) != 0 || len(w.bySource) != 0 {
		t.Fatalf("stale source index: %v", w.bySource)
	}
}
