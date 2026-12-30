package apply

import (
	"net"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
)

// Keep a reference to the populated map. A drained index that still
// aliases it retains the storage even though its length is zero.
func checkDrainedIndex[K comparable, V any](t *testing.T, name string, m *map[K]V, count int) func() {
	t.Helper()
	old := *m
	if len(old) != count {
		t.Fatalf("%s has %d entries before withdrawal, want %d", name, len(old), count)
	}
	return func() {
		if len(*m) != 0 || *m == nil {
			t.Errorf("%s should be empty and ready for new paths", name)
			return
		}
		var k K
		var v V
		old[k] = v
		if len(*m) != 0 {
			t.Errorf("%s still holds its large map", name)
		}
		delete(old, k)
	}
}

func TestDrainedReceiveIndexes(t *testing.T) {
	a, _ := evpnApplier(t)
	defer a.Close()
	r := &fakeResolver{via: map[netip.Addr][]fib.NextHop{}, held: map[netip.Addr]int{}}
	r.set(loopback, router1)
	a.setNextHopResolver(r)
	const n = 2048
	routes := make([]bgp.RouteEvent, 0, 3*n)
	for i := range n {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32)
		p6 := netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 14: byte(i >> 8), byte(i)}), 128)
		routes = append(routes,
			vpnEvent(p.String(), "65000:1", "fd00:1:1:a::", "fd00::1", false),
			evpnEvent(evpnScaleRT2(100, 1, i)),
			unicastFrom(fromA, p6, loopback))
	}
	for _, ev := range routes {
		a.Apply(ev)
	}
	e, u, v := a.evpn, a.unicast, a.vpnGroups
	checks := []func(){
		checkDrainedIndex(t, "EVPN paths", &e.paths, n),
		checkDrainedIndex(t, "EVPN places", &e.places, n),
		checkDrainedIndex(t, "EVPN FDB", &e.fdb, n),
		checkDrainedIndex(t, "EVPN sources", &e.fdbFrom, n),
		checkDrainedIndex(t, "EVPN contributors", &e.macContribs, n),
		checkDrainedIndex(t, "unicast paths", &u.paths, n),
		checkDrainedIndex(t, "installed", &u.installed, n),
		checkDrainedIndex(t, "gateways", &u.gateways, n),
		checkDrainedIndex(t, "VPN placements", &v.placed, n),
		checkDrainedIndex(t, "VPN destinations", &v.dests, n),
	}
	// The retry and allocator records have their own lifetimes.
	u.pending[sharedPrefix] = nil
	v.holdID(n + 1)
	for _, ev := range routes {
		a.Apply(withdrawn(ev))
	}
	for _, check := range checks {
		check()
	}
	if len(r.held) != 0 {
		t.Errorf("resolver holds %v after drain", r.held)
	}
	if _, ok := u.pending[sharedPrefix]; !ok {
		t.Error("lost pending route removal")
	}
	if _, ok := v.heldIDs[n+1]; !ok {
		t.Error("lost held group ID")
	}
	for _, ev := range routes[:3] {
		a.Apply(ev)
	}
	if len(e.fdb) != 1 || len(u.installed) != 1 || len(v.dests) != 1 {
		t.Fatalf("refill left %d MACs, %d installed routes and %d destinations", len(e.fdb), len(u.installed), len(v.dests))
	}
}

// A local claim removes the FDB source while the RT2 still contributes.
// The index can drain before the first path withdrawal.
func TestDrainedEVPNSourcesOnLocalClaim(t *testing.T) {
	a, fh := evpnApplier(t)
	defer a.Close()
	const n = 2048
	for i := range n {
		a.Apply(evpnEvent(evpnScaleRT2(100, 1, i)))
	}
	check := checkDrainedIndex(t, "EVPN sources", &a.evpn.fdbFrom, n)
	for i := range n {
		mac, err := net.ParseMAC(evpnScaleRT2(100, 1, i).MAC)
		if err != nil {
			t.Fatal(err)
		}
		if !a.ClaimLocalMAC(100, mac, func() bool {
			fh.fdb[fdbKey{100, mac.String()}] = &bpf.FdbEntry{Oif: 7, BdId: 100}
			return true
		}) {
			t.Fatalf("could not claim %s", mac)
		}
	}
	check()
	if len(a.evpn.fdb) != n || len(a.evpn.macContribs) != n {
		t.Fatal("local claims lost live RT2 contributions")
	}
}
