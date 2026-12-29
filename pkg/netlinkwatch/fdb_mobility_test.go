package netlinkwatch

import (
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// routeHeldOps is fakeFdbMapOps whose LearnFdb refuses the MACs a route's
// entry holds, as the map operations refuse an owned entry, and the MACs the
// data plane learned as remote unless the observation is a move.
type routeHeldOps struct {
	*fakeFdbMapOps
	mu     sync.Mutex
	held   map[string]bool
	remote map[string]bool
}

func (r *routeHeldOps) LearnFdb(bdID uint16, mac net.HardwareAddr, oif uint32, moved bool) (bool, error) {
	r.mu.Lock()
	refused := r.held[mac.String()] || r.remote[mac.String()] && !moved
	if !refused {
		delete(r.remote, mac.String())
	}
	r.mu.Unlock()
	if refused {
		return false, nil
	}
	return r.fakeFdbMapOps.LearnFdb(bdID, mac, oif, moved)
}

// fakeClaimer is the route applier's side of MAC Mobility: a claim it grants
// removes the route's entry and writes the local one with learn.
type fakeClaimer struct {
	ops      *routeHeldOps
	refuse   bool
	mu       sync.Mutex
	claims   []string
	releases []string
	passes   int // ReleaseGoneLocalMACs calls
}

func (c *fakeClaimer) ClaimLocalMAC(_ uint16, mac net.HardwareAddr, learn func() bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.claims = append(c.claims, mac.String())
	if c.refuse {
		return false
	}
	c.ops.mu.Lock()
	delete(c.ops.held, mac.String())
	c.ops.mu.Unlock()
	return learn()
}

func (c *fakeClaimer) ReleaseLocalMAC(_ uint16, mac net.HardwareAddr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releases = append(c.releases, mac.String())
}

func (c *fakeClaimer) ReleaseGoneLocalMACs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.passes++
}

func (c *fakeClaimer) snapshot() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.claims), slices.Clone(c.releases)
}

func newMobilityTestWatcher(t *testing.T, sink MACSink, mac net.HardwareAddr) (*FDBWatcher, *routeHeldOps, *fakeClaimer) {
	t.Helper()
	w, base := newSinkTestWatcher(sink)
	ops := &routeHeldOps{fakeFdbMapOps: base, held: map[string]bool{mac.String(): true}, remote: map[string]bool{}}
	w.mapOps = ops
	c := &fakeClaimer{ops: ops}
	w.SetLocalMACClaimer(c)
	return w, ops, c
}

func bridgeNeigh(mac net.HardwareAddr) netlink.Neigh {
	return netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac, State: netlink.NUD_REACHABLE}
}

// A MAC the bridge learns on a port while a route's entry holds it takes the
// place of that entry: the claimer gives it up, the local entry is written,
// and the sink advertises the MAC. A refused claim (sticky or duplicate MAC)
// leaves the route's entry and advertises nothing.
func TestFDBWatcherLocalMACClaimsARoutesEntry(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	for _, refuse := range []bool{false, true} {
		sink := &fakeMACSink{}
		w, ops, c := newMobilityTestWatcher(t, sink, mac)
		c.refuse = refuse
		w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: bridgeNeigh(mac)})
		claims, _ := c.snapshot()
		if !slices.Equal(claims, []string{mac.String()}) {
			t.Fatalf("refuse=%v: claims %v, want one for %s", refuse, claims, mac)
		}
		wantCreated, wantEvents := []string{mac.String()}, []macEvent{{bdID: 100, mac: mac.String(), added: true}}
		if refuse {
			wantCreated, wantEvents = nil, nil
		}
		if !slices.Equal(ops.created, wantCreated) || !slices.Equal(sink.events, wantEvents) {
			t.Errorf("refuse=%v: local entries %v, sink events %+v; want %v, %+v", refuse, ops.created, sink.events, wantCreated, wantEvents)
		}
	}
}

// In a BD at its learning cap no new entry is written, so a route's entry is
// not claimed: it would only be removed and written back with every report.
func TestFDBWatcherDoesNotClaimInABDAtItsCap(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	ops.full = []uint16{100}
	w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: bridgeNeigh(mac)})
	if claims, _ := c.snapshot(); len(claims) != 0 {
		t.Errorf("claims %v, want none at the cap", claims)
	}
	if len(ops.created) != 0 || len(sink.events) != 0 {
		t.Errorf("local entries %v, sink events %+v; want none", ops.created, sink.events)
	}
}

// A replay of the bridge FDB does not claim a route's entry: the bridge may
// still hold a host that has since moved to another PE.
func TestFDBWatcherReplayDoesNotClaim(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	w.neighList = func(int, int) ([]netlink.Neigh, error) { return []netlink.Neigh{bridgeNeigh(mac)}, nil }
	if err := w.replayFDB(); err != nil {
		t.Fatal(err)
	}
	if err := w.DumpBridge(10); err != nil {
		t.Fatal(err)
	}
	if claims, _ := c.snapshot(); len(claims) != 0 || len(ops.created) != 0 || len(sink.events) != 0 {
		t.Errorf("a replay claimed %v, wrote %v, advertised %+v; want nothing", claims, ops.created, sink.events)
	}
}

// A replay of the bridge FDB does not write over a remote entry the data
// plane learned from a frame that came through the core: the bridge may still
// hold the host that moved to another PE. A live notification does: the host
// is back here.
func TestFDBWatcherReplayLeavesALearnedRemoteEntry(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	ops.held = map[string]bool{}
	ops.remote[mac.String()] = true
	w.neighList = func(int, int) ([]netlink.Neigh, error) { return []netlink.Neigh{bridgeNeigh(mac)}, nil }
	if err := w.replayFDB(); err != nil {
		t.Fatal(err)
	}
	if err := w.DumpBridge(10); err != nil {
		t.Fatal(err)
	}
	if len(ops.created) != 0 || len(sink.events) != 0 {
		t.Fatalf("a replay wrote %v and advertised %+v over a learned remote entry; want nothing", ops.created, sink.events)
	}
	w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: bridgeNeigh(mac)})
	if !slices.Equal(ops.created, []string{mac.String()}) || len(sink.events) != 1 {
		t.Errorf("a live notification wrote %v and advertised %+v; want the local entry and one add", ops.created, sink.events)
	}
	if claims, _ := c.snapshot(); len(claims) != 0 {
		t.Errorf("claims %v; a learned remote entry is no route's to claim", claims)
	}
}

// When the local entry of a MAC goes, through the bridge or ageing, the
// claimer hears of it, so a route's entry that stood aside comes back.
func TestFDBWatcherReleasesALocalMACThatIsGone(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	aged := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	w, ops, c := newMobilityTestWatcher(t, &fakeMACSink{}, mac)
	w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: bridgeNeigh(mac)})
	ops.aged = []bpf.AgedFdbEntry{{BDID: 100, MAC: aged}}
	w.ageAndWithdraw(1e9)
	if _, releases := c.snapshot(); !slices.Equal(releases, []string{mac.String(), aged.String()}) {
		t.Errorf("releases %v, want %s and %s", releases, mac, aged)
	}
	// The reconciliation pass that followed the ageing asks for the MACs
	// whose local entry turned remote without an event.
	if c.passes != 1 {
		t.Errorf("ReleaseGoneLocalMACs ran %d times, want 1", c.passes)
	}
}

// The data plane's event for a local frame from a MAC a remote or static
// entry holds writes the local entry here, after the claim, and advertises
// it.
func TestFDBWatcherXDPRemoteHeldEventClaims(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	sink := &syncSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, mac)
	w.SetXDPLearnedBDs(xdpBD100)
	src := newChanFdbEvents()
	if err := w.StartXDPEvents(src); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	src.ch <- bpf.FdbEvent{BdID: 100, MAC: mac, Oif: 3, Kind: bpf.FdbEventRemoteHeld}
	deadline := time.Now().Add(2 * time.Second)
	for len(sink.snapshot()) < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	claims, _ := c.snapshot()
	if got := sink.snapshot(); len(got) != 1 || got[0] != (macEvent{bdID: 100, mac: mac.String(), added: true}) || !slices.Equal(claims, []string{mac.String()}) {
		t.Fatalf("sink events %+v, claims %v; want one add and one claim of %s", got, claims, mac)
	}
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if !slices.Equal(ops.created, []string{mac.String()}) {
		t.Errorf("local entries written %v, want %s", ops.created, mac)
	}
}

// The bridge's removal of a MAC on its old port, after XDP learned the host on
// another port (it talks only to remote MACs, so the bridge never saw the
// move), leaves the local entry, and so the MAC's RT2: remote PEs would flood
// the MAC until the next reconciliation otherwise. Its removal on the port the
// entry has withdraws it.
func TestFDBWatcherKeepsTheRT2OfAMACOnAnotherPort(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 3}
	sink := &fakeMACSink{}
	w, ops, c := newMobilityTestWatcher(t, sink, net.HardwareAddr{0xaa, 0, 0, 0, 0, 0xff})
	ops.elsewhere = map[string]bool{mac.String(): true}
	w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: bridgeNeigh(mac)})
	if len(sink.events) != 0 {
		t.Errorf("the old port's removal withdrew a MAC still local on another port: %+v", sink.events)
	}
	ops.elsewhere = nil
	w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_DELNEIGH, Neigh: bridgeNeigh(mac)})
	if want := []macEvent{{bdID: 100, mac: mac.String()}}; !slices.Equal(sink.events, want) {
		t.Errorf("events %+v, want %+v", sink.events, want)
	}
	if _, releases := c.snapshot(); !slices.Contains(releases, mac.String()) {
		t.Errorf("releases %v, want %s", releases, mac)
	}
}
