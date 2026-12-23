package netlinkwatch

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

type neighEvent struct {
	bdID  uint16
	mac   string
	ip    netip.Addr
	added bool
}

type fakeNeighSink struct {
	mu     sync.Mutex
	events []neighEvent
}

func (s *fakeNeighSink) OnLocalNeigh(bdID uint16, mac net.HardwareAddr, ip netip.Addr, added bool) {
	s.mu.Lock()
	s.events = append(s.events, neighEvent{bdID: bdID, mac: mac.String(), ip: ip, added: added})
	s.mu.Unlock()
}

func (s *fakeNeighSink) snapshot() []neighEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.events)
}

func TestNeighWatcher_FiltersAndTransitions(t *testing.T) {
	w := NewNeighWatcher(zap.NewNop())
	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)

	gwIP4 := netip.MustParseAddr("10.10.0.1")
	gwIP6 := netip.MustParseAddr("2001:db8:10::1")
	gwMAC := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00}
	w.RegisterSVI(50, 100, []netip.Addr{gwIP4, gwIP6}, gwMAC)

	hostMAC1 := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
	hostMAC2 := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02}

	// Filtered updates must produce zero events.
	ignored := []netlink.NeighUpdate{
		// AF_BRIDGE
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1}},
		// Unregistered SVI
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 99, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1}},
		// NUD_PERMANENT / NUD_NOARP loop guard
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_PERMANENT, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_NOARP, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1}},
		// IPv6 link-local, multicast, loopback, unspecified
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("fe80::1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("ff02::1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("::1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("127.0.0.1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("0.0.0.0"), HardwareAddr: hostMAC1}},
		// Anycast GW IPs & Anycast GW MAC
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("2001:db8:10::1"), HardwareAddr: hostMAC1}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.20"), HardwareAddr: gwMAC}},
		// Multicast / zero MAC
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.21"), HardwareAddr: net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}}},
		{Type: unix.RTM_NEWNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.22"), HardwareAddr: net.HardwareAddr{0, 0, 0, 0, 0, 0}}},
		// Delete of unknown entry
		{Type: unix.RTM_DELNEIGH, Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, IP: net.ParseIP("10.10.0.99")}},
	}
	for _, u := range ignored {
		w.handleNeighUpdate(u)
	}
	if evs := sink.snapshot(); len(evs) != 0 {
		t.Fatalf("expected 0 events for filtered updates, got %+v", evs)
	}

	// Active add -> state transition (NUD_STALE) dedup -> MAC move -> NUD_FAILED delete with empty LLADDR.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_STALE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC1},
	})
	// MAC move from hostMAC1 to hostMAC2 must emit delete(hostMAC1) then add(hostMAC2).
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: hostMAC2},
	})
	// NUD_FAILED with nil HardwareAddr must emit delete using tracked hostMAC2.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_FAILED, IP: net.ParseIP("10.10.0.10")},
	})

	// IPv6 add then RTM_DELNEIGH with nil HardwareAddr.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_DELAY, IP: net.ParseIP("2001:db8:10::10"), HardwareAddr: hostMAC1},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET6, LinkIndex: 50, IP: net.ParseIP("2001:db8:10::10")},
	})

	want := []neighEvent{
		{bdID: 100, mac: hostMAC1.String(), ip: netip.MustParseAddr("10.10.0.10"), added: true},
		{bdID: 100, mac: hostMAC1.String(), ip: netip.MustParseAddr("10.10.0.10"), added: false},
		{bdID: 100, mac: hostMAC2.String(), ip: netip.MustParseAddr("10.10.0.10"), added: true},
		{bdID: 100, mac: hostMAC2.String(), ip: netip.MustParseAddr("10.10.0.10"), added: false},
		{bdID: 100, mac: hostMAC1.String(), ip: netip.MustParseAddr("2001:db8:10::10"), added: true},
		{bdID: 100, mac: hostMAC1.String(), ip: netip.MustParseAddr("2001:db8:10::10"), added: false},
	}
	if got := sink.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("events = %+v\nwant   = %+v", got, want)
	}

	// UnregisterSVI clears tracked entries.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.30"), HardwareAddr: hostMAC1},
	})
	w.UnregisterSVI(50)
	w.mu.RLock()
	remaining := len(w.learned)
	w.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("learned entries after UnregisterSVI = %d, want 0", remaining)
	}
}

func TestNeighWatcher_DumpSVIAndStartStopHooks(t *testing.T) {
	w := NewNeighWatcher(zap.NewNop())
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x11}
	w.neighList = func(linkIndex, family int) ([]netlink.Neigh, error) {
		if family == unix.AF_INET {
			return []netlink.Neigh{
				{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.50"), HardwareAddr: hostMAC},
				{Family: unix.AF_INET, LinkIndex: 50, State: netlink.NUD_PERMANENT, IP: net.ParseIP("10.10.0.51"), HardwareAddr: hostMAC},
			}, nil
		}
		return []netlink.Neigh{
			{Family: unix.AF_INET6, LinkIndex: 50, State: netlink.NUD_STALE, IP: net.ParseIP("2001:db8:10::50"), HardwareAddr: hostMAC},
		}, nil
	}
	w.subscribe = func(ch chan<- netlink.NeighUpdate, done <-chan struct{}, _ netlink.NeighSubscribeOptions) error {
		go func() {
			<-done
			close(ch)
		}()
		return nil
	}

	w.RegisterSVI(50, 100, nil, nil)
	// Start before sink is installed (matching boot order), then install sink and DumpSVI.
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer w.Stop()

	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)
	if err := w.DumpSVI(50); err != nil {
		t.Fatalf("DumpSVI: %v", err)
	}
	want := []neighEvent{
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.50"), added: true},
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("2001:db8:10::50"), added: true},
	}
	if got := sink.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("DumpSVI events = %+v, want %+v", got, want)
	}
	if err := w.DumpSVI(999); err == nil {
		t.Error("DumpSVI on unregistered SVI: expected error, got nil")
	}
}

// TestNeighWatcher_KernelNetns verifies real netlink ARP/ND learning,
// NUD_PERMANENT loop-guard filtering, and delete notifications inside an
// isolated Linux network namespace. Requires root.
func TestNeighWatcher_KernelNetns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (network namespace)")
	}
	inTestNetns(t)

	br := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "nw-br100"}}
	if err := netlink.LinkAdd(br); err != nil {
		t.Fatalf("LinkAdd bridge: %v", err)
	}
	if err := netlink.LinkSetUp(br); err != nil {
		t.Fatalf("LinkSetUp bridge: %v", err)
	}
	brLink, err := netlink.LinkByName("nw-br100")
	if err != nil {
		t.Fatalf("LinkByName: %v", err)
	}
	sviIdx := brLink.Attrs().Index

	w := NewNeighWatcher(zap.NewNop())
	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)
	w.RegisterSVI(sviIdx, 100, []netip.Addr{netip.MustParseAddr("10.10.0.1")}, net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00})
	if err := w.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer w.Stop()

	dynMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x01, 0x01}
	permMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x01, 0x02}

	// Add NUD_PERMANENT neighbor first (must be ignored by loop guard).
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_PERMANENT,
		IP: net.ParseIP("10.10.0.99"), HardwareAddr: permMAC,
	}); err != nil {
		t.Fatalf("NeighAdd permanent: %v", err)
	}
	// Add dynamic IPv4 + IPv6 neighbors (NUD_REACHABLE).
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("10.10.0.10"), HardwareAddr: dynMAC,
	}); err != nil {
		t.Fatalf("NeighAdd IPv4: %v", err)
	}
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE,
		IP: net.ParseIP("2001:db8:10::10"), HardwareAddr: dynMAC,
	}); err != nil {
		t.Fatalf("NeighAdd IPv6: %v", err)
	}

	waitForEvent := func(want neighEvent) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if slices.Contains(sink.snapshot(), want) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %+v; got %+v", want, sink.snapshot())
	}

	waitForEvent(neighEvent{bdID: 100, mac: dynMAC.String(), ip: netip.MustParseAddr("10.10.0.10"), added: true})
	waitForEvent(neighEvent{bdID: 100, mac: dynMAC.String(), ip: netip.MustParseAddr("2001:db8:10::10"), added: true})

	// Delete the dynamic IPv4 neighbor and verify delete event arrives.
	if err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex: sviIdx, Family: unix.AF_INET, IP: net.ParseIP("10.10.0.10"),
	}); err != nil {
		t.Fatalf("NeighDel IPv4: %v", err)
	}
	waitForEvent(neighEvent{bdID: 100, mac: dynMAC.String(), ip: netip.MustParseAddr("10.10.0.10"), added: false})

	for _, ev := range sink.snapshot() {
		if ev.ip == netip.MustParseAddr("10.10.0.99") {
			t.Fatalf("NUD_PERMANENT entry leaked into NeighSink: %+v", ev)
		}
	}
}

func TestNeighWatcher_StaticReplacementAndNoarpDeleteAndDumpSerialization(t *testing.T) {
	const sviIdx = 55
	hostMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x10, 0x01}
	ipA := net.ParseIP("10.10.0.60")
	ipB := net.ParseIP("10.10.0.61")

	w := NewNeighWatcher(zap.NewNop())
	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)
	w.RegisterSVI(sviIdx, 100, nil, nil)

	// 1. Dynamic host replaced with NUD_PERMANENT must emit delete (loop guard).
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: ipA, HardwareAddr: hostMAC},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_PERMANENT, IP: ipA, HardwareAddr: hostMAC},
	})

	// 2. Dynamic host deleted with NUD_NOARP (kernel neigh_flush_dev) must emit delete.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: ipB, HardwareAddr: hostMAC},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_NOARP, IP: ipB},
	})

	want := []neighEvent{
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.60"), added: true},
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.60"), added: false},
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.61"), added: true},
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.61"), added: false},
	}
	if got := sink.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("static/noarp transitions = %+v, want %+v", got, want)
	}

	// 3. DumpSVI must hold notifyMu across neighList + replay so a concurrent
	//    RTM_DELNEIGH arriving during the dump runs AFTER replay (final state: deleted).
	delStarted := make(chan struct{})
	delDone := make(chan struct{})
	ipC := net.ParseIP("10.10.0.62")
	w.neighList = func(linkIndex, family int) ([]netlink.Neigh, error) {
		if family != unix.AF_INET {
			return nil, nil
		}
		go func() {
			close(delStarted)
			w.handleNeighUpdate(netlink.NeighUpdate{
				Type:  unix.RTM_DELNEIGH,
				Neigh: netlink.Neigh{LinkIndex: linkIndex, Family: unix.AF_INET, IP: ipC},
			})
			close(delDone)
		}()
		<-delStarted
		time.Sleep(15 * time.Millisecond)
		return []netlink.Neigh{{
			LinkIndex: linkIndex, Family: unix.AF_INET, State: netlink.NUD_REACHABLE,
			IP: ipC, HardwareAddr: hostMAC,
		}}, nil
	}
	if err := w.DumpSVI(sviIdx); err != nil {
		t.Fatalf("DumpSVI: %v", err)
	}
	<-delDone
	evs := sink.snapshot()
	if len(evs) < 2 {
		t.Fatalf("unexpected events after DumpSVI+del: %+v", evs)
	}
	tail := evs[len(evs)-2:]
	wantTail := []neighEvent{
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.62"), added: true},
		{bdID: 100, mac: hostMAC.String(), ip: netip.MustParseAddr("10.10.0.62"), added: false},
	}
	if !slices.Equal(tail, wantTail) {
		t.Fatalf("DumpSVI/RTM_DELNEIGH ordering = %+v, want %+v (del must land after dump replay)", tail, wantTail)
	}
}

func TestNeighWatcher_ReplayAndDumpPruneMissingNeighbors(t *testing.T) {
	const sviIdx = 56
	macA := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x20, 0x01}
	macB := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x20, 0x02}
	ipA := net.ParseIP("10.10.0.70")
	ipB := net.ParseIP("2001:db8:10::70")

	w := NewNeighWatcher(zap.NewNop())
	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)
	w.RegisterSVI(sviIdx, 100, nil, nil)

	// Learn both IPv4 and IPv6 hosts dynamically.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: ipA, HardwareAddr: macA},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: ipB, HardwareAddr: macB},
	})

	// 1. A failed neighList during replayAll must NOT prune live learned hosts.
	w.neighList = func(_, _ int) ([]netlink.Neigh, error) {
		return nil, context.DeadlineExceeded
	}
	if err := w.replayAll(); err == nil {
		t.Fatal("expected replayAll error on failing neighList")
	}
	if got := len(sink.snapshot()); got != 2 {
		t.Fatalf("failed replayAll wrongly emitted events: %+v", sink.snapshot())
	}

	// 2. replayAll after ENOBUFS where IPv4 host A vanished prunes ONLY A.
	w.neighList = func(_, family int) ([]netlink.Neigh, error) {
		if family == unix.AF_INET6 {
			return []netlink.Neigh{{
				LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: ipB, HardwareAddr: macB,
			}}, nil
		}
		return nil, nil
	}
	if err := w.replayAll(); err != nil {
		t.Fatalf("replayAll: %v", err)
	}
	evs := sink.snapshot()
	wantDelA := neighEvent{bdID: 100, mac: macA.String(), ip: netip.MustParseAddr("10.10.0.70"), added: false}
	if len(evs) != 3 || evs[2] != wantDelA {
		t.Fatalf("replayAll did not prune missing IPv4 host A: %+v", evs)
	}

	// 3. DumpSVI where IPv6 host B also vanished prunes B.
	w.neighList = func(_, _ int) ([]netlink.Neigh, error) { return nil, nil }
	if err := w.DumpSVI(sviIdx); err != nil {
		t.Fatalf("DumpSVI: %v", err)
	}
	evs = sink.snapshot()
	wantDelB := neighEvent{bdID: 100, mac: macB.String(), ip: netip.MustParseAddr("2001:db8:10::70"), added: false}
	if len(evs) != 4 || evs[3] != wantDelB {
		t.Fatalf("DumpSVI did not prune missing IPv6 host B: %+v", evs)
	}
}

func TestNeighWatcher_RegisterSVIWithdrawsNewlyIgnoredAndBDChange(t *testing.T) {
	const sviIdx = 57
	macA := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x30, 0x01}
	macB := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x30, 0x02}
	macC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0x30, 0x03}

	w := NewNeighWatcher(zap.NewNop())
	sink := &fakeNeighSink{}
	w.SetNeighSink(sink)
	w.RegisterSVI(sviIdx, 100,
		[]netip.Addr{netip.MustParseAddr("10.10.0.1")},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x01, 0x00},
	)

	// Learn three hosts: one whose IP will collide with the updated GW IP,
	// one whose MAC will collide with the updated GW MAC, and one unaffected host.
	for _, n := range []netlink.Neigh{
		{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: macA},
		{LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("2001:db8:10::20"), HardwareAddr: macB},
		{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.30"), HardwareAddr: macC},
	} {
		w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: n})
	}
	if got := len(sink.snapshot()); got != 3 {
		t.Fatalf("initial adds = %d, want 3", got)
	}

	// Re-register the SVI with updated ignore IP (10.10.0.10) and ignore MAC (macB).
	// Both matching learned hosts must be withdrawn from the sink; 10.10.0.30 stays.
	w.RegisterSVI(sviIdx, 100, []netip.Addr{netip.MustParseAddr("10.10.0.10")}, macB)

	evs := sink.snapshot()
	wantTail := []neighEvent{
		{bdID: 100, mac: macA.String(), ip: netip.MustParseAddr("10.10.0.10"), added: false},
		{bdID: 100, mac: macB.String(), ip: netip.MustParseAddr("2001:db8:10::20"), added: false},
	}
	if len(evs) != 5 || !slices.Equal(evs[3:], wantTail) {
		t.Fatalf("RegisterSVI ignore update events = %+v, want tail %+v", evs, wantTail)
	}

	// Subsequent RTM_NEWNEIGH for the newly ignored IP/MAC must stay filtered.
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET, State: netlink.NUD_REACHABLE, IP: net.ParseIP("10.10.0.10"), HardwareAddr: macA},
	})
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{LinkIndex: sviIdx, Family: unix.AF_INET6, State: netlink.NUD_REACHABLE, IP: net.ParseIP("2001:db8:10::20"), HardwareAddr: macB},
	})
	if len(sink.snapshot()) != 5 {
		t.Fatalf("newly ignored hosts re-advertised: %+v", sink.snapshot())
	}

	// Changing bdID withdraws remaining delivered hosts against the old bdID (100).
	w.RegisterSVI(sviIdx, 200, nil, nil)
	evs = sink.snapshot()
	wantBDChangeDel := neighEvent{bdID: 100, mac: macC.String(), ip: netip.MustParseAddr("10.10.0.30"), added: false}
	if len(evs) != 6 || evs[5] != wantBDChangeDel {
		t.Fatalf("RegisterSVI bdID change events = %+v, want final %+v", evs, wantBDChangeDel)
	}
}
