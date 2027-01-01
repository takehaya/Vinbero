package vinbero

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"
)

// fakeMACForgetter records the ports each ForgetPortMACs call selected out
// of probe.
type fakeMACForgetter struct {
	probe []uint32
	calls [][]uint32
	err   error // returned by the next call
}

func (f *fakeMACForgetter) ForgetPortMACs(lost func(uint32) bool) (int, error) {
	var picked []uint32
	for _, p := range f.probe {
		if lost(p) {
			picked = append(picked, p)
		}
	}
	f.calls = append(f.calls, picked)
	err := f.err
	f.err = nil
	return len(picked), err
}

func newPortLossVinbero(t *testing.T) (*Vinbero, *fakeL2Maps, *fakeMACForgetter) {
	t.Helper()
	l2Maps := &fakeL2Maps{
		ids: map[circuitKey]uint32{},
		entries: map[circuitKey]bpf.HeadendEntry{
			{ifindex: 7, vlan: 10}: {BdId: 100},
			{ifindex: 7, vlan: 20}: {BdId: 200},
		},
		esi: map[circuitKey][bpf.ESILen]byte{},
	}
	v := newWatchTestVinbero(l2Maps, &fakeL2Store{})
	// ac7 carries the circuits; eth8 has XDP on it but no circuit, and
	// eth9 has neither.
	ops := newFakeLinkOps()
	v.devOps = ops
	for name, ifindex := range map[string]int{"ac7": 7, "eth8": 8} {
		xdp, tc := fmt.Sprintf("xdp:%d", ifindex), fmt.Sprintf("tc:%d", ifindex)
		ops.open[xdp], ops.open[tc] = 1, 1
		v.putAttachedLocked(&deviceAttachment{
			Device: Device{Name: name, Ifindex: ifindex},
			xdp:    &fakeLink{ops: ops, name: xdp},
			tc:     &fakeLink{ops: ops, name: tc},
		})
	}
	f := &fakeMACForgetter{probe: []uint32{7, 8, 9}}
	v.portFDB.Store(&portMACs{f})
	return v, l2Maps, f
}

func portUpdate(typ uint16, name string, index int, flags uint32) netlink.LinkUpdate {
	u := linkUpdate(unix.AF_UNSPEC, typ, name, index)
	u.Attrs().RawFlags = flags
	return u
}

const portUp = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP

// linkState is a lookup whose interfaces have the given flags now.
func linkState(flags map[int]uint32) *countingLinkLookup {
	h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{}}
	names := map[int]string{7: "ac7", 8: "eth8", 9: "eth9"}
	for index, f := range flags {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: names[index], Index: index, RawFlags: f}}
		h.byName[names[index]] = l
		h.byIndex[index] = l
	}
	return h
}

// deliver hands u to the link watcher as its loop does when no other
// update waits.
func deliver(v *Vinbero, h linkLookup, u netlink.LinkUpdate) {
	v.handleLinkUpdate(h, u)
	v.flushLostPorts(h, false)
}

// A burst of losses (a switch that restarts) costs one scan of fdb_map.
func TestLinkWatcherForgetsABurstOfLossesInOneScan(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: unix.IFF_UP, 8: unix.IFF_UP})
	v.handleLinkUpdate(h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	v.handleLinkUpdate(h, portUpdate(unix.RTM_NEWLINK, "eth8", 8, unix.IFF_UP))
	v.flushLostPorts(h, false)
	if len(f.calls) != 1 || !slices.Equal(slices.Sorted(slices.Values(f.calls[0])), []uint32{7, 8}) {
		t.Fatalf("calls = %v, want one for ports 7 and 8", f.calls)
	}
}

// An attached port that stops running has its learned MACs forgotten once
// per loss, whether its carrier went or it was set down; an interface
// without XDP has none.
func TestLinkWatcherForgetsTheMACsOfAStoppedCircuit(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: portUp, 9: unix.IFF_UP})

	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, portUp))
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "eth9", 9, unix.IFF_UP))
	if len(f.calls) != 0 {
		t.Fatalf("a running port or one without XDP was flushed: %v", f.calls)
	}
	h = linkState(map[int]uint32{7: unix.IFF_UP})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP)) // carrier lost
	h = linkState(map[int]uint32{7: 0})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, 0)) // then set down
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Fatalf("calls after the loss = %v, want one for port 7", f.calls)
	}
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, portUp))
	h = linkState(map[int]uint32{7: unix.IFF_UP})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	if !slices.EqualFunc(f.calls, [][]uint32{{7}, {7}}, slices.Equal) {
		t.Errorf("calls after a second loss = %v, want a second one for port 7", f.calls)
	}
}

// A notification that the port stopped, read after it runs again, flushes
// nothing: the MACs it learned since stay.
func TestLinkWatcherIgnoresALateLossOfACircuit(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: portUp})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	if len(f.calls) != 0 {
		t.Fatalf("a port that runs again was flushed: %v", f.calls)
	}
}

// A deleted circuit's MACs go with its headend_l2 entries.
func TestLinkWatcherForgetsTheMACsOfADeletedCircuit(t *testing.T) {
	v, l2Maps, f := newPortLossVinbero(t)
	h := &countingLinkLookup{byName: map[string]netlink.Link{}, byIndex: map[int]netlink.Link{}}
	deliver(v, h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac7", 7))
	if len(l2Maps.entries) != 0 {
		t.Fatalf("headend_l2 entries left: %+v", l2Maps.entries)
	}
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Errorf("calls = %v, want one for port 7", f.calls)
	}
}

// A circuit deleted before the FDB watcher runs (at start, with pinned
// maps) has its MACs forgotten by a later sweep, once.
func TestLinkSweepForgetsTheMACsOfACircuitDeletedBeforeTheWatcher(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	v.portFDB.Store(nil)
	h := linkState(map[int]uint32{8: portUp})
	v.sweepLinks(h) // prunes ac7's circuits, with no watcher yet
	v.portFDB.Store(&portMACs{f})
	v.sweepLinks(h)
	v.sweepLinks(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Errorf("calls = %v, want one for port 7", f.calls)
	}
}

// A circuit deleted after it stopped running is not scanned for again: it
// learned nothing since its MACs were forgotten.
func TestLinkWatcherForgetsAStoppedCircuitOnceWhenItIsDeleted(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: 0})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, 0))
	h = linkState(nil)
	deliver(v, h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac7", 7))
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Errorf("calls = %v, want one for port 7", f.calls)
	}
}

// The sweep catches a loss the subscription missed, once, and a circuit
// that runs again is flushed again on its next loss.
func TestLinkSweepForgetsTheMACsOfAStoppedCircuit(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	down := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ac7", Index: 7, RawFlags: unix.IFF_UP}}
	other := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth9", Index: 9}}
	running := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth8", Index: 8, RawFlags: portUp}}
	h := &countingLinkLookup{
		byName:  map[string]netlink.Link{"ac7": down, "eth8": running, "eth9": other},
		byIndex: map[int]netlink.Link{7: down, 8: running, 9: other},
	}
	v.sweepLinks(h)
	v.sweepLinks(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Fatalf("calls = %v, want one for port 7", f.calls)
	}
	down.RawFlags = portUp
	v.sweepLinks(h)
	down.RawFlags = unix.IFF_UP
	v.sweepLinks(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}, {7}}, slices.Equal) {
		t.Errorf("calls = %v, want a second one for port 7", f.calls)
	}
}

// A new subscription counts no port as flushed: the notifications it missed
// may hide a port that ran again, learned MACs and stopped once more.
func TestLinkResubscribeFlushesAPortRecordedAsFlushed(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: unix.IFF_UP, 8: portUp})
	v.lostPorts = map[uint32]struct{}{7: {}}
	v.resubscribed(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Errorf("calls = %v, want one for port 7", f.calls)
	}
}

// A port that stops before the FDB watcher runs is flushed once it does.
func TestLinkWatcherFlushesAStopBeforeTheWatcherOnceItRuns(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	v.portFDB.Store(nil)
	h := linkState(map[int]uint32{7: unix.IFF_UP})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	v.portFDB.Store(&portMACs{f})
	v.flushLostPorts(h, false)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Errorf("calls = %v, want one for port 7", f.calls)
	}
}

// After a failed flush, notifications do not scan again: the sweep retries
// the deleted port and finds the stopped one by its state.
func TestLinkWatcherRetriesAFailedFlushAtTheSweep(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	f.err = errors.New("bridge FDB unknown")
	h := linkState(map[int]uint32{7: unix.IFF_UP})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "ac7", 7, unix.IFF_UP))
	if !slices.EqualFunc(f.calls, [][]uint32{{7}}, slices.Equal) {
		t.Fatalf("calls = %v, want only the failed one", f.calls)
	}
	v.sweepLinks(h)
	v.sweepLinks(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}, {7}}, slices.Equal) {
		t.Errorf("calls = %v, want the sweep to retry port 7 once", f.calls)
	}
}

// A deleted circuit whose flush failed is retried by the sweep, and a sweep
// with nothing left to retry lets the next loss be flushed at once.
func TestLinkWatcherRetriesAFailedFlushOfADeletedCircuit(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	f.err = errors.New("bridge FDB unknown")
	h := linkState(map[int]uint32{8: portUp})
	deliver(v, h, linkUpdate(unix.AF_UNSPEC, unix.RTM_DELLINK, "ac7", 7))
	v.sweepLinks(h)
	if !slices.EqualFunc(f.calls, [][]uint32{{7}, {7}}, slices.Equal) {
		t.Fatalf("calls = %v, want the failed one and the sweep's", f.calls)
	}
	f.err = errors.New("again")
	h = linkState(map[int]uint32{8: unix.IFF_UP})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "eth8", 8, unix.IFF_UP)) // fails
	h = linkState(map[int]uint32{8: portUp})
	deliver(v, h, portUpdate(unix.RTM_NEWLINK, "eth8", 8, portUp))
	v.sweepLinks(h) // nothing left
	deliver(v, linkState(map[int]uint32{8: unix.IFF_UP}), portUpdate(unix.RTM_NEWLINK, "eth8", 8, unix.IFF_UP))
	if n := len(f.calls); n != 4 || !slices.Equal(f.calls[3], []uint32{8}) {
		t.Errorf("calls = %v, want the last loss of port 8 flushed at once", f.calls)
	}
}

type sweepESRoutes struct {
	export.EVPNAdvertiser
	adds, withdrawals int
}

func (r *sweepESRoutes) PushEVPNEthernetSegment(context.Context, bgp.EVPNRoute) error {
	r.adds++
	return nil
}
func (r *sweepESRoutes) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error {
	r.withdrawals++
	return nil
}

func TestLinkSweepRepairsMissedDFChanges(t *testing.T) {
	v, m, _ := newPortLossVinbero(t)
	id := [10]byte{0, 1, 2, 3, 4, 5, 6}
	m.esi[circuitKey{7, 10}] = id
	m.esi[circuitKey{7, 20}] = id
	ac := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ac7", Index: 7, RawFlags: portUp}}
	other := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth8", Index: 8, RawFlags: portUp}}
	h := &countingLinkLookup{byName: map[string]netlink.Link{"ac7": ac, "eth8": other}, byIndex: map[int]netlink.Link{7: ac, 8: other}}
	r := new(sweepESRoutes)
	e := export.NewEVPNExporter(r, nil, nil, "fc00::1", zap.NewNop())
	if err := v.l2.setCircuitSink(e, h.LinkList, h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	if err := e.EnableES(id, "65000:1", netip.MustParseAddr("fc00::1").As16()); err != nil {
		t.Fatal(err)
	}
	ac.RawFlags = unix.IFF_UP
	v.sweepLinks(h)
	v.sweepLinks(h)
	if r.adds != 1 || r.withdrawals != 1 || e.DFLinkStatus(id).Running != 0 {
		t.Fatalf("missed down: %+v", r)
	}
	ac.RawFlags = portUp
	v.sweepLinks(h)
	v.sweepLinks(h)
	if r.adds != 2 || r.withdrawals != 1 || e.DFLinkStatus(id).Running != 2 {
		t.Fatalf("missed up: %+v", r)
	}
}

// Run the actual subscription loop with no notifications. The minute dump
// cannot repair any of these transitions while the virtual clock advances.
func TestDFPollClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, m, f := newPortLossVinbero(t)
		h := linkState(map[int]uint32{7: portUp, 8: portUp})
		r := new(sweepESRoutes)
		e := export.NewEVPNExporter(r, nil, nil, "fc00::1", zap.NewNop())
		updates, done := make(chan netlink.LinkUpdate), make(chan struct{})
		// Wait synchronizes completed polls with assertions. The watcher
		// reads the next sample independently on its own timer.
		var calls, flags atomic.Uint32
		flags.Store(portUp)
		watch := dfLookup{h, func(i int) (netlink.Link, error) {
			calls.Add(1)
			if i != 7 {
				t.Errorf("polled unrelated port %d", i)
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: i, Name: "ac7", RawFlags: flags.Load()}}, nil
		}}
		go v.watchOnce(watch, updates, make(chan struct{}), done)
		defer func() { close(done); close(updates); synctest.Wait() }()
		synctest.Wait()
		if err := v.l2.setCircuitSink(e, h.LinkList, h.LinkByIndex); err != nil {
			t.Fatal(err)
		}
		tick := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
		idle := func() {
			t.Helper()
			synctest.Wait()
			before := calls.Load()
			tick(3 * time.Second)
			if v.l2.pollTick() != nil || before != calls.Load() {
				t.Fatalf("idle poll clock or lookups: %d -> %d", before, calls.Load())
			}
		}
		idle() // only single-homed circuits
		port := LinkID{Name: "ac7", Ifindex: 7}
		v.l2.linkByIndex = func(uint32) (LinkID, bool, error) { return port, true, nil }
		put := func(vid, bd uint16) {
			if err := v.l2.create(circuitOn(port, vid, bd, esi1), h.LinkByIndex); err != nil {
				t.Fatal(err)
			}
		}
		put(10, 0)
		idle() // ESI on a point-to-point circuit
		put(10, 100)
		put(20, 200)
		if err := e.EnableES(esi1, "65000:1", netip.MustParseAddr("fc00::1").As16()); err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		flags.Store(unix.IFF_UP)
		tick(999 * time.Millisecond)
		if calls.Load() != before {
			t.Fatal("early poll")
		}
		tick(time.Millisecond)
		if r.withdrawals != 1 || len(f.calls) != 1 || !slices.Equal(f.calls[0], []uint32{7}) || e.DFLinkStatus(esi1).Running != 0 {
			t.Fatalf("missed DOWN: %+v, flushes %v", r, f.calls)
		}
		tick(time.Second)
		if len(f.calls) != 1 || r.withdrawals != 1 {
			t.Fatal("repeated cleanup")
		}
		flags.Store(portUp)
		before = calls.Load()
		tick(time.Second)
		if r.adds != 2 || calls.Load() != before+1 || e.DFLinkStatus(esi1).Running != 2 {
			t.Fatalf("missed UP or duplicate lookups: %+v, calls %d", r, calls.Load()-before)
		}
		if err := v.l2.Delete(7, 10); err != nil {
			t.Fatal(err)
		}
		if v.l2.pollTick() == nil {
			t.Fatal("lost second reference")
		}
		put(20, 0)
		idle()
		put(20, 200)
		if err := v.l2.SetCircuitSink(nil); err != nil {
			t.Fatal(err)
		}
		idle()
		if len(m.entries) != 1 || h.listCalls != 2 {
			t.Fatal("unexpected pruning or extra dump")
		}
	})
}

type dfLookup struct {
	*countingLinkLookup
	lookup func(int) (netlink.Link, error)
}

func (h dfLookup) LinkByIndex(index int) (netlink.Link, error) { return h.lookup(index) }

func TestDFPollRotation(t *testing.T) {
	v, m, _ := newPortLossVinbero(t)
	h := linkState(nil)
	for i := uint32(100); i < 229; i++ {
		for _, vid := range []uint16{10, 20} {
			k := circuitKey{i, vid}
			m.entries[k], m.esi[k] = bpf.HeadendEntry{BdId: 100}, esi1
		}
		h.byIndex[int(i)] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: int(i), Name: fmt.Sprint(i), RawFlags: portUp}}
	}
	if err := v.l2.setCircuitSink(&bootCircuitSink{}, h.LinkList, h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	seen := map[int]int{}
	for pass := 1; pass <= 3; pass++ {
		v.pollDFPorts(dfLookup{h, func(i int) (netlink.Link, error) {
			if i < 100 || seen[i] == pass {
				t.Fatalf("ineligible or repeated port %d", i)
			}
			seen[i] = pass
			return h.LinkByIndex(i)
		}})
		if len(seen) != min(pass*64, 129) || h.indexCalls != pass*64 {
			t.Fatalf("pass %d: %d ports in %d lookups", pass, len(seen), h.indexCalls)
		}
	}
	if _, err := v.l2.Flush(); err != nil || v.l2.pollTick() != nil {
		t.Fatalf("flush: %v", err)
	}
}

type unreadableXDP struct{ *fakeLinkOps }

func (*unreadableXDP) xdpLinkOn(link.Link, int) (bool, error) {
	return false, unix.EINTR
}

func TestDFPollStaleSample(t *testing.T) {
	v, m, f := newPortLossVinbero(t)
	m.esi[circuitKey{7, 10}] = esi1
	h := linkState(map[int]uint32{7: portUp})
	r := new(sweepESRoutes)
	e := export.NewEVPNExporter(r, nil, nil, "fc00::1", zap.NewNop())
	start := func() {
		if err := v.l2.setCircuitSink(e, h.LinkList, h.LinkByIndex); err != nil {
			t.Fatal(err)
		}
	}
	start()
	if err := e.EnableES(esi1, "65000:1", netip.MustParseAddr("fc00::1").As16()); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{unix.EINTR, netlink.ErrDumpInterrupted} {
		v.pollDFPorts(dfLookup{h, func(int) (netlink.Link, error) { return nil, err }})
	}
	down := linkState(map[int]uint32{7: 0})
	// Without an XDP link a different name or MAC may be ifindex reuse.
	attached := v.byIfindex[7]
	delete(v.byIfindex, 7)
	down.byIndex[7].Attrs().Name = "other"
	v.pollDFPorts(down)
	withoutXDP := *attached
	withoutXDP.xdp = nil
	v.byIfindex[7] = &withoutXDP
	v.pollDFPorts(down)
	down.byIndex[7].Attrs().Name = "ac7"
	down.byIndex[7].Attrs().HardwareAddr = macB
	v.pollDFPorts(down)
	down.byIndex[7].Attrs().HardwareAddr = nil
	v.byIfindex[7] = attached
	ops := v.devOps.(*fakeLinkOps)
	v.devOps = &unreadableXDP{ops}
	v.pollDFPorts(down)
	v.devOps = ops
	ops.reused = map[int]bool{7: true}
	v.pollDFPorts(down)
	delete(ops.reused, 7)
	v.pollDFPorts(dfLookup{h, func(i int) (netlink.Link, error) {
		// A new attachment can also have a working XDP link.
		replacement := *v.byIfindex[i]
		v.putAttachedLocked(&replacement)
		return down.LinkByIndex(i)
	}})
	v.pollDFPorts(dfLookup{h, func(i int) (netlink.Link, error) {
		start() // same key and device, new generation
		return down.LinkByIndex(i)
	}})
	for _, err := range []error{nil, unix.EINTR} {
		calls := 0
		v.pollDFPorts(dfLookup{h, func(i int) (netlink.Link, error) {
			calls++
			if calls == 1 {
				return nil, netlink.LinkNotFoundError{}
			}
			return h.byIndex[i], err
		}})
		if calls != 2 {
			t.Fatalf("confirmation calls %d", calls)
		}
	}
	if r.withdrawals != 0 || len(f.calls) != 0 || len(m.entries) != 2 || e.DFLinkStatus(esi1).Running != 1 {
		t.Fatalf("changed state on stale or interrupted sample: %+v, MACs %v, circuits %v", r, f.calls, m.entries)
	}
	misses := 0
	v.pollDFPorts(dfLookup{h, func(int) (netlink.Link, error) {
		misses++
		if misses == 2 {
			start()
		}
		return nil, netlink.LinkNotFoundError{}
	}})
	if len(m.entries) != 2 || len(f.calls) != 0 {
		t.Fatal("late confirmation removed a new generation")
	}
	v.pollDFPorts(linkState(nil))
	if len(m.entries) != 0 || len(f.calls) != 1 || v.l2.pollTick() != nil || e.DFLinkStatus(esi1).Total != 0 {
		t.Fatalf("confirmed deletion left circuits %v, MAC flushes %v", m.entries, f.calls)
	}
}

func TestDFPollDeleteBackoff(t *testing.T) {
	v, m, f := newPortLossVinbero(t)
	core, logs := observer.New(zap.WarnLevel)
	v.logger = zap.New(core)
	m.esi[circuitKey{7, 10}] = esi1
	m.esi[circuitKey{7, 20}] = esi1
	h := linkState(map[int]uint32{7: portUp})
	if err := v.l2.setCircuitSink(&bootCircuitSink{}, h.LinkList, h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	gone := linkState(nil)
	m.failWhere = true
	for range 5 {
		v.pollDFPorts(gone)
	}
	if logs.Len() != 1 || len(f.calls) != 1 {
		t.Fatalf("repeated cleanup of missing port: warnings=%d scans=%v", logs.Len(), f.calls)
	}
	m.failWhere = false
	v.pollDFPorts(gone)
	if len(m.entries) != 2 {
		t.Fatal("poll retried before the sweep")
	}
	// A successful lookup of the same device ends the backoff. Its
	// next disappearance should trigger a fresh deletion attempt.
	v.pollDFPorts(h)
	m.failWhere = true
	v.pollDFPorts(gone)
	if logs.Len() != 2 || len(f.calls) != 2 {
		t.Fatalf("cleanup still deferred after reappearance: warnings=%d scans=%v", logs.Len(), f.calls)
	}
	m.failWhere = false
	v.pruneHeadendL2(gone, nil)
	if len(m.entries) != 0 || v.l2.pollTick() != nil {
		t.Fatal("sweep did not finish the deletion")
	}
}

func TestDFPollRename(t *testing.T) {
	v, _, f := newPortLossVinbero(t)
	h := linkState(map[int]uint32{7: portUp})
	e := export.NewEVPNExporter(new(sweepESRoutes), nil, nil, "fc00::1", zap.NewNop())
	if err := v.l2.setCircuitSink(e, h.LinkList, h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	a := h.byIndex[7].Attrs()
	v.l2.linkByIndex = func(uint32) (LinkID, bool, error) {
		return LinkID{Ifindex: 7, Name: a.Name}, true, nil
	}
	// The create raced a rename. Keep the name confirmed by the book.
	if err := v.l2.create(circuitOn(LinkID{Ifindex: 7, Name: "old"}, 10, 100, esi1), h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	check := func(running uint32) {
		t.Helper()
		p := v.l2.nextDFPorts()[0]
		if p.name != a.Name || p.mac != string(a.HardwareAddr) || e.DFLinkStatus(esi1).Running != running {
			t.Fatalf("poll identity %+v, running=%d", p, e.DFLinkStatus(esi1).Running)
		}
	}
	check(1)
	a.Name, a.RawFlags = "new", 0
	v.pollDFPorts(h)
	check(0)
	a.HardwareAddr, a.RawFlags = macB, portUp
	v.pollDFPorts(h)
	check(1)
	if len(f.calls) != 1 {
		t.Fatalf("missed loss during rename: %v", f.calls)
	}
}

func TestDFPollGeneration(t *testing.T) {
	v, m, _ := newPortLossVinbero(t)
	m.esi[circuitKey{7, 10}] = esi1
	h := linkState(map[int]uint32{7: portUp})
	if err := v.l2.setCircuitSink(&bootCircuitSink{}, h.LinkList, h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	port := LinkID{Ifindex: 7, Name: "ac7"}
	v.l2.linkByIndex = func(uint32) (LinkID, bool, error) { return port, true, nil }
	old := v.l2.nextDFPorts()[0]
	check := func() {
		t.Helper()
		if v.l2.applyPortSample(old, h.byIndex[7].Attrs(), true) {
			t.Fatal("accepted sample from before circuit change")
		}
		old = v.l2.nextDFPorts()[0]
	}
	if err := v.l2.create(circuitOn(port, 20, 200, esi1), h.LinkByIndex); err != nil {
		t.Fatal(err)
	}
	check()
	if err := v.l2.Delete(7, 20); err != nil {
		t.Fatal(err)
	}
	check()
	port.Name = "renamed"
	v.l2.follow(port)
	check()
	if old.name != port.Name {
		t.Fatal("notification did not refresh the poll identity")
	}
}

func TestDFPollUnknownIdentity(t *testing.T) {
	v, m, _ := newPortLossVinbero(t)
	m.esi[circuitKey{7, 10}] = esi1
	delete(v.byIfindex, 7)
	if err := v.l2.setCircuitSink(&bootCircuitSink{},
		func() ([]netlink.Link, error) { return nil, netlink.ErrDumpInterrupted },
		func(int) (netlink.Link, error) { return nil, unix.EINTR }); err != nil {
		t.Fatal(err)
	}
	h := linkState(map[int]uint32{7: portUp})
	h.byIndex[7].Attrs().HardwareAddr = macA
	v.pollDFPorts(h)
	if p := v.l2.nextDFPorts()[0]; p.name != "ac7" || p.mac != string(macA) {
		t.Fatalf("first successful lookup left stale identity: %+v", p)
	}
}
