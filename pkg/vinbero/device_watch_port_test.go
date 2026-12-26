package vinbero

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeMACForgetter records the ports each ForgetPortMACs call selected out
// of probe.
type fakeMACForgetter struct {
	probe []uint32
	calls [][]uint32
	err   error // returned by the next call
	// circuitProbe and circuitCalls are the same for ForgetCircuitMACs.
	circuitProbe []circuitBD
	circuitCalls [][]circuitBD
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

// ForgetCircuitMACs records the circuits of circuitProbe that gone selected.
func (f *fakeMACForgetter) ForgetCircuitMACs(gone func(bdID uint16, oif uint32) bool) (int, error) {
	var picked []circuitBD
	for _, c := range f.circuitProbe {
		if gone(c.bd, c.ifindex) {
			picked = append(picked, c)
		}
	}
	f.circuitCalls = append(f.circuitCalls, picked)
	return len(picked), nil
}

func newPortLossVinbero(t *testing.T) (*Vinbero, *fakeL2Maps, *fakeMACForgetter) {
	t.Helper()
	l2Maps := &fakeL2Maps{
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

// A circuit removed over the API takes along the MACs learned on it in its
// bridge domain, and a flush those of every circuit it removed; the port
// keeps running, so no loss of the port would remove them. A failed delete
// removes none.
func TestRemovedCircuitsForgetTheirMACs(t *testing.T) {
	v, l2Maps, f := newPortLossVinbero(t)
	v.l2.forgetMACs = v.forgetCircuitMACs
	f.circuitProbe = []circuitBD{{7, 100}, {7, 200}, {8, 100}}

	l2Maps.failDel = true
	if err := v.l2.Delete(7, 10); err == nil {
		t.Fatal("the injected delete failure was not returned")
	}
	l2Maps.failDel = false
	if err := v.l2.Delete(7, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := v.l2.Flush(); err != nil {
		t.Fatal(err)
	}
	want := [][]circuitBD{{{7, 100}}, {{7, 200}}}
	if !reflect.DeepEqual(f.circuitCalls, want) {
		t.Errorf("forgot %v, want %v", f.circuitCalls, want)
	}
}
