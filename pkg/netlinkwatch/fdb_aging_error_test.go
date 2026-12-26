package netlinkwatch

import (
	"errors"
	"net"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// failingAgeOps fails both aging passes; the other map operations behave as
// the fake does.
type failingAgeOps struct {
	*fakeFdbMapOps
	err error
}

func (f *failingAgeOps) AgeFdbEntries(uint64, func(bpf.FdbKey) bool) ([]bpf.AgedFdbEntry, int, error) {
	return nil, 0, f.err
}

func (f *failingAgeOps) AgeLocalFdbEntries(uint64, func(uint16) bool, func(bpf.FdbKey) bool) ([]bpf.AgedFdbEntry, int, error) {
	return nil, 0, f.err
}

type deleteErrOps struct {
	*fakeFdbMapOps
	err error
}

func (d *deleteErrOps) DeleteLearnedFdb(uint16, net.HardwareAddr, uint32) error { return d.err }

type listErrOps struct {
	*fakeFdbMapOps
	err error
}

func (l *listErrOps) ListLocalDynamicFdb(uint16) (map[uint16][]net.HardwareAddr, error) {
	return nil, l.err
}

type countingFdbMapOps struct {
	*fakeFdbMapOps
	ageLocalCalls int
	listCalls     int
	agedLocal     []bpf.AgedFdbEntry // what the local aging calls removed
}

func (c *countingFdbMapOps) AgeLocalFdbEntries(maxAgeNs uint64, inBD func(uint16) bool, keep func(bpf.FdbKey) bool) ([]bpf.AgedFdbEntry, int, error) {
	c.ageLocalCalls++
	aged, entries, err := c.fakeFdbMapOps.AgeLocalFdbEntries(maxAgeNs, inBD, keep)
	c.agedLocal = append(c.agedLocal, aged...)
	return aged, entries, err
}

func (c *countingFdbMapOps) ListLocalDynamicFdb(bdID uint16) (map[uint16][]net.HardwareAddr, error) {
	c.listCalls++
	return c.fakeFdbMapOps.ListLocalDynamicFdb(bdID)
}

// With no MAC consumer there is nothing to re-announce, so reconciliation
// must not read the local FDB.
func TestReconcileSkipsTheMapWithoutSinks(t *testing.T) {
	ops := &countingFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{}}
	w := &FDBWatcher{mapOps: ops, logger: zap.NewNop(), done: make(chan struct{})}
	w.reconcileLocalMACs(&bridgeFDB{bds: map[uint16]struct{}{}})
	if ops.listCalls != 0 {
		t.Errorf("reconciliation read the local FDB %d times with no sinks", ops.listCalls)
	}
}

// Without an xdp-mode BD, a tc-mode bridge or a MAC consumer, the local aging
// pass has nothing to age or announce and must not touch the maps or the
// kernel.
func TestAgeLocalIsIdleWithoutXDPBDsOrSinks(t *testing.T) {
	ops := &countingFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{}}
	w := &FDBWatcher{
		mapOps:  ops,
		logger:  zap.NewNop(),
		allowed: make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) {
			t.Error("an idle aging pass dumped the bridge FDB")
			return nil, nil
		},
		done: make(chan struct{}),
	}
	w.ageLocal(uint64(localAgingDefault))
	if ops.ageLocalCalls != 0 {
		t.Errorf("an idle aging pass ran %d BPF aging calls", ops.ageLocalCalls)
	}
}

// A tc-mode bridge alone keeps the pass going, with no MAC consumer and no
// route applier (vinberod without BGP): a local MAC whose bridge entry
// expired while XDP still saw it is kept by the event handler and must age
// here once XDP stops seeing it.
func TestAgeLocalRunsForATCBridgeWithoutBGP(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x70}
	ops := &countingFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{
		aged: []bpf.AgedFdbEntry{{BDID: 10, MAC: mac}},
	}}
	w := &FDBWatcher{
		mapOps:    ops,
		logger:    zap.NewNop(),
		allowed:   map[int]uint16{5: 10},
		neighList: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		done:      make(chan struct{}),
	}
	w.ageLocal(uint64(localAgingDefault))
	if ops.ageLocalCalls != 1 || len(ops.agedLocal) != 1 || ops.agedLocal[0].BDID != 10 {
		t.Errorf("aging calls %d, aged %+v with a tc-mode bridge registered; want 1 call aging the MAC of BD 10", ops.ageLocalCalls, ops.agedLocal)
	}
}

// A route applier that waits on local MACs going away keeps the pass going
// without an xdp-mode BD or a MAC consumer: its reconciliation is what
// installs an RT2 again once the data plane turned the local MAC remote.
func TestAgeLocalRunsForAClaimer(t *testing.T) {
	ops := &countingFdbMapOps{fakeFdbMapOps: &fakeFdbMapOps{}}
	w := &FDBWatcher{
		mapOps:    ops,
		logger:    zap.NewNop(),
		allowed:   make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		done:      make(chan struct{}),
	}
	c := &fakeClaimer{}
	w.SetLocalMACClaimer(c)
	w.ageLocal(uint64(localAgingDefault))
	if ops.ageLocalCalls != 1 || c.passes != 1 {
		t.Errorf("aging calls %d, reconciliation passes for the claimer %d; want 1 and 1", ops.ageLocalCalls, c.passes)
	}
}

// The aging dump counts only the unicast entries of bridges in tc-mode BDs:
// a multicast FDB entry does not keep a local entry alive, and an entry of a
// bridge outside the watched set is skipped rather than treated as held.
func TestAgingDumpFiltersNonUnicastAndForeignBridges(t *testing.T) {
	multicast := net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}
	foreign := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x60}
	w, ops, sink := newBridgeTestWatcher(t,
		bridgeEntry(multicast, netlink.NUD_REACHABLE),
		netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 20, LinkIndex: 4, HardwareAddr: foreign, State: netlink.NUD_REACHABLE},
	)
	ops.aged = []bpf.AgedFdbEntry{{BDID: 100, MAC: multicast}}
	w.ageAndWithdraw(1e9)
	if len(sink.events) != 1 || sink.events[0].mac != multicast.String() || sink.events[0].added {
		t.Errorf("events = %+v, want only the withdrawal of %s", sink.events, multicast)
	}
}

// An aging pass that fails announces no withdrawal, and the reconciliation
// that follows it still re-announces a local MAC the data plane holds: a
// failed pass must not lose what only the sink knows.
func TestAgingFailureDoesNotStopReconciliation(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x50}
	want := macEvent{bdID: 100, mac: mac.String(), added: true}
	tests := []struct {
		name string
		pass func(*FDBWatcher)
	}{
		{name: "ageAndWithdraw", pass: func(w *FDBWatcher) { w.ageAndWithdraw(1e9) }},
		{name: "ageLocal", pass: func(w *FDBWatcher) { w.ageLocal(uint64(localAgingDefault)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := &fakeMACSink{}
			w, ops := newSinkTestWatcher(sink)
			ops.local = map[uint16][]net.HardwareAddr{100: {mac}}
			w.mapOps = &failingAgeOps{fakeFdbMapOps: ops, err: errors.New("aging failed")}
			tt.pass(w)
			if len(sink.events) != 1 || sink.events[0] != want {
				t.Errorf("events = %+v, want only the re-announcement %+v", sink.events, want)
			}
		})
	}
}

// A failed listing of the local FDB announces nothing; the next successful
// pass announces the MAC, so the failure is not mistaken for an empty map.
func TestReconcileAnnouncesNothingWhenTheListFails(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x51}
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	ops.local = map[uint16][]net.HardwareAddr{100: {mac}}

	w.reconcileLocalMACs(w.dumpBridgeFDB())
	if len(sink.events) != 1 || sink.events[0] != (macEvent{bdID: 100, mac: mac.String(), added: true}) {
		t.Fatalf("successful reconcile = %+v, want one add of %s", sink.events, mac)
	}

	w.mapOps = &listErrOps{fakeFdbMapOps: ops, err: errors.New("list failed")}
	w.reconcileLocalMACs(w.dumpBridgeFDB())
	if len(sink.events) != 1 {
		t.Errorf("a failed listing announced %+v", sink.events[1:])
	}
}
