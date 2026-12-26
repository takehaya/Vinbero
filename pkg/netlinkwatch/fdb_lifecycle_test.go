package netlinkwatch

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netlinksub"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// A watcher created by NewFDBWatcher has no bridge registered (DumpBridge
// rejects an unknown ifindex) and can be stopped without Start having run.
func TestNewFDBWatcherStartsEmpty(t *testing.T) {
	w := NewFDBWatcher(nil, zap.NewNop())
	if err := w.DumpBridge(10); err == nil {
		t.Error("DumpBridge of an unregistered ifindex should fail")
	}
	w.RegisterBridge(10, 100)
	if err := w.DumpBridge(10); err != nil {
		t.Errorf("DumpBridge of a registered bridge without sinks should be a no-op, got %v", err)
	}
	w.Stop()
	w.Stop() // idempotent
}

// An unregistered bridge's FDB updates are dropped; registering it again
// resumes forwarding under the new bd_id.
func TestUnregisterBridgeStopsForwarding(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10}
	add := netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac},
	}

	w.UnregisterBridge(10)
	w.handleNeighUpdate(add)
	if len(ops.created) != 0 || len(sink.events) != 0 {
		t.Fatalf("an unregistered bridge still forwarded: created=%v events=%+v", ops.created, sink.events)
	}

	w.RegisterBridge(10, 100)
	w.handleNeighUpdate(add)
	if len(ops.created) != 1 || len(sink.events) != 1 {
		t.Errorf("re-registration did not resume forwarding: created=%v events=%+v", ops.created, sink.events)
	}
}

// Only AF_BRIDGE updates with a 6-byte unicast MAC describe an FDB entry;
// anything else must reach neither fdb_map nor the MAC sinks.
func TestFDBWatcherIgnoresNonFDBUpdates(t *testing.T) {
	unicast := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x11}
	tests := []struct {
		name  string
		neigh netlink.Neigh
	}{
		{
			name:  "non-bridge family",
			neigh: netlink.Neigh{Family: unix.AF_INET, MasterIndex: 10, LinkIndex: 3, HardwareAddr: unicast},
		},
		{
			name:  "multicast MAC",
			neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}},
		},
		{
			name:  "broadcast MAC",
			neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := &fakeMACSink{}
			w, ops := newSinkTestWatcher(sink)
			w.handleNeighUpdate(netlink.NeighUpdate{Type: unix.RTM_NEWNEIGH, Neigh: tt.neigh})
			if len(ops.created) != 0 || len(sink.events) != 0 {
				t.Errorf("update reached fdb_map (%v) or the sink (%+v)", ops.created, sink.events)
			}
		})
	}
}

// Start returns the subscription error and does not replay the FDB, so a
// caller that ignores the error does not end up with a half-running watcher.
func TestFDBWatcherStartReturnsSubscribeError(t *testing.T) {
	w := &FDBWatcher{
		mapOps:  &fakeFdbMapOps{},
		logger:  zap.NewNop(),
		allowed: make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) {
			t.Error("Start replayed the FDB after its subscription failed")
			return nil, nil
		},
		subscribe: func(chan<- netlink.NeighUpdate, <-chan struct{}, netlink.NeighSubscribeOptions) error {
			return errors.New("no buffer space available")
		},
		done: make(chan struct{}),
	}
	w.RegisterBridge(10, 100)
	if err := w.Start(context.Background()); err == nil {
		t.Fatal("Start should return the subscription error")
	}
	w.Stop()
}

// The subscription forces its receive buffer. Where the kernel does not
// permit that, it subscribes without forcing, then and on every later
// subscription.
func TestFDBWatcherForcesTheReceiveBufferAndFallsBack(t *testing.T) {
	var forced []bool
	w := &FDBWatcher{
		mapOps:    &fakeFdbMapOps{},
		logger:    zap.NewNop(),
		allowed:   make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) { return nil, nil },
		subscribe: func(_ chan<- netlink.NeighUpdate, _ <-chan struct{}, o netlink.NeighSubscribeOptions) error {
			forced = append(forced, o.ReceiveBufferForceSize)
			if o.ReceiveBufferSize != 1<<20 {
				t.Errorf("receive buffer %d, want 1 MiB", o.ReceiveBufferSize)
			}
			if o.ReceiveBufferForceSize {
				return unix.EPERM
			}
			return nil
		},
		done: make(chan struct{}),
	}
	w.subSt = netlinksub.New(w.logger, "FDB")
	for range 2 {
		_, stop, err := w.subscribeFDB()
		if err != nil {
			t.Fatal(err)
		}
		close(stop)
	}
	if want := []bool{true, false, false}; !slices.Equal(forced, want) {
		t.Fatalf("forced per subscribe call = %v, want %v", forced, want)
	}
}

// A bridge registered after Start has its existing FDB synced then. A failed
// listing leaves the bridge registered, so DumpBridge can still replay it
// once the kernel answers again.
func TestRegisterBridgeSyncFailureIsRecoverable(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x20}
	var mu sync.Mutex
	fail := false
	ops := &fakeFdbMapOps{}
	sink := &fakeMACSink{}
	w := &FDBWatcher{
		mapOps:  ops,
		logger:  zap.NewNop(),
		allowed: make(map[int]uint16),
		neighList: func(int, int) ([]netlink.Neigh, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				return nil, errors.New("results may be incomplete or inconsistent")
			}
			return []netlink.Neigh{{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac}}, nil
		},
		subscribe: func(chan<- netlink.NeighUpdate, <-chan struct{}, netlink.NeighSubscribeOptions) error {
			return nil
		},
		done: make(chan struct{}),
	}
	w.SetMACSink(sink)
	w.RegisterBridge(30, 300) // registered before Start: replayed by Start
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()

	mu.Lock()
	fail = true
	mu.Unlock()
	w.RegisterBridge(10, 100)
	if len(ops.created) != 0 {
		t.Fatalf("a failed listing still learned %v", ops.created)
	}

	mu.Lock()
	fail = false
	mu.Unlock()
	if err := w.DumpBridge(10); err != nil {
		t.Fatalf("DumpBridge after the listing recovered: %v", err)
	}
	if len(ops.created) != 1 || ops.created[0] != mac.String() {
		t.Errorf("DumpBridge learned %v, want %s", ops.created, mac)
	}
}

// chanMACSink delivers each notification on a channel, so a test can wait for
// one without polling. The channel is buffered enough for the events a test
// sends.
type chanMACSink struct {
	ch chan macEvent
}

func newChanMACSink() *chanMACSink { return &chanMACSink{ch: make(chan macEvent, 8)} }

func (c *chanMACSink) OnLocalMAC(bdID uint16, mac net.HardwareAddr, added bool) {
	c.ch <- macEvent{bdID: bdID, mac: mac.String(), added: added}
}

func (c *chanMACSink) next(t *testing.T) macEvent {
	t.Helper()
	select {
	case ev := <-c.ch:
		return ev
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a MAC event")
		return macEvent{}
	}
}

// errThenFdbEvents yields a fixed number of read failures before forwarding
// the events the test sends. The event loop must keep reading after a
// transient error, and events with no bridge domain or a non-unicast MAC are
// not local MACs.
type errThenFdbEvents struct {
	fails  int
	ch     chan bpf.FdbEvent
	closed chan struct{}
	once   sync.Once
}

func (s *errThenFdbEvents) Read() (bpf.FdbEvent, error) {
	if s.fails > 0 {
		s.fails--
		return bpf.FdbEvent{}, errors.New("ring buffer read failed")
	}
	select {
	case ev := <-s.ch:
		return ev, nil
	case <-s.closed:
		return bpf.FdbEvent{}, bpf.ErrFdbEventsClosed
	}
}

func (s *errThenFdbEvents) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestFDBWatcherXDPEventsSkipInvalidAndSurviveErrors(t *testing.T) {
	sink := newChanMACSink()
	w, ops := newSinkTestWatcher(nil)
	w.SetXDPLearnedBDs(xdpBD100)
	w.AddMACSink(sink)
	src := &errThenFdbEvents{fails: 2, ch: make(chan bpf.FdbEvent, 8), closed: make(chan struct{})}
	w.StartXDPEvents(src)
	defer w.Stop()

	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x30}
	src.ch <- bpf.FdbEvent{BdID: 0, MAC: mac, Oif: 3, Kind: bpf.FdbEventAdd}
	src.ch <- bpf.FdbEvent{BdID: 100, MAC: mac, Oif: 3, Kind: bpf.FdbEventAdd}

	want := macEvent{bdID: 100, mac: mac.String(), added: true}
	if got := sink.next(t); got != want {
		t.Fatalf("first delivered event = %+v, want %+v", got, want)
	}
	if len(ops.created) != 0 {
		t.Errorf("XDP events wrote fdb_map: %v", ops.created)
	}
}

// failingFdbEvents fails every read and counts them.
type failingFdbEvents struct {
	reads  atomic.Int64
	closed chan struct{}
	once   sync.Once
}

func (s *failingFdbEvents) Read() (bpf.FdbEvent, error) {
	select {
	case <-s.closed:
		return bpf.FdbEvent{}, bpf.ErrFdbEventsClosed
	default:
	}
	s.reads.Add(1)
	return bpf.FdbEvent{}, errors.New("ring buffer read failed")
}

func (s *failingFdbEvents) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// A read error that lasts is retried after a wait, not at once in a loop.
func TestFDBWatcherXDPEventsWaitAfterAReadError(t *testing.T) {
	w, _ := newSinkTestWatcher(nil)
	src := &failingFdbEvents{closed: make(chan struct{})}
	w.StartXDPEvents(src)
	time.Sleep(xdpEventRetryWait / 2)
	w.Stop()
	if n := src.reads.Load(); n > 2 {
		t.Fatalf("%d reads in half a retry wait, want at most 2", n)
	}
}

// A failed DeleteLearnedFdb still withdraws the locally advertised RT2: the
// kernel says the MAC is gone, whatever the data-plane delete returned.
func TestFDBWatcherDeleteFailureStillWithdraws(t *testing.T) {
	sink := &fakeMACSink{}
	w, _ := newSinkTestWatcher(sink)
	w.mapOps = &deleteErrOps{fakeFdbMapOps: &fakeFdbMapOps{}, err: errors.New("map write failed")}
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x40}
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_DELNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac, State: netlink.NUD_REACHABLE},
	})
	if len(sink.events) != 1 || sink.events[0].added || sink.events[0].mac != mac.String() {
		t.Errorf("a failed fdb_map delete suppressed the RT2 withdrawal: %+v", sink.events)
	}
}

// A watcher configured with an aging interval starts its aging loop in Start
// and stops it with the watcher. The loop's tick itself is a real timer, so
// only the lifecycle is exercised here.
func TestStartWithAgingIntervalStopsCleanly(t *testing.T) {
	w, _ := newSinkTestWatcher(nil)
	w.subscribe = (&fakeNeighSubs{}).subscribe
	w.SetAgingSeconds(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := w.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	w.Stop()
}

// DumpBridge propagates a failure to list the bridge's kernel FDB instead of
// replaying an empty set, and does not list fdb_map for nothing.
func TestDumpBridgeReturnsBridgeListError(t *testing.T) {
	sink := &fakeMACSink{}
	w, ops := newSinkTestWatcher(sink)
	w.neighList = func(int, int) ([]netlink.Neigh, error) {
		return nil, errors.New("results may be incomplete or inconsistent")
	}
	if err := w.DumpBridge(10); err == nil {
		t.Fatal("DumpBridge should return the listing failure")
	}
	if len(sink.events) != 0 {
		t.Errorf("a failed listing replayed %+v", sink.events)
	}
	if ops.localLists != 0 {
		t.Errorf("fdb_map was listed %d times for a replay left with no bridge domain", ops.localLists)
	}
}

// DumpBridge propagates a failure to list the fdb_map entries of an xdp-mode
// BD instead of reporting an empty replay.
func TestDumpBridgeXDPListError(t *testing.T) {
	w, ops := newSinkTestWatcher(&fakeMACSink{})
	w.SetXDPLearnedBDs(xdpBD100)
	w.mapOps = &listErrOps{fakeFdbMapOps: ops, err: errors.New("list failed")}
	if err := w.DumpBridge(10); err == nil {
		t.Fatal("DumpBridge should return the listing failure")
	}
}

// A sink registered under AddMACSink may be added and removed while updates
// are delivered; a sink that stays registered loses none of them.
func TestMACSinkRegistryIsConcurrencySafe(t *testing.T) {
	sink := &syncSink{}
	w, _ := newSinkTestWatcher(nil)
	remove := w.AddMACSink(sink)
	defer remove()
	mac := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x41}
	update := netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: mac},
	}

	const updates = 100
	var churn sync.WaitGroup
	for i := 0; i < 4; i++ {
		churn.Add(1)
		go func() {
			defer churn.Done()
			for j := 0; j < 50; j++ {
				remove := w.AddMACSink(&syncSink{})
				remove()
			}
		}()
	}
	var sends sync.WaitGroup
	sends.Add(1)
	go func() {
		defer sends.Done()
		for i := 0; i < updates; i++ {
			w.handleNeighUpdate(update)
		}
	}()
	churn.Wait()
	sends.Wait()
	if got := len(sink.snapshot()); got != updates {
		t.Errorf("the stable sink received %d events, want %d", got, updates)
	}
}

// AddMACSink(nil) returns a remove func and registers nothing, so an update
// delivered while it would still be registered reaches no sink and does not
// panic on a nil MACSink.
func TestAddMACSinkNilIsNoop(t *testing.T) {
	w, ops := newSinkTestWatcher(nil)
	remove := w.AddMACSink(nil)
	defer remove()
	w.handleNeighUpdate(netlink.NeighUpdate{
		Type:  unix.RTM_NEWNEIGH,
		Neigh: netlink.Neigh{Family: unix.AF_BRIDGE, MasterIndex: 10, LinkIndex: 3, HardwareAddr: net.HardwareAddr{0xaa, 0, 0, 0, 0, 0x42}},
	})
	if len(ops.created) != 1 {
		t.Errorf("the update was not processed: created = %v", ops.created)
	}
}
