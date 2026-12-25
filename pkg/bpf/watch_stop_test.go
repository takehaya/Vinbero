package bpf

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// blocker holds up the work it is armed for until release is closed, and
// counts the calls made once late is set.
type blocker struct {
	armed, late atomic.Bool
	calls       atomic.Int32 // calls while late is set
	entered     chan struct{}
	release     chan struct{}
}

func newBlocker() *blocker {
	return &blocker{entered: make(chan struct{}), release: make(chan struct{})}
}

func (b *blocker) hold() {
	if b.late.Load() {
		b.calls.Add(1)
	}
	if b.armed.CompareAndSwap(true, false) {
		close(b.entered)
		<-b.release
	}
}

// stopWaits calls stop while the work b holds up is in progress, and fails
// unless stop returns only once that work is over, and nothing runs after.
func stopWaits(t *testing.T, b *blocker, stop func()) {
	t.Helper()
	select {
	case <-b.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not start the work")
	}
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned while the work was in progress")
	case <-time.After(100 * time.Millisecond):
	}
	close(b.release)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return after the work was over")
	}
	b.late.Store(true)
	time.Sleep(50 * time.Millisecond)
	if n := b.calls.Load(); n != 0 {
		t.Errorf("the watch did %d calls after stop returned", n)
	}
}

// The stop WatchRoutes returns waits for a rebuild in progress, so the
// caller can close the maps right after it. Needs root.
func TestBumWatchRoutesStopWaitsForTheRebuild(t *testing.T) {
	h := newXDPBumHelper(t)
	up := dummyIfindex(t, "bumws-up")
	b := newBlocker()
	s := NewBumDevmapSync(h.objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) {
		b.hold()
		return BumUplink{Ifindex: up}, nil
	}, zap.NewNop())
	h.bumAC(1)
	createFloodPeer(t, h, 0)
	s.retryPoll = 5 * time.Millisecond
	stop, err := s.WatchRoutes(context.Background(), time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	b.armed.Store(true)
	s.mu.Lock()
	s.failed[bumTestBD] = struct{}{} // the retry rebuilds
	s.mu.Unlock()
	stopWaits(t, b, stop)
}

// The stop Run returns waits for a sweep in progress, which reads the maps.
func TestEncapNeighKeeperStopWaitsForTheSweep(t *testing.T) {
	main := []netlink.Route{route("fc00:1::/32", "fe80::1", 2)}
	walk := []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	nt := &fakeNeighTable{entries: map[string]netlink.Neigh{}}
	k, _ := newFakeKeeper(t, &main, &walk, nt, zap.NewNop())
	b := newBlocker()
	walkFn := k.walk
	k.walk = func() ([]netip.Addr, error) { b.hold(); return walkFn() }
	k.subRoutes = func() (*routeSub, error) {
		return &routeSub{routes: make(chan netlink.RouteUpdate), nexthops: make(chan struct{}), done: make(chan struct{})}, nil
	}
	k.subNeighs = func() (*neighSub, error) {
		return &neighSub{updates: make(chan netlink.NeighUpdate), done: make(chan struct{})}, nil
	}
	k.subLinks = func() (*linkSub, error) {
		return &linkSub{updates: make(chan netlink.LinkUpdate), done: make(chan struct{})}, nil
	}
	k.resweep = 5 * time.Millisecond
	stop, err := k.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	b.armed.Store(true)
	stopWaits(t, b, stop)
}
