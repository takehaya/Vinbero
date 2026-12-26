package netlinkwatch

import (
	"errors"
	"testing"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// A message another process sends to the route group changed no table: the
// watcher records the error and reads nothing again. An event the library
// could not decode has every table read again.
func TestRouteSubErrorResyncsOnlyForSkippedEvents(t *testing.T) {
	w := NewRouteWatcher(nil, zap.NewNop())
	w.settleDelay = 0
	w.onRouteSubError(errors.New("Wrong sender portid 2848495606, expected 0"))
	if p := w.takePending(); p.all || p.mode != syncRemove {
		t.Errorf("after a message of another process: all %v, mode %v; want no resync", p.all, p.mode)
	}
	w.onRouteSubError(errors.New("invalid route attribute"))
	if p := w.takePending(); !p.all || p.mode != syncAddAll {
		t.Errorf("after an event not decoded: all %v, mode %v; want a resync of every table", p.all, p.mode)
	}
}

// The route subscription refused with the forced receive buffer, which the
// probe allowed, subscribes again without it.
func TestRouteSubscriptionWithoutTheRefusedForce(t *testing.T) {
	probe := netlinksub.ForceReceiveBuffer
	t.Cleanup(func() { netlinksub.ForceReceiveBuffer = probe })
	netlinksub.ForceReceiveBuffer = func() bool { return true }
	w := NewRouteWatcher(nil, zap.NewNop())
	calls := 0
	w.subscribe = func(_ chan<- netlink.RouteUpdate, _ <-chan struct{}, o netlink.RouteSubscribeOptions) error {
		calls++
		if o.ReceiveBufferForceSize {
			return unix.EPERM
		}
		return nil
	}
	_, stop, err := w.subscribeRoutes()
	if err != nil || calls != 2 {
		t.Fatalf("subscribeRoutes: %d subscriptions, err %v; want 2, nil", calls, err)
	}
	close(stop)
}
