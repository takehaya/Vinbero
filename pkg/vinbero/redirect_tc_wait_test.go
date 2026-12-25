package vinbero

import (
	"errors"
	"syscall"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/netlinksub"
)

// The redirect-target watch reports each end of its subscription with
// netlinksub.State.Failed. A subscription that worked (its first sweep
// succeeded) and later ended on one failed sweep waits the minimum before
// subscribing again: before, the wait doubled across such ends, and after
// four of them a new device was missing from redirect_tc_dev_map for
// netlinksub.MaxDelay after every end.
func TestRedirectWatchWaitStartsOverAfterAWorkingSubscription(t *testing.T) {
	old := redirectTCSweepInterval
	redirectTCSweepInterval = time.Millisecond
	t.Cleanup(func() { redirectTCSweepInterval = old })

	w := &redirectWatch{
		v:    &Vinbero{logger: zap.NewNop()},
		st:   netlinksub.New(zap.NewNop(), "test"),
		done: make(chan struct{}),
	}
	receive := func() ([]syscall.NetlinkMessage, *unix.SockaddrNetlink, error) {
		time.Sleep(200 * time.Microsecond)
		return nil, nil, unix.EAGAIN // the receive timeout: no notification
	}
	setTimeout := func(time.Duration) error { return nil }

	var waits []time.Duration
	for range 8 {
		sweeps := 0
		err := w.loop(receive, setTimeout, func() error {
			sweeps++
			if sweeps == 3 { // two good sweeps, then one interrupted dump
				return errors.New("netdev dump: interrupted")
			}
			return nil
		})
		if err == nil || sweeps != 3 {
			t.Fatalf("loop: err %v after %d sweeps", err, sweeps)
		}
		waits = append(waits, w.st.Failed(err)) // what run() waits
	}
	for i, d := range waits {
		if d != netlinksub.MinDelay {
			t.Fatalf("waits before each new subscription %v: the %d. waits %v, want %v", waits, i+1, d, netlinksub.MinDelay)
		}
	}
}
