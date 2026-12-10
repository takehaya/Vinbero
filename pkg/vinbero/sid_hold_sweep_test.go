package vinbero

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A hold lasts at most a tenth of its time longer than set, checked no
// more often than every second and at least every minute.
func TestSidHoldSweepInterval(t *testing.T) {
	for hold, want := range map[time.Duration]time.Duration{
		time.Second:      time.Second,
		30 * time.Second: 3 * time.Second,
		time.Hour:        time.Minute,
	} {
		if got := sidHoldSweepInterval(hold); got != want {
			t.Errorf("sidHoldSweepInterval(%v) = %v, want %v", hold, got, want)
		}
	}
}

// Close stops the sweep before it closes the maps: stop waits for a sweep
// in progress, and none runs after it returns.
func TestSidHoldSweepStopWaitsForASweep(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	stop := runSidHoldSweep(context.Background(), time.Millisecond, func() {
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-release
		}
	})
	<-entered
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned while a sweep was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-stopped
	n := calls.Load()
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != n {
		t.Errorf("a sweep ran after stop returned")
	}
}
