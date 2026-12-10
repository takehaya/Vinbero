package vinbero

import (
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
