package netlinkwatch

import "time"

const (
	// defaultListSpacing is how many times as long as the last listing pass
	// started by events the next one waits after it: while a pass takes
	// less than maxListWait/defaultListSpacing, the passes that wait take
	// at most a fifth of the time of the goroutine that follows the route
	// subscription, which keeps reading events meanwhile. A pass run early
	// before a listing the gate does not hold is not counted.
	defaultListSpacing = 4
	// maxListWait bounds that wait, so one pass the host held up does not
	// put the next off for long.
	maxListWait = 10 * time.Second
)

// listingGate spaces out the listing passes that route, link, address and
// nexthop events start (listDue). Each such pass reads whole tables, so its
// cost grows with the size of the table, while the events can come at any
// rate: after a pass that took d, the next one waits until spacing*d (at
// most maxListWait) has passed, and the removals and prunes asked for
// meanwhile are listed together then. A small table, whose listing takes
// microseconds, sees no delay that matters. A second prune (pruneLater)
// whose timer fires while a pass waits is done by that pass. A pass that is
// due runs at once, whatever the gate says, before a listing the gate does
// not hold (follow). Only the goroutine that follows the route subscription
// uses it.
type listingGate struct {
	spacing int
	next    time.Time // the earliest start of the next pass
	timer   *time.Timer
	// wake receives when the wait for the next pass is over; nil when no
	// pass is waiting.
	wake <-chan time.Time
}

// ready reports whether a pass may start at now. If it may not, it sets the
// timer that wakes the caller when it may, unless one is set already.
func (g *listingGate) ready(now time.Time) bool {
	if g.wake != nil {
		return false
	}
	d := g.next.Sub(now)
	if d <= 0 {
		return true
	}
	g.timer = time.NewTimer(d)
	g.wake = g.timer.C
	return false
}

// fired records that wake received.
func (g *listingGate) fired() {
	g.timer, g.wake = nil, nil
}

// ran records a pass that started at start and ended at end. A timer set
// for a pass that waited is stopped: the pass ran (follow runs one that is
// due before a listing the gate does not hold), and the next one waits from
// this one.
func (g *listingGate) ran(start, end time.Time) {
	g.next = end.Add(min(time.Duration(g.spacing)*end.Sub(start), maxListWait))
	g.stop()
	g.timer, g.wake = nil, nil
}

// stop stops the timer.
func (g *listingGate) stop() {
	if g.timer != nil {
		g.timer.Stop()
	}
}
