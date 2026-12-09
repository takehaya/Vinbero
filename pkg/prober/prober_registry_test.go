package prober

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// A failed initial bitmap write must leave the group marked dirty and be
// retried by the next tick: the data plane would otherwise keep its
// fail-open default while the probes believe the group is under control.
func TestProber_InitialBitmapFailureRetried(t *testing.T) {
	p, _, fl := testProber(t)
	fl.failSet(1)
	p.Register(21, []Target{target(0, "fd00::2"), target(1, "fd00::3")})
	if _, ok := fl.bitmap(21); ok {
		t.Fatalf("bitmap recorded despite the injected write failure")
	}
	p.tick(time.Unix(0, 0))
	if got, ok := fl.bitmap(21); !ok || got != 0b11 {
		t.Fatalf("bitmap after retry = %b (recorded %v), want 0b11", got, ok)
	}
}

// A failed write at a state change must be retried even though the next
// tick sees no further change: a lost down-transition would keep a dead
// path in the forwarding set.
func TestProber_BitmapFailureAtTransitionRetried(t *testing.T) {
	p, _, fl := testProber(t)
	p.Register(22, []Target{target(0, "fd00::2")})
	// The only write in these rounds is the down transition of round 4.
	fl.failSet(1)
	now := time.Unix(0, 0)
	for i := 0; i < 4; i++ {
		p.tick(now)
		now = now.Add(100 * time.Millisecond)
	}
	if got, _ := fl.bitmap(22); got != 0b1 {
		t.Fatalf("bitmap = %b after the failed down write, want path still up", got)
	}
	p.tick(now) // no state change: only the dirty retry writes
	if got, _ := fl.bitmap(22); got != 0 {
		t.Fatalf("bitmap = %b after retry, want path down", got)
	}
}

// A send failure is a lost probe for the state machine; the round still
// counts as unanswered and the path goes down after Multiplier rounds.
func TestProber_SendFailureCountsAsLoss(t *testing.T) {
	p, fw, fl := testProber(t)
	fw.sendFail = true
	p.Register(23, []Target{target(0, "fd00::2")})
	now := time.Unix(0, 0)
	for i := 0; i < 4; i++ {
		p.tick(now)
		now = now.Add(100 * time.Millisecond)
	}
	if len(fw.sent) != 4 {
		t.Fatalf("sent %d probes, want one per round", len(fw.sent))
	}
	if got, _ := fl.bitmap(23); got != 0 {
		t.Fatalf("bitmap = %b after failed sends, want path down", got)
	}
}

func TestProber_UnregisterUnknownGroup(t *testing.T) {
	p, _, fl := testProber(t)
	p.Unregister(99)
	if len(fl.deleted) != 0 {
		t.Fatalf("Unregister of an unknown group touched the map: %v", fl.deleted)
	}
}

// Unregister's map delete may fail; the group state and its tokens must
// still be dropped, or a later registration would carry stale paths.
func TestProber_UnregisterDropsGroupWhenDeleteFails(t *testing.T) {
	p, _, fl := testProber(t)
	p.Register(24, []Target{target(0, "fd00::2")})
	fl.failDelete(1)
	p.Unregister(24)
	if st := p.Status(); len(st) != 0 {
		t.Fatalf("Status still reports %d paths after Unregister", len(st))
	}
	p.mu.Lock()
	n := len(p.tokens)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d tokens survived Unregister", n)
	}
	if len(fl.deleted) != 1 || fl.deleted[0] != 24 {
		t.Fatalf("delete attempts = %v, want [24]", fl.deleted)
	}
}

// The path identity is the destination plus the transport segments. A
// re-registration that only moves the index keeps the state; a different
// journey is a different path and starts up, since probes of the old
// journey say nothing about the new one.
func TestProber_SegmentChangeResetsPathState(t *testing.T) {
	p, _, fl := testProber(t)
	old := []Target{target(0, "fd00::d", "fd00::a"), target(1, "fd00::e", "fd00::b")}
	p.Register(25, old)
	now := time.Unix(0, 0)
	for i := 0; i < 4; i++ {
		p.tick(now)
		now = now.Add(100 * time.Millisecond)
	}
	if got, _ := fl.bitmap(25); got != 0 {
		t.Fatalf("setup: bitmap = %b, want both paths down", got)
	}

	p.Register(25, old)
	if got, _ := fl.bitmap(25); got != 0 {
		t.Fatalf("identical re-registration resurrected a dead path: bitmap = %b", got)
	}

	// Path 0 now traverses a different transport hop.
	p.Register(25, []Target{target(0, "fd00::d", "fd00::c"), target(1, "fd00::e", "fd00::b")})
	if got, _ := fl.bitmap(25); got != 0b01 {
		t.Fatalf("bitmap = %b after a journey change, want the new journey up and path 1 down", got)
	}
	p.mu.Lock()
	n := len(p.tokens)
	p.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d tokens after the journey change, want 2", n)
	}
}

// The ICMPv6 identifier space is 16 bit. Past it the path cannot be probed
// and stays pinned up rather than being failed by probes that are never
// sent.
func TestProber_TokenSpaceExhaustion(t *testing.T) {
	p, fw, _ := testProber(t)
	const capacity = 1 << 16
	// Indexes only distinguish the data-plane bits; the path count is what
	// exhausts the token space, so duplicates are harmless here.
	targets := make([]Target, capacity+1)
	for i := range targets {
		targets[i] = Target{PathIndex: uint8(i), Dst: netip.MustParseAddr("fd00::2")}
	}
	p.Register(26, targets)

	st := p.Status()
	var probeable, pinned int
	for _, s := range st {
		switch {
		case s.Probeable:
			probeable++
		case s.Up:
			pinned++
		}
	}
	if probeable != capacity || pinned != 1 {
		t.Fatalf("%d probeable / %d pinned-up paths, want %d / 1", probeable, pinned, capacity)
	}
	p.tick(time.Unix(0, 0))
	if len(fw.sent) != capacity {
		t.Fatalf("sent %d probes, want %d (the pinned path must not be probed)", len(fw.sent), capacity)
	}
}

// Status reports each path's live state from the probe bookkeeping.
func TestProber_StatusReportsPathFields(t *testing.T) {
	p, fw, _ := testProber(t)
	p.Register(27, []Target{target(0, "fd00::2"), target(1, "fd00::3"), target(2, "fe80::1")})
	now := time.Unix(0, 0)
	seen := 0
	for i := 0; i < 4; i++ {
		p.tick(now)
		answeredAt := now.Add(5 * time.Millisecond)
		for _, s := range fw.sent[seen:] {
			if s.target.PathIndex == 0 {
				p.handleReply(s.token, s.seq, s.cookie, s.target.Dst, answeredAt)
			}
		}
		seen = len(fw.sent)
		now = now.Add(100 * time.Millisecond)
	}

	paths := map[uint8]PathStatus{}
	for _, s := range p.Status() {
		if s.GroupID != 27 {
			t.Fatalf("group id = %d, want 27", s.GroupID)
		}
		paths[s.PathIndex] = s
	}
	if len(paths) != 3 {
		t.Fatalf("Status returned %d paths, want 3", len(paths))
	}

	up := paths[0]
	if !up.Up || !up.Probeable || up.MissStreak != 0 || up.Transitions != 0 {
		t.Fatalf("answered path = %+v, want up with no streak", up)
	}
	if up.RTT != 5*time.Millisecond {
		t.Fatalf("RTT = %v, want one reply delay", up.RTT)
	}
	if up.LastReply != time.Unix(0, 0).Add(305*time.Millisecond) {
		t.Fatalf("LastReply = %v, want the last round's reply time", up.LastReply)
	}
	if up.Dst != netip.MustParseAddr("fd00::2") {
		t.Fatalf("Dst = %v", up.Dst)
	}

	dead := paths[1]
	if dead.Up || !dead.Probeable || dead.MissStreak != 3 || dead.Transitions != 1 {
		t.Fatalf("silent path = %+v, want down after 3 misses", dead)
	}
	if dead.RTT != 0 || !dead.LastReply.IsZero() {
		t.Fatalf("silent path has reply data: rtt=%v last=%v", dead.RTT, dead.LastReply)
	}

	pinnedPath := paths[2]
	if !pinnedPath.Up || pinnedPath.Probeable || pinnedPath.MissStreak != 0 || pinnedPath.Transitions != 0 {
		t.Fatalf("unprobeable path = %+v, want pinned up", pinnedPath)
	}
}

// State carries across re-registration by {destination, segments}, so a
// reconcile that shuffles path indexes must carry the state onto the new
// index rather than keeping the old one.
func TestProber_ReRegisterAdoptsPathIndex(t *testing.T) {
	p, _, fl := testProber(t)
	p.Register(31, []Target{target(2, "fd00::2")})
	if got, _ := fl.bitmap(31); got != 1<<2 {
		t.Fatalf("initial bitmap = %b, want the path's index bit", got)
	}
	p.Register(31, []Target{target(5, "fd00::2")})
	if got, _ := fl.bitmap(31); got != 1<<5 {
		t.Fatalf("bitmap after the move = %b, want the state on the new index", got)
	}
	st := p.Status()
	if len(st) != 1 || st[0].PathIndex != 5 {
		t.Fatalf("status after the move = %+v, want path index 5", st)
	}
}

// Recovery from down needs Multiplier consecutive judged replies: the
// first Multiplier-1 replies leave the bitmap down and the Multiplier-th
// flips it. A judged miss in the middle restarts the count.
func TestProber_RecoveryRequiresConsecutiveReplies(t *testing.T) {
	const group = 40

	// driveDown runs four silent rounds: the first sends, the next three
	// are judged misses, which takes the path down at Multiplier 3.
	driveDown := func(t *testing.T) (*Prober, *fakeWire, *fakeLive, *time.Time, *int) {
		t.Helper()
		p, fw, fl := testProber(t)
		p.Register(group, []Target{target(0, "fd00::2")})
		now := time.Unix(0, 0)
		for i := 0; i < 4; i++ {
			p.tick(now)
			now = now.Add(100 * time.Millisecond)
		}
		if got, _ := fl.bitmap(group); got != 0 {
			t.Fatalf("setup: bitmap = %b, want the path down", got)
		}
		seen := len(fw.sent)
		return p, fw, fl, &now, &seen
	}

	// round runs one tick and optionally answers the probe it sent. The
	// answer is judged by the next tick, so a judged reply appears one
	// round after it was sent.
	round := func(p *Prober, fw *fakeWire, now *time.Time, seen *int, answer bool) {
		p.tick(*now)
		*now = now.Add(100 * time.Millisecond)
		if answer {
			for _, s := range fw.sent[*seen:] {
				reply(p, s, *now)
			}
		}
		*seen = len(fw.sent)
	}

	t.Run("third consecutive judged reply brings it up", func(t *testing.T) {
		p, fw, fl, now, seen := driveDown(t)
		round(p, fw, now, seen, true) // judges the silent round's miss; reply 1
		round(p, fw, now, seen, true) // judges reply 1
		if got, _ := fl.bitmap(group); got != 0 {
			t.Fatalf("bitmap = %b after 1 judged reply, want still down", got)
		}
		round(p, fw, now, seen, true) // judges reply 2
		if got, _ := fl.bitmap(group); got != 0 {
			t.Fatalf("bitmap = %b after 2 judged replies, want still down", got)
		}
		round(p, fw, now, seen, true) // judges reply 3
		if got, _ := fl.bitmap(group); got != 1 {
			t.Fatalf("bitmap = %b after 3 judged replies, want up", got)
		}
	})

	t.Run("a judged miss restarts the count", func(t *testing.T) {
		p, fw, fl, now, seen := driveDown(t)
		round(p, fw, now, seen, true)  // judges the down round's miss; reply 1
		round(p, fw, now, seen, true)  // judges reply 1
		round(p, fw, now, seen, false) // judges reply 2 (streak 2); no reply
		if got, _ := fl.bitmap(group); got != 0 {
			t.Fatalf("bitmap = %b after 2 judged replies, want still down", got)
		}
		round(p, fw, now, seen, true) // judges the missed round; streak resets
		round(p, fw, now, seen, true) // judges reply 1
		round(p, fw, now, seen, true) // judges reply 2
		if got, _ := fl.bitmap(group); got != 0 {
			t.Fatalf("bitmap = %b after the streak was restarted and 2 replies, want still down", got)
		}
		round(p, fw, now, seen, true) // judges reply 3
		if got, _ := fl.bitmap(group); got != 1 {
			t.Fatalf("bitmap = %b after 3 replies since the miss, want up", got)
		}
	})
}

// A tick that changes no path state must not rewrite the bitmap; the write
// is the expensive data-plane operation and a stable group should not
// cause one per interval.
func TestProber_StableStateDoesNotRewriteBitmap(t *testing.T) {
	p, fw, fl := testProber(t)
	p.Register(41, []Target{target(0, "fd00::2"), target(1, "fd00::3")})
	if got := fl.setCount(); got != 1 {
		t.Fatalf("initial writes = %d, want 1", got)
	}

	now := time.Unix(0, 0)
	seen := 0
	// Path 0 answers every round; path 1 stays silent and goes down on its
	// third judged miss. Only that transition may write.
	steps := []struct {
		wantWrites int
		note       string
	}{
		{1, "first round only sends"},
		{1, "one judged miss"},
		{1, "two judged misses"},
		{2, "third judged miss takes the path down"},
		{2, "stable after the transition"},
		{2, "still stable"},
	}
	for _, st := range steps {
		p.tick(now)
		now = now.Add(100 * time.Millisecond)
		for _, s := range fw.sent[seen:] {
			if s.target.PathIndex == 0 {
				reply(p, s, now)
			}
		}
		seen = len(fw.sent)
		if got := fl.setCount(); got != st.wantWrites {
			t.Fatalf("%s: bitmap writes = %d, want %d", st.note, got, st.wantWrites)
		}
	}
}

// The Prober is shared by the BGP route goroutines (Register/Unregister),
// the ProberService (Status), the reply reader and the ticker. The race
// detector is the assertion here; the final registration makes sure the
// shared state ends consistent.
func TestProber_ConcurrentUse(t *testing.T) {
	fw := &fakeWire{}
	p := newWithWire(newFakeLive(), fw, Config{Interval: time.Millisecond, Multiplier: 2}, zap.NewNop())
	targets := []Target{target(0, "fd00::2"), target(1, "fd00::3")}
	p.Register(28, targets)

	const rounds = 200
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			p.tick(time.Unix(int64(i), 0))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			p.Register(28, targets)
			if i%50 == 49 {
				p.Unregister(28)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			_ = p.Status()
			p.handleReply(uint16(i), uint16(i), uint64(i), netip.MustParseAddr("fd00::2"), time.Unix(0, 0))
		}
	}()
	wg.Wait()

	p.Register(28, targets)
	if st := p.Status(); len(st) != 2 {
		t.Fatalf("Status returned %d paths after the churn, want 2", len(st))
	}
}
