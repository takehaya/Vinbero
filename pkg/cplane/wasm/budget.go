package wasm

import (
	"context"
	"sync"
	"time"
)

// callBudget is the context a call into a plugin runs under. It ends when
// the call has run for its timeout, as context.WithTimeout would, except
// that the time a host function spends waiting for work of other plugins
// does not count: the host pauses it for that wait (PauseBudget).
//
// wazero closes the module when the context is done, reading Err for the
// reason, so the budget's Done and Err are what stop the guest; while it
// is paused neither changes. A pause does not stop the guest's own time:
// while one host function waits the guest runs nothing.
type callBudget struct {
	parent context.Context
	done   chan struct{}

	mu        sync.Mutex
	err       error
	remaining time.Duration
	since     time.Time // when the budget last started running; meaningless while paused
	paused    int
	timer     *time.Timer
	timerGen  uint64

	stopParent func() bool
}

type budgetKey struct{}

// NewCallBudget returns a context that ends after timeout of running time,
// or when parent ends, and its cancel function. The time PauseBudget
// pauses it for does not count.
func NewCallBudget(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	b := &callBudget{parent: parent, done: make(chan struct{}), remaining: timeout, since: time.Now()}
	b.mu.Lock()
	b.startLocked()
	b.mu.Unlock()
	b.stopParent = context.AfterFunc(parent, func() { b.end(parent.Err()) })
	return b, func() {
		b.stopParent()
		b.end(context.Canceled)
	}
}

// PauseBudget stops the budget of the call ctx belongs to until the
// returned function is called. A host function calls it before it waits
// for something another plugin, or the host itself, holds. Without a
// budget in ctx it does nothing. Pauses nest.
//
// resume reports whether the budget still runs. It may have ended while
// paused, with the parent, or at the resume itself when the timer had
// come due just before the pause: the host function then gives up what
// it waited for rather than doing work the call is no longer allowed.
func PauseBudget(ctx context.Context) (resume func() bool) {
	b, ok := ctx.Value(budgetKey{}).(*callBudget)
	if !ok || b == nil {
		return func() bool { return true }
	}
	return b.pause()
}

func (b *callBudget) Deadline() (time.Time, bool) { return time.Time{}, false }
func (b *callBudget) Done() <-chan struct{}       { return b.done }

// Err reads the parent too: the callback that ends the budget with its
// parent runs on a goroutine of its own, and a caller that has just seen
// the parent end must see the budget ended.
func (b *callBudget) Err() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err == nil {
		if err := b.parent.Err(); err != nil {
			b.endLocked(err)
		}
	}
	return b.err
}

func (b *callBudget) Value(key any) any {
	if key == (budgetKey{}) {
		return b
	}
	return b.parent.Value(key)
}

func (b *callBudget) pause() func() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.err != nil {
		return func() bool { return false }
	}
	b.paused++
	if b.paused == 1 {
		b.timer.Stop()
		b.timerGen++ // a timer already firing finds itself stale
		b.remaining -= time.Since(b.since)
	}
	var once sync.Once
	return func() bool {
		once.Do(b.resume)
		return b.Err() == nil
	}
}

func (b *callBudget) resume() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.paused--
	if b.paused > 0 || b.err != nil {
		return
	}
	b.since = time.Now()
	b.startLocked()
}

// startLocked runs the budget for what remains of it. The caller holds mu.
func (b *callBudget) startLocked() {
	if b.remaining <= 0 {
		b.endLocked(context.DeadlineExceeded)
		return
	}
	b.timerGen++
	gen := b.timerGen
	b.timer = time.AfterFunc(b.remaining, func() { b.expire(gen) })
}

func (b *callBudget) expire(gen uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if gen != b.timerGen || b.paused > 0 {
		return
	}
	b.endLocked(context.DeadlineExceeded)
}

func (b *callBudget) end(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.endLocked(err)
}

func (b *callBudget) endLocked(err error) {
	if b.err != nil {
		return
	}
	b.err = err
	if b.timer != nil {
		b.timer.Stop()
	}
	close(b.done)
}
