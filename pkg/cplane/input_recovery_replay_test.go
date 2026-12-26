package cplane

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A dropped live event launches a replay and asks for the recovery of the
// lost input. The replay's start waits behind a full queue while the
// cleanup finishes; it reads the rib after the loss, so the recovery
// request does not launch a second replay, which would leave the first
// unpublished and keep the outputs away twice as long.
func TestInputLossRunsOneReplay(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	release := fillQueue(t, src, p, r1)
	before := snapshotCount(src)
	dropped := p.worker.droppedCount()
	src.emit("custom-behavior", r1)
	if p.worker.droppedCount() == dropped {
		t.Fatal("the event was not dropped")
	}
	waitFor(t, "the cleanup of the lost input", func() bool {
		_, fault, pending := p.ops.InputState()
		return fault != "" && !pending
	})
	// What the sweeper and the worker do once the cleanup is done.
	m.mu.Lock()
	m.repayInputRecoveryLocked(p)
	m.mu.Unlock()
	release()
	waitFor(t, "the recovery", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if n := snapshotCount(src) - before; n != 1 {
		t.Fatalf("%d replays for one lost event, want 1", n)
	}
	if p.ops.inputRecoveryPending() {
		t.Fatal("the recovery request outlived the replay that served it")
	}
}

// A drop owes its replay before it asks for the recovery of the lost
// input, and launches that replay a moment later. A recovery request
// taken in between, once the cleanup is done, would launch a second
// replay; it waits for the owed one instead.
func TestInputRecoveryWaitsForTheOwedReplay(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	twoRoutes(t, m, src, ops, p)
	before := snapshotCount(src)
	// What dropInput does before it repays the debt.
	p.worker.owe()
	p.ops.noteInputLoss()
	waitFor(t, "the cleanup of the lost input", func() bool {
		_, _, pending := p.ops.InputState()
		return !pending
	})
	// What the sweeper does once the cleanup is done.
	m.mu.Lock()
	m.repayInputRecoveryLocked(p)
	m.mu.Unlock()
	if !p.ops.inputRecoveryPending() {
		t.Fatal("the recovery request launched a replay while one was owed")
	}
	m.repaySnapshotDebt(p)
	waitFor(t, "the recovery", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if n := snapshotCount(src) - before; n != 1 {
		t.Fatalf("%d replays for one lost input, want 1", n)
	}
	if p.ops.inputRecoveryPending() {
		t.Fatal("the recovery request outlived the replay that served it")
	}
}

// A local SID batch dropped on a full queue owes no replay: the rib
// replays routes, not SID allocations, and the host sends the batch again
// itself. So it does not hold back the recovery of a failed input, which
// runs its one replay.
func TestLocalSIDDropOwesNoReplay(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	release := fillQueue(t, src, p, r1)
	before := snapshotCount(src)
	p.ops.mu.Lock()
	p.ops.recovery.delay, p.ops.recovery.maxDelay = time.Millisecond, time.Millisecond
	p.ops.mu.Unlock()
	if err := m.failInputStrictly(p, "injected"); err != nil {
		t.Fatal(err)
	}
	if m.deliverLocalSIDs(p, []AllocatedSID{{Name: "x", SID: netip.MustParseAddr("fc00::1")}}, func() {}, func() {}) {
		t.Fatal("the local SID batch was not dropped")
	}
	p.worker.mu.Lock()
	owes := p.worker.owesSnapshot
	p.worker.mu.Unlock()
	if owes {
		t.Fatal("the dropped local SID batch owes a replay")
	}
	release()
	waitFor(t, "the recovery of the failed input", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if n := snapshotCount(src) - before; n != 1 {
		t.Fatalf("%d replays for one failure, want 1", n)
	}
}

// A trap asks for the replay its restart launches. From the trap on, that
// replay counts as unbegun, so the sweeper, woken by the cleanup, does not
// launch a second one before the restart's.
func TestTrapReservesTheRestartReplay(t *testing.T) {
	m, src, ops, p, r0 := lossSources(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	entered, gate := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ops.mu.Lock()
	ops.beforeDelete = func(prefix string) {
		if prefix == "10.1.8.0/24" {
			once.Do(func() {
				close(entered)
				<-gate
			})
		}
	}
	ops.mu.Unlock()
	var trapped sync.Once
	script(t, p, func(_ *v1.PluginEventBatch, call func() ([]byte, error)) ([]byte, error) {
		var err error
		trapped.Do(func() { err = errors.New("injected trap") })
		if err != nil {
			return nil, err
		}
		return call()
	})
	before := snapshotCount(src)
	src.emit("custom-behavior", r0)
	waitEntered(t, entered)
	m.mu.Lock()
	reserved := p.replaysUnbegun
	m.mu.Unlock()
	close(gate)
	if reserved == 0 {
		t.Fatal("the restart's replay is not reserved while the trap is handled")
	}
	waitFor(t, "the restart", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if n := snapshotCount(src) - before; n != 1 {
		t.Fatalf("%d replays for one trap, want 1", n)
	}
	m.mu.Lock()
	left := p.replaysUnbegun
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d replays counted unbegun after the restart", left)
	}
}

// The replay of a registration counts as unbegun from its launch, as every
// launched replay does. A lost input whose cleanup finishes before the
// worker handles that replay's start does not launch a second replay: the
// registration's reads the rib after the loss and serves the recovery.
func TestRegistrationReplayServesARecoveryAskedBeforeItsStart(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	entered, release := stall(t, p)
	src.emit("custom-behavior", r1)
	waitEntered(t, entered)
	before := snapshotCount(src)
	// What Register does once the plugin is installed: the replay's start
	// waits behind the stalled call.
	m.launchRegistrationReplay(p)
	p.ops.noteInputLoss()
	waitFor(t, "the cleanup of the lost input", func() bool {
		_, fault, pending := p.ops.InputState()
		return fault != "" && !pending
	})
	// What the sweeper does once the cleanup is done.
	m.mu.Lock()
	m.repayInputRecoveryLocked(p)
	m.mu.Unlock()
	if !p.ops.inputRecoveryPending() {
		t.Fatal("the recovery request launched a replay while the registration's had not begun")
	}
	release()
	waitFor(t, "the recovery", func() bool {
		st, _ := m.StatsFor("custom-behavior")
		return st.DeliveryIdle && st.InputReady
	})
	if n := snapshotCount(src) - before; n != 1 {
		t.Fatalf("%d replays for a registration and a lost input, want 1", n)
	}
	if p.ops.inputRecoveryPending() {
		t.Fatal("the recovery request outlived the replay that served it")
	}
	m.mu.Lock()
	left := p.replaysUnbegun
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d replays counted unbegun after the registration's", left)
	}
}
