package cplane

import (
	"testing"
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
