package cplane

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// A refused groups declaration is shown under the plugin's name, so an
// unchanged re-registration that keeps the outputs shows it on the
// successor from the moment the successor is visible: while the old
// instance is still inside a call and being torn down, and while the
// successor's own replay runs. The stopped marker ends with the new
// instance. The refusal ends when the successor's replay is taken whole,
// and stays, with the new reason, when that replay is refused too.
func TestRefusalIsShownAcrossAHandoff(t *testing.T) {
	for _, successorRefused := range []bool{false, true} {
		name := "successor taken whole"
		if successorRefused {
			name = "successor refused"
		}
		t.Run(name, func(t *testing.T) {
			m, src, ops, p, _ := resyncManager(t, BackendNative, time.Hour)
			routes := resyncRoutes(t, 4)
			for _, r := range routes[:2] {
				src.emit("custom-behavior", r)
			}
			waitDelivered(t, m, "custom-behavior")
			src.setRib(routes[:3]...)
			setGroupLimit(p, 1)
			m.snapshot(p)
			waitDelivered(t, m, "custom-behavior")
			p.ops.stopGroupRepair()
			if st, _ := m.StatsFor("custom-behavior"); !strings.Contains(st.OutputFailure, "stopped replaying") {
				t.Fatalf("before the re-registration: %q", st.OutputFailure)
			}
			setGroupLimit(p, 0)

			// Hold the old instance inside a call: a live route whose
			// group it is writing.
			entered, release := make(chan struct{}), make(chan struct{})
			var once, releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			ops.beforeCreate = func(prefix string) {
				if prefix == "10.1.3.0/24" {
					once.Do(func() { close(entered); <-release })
				}
			}
			src.setRib(routes...)
			src.emit("custom-behavior", routes[3])
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the old instance did not reach the write")
			}

			done := make(chan error, 1)
			go func() { done <- m.Register(context.Background(), p.reg) }()
			var succ *plugin
			waitFor(t, "the successor to be visible", func() bool {
				m.mu.Lock()
				defer m.mu.Unlock()
				succ = m.plugins["custom-behavior"]
				return succ != p
			})
			// The old instance is still inside its call, so teardown waits.
			// StatsFor would wait too, here: the call holds the headend
			// owner lock that the entry count takes. Read the output state
			// StatsFor reports, which does not wait.
			for range 3 {
				if _, _, failure := succ.ops.OutputState(); !strings.Contains(failure, "the host replays the input") {
					t.Fatalf("while the old instance is torn down: %q", failure)
				}
			}
			if successorRefused {
				setGroupLimit(succ, 1)
			}
			releaseOnce.Do(func() { close(release) })
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, "custom-behavior")
			st, _ := m.StatsFor("custom-behavior")
			switch {
			case successorRefused && !strings.Contains(st.OutputFailure, "the host replays the input"):
				t.Fatalf("after the successor's refused replay: %q", st.OutputFailure)
			case !successorRefused && st.OutputFailure != "":
				t.Fatalf("after the successor's whole replay: %q", st.OutputFailure)
			}
		})
	}
}

// The old instance's last call can be refused after the successor is
// installed; the refusal is the name's, so the successor shows it.
func TestRefusalOfTheLastCallIsShownOnTheSuccessor(t *testing.T) {
	m, src, _, p, _ := resyncManager(t, BackendNative, time.Hour)
	src.emit("custom-behavior", resyncRoutes(t, 1)[0])
	waitDelivered(t, m, "custom-behavior")
	if err := m.Register(context.Background(), p.reg); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, "custom-behavior")
	if st, _ := m.StatsFor("custom-behavior"); st.OutputFailure != "" {
		t.Fatalf("before: %q", st.OutputFailure)
	}
	p.ops.mu.Lock()
	p.ops.refuseGroupsLocked("apply commit: the old instance's last declaration")
	p.ops.mu.Unlock()
	if st, _ := m.StatsFor("custom-behavior"); !strings.Contains(st.OutputFailure, "the old instance's last declaration") {
		t.Fatalf("on the successor: %q", st.OutputFailure)
	}
}

// A retired instance's publication applies nothing, so it does not end
// the refusal the name shows.
func TestRetiredPublicationKeepsTheRefusal(t *testing.T) {
	for name, refuse := range groupRefusals {
		t.Run(name, func(t *testing.T) {
			p, _ := compositionOps(t)
			refuse(t, p)
			p.beginInputReplay()
			p.retire()
			if _, whole := p.settleReplay(); !whole {
				t.Fatal("the replay was not whole; the test proves nothing")
			}
			if _, _, failure := p.OutputState(); !strings.Contains(failure, "was not taken") {
				t.Fatalf("after a retired instance's publication: %q", failure)
			}
		})
	}
}

// The old instance's publication can pass its live check, then complete
// after the successor is visible and before teardown retires the old one.
// The record changes owner before the successor is visible, so that
// publication ends neither the successor's refusal nor its stopped
// marker. The manager's share is driven here directly: the publication
// cannot be held past its live check without holding the apply lock its
// settle takes.
func TestSupersededPublicationKeepsTheSuccessorsRefusal(t *testing.T) {
	m := &Manager{}
	old, _ := compositionOps(t)
	succ, _ := compositionOps(t)
	m.mu.Lock()
	m.shareRefusalLocked("custom-behavior", old)
	m.shareRefusalLocked("custom-behavior", succ)
	m.mu.Unlock()
	succ.mu.Lock()
	succ.refuseGroupsLocked("apply commit: the successor's declaration")
	succ.mu.Unlock()
	succ.stopGroupRepair()

	old.beginInputReplay()
	if _, whole := old.settleReplay(); !whole {
		t.Fatal("the old instance's replay was not whole; the test proves nothing")
	}
	_, _, failure := succ.OutputState()
	if !strings.Contains(failure, "the successor's declaration") || !strings.Contains(failure, "stopped replaying") {
		t.Fatalf("after the old instance's publication: %q", failure)
	}
	// The current instance's whole replay does end it.
	succ.mu.Lock()
	succ.groupRefused = ""
	succ.mu.Unlock()
	succ.beginInputReplay()
	succ.settleReplay()
	if _, _, failure := succ.OutputState(); failure != "" {
		t.Fatalf("after the current instance's whole replay: %q", failure)
	}
}

// A successful unregister drops the name's record, whether the plugin is
// running or held unrestored after a failed prune: a later registration of
// the name starts without the refusal, and the manager keeps nothing for a
// name it no longer has.
func TestUnregisterDropsTheRefusalRecord(t *testing.T) {
	for _, unrestored := range []bool{false, true} {
		name := "running"
		if unrestored {
			name = "unrestored after a failed prune"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			m, src, _, p, _ := resyncManager(t, BackendNative, time.Hour)
			src.emit("custom-behavior", resyncRoutes(t, 1)[0])
			waitDelivered(t, m, "custom-behavior")
			p.ops.mu.Lock()
			p.ops.refuseGroupsLocked("apply commit: before the unregister")
			p.ops.mu.Unlock()
			if unrestored {
				if err := m.failPrune(ctx, p.reg, p, 0, errors.New("injected prune failure")); err == nil {
					t.Fatal("failPrune reported no error")
				}
				m.unrestoredMu.Lock()
				_, held := m.unrestored["custom-behavior"]
				m.unrestoredMu.Unlock()
				if !held {
					t.Fatal("the plugin is not held unrestored; the test proves nothing")
				}
			}
			if err := m.Unregister(ctx, "custom-behavior"); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			_, kept := m.refusals["custom-behavior"]
			m.mu.Unlock()
			if kept {
				t.Fatal("the manager kept the record of an unregistered name")
			}
			if err := m.Register(ctx, p.reg); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, "custom-behavior")
			if st, _ := m.StatsFor("custom-behavior"); st.OutputFailure != "" {
				t.Fatalf("a new registration of the name: %q", st.OutputFailure)
			}
		})
	}
}

// Unregistering a plugin held unrestored flushes its outputs through a
// fresh instance. That flush ends the name's record even when the store
// removal after it fails: the outputs are gone, so no instance of the
// name, the failed one included, shows the refusal.
func TestUnrestoredFlushEndsTheRefusal(t *testing.T) {
	ctx := context.Background()
	m, src, _, p, _ := resyncManager(t, BackendNative, time.Hour)
	m.store = newTestStore(t)
	src.emit("custom-behavior", resyncRoutes(t, 1)[0])
	waitDelivered(t, m, "custom-behavior")
	p.ops.mu.Lock()
	p.ops.refuseGroupsLocked("apply commit: before the unregister")
	p.ops.mu.Unlock()
	if err := m.failPrune(ctx, p.reg, p, 0, errors.New("injected prune failure")); err == nil {
		t.Fatal("failPrune reported no error")
	}
	// A non-empty directory where the module is: the store removal fails.
	man, err := m.store.readManifest("custom-behavior")
	if err != nil {
		t.Fatal(err)
	}
	module, err := m.store.modulePathFor("custom-behavior", man)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(module); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(module, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := m.Unregister(ctx, "custom-behavior"); err == nil {
		t.Fatal("the unregister succeeded; the test proves nothing")
	}
	m.mu.Lock()
	r := m.refusals["custom-behavior"]
	m.mu.Unlock()
	if r == nil {
		t.Fatal("no record for the name; the test proves nothing")
	}
	if reason, _ := r.state(); reason != "" {
		t.Fatalf("the name's record after its outputs were flushed: %q", reason)
	}
	if _, _, failure := p.ops.OutputState(); failure != "" {
		t.Fatalf("the failed instance after its outputs were flushed: %q", failure)
	}
}
