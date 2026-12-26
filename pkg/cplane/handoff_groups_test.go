package cplane

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A replacement with an unchanged registration takes the installed groups
// over while a group declaration is pending or failed: the entries both
// instances want are never removed, and the group the host could not apply
// is declared again by the successor's replay.
func TestHandoffKeepsGroupsWithAPendingDeclaration(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops, _ := customInputManagerWith(t, backend, customInputPolicy(16, 0), customGroupsConfig)
		other := bpf.OwnerPluginBundle("other")
		ops.seedV4("10.1.2.0/24", other)
		routes := resyncRoutes(t, 3)
		for _, r := range routes {
			src.emit("custom-behavior", r)
		}
		waitDelivered(t, m, "custom-behavior")
		st, _ := m.StatsFor("custom-behavior")
		if st.PendingDeclarations == 0 || !strings.Contains(st.OutputFailure, "groups") {
			t.Fatalf("setup: pending %d, output %q", st.PendingDeclarations, st.OutputFailure)
		}
		m.mu.Lock()
		p := m.plugins["custom-behavior"]
		m.mu.Unlock()
		src.setRib(routes[1:]...)
		ops.takeWrites()
		if err := m.Register(context.Background(), p.reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "custom-behavior")
		writes := ops.takeWrites()
		if slices.Contains(writes, "delete v4 10.1.1.0/24") || !slices.Contains(writes, "delete v4 10.1.0.0/24") {
			t.Fatalf("writes of the replacement: %v", writes)
		}
		ops.mu.Lock()
		kept, foreign := ops.owner4["10.1.1.0/24"], ops.owner4["10.1.2.0/24"]
		ops.mu.Unlock()
		if kept != bpf.OwnerPluginBundle("custom-behavior") || foreign != other {
			t.Fatalf("owners after the replacement: 10.1.1.0/24 %v, 10.1.2.0/24 %v", kept, foreign)
		}
		if st, _ := m.StatsFor("custom-behavior"); st.PendingDeclarations == 0 {
			t.Fatal("the successor did not declare the group the host could not apply")
		}
	})
}

// The flush stays for a replacement while the input is faulted or its
// cleanup is pending.
func TestHandoffFlushesUnlessHealthy(t *testing.T) {
	for _, why := range []string{"input fault", "cleanup pending"} {
		t.Run(why, func(t *testing.T) {
			m, src, ops, _ := customInputManagerWith(t, BackendNative, customInputPolicy(16, 0), customGroupsConfig)
			routes := resyncRoutes(t, 2)
			for _, r := range routes {
				src.emit("custom-behavior", r)
			}
			waitDelivered(t, m, "custom-behavior")
			m.mu.Lock()
			p := m.plugins["custom-behavior"]
			m.mu.Unlock()
			reg := p.reg
			p.ops.mu.Lock()
			if why == "input fault" {
				p.ops.inputFault = "injected"
			} else {
				p.ops.inputCleanupPending = true
			}
			p.ops.mu.Unlock()
			src.setRib(routes...)
			ops.takeWrites()
			if err := m.Register(context.Background(), reg); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, "custom-behavior")
			if writes := ops.takeWrites(); !slices.Contains(writes, "delete v4 10.1.1.0/24") {
				t.Fatalf("the replacement did not flush: %v", writes)
			}
			if got := sortedV4(ops); len(got) != 2 {
				t.Fatalf("entries after the replay: %v", got)
			}
		})
	}
}

// A group apply that fails partway keeps what it already wrote, while the
// store keeps the group as it was: an entry no group records, or a recorded
// entry holding another value. A successor that takes the groups over makes
// the headends what the groups record at the handover: its epoch would
// remove only recorded groups, and it may apply nothing at all.
func TestInheritedGroupsAreMatchedAtTheHandoff(t *testing.T) {
	failPartway := func(t *testing.T, p *PluginOps, f *serviceFake, g *v1.PluginGroupReplace) {
		t.Helper()
		f.mu.Lock()
		f.failOn = "10.0.0.2/32"
		f.mu.Unlock()
		putGroupsKept(t, p, g)
		f.mu.Lock()
		f.failOn = ""
		f.mu.Unlock()
	}
	t.Run("an entry no group records", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("b", [2]byte{3, 3})); err != nil {
			t.Fatal(err)
		}
		failPartway(t, p, f, grp("a", [2]byte{1, 1}, [2]byte{2, 2}))
		wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.3/32/3")
		if _, recorded := p.groups.groups["a"]; recorded {
			t.Fatal("setup: the failed group was recorded")
		}
		removed, err := p.matchInheritedGroups()
		if err != nil || removed != 1 {
			t.Fatalf("removed %d, %v", removed, err)
		}
		wantOwned(t, p, f, "10.0.0.3/32/3")
	})
	t.Run("a recorded entry with another value", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		failPartway(t, p, f, grp("a", [2]byte{1, 7}, [2]byte{2, 2}))
		wantOwned(t, p, f, "10.0.0.1/32/7")
		if _, err := p.matchInheritedGroups(); err != nil {
			t.Fatal(err)
		}
		wantOwned(t, p, f, "10.0.0.1/32/1")
	})
	// A delete that removes the entry but fails on its owner record leaves
	// the key reserved with no entry; OwnedEntries does not list it.
	t.Run("an owner record whose entry is gone", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.owner4["10.0.0.5/32"] = p.owner
		f.mu.Unlock()
		if _, err := p.matchInheritedGroups(); err != nil {
			t.Fatal(err)
		}
		if n, err := p.headend.OwnedCount(p.owner, AFv4); err != nil || n != 1 {
			t.Fatalf("the owner holds %d keys (%v), want the recorded one", n, err)
		}
		wantOwned(t, p, f, "10.0.0.1/32/1")
	})
	t.Run("nothing to change", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{3, 3})); err != nil {
			t.Fatal(err)
		}
		f.takeWrites()
		if removed, err := p.matchInheritedGroups(); err != nil || removed != 0 {
			t.Fatalf("removed %d, %v", removed, err)
		}
		if writes := f.takeWrites(); len(writes) != 0 {
			t.Fatalf("a handover of matching groups wrote %v", writes)
		}
	})
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, _, ops, _ := customInputManagerWith(t, backend, customInputPolicy(16, 0), customGroupsConfig)
		ops.seedV4("10.9.0.0/24", bpf.OwnerPluginBundle("custom-behavior"))
		m.mu.Lock()
		reg := m.plugins["custom-behavior"].reg
		m.mu.Unlock()
		if err := m.Register(context.Background(), reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "custom-behavior")
		if got := sortedV4(ops); len(got) != 0 {
			t.Fatalf("entries after the replacement: %v", got)
		}
	})
}

// A replacement with an unchanged registration while the old instance is in
// a replay (a repair replay, or one an operator asked for) keeps what the
// old instance installed until its own replay publishes: what is installed
// then is the old instance's last published set.
func TestHandoffDuringAReplayKeepsGroups(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, src, ops, _ := customInputManagerWith(t, backend, customInputPolicy(16, 0), customGroupsConfig)
		routes := resyncRoutes(t, 3)
		for _, r := range routes[:2] {
			src.emit("custom-behavior", r)
		}
		waitDelivered(t, m, "custom-behavior")
		m.mu.Lock()
		p := m.plugins["custom-behavior"]
		m.mu.Unlock()
		// What a replay's start does to the old instance.
		p.ops.holdInputReplay()
		src.setRib(routes[1:]...)
		ops.takeWrites()
		if err := m.Register(context.Background(), p.reg); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, m, "custom-behavior")
		writes := ops.takeWrites()
		if slices.Contains(writes, "delete v4 10.1.1.0/24") || !slices.Contains(writes, "delete v4 10.1.0.0/24") {
			t.Fatalf("writes of the replacement: %v", writes)
		}
		got := sortedV4(ops)
		if len(got) != 2 || !strings.HasPrefix(got[0], "10.1.1.0/24") || !strings.HasPrefix(got[1], "10.1.2.0/24") {
			t.Fatalf("entries after the replacement: %v", got)
		}
	})
}

// The same when the old instance was handed the replay's start and the
// replay failed, so it knows no path any more: the groups naming a source
// are inherited and stay until a replay of the replacement publishes.
func TestHandoffAfterAFailedReplayKeepsSourcedGroups(t *testing.T) {
	m, src, ops, p := sourcesManager(t, customInputPolicy(1, 0))
	_, r1 := twoRoutes(t, m, src, ops, p)
	src.mu.Lock()
	src.snapshotErr = errors.New("no rib")
	src.mu.Unlock()
	// The first replacement inherits from an instance that published its
	// replay, the later ones from one whose own replay failed.
	for i := range 3 {
		if err := m.Register(context.Background(), p.reg); err != nil {
			t.Fatal(err)
		}
		next := current(m)
		waitFor(t, "the failed replay's deliveries", next.worker.caughtUp)
		next.input.sweeper.waitIdle()
		if got := sortedV4(ops); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24", "10.1.9.0/24"}) {
			t.Fatalf("entries after replacement %d: %v", i+1, got)
		}
	}
	// The rib first: a retry may read it as soon as the error is gone.
	src.setRib(r1)
	src.mu.Lock()
	src.snapshotErr = nil
	src.mu.Unlock()
	waitFor(t, "the replay to remove the groups it does not state again", func() bool {
		return slices.Equal(sortedV4(ops), []string{"10.1.1.0/24"})
	})
}

// The same with a composition: the forwarding the old instance published is
// kept until the replacement's replay publishes.
func TestInputHandoffDuringAReplayRetainsForwarding(t *testing.T) {
	f := &handoffMaps{serviceFake: newServiceFake()}
	src := &handoffSource{compositionSource: &compositionSource{newFakeSource()}}
	src.setRib(mupFixture(t)...)
	m := handoffManager(t, src, f)
	if err := m.Register(context.Background(), handoffRegistration(t, BackendNative)); err != nil {
		t.Fatal(err)
	}
	handoffIdle(t, m)
	m.mu.Lock()
	m.plugins["handoff"].ops.holdInputReplay()
	m.mu.Unlock()
	src.entered, src.release = make(chan struct{}), make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(src.release)
		}
	}()
	done := make(chan error, 1)
	go func() { done <- m.Register(context.Background(), handoffRegistration(t, BackendNative)) }()
	select {
	case <-src.entered:
	case err := <-done:
		// Register returns before its replay reads the rib, which it
		// does on a goroutine of its own.
		if err != nil {
			t.Fatalf("registration failed before replay: %v", err)
		}
		done <- nil
		select {
		case <-src.entered:
		case <-time.After(10 * time.Second):
			t.Fatal("replacement did not reach replay")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not reach replay")
	}
	if len(f.v4) != 2 || len(f.uplinks) != 1 {
		t.Fatalf("a replacement during a replay flushed: v4=%v uplinks=%v", f.v4, f.uplinks)
	}
	close(src.release)
	released = true
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	handoffIdle(t, m)
	if st, _ := m.StatsFor("handoff"); !st.InputReady || st.OutputFailure != "" {
		t.Fatalf("bad final state: %+v", st)
	}
}

// A failed owner lookup leaves the old generation responsible for
// checking the removal before the successor inherits its records.
func TestHandoffRechecksRemovedHeadends(t *testing.T) {
	old, f := failedRemovalLookup(t)
	next := compositionOpsOn(t, f)
	next.headend, next.applyMu = old.headend, old.applyMu
	if _, err := old.matchInheritedGroups(); err != nil {
		t.Fatal(err)
	}
	next.inheritGroups(old)
	if len(next.groups.byOutput) != 0 || len(next.groups.unchecked) != 0 || f.owner4["10.0.0.1/32"] != bpf.OwnerRPC {
		t.Fatalf("after handoff: groups %v, owners %v", next.groups.byOutput, f.owner4)
	}
}
