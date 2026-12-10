package cplane

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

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
// cleanup pending, and for a changed configuration: then nothing the old
// instance installed is known to match a declaration the new one keeps.
func TestHandoffFlushesUnlessHealthy(t *testing.T) {
	for _, why := range []string{"input fault", "cleanup pending", "configuration"} {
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
			switch why {
			case "input fault":
				p.ops.inputFault = "injected"
			case "cleanup pending":
				p.ops.inputCleanupPending = true
			default:
				reg.Config = append(slices.Clone(reg.Config), ' ')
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

// A group apply that fails partway can leave an entry it wrote that no
// group records. A successor that takes the groups over removes it at the
// handover: its epoch would not, since it removes only recorded groups.
func TestUngroupedHeadendsAreRemovedAtTheHandoff(t *testing.T) {
	t.Run("a partly failed apply leaves one", func(t *testing.T) {
		p, f := compositionOps(t)
		if err := putGroups(p, grp("b", [2]byte{3, 3})); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.failOn = "10.0.0.2/32"
		f.mu.Unlock()
		putGroupsKept(t, p, grp("a", [2]byte{1, 1}, [2]byte{2, 2}))
		wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.3/32/3")
		if _, recorded := p.groups.groups["a"]; recorded {
			t.Fatal("setup: the failed group was recorded")
		}
		removed, err := p.pruneUngroupedHeadends()
		if err != nil || removed != 1 {
			t.Fatalf("removed %d, %v", removed, err)
		}
		wantOwned(t, p, f, "10.0.0.3/32/3")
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
		t.Fatalf("registration ended before replay: %v", err)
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
