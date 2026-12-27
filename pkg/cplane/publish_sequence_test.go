package cplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

// Real registration, native workers, fake BGP and maps. Record the SDK input
// on the worker itself, installing the tap while BGP replay is gated.
type publicationView struct {
	p            *plugin
	grant        bool
	state        string
	rows         map[string]string
	open         bool
	starts, ends int
	err          string
}

func (v *publicationView) observe(data []byte) {
	evs, err := sdk.DecodeEvents(data)
	if err != nil {
		v.err = err.Error()
		return
	}
	for _, e := range evs {
		o := e.Observation
		if !e.IsObservation() || o.Topic == "self" {
			continue
		}
		if !v.grant || o.Topic != "plugin:w" {
			v.err = "unauthorized topic"
			continue
		}
		if e.Kind != sdk.EventObservation && e.ReplaySource != o.Topic {
			v.err = "wrong replay source"
		}
		switch e.Kind {
		case sdk.EventStartOfReplay:
			if v.open {
				v.err = "overlapping replay"
			}
			v.rows = map[string]string{}
			v.state = o.PublicationState
			v.open = v.state != "pending"
			if v.open {
				v.starts++
			}
		case sdk.EventEndOfReplay:
			if !v.open || v.state != o.PublicationState {
				v.err = "unpaired END"
			}
			v.ends++
			v.open = false
		case sdk.EventObservation:
			if v.rows == nil || v.state != o.PublicationState {
				v.err = "unexpected delta"
				continue
			}
			if o.Removed {
				delete(v.rows, o.Key)
			} else {
				v.rows[o.Key] = string(o.Value)
			}
		default:
			v.err = "bad kind"
		}
	}
}

func publicationBarrier(p *plugin, fn func()) {
	done := make(chan struct{})
	p.worker.submitBarrier(func() { fn(); close(done) })
	<-done
}

func waitPublicationIdle(t *testing.T, m *Manager, p *plugin) {
	until := time.Now().Add(3 * time.Second)
	for {
		synctest.Wait()
		m.mu.Lock()
		ok := p.pendingSnapshots == 0 && p.worker.idle()
		m.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("not idle %s", p.name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestPublishSequences(t *testing.T) {
	n := 500
	if os.Getenv("VINBERO_PUBLISH_STRESS") == "1" {
		n = 20000
	}
	synctest.Test(t, func(t *testing.T) {
		for i := range n {
			publicationSequence(t, 19433+i)
		}
	})
	t.Logf("completed %d sequences", n)
}

func publicationSequence(t *testing.T, seed int) {
	rng := rand.New(rand.NewSource(int64(seed)))
	ctx := t.Context()
	q := 1 + rng.Intn(4)
	s := newFakeSource()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: s, Claims: newFakeClaims(), Headend: newFakeHeadendOps(), Quotas: Quotas{MaxPublications: q}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	var log []int
	fail := func(f string, a ...any) { t.Fatalf("seed=%d ops=%v: %s", seed, log, fmt.Sprintf(f, a...)) }
	must := func(e error) {
		if e != nil {
			fail("%v", e)
		}
	}
	reg := func(r Registration) *plugin {
		must(m.Register(ctx, r))
		m.mu.Lock()
		p := m.plugins[r.Name]
		m.mu.Unlock()
		return p
	}
	var views [2]*publicationView
	reader := func(i int, g, restart bool) {
		gate := make(chan struct{})
		s.mu.Lock()
		s.snapshotGate = gate
		s.mu.Unlock()
		v := &publicationView{grant: g}
		if restart {
			v.p = views[i].p
			publicationBarrier(v.p, func() { m.instanceFailed(v.p, errors.New("restart reader")) })
		} else {
			r := Registration{Name: fmt.Sprintf("r%d", i), Backend: BackendNative, NativeID: "custom-behavior", Capabilities: wasm.Capabilities{wasm.CapPublish: {}}, Limits: wasm.Limits{MaxBufferBytes: 4608}}
			if g {
				r.Scope.Observe = []string{"plugin:w"}
			}
			v.p = reg(r)
		}
		views[i] = v
		publicationBarrier(v.p, func() {
			w := v.p.worker
			orig := w.handler
			w.handler = func(ctx context.Context, data []byte) ([]byte, error) { v.observe(data); return orig(ctx, data) }
		})
		close(gate)
		waitPublicationIdle(t, m, v.p)
	}
	var p *plugin
	state := "absent"
	var rows map[string]string
	var held *publicationSnapshot
	traps := 0
	writer := func(grant bool) {
		traps = 0
		r := publicationReg("w")
		r.Input = customInputPolicy(1, 0)
		r.Families = []bgp.Family{bgp.FamilyVPNv4}
		if !grant {
			r.Capabilities = nil
		}
		p = reg(r)
		waitPublicationIdle(t, m, p)
		if !grant {
			state = "absent"
			rows = nil
			held = nil
		} else if state == "absent" || state == "pending" {
			state = "pending"
		} else {
			state = "stale"
			now := m.publications.get("w")
			if now.timer == nil || held != nil && held != now {
				fail("deadline missing or extended")
			}
			held = now
		}
	}
	publish := func(want map[string]string) {
		var items []*v1.PluginPublication
		for k, v := range want {
			items = append(items, &v1.PluginPublication{Key: []byte(k), Value: []byte(v)})
		}
		err := publishValues(p.ops, items...)
		if state == "absent" || len(items) > q {
			if err == nil {
				fail("bad commit accepted")
			}
			return
		}
		must(err)
		rows = want
		state = "current"
		held = nil
	}
	check := func() {
		got, values := m.publicationMap("w")
		if got != state || !maps.Equal(rows, values) {
			fail("publisher %s %q want %s %q", got, values, state, rows)
		}
		for _, v := range views {
			if v == nil {
				continue
			}
			waitPublicationIdle(t, m, v.p)
			if v.err != "" || v.open || v.ends != v.starts || v.grant && (v.state != state || !maps.Equal(v.rows, rows)) || !v.grant && v.state != "" {
				fail("reader %+v want %s %q", v, state, rows)
			}
			m.publications.mu.Lock()
			f := v.p.feed
			pending := f != nil && (f.queued || len(f.dirty) != 0 || len(f.queue) != 0)
			m.publications.mu.Unlock()
			if pending || v.p.ops.PendingDeclarations() != 0 {
				fail("reader still pending")
			}
		}
		if p != nil && (p.ops.PendingDeclarations() != 0 || p.ops.OpenTransactions() != 0) {
			fail("writer still pending")
		}
	}
	if rng.Intn(2) == 0 {
		writer(true)
	}
	reader(0, true, false)
	reader(1, rng.Intn(2) == 0, false)
	if p == nil {
		writer(true)
	}
	publish(map[string]string{"\x00\xff": "initial"})
	check()
	for j := 0; j < 14; j++ {
		op := rng.Intn(16)
		log = append(log, op)
		if p == nil || traps > maxRestarts {
			writer(true)
		}
		switch op {
		case 0, 1, 2:
			n := []int{q, q + 1, rng.Intn(q + 1)}[op]
			next := map[string]string{}
			for k := 0; k < n; k++ {
				next[string([]byte{0, byte(k)})] = string([]byte{255, byte(rng.Intn(3))})
			}
			publish(next)
		case 3:
			publish(rows)
		case 4:
			writer(true)
		case 5:
			writer(false)
		case 6:
			must(m.Unregister(ctx, "w"))
			p = nil
			state = "absent"
			rows = nil
			held = nil
		case 7:
			if held != nil {
				m.publications.expire("w", held)
				held = nil
				state = "pending"
				rows = nil
			}
		case 8:
			traps++
			publicationBarrier(p, func() {
				p.worker.handler = func(context.Context, []byte) ([]byte, error) { return nil, errors.New("publisher trap") }
			})
			p.worker.submitBlocking(m.endOfReplayBatch(ReplaySourceBGP))
			waitPublicationIdle(t, m, p)
			if p.isDead() != (traps > maxRestarts) {
				fail("unexpected stop, traps=%d", traps)
			}
			if traps > maxRestarts && state != "absent" {
				state = "pending"
				rows = nil
				held = nil
			}
			if state == "current" {
				state = "stale"
			}
		case 9:
			traps = 0
			must(p.ops.failInput("lost"))
			if state != "absent" {
				rows = nil
				state = "pending"
				held = nil
			}
			m.mu.Lock()
			m.launchSnapshotLocked(p, nil)
			m.mu.Unlock()
			waitPublicationIdle(t, m, p)
		case 10:
			reader(1, rng.Intn(2) == 0, false)
		case 11:
			reader(0, true, true)
		case 12:
			if views[1] != nil {
				must(m.Unregister(ctx, "r1"))
				views[1] = nil
			} else {
				reader(1, false, false)
			}
		case 13:
			started, release := make(chan struct{}), make(chan struct{})
			views[0].p.worker.submitBarrier(func() { close(started); <-release })
			<-started
			func() {
				defer close(release)
				for k := 0; k < 6; k++ {
					publish(map[string]string{"x": fmt.Sprint(k)})
				}
			}()
		case 14:
			publish(nil)
		case 15:
			reader(0, true, false)
		}
		if rng.Intn(3) == 0 {
			check()
		}
	}
	check()
}

// Each reader replies to its peer by incrementing the byte it received.
func TestPublishCycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := policyManager(t, nil, false, 0)
		var replies [2]atomic.Int32
		counts := func() [2]int { return [2]int{int(replies[0].Load()), int(replies[1].Load())} }
		for i, name := range []string{"a", "b"} {
			r := publicationReg(name)
			r.NativeID = "custom-behavior"
			r.Scope.Observe = []string{"plugin:" + []string{"b", "a"}[i]}
			ops := policyRegister(t, m, r)
			p := m.plugins[name]
			publicationBarrier(p, func() {
				p.worker.handler = func(_ context.Context, data []byte) ([]byte, error) {
					events, err := sdk.DecodeEvents(data)
					for _, e := range events {
						if e.Kind == sdk.EventObservation && e.Observation.Key == "x" && replies[i].Load() < 10 {
							replies[i].Add(1)
							err = publishValues(ops, &v1.PluginPublication{Key: []byte("x"), Value: []byte{e.Observation.Value[0] + 1}})
						}
					}
					return nil, err
				}
			})
		}
		// Let registration changes settle before the first update.
		waitDelivered(t, m, "a")
		waitDelivered(t, m, "b")
		time.Sleep(100 * time.Millisecond)
		if err := publishValues(m.plugins["a"].ops, &v1.PluginPublication{Key: []byte("x"), Value: []byte{0}}); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 3; i++ {
			synctest.Wait()
			if replies := counts(); replies != [2]int{i, i} {
				t.Fatalf("interval %d: replies %v", i, replies)
			}
			time.Sleep(99 * time.Millisecond)
			synctest.Wait()
			if replies := counts(); replies != [2]int{i, i} {
				t.Fatalf("early replies %v", replies)
			}
			time.Sleep(time.Millisecond)
		}
	})
}
