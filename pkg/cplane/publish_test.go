package cplane

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

func (m *Manager) publicationMap(name string) (string, map[string]string) {
	state, pairs := m.Publications(name)
	return state, maps.Collect(pairs)
}

func publicationReg(name string) Registration {
	return Registration{Name: name, Backend: BackendNative, NativeID: "bgp-observer", Capabilities: wasm.Capabilities{wasm.CapPublish: {}}}
}

func publishValues(p *PluginOps, items ...*v1.PluginPublication) error {
	g, err := p.ApplyBegin(uint32(publishKind))
	if err != nil {
		return err
	}
	for _, item := range items {
		raw, err := proto.Marshal(&v1.PluginApplyChunk{Publications: []*v1.PluginPublication{item}})
		if err != nil {
			return err
		}
		if err = p.ApplyPut(g, raw); err != nil {
			return err
		}
	}
	return p.ApplyCommit(g)
}

func TestPublishAtomic(t *testing.T) {
	t.Run("topic limit", testPublicationTopicLimit)
	m, _ := policyManager(t, nil, false, 0)
	r := publicationReg("source")
	p := policyRegister(t, m, r)
	check := func(state string, n int) {
		t.Helper()
		got, set := m.publicationMap(r.Name)
		if got != state || len(set) != n {
			t.Fatalf("got %s/%d, want %s/%d", got, len(set), state, n)
		}
	}
	check("pending", 0)
	v := &v1.PluginPublication{Key: []byte{0xff}, Value: []byte{0, 27}}
	if err := publishValues(p, v); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*v1.PluginPublication{v, {}, {Key: make([]byte, 257)}, {Key: []byte("k"), Value: make([]byte, 4097)}} {
		if publishValues(p, v, bad) == nil {
			t.Fatal("invalid set accepted")
		}
		check("current", 1)
	}
	_, set := m.publicationMap(r.Name)
	if set["\xff"] != "\x00\x1b" {
		t.Fatal(set)
	}
	_, snapshot := m.Publications(r.Name)
	if err := publishValues(p); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(maps.Collect(snapshot), set) {
		t.Fatal("replacement changed previous snapshot")
	}
	check("current", 0)
	if err := ValidateChunk(policyKind, &v1.PluginApplyChunk{Publications: []*v1.PluginPublication{v}}); err == nil {
		t.Fatal("mixed kinds")
	}
	items := make([]*v1.PluginPublication, 1025)
	for i := range items {
		items[i] = &v1.PluginPublication{Key: []byte(fmt.Sprint(i)), Value: make([]byte, 4096)}
	}
	if err := publishValues(p, items[:1024]...); err != nil {
		t.Fatal(err)
	}
	if _, err := decodePublications(items, -1); err == nil {
		t.Fatal("aggregate byte limit ignored")
	}
	items[1024].Value = nil
	if publishValues(p, items...) == nil {
		t.Fatal("quota ignored")
	}
	check("current", 1024)
	if err := publishValues(p); err != nil {
		t.Fatal(err)
	}
	check("current", 0)
	r.Capabilities = nil
	p = policyRegister(t, m, r)
	check("absent", 0)
	if publishValues(p) == nil {
		t.Fatal("missing grant")
	}
}

func testPublicationTopicLimit(t *testing.T) {
	const limit = 1 << 16
	rows := make([]*v1.PluginPublication, limit+1)
	for i := range rows {
		rows[i] = &v1.PluginPublication{Key: []byte{byte(i >> 16), byte(i >> 8), byte(i)}}
	}
	if _, err := decodePublications(rows, -1); err == nil {
		t.Error("unlimited quota exceeded the topic limit")
	}
	old, err := decodePublications(rows[:limit], -1)
	if err != nil {
		t.Fatal(err)
	}
	b := &publicationBook{sets: map[string]*publicationSnapshot{"edge": {state: "current", values: map[string]string{"new": ""}}}}
	f := publicationFeed{book: b, queue: []string{"edge"}, seen: map[string]*publicationSnapshot{"edge": {state: "current", values: old}}}
	if !f.advance() || !f.end || len(f.keys) != 1 || f.keys[0] != "new" {
		t.Fatalf("oversized diff queued %d keys instead of replaying the new set", len(f.keys))
	}
}

func TestPublishTakeover(t *testing.T) {
	m, _ := policyManager(t, nil, false, 0)
	r := publicationReg("source")
	r.Input = customInputPolicy(1, 0)
	r.Families = []bgp.Family{bgp.FamilyVPNv4}
	p := policyRegister(t, m, r)
	v := &v1.PluginPublication{Key: []byte("k")}
	if err := publishValues(p, v); err != nil {
		t.Fatal(err)
	}
	if err := p.failInputSparing("trap"); err != nil {
		t.Fatal(err)
	}
	if state, values := m.publicationMap(r.Name); state != "stale" || len(values) != 1 {
		t.Fatalf("trap: %s %v", state, values)
	}
	policyRegister(t, m, r)
	inherited := m.publications.get(r.Name)
	if inherited.state != "stale" || inherited.timer == nil {
		t.Fatal("no timed takeover")
	}
	p = policyRegister(t, m, r)
	if m.publications.get(r.Name) != inherited {
		t.Fatal("extended hold")
	}
	if err := publishValues(p, v); err != nil {
		t.Fatal(err)
	}
	m.publications.expire(r.Name, inherited)
	if state, _ := m.publicationMap(r.Name); state != "current" {
		t.Fatal("late expiry removed new declaration")
	}
	if err := p.failInput("lost"); err != nil {
		t.Fatal(err)
	}
	if state, values := m.publicationMap(r.Name); state != "pending" || len(values) != 0 {
		t.Fatal("input loss retained values")
	}
	if err := m.Unregister(t.Context(), r.Name); err != nil {
		t.Fatal(err)
	}
	if state, _ := m.publicationMap(r.Name); state != "absent" {
		t.Fatal(state)
	}
}

func TestPublishExampleParity(t *testing.T) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv("VINBERO_CPLANE_TEST_EXAMPLE_BACKEND", backend)
			core, logs := observer.New(zap.InfoLevel)
			m, err := NewManager(exampleManagerConfig(ManagerConfig{Source: newFakeSource(), Headend: newFakeHeadendOps(), Logger: zap.New(core)}))
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close(t.Context())
			register := func(name, peer string) {
				r := exampleRegistration(Registration{Name: name, Module: examplePlugin(t), Capabilities: wasm.Capabilities{wasm.CapPublish: {}}, Scope: Scope{Observe: []string{"plugin:" + peer}}})
				policyRegister(t, m, r)
			}
			register("reader", "source")
			register("source", "reader")
			waitDelivered(t, m, "reader")
			waitDelivered(t, m, "source")
			for _, name := range []string{"reader", "source"} {
				state, values := m.publicationMap(name)
				if state != "current" || values["paths"] != "0" {
					t.Fatalf("%s: %s %+v", name, state, values)
				}
				if logs.FilterMessageSnippet("plugin:"+name+` paths="0"`).Len() != 1 {
					t.Fatal(logs.All())
				}
			}
		})
	}
}

func testPublishTrapDuringCleanup(t *testing.T) {
	p, f, _ := lossOps(t, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP)
	p.caps[wasm.CapPublish] = struct{}{}
	p.publications, p.policyName = &publicationBook{}, "writer"
	if err := publishValues(p, &v1.PluginPublication{Key: []byte("x"), Value: []byte("y")}); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, vpnGroup("s", "vpn", "10.1.8.0/24")); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.1.8.0/24")
	for i := range 2 {
		if err := p.failInputSparing("trap"); err == nil {
			t.Fatal("expected a failed deletion")
		}
		if s := p.publications.get("writer"); s.state != "stale" || s.values["x"] != "y" {
			t.Fatalf("trap %d: %s %v", i+1, s.state, s.values)
		}
	}
	p.noteInputLoss()
	failDelete(f, "")
	if err := p.failInputSparing("trap after loss"); err != nil {
		t.Fatal(err)
	}
	if s := p.publications.get("writer"); s.state != "pending" {
		t.Fatal(s.state)
	}
}

func TestPublishInputLossAfterTrap(t *testing.T) {
	t.Run("second trap during cleanup", testPublishTrapDuringCleanup)
	m, _ := policyManager(t, nil, false, 0)
	r := publicationReg("source")
	r.Input = customInputPolicy(1, 0)
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	r.Families = []bgp.Family{bgp.FamilyVPNv4}
	p := policyRegister(t, m, r)
	if err := publishValues(p, &v1.PluginPublication{Key: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := p.failInputSparing("trap"); err != nil {
		t.Fatal(err)
	}
	if err := p.failInput("lost"); err != nil {
		t.Fatal(err)
	}
	if state, v := m.publicationMap(r.Name); state != "pending" || len(v) > 0 {
		t.Fatal(state, v)
	}
}

type refuseRestoringWriter struct {
	*fakeClaims
	host   *Manager
	during string
}

func (r *refuseRestoringWriter) Replace(name string, behaviors []uint16) error {
	if name == "writer" {
		if r.during == "" {
			r.during, _ = r.host.publicationMap(name)
		}
		return fmt.Errorf("writer cannot start")
	}
	return r.fakeClaims.Replace(name, behaviors)
}

func TestPublishRestartAndGrants(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, _ := policyManager(t, store, false, 0)
	r := publicationReg("writer")
	p := policyRegister(t, m, r)
	if err := publishValues(p, &v1.PluginPublication{Key: []byte("key")}); err != nil {
		t.Fatal(err)
	}
	g, err := p.ApplyBegin(uint32(publishKind))
	if err != nil {
		t.Fatal(err)
	}
	if p.ApplyPut(g, []byte{255}) == nil || p.ApplyCommit(g) == nil {
		t.Fatal("bad chunk replaced the set")
	}
	if s, ok := m.StatsFor(r.Name); !ok || s.Publications != 1 || s.PublicationState != "current" || s.Quotas.MaxPublications != 1024 {
		t.Fatal(s)
	}
	reader := publicationReg("reader")
	for _, topic := range []string{"plugin:", "plugin:*", "other", "plugin:writer"} {
		reader.Scope.Observe = []string{topic}
		if m.Register(t.Context(), reader) == nil {
			t.Fatal("accepted invalid topic or old guest", topic)
		}
	}
	reader.NativeID = "custom-behavior"
	policyRegister(t, m, reader)
	reader.Scope.Observe[0] = "plugin:other"
	st, _ := m.StatsFor(reader.Name)
	if st.Scope.Observe[0] != "plugin:writer" {
		t.Fatal("borrowed grant")
	}
	m.Close(t.Context())
	t.Run("reader restores before a refused writer", func(t *testing.T) {
		claims := &refuseRestoringWriter{fakeClaims: newFakeClaims()}
		host, err := NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Headend: newFakeHeadendOps(), Store: store, Claims: claims})
		if err != nil {
			t.Fatal(err)
		}
		defer host.Close(t.Context())
		claims.host = host
		if err := host.Restore(t.Context()); err != nil {
			t.Fatal(err)
		}
		waitDelivered(t, host, reader.Name)
		if after, _ := host.publicationMap(r.Name); claims.during != "pending" || after != "absent" {
			t.Fatalf("publisher during restore %q, after refusal %q", claims.during, after)
		}
	})
	fresh, _ := policyManager(t, store, true, 0)
	if err := fresh.Restore(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, fresh, reader.Name)
	if got, values := fresh.publicationMap(r.Name); got != "pending" || len(values) > 0 {
		t.Fatal(got, values)
	}
	st, ok := fresh.StatsFor(reader.Name)
	if !ok || len(st.Scope.Observe) != 1 || st.Scope.Observe[0] != "plugin:writer" {
		t.Fatal(st)
	}
}

func TestPublishDelayedReader(t *testing.T) {
	synctest.Test(t, testPublishDelayedReader)
}

func testPublishDelayedReader(t *testing.T) {
	m, _ := policyManager(t, nil, false, 0)
	// Drive the wake queue explicitly, so the test controls the reader's lag.
	var got []sdk.Event
	w := &worker{publications: make(chan *publicationFeed, 1), onStatus: func(*v1.PluginEventStatus) {},
		handler: func(_ context.Context, data []byte) ([]byte, error) {
			events, err := sdk.DecodeEvents(data)
			if err != nil || len(data) > 4608 {
				t.Fatalf("bad observation batch: %d bytes, %v", len(data), err)
			}
			got = append(got, events...)
			return nil, nil
		}}
	reader := &plugin{worker: w, reg: Registration{Scope: Scope{Observe: []string{"plugin:writer"}}, Limits: wasm.Limits{MaxBufferBytes: 4608}}}
	m.subscribePublications(reader)
	defer m.publications.unsubscribe(reader)
	drain := func(state string, kinds ...sdk.EventKind) {
		t.Helper()
		got = nil
		if !w.idle() && len(w.publications) == 0 {
			time.Sleep(100 * time.Millisecond)
			synctest.Wait()
		}
		for len(w.publications) > 0 {
			(<-w.publications).deliver()
		}
		if len(got) != len(kinds) || !w.idle() {
			t.Fatalf("got %d events, want %d", len(got), len(kinds))
		}
		for i, kind := range kinds {
			ev := got[i]
			if ev.Kind != kind || ev.Observation.Topic != "plugin:writer" || ev.Observation.PublicationState != state || ev.Sequence == 0 || kind != sdk.EventObservation && ev.ReplaySource != ev.Observation.Topic {
				t.Fatalf("event %d: %+v", i, ev)
			}
		}
	}
	const start, end, row = sdk.EventStartOfReplay, sdk.EventEndOfReplay, sdk.EventObservation
	drain("absent", start, end)
	p := policyRegister(t, m, publicationReg("writer"))
	drain("pending", start)
	other := policyRegister(t, m, publicationReg("other"))
	put := func(p *PluginOps, values ...*v1.PluginPublication) {
		t.Helper()
		if err := publishValues(p, values...); err != nil {
			t.Fatal(err)
		}
	}
	k := &v1.PluginPublication{Key: []byte{0, 255}, Value: []byte{1}}
	put(p, k)
	drain("current", start, row, end)
	if got[1].Observation.Key != "\x00\xff" {
		t.Fatal("binary key lost")
	}
	put(p, k)
	put(other, k)
	if !w.idle() {
		t.Fatal("unchanged or unrelated commit woke reader")
	}
	for i := range 100 {
		k.Value = []byte{byte(i)}
		put(p, k)
	}
	if len(w.publications) != 0 || w.idle() || len(reader.feed.queue) != 1 {
		t.Fatal("wake not coalesced")
	}
	drain("current", row)
	if string(got[0].Observation.Value) != "c" {
		t.Fatal("not the latest value")
	}
	put(p)
	drain("current", row)
	if !got[0].Observation.Removed {
		t.Fatal("missing removal")
	}
	put(p, k)
	p = policyRegister(t, m, publicationReg("writer"))
	drain("stale", start, row, end)
	m.publications.expire("writer", m.publications.get("writer"))
	drain("pending", start)
	put(p)
	drain("current", start, end)
	if err := m.Unregister(t.Context(), "writer"); err != nil {
		t.Fatal(err)
	}
	drain("absent", start, end)
}

// A loss can reach the successor before the old worker finishes its last
// call. The full removal during handover must also clear published values.
func TestPublishLossDuringTakeover(t *testing.T) {
	m, _ := policyManager(t, nil, false, 0)
	r := strictMapRegistration(publicationReg("source"))
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	p := policyRegister(t, m, r)
	if err := publishValues(p, &v1.PluginPublication{Key: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	ev := vpnPath(t, "10.1.1.0/24", "fd00:2::1")
	succ, release, done := replacingInTheWindow(t, m, m.source.(*fakeSource), m.plugins[r.Name], ev)
	succ.ops.noteStrictInputLoss()
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if state, values := m.publicationMap(r.Name); state != "pending" || len(values) != 0 {
		t.Fatalf("after strict loss during takeover: %s %v", state, values)
	}
}
