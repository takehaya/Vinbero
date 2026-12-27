package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

type testPolicyWriter struct {
	mu           sync.Mutex
	calls        int
	fail         error
	refuseDelete bool
	refuseColor  uint32
	live         map[bgp.SRPolicyKey]netip.Addr
}

func (w *testPolicyWriter) ApplyPluginSRPolicyLists(key bgp.SRPolicyKey, pref uint32, segs []bgp.WeightedSegmentList, pool int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls++
	if key.Color == w.refuseColor {
		return bgp.ErrSRPolicyCapacity
	}
	if w.fail != nil {
		return w.fail
	}
	if segs == nil {
		if w.refuseDelete {
			return errors.New("cannot withdraw")
		}
		delete(w.live, key)
		return nil
	}
	w.live[key] = segs[0].Segments[0]
	return nil
}
func (w *testPolicyWriter) failure(err error) { w.mu.Lock(); defer w.mu.Unlock(); w.fail = err }
func (w *testPolicyWriter) check(t *testing.T, n int, sid string) uint32 {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.live) != n {
		t.Fatalf("live %v, want %d", w.live, n)
	}
	for k, v := range w.live {
		if v.String() == sid {
			return k.Distinguisher
		}
	}
	if sid != "" {
		t.Fatalf("no %s in %v", sid, w.live)
	}
	return 0
}

func policyManager(t *testing.T, store *Store, gr bool, q int) (*Manager, *testPolicyWriter) {
	t.Helper()
	w := &testPolicyWriter{live: make(map[bgp.SRPolicyKey]netip.Addr)}
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(), Headend: newFakeHeadendOps(), Store: store, SRPolicies: w, AwaitRestartDecision: gr, Quotas: Quotas{MaxSRPolicyCandidates: q}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	return m, w
}

func policyReg(t *testing.T) Registration {
	return Registration{Name: "steer", Module: declareModule(t), Capabilities: wasm.Capabilities{wasm.CapSRPolicy: {}}, Scope: Scope{SRPolicyColors: []string{"100-400"}, SRPolicyEndpoints: []string{"2001:db8::/64"}}}
}

func policyRegister(t *testing.T, m *Manager, r Registration) *PluginOps {
	t.Helper()
	if err := m.Register(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, r.Name)
	return m.plugins[r.Name].ops
}

func candidate(n uint32) *v1.PluginSrPolicyCandidate {
	return &v1.PluginSrPolicyCandidate{Color: n, Endpoint: "2001:db8::1", Lists: []*v1.PluginSegmentList{{Segments: []string{"fd00::1"}}}}
}

func declarePolicies(p *PluginOps, items ...*v1.PluginSrPolicyCandidate) error {
	gen, err := p.ApplyBegin(uint32(policyKind))
	if err != nil {
		return err
	}
	for _, item := range items {
		data, err := proto.Marshal(&v1.PluginApplyChunk{SrPolicies: []*v1.PluginSrPolicyCandidate{item}})
		if err != nil {
			return err
		}
		if err = p.ApplyPut(gen, data); err != nil {
			return err
		}
	}
	return p.ApplyCommit(gen)
}

func TestSRPolicyDeclaration(t *testing.T) {
	m, w := policyManager(t, nil, false, 2)
	r := policyReg(t)
	p := policyRegister(t, m, r)
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		change func(*v1.PluginSrPolicyCandidate)
		want   string
	}{
		{func(c *v1.PluginSrPolicyCandidate) { c.Color = 99 }, "scope"},
		{func(c *v1.PluginSrPolicyCandidate) { c.Endpoint = "2001:db8:1::1" }, "scope"},
		{func(c *v1.PluginSrPolicyCandidate) { c.Preference = 101 }, "scope"},
		{func(c *v1.PluginSrPolicyCandidate) { c.Lists = nil }, "at least one"},
		{func(c *v1.PluginSrPolicyCandidate) { c.Lists[0].Segments = make([]string, 10) }, "1..9"},
		{func(c *v1.PluginSrPolicyCandidate) { c.Endpoint = "2001:db8::01"; c.Color = 101 }, "duplicate"},
	} {
		b := candidate(102)
		bad.change(b)
		if err := declarePolicies(p, candidate(101), b); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Fatalf("want %s, got %v", bad.want, err)
		}
	}
	if err := declarePolicies(p, candidate(100), candidate(101), candidate(102)); err == nil {
		t.Fatal("quota ignored")
	}
	w.check(t, 1, "fd00::1")
	if w.calls != 1 {
		t.Fatalf("partial writes: %d", w.calls)
	}
	grant, err := EncodeGrants(r.Capabilities, nil, nil, r.Scope)
	if err != nil {
		t.Fatal(err)
	}
	g, err := sdk.DecodeGrants(grant)
	if err != nil || g.SRPolicyMaxPreference != 100 || g.SRPolicyColors[0] != "100-400" || g.SRPolicyEndpoints[0] != "2001:db8::/64" {
		t.Fatalf("grants %+v: %v", g, err)
	}
	r.Scope.SRPolicyMaxPreference = 120
	p = policyRegister(t, m, r)
	c := candidate(100)
	c.Preference = 120
	if err := declarePolicies(p, c); err != nil {
		t.Fatal(err)
	}
	r.Scope.SRPolicyMaxPreference = 0
	p = policyRegister(t, m, r)
	w.check(t, 0, "")
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	r.Capabilities = wasm.Capabilities{wasm.CapHeadend: {}}
	r.Scope = Scope{}
	p = policyRegister(t, m, r)
	if _, err := p.ApplyBegin(7); err == nil {
		t.Fatal("missing capability accepted")
	}
	w.check(t, 0, "")
}

func TestSRPolicyNoUnchangedWrites(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	p := policyRegister(t, m, policyReg(t))
	var all []*v1.PluginSrPolicyCandidate
	for i := range 256 {
		all = append(all, candidate(uint32(i+100)))
	}
	for range 2 {
		if err := declarePolicies(p, all...); err != nil {
			t.Fatal(err)
		}
	}
	if w.calls != 256 {
		t.Fatal(w.calls)
	}
}

func TestSRPolicyRetryAndRemoval(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	p := policyRegister(t, m, policyReg(t))
	w.failure(bgp.ErrSRPolicyCapacity)
	const key = "sr_policy/100/2001:db8::1"
	if err := declarePolicies(p, candidate(100)); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	check := func(want reason) {
		t.Helper()
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		if (p.PendingDeclarations() != 0) != (want != 0) {
			t.Fatalf("pending declaration status disagrees with %v", want)
		}
		if got := p.policyState().issues[key]; got != want {
			t.Fatalf("self %v want %v", got, want)
		}
	}
	check(v1.PluginItemStatus_REASON_CAPACITY)
	p.BeginInstance()
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	w.failure(nil)
	m.applyMu.Lock()
	p.policyState().next = time.Now()
	m.applyMu.Unlock()
	p.retryPolicies()
	w.check(t, 1, "fd00::1")
	check(0)
	w.failure(errors.New("map unavailable"))
	if err := declarePolicies(p); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	check(v1.PluginItemStatus_REASON_NOT_INSTALLABLE)
	if err := m.Unregister(context.Background(), "steer"); err == nil {
		t.Fatal("unregister succeeded")
	}
	w.check(t, 1, "fd00::1")
	w.failure(nil)
	if err := m.Unregister(context.Background(), "steer"); err != nil {
		t.Fatal(err)
	}
	w.check(t, 0, "")
}

func TestSRPolicyRestart(t *testing.T) {
	for _, tc := range []string{"cold", "quota", "replay", "deadline", "narrow"} {
		t.Run(tc, func(t *testing.T) {
			store, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			r := policyReg(t)
			first, w := policyManager(t, store, false, 0)
			old := policyRegister(t, first, r)
			if err := declarePolicies(old, candidate(100), candidate(101)); err != nil {
				t.Fatal(err)
			}
			id := w.check(t, 2, "fd00::1")
			first.Close(context.Background())
			info, err := os.Stat(store.policyPath(r.Name))
			if err != nil || info.Size() == 0 {
				t.Fatal(err)
			}
			q := 0
			if tc == "quota" {
				q = 1
			}
			m, w := policyManager(t, store, tc != "cold", q)
			if err = m.Restore(context.Background()); err != nil {
				t.Fatal(err)
			}
			waitDelivered(t, m, r.Name)
			if tc == "cold" || tc == "quota" {
				w.check(t, 0, "")
				m.applyMu.Lock()
				defer m.applyMu.Unlock()
				var disk policyState
				if err := m.plugins[r.Name].ops.loadPoliciesLocked(&disk, false); err != nil || len(disk.saved) != 0 {
					t.Fatalf("discarded candidates persisted: %v, %v", disk.saved, err)
				}
				return
			}
			if got := w.check(t, 2, "fd00::1"); got != id {
				t.Fatalf("ID %d want %d", got, id)
			}
			p := m.plugins[r.Name].ops
			if err := declarePolicies(p); err != nil {
				t.Fatal(err)
			}
			w.check(t, 2, "fd00::1")
			if tc == "narrow" {
				r.Scope.SRPolicyColors = []string{"101"}
				policyRegister(t, m, r)
				w.check(t, 1, "fd00::1")
				return
			}
			p = policyRegister(t, m, r)
			p.BeginInstance()
			if err = p.Publish(); err != nil {
				t.Fatal(err)
			}
			c := candidate(100)
			c.Lists[0].Segments[0] = "fd00::2"
			if err = declarePolicies(p, c, candidate(102)); err != nil {
				t.Fatal(err)
			}
			w.check(t, 3, "fd00::1")
			if tc == "deadline" {
				m.applyMu.Lock()
				p.restoredHoldOverride = time.Millisecond
				m.applyMu.Unlock()
				m.RestartDecided()
				// The withdrawal reduces the count before the new SID is written.
				key := bgp.SRPolicyKey{Color: 100, Endpoint: netip.MustParseAddr(c.Endpoint), Distinguisher: id}
				waitFor(t, "the deferred SID after the restart deadline", func() bool {
					w.mu.Lock()
					defer w.mu.Unlock()
					return len(w.live) == 2 && w.live[key].String() == "fd00::2"
				})
			} else {
				worker := m.plugins[r.Name].worker
				worker.liveQueued.Add(1)
				before := worker.replayEnd.Load()
				m.RestartDecided()
				until := time.Now().Add(3 * time.Second)
				for worker.replayEnd.Load() <= before && time.Now().Before(until) {
					time.Sleep(time.Millisecond)
				}
				waitDelivered(t, m, r.Name)
				if worker.replayEnd.Load() <= before {
					t.Fatal("no post-decision replay")
				}
				if err = declarePolicies(p, c); err != nil {
					t.Fatal(err)
				}
				w.check(t, 2, "fd00::1")
				worker.liveQueued.Add(-1)
				if err = declarePolicies(p, c, candidate(102)); err != nil {
					t.Fatal(err)
				}

			}
			w.check(t, 2, "fd00::2")
		})
	}
}

func TestSRPolicyScopeRanges(t *testing.T) {
	for _, raw := range []string{"0", "101-100", "-1", "1-2-3", fmt.Sprint(uint64(1) << 32)} {
		if _, err := ParseScope(ScopeSpec{SRPolicyColors: []string{raw}}); err == nil {
			t.Fatal(raw)
		}
	}
}

func TestSRPolicyRefusedChunk(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	p := policyRegister(t, m, policyReg(t))
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	gen, err := p.ApplyBegin(7)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&v1.PluginApplyChunk{SrPolicies: []*v1.PluginSrPolicyCandidate{candidate(101)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyPut(gen, raw); err != nil {
		t.Fatal(err)
	}
	p.RefusePut(gen, "over buffer limit")
	if err := p.ApplyCommit(gen); err == nil {
		t.Fatal("committed a partial declaration")
	}
	if w.calls != 1 {
		t.Fatal(w.calls)
	}
}

func TestSRPolicyFailedRemovalConsumesQuota(t *testing.T) {
	m, w := policyManager(t, nil, false, 1)
	p := policyRegister(t, m, policyReg(t))
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	w.refuseDelete = true
	w.mu.Unlock()
	if err := declarePolicies(p, candidate(101)); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	w.check(t, 1, "fd00::1")
	w.mu.Lock()
	w.refuseDelete = false
	w.mu.Unlock()
	m.applyMu.Lock()
	p.policyState().next = time.Now()
	m.applyMu.Unlock()
	p.retryPolicies()
	w.check(t, 1, "fd00::1")
	if p.PendingDeclarations() != 0 {
		t.Fatal("replacement never settled")
	}
}

func TestSRPolicyInputTrapAndLoss(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			m, w := policyManager(t, nil, false, 0)
			r := policyReg(t)
			r.Backend, r.NativeID, r.Module = BackendNative, "bgp-observer", nil
			r.Families = []bgp.Family{bgp.FamilyVPNv4}
			r.Input = customInputPolicy(1, 0)
			r.Input.OnInputLoss = loss
			p := policyRegister(t, m, r)
			if err := declarePolicies(p, candidate(100)); err != nil {
				t.Fatal(err)
			}
			w.check(t, 1, "fd00::1")
			if err := p.failInputSparing("trap"); err != nil {
				t.Fatal(err)
			}
			w.check(t, 1, "fd00::1")
			p.BeginInstance()
			if wait := p.retryPolicies(); wait != 0 {
				t.Fatalf("trap restart set a takeover deadline: %v", wait)
			}
			w.check(t, 1, "fd00::1")
			p = policyRegister(t, m, r)
			w.check(t, 1, "fd00::1")
			if err := p.failInput("incomplete"); err != nil {
				t.Fatal(err)
			}
			w.check(t, 0, "")
		})
	}
}

func TestSRPolicyRestartHandover(t *testing.T) {
	for _, tc := range []string{"add-input", "restart-again"} {
		t.Run(tc, func(t *testing.T) {
			store, err := NewStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			r := policyReg(t)
			first, _ := policyManager(t, store, false, 1)
			if err := declarePolicies(policyRegister(t, first, r), candidate(100)); err != nil {
				t.Fatal(err)
			}
			first.Close(context.Background())
			restore := func() (*Manager, *testPolicyWriter) {
				m, w := policyManager(t, store, true, 1)
				if err := m.Restore(context.Background()); err != nil {
					t.Fatal(err)
				}
				waitDelivered(t, m, r.Name)
				return m, w
			}
			m, w := restore()
			w.check(t, 1, "fd00::1")
			if tc == "add-input" {
				r.Backend, r.NativeID, r.Module = BackendNative, "bgp-observer", nil
				r.Families = []bgp.Family{bgp.FamilyVPNv4}
				r.Input = customInputPolicy(1, 0)
				if err := m.Register(context.Background(), r); !errors.Is(err, ErrInputPolicyHeld) {
					t.Fatalf("expected input policy refusal, got %v", err)
				}
				w.check(t, 1, "fd00::1")
				return
			}
			if err := declarePolicies(m.plugins[r.Name].ops, candidate(101)); err != nil {
				t.Fatal(err)
			}
			w.check(t, 2, "fd00::1")
			m.Close(context.Background())
			_, restarted := restore()
			restarted.check(t, 2, "fd00::1")
		})
	}
}

func TestSRPolicyReplayAfterLiveBatch(t *testing.T) {
	calls := 0
	w, release := pausedBatchWorker(t, 2, func(context.Context, []byte) ([]byte, error) {
		calls++
		return nil, nil
	}, func(err error) { t.Error(err) }, func(*v1.PluginEventStatus) {})
	w.trackLive.Store(true)
	epoch := w.beginSnapshot()
	w.endSnapshot()
	w.submitLiveRoute(liveTestRoute(1))
	w.submitLiveRoute(liveTestRoute(2))
	if w.completeReplay(epoch) {
		t.Fatal("complete while two routes are queued")
	}
	release()
	batchWorkerIdle(t, w)
	if calls != 1 || !w.completeReplay(epoch) {
		t.Fatalf("after one batch: calls %d, pending %d", calls, w.liveQueued.Load())
	}
}

func TestSRPolicyFailedSaveThenWithdrawal(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, w := policyManager(t, store, false, 0)
	r := policyReg(t)
	p := policyRegister(t, m, r)
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	s := p.policyState()
	s.declared, err = decodePolicies([]*v1.PluginSrPolicyCandidate{candidate(100)}, &r.Scope)
	if err != nil {
		t.Fatal(err)
	}
	// Let the rename succeed but fail the following directory sync.
	p.policies.syncDir = func(string) error { return errors.New("directory sync failed") }
	p.reconcilePoliciesLocked(s)
	w.check(t, 1, "fd00::1")
	if p.PendingDeclarations() != 1 {
		t.Fatal("failed save not reported")
	}
	var visible policyState
	if err := p.loadPoliciesLocked(&visible, true); err != nil || len(visible.held) != 1 {
		t.Fatalf("rename was not visible: %v, %v", visible.held, err)
	}
	// The withdrawal returns to the last confirmed snapshot. A failed
	// retry must keep the issue, and a successful one must rewrite disk.
	s.declared = nil
	p.reconcilePoliciesLocked(s)
	w.check(t, 0, "")
	if p.PendingDeclarations() != 1 {
		t.Fatal("forgot the unconfirmed save")
	}
	p.policies.syncDir = syncDir
	p.reconcilePoliciesLocked(s)
	var restored policyState
	if err := p.loadPoliciesLocked(&restored, true); err != nil {
		t.Fatal(err)
	}
	if len(restored.held) != 0 || p.PendingDeclarations() != 0 {
		t.Fatalf("restored %v, pending %d", restored.held, p.PendingDeclarations())
	}
}

func TestSRPolicyTakeoverDeadline(t *testing.T) {
	t.Run("adjacent deadlines", func(t *testing.T) {
		c := srCandidate{Color: 100, Endpoint: netip.MustParseAddr("2001:db8::1"), Preference: 100, Segments: []netip.Addr{netip.MustParseAddr("fd00::1")}}
		set := srSet{c.key(): c}
		now := time.Now()
		decision := now.Add(-restoredHoldAfterDecision)
		gap := restoredRetryEvery / 2
		s := &policyState{declared: set, installed: srSet{c.key(): c}, held: set, inherited: decision.Add(gap)}
		p := &PluginOps{applyMu: new(sync.Mutex), gen: genHolds, policyName: "steer",
			policies:      &policyBook{writer: &testPolicyWriter{}, owners: map[string]*policyState{"steer": s}},
			restoredState: restoredState{decided: true, at: decision}}
		wait := p.retryPolicies()
		if len(s.held) != 0 || wait > gap || (wait == 0 && len(s.declared) != 0) {
			t.Fatalf("after restart expiry, held=%d declared=%d next check in %v, want within %v", len(s.held), len(s.declared), wait, gap)
		}
	})
	t.Run("death during handover", func(t *testing.T) {
		for _, gen := range []generationState{genDiedTakingOver, genDiedHandingOver} {
			s := &policyState{inherited: time.Now()}
			p := &PluginOps{gen: gen, applyMu: new(sync.Mutex), policyName: "steer",
				policies: &policyBook{owners: map[string]*policyState{"steer": s}}}
			if p.retryPolicies() <= 0 {
				t.Errorf("generation %v stopped checking before becoming a dead holder", gen)
			}
		}
	})
	for _, adopt := range []bool{false, true} {
		t.Run(fmt.Sprintf("adopt=%t", adopt), func(t *testing.T) {
			m, w := policyManager(t, nil, false, 1)
			r := policyReg(t)
			r.Backend, r.NativeID, r.Module = BackendNative, "bgp-observer", nil
			r.Families = []bgp.Family{bgp.FamilyVPNv4}
			r.Input = customInputPolicy(1, 0)
			if err := declarePolicies(policyRegister(t, m, r), candidate(100)); err != nil {
				t.Fatal(err)
			}
			r.Scope.SRPolicyColors = []string{"100"}
			p := policyRegister(t, m, r)
			m.applyMu.Lock()
			since := p.policyState().inherited
			m.applyMu.Unlock()
			if since.IsZero() || p.retryPolicies() <= 0 {
				t.Fatal("silent replacement has no deadline")
			}
			p = policyRegister(t, m, r)
			m.applyMu.Lock()
			again := p.policyState().inherited
			m.applyMu.Unlock()
			if again != since {
				t.Fatal("second replacement extended the deadline")
			}
			if adopt {
				if err := declarePolicies(p, candidate(100)); err != nil {
					t.Fatal(err)
				}
			} else if err := declarePolicies(p, candidate(101)); err == nil {
				t.Fatal("accepted revoked color")
			}
			w.failure(errors.New("withdrawal failed"))
			m.applyMu.Lock()
			p.restoredHoldOverride = time.Nanosecond
			m.applyMu.Unlock()
			p.policySweeper.wake()
			p.policySweeper.waitIdle()
			w.check(t, 1, "fd00::1")
			if adopt {
				w.mu.Lock()
				defer w.mu.Unlock()
				if w.calls != 1 {
					t.Fatalf("identical declaration made %d extra writes", w.calls-1)
				}
				return
			}
			if p.PendingDeclarations() == 0 {
				t.Fatal("failed expiry lost its retry")
			}
			w.failure(nil)
			m.applyMu.Lock()
			p.policyState().next = time.Now()
			m.applyMu.Unlock()
			p.retryPolicies()
			w.check(t, 0, "")
		})
	}
}

func TestSRPolicyFailedRestoreSurvivesRestart(t *testing.T) {
	t.Run("snapshot capacity", func(t *testing.T) {
		store, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		m, w := policyManager(t, store, true, 1024)
		m.policies.pool = 1024
		w.refuseColor = 1
		r := policyReg(t)
		r.Scope.SRPolicyColors = []string{"1-1025"}
		p := policyRegister(t, m, r)
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		s := p.policyState()
		s.held = make(srSet)
		c := srCandidate{Endpoint: netip.MustParseAddr("2001:db8::1"), Preference: 100, Segments: []netip.Addr{netip.MustParseAddr("fd00::1")}}
		for c.Color = 1; c.Color <= 1024; c.Color++ {
			s.held[c.key()] = c
		}
		s.declared = srSet{c.key(): c}
		p.reconcilePoliciesLocked(s)
		var disk policyState
		if err := p.loadPoliciesLocked(&disk, true); err != nil || len(disk.held) != 1024 {
			t.Fatalf("unrestorable snapshot of %d keys: %v", len(disk.saved), err)
		}
		if s.issues[c.key()] != v1.PluginItemStatus_REASON_CAPACITY {
			t.Fatal("new key did not wait for the hold to end")
		}
		p.endPolicyHoldLocked(s)
		p.reconcilePoliciesLocked(s)
		if !c.equal(s.installed[c.key()]) || len(s.installed) != 1 {
			t.Fatal("new key did not take over after release")
		}
	})
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r := policyReg(t)
	first, w := policyManager(t, store, false, 1)
	if err := declarePolicies(policyRegister(t, first, r), candidate(100)); err != nil {
		t.Fatal(err)
	}
	id := w.check(t, 1, "fd00::1")
	first.Close(ctx)

	second, w := policyManager(t, store, true, 1)
	w.failure(errors.New("map unavailable"))
	if err := second.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, second, r.Name)
	w.check(t, 0, "")
	second.Close(ctx)

	third, w := policyManager(t, store, true, 1)
	if err := third.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, third, r.Name)
	if got := w.check(t, 1, "fd00::1"); got != id {
		t.Fatalf("restored owner %d, want %d", got, id)
	}
}

func TestSRPolicyStrictLossAcrossFailedTakeover(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	r := strictMapRegistration(policyReg(t))
	p := policyRegister(t, m, r)
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	w.failure(errors.New("withdrawal unavailable"))
	if err := p.failInput("lost"); err == nil {
		t.Fatal("expected incomplete cleanup")
	}
	r.Capabilities, r.Scope = wasm.Capabilities{}, Scope{}
	if err := m.Register(t.Context(), r); err == nil || !strings.Contains(err.Error(), "SR Policy removals pending") {
		t.Fatalf("expected failed policy revocation, got %v", err)
	}
	if !m.isFlushPending(r.Name) {
		t.Fatal("lost the owner's cleanup before taking over")
	}
	w.failure(nil)
	policyRegister(t, m, r)
	w.check(t, 0, "")
	if m.isFlushPending(r.Name) {
		t.Fatal("cleanup still pending")
	}
}

func TestSRPolicyLossWhileNarrowing(t *testing.T) {
	m, w := policyManager(t, nil, false, 0)
	r := strictMapRegistration(policyReg(t))
	r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
	p := policyRegister(t, m, r)
	if err := declarePolicies(p, candidate(100)); err != nil {
		t.Fatal(err)
	}
	w.failure(errors.New("withdrawal refused"))
	r.Scope.SRPolicyColors = []string{"200"}
	ev := vpnPath(t, "10.1.1.0/24", "fd00:2::1")
	succ, release, done := registeringInTheWindow(t, m, m.source.(*fakeSource), m.plugins[r.Name], ev, r)
	succ.ops.noteInputLoss()
	release()
	if err := <-done; err == nil {
		t.Fatal("narrower grant accepted while color 100 was still installed")
	}
	w.failure(nil)
	policyRegister(t, m, r)
	w.check(t, 0, "")
}

func TestWeightedPolicySnapshot(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := policyReg(t)
	first, _ := policyManager(t, store, false, 0)
	p := policyRegister(t, first, r)
	c := candidate(100)
	c.Lists = append(c.Lists, &v1.PluginSegmentList{Segments: []string{"fd00::2"}, Weight: 3})
	for _, weight := range []uint32{3, 7} {
		c.Lists[1].Weight = weight
		if err := declarePolicies(p, c); err != nil {
			t.Fatal(err)
		}
	}
	first.Close(context.Background())
	m, w := policyManager(t, store, true, 0)
	if err = m.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitDelivered(t, m, r.Name)
	w.check(t, 1, "fd00::1")
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	for _, candidate := range m.plugins[r.Name].ops.policyState().installed {
		if len(candidate.Lists) != 2 || candidate.Lists[1].Weight != 7 {
			t.Fatal(candidate)
		}
	}
}
