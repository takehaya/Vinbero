package cplane

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// The observer makes no declarations of its own. Drive its real worker
// callbacks, manager and timers, and supply declarations through its ops.
// Keep the oracle independent of the bookkeeping used for retry and handover.
type managerModel struct {
	m        *Manager
	r        Registration
	store    *Store
	maps     *mapModelRegistry
	head     *fakeHeadendOps
	sr       *testPolicyWriter
	trace    []string
	revision uint64

	// A successor can hold a predecessor's declarations only until expiry.
	// After loss or a terminal stop even that temporary hold is forbidden.
	value, prefix string
	color         uint32
	remove, full  bool
	healthy       bool
}

func (x *managerModel) start(t *testing.T, restart bool) {
	var err error
	x.sr = &testPolicyWriter{live: make(map[bgp.SRPolicyKey]netip.Addr)}
	x.m, err = NewManager(ManagerConfig{AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(),
		Headend: x.head, Maps: x.maps, SRPolicies: x.sr, Store: x.store, AwaitRestartDecision: restart})
	if err != nil {
		t.Fatal(err)
	}
}

func (x *managerModel) faults(bits int) {
	x.healthy = bits == 0
	x.m.applyMu.Lock()
	defer x.m.applyMu.Unlock()
	x.head.mu.Lock()
	defer x.head.mu.Unlock()
	x.sr.mu.Lock()
	defer x.sr.mu.Unlock()
	x.maps.bad, x.maps.mode, x.maps.fault, x.maps.failRead = backends, 0, nil, ""
	x.head.failOn, x.head.failDel, x.head.listErr = "", "", nil
	x.sr.fail = nil
	if bits&1 != 0 {
		x.maps.fault = syscall.ENOSPC
	}
	if bits&2 != 0 {
		x.head.failDel = x.prefix
	}
	if bits&4 != 0 {
		x.maps.failRead = buckets
		if bits&32 != 0 {
			x.maps.failRead = backends
		}
	}
	if bits&8 != 0 {
		x.sr.fail = syscall.EIO
	}
	if bits&16 != 0 {
		x.head.listErr = syscall.EIO
	}
	if bits&32 != 0 {
		x.head.failOn = "10.0.0.1/32"
	}
	if bits&64 != 0 {
		x.maps.mode = 1
	}
}

func (x *managerModel) empty() {
	x.value, x.prefix, x.color = "", "", 0
}

func (x *managerModel) register(t *testing.T, wide bool) error {
	x.remove = false
	x.r.Scope.Maps = []string{backends}
	if wide {
		x.r.Scope.Maps = append(x.r.Scope.Maps, buckets)
	}
	// Changing configuration bounds the predecessor's dispatch by the
	// takeover deadline even when the two grants happen to be identical.
	x.r.Config = []byte{byte(len(x.trace))}
	err := x.m.Register(t.Context(), x.r)
	synctest.Wait()
	x.empty()
	if err != nil {
		x.trace = append(x.trace, fmt.Sprintf("failed(%v)", err))
	}
	return err
}

func (x *managerModel) declare(t *testing.T, p *PluginOps, kind int) {
	x.revision++
	var err error
	switch kind {
	case 0:
		x.value = string(rune('a' + x.revision))
		err = declareMaps(p, entry(backends, "a", x.value))
	case 1:
		x.color = 100 + uint32(x.revision)
		err = declarePolicies(p, candidate(x.color))
	case 2:
		x.prefix = fmt.Sprintf("10.0.0.%d/32", 1+x.revision%2)
		msg := headendComposition(x.revision, x.prefix)
		msg.ForwardingHeadends[0].Context = "vpn"
		err = putComposition(p, msg)
	}
	if err != nil && !acceptedWaiting(err) {
		t.Fatalf("declaration %d: %v (%v)", kind, err, x.trace)
	}
}

func (x *managerModel) check() string {
	x.m.applyMu.Lock()
	defer x.m.applyMu.Unlock()
	live := x.maps.tables[backends].live
	if len(live) > 1 || live["a"] != x.value || len(x.maps.tables[buckets].live) != 0 {
		return fmt.Sprintf("map %v want %q", live, x.value)
	}
	if len(x.head.v4) != len(x.head.owner4) || len(x.head.v4) > 1 ||
		(x.prefix == "" && len(x.head.v4) != 0) ||
		(x.prefix != "" && (x.head.v4[x.prefix] == nil || x.head.owner4[x.prefix] != bpf.OwnerPluginBundle(x.r.Name))) {
		return fmt.Sprintf("dispatch %v want %q", x.head.owner4, x.prefix)
	}
	if len(x.sr.live) > 1 || (x.color == 0) != (len(x.sr.live) == 0) {
		return fmt.Sprintf("candidates %v want %d", x.sr.live, x.color)
	}
	for k, sid := range x.sr.live {
		if k.Color != x.color || k.Endpoint.String() != "2001:db8::1" || sid.String() != "fd00::1" {
			return fmt.Sprintf("candidate %v want %d", x.sr.live, x.color)
		}
	}
	return ""
}

// Check the installed part of the standing declarations before expiry.
// Checking only at the end would also accept premature removal.
func (x *managerModel) standing(value string, color uint32) bool {
	x.m.applyMu.Lock()
	defer x.m.applyMu.Unlock()
	if value != "" && x.maps.tables[backends].live["a"] != value {
		return false
	}
	for k := range x.sr.live {
		if k.Color == color {
			return true
		}
	}
	return color == 0
}

func (x *managerModel) step(t *testing.T, op int) string {
	p := x.m.plugins[x.r.Name]
	value, color := x.value, x.color
	checkHold := op >= 1 && op <= 3 && x.healthy && !x.full && x.standing(value, color)
	switch {
	case op == 0:
		x.trace = append(x.trace, "unregister")
		x.empty()
		x.remove, x.full = true, true
		if err := x.m.Unregister(t.Context(), x.r.Name); err != nil {
			x.trace = append(x.trace, fmt.Sprintf("failed(%v)", err))
		}
	case op <= 2 || p == nil || p.isDead():
		wide := op%2 == 0
		x.trace = append(x.trace, fmt.Sprintf("register(%t)", wide))
		if x.register(t, wide) != nil {
			return ""
		}
		if x.full {
			if msg := x.check(); msg != "" {
				return "takeover " + msg
			}
			x.full = false
		}
	case op == 3:
		x.trace = append(x.trace, "trap")
		if !p.worker.submitBarrier(func() { p.worker.onFail(syscall.EIO) }) {
			t.Fatal("trap not delivered")
		}
		synctest.Wait()
		x.prefix = ""
		if p.isDead() {
			x.trace = append(x.trace, "stopped")
			x.empty()
			x.full = true
		}
	case op == 4:
		x.trace = append(x.trace, "loss")
		p.ops.noteStrictInputLoss()
		x.empty()
		x.full = true
	case op == 5:
		x.trace = append(x.trace, "replay")
		p.worker.owe()
		x.m.repaySnapshotDebt(p)
	case op == 6:
		x.trace = append(x.trace, "tick")
		time.Sleep(retryInterval)
	case op == 7 && x.store != nil:
		x.trace = append(x.trace, "restore")
		x.m.Close(t.Context())
		// The SR Policy writer has no read API. Also exercise a failed
		// read of the saved candidates when the table was unavailable.
		if x.sr.fail != nil {
			if err := os.WriteFile(x.store.policyPath(x.r.Name), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		x.start(t, true)
		x.empty()
		x.full = false // restart holds have their own deadline
		if err := x.m.Restore(t.Context()); err != nil {
			t.Fatal(err)
		}
	default:
		if ready, _, _ := p.ops.InputState(); ready {
			x.trace = append(x.trace, fmt.Sprintf("declare(%d)", op%3))
			x.full = false
			x.declare(t, p.ops, op%3)
		}
	}
	synctest.Wait()
	if checkHold && !x.full && !x.standing(value, color) {
		return fmt.Sprintf("lost standing map value %q or candidate %d before expiry", value, color)
	}
	return ""
}

func (x *managerModel) run(t *testing.T, seed uint64) string {
	rng := rand.New(rand.NewPCG(737, seed))
	f := &testMaps{tables: map[string]*testMap{}}
	for _, id := range []string{backends, buckets} {
		f.tables[id] = &testMap{testMaps: f, name: id, live: rows{}}
	}
	x.maps = &mapModelRegistry{testMaps: f, active: true}
	x.head = newFakeHeadendOps()
	// Sample disk-backed runs to cover real manifests without requiring a
	// filesystem sync for every generation in the long run.
	if seed%128 == 0 {
		var err error
		x.store, err = NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
	}
	x.r = strictMapRegistration(Registration{Name: "lb", Capabilities: wasm.Capabilities{wasm.CapHeadend: {}, wasm.CapMap: {}, wasm.CapSRPolicy: {}},
		Scope: Scope{HeadendPrefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, HeadendV4Slots: []uint32{16},
			SRPolicyColors: []string{"100-400"}, SRPolicyEndpoints: []string{"2001:db8::/64"}}})
	if seed%4 != 1 {
		x.r.Input.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_STRICT
	}
	x.start(t, false)
	defer func() { x.m.Close(t.Context()); synctest.Wait() }()
	if err := x.register(t, false); err != nil {
		t.Fatal(err)
	}
	p := x.m.plugins[x.r.Name].ops
	x.declare(t, p, 2)
	bits := rng.IntN(16)
	x.trace = append(x.trace, fmt.Sprintf("faults(%d)", bits))
	x.faults(bits)
	x.declare(t, p, 0)
	x.declare(t, p, 1)
	synctest.Wait()
	for range 4 + rng.IntN(9) {
		if rng.IntN(2) == 0 {
			bits = rng.IntN(128)
			if rng.IntN(3) == 0 {
				bits = 0
			}
			x.trace = append(x.trace, fmt.Sprintf("faults(%d)", bits))
			x.faults(bits)
		}
		if msg := x.step(t, rng.IntN(12)); msg != "" {
			return msg
		}
	}
	x.faults(0)
	x.trace = append(x.trace, "recover")
	// Only a failed operator action needs an operator retry. All other
	// outstanding work, including death cleanup, must finish on timers.
	if x.remove {
		if x.m.plugins[x.r.Name] != nil || x.m.isUnrestored(x.r.Name) {
			if err := x.m.Unregister(t.Context(), x.r.Name); err != nil {
				return err.Error()
			}
		}
	} else if x.m.plugins[x.r.Name] == nil {
		x.trace = append(x.trace, "register(true)")
		if err := x.register(t, true); err != nil {
			return err.Error()
		}
		if x.full {
			if msg := x.check(); msg != "" {
				return "takeover " + msg
			}
		}
	}
	x.m.RestartDecided()
	time.Sleep(2 * time.Minute)
	synctest.Wait()
	if msg := x.check(); msg != "" {
		return "settled " + msg
	}
	if x.m.isFlushPending(x.r.Name) || x.m.isUnrestored(x.r.Name) {
		return "pending owner"
	}
	if x.remove && (len(x.maps.OwnerMaps(x.r.Name)) != 0 || x.m.plugins[x.r.Name] != nil) {
		return "pending unregister"
	}
	if pl := x.m.plugins[x.r.Name]; pl != nil {
		x.m.applyMu.Lock()
		defer x.m.applyMu.Unlock()
		p := pl.ops
		if ready, _, owed := p.InputState(); owed || (!pl.isDead() && !ready) || p.PendingDeclarations() != 0 {
			return "pending declarations"
		}
		if s := p.mapOwner(); s != nil {
			if s.hasHold() || !s.retry.IsZero() || len(s.problems) != 0 {
				return "pending map"
			}
			for _, table := range s.tables {
				if !table.inherited.IsZero() || table.uncertain || !table.clean {
					return "unconfirmed map"
				}
			}
		}
		if s := p.policyState(); s != nil && (len(s.held) != 0 || !s.inherited.IsZero() || !s.next.IsZero() || len(s.issues) != 0) {
			return "pending candidate"
		}
	}
	return ""
}

// Set VINBERO_MANAGER_SEQUENCES for a longer run, or start at a
// particular seed with VINBERO_MANAGER_SEED. Each seed is independent.
func TestManagerMapModel(t *testing.T) {
	number := func(name string, fallback int) int {
		if v := os.Getenv(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				t.Fatal(name, v)
			}
			return n
		}
		return fallback
	}
	first := number("VINBERO_MANAGER_SEED", 0)
	n := number("VINBERO_MANAGER_SEQUENCES", 1100)
	if n == 0 {
		t.Fatal("empty sequence range")
	}
	synctest.Test(t, func(t *testing.T) {
		failures := 0
		for i := range n {
			x := new(managerModel)
			if msg := x.run(t, uint64(first+i)); msg != "" {
				failures++
				if failures <= 10 {
					t.Errorf("seed %d %v: %s", first+i, x.trace, msg)
				}
			}
		}
		t.Logf("%d seeds starting at %d, %d failures", n, first, failures)
	})
}
