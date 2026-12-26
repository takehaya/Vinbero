package server

import (
	"errors"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/locator"
)

func TestSidRules_InstalledPrefixes(t *testing.T) {
	const addr = "fd00:aaaa:b002:c001::"
	const base = "fd00:aaaa:b002::/48"
	const end = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	t.Run("forcedOwnerDelete", func(t *testing.T) {
		s := NewSidFunctionServer(sidRuleMapOps(t), nil, usidLocator(t, "loc1", base), zap.NewNop())
		if err := s.createOneSidFunction(uaSidFunction(addr + "/64")); err != nil {
			t.Fatal(err)
		}
		loc := locator.Locator{Name: "nested", Prefix: netip.MustParsePrefix("fd00:aaaa:b002:c000::/56"), BlockLen: 40, NodeLen: 16, FunctionLen: 16, ArgumentLen: 56, Behavior: locator.BehaviorClassic, FunctionAutoStart: 256, FunctionAutoEnd: 256}
		if err := s.AddLocatorAndClaim(&loc); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteLocatorGuarded("loc1", true); err != nil {
			t.Fatal(err)
		}
		next := &v1.SidFunction{Action: end, LocatorRef: &v1.LocatorRef{Name: "nested"}}
		if err := s.createOneSidFunction(next); !errors.Is(err, locator.ErrPoolExhausted) {
			t.Fatalf("nested allocation = %s, %v, want pool exhausted", next.TriggerPrefix, err)
		}
	})
	t.Run("pluginSweep", func(t *testing.T) {
		ops := sidRuleMapOps(t)
		orig := usidLocator(t, "loc1", base)
		owner := bpf.OwnerPluginBundle("example")
		plugin := cplane.NewLocalSIDSet(orig, ops, nil, nil)
		out, _, err := plugin.Apply(owner, []cplane.LocalSID{{Name: "test", Locator: "loc1", Slot: 32}}, -1)
		if err != nil {
			t.Fatal("apply", err)
		}
		prefix := out[0].SID.String() + "/64"
		s := NewSidFunctionServer(ops, nil, locator.NewManager(), zap.NewNop())
		if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
			t.Fatal("install before registering locator", err)
		}
		m := usidLocator(t, "loc1", base)
		export.MarkInstalledSIDs(ops, m, zap.NewNop())
		plugin = cplane.NewLocalSIDSet(m, ops, nil, nil)
		if _, _, err := plugin.Apply(owner, nil, -1); err != nil {
			t.Fatal(err)
		}
		s = NewSidFunctionServer(ops, nil, m, zap.NewNop())
		if err := s.deleteOneSidFunction(prefix); err != nil {
			t.Fatal(err)
		}
		entries, err := ops.ListSidFunctions()
		if err != nil {
			t.Fatal(err)
		}
		if b, ok := m.BindingOf(out[0].SID); ok {
			t.Errorf("live entries %v, leaked binding %+v", entries, b)
		}
	})
	t.Run("default", func(t *testing.T) {
		m := locator.NewManager()
		loc := locator.Locator{Name: "zero", Prefix: netip.MustParsePrefix("::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0, FunctionAutoEnd: 1}
		if err := m.Add(&loc); err != nil {
			t.Fatal(err)
		}
		s := NewSidFunctionServer(sidRuleMapOps(t), nil, m, zap.NewNop())
		if err := s.createOneSidFunction(&v1.SidFunction{Action: end, TriggerPrefix: "::/0"}); err != nil {
			t.Fatal(err)
		}
		if err := s.deleteOneSidFunction("::/0"); err != nil {
			t.Fatal(err)
		}
		if b, ok := m.BindingOf(netip.IPv6Unspecified()); ok {
			t.Errorf("leaked binding %+v", b)
		}
	})
	t.Run("sharedRetry", func(t *testing.T) {
		ops := sidRuleMapOps(t)
		server := func() *SidFunctionServer {
			return NewSidFunctionServer(ops, nil, usidLocator(t, "loc1", base), zap.NewNop())
		}
		s := server()
		create := func() error {
			f := uaSidFunction("")
			fn := uint32(0xc001)
			f.LocatorRef = &v1.LocatorRef{Name: "loc1", Function: &fn}
			return s.createOneSidFunction(f)
		}
		if err := create(); err != nil {
			t.Fatal(err)
		}
		if err := s.createOneSidFunction(&v1.SidFunction{Action: end, TriggerPrefix: addr + "/128"}); err != nil {
			t.Fatal(err)
		}
		if err := create(); err != nil {
			t.Fatal("before restart", err)
		}
		s = server()
		export.MarkInstalledSIDs(ops, s.locatorMgr, zap.NewNop())
		if err := create(); err != nil {
			t.Error("pinned retry after restart", err)
		}
		if err := s.createOneSidFunction(uaSidFunction(addr + "/64")); err != nil {
			t.Error("direct retry after restart", err)
		}
	})
}

func TestSidRules_HeldIdentityCannotShadowUA(t *testing.T) {
	const addr = "fd00:aaaa:b002:c001::"
	ops := sidRuleMapOps(t)
	ops.SetSidHoldTime(time.Minute)
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	request := func() *v1.SidFunction {
		fn := uint32(0xc001)
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1", Function: &fn}}
	}
	if err := s.createOneSidFunction(request()); err != nil {
		t.Fatal("create", err)
	}
	if err := s.deleteOneSidFunction(addr + "/128"); err != nil {
		t.Fatal("delete", err)
	}
	if err := s.createOneSidFunction(uaSidFunction(addr + "/64")); err != nil {
		t.Fatal("uA", err)
	}
	holds, err := ops.ListSidHolds()
	if err != nil || len(holds) != 1 {
		t.Fatal("holds", holds, err)
	}
	if err := s.createOneSidFunction(request()); err == nil {
		entries, err := ops.ListSidFunctions()
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("pinned retry reclaimed a hold over a live uA, entries %v", entries)
	} else {
		t.Log(err)
	}
}

type unreadableInventory struct{ *bpf.MapOperations }

func (unreadableInventory) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	return nil, errors.New("listing failed")
}

// Compare the allocator to a fresh inventory after each operation. Both
// locators build the same addresses from different function layouts.
func TestSidRules_RandomInventory(t *testing.T) {
	ops := sidRuleMapOps(t)
	ops.SetSidHoldTime(time.Nanosecond)
	rng := rand.New(rand.NewSource(687))
	const end = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	outer := locator.Locator{Name: "outer", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 16, FunctionAutoEnd: 23}
	inner := outer
	inner.Name = "inner"
	inner.Prefix = netip.MustParsePrefix("fd00:1:1::/56")
	inner.NodeLen, inner.FunctionLen = 24, 8
	locs := []locator.Locator{outer, inner}
	var s *SidFunctionServer
	var reserved []locator.SIDReservation
	restart := func(fail bool) {
		m := locator.NewManager()
		if err := m.RestoreSIDReservations(reserved); err != nil {
			t.Fatal(err)
		}
		for _, loc := range locs {
			if err := m.Add(&loc); err != nil {
				t.Fatal(err)
			}
		}
		s = NewSidFunctionServer(ops, nil, m, zap.NewNop())
		var inv export.InstalledSIDOps = ops
		if fail {
			inv = unreadableInventory{ops}
		}
		export.MarkInstalledSIDs(inv, m, zap.NewNop())
	}
	restart(false)
	owner := bpf.OwnerPluginBundle("swept")
	for step := range 300 {
		m := s.locatorMgr
		loc := locs[rng.Intn(2)]
		sid, err := loc.BuildSID(uint32(16 + rng.Intn(8)))
		if err != nil {
			t.Fatal(err)
		}
		prefix := netip.PrefixFrom(sid, []int{64, 128}[rng.Intn(2)]).String()
		switch rng.Intn(10) {
		case 0, 1:
			err = s.createOneSidFunction(&v1.SidFunction{Action: end, TriggerPrefix: prefix})
		case 2:
			err = s.deleteOneSidFunction(prefix)
		case 3:
			if _, ok := m.Get(loc.Name); ok {
				err = s.DeleteLocatorGuarded(loc.Name, true)
			} else {
				err = s.AddLocatorAndClaim(&loc)
			}
		case 4:
			err = ops.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: 32}, nil, owner)
		case 5:
			_, _, err = cplane.NewLocalSIDSet(m, ops, nil, nil).Apply(owner, nil, -1)
		case 6:
			_, err = ops.EndExpiredSidHolds()
		case 7, 8:
			restart(rng.Intn(2) == 0)
		case 9:
			if len(reserved) > 0 {
				m.ReleaseReservedSID("plugin")
				reserved = nil
			} else if _, ok := m.Get(loc.Name); ok {
				var r locator.SIDReservation
				_, r, err = m.AllocateReservedSID("plugin", loc.Name)
				if err == nil {
					reserved = []locator.SIDReservation{r}
				}
			}
		}
		if err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) && !errors.Is(err, bpf.ErrSIDHeld) && !errors.Is(err, locator.ErrPoolExhausted) {
			t.Fatalf("step %d %s: %v", step, prefix, err)
		}
		checkFreeFunctions(t, step, s, reserved)
	}
}

func checkFreeFunctions(t *testing.T, step int, s *SidFunctionServer, reserved []locator.SIDReservation) {
	t.Helper()
	busy := map[netip.Addr]bool{}
	entries, err := s.mapOps.ListSidFunctions()
	if err != nil {
		t.Fatal(err)
	}
	for p := range entries {
		busy[netip.MustParsePrefix(p).Masked().Addr()] = true
	}
	holds, err := s.mapOps.ListSidHolds()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range holds {
		busy[netip.MustParsePrefix(h.Prefix).Masked().Addr()] = true
	}
	for _, r := range reserved {
		sid, _ := r.Locator.BuildSID(r.Function)
		busy[sid] = true
	}
	m := s.locatorMgr
	for _, loc := range m.List() {
		free := 0
		for fn := loc.FunctionAutoStart; fn <= loc.FunctionAutoEnd; fn++ {
			sid, _ := loc.BuildSID(fn)
			got, _, err := m.AllocateSID(loc.Name, &fn)
			if (err == nil) == busy[sid] {
				t.Fatalf("step %d %s %s busy=%v, got %v %v", step, loc.Name, sid, busy[sid], got, err)
			}
			if err == nil {
				free++
				m.ReleaseSID(got)
			}
		}
		got, _, err := m.AllocateSID(loc.Name, nil)
		if (err == nil) != (free > 0) || busy[got] {
			t.Fatalf("step %d %s free=%d, got %s %v", step, loc.Name, free, got, err)
		}
		if err == nil {
			m.ReleaseSID(got)
		}
	}
}

func TestSidRules_DensePoolAfterForcedRemoval(t *testing.T) {
	ops := sidRuleMapOps(t)
	m := classicLocatorManager(t)
	s := NewSidFunctionServer(ops, nil, m, zap.NewNop())
	loc, _ := m.Get("loc1")
	for fn := uint32(16); fn < 216; fn++ {
		sid, _ := loc.BuildSID(fn)
		if err := ops.CreateSidFunction(sid.String()+"/128", &bpf.SidFunctionEntry{Action: 1}, nil, bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteLocatorGuarded("loc1", false); !errors.Is(err, locator.ErrLocatorInUse) {
		t.Fatalf("delete: %v", err)
	}
	if err := s.DeleteLocatorGuarded("loc1", true); err != nil {
		t.Fatal(err)
	}
	if err := s.AddLocatorAndClaim(&loc); err != nil {
		t.Fatal(err)
	}
	next := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: loc.Name}}
	want, _ := loc.BuildSID(216)
	if err := s.createOneSidFunction(next); err != nil || next.TriggerPrefix != want.String()+"/128" {
		t.Fatalf("%s: %v, want %s", next.TriggerPrefix, err, want)
	}
}

func TestSidRules_ReuseByLastDeletion(t *testing.T) {
	ops := sidRuleMapOps(t)
	m := locator.NewManager()
	loc := locator.Locator{Name: "L", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic, FunctionAutoStart: 16, FunctionAutoEnd: 17}
	if err := m.Add(&loc); err != nil {
		t.Fatal(err)
	}
	s := NewSidFunctionServer(ops, nil, m, zap.NewNop())
	create := func() string {
		f := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: loc.Name}}
		if err := s.createOneSidFunction(f); err != nil {
			t.Fatal(err)
		}
		return f.TriggerPrefix
	}
	a, b := create(), create()
	ops.SetSidHoldTime(time.Nanosecond)
	for _, p := range []string{b, a} {
		if err := s.deleteOneSidFunction(p); err != nil {
			t.Fatal(err)
		}
	}
	// A rejected probe of the older hold must not make it the newest.
	fn := uint32(17)
	if _, _, err := m.AllocateSID(loc.Name, &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("probe: %v", err)
	}
	if ended, err := ops.EndExpiredSidHolds(); err != nil || ended != 2 {
		t.Fatalf("ended %d holds: %v", ended, err)
	}
	if got := create(); got != b {
		t.Fatalf("reused %q, want first deleted %q", got, b)
	}
}
