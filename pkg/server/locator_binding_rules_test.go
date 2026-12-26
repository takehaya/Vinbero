package server

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/locator"
)

// The binding a SID entry holds must be the one its own prefix minted, and
// must be recorded by the same rule at create, at a locator add and at a
// restart. These tests cover the cases where the three rules disagreed.

// A /64 END entry inside a uSID locator is replaced by a uA: the replacement
// must not depend on whether a restart happened in between.
func TestSidRules_Usid64EndReplacedByUAAcrossARestart(t *testing.T) {
	const prefix = "fd00:aaaa:b002:c001::/64"
	end := func() *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: prefix}
	}

	t.Run("within one run", func(t *testing.T) {
		s := NewSidFunctionServer(sidRuleMapOps(t), nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())
		if err := s.createOneSidFunction(end()); err != nil {
			t.Fatalf("create the END: %v", err)
		}
		replaceUsid64EndWithUA(t, s, prefix)
	})

	t.Run("across a restart", func(t *testing.T) {
		ops := sidRuleMapOps(t)
		s := NewSidFunctionServer(ops, nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())
		if err := s.createOneSidFunction(end()); err != nil {
			t.Fatalf("create the END: %v", err)
		}
		// The next run: a fresh allocator over the same pinned map.
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		export.MarkInstalledSIDs(ops, mgr, zap.NewNop())
		replaceUsid64EndWithUA(t, NewSidFunctionServer(ops, nil, mgr, zap.NewNop()), prefix)
	})
}

func replaceUsid64EndWithUA(t *testing.T, s *SidFunctionServer, prefix string) {
	t.Helper()
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete the END: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("replace the END with a uA: %v", err)
	}
}

// An automatic locator_ref create must not choose the address of an
// installed SID made by an equal request through a direct trigger_prefix:
// the response would name two SIDs while the map holds one.
func TestSidRules_LocatorRefAutoSkipsADirectSIDAtTheAddress(t *testing.T) {
	s := NewSidFunctionServer(sidRuleMapOps(t), nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())

	direct := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:aaaa:b002:1::/128"}
	if err := s.createOneSidFunction(direct); err != nil {
		t.Fatalf("create the direct SID: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(direct.TriggerPrefix) })

	ref := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1"}}
	if err := s.createOneSidFunction(ref); err != nil {
		t.Fatalf("create from locator_ref: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(ref.TriggerPrefix) })
	if ref.TriggerPrefix == direct.TriggerPrefix {
		t.Fatalf("the locator_ref SID was given %s, the address of the direct SID", direct.TriggerPrefix)
	}
}

// A uA under a classic locator nested at its /64 must stay re-creatable
// after a restart: the restart has to put the function claim in the uSID
// locator the uA was allocated from, as a create does.
func TestSidRules_RestartKeepsAUAInItsCSIDLocatorUnderNesting(t *testing.T) {
	ops := sidRuleMapOps(t)
	const prefix = "fd00:aaaa:b002:c001::/64"
	nestedClassic := func() *locator.Locator {
		return &locator.Locator{
			Name:              "classic",
			Prefix:            netip.MustParsePrefix("fd00:aaaa:b002:c001::/64"),
			BlockLen:          40,
			NodeLen:           24,
			FunctionLen:       16,
			ArgumentLen:       48,
			Behavior:          locator.BehaviorClassic,
			FunctionAutoStart: 1,
			FunctionAutoEnd:   0xffff,
		}
	}
	first := usidLocator(t, "usid", "fd00:aaaa:b002::/48")
	if err := first.Add(nestedClassic()); err != nil {
		t.Fatalf("nested classic locator Add: %v", err)
	}
	s := NewSidFunctionServer(ops, nil, first, zap.NewNop())
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("create the uA: %v", err)
	}

	// The next run.
	mgr := usidLocator(t, "usid", "fd00:aaaa:b002::/48")
	if err := mgr.Add(nestedClassic()); err != nil {
		t.Fatalf("nested classic locator Add: %v", err)
	}
	export.MarkInstalledSIDs(ops, mgr, zap.NewNop())
	s = NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete the uA: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })
	if err := s.createOneSidFunction(uaSidFunction(prefix)); err != nil {
		t.Fatalf("re-create the uA after the restart: %v", err)
	}
}

// The last entry at an address releases the function, whichever entry that
// is and whichever prefix the binding was minted for.
func TestSidRules_SharedAddressReleasesWithItsLastEntry(t *testing.T) {
	const (
		uA   = "fd00:aaaa:b002:c001::/64"
		bare = "fd00:aaaa:b002:c001::/128"
	)
	beside := func(t *testing.T, s *SidFunctionServer) {
		t.Helper()
		if err := s.createOneSidFunction(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: bare}); err != nil {
			t.Fatalf("create the /128 beside the uA: %v", err)
		}
	}
	free := func(t *testing.T, s *SidFunctionServer) {
		t.Helper()
		fn := uint32(0xc001)
		sid, _, err := s.locatorMgr.AllocateSID("loc1", &fn)
		if err != nil {
			t.Fatalf("the last entry at the address did not release the function: %v", err)
		}
		s.locatorMgr.ReleaseSID(sid)
	}
	held := func(t *testing.T, s *SidFunctionServer) {
		t.Helper()
		fn := uint32(0xc001)
		if _, _, err := s.locatorMgr.AllocateSID("loc1", &fn); err == nil {
			t.Fatalf("the function was released while %s is still installed", bare)
		}
	}

	t.Run("the uA holds the binding", func(t *testing.T) {
		s := NewSidFunctionServer(sidRuleMapOps(t), nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())
		if err := s.createOneSidFunction(uaSidFunction(uA)); err != nil {
			t.Fatalf("create the uA: %v", err)
		}
		beside(t, s)
		if err := s.deleteOneSidFunction(uA); err != nil {
			t.Fatalf("delete the uA: %v", err)
		}
		held(t, s)
		if err := s.deleteOneSidFunction(bare); err != nil {
			t.Fatalf("delete the /128: %v", err)
		}
		free(t, s)
	})

	t.Run("a restart moves the binding to the /128", func(t *testing.T) {
		ops := sidRuleMapOps(t)
		s := NewSidFunctionServer(ops, nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())
		if err := s.createOneSidFunction(uaSidFunction(uA)); err != nil {
			t.Fatalf("create the uA: %v", err)
		}
		beside(t, s)
		// The next run marks the /128 first (longest prefix first).
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		export.MarkInstalledSIDs(ops, mgr, zap.NewNop())
		s = NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
		if err := s.deleteOneSidFunction(bare); err != nil {
			t.Fatalf("delete the /128: %v", err)
		}
		held(t, s)
		if err := s.deleteOneSidFunction(uA); err != nil {
			t.Fatalf("delete the uA: %v", err)
		}
		free(t, s)
	})
}
