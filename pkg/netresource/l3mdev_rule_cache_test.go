package netresource

import (
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

func TestKeepL3mdevRuleCachesDumpsAndInvalidatesOnRuleChange(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create an isolated netns and manipulate ip rules")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	orig, err := netns.Get()
	if err != nil {
		t.Fatalf("netns.Get: %v", err)
	}
	defer func() {
		_ = netns.Set(orig)
		_ = orig.Close()
	}()
	ns, err := netns.New()
	if err != nil {
		t.Fatalf("netns.New: %v", err)
	}
	defer func() { _ = ns.Close() }()

	mgr, err := NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	var listCalls atomic.Int32
	mgr.ruleCache = &l3mdevRuleCache{
		byFamily: map[int][]fibRule{},
		listFn: func(family int) ([]fibRule, error) {
			listCalls.Add(1)
			return listRules(family)
		},
	}

	tables := map[string][]uint32{"vrf-a": {100}}
	// First call: lists IPv4+IPv6, adds missing l3mdev rules, and re-lists them.
	mgr.KeepL3mdevRule([]string{"vrf-a"}, nil, tables)
	afterFirst := listCalls.Load()
	if afterFirst == 0 {
		t.Fatal("expected initial KeepL3mdevRule to list rules")
	}

	// Steady-state calls with no ip rule changes must make zero RTM_GETRULE dumps.
	for range 5 {
		mgr.KeepL3mdevRule([]string{"vrf-a"}, nil, tables)
	}
	if got := listCalls.Load(); got != afterFirst {
		t.Fatalf("steady-state KeepL3mdevRule made %d extra listRules calls, want 0", got-afterFirst)
	}

	// Deleting the IPv4 l3mdev rule out-of-band must invalidate the cache via
	// RTNLGRP_IPV4_RULE so the next KeepL3mdevRule re-dumps and restores it.
	if err := delL3mdevRuleForTest(unix.AF_INET); err != nil {
		t.Fatalf("delete l3mdev rule: %v", err)
	}
	mgr.KeepL3mdevRule([]string{"vrf-a"}, nil, tables)
	if got := listCalls.Load(); got <= afterFirst {
		t.Fatalf("out-of-band rule deletion did not invalidate cache: listCalls=%d (before=%d)", got, afterFirst)
	}
	rules, err := listRules(unix.AF_INET)
	if err != nil {
		t.Fatalf("listRules(AF_INET): %v", err)
	}
	found := false
	for _, r := range rules {
		if r.plainL3mdev() {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("KeepL3mdevRule did not restore out-of-band deleted IPv4 l3mdev rule")
	}
}

// A create that asks for the l3mdev rule on a host without IPv6 keeps the
// rule for IPv4 only: the IPv6 rule dump fails there, and one family the
// host does not have must not fail the create or the start.
func TestEnsureL3mdevRuleSkipsAFamilyTheHostLacks(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	m.ruleCache = &l3mdevRuleCache{byFamily: map[int][]fibRule{}, listFn: func(family int) ([]fibRule, error) {
		if family == unix.AF_INET6 {
			return nil, unix.EAFNOSUPPORT
		}
		return listRules(family)
	}}
	if err := m.ensureL3mdevRule("a VRF with enable_l3mdev_rule"); err != nil {
		t.Fatalf("ensureL3mdevRule on a host without IPv6: %v", err)
	}
	if !hasL3mdevRule(t, unix.AF_INET) {
		t.Error("the IPv4 l3mdev rule was not added")
	}
}

func delL3mdevRuleForTest(family int) error {
	rules, err := netlink.RuleList(family)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Priority == l3mdevRulePriority {
			r.Family = family
			if err := netlink.RuleDel(&r); err != nil {
				return err
			}
		}
	}
	return nil
}
