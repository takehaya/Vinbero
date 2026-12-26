package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// l3mdevBoot is a scratch namespace in which the kernel's l3mdev rule is
// gone: a VRF made beforehand had the kernel add it (it does so for the
// first VRF of a namespace only), and the test removed it. It has a dummy
// l3t-ac0 for the tenant's AC and a dummy l3t-x0 outside every VRF.
type l3mdevBoot struct {
	t    *testing.T
	core zapcore.Core
	logs *observer.ObservedLogs
}

func withBootNetns(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a namespace")
	}
	// One goroutine from here on: the namespace is the locked thread's.
	runtime.LockOSThread()
	orig, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	ns, err := netns.New()
	if err != nil {
		_ = orig.Close()
		runtime.UnlockOSThread()
		t.Fatalf("new namespace: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(orig)
		_ = orig.Close()
		_ = ns.Close()
		runtime.UnlockOSThread()
	})
}

func newL3mdevBoot(t *testing.T) *l3mdevBoot {
	t.Helper()
	withBootNetns(t)
	for _, name := range []string{"l3t-ac0", "l3t-x0"} {
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "l3t-pre"}, Table: 50}); err != nil {
		t.Skipf("kernel lacks the vrf module: %v", err)
	}
	for _, fam := range []string{"-4", "-6"} {
		ipRule(t, fam, "del", "pref", "1000", "l3mdev")
	}
	core, logs := observer.New(zap.InfoLevel)
	return &l3mdevBoot{t: t, core: core, logs: logs}
}

func ipRule(t *testing.T, fam string, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", append([]string{fam, "rule"}, args...)...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s rule %v: %v: %s", fam, args, err, out)
	}
}

// l3mdevPrefs returns the prefs of the family's l3mdev rules, read from
// `ip rule` (the l3mdev rule prints as "lookup [l3mdev-table]").
func l3mdevPrefs(t *testing.T, fam string) []string {
	t.Helper()
	out, err := exec.Command("ip", fam, "rule", "show").CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s rule show: %v: %s", fam, err, out)
	}
	var prefs []string
	for _, line := range strings.Split(string(out), "\n") {
		if pref, rest, ok := strings.Cut(line, ":"); ok && strings.Contains(rest, "l3mdev-table") {
			prefs = append(prefs, strings.TrimSpace(pref))
		}
	}
	return prefs
}

// boot runs the daemon's VRF start-up for one config VRF "tenant" (table
// 100, member l3t-ac0); withAC adds l3t-ac0 as its AC.
func (b *l3mdevBoot) boot(withAC bool, l3mdevRule *bool) {
	b.t.Helper()
	b.bootFrom(`{"vrfs":[],"bridges":[]}`, withAC, l3mdevRule)
}

// bootFrom is boot from a saved netresource state: the resource manager's
// own reconcile runs first, as at a daemon start (InitResourceManager).
func (b *l3mdevBoot) bootFrom(state string, withAC bool, l3mdevRule *bool) {
	t := b.t
	t.Helper()
	entry := config.VRFConfig{Name: "tenant", TableID: 100, Members: []string{"l3t-ac0"}, EnableL3mdevRule: l3mdevRule}
	if withAC {
		entry.ACs = []config.VRFACConfig{{Interface: "l3t-ac0"}}
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(state), 0644); err != nil {
		t.Fatal(err)
	}
	resMgr, err := netresource.NewResourceManager(path, zap.New(b.core))
	if err != nil {
		t.Fatal(err)
	}
	if err := resMgr.Reconcile(); err != nil {
		t.Fatal(err)
	}
	cfg := config.VRFsConfig{Entries: []config.VRFConfig{entry}}
	if err := restoreVRFs(cfg, nil, false, vrf.NewManager(), &recordingProg{}, nil, resMgr, zap.NewNop()); err != nil {
		t.Fatal(err)
	}
}

func (b *l3mdevBoot) logged(level, msg string) []observer.LoggedEntry {
	var out []observer.LoggedEntry
	for _, e := range b.logs.All() {
		if e.Level.String() == level && strings.Contains(e.Message, msg) {
			out = append(out, e)
		}
	}
	return out
}

// A VRF with an AC gets the l3mdev rule back at start, for both families,
// and the start log says that it was added and why.
func TestBoot_AddsTheMissingL3mdevRuleForAVRFWithACs(t *testing.T) {
	b := newL3mdevBoot(t)
	b.boot(true, nil)
	for _, fam := range []string{"-4", "-6"} {
		if got := l3mdevPrefs(t, fam); len(got) != 1 || got[0] != "1000" {
			t.Errorf("ip %s: l3mdev rules at %v, want one at 1000", fam, got)
		}
	}
	added := b.logged("info", "Added the l3mdev ip rule")
	if len(added) != 2 {
		t.Fatalf("%d log entries for an added rule, want one per family", len(added))
	}
	if reason := added[0].ContextMap()["reason"]; !strings.Contains(reason.(string), "tenant") {
		t.Errorf("the log gives the reason %q, want it to name the VRF", reason)
	}
	if msg := added[0].Message; !strings.Contains(msg, "enable_l3mdev_rule: false") {
		t.Errorf("the log %q does not name the opt-out", msg)
	}
}

// An l3mdev rule anywhere counts: the daemon adds none, and moves nothing.
func TestBoot_KeepsAnL3mdevRuleAtAnotherPref(t *testing.T) {
	b := newL3mdevBoot(t)
	for _, fam := range []string{"-4", "-6"} {
		ipRule(t, fam, "add", "pref", "2000", "l3mdev")
	}
	b.boot(true, nil)
	for _, fam := range []string{"-4", "-6"} {
		if got := l3mdevPrefs(t, fam); len(got) != 1 || got[0] != "2000" {
			t.Errorf("ip %s: l3mdev rules at %v, want only the operator's at 2000", fam, got)
		}
	}
	if added := b.logged("info", "Added the l3mdev ip rule"); len(added) != 0 {
		t.Errorf("%d log entries for an added rule, want none", len(added))
	}
}

// A VRF without an AC needs no rule from the daemon.
func TestBoot_LeavesTheRulesAloneWithoutACs(t *testing.T) {
	b := newL3mdevBoot(t)
	b.boot(false, nil)
	for _, fam := range []string{"-4", "-6"} {
		if got := l3mdevPrefs(t, fam); len(got) != 0 {
			t.Errorf("ip %s: l3mdev rules at %v, want none", fam, got)
		}
	}
}

// enable_l3mdev_rule: false opts out: no rule is added, and the start log
// warns about the VRF.
func TestBoot_OptOutAddsNoRuleAndWarns(t *testing.T) {
	b := newL3mdevBoot(t)
	off := false
	b.boot(true, &off)
	for _, fam := range []string{"-4", "-6"} {
		if got := l3mdevPrefs(t, fam); len(got) != 0 {
			t.Errorf("ip %s: l3mdev rules at %v, want none", fam, got)
		}
	}
	warned := b.logged("warn", "opts out of the l3mdev ip rule")
	if len(warned) != 1 || warned[0].ContextMap()["vrf"] != "tenant" {
		t.Errorf("opt-out warnings %v, want one for tenant", warned)
	}
}

// An opted-out VRF's ACs still count for the rules before an l3mdev rule
// that is there: such a rule is named at start.
func TestBoot_OptOutStillWarnsAboutARuleBeforeTheL3mdevRule(t *testing.T) {
	b := newL3mdevBoot(t)
	ipRule(t, "-4", "add", "pref", "2000", "l3mdev")
	ipRule(t, "-4", "add", "pref", "100", "lookup", "main")
	off := false
	b.boot(true, &off)
	if got := b.warnedRules(); !slices.Equal(got, []string{"pref 100 from all lookup main"}) {
		t.Errorf("warned about %q, want only \"pref 100 from all lookup main\"", got)
	}
}

// A rule the kernel reads before the l3mdev rule and that a tenant's packet
// can match is named in a start warning: one with a lower pref, an inverted
// one, and one with the same pref added before the l3mdev rule (the kernel
// reads rules of one pref in the order they were added). One that matches
// only another input device is not. None is changed.
func TestBoot_WarnsAboutARuleBeforeTheL3mdevRule(t *testing.T) {
	b := newL3mdevBoot(t)
	rules := [][]string{
		{"pref", "100", "lookup", "main"},
		{"pref", "101", "iif", "l3t-x0", "lookup", "main"},
		{"pref", "102", "not", "iif", "l3t-x0", "lookup", "main"},
		{"pref", "1000", "lookup", "200"},
	}
	for _, r := range rules {
		ipRule(t, "-4", append([]string{"add"}, r...)...)
	}
	b.boot(true, nil)
	want := []string{"pref 100 from all lookup main", "pref 102 not from all iif l3t-x0 lookup main", "pref 1000 from all lookup 200"}
	if got := b.warnedRules(); !slices.Equal(got, want) {
		t.Errorf("warned about %q, want %q", got, want)
	}
	out, _ := exec.Command("ip", "-4", "rule", "show").CombinedOutput()
	for _, want := range []string{"100:\tfrom all lookup main", "101:\tfrom all iif l3t-x0 lookup main",
		"102:\tnot from all iif l3t-x0 lookup main", "1000:\tfrom all lookup 200"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("rule %q changed:\n%s", want, out)
		}
	}
}

// warnedRules are the rules the warnings about rules before the l3mdev rule
// name, in order.
func (b *l3mdevBoot) warnedRules() []string {
	var named []string
	for _, e := range b.logged("warn", "before the l3mdev rule") {
		named = append(named, e.ContextMap()["rule"].(string))
	}
	return named
}

// A VRF saved with enable_l3mdev_rule: true and set to false in the config
// before a restart gets no rule at that restart: the setting the config
// gives is the one that counts.
func TestBoot_ConfigOptOutWinsOverTheSavedSetting(t *testing.T) {
	b := newL3mdevBoot(t)
	off := false
	b.bootFrom(`{"vrfs":[{"name":"tenant","table_id":100,"members":["l3t-ac0"],"enable_l3mdev_rule":true}],"bridges":[]}`, true, &off)
	for _, fam := range []string{"-4", "-6"} {
		if got := l3mdevPrefs(t, fam); len(got) != 0 {
			t.Errorf("ip %s: l3mdev rules at %v, want none", fam, got)
		}
	}
}

// An l3mdev rule with a selector covers only part of a tenant's packets: it
// does not count as the rule, and the daemon adds the plain one.
func TestBoot_AnL3mdevRuleWithASelectorIsNotTheRule(t *testing.T) {
	b := newL3mdevBoot(t)
	ipRule(t, "-4", "add", "pref", "2000", "from", "192.0.2.0/24", "l3mdev")
	b.boot(true, nil)
	if got := l3mdevPrefs(t, "-4"); !slices.Equal(got, []string{"1000", "2000"}) {
		t.Errorf("ip -4: l3mdev rules at %v, want the added one at 1000 and the operator's at 2000", got)
	}
}

// A rule that sends a tenant's AC to its own VRF's table is not warned
// about; one that sends it elsewhere is.
func TestBoot_NoWarningForARuleToTheVRFsOwnTable(t *testing.T) {
	b := newL3mdevBoot(t)
	ipRule(t, "-4", "add", "pref", "100", "iif", "l3t-ac0", "lookup", "100")
	ipRule(t, "-4", "add", "pref", "101", "iif", "l3t-ac0", "lookup", "main")
	b.boot(true, nil)
	if got := b.warnedRules(); !slices.Equal(got, []string{"pref 101 from all iif l3t-ac0 lookup main"}) {
		t.Errorf("warned about %q, want only the rule to main", got)
	}
}

// An l3mdev rule with a selector this code does not parse (dscp) does not
// count as the rule either.
func TestBoot_AnL3mdevRuleWithAnUnparsedSelectorIsNotTheRule(t *testing.T) {
	b := newL3mdevBoot(t)
	if out, err := exec.Command("ip", "-4", "rule", "add", "pref", "2000", "dscp", "10", "l3mdev").CombinedOutput(); err != nil {
		t.Skipf("ip rule dscp: %v: %s", err, out)
	}
	b.boot(true, nil)
	if got := l3mdevPrefs(t, "-4"); !slices.Equal(got, []string{"1000", "2000"}) {
		t.Errorf("ip -4: l3mdev rules at %v, want the added one at 1000 and the operator's at 2000", got)
	}
}

// A forwarded packet's lookup carries uid 0: a uidrange rule without it is
// not warned about, one with it is.
func TestBoot_UidRangeRulesBeforeTheL3mdevRule(t *testing.T) {
	b := newL3mdevBoot(t)
	ipRule(t, "-4", "add", "pref", "100", "uidrange", "1000-1000", "lookup", "main")
	ipRule(t, "-4", "add", "pref", "101", "uidrange", "0-0", "lookup", "main")
	b.boot(true, nil)
	if got := b.warnedRules(); !slices.Equal(got, []string{"pref 101 from all uidrange 0-0 lookup main"}) {
		t.Errorf("warned about %q, want only the rule with uid 0", got)
	}
}

// Rules that differ only in a selector fibRule has no field for are named
// apart, so each is warned about.
func TestBoot_WarnsAboutRulesThatDifferOnlyInDSCP(t *testing.T) {
	b := newL3mdevBoot(t)
	for _, d := range []string{"10", "20"} {
		if out, err := exec.Command("ip", "-4", "rule", "add", "pref", "100", "dscp", d, "lookup", "main").CombinedOutput(); err != nil {
			t.Skipf("ip rule dscp: %v: %s", err, out)
		}
	}
	b.boot(true, nil)
	want := []string{"pref 100 from all dscp 10 lookup main", "pref 100 from all dscp 20 lookup main"}
	if got := b.warnedRules(); !slices.Equal(got, want) {
		t.Errorf("warned about %q, want %q", got, want)
	}
}
