package export

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// ApplyBD reports a (re-)enable, after which the caller replays the
// bridge's FDB, and nothing for a binding that changes no advertisement.
func TestApplyBDReportsAnEnable(t *testing.T) {
	e, _, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("first ApplyBD = %v, %v; want an enable", enabled, err)
	}
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || enabled {
		t.Fatalf("ApplyBD of the same binding = %v, %v; want no enable", enabled, err)
	}
	b.RD = "65000:101"
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("ApplyBD of another RD = %v, %v; want a re-enable", enabled, err)
	}
}

// An RT3 whose push failed is pushed by the next ApplyBD of the same
// binding, without a SID re-mint or a withdrawal.
func TestApplyBDPushesAgainAnRT3ThatFailed(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	adv.mcastErr = errors.New("session not established")
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if len(adv.pushedMcast) != 0 {
		t.Fatalf("a failed RT3 push was recorded: %v", adv.pushedMcast)
	}
	adv.mcastErr = nil
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || enabled {
		t.Fatalf("ApplyBD of the same binding = %v, %v; want no re-enable", enabled, err)
	}
	if len(adv.pushedMcast) != 1 {
		t.Fatalf("RT3 pushes %d after binding again, want 1", len(adv.pushedMcast))
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 || len(adv.withdrawnMcast) != 0 {
		t.Errorf("the retry re-enabled the BD: created %d deleted %d withdrawn RT3 %d",
			len(sid.created), len(sid.deleted), len(adv.withdrawnMcast))
	}
	// Pushed once: a further bind does not push it again.
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushedMcast) != 1 {
		t.Errorf("RT3 pushes %d after a further bind, want 1", len(adv.pushedMcast))
	}
}

// The periodic FDB pass retries an RT3 refused while the operator owned
// its key, even on an empty bridge with no further bind.
func TestWithdrawGoneMACsRetriesRefusedRT3(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	core, logs := observer.New(zap.WarnLevel)
	e.logger = zap.New(core)
	adv.mcastErr = bgp.ErrAdvertisedByAnotherProducer
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.WithdrawGoneMACs()
	if got := countLevel(logs, zap.WarnLevel); got != 1 {
		t.Errorf("got %d warnings for a continuing refusal, want one", got)
	}
	adv.mcastErr = nil
	e.WithdrawGoneMACs()
	e.WithdrawGoneMACs()
	if len(adv.pushedMcast) != 1 || len(adv.withdrawnMcast) != 0 {
		t.Fatalf("RT3 pushes %v, withdrawals %v, want one push and no withdrawal", adv.pushedMcast, adv.withdrawnMcast)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 {
		t.Errorf("retry changed the SIDs: created %d deleted %d", len(sid.created), len(sid.deleted))
	}
}

// The RT2 of a MAC whose push failed is pushed by the next ApplyBD of the
// same binding.
func TestApplyBDPushesAgainAnRT2ThatFailed(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	adv.pushErr = errors.New("session not established")
	e.OnLocalMAC(100, mac, true)
	adv.pushErr = nil
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushed) != 1 || adv.pushed[0].MAC != mac.String() {
		t.Fatalf("RT2 pushed %v after binding again, want the MAC whose push failed", adv.pushed)
	}
	// A MAC that left the bridge before the retry is not pushed.
	other := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	adv.pushErr = errors.New("session not established")
	e.OnLocalMAC(100, other, true)
	e.OnLocalMAC(100, other, false)
	adv.pushErr = nil
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushed) != 1 {
		t.Errorf("RT2 pushed %v, want nothing for a MAC that left the bridge", adv.pushed)
	}
}

// A binding ApplyBD refuses (here an unknown locator, with a new export RT)
// leaves the prior enablement as it was: its SIDs, its RT3, and the RTs its
// RT2s go out with.
func TestApplyBDRefusesABindingBeforeTouchingThePriorOne(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	bad := evpnTestBinding()
	bad.DefaultLocator = "LOC9"
	bad.Families[bgp.FamilyEVPN] = vrfbgp.FamilyPolicy{RouteTargets: []vrfbgp.RouteTarget{
		{RT: "65000:200", Direction: vrfbgp.DirectionExport},
	}}
	if _, err := e.ApplyBD(bad, 100, 10); err == nil {
		t.Fatal("ApplyBD accepted an unknown locator")
	}
	if len(sid.deleted) != 0 || len(adv.withdrawnMcast) != 0 {
		t.Fatalf("the refused binding tore the prior one down: deleted %d, withdrawn RT3 %d", len(sid.deleted), len(adv.withdrawnMcast))
	}
	e.OnLocalMAC(100, net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, true)
	if len(adv.pushed) != 1 || !slices.Equal(adv.pushed[0].RTs, []string{"65000:100"}) {
		t.Errorf("RT2 pushed %v, want the prior binding's RT", adv.pushed)
	}
}

func pushedMACs(routes []bgp.EVPNRoute) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.MAC)
	}
	return out
}

func withdrawnMACs(keys []bgp.EVPNMACKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.MAC)
	}
	return out
}

// A new max_prefixes reaches an enabled bridge domain without a re-enable:
// raised, the MACs it held back are advertised; lowered, the RT2s over it
// are withdrawn, the last in MAC order first; and neither touches the SIDs
// or the RT3.
func TestApplyBDTakesANewMaxPrefixesInPlace(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	a, m2, m3 := macOf(1), macOf(2), macOf(3)
	e.OnLocalMAC(100, a, true)
	e.OnLocalMAC(100, m3, true)
	e.OnLocalMAC(100, m2, true)
	if got := pushedMACs(adv.pushed); !slices.Equal(got, []string{a.String()}) {
		t.Fatalf("RT2 pushed %v, want only the first MAC under max_prefixes 1", got)
	}
	b.MaxPrefixes = 3
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || enabled {
		t.Fatalf("ApplyBD raising max_prefixes = %v, %v; want no re-enable", enabled, err)
	}
	if got := pushedMACs(adv.pushed[1:]); !slices.Equal(got, []string{m2.String(), m3.String()}) {
		t.Fatalf("RT2 pushed %v after raising max_prefixes, want the held-back MACs in MAC order", got)
	}
	b.MaxPrefixes = 1
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD lowering max_prefixes: %v", err)
	}
	if got := withdrawnMACs(adv.withdrawn); !slices.Equal(got, []string{m3.String(), m2.String()}) {
		t.Fatalf("RT2 withdrawn %v after lowering max_prefixes, want those over it, the last in MAC order first", got)
	}
	// A MAC learned now waits as well.
	e.OnLocalMAC(100, macOf(4), true)
	if len(adv.pushed) != 3 {
		t.Fatalf("RT2 pushed %v, want nothing over the lowered max_prefixes", pushedMACs(adv.pushed))
	}
	b.MaxPrefixes = 0
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD removing max_prefixes: %v", err)
	}
	if got := pushedMACs(adv.pushed[3:]); !slices.Equal(got, []string{m2.String(), m3.String(), macOf(4).String()}) {
		t.Errorf("RT2 pushed %v after removing max_prefixes, want every waiting MAC in MAC order", got)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 || len(adv.pushedMcast) != 1 || len(adv.withdrawnMcast) != 0 {
		t.Errorf("a max_prefixes change re-enabled the BD: created %d deleted %d RT3 pushed %d withdrawn %d",
			len(sid.created), len(sid.deleted), len(adv.pushedMcast), len(adv.withdrawnMcast))
	}
}

// When a MAC leaves a bridge domain at its max_prefixes cap, a MAC the cap
// held back takes the place, the smallest first.
func TestOnLocalMACFillsThePlaceAWithdrawFrees(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	a := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	m2 := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	m3 := net.HardwareAddr{0xaa, 0, 0, 0, 0, 3}
	for _, m := range []net.HardwareAddr{a, m3, {0xaa, 0, 0, 0, 0, 6}, {0xaa, 0, 0, 0, 0, 5}, {0xaa, 0, 0, 0, 0, 4}, m2} {
		e.OnLocalMAC(100, m, true)
	}
	// A held-back MAC that leaves frees nothing.
	e.OnLocalMAC(100, m3, false)
	if len(adv.pushed) != 1 || len(adv.withdrawn) != 0 {
		t.Fatalf("a held-back MAC leaving changed the RT2s: pushed %v withdrawn %v", pushedMACs(adv.pushed), withdrawnMACs(adv.withdrawn))
	}
	e.OnLocalMAC(100, a, false)
	if got := withdrawnMACs(adv.withdrawn); !slices.Equal(got, []string{a.String()}) {
		t.Fatalf("RT2 withdrawn %v, want the MAC that left", got)
	}
	if got := pushedMACs(adv.pushed); !slices.Equal(got, []string{a.String(), m2.String()}) {
		t.Errorf("RT2 pushed %v, want the held-back %s to take the freed place", got, m2)
	}
}

// A re-enable whose SIDs cannot be installed leaves the prior enablement
// working: its SIDs, its persisted service SID records, its RT3, and its RT2s.
func TestApplyBDKeepsThePriorEnablementWhenASIDFails(t *testing.T) {
	for _, call := range []int{3, 4} { // the End.DT2U, then the End.DT2M of the re-enable
		e, adv, sid := newTestEVPNExporter(t)
		store := &memSIDStore{}
		e.SetServiceSIDRecords(NewServiceSIDRecords(store, zap.NewNop()))
		addClassicLocator(t, e.locators, "LOC2", "fd00:2:2::/48")
		b := evpnTestBinding()
		if err := e.EnableBD(b, 100, 10); err != nil {
			t.Fatalf("EnableBD: %v", err)
		}
		e.OnLocalMAC(100, net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, true)
		before := e.SIDsForBD(100)
		savedBefore := slices.Clone(store.recs)
		b.DefaultLocator = "LOC2"
		b.RD = "65000:101"
		sid.failOnCall = call
		if enabled, err := e.ApplyBD(b, 100, 10); err == nil || enabled {
			t.Fatalf("ApplyBD = %v, %v; want the install failure", enabled, err)
		}
		if len(adv.withdrawnMcast) != 0 || len(adv.withdrawn) != 0 {
			t.Errorf("call %d: withdrawn RT3 %d RT2 %d, want none", call, len(adv.withdrawnMcast), len(adv.withdrawn))
		}
		if got := e.SIDsForBD(100); !slices.Equal(got, before) {
			t.Errorf("call %d: SIDs %v, want the prior %v", call, got, before)
		}
		if !slices.Equal(store.recs, savedBefore) {
			t.Errorf("call %d: persisted records %+v changed after failed re-enable, want %+v", call, store.recs, savedBefore)
		}
		for _, p := range before {
			if slices.Contains(sid.deleted, p) {
				t.Errorf("call %d: the prior SID %s was deleted", call, p)
			}
		}
	}
}

// A locator removed and registered again does not know the SIDs cut from it
// before, so it could hand them out again. A re-enable does not take the SIDs
// it is about to remove.
func TestApplyBDDoesNotReuseThePriorSIDsOfAReplacedLocator(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	before := e.SIDsForBD(100)
	fresh, _, _ := newTestEVPNExporter(t)
	e.locators = fresh.locators
	b.RD = "65000:101"
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("ApplyBD = %v, %v; want a re-enable", enabled, err)
	}
	if !slices.Equal(sid.deleted, before) {
		t.Errorf("deleted %v, want the prior SIDs %v", sid.deleted, before)
	}
	for _, p := range e.SIDsForBD(100) {
		if slices.Contains(sid.deleted, p) {
			t.Errorf("the SID %s in use was deleted", p)
		}
	}
}

// fdbSidOps is fakeSidOps with the local entries of fdb_map, as the map
// operations have them.
type fdbSidOps struct {
	*fakeSidOps
	local map[string]bool
}

func (f *fdbSidOps) GetFdb(_ uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error) {
	if f.local[mac.String()] {
		return &bpf.FdbEntry{Oif: 1}, nil
	}
	return nil, errors.New("not found")
}

// A MAC the cap held back that is no longer a local FDB entry (it moved to
// another PE, was deleted, or aged with the one that left) is not advertised
// when a place frees or the cap is raised; the next one that is takes it.
func TestHeldBackMACGoneFromTheFDBIsNotAdvertised(t *testing.T) {
	macs := []net.HardwareAddr{{0xaa, 0, 0, 0, 0, 1}, {0xaa, 0, 0, 0, 0, 2}, {0xaa, 0, 0, 0, 0, 3}}
	for _, tc := range []struct {
		name string
		free func(e *EVPNExporter, b vrfbgp.Binding) error
	}{
		{"a withdraw frees a place", func(e *EVPNExporter, _ vrfbgp.Binding) error {
			e.OnLocalMAC(100, macs[0], false)
			return nil
		}},
		{"max_prefixes is raised", func(e *EVPNExporter, b vrfbgp.Binding) error {
			b.MaxPrefixes = 2
			return e.EnableBD(b, 100, 10)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestEVPNExporter(t)
			fdb := &fdbSidOps{fakeSidOps: sid, local: map[string]bool{}}
			e.sidOps = fdb
			b := evpnTestBinding()
			b.MaxPrefixes = 1
			if err := e.EnableBD(b, 100, 10); err != nil {
				t.Fatalf("EnableBD: %v", err)
			}
			for _, m := range macs {
				fdb.local[m.String()] = true
				e.OnLocalMAC(100, m, true)
			}
			delete(fdb.local, macs[1].String())
			if err := tc.free(e, b); err != nil {
				t.Fatal(err)
			}
			if got, want := pushedMACs(adv.pushed), []string{macs[0].String(), macs[2].String()}; !slices.Equal(got, want) {
				t.Errorf("RT2 pushed %v, want %v", got, want)
			}
		})
	}
}

// A lowered cap whose withdraw fails does not withdraw another MAC instead:
// the next bind withdraws the one that failed.
func TestLoweredMaxPrefixesRetriesTheSameMAC(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	b.MaxPrefixes = 2
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	last := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	e.OnLocalMAC(100, net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}, true)
	e.OnLocalMAC(100, last, true)
	b.MaxPrefixes = 1
	adv.withdrawErr = errors.New("withdraw failed")
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if got := withdrawnMACs(adv.failedWithdraws); !slices.Equal(got, []string{last.String()}) {
		t.Fatalf("failed RT2 withdrawals %v, want %v only", got, last)
	}
	if got := len(e.bds[100].advertised); got != 2 {
		t.Fatalf("%d MACs recorded as advertised after the failed withdraw, want 2", got)
	}
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if got := withdrawnMACs(adv.withdrawn); !slices.Equal(got, []string{last.String()}) {
		t.Errorf("RT2 withdrawn %v, want %v only", got, last)
	}
}

// A locator registered again under its name with another prefix, also one
// with the same base, changes what the bridge domain advertises, so binding
// the same binding re-enables it.
func TestApplyBDFollowsALocatorMovedUnderItsName(t *testing.T) {
	for _, loc := range []locator.Locator{
		{Prefix: netip.MustParsePrefix("fd00:9:9::/48"), NodeLen: 16, ArgumentLen: 64},
		{Prefix: netip.MustParsePrefix("fd00:1:1::/64"), NodeLen: 32, ArgumentLen: 48},
	} {
		e, _, _ := newTestEVPNExporter(t)
		b := evpnTestBinding()
		if err := e.EnableBD(b, 100, 10); err != nil {
			t.Fatalf("EnableBD: %v", err)
		}
		loc.Name, loc.BlockLen, loc.FunctionLen = "LOC1", 32, 16
		loc.Behavior, loc.FunctionAutoStart, loc.FunctionAutoEnd = locator.BehaviorClassic, 0x10, 0xfffe
		locs := locator.NewManager()
		if err := locs.Add(&loc); err != nil {
			t.Fatal(err)
		}
		e.locators = locs
		if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
			t.Fatalf("%v: ApplyBD = %v, %v; want a re-enable", loc.Prefix, enabled, err)
		}
		for _, p := range e.SIDsForBD(100) {
			if !loc.Prefix.Contains(netip.MustParsePrefix(p).Addr()) {
				t.Errorf("SID %s is not of the locator's new prefix %v", p, loc.Prefix)
			}
		}
	}
}

// capTwoMACs enables the bridge domain under max_prefixes 2 with two MACs
// advertised, over an FDB the test can change.
func capTwoMACs(t *testing.T) (*EVPNExporter, *fakeEVPNAdv, *fdbSidOps, vrfbgp.Binding, [2]net.HardwareAddr) {
	t.Helper()
	e, adv, sid := newTestEVPNExporter(t)
	macs := [2]net.HardwareAddr{{0xaa, 0, 0, 0, 0, 1}, {0xaa, 0, 0, 0, 0, 2}}
	fdb := &fdbSidOps{fakeSidOps: sid, local: map[string]bool{macs[0].String(): true, macs[1].String(): true}}
	e.sidOps = fdb
	b := evpnTestBinding()
	b.MaxPrefixes = 2
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	e.OnLocalMAC(100, macs[0], true)
	e.OnLocalMAC(100, macs[1], true)
	return e, adv, fdb, b, macs
}

// Lowering max_prefixes withdraws an advertised MAC that moved to another PE
// unreported, not the one that is still local.
func TestLoweredMaxPrefixesKeepsTheLocalMAC(t *testing.T) {
	e, adv, fdb, b, macs := capTwoMACs(t)
	delete(fdb.local, macs[0].String())
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if got := withdrawnMACs(adv.withdrawn); !slices.Equal(got, []string{macs[0].String()}) {
		t.Errorf("RT2 withdrawn %v, want the MAC that moved away", got)
	}
}

// A MAC that left the bridge but whose withdraw keeps failing does not cost
// a MAC that is still there its place.
func TestLoweredMaxPrefixesDoesNotCountADepartedMAC(t *testing.T) {
	e, adv, _, b, macs := capTwoMACs(t)
	adv.stuckMAC = macs[0].String()
	e.OnLocalMAC(100, macs[0], false)
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if len(adv.withdrawn) != 0 {
		t.Errorf("RT2 withdrawn %v, want the MAC still in the bridge kept", withdrawnMACs(adv.withdrawn))
	}
}

// An event that reaches the exporter after its MAC moved to another PE
// advertises nothing.
func TestOnLocalMACIgnoresAMACThatMovedAway(t *testing.T) {
	e, adv, _, _, _ := capTwoMACs(t)
	e.OnLocalMAC(100, macOf(9), false)
	pushed := len(adv.pushed)
	b := e.bds[100].binding
	b.MaxPrefixes = 0
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	e.OnLocalMAC(100, macOf(9), true) // not in fdb_map
	if len(adv.pushed) != pushed || len(e.bds[100].local) != 2 {
		t.Errorf("RT2 pushed %v, %d MACs remembered; want nothing for a MAC that is not local",
			pushedMACs(adv.pushed[pushed:]), len(e.bds[100].local))
	}
}

func macOf(last byte) net.HardwareAddr { return net.HardwareAddr{0xaa, 0, 0, 0, 0, last} }

// hookSidOps is fakeSidOps that runs onCreate before the create it is set
// for, once.
type hookSidOps struct {
	*fakeSidOps
	onCreate func()
}

func (h *hookSidOps) CreateSidFunctionAs(prefix string, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error {
	if f := h.onCreate; f != nil {
		h.onCreate = nil
		f()
	}
	return h.fakeSidOps.CreateSidFunctionAs(prefix, entry, aux, owner, id)
}

func (h *hookSidOps) SIDAtAddress(sid netip.Addr) (bool, bool, bool, error) {
	p := hostKey(sid).String()
	for _, c := range h.created {
		if c.prefix == p && !slices.Contains(h.deleted, p) {
			return true, false, false, nil
		}
	}
	return false, false, false, nil
}

// A locator deleted and registered again while an enable allocates its SIDs
// does not leave the bridge domain with SIDs of two prefixes, with the
// prefix it was read with, or with SIDs the locator no longer counts as
// allocated (a new prefix that covers them): the enable is refused, undone,
// and the next one takes the new locator.
func TestApplyBDRefusesSIDsOfALocatorReplacedMeanwhile(t *testing.T) {
	for _, moved := range []locator.Locator{
		{Prefix: netip.MustParsePrefix("fd00:1:1::/56"), BlockLen: 32, NodeLen: 24, FunctionLen: 8, ArgumentLen: 64},
		{Prefix: netip.MustParsePrefix("fd00:9:9::/48"), BlockLen: 32, NodeLen: 16, ArgumentLen: 64},
		{Prefix: netip.MustParsePrefix("fd00:1::/32"), BlockLen: 16, NodeLen: 16, ArgumentLen: 80},
	} {
		t.Run(moved.Prefix.String(), func(t *testing.T) {
			e, _, sid := newTestEVPNExporter(t)
			moved.Name = "LOC1"
			if moved.FunctionLen == 0 {
				moved.FunctionLen = 16
			}
			moved.Behavior, moved.FunctionAutoStart, moved.FunctionAutoEnd = locator.BehaviorClassic, 0x10, 0xfffe
			ops := &hookSidOps{fakeSidOps: sid, onCreate: func() { replaceLocator(t, e, &moved) }}
			if moved.FunctionLen == 8 {
				moved.FunctionAutoEnd = 0xfe
				e.locators.SetSIDIndex(ops)
			}
			e.sidOps = ops
			b := evpnTestBinding()
			if _, err := e.ApplyBD(b, 100, 10); err == nil {
				t.Fatalf("ApplyBD succeeded with SIDs %v", e.SIDsForBD(100))
			}
			if _, ok := e.bds[100]; ok || len(sid.deleted) != 2 {
				t.Fatalf("bridge domain enabled %v, %d SIDs removed; want nothing enabled and both SIDs removed", ok, len(sid.deleted))
			}
			if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
				t.Fatalf("ApplyBD again = %v, %v; want an enable", enabled, err)
			}
			if got := e.bds[100].locPrefix; got != moved.Prefix {
				t.Errorf("enabled with locator prefix %v, want %v", got, moved.Prefix)
			}
			for _, p := range e.SIDsForBD(100) {
				if bound, ok := e.locators.BindingOf(netip.MustParsePrefix(p).Addr()); !ok || bound.LocatorName != "LOC1" {
					t.Errorf("SID %s is not allocated from LOC1: %+v, %v", p, bound, ok)
				}
			}
		})
	}
}

// A SID of such an enable that cannot be removed is named in the error.
func TestApplyBDNamesAStrandedSIDOfALocatorReplacedMeanwhile(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	moved := locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:9:9::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}
	e.sidOps = &hookSidOps{fakeSidOps: sid, onCreate: func() { replaceLocator(t, e, &moved) }}
	sid.deleteErr = errors.New("delete failed")
	_, err := e.ApplyBD(evpnTestBinding(), 100, 10)
	if err == nil || !strings.Contains(err.Error(), "stranded") {
		t.Fatalf("ApplyBD = %v, want an error that names the SIDs it could not remove", err)
	}
	if len(sid.created) != 2 {
		t.Fatalf("installed %d SIDs, want 2", len(sid.created))
	}
	for _, c := range sid.created {
		if !strings.Contains(err.Error(), c.prefix) {
			t.Errorf("ApplyBD error does not name the SID %s it could not remove: %v", c.prefix, err)
		}
	}
}

// When only one of the two deletes fails, the error names that SID and not
// the one that was removed.
func TestApplyBDNamesOnlyTheSIDItCouldNotRemove(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	moved := locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:9:9::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}
	ops := &hookSidOps{fakeSidOps: sid, onCreate: func() { replaceLocator(t, e, &moved) }}
	e.sidOps = &failFirstDelete{hookSidOps: ops}
	_, err := e.ApplyBD(evpnTestBinding(), 100, 10)
	if err == nil || len(sid.created) != 2 || len(sid.deleted) != 1 {
		t.Fatalf("ApplyBD = %v with %d SIDs installed and %v removed; want an error, 2 and 1", err, len(sid.created), sid.deleted)
	}
	if kept := sid.created[0].prefix; !strings.Contains(err.Error(), kept) {
		t.Errorf("ApplyBD error does not name the SID %s it could not remove: %v", kept, err)
	}
	if gone := sid.deleted[0]; strings.Contains(err.Error(), gone) {
		t.Errorf("ApplyBD error names the SID %s it removed: %v", gone, err)
	}
}

// failFirstDelete fails the first SID delete and passes the others on.
type failFirstDelete struct {
	*hookSidOps
	failed bool
}

func (f *failFirstDelete) DeleteSidFunction(prefix string, owner bpf.OwnerTag) error {
	if !f.failed {
		f.failed = true
		return errors.New("delete failed")
	}
	return f.hookSidOps.DeleteSidFunction(prefix, owner)
}

// replaceLocator deletes the locator moved names, in use or not, and
// registers moved in its place.
func replaceLocator(t *testing.T, e *EVPNExporter, moved *locator.Locator) {
	t.Helper()
	if err := e.locators.Delete(moved.Name, true); err != nil {
		t.Fatal(err)
	}
	if err := e.locators.Add(moved); err != nil {
		t.Fatal(err)
	}
}

// Re-registering a locator drops its reservations. The installed keys
// still identify both functions, even when the new /56 uses only 8 bits.
func TestApplyBDAfterLocatorReadd(t *testing.T) {
	for _, tc := range []struct {
		name         string
		changeLayout bool
	}{
		{"same layout", false},
		{"different layout with the same functions", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestEVPNExporter(t)
			ops := &hookSidOps{fakeSidOps: sid}
			e.sidOps = ops
			e.locators.SetSIDIndex(ops)
			b := evpnTestBinding()
			if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
				t.Fatalf("first ApplyBD = %v, %v", enabled, err)
			}
			before := e.SIDsForBD(100)
			loc, _ := e.locators.Get("LOC1")
			if tc.changeLayout {
				loc.Prefix = netip.MustParsePrefix("fd00:1:1::/56")
				loc.NodeLen, loc.FunctionLen, loc.FunctionAutoEnd = 24, 8, 0xfe
			}
			replaceLocator(t, e, &loc)
			enabled, err := e.ApplyBD(b, 100, 10)
			if err != nil {
				t.Fatal(err)
			}
			after := e.SIDsForBD(100)
			if enabled != tc.changeLayout || len(after) != 2 {
				t.Fatalf("re-enabled=%v, SIDs before=%v after=%v", enabled, before, after)
			}
			if !tc.changeLayout {
				if !slices.Equal(before, after) || len(sid.deleted) != 0 || len(adv.withdrawnMcast) != 0 {
					t.Errorf("unchanged bind replaced SIDs or withdrew RT3: before=%v after=%v deleted=%v withdrawals=%v", before, after, sid.deleted, adv.withdrawnMcast)
				}
				return
			}
			for _, p := range before {
				if slices.Contains(after, p) || !slices.Contains(sid.deleted, p) {
					t.Errorf("old SID %s was not replaced: SIDs=%v deleted=%v", p, after, sid.deleted)
				}
			}
		})
	}
}

// SIDs that nothing records any more are replaced: a forced delete drops their
// reservations, and this exporter has no index of the installed SIDs. vinberod
// attaches one and then keeps them (TestApplyBDAfterLocatorReadd). The same
// bind installs SIDs the locator counts as allocated and removes the earlier
// ones.
func TestApplyBDReplacesSIDsThatNothingRecords(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("first ApplyBD = %v, %v; want an enable", enabled, err)
	}
	before := e.SIDsForBD(100)
	same, ok := e.locators.Get("LOC1")
	if !ok {
		t.Fatal("LOC1 is not registered")
	}
	replaceLocator(t, e, &same)
	enabled, err := e.ApplyBD(b, 100, 10)
	if err != nil || !enabled {
		t.Fatalf("ApplyBD of the same binding = %v, %v; want a re-enable", enabled, err)
	}
	for _, p := range e.SIDsForBD(100) {
		if bound, ok := e.locators.BindingOf(netip.MustParsePrefix(p).Addr()); !ok || bound.LocatorName != "LOC1" {
			t.Errorf("SID %s is not allocated from LOC1: %+v, %v", p, bound, ok)
		}
	}
	for _, p := range before {
		if !slices.Contains(sid.deleted, p) {
			t.Errorf("earlier SID %s was not removed: deleted %v", p, sid.deleted)
		}
	}
	if err := e.locators.Delete("LOC1", false); err == nil {
		t.Error("LOC1 was deleted while the bridge domain's SIDs come from it")
	}
}

// An advertised MAC that is no longer a local entry of fdb_map (the data
// plane learned it from a frame that came through the core, or a received
// RT2 wrote over it, neither of which sends an event) has its RT2 withdrawn
// by the next reconciliation pass, and a MAC the cap held back takes the
// place. One whose withdraw fails is tried again by the next pass.
func TestWithdrawGoneMACsWithdrawsMACsNoLongerLocal(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	fdb := &fdbSidOps{fakeSidOps: sid, local: map[string]bool{}}
	e.sidOps = fdb
	b := evpnTestBinding()
	b.MaxPrefixes = 2
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	for _, m := range []net.HardwareAddr{macOf(1), macOf(2), macOf(3)} {
		fdb.local[m.String()] = true
		e.OnLocalMAC(100, m, true)
	}
	e.WithdrawGoneMACs()
	if len(adv.withdrawn) != 0 {
		t.Fatalf("withdrew %v while every MAC is local", withdrawnMACs(adv.withdrawn))
	}
	delete(fdb.local, macOf(1).String())
	adv.stuckMAC = macOf(1).String()
	e.WithdrawGoneMACs()
	if len(adv.failedWithdraws) != 1 || len(adv.pushed) != 2 {
		t.Fatalf("failed withdraws %v, pushed %v; want one failed withdraw and no refill", adv.failedWithdraws, pushedMACs(adv.pushed))
	}
	adv.stuckMAC = ""
	e.WithdrawGoneMACs()
	if got := withdrawnMACs(adv.withdrawn); !slices.Equal(got, []string{macOf(1).String()}) {
		t.Errorf("RT2 withdrawn %v, want the MAC that is no longer local", got)
	}
	if got := pushedMACs(adv.pushed); !slices.Equal(got, []string{macOf(1).String(), macOf(2).String(), macOf(3).String()}) {
		t.Errorf("RT2 pushed %v, want the held-back MAC to take the freed place", got)
	}
}

// fakeMobility is the route applier's MAC Mobility sequence numbers.
type fakeMobility map[string]uint32

func (f fakeMobility) LocalMACSeq(_ uint16, mac net.HardwareAddr) uint32 { return f[mac.String()] }

// A local MAC's RT2 carries the MAC Mobility sequence number the applier
// gives it: none for a MAC advertised for the first time, and one above the
// other PE's after this PE took it over, in which case an RT2 already
// advertised is pushed again with it, even with the cap reached.
func TestOnLocalMACAdvertisesTheMobilitySequenceNumber(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	mob := fakeMobility{}
	e.SetMACMobility(mob)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	e.OnLocalMAC(100, macOf(1), true)
	e.OnLocalMAC(100, macOf(1), true)
	if len(adv.pushed) != 1 || adv.pushed[0].MobilitySeq != 0 {
		t.Fatalf("pushed %+v, want one RT2 with no sequence number", adv.pushed)
	}
	mob[macOf(1).String()] = 4
	e.OnLocalMAC(100, macOf(1), true)
	if len(adv.pushed) != 2 || adv.pushed[1].MobilitySeq != 4 || adv.pushed[1].MAC != macOf(1).String() {
		t.Fatalf("pushed %+v, want the RT2 pushed again with sequence number 4", adv.pushed)
	}
	e.OnLocalMAC(100, macOf(1), true)
	if len(adv.pushed) != 2 {
		t.Errorf("an unchanged sequence number pushed the RT2 again: %+v", adv.pushed)
	}
}
