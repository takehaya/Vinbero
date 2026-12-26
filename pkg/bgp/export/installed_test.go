package export

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// installedFake is the pinned sid_function_map an earlier run left, with
// owners, and the failures the start-time marking has to survive.
type installedFake struct {
	owners    map[string]bpf.OwnerTag
	aux       map[string]uint16
	listErr   error
	ownerErr  map[string]error
	deleteErr map[string]error
	deleted   []string
}

func newInstalledFake() *installedFake {
	return &installedFake{owners: map[string]bpf.OwnerTag{}, aux: map[string]uint16{}, ownerErr: map[string]error{}, deleteErr: map[string]error{}}
}

func (f *installedFake) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make(map[string]*bpf.SidFunctionEntry, len(f.owners))
	for p := range f.owners {
		out[p] = &bpf.SidFunctionEntry{Action: endpointActionDT4, AuxIndex: f.aux[p]}
	}
	return out, nil
}

func (f *installedFake) GetSidFunctionOwner(p string) (bpf.OwnerTag, bool, error) {
	if err := f.ownerErr[p]; err != nil {
		return "", false, err
	}
	o, ok := f.owners[p]
	return o, ok, nil
}

func (f *installedFake) DeleteSidFunction(p string, _ bpf.OwnerTag) error {
	if err := f.deleteErr[p]; err != nil {
		return err
	}
	f.deleted = append(f.deleted, p)
	delete(f.owners, p)
	return nil
}

// installedLocators is LOC1 (fd00:1:1::/48, auto functions from 0x10).
func installedLocators(t *testing.T) *locator.Manager {
	t.Helper()
	m := locator.NewManager()
	if err := m.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func free(t *testing.T, m *locator.Manager, fn uint32) bool {
	t.Helper()
	sid, _, err := m.AllocateSID("LOC1", &fn)
	if err != nil {
		return false
	}
	m.ReleaseSID(sid)
	return true
}

// Rows 3-7 and 11 of the failure table: what gets marked, what is skipped,
// what a failure leaves, and that an owner's delete path can release a
// marked function.
func TestMarkInstalledSIDs(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin                // stale exporter SID
	f.owners["fd00:1:1:11::/128"] = bpf.OwnerRPC                    // operator SID
	f.owners["fd00:1:1:12::/128"] = bpf.OwnerPluginBundle("plugin") // plugin leftover
	f.owners["fd00:1:1:13::/128"] = bpf.OwnerBuiltin                // owner unreadable
	f.owners["fd00:1:1:14::/128"] = bpf.OwnerBuiltin                // already reserved
	f.owners["fd00:9::1/128"] = bpf.OwnerRPC                        // outside every locator
	f.owners["fd00:1:1:15::/64"] = bpf.OwnerPluginBundle("plugin")  // a /64 SID
	f.ownerErr["fd00:1:1:13::/128"] = errors.New("owner map unreadable")
	m := installedLocators(t)
	held := uint32(0x14)
	if _, _, err := m.AllocateSID("LOC1", &held); err != nil {
		t.Fatal(err)
	}

	s := MarkInstalledSIDs(f, m, zap.NewNop())
	for _, fn := range []uint32{0x10, 0x11, 0x12, 0x13, 0x15} {
		if free(t, m, fn) {
			t.Errorf("function %#x of an installed SID is free", fn)
		}
	}
	got, _, err := m.AllocateSID("LOC1", nil)
	if err != nil || got != netip.MustParseAddr("fd00:1:1:16::") {
		t.Fatalf("auto allocation = %s, %v; want the first function no installed SID uses (0x16)", got, err)
	}
	if !slices.Equal(stale(s), []string{"fd00:1:1:10::"}) {
		t.Fatalf("stale exporter SIDs %v, want only fd00:1:1:10:: (the unreadable one stays in use, the reserved one is its holder's)", stale(s))
	}
	delete(f.owners, "fd00:1:1:11::/128")
	m.ReleaseSID(netip.MustParseAddr("fd00:1:1:11::"))
	if !free(t, m, 0x11) {
		t.Error("the operator SID's function was not released by its delete path")
	}
	// The holder of a function reserved before marking keeps it.
	delete(f.owners, "fd00:1:1:14::/128")
	m.ReleaseSID(netip.MustParseAddr("fd00:1:1:14::"))
	if !free(t, m, 0x14) {
		t.Error("marking took over a function another holder had reserved")
	}
}

func stale(s *InstalledSIDs) []string {
	var out []string
	for sid := range s.stale {
		out = append(out, sid.Addr().String())
	}
	slices.Sort(out)
	return out
}

// A failed inventory listing does not disable the allocation check.
func TestMarkInstalledSIDsListFailure(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	f.listErr = errors.New("map unreadable")
	m := installedLocators(t)
	s := MarkInstalledSIDs(f, m, zap.NewNop())
	if free(t, m, 0x10) || len(s.stale) != 0 || s.SweepStale() != 0 {
		t.Fatal("a failed listing allowed reuse or a sweep")
	}
}

// Rows 8-12: the stale exporter SIDs are deleted and released, entry first;
// a failed delete keeps the function in use and is tried again; a stop
// before the sweep marks them again at the next start.
func TestSweepStaleExporterSIDs(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	f.owners["fd00:1:1:11::/128"] = bpf.OwnerBuiltin
	f.deleteErr["fd00:1:1:11::/128"] = errors.New("map busy")
	m := installedLocators(t)
	s := MarkInstalledSIDs(f, m, zap.NewNop())

	// Row 12: before the sweep a new start marks the same SIDs again.
	if again := MarkInstalledSIDs(f, installedLocators(t), zap.NewNop()); len(again.stale) != 2 {
		t.Fatalf("a second start marked %d stale SIDs, want 2", len(again.stale))
	}

	if n := s.SweepStale(); n != 1 {
		t.Fatalf("SweepStale removed %d, want 1", n)
	}
	if !free(t, m, 0x10) {
		t.Error("a swept SID's function was not released")
	}
	if free(t, m, 0x11) {
		t.Error("the function of a SID whose delete failed was released")
	}
	if p := s.Pending(); p != 1 {
		t.Errorf("Pending = %d, want the SID whose delete failed", p)
	}
	delete(f.deleteErr, "fd00:1:1:11::/128")
	if n := s.SweepStale(); n != 1 || !free(t, m, 0x11) {
		t.Fatalf("retry removed %d; function freed: %v", n, free(t, m, 0x11))
	}
	if !slices.Equal(f.deleted, []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"}) {
		t.Fatalf("deleted %v", f.deleted)
	}
	if s.SweepStale() != 0 {
		t.Fatal("a third sweep removed something")
	}
}

// Row 14 (row 9 under graceful restart): after a crash, bridge domain X's
// End.DT2U and End.DT2M are still installed at 0x10 and 0x11. The new run
// enables bridge domain Y first. Before this change Y got 0x10 and 0x11 and
// CreateSidFunction replaced X's entries (no traffic hazard only because
// EVPN is not kept across a restart, so no peer route names them); now Y
// gets other SIDs and X's entries are left alone until the sweep removes
// them.
func TestEVPNCrashLeftoversAreNotReused(t *testing.T) {
	e, _, sids := newTestEVPNExporter(t)
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	f.owners["fd00:1:1:11::/128"] = bpf.OwnerBuiltin
	s := MarkInstalledSIDs(f, e.locators, zap.NewNop())

	if err := e.EnableBD(evpnTestBinding(), 200, 20); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	for _, c := range sids.created {
		if c.prefix == "fd00:1:1:10::/128" || c.prefix == "fd00:1:1:11::/128" {
			t.Fatalf("bridge domain Y was given a crashed run's SID %s", c.prefix)
		}
	}
	if len(f.deleted) != 0 {
		t.Fatalf("the leftovers were deleted before the sweep: %v", f.deleted)
	}
	if n := s.SweepStale(); n != 2 {
		t.Fatalf("SweepStale removed %d, want 2", n)
	}
}

// Review round 1: a direct SID whose address is not the canonical SID of a
// function (argument bits set) is not an allocation of the locator and is
// not marked; a SID inside nested locators is kept from all of them.
func TestMarkInstalledSIDsCanonicalAndNested(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::1/128"] = bpf.OwnerRPC    // argument bits set
	f.owners["fd00:0:b001:e001::/64"] = bpf.OwnerRPC // uA inside a uSID /48 and a classic /64
	m := installedLocators(t)
	for _, loc := range []*locator.Locator{
		{Name: "USID1", Prefix: netip.MustParsePrefix("fd00:0:b001::/48"), BlockLen: 32, NodeLen: 16,
			FunctionLen: 16, Behavior: locator.BehaviorUSID, FunctionAutoStart: 0xe000, FunctionAutoEnd: 0xefff},
		{Name: "NESTED", Prefix: netip.MustParsePrefix("fd00:0:b001:e001::/64"), BlockLen: 48, NodeLen: 16,
			FunctionLen: 16, ArgumentLen: 48, Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe},
	} {
		if err := m.Add(loc); err != nil {
			t.Fatal(err)
		}
	}
	MarkInstalledSIDs(f, m, zap.NewNop())
	if !free(t, m, 0x10) {
		t.Error("a non-canonical direct SID's function was marked")
	}
	csid := uint32(0xe001)
	if _, _, err := m.AllocateSID("USID1", &csid); err == nil {
		t.Error("the uA's CSID in the enclosing uSID locator is free")
	}
}

// Review round 1: another entry at the same address (a shorter prefix)
// keeps the function after the stale exporter SID is swept, also when the
// stale entry was already gone.
func TestSweepStaleKeepsASharedAddress(t *testing.T) {
	for _, gone := range []bool{false, true} {
		f := newInstalledFake()
		f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
		// "/112" sorts before "/128" as a string: the stale /128 must still
		// take the binding (review round 3).
		f.owners["fd00:1:1:10::/112"] = bpf.OwnerRPC
		m := installedLocators(t)
		s := MarkInstalledSIDs(f, m, zap.NewNop())
		if gone {
			delete(f.owners, "fd00:1:1:10::/128")
		}
		if n, want := s.SweepStale(), map[bool]int{false: 1, true: 0}[gone]; n != want {
			t.Fatalf("gone=%v: SweepStale removed %d, want %d", gone, n, want)
		}
		if free(t, m, 0x10) {
			t.Errorf("gone=%v: the function was released while fd00:1:1:10::/112 is still installed", gone)
		}
		if gone {
			continue
		}
		delete(f.owners, "fd00:1:1:10::/112")
		if !free(t, m, 0x10) {
			t.Error("the function is still in use after the last entry's delete")
		}
	}
}

// Rows 11 and 11c (review round 2): a stale exporter SID that was removed or
// replaced after start (a forced locator re-create can hand its address to a
// new SID, which CreateSidFunction then upserts) is neither deleted nor
// released by the sweep: it is not this run's leftover any more, and the
// address may be another SID's now. Only the replacement still holds a function.
func TestSweepStaleLeavesARemovedOrReplacedEntry(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	f.owners["fd00:1:1:11::/128"] = bpf.OwnerBuiltin
	f.aux["fd00:1:1:11::/128"] = 3
	m := installedLocators(t)
	s := MarkInstalledSIDs(f, m, zap.NewNop())
	delete(f.owners, "fd00:1:1:10::/128") // removed by someone else
	f.aux["fd00:1:1:11::/128"] = 7        // replaced: a new aux index
	if n := s.SweepStale(); n != 0 || len(f.deleted) != 0 {
		t.Fatalf("SweepStale removed %d (%v), want nothing", n, f.deleted)
	}
	if !free(t, m, 0x10) || free(t, m, 0x11) {
		t.Fatal("only the removed entry should be free")
	}
}

// An earlier run's exporter SIDs that no registered locator has as a SID of
// its own any more (the daemon crashed without graceful restart and the
// locator was given another prefix, or another structure, before the next
// start) are swept too: they still decap into the device their aux names.
// They hold no function, so the sweep releases none, and a function another
// SID holds stays with it.
func TestSweepStaleRemovesExporterSIDsOutsideEveryLocator(t *testing.T) {
	f := newInstalledFake()
	f.owners["fd00:9::/128"] = bpf.OwnerBuiltin           // the locator's earlier prefix
	f.owners["fd00:1:1:10::1/128"] = bpf.OwnerBuiltin     // argument bits set in LOC1
	f.owners["fd00:9::1/128"] = bpf.OwnerRPC              // an operator's SID stays
	f.owners["fd00:9::2/64"] = bpf.OwnerPluginBundle("p") // not an exporter shape
	m := installedLocators(t)
	held := uint32(0x10)
	if _, _, err := m.AllocateSID("LOC1", &held); err != nil {
		t.Fatal(err)
	}
	s := MarkInstalledSIDs(f, m, zap.NewNop())
	if want := []string{"fd00:1:1:10::1", "fd00:9::"}; !slices.Equal(stale(s), want) {
		t.Fatalf("stale exporter SIDs %v, want %v", stale(s), want)
	}
	if n := s.SweepStale(); n != 2 {
		t.Fatalf("SweepStale removed %d, want 2", n)
	}
	slices.Sort(f.deleted)
	if want := []string{"fd00:1:1:10::1/128", "fd00:9::/128"}; !slices.Equal(f.deleted, want) {
		t.Fatalf("deleted %v, want %v", f.deleted, want)
	}
	if free(t, m, 0x10) {
		t.Fatal("the sweep released function 0x10, which another SID holds")
	}
}

func TestSweepStaleBothReplaceKeys(t *testing.T) {
	m := locator.NewManager()
	for _, l := range []*locator.Locator{
		{Name: "outer", Prefix: netip.MustParsePrefix("fd00:1::/32"), BlockLen: 16, NodeLen: 16, FunctionLen: 32, Behavior: locator.BehaviorClassic, ArgumentLen: 64, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe},
		{Name: "rep", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe},
	} {
		if err := m.Add(l); err != nil {
			t.Fatal(err)
		}
	}
	f := newInstalledFake()
	f.owners["fd00:1:1:10::/128"] = bpf.OwnerBuiltin
	f.owners["fd00:1:1:10::/64"] = bpf.OwnerBuiltin
	s := MarkInstalledSIDs(f, m, zap.NewNop())
	var changed []netip.Addr
	records := &ServiceSIDRecords{}
	records.SetServiceChangeHook(func(sid netip.Addr) { changed = append(changed, sid) })
	s.SetServiceSIDRecords(records)
	if n := s.SweepStale(); n != 2 {
		t.Fatalf("swept %d", n)
	}
	if !slices.Equal(changed, []netip.Addr{netip.MustParseAddr("fd00:1:1:10::")}) {
		t.Fatalf("service changes %v, want one for the function prefix", changed)
	}
	fn := uint32(0x10010)
	if _, _, err := m.AllocateSID("outer", &fn); err != nil {
		t.Fatalf("outer function not released: %v", err)
	}
}

func (f *installedFake) SIDAtAddress(sid netip.Addr) (bool, bool, bool, error) {
	for prefix := range f.owners {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Masked().Addr() == sid {
			return true, false, false, nil
		}
	}
	return false, false, false, nil
}
