package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// mupOwnedUplinkFake refuses an uplink write over another owner's entry, as
// bpf.MapOperations does.
type mupOwnedUplinkFake struct {
	*mupGRFake
}

func newMUPOwnedUplinkFake() *mupOwnedUplinkFake {
	return &mupOwnedUplinkFake{mupGRFake: newMUPGRFake()}
}

// The TEID is masked to its prefix length, as bpf.MapOperations does.
func (f *mupOwnedUplinkFake) CreateMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	teid = maskMUPTEID(teid, bits)
	if cur, ok := f.uplinkV4Owners[mupV4MapKey(instance, endpoint, teid, bits)]; ok && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	return f.mupGRFake.CreateMupUplinkV4Owned(instance, endpoint, teid, bits, e, owner)
}

func (f *mupOwnedUplinkFake) DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	return f.mupGRFake.DeleteMupUplinkV4Owned(instance, endpoint, maskMUPTEID(teid, bits), bits, owner)
}

func (f *mupOwnedUplinkFake) uplinkOwner(endpoint string, teid uint32, bits uint8) bpf.OwnerTag {
	return f.uplinkOwnerIn(0, endpoint, teid, bits)
}

func (f *mupOwnedUplinkFake) uplinkOwnerIn(instance uint32, endpoint string, teid uint32, bits uint8) bpf.OwnerTag {
	return f.uplinkV4Owners[mupV4MapKey(instance, endpoint, maskMUPTEID(teid, bits), bits)]
}

// dupRDApplier is an applier whose failed tracked writes are counted, and
// whose log is observed.
type dupRDApplier struct {
	*Applier
	retries *atomic.Int32
	logs    *observer.ObservedLogs
}

func newDupRDApplier(t *testing.T, dp dataPlane, opts ...Option) dupRDApplier {
	t.Helper()
	return newDupRDApplierWith(t, dp, vrfbgp.NewManager(), opts...)
}

func newDupRDApplierWith(t *testing.T, dp dataPlane, vm *vrfbgp.Manager, opts ...Option) dupRDApplier {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	a := NewApplier(dp, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.New(core), opts...)
	var retries atomic.Int32
	a.SetTrackedRetry(func() { retries.Add(1) })
	return dupRDApplier{Applier: a, retries: &retries, logs: logs}
}

// noFailure checks that nothing so far was a failed write: no retry was asked
// for, no error was logged, and the tracked pass has nothing to redo.
func (d dupRDApplier) noFailure(t *testing.T) {
	t.Helper()
	if n := d.retries.Load(); n != 0 {
		t.Errorf("a retry was asked for %d times", n)
	}
	for _, e := range d.logs.FilterLevelExact(zapcore.ErrorLevel).All() {
		t.Errorf("error logged: %s %v", e.Message, e.ContextMap())
	}
	if err := d.ReconcileTracked(); err != nil {
		t.Errorf("ReconcileTracked: %v", err)
	}
}

func dupT1ST(rd string, teid uint32, withdraw bool) bgp.RouteEvent {
	ev := mupT1ST(rd, "10.1.0.1/32", "203.0.113.5", teid, 9, "fd00:2:2:b::")
	ev.IsWithdraw = withdraw
	return ev
}

func dupT2ST(rd string, withdraw bool) bgp.RouteEvent {
	ev := mupT2ST(rd, "192.0.2.100", 0x100, 32, 0, 0, "fd00:3:3:c::")
	ev.IsWithdraw = withdraw
	return ev
}

// downlinkTEID returns the owner of the downlink entry of 10.1.0.1/32 and the
// TEID composed into its SID (args at offset 7: gNB IPv4, then QFI byte, then
// TEID).
func downlinkTEID(t *testing.T, fh *fakeHeadend) (bpf.OwnerTag, uint32) {
	t.Helper()
	e, ok := fh.v4created["10.1.0.1/32"]
	if !ok {
		return "", 0
	}
	d := e.DstAddr
	return fh.v4owners["10.1.0.1/32"], uint32(d[12])<<24 | uint32(d[13])<<16 | uint32(d[14])<<8 | uint32(d[15])
}

// Two controllers advertise the same UE as T1STs under two RDs. The session
// installed first keeps the downlink entry, the other one is not a failure,
// and when the first is withdrawn the other is installed at once.
func TestApplyMUP_T1ST_SameUEPrefixUnderTwoRDs(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)

	d.Apply(dupT1ST("65100:2", 0x200, false))
	d.Apply(dupT1ST("65100:1", 0x100, false))
	owner, teid := downlinkTEID(t, fh)
	if owner != bpf.OwnerBGPMUP(65000, "65100:2") || teid != 0x200 {
		t.Fatalf("downlink = %q TEID %#x, want the first session (65100:2, 0x200) to stay", owner, teid)
	}
	d.noFailure(t)

	d.Apply(dupT1ST("65100:2", 0x200, true))
	owner, teid = downlinkTEID(t, fh)
	if owner != bpf.OwnerBGPMUP(65000, "65100:1") || teid != 0x100 {
		t.Fatalf("after the withdraw the downlink = %q TEID %#x, want 65100:1 TEID 0x100", owner, teid)
	}
	d.noFailure(t)

	d.Apply(dupT1ST("65100:1", 0x100, true))
	if _, ok := fh.v4created["10.1.0.1/32"]; ok {
		t.Fatal("downlink left after both sessions were withdrawn")
	}
}

// When the installed session goes and several wait, the next one is the
// lowest RD by its encoding (65100:2 before 65100:10), whatever order they
// arrived in.
func TestApplyMUP_T1ST_NextSessionByRDOrder(t *testing.T) {
	for _, order := range [][]string{{"65100:10", "65100:2", "65100:3"}, {"65100:3", "65100:2", "65100:10"}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			fh := newFakeHeadend()
			d := newDupRDApplier(t, fh)
			d.Apply(dupT1ST("65100:50", 0x50, false))
			for i, rd := range order {
				d.Apply(dupT1ST(rd, uint32(0x10+i), false))
			}
			d.Apply(dupT1ST("65100:50", 0x50, true))
			if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:2") {
				t.Fatalf("downlink owner %q, want 65100:2", owner)
			}
			d.noFailure(t)
		})
	}
}

// The installed session stops resolving (its ISD is withdrawn) while the
// other RD's session still resolves through its own SID: the other one is
// installed at once.
func TestApplyMUP_T1ST_NextSessionWhenInstalledOneDefers(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)
	d.Apply(mupISD("65000:9", "203.0.113.0/24", "fd00:2:2:a::", bgp.SIDStructure{}))
	first := mupT1ST("65100:1", "10.1.0.1/32", "203.0.113.5", 0x100, 9, "") // resolves only through the ISD
	d.Apply(first)
	d.Apply(dupT1ST("65100:2", 0x200, false))
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("downlink owner %q, want 65100:1", owner)
	}
	isd := mupISD("65000:9", "203.0.113.0/24", "fd00:2:2:a::", bgp.SIDStructure{})
	isd.IsWithdraw = true
	d.Apply(isd)
	owner, teid := downlinkTEID(t, fh)
	if owner != bpf.OwnerBGPMUP(65000, "65100:2") || teid != 0x200 {
		t.Fatalf("downlink = %q TEID %#x, want 65100:2 TEID 0x200", owner, teid)
	}
	d.noFailure(t)
}

// The same for T2ST: the uplink entry is keyed on the F-TEID, not the RD.
// The waiting session holds no gate reference, and the gate stays with the
// entry.
func TestApplyMUP_T2ST_SameFTEIDUnderTwoRDs(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)

	d.Apply(dupT2ST("65100:2", false))
	d.Apply(dupT2ST("65100:1", false))
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner %q, want the first session (65100:2) to stay", got)
	}
	if n := d.mupGateRefs[mupGateKey{vrf: 0, prefix: "192.0.2.100/32"}]; n != 1 {
		t.Errorf("gate references = %d, want 1 (the waiting session holds none)", n)
	}
	d.noFailure(t)

	d.Apply(dupT2ST("65100:2", true))
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("after the withdraw the uplink owner = %q, want 65100:1", got)
	}
	if _, ok := dp.v4created["192.0.2.100/32"]; !ok {
		t.Fatal("gate missing after the next session took the uplink")
	}
	if n := d.mupGateRefs[mupGateKey{vrf: 0, prefix: "192.0.2.100/32"}]; n != 1 {
		t.Errorf("gate references = %d, want 1", n)
	}
	d.noFailure(t)

	d.Apply(dupT2ST("65100:1", true))
	if len(dp.mupUplink) != 0 || dp.v4created["192.0.2.100/32"] != nil {
		t.Fatalf("uplink or gate left after both sessions were withdrawn: uplinks=%d", len(dp.mupUplink))
	}
}

func TestApplyMUP_T2ST_NextSessionByRDOrder(t *testing.T) {
	for _, order := range [][]string{{"65100:10", "65100:2", "65100:3"}, {"65100:3", "65100:2", "65100:10"}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			dp := newMUPOwnedUplinkFake()
			d := newDupRDApplier(t, dp)
			d.Apply(dupT2ST("65100:50", false))
			for _, rd := range order {
				d.Apply(dupT2ST(rd, false))
			}
			d.Apply(dupT2ST("65100:50", true))
			if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
				t.Fatalf("uplink owner %q, want 65100:2", got)
			}
			d.noFailure(t)
		})
	}
}

// Under graceful restart the earlier run's entry holds the key until its
// own session takes it again or the sweep removes it: a session of another
// RD waits without failing, and is installed by the sweep.
func TestApplyMUP_RetainedEntryHoldsKeyUntilSwept(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
	earlier := bpf.OwnerBGPMUP(65000, "65100:9")
	_ = dp.CreateHeadendV4In(0, "10.1.0.1/32", entry, earlier)
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0x100, 32, entry, earlier)
	d := newDupRDApplier(t, dp, WithGracefulRestart())

	d.Apply(dupT1ST("65100:1", 0x100, false))
	d.Apply(dupT2ST("65100:1", false))
	if owner, _ := downlinkTEID(t, dp.fakeHeadend); owner != earlier {
		t.Fatalf("downlink owner %q before the sweep, want the retained %q", owner, earlier)
	}
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != earlier {
		t.Fatalf("uplink owner %q before the sweep, want the retained %q", got, earlier)
	}
	d.noFailure(t)

	if _, err := d.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if owner, teid := downlinkTEID(t, dp.fakeHeadend); owner != bpf.OwnerBGPMUP(65000, "65100:1") || teid != 0x100 {
		t.Fatalf("downlink after the sweep = %q TEID %#x, want 65100:1", owner, teid)
	}
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("uplink owner after the sweep = %q, want 65100:1", got)
	}
	d.noFailure(t)
}

// A pass over every session (here the one an ISD withdraw runs) lets the
// installed session's entry go before a waiting one looks for it: the lowest
// waiting RD takes it, not the first one after the holder in RD order.
func TestApplyMUP_T1ST_BulkPassGivesFreedEntryToLowestRD(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)
	isd := mupISD("65000:9", "203.0.113.0/24", "fd00:2:2:a::", bgp.SIDStructure{})
	d.Apply(isd)
	d.Apply(mupT1ST("65100:5", "10.1.0.1/32", "203.0.113.5", 0x500, 9, "")) // resolves only through the ISD
	d.Apply(dupT1ST("65100:10", 0x1000, false))
	d.Apply(dupT1ST("65100:2", 0x200, false))
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:5") {
		t.Fatalf("downlink owner %q, want 65100:5", owner)
	}
	isd.IsWithdraw = true
	d.Apply(isd)
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("downlink owner %q after the ISD withdraw, want 65100:2", owner)
	}
	d.noFailure(t)
}

// The uplink key masks the TEID to its prefix length: two RDs whose TEIDs
// differ only past it carry the same entry.
func TestApplyMUP_T2ST_SameEntryWithDifferentBitsPastTEIDPrefix(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	first := mupT2ST("65100:1", "192.0.2.100", 0xA8000000, 5, 0, 0, "fd00:3:3:c::")
	d.Apply(first)
	d.Apply(mupT2ST("65100:2", "192.0.2.100", 0xAF000000, 5, 0, 0, "fd00:3:3:c::"))
	if got := dp.uplinkOwner("192.0.2.100", 0xA8000000, 5); got != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("uplink owner %q, want 65100:1", got)
	}
	d.noFailure(t)
	first.IsWithdraw = true
	d.Apply(first)
	if got := dp.uplinkOwner("192.0.2.100", 0xA8000000, 5); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner %q after the withdraw, want 65100:2", got)
	}
	d.noFailure(t)
}

// An entry the restart sweep could not remove is left to the recovery
// cleanup, which the tracked pass retries. A session that arrives once the
// cleanup can remove it does not take it ahead of the lower RD that waited for
// it: the arrival does not run the cleanup, and the pass gives the entry to
// the lowest RD.
func TestApplyMUP_T2ST_ArrivalDoesNotOvertakeWaitingLowerRD(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0x100, 32, entry, bpf.OwnerBGPMUP(65000, "65100:9"))
	d := newDupRDApplier(t, dp, WithGracefulRestart())
	d.Apply(dupT2ST("65100:2", false))
	dp.failUplinkDel[mupUplinkKey{0, "192.0.2.100", 0x100, 32}] = errors.New("transient")
	if _, err := d.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded with a failing delete")
	}
	delete(dp.failUplinkDel, mupUplinkKey{0, "192.0.2.100", 0x100, 32})
	d.Apply(dupT2ST("65100:10", false))
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:9") {
		t.Fatalf("uplink owner %q after the arrival, want the earlier run's 65100:9 until the tracked pass", got)
	}
	if err := d.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner %q, want the waiting 65100:2", got)
	}
}

// A binding change moves a waiting session to a VRF where its entry is free:
// it is installed there at once.
func TestApplyMUP_T2ST_WaitingSessionMovesToFreeVRF(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	bindMUP := func(name string, rts ...string) {
		t.Helper()
		var targets []vrfbgp.RouteTarget
		for _, rt := range rts {
			targets = append(targets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionImport})
		}
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: targets},
		}}); err != nil {
			t.Fatalf("Bind %s: %v", name, err)
		}
	}
	bindMUP("vrf-b", "100:1", "100:2")
	d := newDupRDApplierWith(t, dp, vm)
	withRT := func(rd, rt string) bgp.RouteEvent {
		ev := dupT2ST(rd, false)
		ev.MUP.RTs = []string{rt}
		return ev
	}
	d.Apply(withRT("65100:1", "100:1"))
	d.Apply(withRT("65100:2", "100:2"))
	vrfB, _ := vm.VRF().IDForName("vrf-b")
	if got := dp.uplinkOwnerIn(vrfB, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("uplink owner in vrf-b %q, want 65100:1", got)
	}
	bindMUP("vrf-a", "100:2") // the lower name now takes 65100:2
	d.ReconcileMUPUplinkInstances()
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	if vrfA == vrf.GlobalVRFID || vrfA == vrfB {
		t.Fatalf("vrf-a id %d", vrfA)
	}
	if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner in vrf-a %q, want 65100:2", got)
	}
	d.noFailure(t)
}

// A downlink removal that fails inside the tracked pass, here the old entry of
// a session that moved VRF, is reported by that pass.
func TestReconcileTracked_ReportsDownlinkRemovalFailedDuringPass(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	bind := func(name string) {
		t.Helper()
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: testRTInterwork, Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			t.Fatalf("Bind %s: %v", name, err)
		}
	}
	bind("vrf-b")
	d := newDupRDApplierWith(t, fh, vm)
	d.Apply(dupT1ST("65100:1", 0x100, false))
	bind("vrf-a") // the session moves to the lower name
	fh.deleteErr = errors.New("transient")
	if err := d.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked reported no failure while the old downlink could not be removed")
	}
}

func TestCompareMUPRD(t *testing.T) {
	// "3:000000000001" is how GoBGP prints an RD of unknown type 3.
	ordered := []string{"65100:2", "65100:10", "1.2.3.4:1", "70000:1", "3:000000000001", "3:00000000000a", "not-an-rd", "zz"}
	for i := range ordered {
		for j := range ordered {
			got := compareMUPRD(ordered[i], ordered[j])
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("compareMUPRD(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
}

// canonicalHeadendFake keys headend entries on the masked prefix, as the
// headend map does.
type canonicalHeadendFake struct {
	*fakeHeadend
}

func (f canonicalHeadendFake) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return f.fakeHeadend.CreateHeadendV4In(v, canonicalPrefix(p), e, owner)
}

func (f canonicalHeadendFake) DeleteHeadendV4In(v uint32, p string, owner bpf.OwnerTag) error {
	return f.fakeHeadend.DeleteHeadendV4In(v, canonicalPrefix(p), owner)
}

// bindMUPImports binds name to import the given RTs for mup_ipv4, with rd
// and GTP4 source prefix when set.
func bindMUPImports(t *testing.T, vm *vrfbgp.Manager, name, rd, gtp4Prefix string, rts ...string) {
	t.Helper()
	var targets []vrfbgp.RouteTarget
	for _, rt := range rts {
		targets = append(targets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionImport})
	}
	b := vrfbgp.Binding{VRFName: name, RD: rd, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyMUPIPv4: {RouteTargets: targets},
	}}
	if gtp4Prefix != "" {
		pfx, err := vrfbgp.ParseMUPGTP4SourcePrefix(gtp4Prefix, rd)
		if err != nil {
			t.Fatalf("ParseMUPGTP4SourcePrefix: %v", err)
		}
		b.MupGTP4SourcePrefix = pfx
	}
	if err := vm.Bind(b); err != nil {
		t.Fatalf("Bind %s: %v", name, err)
	}
}

func withRTs(ev bgp.RouteEvent, rts ...string) bgp.RouteEvent {
	ev.MUP.RTs = rts
	return ev
}

// Two T2STs of one RD whose TEIDs differ only past the prefix length are two
// sessions with one entry: the second waits for it like another RD's would,
// with no gate reference of its own, and takes it when the first goes.
func TestApplyMUP_T2ST_SameRDSessionsSharingAnEntry(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	first := mupT2ST("65100:2", "192.0.2.100", 0xA8000000, 5, 0, 0, "fd00:3:3:c::")
	second := mupT2ST("65100:2", "192.0.2.100", 0xAF000000, 5, 0, 0, "fd00:3:3:d::")
	d.Apply(first)
	d.Apply(second)
	d.Apply(mupT2ST("65100:10", "192.0.2.100", 0xA8000000, 5, 0, 0, "fd00:3:3:c::"))
	if n := d.mupGateRefs[mupGateKey{vrf: 0, prefix: "192.0.2.100/32"}]; n != 1 {
		t.Errorf("gate references = %d, want 1", n)
	}
	d.noFailure(t)
	first.IsWithdraw = true
	d.Apply(first)
	if got := dp.uplinkOwner("192.0.2.100", 0xA8000000, 5); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner %q, want the second session of 65100:2", got)
	}
	if e := dp.mupUplink[mupUplinkKey{0, "192.0.2.100", 0xA8000000, 5}]; e == nil || netip.AddrFrom16(e.DstAddr) != netip.MustParseAddr("fd00:3:3:d::") {
		t.Fatalf("uplink entry %+v, want the second session's SID", e)
	}
	d.noFailure(t)
}

// Two spellings of one UE prefix under one RD are two sessions with one
// entry. While the first one's removal fails, the second waits; it is
// written once the removal is done, and the removal does not take it.
func TestApplyMUP_T1ST_SecondSpellingWaitsForFailedRemoval(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, canonicalHeadendFake{fh})
	first := mupT1ST("65100:1", "10.1.0.129/25", "203.0.113.5", 0x100, 9, "fd00:2:2:b::")
	d.Apply(first)
	fh.deleteErr = errors.New("transient")
	first.IsWithdraw = true
	d.Apply(first)
	d.Apply(mupT1ST("65100:1", "10.1.0.128/25", "203.0.113.5", 0x200, 9, "fd00:2:2:b::"))
	fh.deleteErr = nil
	if err := d.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	e, ok := fh.v4created["10.1.0.128/25"]
	if !ok {
		t.Fatal("downlink of the second spelling missing after the first one's removal")
	}
	if teid := uint32(e.DstAddr[12])<<24 | uint32(e.DstAddr[13])<<16 | uint32(e.DstAddr[14])<<8 | uint32(e.DstAddr[15]); teid != 0x200 {
		t.Fatalf("downlink TEID %#x, want the second session's 0x200", teid)
	}
}

// A binding change that removes the session holding an entry and moves two
// others into it gives it to the lower RD.
func TestApplyMUP_T2ST_BindingChangeFreesEntryBeforeMoves(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	bindMUPImports(t, vm, "vrf-a", "", "", "100:5")
	bindMUPImports(t, vm, "vrf-b", "", "", "100:2")
	bindMUPImports(t, vm, "vrf-c", "", "", "100:10")
	d := newDupRDApplierWith(t, dp, vm)
	for _, rd := range []string{"65100:2", "65100:5", "65100:10"} {
		d.Apply(withRTs(dupT2ST(rd, false), "100:"+rd[len("65100:"):]))
	}
	bindMUPImports(t, vm, "vrf-a", "", "", "100:2", "100:10")
	d.ReconcileMUPUplinkInstances()
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner in vrf-a %q, want 65100:2", got)
	}
	d.noFailure(t)
}

// The binding change hook for a GTP4 source prefix reconciles one RD's
// downlinks; it does not let them take a free entry ahead of a lower RD.
func TestApplyMUP_T1ST_GTP4SourceHookKeepsRDOrder(t *testing.T) {
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	bindMUPImports(t, vm, "vrf-b", "", "", "100:50", "100:2", "100:10")
	d := newDupRDApplierWith(t, fh, vm)
	for _, rd := range []string{"65100:50", "65100:2", "65100:10"} {
		d.Apply(withRTs(dupT1ST(rd, 0x100, false), "100:"+rd[len("65100:"):]))
	}
	bindMUPImports(t, vm, "vrf-a", "65100:10", "fd00:aa::/64", "100:2", "100:10")
	// The order the binding RPC calls them in.
	d.ReconcileMUPGTP4SrcForRD("65100:10")
	d.ReconcileMUPUplinkInstances()
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	if got := fh.v4owners[fakeHeadendKey(vrfA, "10.1.0.1/32")]; got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("downlink owner in vrf-a %q, want 65100:2", got)
	}
	d.noFailure(t)
}

// canonicalGRFake is mupOwnedUplinkFake with headend entries keyed on the
// masked prefix, as the headend map does.
type canonicalGRFake struct {
	*mupOwnedUplinkFake
}

func (f canonicalGRFake) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	return f.mupOwnedUplinkFake.CreateHeadendV4In(v, canonicalPrefix(p), e, owner)
}

func (f canonicalGRFake) DeleteHeadendV4In(v uint32, p string, owner bpf.OwnerTag) error {
	return f.mupOwnedUplinkFake.DeleteHeadendV4In(v, canonicalPrefix(p), owner)
}

// An earlier run's downlink whose sweep failed is written again by its RD's
// session under another spelling of the prefix: the retried removal must
// not delete it.
func TestApplyMUP_T1ST_RetainedEntryRewrittenUnderAnotherSpelling(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
	_ = dp.CreateHeadendV4In(0, "10.1.0.128/25", entry, bpf.OwnerBGPMUP(65000, "65100:1"))
	d := newDupRDApplier(t, canonicalGRFake{dp}, WithGracefulRestart())
	dp.deleteErr = errors.New("transient")
	_, _ = d.SweepRetained()
	d.Apply(mupT1ST("65100:1", "10.1.0.129/25", "203.0.113.5", 0x200, 9, "fd00:2:2:b::"))
	dp.deleteErr = nil
	if err := d.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := dp.v4created["10.1.0.128/25"]; !ok {
		t.Fatal("downlink removed by the retry of the earlier run's sweep")
	}
}

// rebindMUP binds each VRF to import the RTs named.
func rebindMUP(t *testing.T, vm *vrfbgp.Manager, vrfs map[string][]string) {
	t.Helper()
	for name, rts := range vrfs {
		bindMUPImports(t, vm, name, "", "", rts...)
	}
}

// A binding change that moves several sessions of one key between VRFs
// gives each entry to the first session in order that moves there, however
// the moves are chained, whatever order the sessions are evaluated in.
func TestApplyMUP_BindingChangeMovesInRDOrder(t *testing.T) {
	type want struct{ vrf, rd string }
	cases := []struct {
		name          string
		setup, after  map[string][]string
		rds           []string
		holds, absent []want
	}{{
		name:  "holder leaves for a free entry",
		setup: map[string][]string{"vrf-b": {"100:2"}, "vrf-a": {"100:5"}, "vrf-c": {"100:10"}},
		after: map[string][]string{"vrf-a": {"100:2", "100:10"}, "vrf-d": {"100:5"}},
		rds:   []string{"65100:2", "65100:5", "65100:10"},
		holds: []want{{"vrf-a", "65100:2"}, {"vrf-d", "65100:5"}},
	}, {
		name:  "holder blocked where it goes",
		setup: map[string][]string{"vrf-b": {"100:2"}, "vrf-a": {"100:5"}, "vrf-c": {"100:10"}, "vrf-d": {"100:50"}},
		after: map[string][]string{"vrf-a": {"100:2", "100:10"}, "vrf-d": {"100:5", "100:50"}},
		rds:   []string{"65100:2", "65100:5", "65100:10", "65100:50"},
		holds: []want{{"vrf-a", "65100:2"}, {"vrf-d", "65100:50"}},
		// 65100:10 gave up vrf-c for vrf-a, which the lower RD took.
		absent: []want{{"vrf-c", ""}},
	}, {
		name:  "two sessions swap",
		setup: map[string][]string{"vrf-a": {"100:2"}, "vrf-b": {"100:5"}},
		after: map[string][]string{"vrf-a": {"100:5"}, "vrf-b": {"100:2"}},
		rds:   []string{"65100:2", "65100:5"},
		holds: []want{{"vrf-b", "65100:2"}, {"vrf-a", "65100:5"}},
	}}
	rt := func(rd string) string { return "100:" + rd[len("65100:"):] }
	for _, tc := range cases {
		t.Run(tc.name+"/T2ST", func(t *testing.T) {
			dp := newMUPOwnedUplinkFake()
			vm := vrfbgp.NewManager()
			rebindMUP(t, vm, tc.setup)
			d := newDupRDApplierWith(t, dp, vm)
			for _, rd := range tc.rds {
				d.Apply(withRTs(dupT2ST(rd, false), rt(rd)))
			}
			rebindMUP(t, vm, tc.after)
			d.ReconcileMUPUplinkInstances()
			for _, w := range append(tc.holds, tc.absent...) {
				id, _ := vm.VRF().IDForName(w.vrf)
				var owner bpf.OwnerTag
				if w.rd != "" {
					owner = bpf.OwnerBGPMUP(65000, w.rd)
				}
				if got := dp.uplinkOwnerIn(id, "192.0.2.100", 0x100, 32); got != owner {
					t.Errorf("uplink owner in %s %q, want %q", w.vrf, got, owner)
				}
			}
			d.noFailure(t)
		})
		t.Run(tc.name+"/T1ST", func(t *testing.T) {
			fh := newFakeHeadend()
			vm := vrfbgp.NewManager()
			rebindMUP(t, vm, tc.setup)
			d := newDupRDApplierWith(t, fh, vm)
			for _, rd := range tc.rds {
				d.Apply(withRTs(dupT1ST(rd, 0x100, false), rt(rd)))
			}
			rebindMUP(t, vm, tc.after)
			d.ReconcileMUPUplinkInstances()
			for _, w := range append(tc.holds, tc.absent...) {
				id, _ := vm.VRF().IDForName(w.vrf)
				var owner bpf.OwnerTag
				if w.rd != "" {
					owner = bpf.OwnerBGPMUP(65000, w.rd)
				}
				if got := fh.v4owners[fakeHeadendKey(id, "10.1.0.1/32")]; got != owner {
					t.Errorf("downlink owner in %s %q, want %q", w.vrf, got, owner)
				}
			}
			d.noFailure(t)
		})
	}
}

// A re-advertisement that moves an installed T2ST to a VRF a lower RD's
// installed session also moves to (its move failed before) does not take
// the entry ahead of it.
func TestApplyMUP_T2ST_ReadvertisedMoveKeepsRDOrder(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-b": {"100:2"}, "vrf-c": {"100:10"}})
	d := newDupRDApplierWith(t, dp, vm)
	d.Apply(withRTs(dupT2ST("65100:2", false), "100:2"))
	d.Apply(withRTs(dupT2ST("65100:10", false), "100:10"))
	bindMUPImports(t, vm, "vrf-a", "", "", "100:2", "100:99")
	dp.createErr = errors.New("transient")
	d.ReconcileMUPUplinkInstances() // 65100:2's move fails
	dp.createErr = nil
	d.Apply(withRTs(dupT2ST("65100:10", false), "100:99"))
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner in vrf-a %q, want 65100:2", got)
	}
}

// Sessions of one RD that wait for one entry take it in TEID order, not in
// the order a map gives.
func TestApplyMUP_T2ST_SameRDWaitersInTEIDOrder(t *testing.T) {
	for i := 0; i < 20; i++ {
		dp := newMUPOwnedUplinkFake()
		d := newDupRDApplier(t, dp)
		holder := mupT2ST("65100:1", "192.0.2.100", 0xA8000000, 5, 0, 0, "fd00:3:3:c::")
		d.Apply(holder)
		d.Apply(mupT2ST("65100:2", "192.0.2.100", 0xAF000000, 5, 0, 0, "fd00:3:3:d::"))
		d.Apply(mupT2ST("65100:2", "192.0.2.100", 0xA9000000, 5, 0, 0, "fd00:3:3:e::"))
		d.Apply(mupT2ST("65100:2", "192.0.2.100", 0xAA000000, 5, 0, 0, "fd00:3:3:f::"))
		holder.IsWithdraw = true
		d.Apply(holder)
		e := dp.mupUplink[mupUplinkKey{0, "192.0.2.100", 0xA8000000, 5}]
		if e == nil || netip.AddrFrom16(e.DstAddr) != netip.MustParseAddr("fd00:3:3:e::") {
			t.Fatalf("run %d: uplink entry %+v, want the SID of TEID 0xA9000000", i, e)
		}
	}
}

// A write that fails when the cleanup retry frees an entry for a waiting
// session asks for the tracked retry.
func TestRetryMUPOwnedCleanup_AsksRetryWhenSuccessorWriteFails(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	d.Apply(dupT2ST("65100:1", false))
	d.Apply(dupT2ST("65100:2", false))
	uk := mupUplinkKey{0, "192.0.2.100", 0x100, 32}
	dp.failUplinkDel[uk] = errors.New("transient")
	d.Apply(dupT2ST("65100:1", true))
	delete(dp.failUplinkDel, uk)
	dp.createErr = errors.New("transient")
	before := d.retries.Load()
	d.RetryMUPOwnedCleanup()
	if d.retries.Load() == before {
		t.Fatal("no retry asked for after the waiting session's write failed")
	}
}

// A move retried by the tracked pass whose old gate cannot be released is a
// failure of that pass.
func TestReconcileTracked_ReportsGateReleaseFailedInRetriedMove(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-b": {"100:2"}})
	d := newDupRDApplierWith(t, dp, vm)
	d.Apply(withRTs(dupT2ST("65100:2", false), "100:2"))
	bindMUPImports(t, vm, "vrf-a", "", "", "100:2")
	dp.createErr = errors.New("transient")
	d.ReconcileMUPUplinkInstances() // the move fails
	dp.createErr = nil
	dp.deleteErr = errors.New("transient") // the old gate stays
	if err := d.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked reported no failure while the old gate could not be released")
	}
}

// The startup cleanup frees entries no session waits for: nothing is left
// for the first route to evaluate.
func TestStartupCleanup_QueuesNoGroupWithoutSessions(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:3:3:c::", false)
	for i := uint32(0); i < 10; i++ {
		_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0x100+i, 32, entry, bpf.OwnerBGPMUP(65000, "65100:1"))
	}
	d := newDupRDApplier(t, dp)
	if n := len(dp.uplinkV4Owners); n != 0 {
		t.Fatalf("%d uplinks left after the startup cleanup", n)
	}
	if n := len(d.mupSlots.t2stFreed); n != 0 {
		t.Fatalf("%d groups queued for the first route", n)
	}
}

// A withdrawn holder whose removal failed is removed before the others
// move: a lower RD moving to its entry takes it ahead of a waiting one.
func TestApplyMUP_T2ST_MoveAfterFailedWithdrawKeepsRDOrder(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:5", "100:10"}, "vrf-b": {"100:2"}})
	d := newDupRDApplierWith(t, dp, vm)
	d.Apply(withRTs(dupT2ST("65100:5", false), "100:5"))
	d.Apply(withRTs(dupT2ST("65100:2", false), "100:2"))
	d.Apply(withRTs(dupT2ST("65100:10", false), "100:10"))
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	uk := mupUplinkKey{vrfA, "192.0.2.100", 0x100, 32}
	dp.failUplinkDel[uk] = errors.New("transient")
	d.Apply(withRTs(dupT2ST("65100:5", true), "100:5"))
	delete(dp.failUplinkDel, uk)
	d.Apply(withRTs(dupT2ST("65100:2", false), "100:10")) // moves to vrf-a
	if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("uplink owner in vrf-a %q, want 65100:2", got)
	}
}

// A session that gives up its entry to break a cycle of moves waits like
// any other: a lower RD already waiting for the entry it moves to goes
// first.
func TestApplyMUP_SwapLoserWaitsInRDOrder(t *testing.T) {
	setup := map[string][]string{"vrf-a": {"100:2", "100:1"}, "vrf-b": {"100:10"}}
	after := map[string][]string{"vrf-a": {"100:10", "100:1"}, "vrf-b": {"100:2"}}
	rds := []string{"65100:2", "65100:10", "65100:1"}
	rt := func(rd string) string { return "100:" + rd[len("65100:"):] }
	t.Run("T2ST", func(t *testing.T) {
		dp := newMUPOwnedUplinkFake()
		vm := vrfbgp.NewManager()
		rebindMUP(t, vm, setup)
		d := newDupRDApplierWith(t, dp, vm)
		for _, rd := range rds {
			d.Apply(withRTs(dupT2ST(rd, false), rt(rd)))
		}
		rebindMUP(t, vm, after)
		d.ReconcileMUPUplinkInstances()
		vrfA, _ := vm.VRF().IDForName("vrf-a")
		vrfB, _ := vm.VRF().IDForName("vrf-b")
		if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:1") {
			t.Errorf("uplink owner in vrf-a %q, want 65100:1", got)
		}
		if got := dp.uplinkOwnerIn(vrfB, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
			t.Errorf("uplink owner in vrf-b %q, want 65100:2", got)
		}
		d.noFailure(t)
	})
	t.Run("T1ST", func(t *testing.T) {
		fh := newFakeHeadend()
		vm := vrfbgp.NewManager()
		rebindMUP(t, vm, setup)
		d := newDupRDApplierWith(t, fh, vm)
		for _, rd := range rds {
			d.Apply(withRTs(dupT1ST(rd, 0x100, false), rt(rd)))
		}
		rebindMUP(t, vm, after)
		d.ReconcileMUPUplinkInstances()
		vrfA, _ := vm.VRF().IDForName("vrf-a")
		vrfB, _ := vm.VRF().IDForName("vrf-b")
		if got := fh.v4owners[fakeHeadendKey(vrfA, "10.1.0.1/32")]; got != bpf.OwnerBGPMUP(65000, "65100:1") {
			t.Errorf("downlink owner in vrf-a %q, want 65100:1", got)
		}
		if got := fh.v4owners[fakeHeadendKey(vrfB, "10.1.0.1/32")]; got != bpf.OwnerBGPMUP(65000, "65100:2") {
			t.Errorf("downlink owner in vrf-b %q, want 65100:2", got)
		}
		d.noFailure(t)
	})
}

// A holder that lets its entry go when it is evaluated (its SID no longer
// resolves) does so before the others move: a session moving to the entry
// takes it ahead of a lower RD waiting for it.
func TestApplyMUP_T2ST_HolderLosingSIDGoesBeforeMoves(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:5", "100:1", "100:99"}, "vrf-b": {"100:10"}})
	d := newDupRDApplierWith(t, dp, vm)
	for _, rd := range []string{"65100:5", "65100:1", "65100:10"} {
		d.Apply(withRTs(dupT2ST(rd, false), "100:"+rd[len("65100:"):]))
	}
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	uk := mupUplinkKey{vrfA, "192.0.2.100", 0x100, 32}
	dp.failUplinkDel[uk] = errors.New("transient")
	noSID := withRTs(dupT2ST("65100:5", false), "100:5")
	noSID.MUP.SRv6SID = "::" // unusable: no direct SID resolves
	d.Apply(noSID)
	delete(dp.failUplinkDel, uk)
	d.Apply(withRTs(dupT2ST("65100:10", false), "100:99")) // moves to vrf-a
	if got := dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:10") {
		t.Fatalf("uplink owner in vrf-a %q, want 65100:10", got)
	}
}

// A session moving to an entry whose holder's removal keeps failing is
// still evaluated: when its SID no longer resolves its entry goes, and a
// waiting session takes it.
func TestApplyMUP_T2ST_BlockedMoverLosingSIDLetsEntryGo(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:5", "100:99"}, "vrf-b": {"100:2", "100:1"}})
	d := newDupRDApplierWith(t, dp, vm)
	for _, rd := range []string{"65100:5", "65100:2", "65100:1"} {
		d.Apply(withRTs(dupT2ST(rd, false), "100:"+rd[len("65100:"):]))
	}
	vrfA, _ := vm.VRF().IDForName("vrf-a")
	vrfB, _ := vm.VRF().IDForName("vrf-b")
	dp.failUplinkDel[mupUplinkKey{vrfA, "192.0.2.100", 0x100, 32}] = errors.New("transient")
	d.Apply(withRTs(dupT2ST("65100:5", true), "100:5"))
	moved := withRTs(dupT2ST("65100:2", false), "100:99") // to vrf-a
	moved.MUP.SRv6SID = "::"                              // unusable: no direct SID resolves
	d.Apply(moved)
	if got := dp.uplinkOwnerIn(vrfB, "192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("uplink owner in vrf-b %q, want the waiting 65100:1", got)
	}
}

// Two ISDs that differ only in how their prefix is spelled resolve the same
// way however the map iterates: the one spelled first wins.
func TestResolveInterworkSID_SpellingTieIsFixed(t *testing.T) {
	const rd = "65100:1"
	st := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 8, ArgumentLen: 72}
	for i := 0; i < 30; i++ {
		fh := newFakeHeadend()
		a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
			WithBuiltinEndpointBehaviors([]uint16{testEndDT4}))
		a.Apply(mupISD(rd, "172.16.0.0/24", "fd00:a:0:100::", st))
		refused := mupISD(rd, "172.16.0.1/24", "fd00:a:0:100::", st)
		refused.EndpointBehavior = testUnknownBehav
		refused.MUP.EndpointBehavior = testUnknownBehav
		a.Apply(refused)
		a.Apply(mupT1ST(rd, "10.1.0.1/32", "172.16.0.1", 0x100, 9, ""))
		if _, ok := fh.v4created["10.1.0.1/32"]; !ok {
			t.Fatalf("run %d: the downlink resolved through the ISD spelled 172.16.0.1/24", i)
		}
	}
}

// A waiting uplink session with no entry gives up a gate it kept from a
// failed release, also while the source locator is missing.
func TestApplyMUP_T2ST_WaitingSessionReleasesGateWithoutLocator(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-x": {"100:1", "100:9"}, "vrf-y": {"100:2"}})
	lm := testLocatorManager(t)
	core, _ := observer.New(zapcore.DebugLevel)
	a := NewApplier(dp, lm, vm, &fakeFib{}, "LOC1", 65000, zap.New(core))
	a.SetTrackedRetry(func() {})
	a.Apply(withRTs(dupT2ST("65100:1", false), "100:1"))
	a.Apply(withRTs(dupT2ST("65100:2", false), "100:2"))
	if err := lm.Delete("LOC1", true); err != nil {
		t.Fatalf("delete locator: %v", err)
	}
	rebindMUP(t, vm, map[string][]string{"vrf-x": {"100:9"}, "vrf-y": {"100:2", "100:1"}})
	dp.deleteErr = errors.New("transient") // the gate in vrf-x stays
	a.ReconcileMUPUplinkInstances()        // 65100:1 waits for vrf-y
	dp.deleteErr = nil
	a.Apply(withRTs(dupT2ST("65100:1", false), "100:9")) // back to vrf-x
	_ = a.ReconcileTracked()
	vrfX, _ := vm.VRF().IDForName("vrf-x")
	if n := a.mupGateRefs[mupGateKey{vrf: vrfX, prefix: "192.0.2.100/32"}]; n != 0 {
		t.Fatalf("gate references in vrf-x = %d with no uplink there", n)
	}
}

// A waiting session whose SID stops resolving and resolves again logs its
// new wait for the entry.
func TestApplyMUP_StandbyLoggedAgainAfterDeferral(t *testing.T) {
	const msg = "not installed while another session holds the same data-plane entry"
	unusable := func(ev bgp.RouteEvent) bgp.RouteEvent {
		ev.MUP.SRv6SID = "::" // no SID resolves
		return ev
	}
	for _, tc := range []struct {
		name string
		ev   func(rd string) bgp.RouteEvent
	}{
		{"T1ST", func(rd string) bgp.RouteEvent { return dupT1ST(rd, 0x100, false) }},
		{"T2ST", func(rd string) bgp.RouteEvent { return dupT2ST(rd, false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDupRDApplier(t, newMUPOwnedUplinkFake())
			d.Apply(tc.ev("65100:1"))
			d.Apply(tc.ev("65100:2"))
			d.Apply(unusable(tc.ev("65100:2")))
			d.Apply(tc.ev("65100:2"))
			if n := d.logs.FilterMessageSnippet(msg).Len(); n != 2 {
				t.Fatalf("standby logged %d times, want 2", n)
			}
		})
	}
	t.Run("T1ST refused layout", func(t *testing.T) {
		d := newDupRDApplier(t, newMUPOwnedUplinkFake())
		d.Apply(dupT1ST("65100:1", 0x100, false))
		d.Apply(dupT1ST("65100:2", 0x100, false))
		refused := dupT1ST("65100:2", 0x100, false)
		refused.MUP.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 8}
		d.Apply(refused)
		d.Apply(dupT1ST("65100:2", 0x100, false))
		if n := d.logs.FilterMessageSnippet(msg).Len(); n != 2 {
			t.Fatalf("standby logged %d times, want 2", n)
		}
	})
}

// A withdrawn T2ST whose F-TEID entry another owner holds by then (after a
// purge, say) has no entry to remove: the session goes with its gate, and
// it is not retried or reported for ever.
func TestApplyMUP_T2ST_WithdrawOfEntryAnotherOwnerHolds(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	d.Apply(dupT2ST("65000:7", false))
	if dp.uplinkOwner("192.0.2.100", 0x100, 32) == "" {
		t.Fatal("uplink not installed")
	}
	other := bpf.OwnerPluginBundle("other")
	dp.uplinkV4Owners[mupV4MapKey(0, "192.0.2.100", 0x100, 32)] = other
	d.Apply(dupT2ST("65000:7", true))
	d.noFailure(t)
	if len(d.mupT2ST) != 0 {
		t.Errorf("withdrawn session kept: %d", len(d.mupT2ST))
	}
	if dp.v4created["192.0.2.100/32"] != nil {
		t.Error("gate left after the only session went")
	}
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != other {
		t.Errorf("owner = %q, want %q", got, other)
	}
}
