package apply

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

type recoveryMaps struct {
	*fakeHeadend
	owners4                                   map[bpf.MupUplinkV4Key]bpf.OwnerTag
	owners6                                   map[bpf.MupUplinkV6Key]bpf.OwnerTag
	failDelete, failGateDelete, failInventory bool
	// deletes counts the uplink removals tried.
	deletes int
}

func (m *recoveryMaps) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	if m.failInventory {
		return nil, errors.New("inventory failed")
	}
	return m.owners4, nil
}
func (m *recoveryMaps) ListMupUplinkV6Owners() (map[bpf.MupUplinkV6Key]bpf.OwnerTag, error) {
	return m.owners6, nil
}
func (m *recoveryMaps) ListHeadendV4() (map[string]*bpf.HeadendEntry, error) { return m.v4created, nil }
func (m *recoveryMaps) ListHeadendV6() (map[string]*bpf.HeadendEntry, error) { return m.v6created, nil }
func recoveryKey4(instance uint32, ep string, teid uint32, bits uint8) bpf.MupUplinkV4Key {
	k := bpf.MupUplinkV4Key{Prefixlen: 64 + uint32(bits), Endpoint: netip.MustParseAddr(ep).As4()}
	binary.BigEndian.PutUint32(k.Instance[:], instance)
	binary.BigEndian.PutUint32(k.Teid[:], teid)
	return k
}
func recoveryKey6(instance uint32, ep string, teid uint32, bits uint8) bpf.MupUplinkV6Key {
	k := bpf.MupUplinkV6Key{Prefixlen: 160 + uint32(bits), Endpoint: netip.MustParseAddr(ep).As16()}
	binary.BigEndian.PutUint32(k.Instance[:], instance)
	binary.BigEndian.PutUint32(k.Teid[:], teid)
	return k
}
func (m *recoveryMaps) DeleteMupUplinkV4Owned(instance uint32, ep string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	m.deletes++
	if m.failDelete {
		return errors.New("delete failed")
	}
	k := recoveryKey4(instance, ep, teid, bits)
	if o, ok := m.owners4[k]; ok && o != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	delete(m.owners4, k)
	return nil
}
func (m *recoveryMaps) DeleteMupUplinkV6Owned(instance uint32, ep string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	m.deletes++
	if m.failDelete {
		return errors.New("delete failed")
	}
	k := recoveryKey6(instance, ep, teid, bits)
	if o, ok := m.owners6[k]; ok && o != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	delete(m.owners6, k)
	return nil
}
func (m *recoveryMaps) DeleteHeadendV4(prefix string, owner bpf.OwnerTag) error {
	if m.failGateDelete {
		return errors.New("gate delete failed")
	}
	return m.fakeHeadend.DeleteHeadendV4(prefix, owner)
}
func (m *recoveryMaps) DeleteHeadendV6(prefix string, owner bpf.OwnerTag) error {
	if m.failGateDelete {
		return errors.New("gate delete failed")
	}
	return m.fakeHeadend.DeleteHeadendV6(prefix, owner)
}
func (m *recoveryMaps) DeleteHeadendV4In(v uint32, prefix string, owner bpf.OwnerTag) error {
	return m.DeleteHeadendV4(fakeHeadendKey(v, prefix), owner)
}
func (m *recoveryMaps) DeleteHeadendV6In(v uint32, prefix string, owner bpf.OwnerTag) error {
	return m.DeleteHeadendV6(fakeHeadendKey(v, prefix), owner)
}

func TestMUPStartupDeleteFailurePreservesGateAndRetries(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	foreign := bpf.OwnerPluginBundle("foreign")
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{
		recoveryKey4(0, "192.0.2.1", 1, 32): owner, recoveryKey4(0, "192.0.2.1", 2, 32): owner,
		recoveryKey4(0, "192.0.2.9", 1, 32): foreign,
	}, owners6: map[bpf.MupUplinkV6Key]bpf.OwnerTag{recoveryKey6(0, "2001:db8::1", 1, 32): owner}, failDelete: true}
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithHeadendWriter(r))
	if len(a.mupRecovery.pending) != 3 || len(a.mupRecovery.gates) != 2 {
		t.Fatalf("recovery lost: %+v", a.mupRecovery)
	}
	if err := r.PruneUnreferencedMUPGates(); err != nil {
		t.Fatal(err)
	}
	if m.v4created["192.0.2.1/32"] == nil || m.v6created["2001:db8::1/128"] == nil {
		t.Fatal("startup pruned needed gate")
	}
	if err := a.createMUPUplinkOwned(0, "192.0.2.1", 1, 32, &bpf.HeadendEntry{}, owner); err == nil {
		t.Fatal("new session overwrote cleanup remnant")
	}
	m.failDelete = false
	m.failGateDelete = true
	a.RetryMUPOwnedCleanup()
	if len(a.mupRecovery.pending) != 0 || len(a.mupRecovery.gates) != 2 {
		t.Fatal("failed gate release was forgotten")
	}
	// Once the old uplink has gone, a replacement must not be deleted by a
	// subsequent retry whose only remaining work is releasing the gate.
	m.owners4[recoveryKey4(0, "192.0.2.1", 1, 32)] = owner
	m.failGateDelete = false
	a.RetryMUPOwnedCleanup()
	if len(a.mupRecovery.gates) != 0 || len(m.owners4) != 2 || m.owners4[recoveryKey4(0, "192.0.2.9", 1, 32)] != foreign {
		t.Fatal("retry deleted replacement/foreign owner")
	}
}

func TestMUPRecoveryGateWriteFailureStillPreventsPrune(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{recoveryKey4(0, "192.0.2.1", 1, 32): owner}, failDelete: true}
	m.v4created["192.0.2.1/32"] = &bpf.HeadendEntry{}
	m.v4owners["192.0.2.1/32"] = headend.MUPGateOwner
	m.createErr = errors.New("gate update failed")
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithHeadendWriter(r))
	if err := r.PruneUnreferencedMUPGates(); err != nil {
		t.Fatal(err)
	}
	if m.v4created["192.0.2.1/32"] == nil {
		t.Fatal("failed gate repair lost reservation")
	}
	m.createErr = nil
	m.failDelete = false
	a.RetryMUPOwnedCleanup()
	if len(a.mupRecovery.gates) != 0 || len(m.owners4) != 0 {
		t.Fatal("recovery did not converge")
	}
}

func TestMUPStartupInventoryFailureDefersNewWrites(t *testing.T) {
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), failInventory: true}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	if err := a.createMUPUplinkOwned(0, "192.0.2.1", 1, 32, &bpf.HeadendEntry{}, bpf.OwnerBGPMUP(65000, "65000:7")); err == nil {
		t.Fatal("unknown startup inventory allowed replacement")
	}
	m.failInventory = false
	a.RetryMUPOwnedCleanup()
	if a.mupRecovery.rescan {
		t.Fatal("inventory not retried")
	}
}

func TestMUPRekeyDeleteFailureRetainsRecoveryDependency(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{}}
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithHeadendWriter(r))
	st := &mupSessionState{mupSessionPath: mupSessionPath{endpoint: netip.MustParseAddr("192.0.2.1"), route: bgp.MUPRoute{RD: "65000:7", Endpoint: "192.0.2.1", TEID: 1, TEIDLen: 32}}, installedSID: "fd00:2::1", instance: 0}
	m.owners4[recoveryKey4(0, "192.0.2.1", 1, 32)] = owner
	dp := a.mupT2STDataPlane(netip.MustParseAddr(st.route.Endpoint), st.route.Endpoint)
	if err := a.acquireMUPGate(0, dp.gatePrefix, dp.gateMode, bpf.OwnerBGPMUPGate(65000), dp.createGate); err != nil {
		t.Fatal(err)
	}
	m.failDelete = true
	a.rekeyMUPT2ST(st, 9)
	if st.instance != 9 || len(a.mupRecovery.pending) != 1 {
		t.Fatal("rekey lost old instance cleanup")
	}
	if !a.releaseMUPGate(0, dp.gatePrefix, bpf.OwnerBGPMUPGate(65000), dp.deleteGate) {
		t.Fatal("current session release failed")
	}
	if err := r.PruneUnreferencedMUPGates(); err != nil {
		t.Fatal(err)
	}
	if m.v4created[dp.gatePrefix] == nil {
		t.Fatal("old instance lost gate after new session withdrew")
	}
	m.failDelete = false
	a.RetryMUPOwnedCleanup()
	if len(a.mupRecovery.pending) != 0 || m.v4created[dp.gatePrefix] != nil {
		t.Fatal("rekey remnant did not converge")
	}
}

// What the startup cleanup could not do (an unreadable inventory, a remnant
// it could not remove, the release of a gate no remnant needs any more) asks
// for the tracked pass, at startup and on each later try that still fails,
// and the tracked pass reports it as failing until it is done.
func TestMUPStartupCleanupLeftAsksForTrackedPass(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	for _, tc := range []struct {
		name string
		set  func(m *recoveryMaps, on bool)
	}{
		{"inventory", func(m *recoveryMaps, on bool) { m.failInventory = on }},
		{"remnant removal", func(m *recoveryMaps, on bool) { m.failDelete = on }},
		{"gate release", func(m *recoveryMaps, on bool) { m.failGateDelete = on }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{
				recoveryKey4(0, "192.0.2.1", 1, 32): owner,
			}}
			// The first removal fails in every case, so that the remnant's
			// gate is recorded and the gate case has one to release.
			m.failDelete = true
			tc.set(m, true)
			a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			requests := 0
			a.SetTrackedRetry(func() { requests++ })
			if requests == 0 {
				t.Error("the startup cleanup left work and did not ask for the tracked pass")
			}
			m.failDelete = false
			tc.set(m, true)
			requests = 0
			a.RetryMUPOwnedCleanup()
			if requests == 0 {
				t.Error("a later try that still fails did not ask for the tracked pass")
			}
			var twe *TrackedWriteError
			if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.MUP == 0 {
				t.Errorf("tracked pass with cleanup left = %v, want a MUP failure", err)
			}
			tc.set(m, false)
			if err := a.ReconcileTracked(); err != nil {
				t.Fatal(err)
			}
			if len(m.owners4) != 0 || m.v4created["192.0.2.1/32"] != nil {
				t.Errorf("cleanup did not converge: owners=%v gate=%v", m.owners4, m.v4created["192.0.2.1/32"])
			}
		})
	}
}

// A remnant whose entry another owner holds by the time the cleanup tries
// again is no remnant any more: it is not retried or reported for ever.
func TestMUPStartupCleanupDropsRemnantAnotherOwnerHolds(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	key := recoveryKey4(0, "192.0.2.1", 1, 32)
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{key: owner}, failDelete: true}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	m.failDelete = false
	m.owners4[key] = bpf.OwnerPluginBundle("other")
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v, want no failure for an entry another owner holds", err)
	}
	if len(a.mupRecovery.pending) != 0 || m.owners4[key] != bpf.OwnerPluginBundle("other") {
		t.Errorf("pending=%v owner=%v", a.mupRecovery.pending, m.owners4[key])
	}
}

// A remnant whose removal keeps failing is retried by the tracked pass, and
// not by each MUP route: a route costs no walk of the remnants, and the
// failure is logged once.
func TestMUPOwnedCleanupIsLeftToTheTrackedPass(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{
		recoveryKey4(0, "192.0.2.1", 1, 32): owner, recoveryKey4(0, "192.0.2.1", 2, 32): owner,
	}, failDelete: true}
	core, logs := observer.New(zapcore.DebugLevel)
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	start := m.deletes
	for i := range 10 {
		a.Apply(mupDSD("65000:1", "192.0.2.50", 0, uint32(i+1), "fd00:3:3:c::"))
	}
	if m.deletes != start {
		t.Errorf("MUP routes tried %d remnant removals, want none", m.deletes-start)
	}
	for range 3 {
		if err := a.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked succeeded although the removals fail")
		}
	}
	if got := m.deletes - start; got != 3*2 {
		t.Errorf("three tracked passes tried %d removals, want 6", got)
	}
	const msg = "MUP startup cleanup; retaining gate"
	if n := errorLogs(logs, msg); n != 2 {
		t.Errorf("%q logged %d times for two remnants, want 2", msg, n)
	}
	m.failDelete = false
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if len(m.owners4) != 0 {
		t.Errorf("remnants left: %v", m.owners4)
	}
}

// The restart sweep hands each uplink it fails to remove to the owned cleanup
// without trying the cleanup again for each one: the sweep tries each removal
// once, and the tracked pass the rest.
func TestMUPSweepHandsFailedUplinksToTheTrackedPass(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	const n = 8
	owners := map[bpf.MupUplinkV4Key]bpf.OwnerTag{}
	for i := range n {
		owners[recoveryKey4(0, "192.0.2.1", uint32(i+1), 32)] = owner
	}
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: owners}
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	requests := 0
	a.SetTrackedRetry(func() { requests++ })
	m.failDelete = true
	start := m.deletes
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although the removals fail")
	}
	if got := m.deletes - start; got != n {
		t.Errorf("the sweep tried %d removals of %d uplinks, want %d", got, n, n)
	}
	if requests == 0 {
		t.Error("the sweep left removals and did not ask for the tracked pass")
	}
	if len(a.mupRecovery.pending) != n {
		t.Fatalf("pending remnants = %d, want %d", len(a.mupRecovery.pending), n)
	}
	m.failDelete = false
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if len(m.owners4) != 0 {
		t.Errorf("uplinks left: %d", len(m.owners4))
	}
}

// A recovery gate whose restore fails is logged once while it fails the same
// way, and again when it fails after a restore went through.
func TestMUPRecoveryGateFailureIsLoggedOncePerCause(t *testing.T) {
	owner := bpf.OwnerBGPMUP(65000, "65000:7")
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{
		recoveryKey4(0, "192.0.2.1", 1, 32): owner,
	}, failDelete: true}
	m.createErr = errors.New("gate update failed")
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	core, logs := observer.New(zapcore.DebugLevel)
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core), WithHeadendWriter(r))
	const msg = "restore MUP recovery gate"
	for range 2 {
		_ = a.ReconcileTracked()
	}
	if n := errorLogs(logs, msg); n != 1 {
		t.Fatalf("%q logged %d times over a failure that repeats, want 1", msg, n)
	}
	m.createErr = nil
	_ = a.ReconcileTracked()
	m.createErr = errors.New("gate update failed")
	_ = a.ReconcileTracked()
	if n := errorLogs(logs, msg); n != 2 {
		t.Errorf("%q logged %d times for a failure after a restore went through, want 2", msg, n)
	}
}

func TestMUPRecoveryFailedGateAcquireIsLoggedOnce(t *testing.T) {
	m := &recoveryMaps{fakeHeadend: newFakeHeadend(), owners4: map[bpf.MupUplinkV4Key]bpf.OwnerTag{
		recoveryKey4(0, "192.0.2.1", 1, 32): bpf.OwnerBGPMUP(65000, "65000:7"),
	}, failDelete: true}
	m.createErr = errors.New("gate update failed")
	core, logs := observer.New(zapcore.ErrorLevel)
	a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	for range 2 {
		_ = a.ReconcileTracked()
	}
	if n := errorLogs(logs, "restore MUP recovery gate"); n != 1 {
		t.Errorf("restore failures logged %d times, want 1", n)
	}
	// The gate was never acquired. No release is owed.
	m.failDelete, m.failGateDelete = false, true
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("cleanup after the remnant went away: %v", err)
	}
}
