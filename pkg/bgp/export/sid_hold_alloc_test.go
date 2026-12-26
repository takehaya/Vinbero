package export

import (
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

var (
	refA = sidhold.VRFRef{Name: "blue", ID: 3, Saved: true}
	refB = sidhold.VRFRef{Name: "red", ID: 4, Saved: true}
	// first is the SID an automatic allocation from a fresh LOC1 hands out.
	first = netip.MustParseAddr("fd00:1:1:10::")
)

// holdOpsForExport loads the maps with identity rows and a hold time.
func holdOpsForExport(t *testing.T) *bpf.MapOperations {
	t.Helper()
	return holdOpsWithLogger(t, zap.NewNop())
}

func holdOpsWithLogger(t *testing.T, logger *zap.Logger) *bpf.MapOperations {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	if err := ops.OpenSidIdentities("", logger); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })
	ops.SetSidHoldTime(time.Minute)
	return ops
}

func loc1(t *testing.T) *locator.Manager {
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

// holdFor leaves sid held for id, as a removal does; its function was
// given back, so the allocator may hand it out again.
func holdFor(t *testing.T, ops *bpf.MapOperations, sid netip.Addr, action uint8, id sidhold.Identity) {
	t.Helper()
	p := sid.String() + "/128"
	if err := ops.CreateSidFunctionAs(p, &bpf.SidFunctionEntry{Action: action}, bpf.NewSidAuxL3Vrf(10), bpf.OwnerBuiltin, id); err != nil {
		t.Fatal(err)
	}
	if err := ops.DeleteSidFunction(p, bpf.OwnerBuiltin); err != nil {
		t.Fatal(err)
	}
}

func newHoldExporter(ops *bpf.MapOperations, locs *locator.Manager) *Exporter {
	return New(&fakeAdvertiser{}, ops, locs, vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
}

// R16, BGP export: a VRF's service SID passes over an address held for
// another VRF and over one another identity has installed, and goes to the
// next function; without the check the install at the held address is
// refused.
func TestSidHold_ExporterSkipsHeldAndForeignAddresses(t *testing.T) {
	ops := holdOpsForExport(t)
	holdFor(t, ops, first, endpointActionDT4, sidhold.VRF(refA, endpointActionDT4))
	if err := ops.CreateSidFunctionAs("fd00:1:1:11::5/128", &bpf.SidFunctionEntry{Action: endpointActionDT4},
		bpf.NewSidAuxL3Vrf(10), bpf.OwnerRPC, sidhold.Operator("aa")); err != nil {
		t.Fatal(err)
	}
	e := newHoldExporter(ops, loc1(t))
	sid, err := e.installEndpointSID(refB, "LOC1", 10, endpointActionDT4)
	if err != nil || sid != netip.MustParseAddr("fd00:1:1:12::") {
		t.Fatalf("got %v %v, want fd00:1:1:12::", sid, err)
	}
}

// R16, EVPN: an L2 SID passes over an address held for another bridge
// domain.
func TestSidHold_EVPNSkipsAHeldAddress(t *testing.T) {
	ops := holdOpsForExport(t)
	holdFor(t, ops, first, endpointActionDT2U, sidhold.EVPN(refA, 100, endpointActionDT2U))
	e := NewEVPNExporter(&fakeEVPNAdv{}, ops, loc1(t), "2001:db8:ff::1", zap.NewNop())
	sid, err := e.installL2SID(refB, nil, "LOC1", 200, 10, endpointActionDT2U)
	if err != nil || sid == first {
		t.Fatalf("got %v %v, want an address other than the held %v", sid, err, first)
	}
}

// R16, graceful restart: after a start, neither graceful restart nor the
// installed-SID marking reserves a held address's function (R18 lists no
// held key), so the allocator offers it first. Another VRF passes over it;
// the VRF it is held for takes it back.
func TestSidHold_AfterARestartAHeldAddressGoesOnlyToItsVRF(t *testing.T) {
	ops := holdOpsForExport(t)
	e := newHoldExporter(ops, loc1(t))
	sid, err := e.installEndpointSID(refA, "LOC1", 10, endpointActionDT4)
	if err != nil || sid != first {
		t.Fatalf("first install: %v %v", sid, err)
	}
	if err := ops.DeleteSidFunction(sid.String()+"/128", bpf.OwnerBuiltin); err != nil {
		t.Fatal(err)
	}
	restart := func() *Exporter {
		if holds, _, err := ops.RecoverSidHolds(); err != nil || holds != 1 {
			t.Fatalf("recover: %d holds, %v", holds, err)
		}
		locs := loc1(t)
		RetainSIDs(ops, locs, nil, nil, zap.NewNop())
		MarkInstalledSIDs(ops, locs, zap.NewNop())
		return newHoldExporter(ops, locs)
	}
	got, err := restart().installEndpointSID(refB, "LOC1", 10, endpointActionDT4)
	if err != nil || got == first {
		t.Fatalf("another VRF after a restart: %v %v, want an address other than %v", got, err, first)
	}
	if err := ops.DeleteSidFunction(got.String()+"/128", bpf.OwnerBuiltin); err != nil {
		t.Fatal(err)
	}
	if err := ops.ReleaseSidHold(got.String() + "/128"); err != nil {
		t.Fatal(err)
	}
	got, err = restart().installEndpointSID(refA, "LOC1", 10, endpointActionDT4)
	if err != nil || got != first {
		t.Fatalf("its own VRF after a restart: %v %v, want %v back", got, err, first)
	}
}
