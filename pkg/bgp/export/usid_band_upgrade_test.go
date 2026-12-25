package export

import (
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// usidLocatorWithRange registers the F3216 uSID locator U1 (fc00:0:b002::/48)
// with the automatic range lo-hi.
func usidLocatorWithRange(t *testing.T, lo, hi uint32) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name: "U1", Prefix: netip.MustParsePrefix("fc00:0:b002::/48"), BlockLen: 32, NodeLen: 16, FunctionLen: 16,
		Behavior: locator.BehaviorUSID, FunctionAutoStart: lo, FunctionAutoEnd: hi,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	return mgr
}

// The first start after the upgrade that moves a uSID locator without a
// configured range from 16-65534 to the LIB band: the service SIDs the
// records name keep their functions from the earlier band, so their routes
// are not withdrawn and advertised again, and only a new VRF takes its SIDs
// from the LIB band. That holds whether the start reserves the recorded
// targets first (as vinberod does) or not.
func TestUpgradeToTheLIBBandKeepsRecordedServiceSIDs(t *testing.T) {
	for _, reserve := range []bool{true, false} {
		t.Run(map[bool]string{true: "reserved targets", false: "records only"}[reserve], func(t *testing.T) {
			store := &memSIDStore{}
			before1, before2 := locator.ClassicFunctionAutoStart, locator.ClassicFunctionAutoEnd
			sidOps1 := &fakeSidOps{}
			exp1 := New(&fakeAdvertiser{}, sidOps1, usidLocatorWithRange(t, before1, before2), vrfbgp.NewManager(),
				&multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf-b": {ifindex: 10, table: 100}}},
				"2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
			exp1.SetServiceSIDRecords(NewServiceSIDRecords(store, zap.NewNop()))
			if _, err := exp1.EnableVRF(makeL3Binding("vrf-b", "65000:2", "U1")); err != nil {
				t.Fatalf("run1 EnableVRF: %v", err)
			}
			dt4, _ := sidForAction(sidOps1.created, endpointActionDT4)
			dt6, _ := sidForAction(sidOps1.created, endpointActionDT6)
			if dt4 != "fc00:0:b002:10::/128" || dt6 != "fc00:0:b002:11::/128" {
				t.Fatalf("run1 SIDs %s %s, want functions 0x10 and 0x11", dt4, dt6)
			}
			exp1.Close()

			lo, hi := locator.DefaultFunctionAutoRange(locator.BehaviorUSID, 16)
			locs2 := usidLocatorWithRange(t, lo, hi)
			sidOps2 := &fakeSidOps{}
			recs2 := NewServiceSIDRecords(store, zap.NewNop())
			if reserve {
				recs2.ReserveTargets(locs2, []ServiceSIDTarget{
					{VRF: "vrf-b", Action: endpointActionDT4, LocatorName: "U1"},
					{VRF: "vrf-b", Action: endpointActionDT6, LocatorName: "U1"},
				})
			}
			exp2 := New(&fakeAdvertiser{}, sidOps2, locs2, vrfbgp.NewManager(),
				&multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf-a": {ifindex: 11, table: 101}, "vrf-b": {ifindex: 12, table: 102}}},
				"2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
			exp2.SetServiceSIDRecords(recs2)
			if _, err := exp2.EnableVRF(makeL3Binding("vrf-a", "65000:1", "U1")); err != nil {
				t.Fatalf("run2 EnableVRF(vrf-a): %v", err)
			}
			if _, err := exp2.EnableVRF(makeL3Binding("vrf-b", "65000:2", "U1")); err != nil {
				t.Fatalf("run2 EnableVRF(vrf-b): %v", err)
			}
			got := make([]string, 0, len(sidOps2.created))
			for _, c := range sidOps2.created {
				got = append(got, c.prefix)
			}
			slices.Sort(got)
			want := []string{"fc00:0:b002:10::/128", "fc00:0:b002:11::/128", "fc00:0:b002:e000::/128", "fc00:0:b002:e001::/128"}
			if !slices.Equal(got, want) {
				t.Fatalf("run2 SIDs %v, want the recorded 0x10, 0x11 for vrf-b and 0xe000, 0xe001 for vrf-a", got)
			}
			if !slices.Contains([]string{sidOps2.created[2].prefix, sidOps2.created[3].prefix}, dt4) {
				t.Errorf("vrf-b did not get its recorded SIDs back: %v", sidOps2.created)
			}
		})
	}
}

// A graceful restart after the same upgrade takes back the SIDs the earlier
// run left installed below the LIB band, and mints nothing for their VRF.
func TestUpgradeToTheLIBBandRetainsInstalledServiceSIDs(t *testing.T) {
	lo, hi := locator.DefaultFunctionAutoRange(locator.BehaviorUSID, 16)
	locs := usidLocatorWithRange(t, lo, hi)
	base := &fakeSidOps{}
	adv := &fakeAdvertiser{}
	e := New(adv, base, locs, vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	inv := &inventorySidOps{fakeSidOps: base, entries: map[string]*bpf.SidFunctionEntry{},
		owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	inv.add("fc00:0:b002:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin)
	inv.add("fc00:0:b002:11::/128", endpointActionDT6, 10, bpf.OwnerBuiltin)
	e.sidOps = inv
	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fc00:0:b002:10::"), VRF: "vrf1", Action: endpointActionDT4},
		{SID: netip.MustParseAddr("fc00:0:b002:11::"), VRF: "vrf1", Action: endpointActionDT6},
	}}
	r := RetainSIDs(inv, locs, NewServiceSIDRecords(store, zap.NewNop()), mapResolver{"vrf1": 10}, zap.NewNop())
	if len(r.kept) != 2 {
		t.Fatalf("RetainSIDs kept %d SIDs, want 2", len(r.kept))
	}
	e.SetRetainedSIDs(r)
	b := testBinding()
	b.DefaultLocator = "U1"
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 0 {
		t.Errorf("EnableVRF minted %v, want the earlier SIDs taken back", inv.created)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	if len(adv.advertised) != 1 || adv.advertised[0].SRv6SID != "fc00:0:b002:10::" {
		t.Errorf("advertised %v, want the earlier run's fc00:0:b002:10::", adv.advertised)
	}
	if sid, _, err := locs.AllocateSID("U1", nil); err != nil || sid != netip.MustParseAddr("fc00:0:b002:e000::") {
		t.Errorf("a new SID: %v %v, want fc00:0:b002:e000:: from the LIB band", sid, err)
	}
}
