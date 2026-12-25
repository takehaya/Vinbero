package apply

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// mupGRListFake is mupGRFake whose owner listings fail while failList is set.
type mupGRListFake struct {
	*mupGRFake
	failList, failUplinkDelete bool
}

func (f *mupGRListFake) DeleteMupUplinkV4Owned(instance uint32, ep string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	if f.failUplinkDelete {
		return errors.New("uplink delete failed")
	}
	return f.mupGRFake.DeleteMupUplinkV4Owned(instance, ep, teid, bits, owner)
}

var errListOwners = errors.New("transient listing error")

func (f *mupGRListFake) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	if f.failList {
		return nil, errListOwners
	}
	return f.mupGRFake.ListHeadendV4OwnerIDs()
}

func (f *mupGRListFake) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	if f.failList {
		return nil, errListOwners
	}
	return f.mupGRFake.ListMupUplinkV4Owners()
}

// Under graceful restart, a MUP map whose owner listing fails at startup is
// listed again by the tracked pass, which the failure asks for. What it then
// shows of the earlier run is swept: by the sweep when the listing works by
// then, or at once by the tracked pass after the sweep. Entries this run
// wrote in the meantime stay.
func TestMUPGR_FailedInventoryIsListedAgain(t *testing.T) {
	const asn = 65000
	for _, tc := range []struct {
		name       string
		healBefore bool // the listing works again before the sweep
	}{
		{"listed again before the sweep", true},
		{"listed again after the sweep", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := &mupGRListFake{mupGRFake: newMUPGRFake()}
			entry, _ := buildHeadendEntryFrom([16]byte{0xfd}, "fd00:2:2:a::", false)
			gate := &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)}
			owner := bpf.OwnerBGPMUP(asn, "65000:100")
			// The earlier run left a downlink and an uplink with its gate,
			// none of which is advertised again.
			_ = dp.CreateHeadendV4In(0, "10.0.0.2/32", entry, owner)
			_ = dp.CreateHeadendV4In(0, "192.0.2.20/32", gate, bpf.OwnerBGPMUPGate(asn))
			_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.20", 0x20, 32, entry, owner)
			dp.failList = true

			a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
			var retries atomic.Int32
			a.SetTrackedRetry(func() { retries.Add(1) })
			if retries.Load() == 0 {
				t.Error("the failed listing asked for no retry")
			}
			// This run's sessions, written while the listing fails.
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32",
				Endpoint: "203.0.113.5", TEID: 0x10, TEIDLen: 32, QFI: 9, SRv6SID: "fd00:2:2:b::",
			}})
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
				Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10",
				TEID: 0x10, TEIDLen: 32, SRv6SID: "fd00:2:2:a::",
			}})
			if err := a.ReconcileTracked(); err == nil {
				t.Error("ReconcileTracked reported nothing while the listing fails")
			}

			if tc.healBefore {
				dp.failList = false
				if err := a.ReconcileTracked(); err != nil {
					t.Fatalf("ReconcileTracked: %v", err)
				}
				if res, err := a.SweepRetained(); err != nil || res.MUPDownlinks != 1 || res.MUPUplinks != 1 {
					t.Fatalf("SweepRetained = (%+v, %v), want one downlink and one uplink removed", res, err)
				}
			} else {
				if res, err := a.SweepRetained(); err == nil || res.Failed == 0 {
					t.Fatalf("SweepRetained = (%+v, %v), want the failed listings reported", res, err)
				}
				if dp.v4created["10.0.0.2/32"] == nil {
					t.Fatal("an entry no listing showed was removed")
				}
				dp.failList = false
				if err := a.ReconcileTracked(); err != nil {
					t.Fatalf("ReconcileTracked: %v", err)
				}
			}

			if dp.v4created["10.0.0.2/32"] != nil || dp.mupUplink[mupUplinkKey{0, "192.0.2.20", 0x20, 32}] != nil || dp.v4created["192.0.2.20/32"] != nil {
				t.Errorf("the earlier run's downlink, uplink or gate stayed: %v %v %v",
					dp.v4created["10.0.0.2/32"] != nil, dp.mupUplink[mupUplinkKey{0, "192.0.2.20", 0x20, 32}] != nil, dp.v4created["192.0.2.20/32"] != nil)
			}
			if dp.v4created["10.0.0.1/32"] == nil || dp.mupUplink[mupUplinkKey{0, "192.0.2.10", 0x10, 32}] == nil || dp.v4created["192.0.2.10/32"] == nil {
				t.Error("an entry this run wrote was removed")
			}
			if a.mupRetained != nil {
				t.Errorf("retained MUP state left: %+v", a.mupRetained)
			}
		})
	}
}

// An earlier-run uplink whose removal fails when the tracked pass lists its
// map again waits in the owned cleanup and counts as one failure, not as
// one for the sweep and one for the cleanup.
func TestMUPGR_FailedRelistedRemovalCountsOnce(t *testing.T) {
	const asn = 65000
	dp := &mupGRListFake{mupGRFake: newMUPGRFake()}
	entry, _ := buildHeadendEntryFrom([16]byte{0xfd}, "fd00:2:2:a::", false)
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.20", 0x20, 32, entry, bpf.OwnerBGPMUP(asn, "65000:100"))
	dp.failList = true
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained reported nothing while the listing fails")
	}
	dp.failList = false
	dp.failUplinkDelete = true
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.MUP != 1 {
		t.Fatalf("ReconcileTracked = %v, want one MUP failure", fmt.Sprint(err))
	}
	dp.failUplinkDelete = false
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if dp.mupUplink[mupUplinkKey{0, "192.0.2.20", 0x20, 32}] != nil {
		t.Error("the earlier run's uplink stayed")
	}
}
