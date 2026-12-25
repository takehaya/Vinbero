package apply

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The uplink map keys an entry on the TEID masked to its prefix length, so
// that is what the restart inventory lists. A replayed T2ST whose TEID has
// bits past its prefix length adopts the entry, and the sweep leaves it.
func TestMUPGR_AdoptsUplinkWithBitsPastTEIDPrefix(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:3:3:c::", false)
	owner := bpf.OwnerBGPMUP(65000, "65100:1")
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0xA8000000, 5, entry, owner)
	d := newDupRDApplier(t, dp, WithGracefulRestart())
	d.Apply(mupT2ST("65100:1", "192.0.2.100", 0xAF000000, 5, 0, 0, "fd00:3:3:c::"))
	if _, err := d.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got := dp.uplinkOwner("192.0.2.100", 0xA8000000, 5); got != owner {
		t.Fatalf("uplink owner %q after the sweep, want the replayed session's %q", got, owner)
	}
}

// The startup cleanup lists the entries it still has to remove by their map
// key, with the TEID masked. A session whose TEID has bits past its prefix
// length must not be written over such an entry, which the cleanup would
// then remove from under it.
func TestMUPStartupCleanup_PendingUplinkWithBitsPastTEIDPrefix(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:3:3:c::", false)
	owner := bpf.OwnerBGPMUP(65000, "65100:1")
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0xA8000000, 5, entry, owner)
	dp.failUplinkDel[mupUplinkKey{0, "192.0.2.100", 0xA8000000, 5}] = errors.New("transient")
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(mupT2ST("65100:1", "192.0.2.100", 0xAF000000, 5, 0, 0, "fd00:3:3:c::"))
	delete(dp.failUplinkDel, mupUplinkKey{0, "192.0.2.100", 0xA8000000, 5})
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if got := dp.uplinkOwner("192.0.2.100", 0xA8000000, 5); got != owner {
		t.Fatalf("uplink owner %q after the cleanup, want the session's %q", got, owner)
	}
}
