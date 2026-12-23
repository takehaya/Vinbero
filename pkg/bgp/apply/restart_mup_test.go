package apply

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type mupGRFake struct {
	*fakeHeadend
	uplinkV4Owners map[bpf.MupUplinkV4Key]bpf.OwnerTag
	uplinkV6Owners map[bpf.MupUplinkV6Key]bpf.OwnerTag
	failUplinkDel  map[mupUplinkKey]error
}

func newMUPGRFake() *mupGRFake {
	return &mupGRFake{
		fakeHeadend:    newFakeHeadend(),
		uplinkV4Owners: make(map[bpf.MupUplinkV4Key]bpf.OwnerTag),
		uplinkV6Owners: make(map[bpf.MupUplinkV6Key]bpf.OwnerTag),
		failUplinkDel:  make(map[mupUplinkKey]error),
	}
}

func mupV4MapKey(instance uint32, endpoint string, teid uint32, bits uint8) bpf.MupUplinkV4Key {
	var k bpf.MupUplinkV4Key
	k.Prefixlen = 64 + uint32(bits)
	binary.BigEndian.PutUint32(k.Instance[:], instance)
	addr := netip.MustParseAddr(endpoint).As4()
	copy(k.Endpoint[:], addr[:])
	binary.BigEndian.PutUint32(k.Teid[:], teid)
	return k
}

func (f *mupGRFake) CreateMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, e *bpf.HeadendEntry, owner bpf.OwnerTag) error {
	if err := f.CreateMupUplinkV4(instance, endpoint, teid, bits, e); err != nil {
		return err
	}
	f.uplinkV4Owners[mupV4MapKey(instance, endpoint, teid, bits)] = owner
	return nil
}

func (f *mupGRFake) DeleteMupUplinkV4Owned(instance uint32, endpoint string, teid uint32, bits uint8, owner bpf.OwnerTag) error {
	uk := mupUplinkKey{instance, endpoint, teid, bits}
	if err := f.failUplinkDel[uk]; err != nil {
		return err
	}
	mk := mupV4MapKey(instance, endpoint, teid, bits)
	if cur, ok := f.uplinkV4Owners[mk]; ok && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	if err := f.DeleteMupUplinkV4(instance, endpoint, teid, bits); err != nil {
		return err
	}
	delete(f.uplinkV4Owners, mk)
	return nil
}

func (f *mupGRFake) ListMupUplinkV4Owners() (map[bpf.MupUplinkV4Key]bpf.OwnerTag, error) {
	out := make(map[bpf.MupUplinkV4Key]bpf.OwnerTag, len(f.uplinkV4Owners))
	for k, v := range f.uplinkV4Owners {
		out[k] = v
	}
	return out, nil
}

func (f *mupGRFake) ListMupUplinkV6Owners() (map[bpf.MupUplinkV6Key]bpf.OwnerTag, error) {
	out := make(map[bpf.MupUplinkV6Key]bpf.OwnerTag, len(f.uplinkV6Owners))
	for k, v := range f.uplinkV6Owners {
		out[k] = v
	}
	return out, nil
}

func (f *mupGRFake) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	out := make(map[bpf.HeadendID]bpf.OwnerTag, len(f.v4owners))
	for p, o := range f.v4owners {
		out[bpf.HeadendID{VRF: 0, Prefix: p}] = o
	}
	return out, nil
}

func (f *mupGRFake) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	out := make(map[bpf.HeadendID]bpf.OwnerTag, len(f.v6owners))
	for p, o := range f.v6owners {
		out[bpf.HeadendID{VRF: 0, Prefix: p}] = o
	}
	return out, nil
}

func TestMUPGR_AdoptSweepAndFailedDeleteKeepsGateProtected(t *testing.T) {
	const asn = 65000
	dp := newMUPGRFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
	gateEntry := &bpf.HeadendEntry{Mode: uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)}
	mupOwner := bpf.OwnerBGPMUP(asn, "65000:100")
	gateOwner := bpf.OwnerBGPMUPGate(asn)

	// Seed earlier-run MUP state:
	// - T1ST downlinks: 10.0.0.1/32 (kept) and 10.0.0.2/32 (withdrawn)
	// - T2ST uplinks: 192.0.2.10 teid 0x10 (kept), 192.0.2.20 teid 0x20 (withdrawn, succeeds),
	//                 192.0.2.30 teid 0x30 (withdrawn, delete fails -> must keep gate via recovery!)
	_ = dp.CreateHeadendV4In(0, "10.0.0.1/32", entry, mupOwner)
	_ = dp.CreateHeadendV4In(0, "10.0.0.2/32", entry, mupOwner)
	for _, ep := range []struct {
		ip   string
		teid uint32
	}{
		{"192.0.2.10", 0x10},
		{"192.0.2.20", 0x20},
		{"192.0.2.30", 0x30},
	} {
		_ = dp.CreateHeadendV4In(0, ep.ip+"/32", gateEntry, gateOwner)
		_ = dp.CreateMupUplinkV4Owned(0, ep.ip, ep.teid, 32, entry, mupOwner)
	}
	dp.failUplinkDel[mupUplinkKey{0, "192.0.2.30", 0x30, 32}] = errors.New("transient uplink delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	// Under GR, nothing was purged at boot!
	if len(dp.mupUplink) != 3 || dp.v4created["10.0.0.2/32"] == nil {
		t.Fatalf("boot under GR unexpectedly purged MUP state: uplinks=%d", len(dp.mupUplink))
	}

	// Re-advertise kept T1ST and T2ST sessions.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT1ST, RD: "65000:100", Prefix: "10.0.0.1/32",
		Endpoint: "203.0.113.5", TEID: 0x10, QFI: 9, SRv6SID: "fd00:2:2:b::",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &bgp.MUPRoute{
		Type: bgp.MUPRouteTypeT2ST, RD: "65000:100", Endpoint: "192.0.2.10",
		TEID: 0x10, TEIDLen: 32, SRv6SID: "fd00:2:2:a::",
	}})

	// SweepRetained:
	// - 10.0.0.2/32 deleted, 10.0.0.1/32 kept
	// - 192.0.2.20 uplink + gate deleted, 192.0.2.10 uplink + gate kept
	// - 192.0.2.30 uplink delete fails -> routed to rememberMUPOwnedCleanup so gate 192.0.2.30/32 stays protected!
	res, err := a.SweepRetained()
	if err == nil || res.MUPDownlinks != 1 || res.MUPUplinks != 1 || res.Failed != 1 {
		t.Fatalf("SweepRetained = (%+v, %v), want MUPDownlinks=1 MUPUplinks=1 Failed=1", res, err)
	}
	if dp.v4created["10.0.0.1/32"] == nil || dp.v4created["10.0.0.2/32"] != nil {
		t.Fatalf("T1ST after sweep: kept=%v gone=%v", dp.v4created["10.0.0.1/32"] != nil, dp.v4created["10.0.0.2/32"] != nil)
	}
	if dp.mupUplink[mupUplinkKey{0, "192.0.2.10", 0x10, 32}] == nil || dp.v4created["192.0.2.10/32"] == nil {
		t.Fatal("adopted T2ST uplink or gate removed")
	}
	if dp.mupUplink[mupUplinkKey{0, "192.0.2.20", 0x20, 32}] != nil || dp.v4created["192.0.2.20/32"] != nil {
		t.Fatal("unused T2ST uplink or gate survived sweep")
	}
	if dp.mupUplink[mupUplinkKey{0, "192.0.2.30", 0x30, 32}] == nil || dp.v4created["192.0.2.30/32"] == nil {
		t.Fatal("failed T2ST uplink delete dropped its gate protection!")
	}

	// Clear error -> ReconcileTracked retries recovery cleanup and removes uplink + gate for 192.0.2.30!
	delete(dp.failUplinkDel, mupUplinkKey{0, "192.0.2.30", 0x30, 32})
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if dp.mupUplink[mupUplinkKey{0, "192.0.2.30", 0x30, 32}] != nil || dp.v4created["192.0.2.30/32"] != nil {
		t.Fatal("failed T2ST uplink or recovery gate survived ReconcileTracked")
	}
}
