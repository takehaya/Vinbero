package export

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
)

type mapBridgeResolver map[uint16]uint32

func (m mapBridgeResolver) ResolveBridge(bdID uint16) (uint32, bool) {
	idx, ok := m[bdID]
	return idx, ok
}

func (f *inventorySidOps) addL2(sid string, action uint8, bdID uint16, bridgeIfindex uint32, owner bpf.OwnerTag) {
	idx := uint32(len(f.aux) + 1)
	f.entries[sid] = &bpf.SidFunctionEntry{Action: action, AuxIndex: uint16(idx)}
	f.owners[sid] = owner
	f.aux[idx] = bpf.NewSidAuxL2(bdID, bridgeIfindex)
}

func TestEVPNExporter_DetachLeavesRoutesAndSIDs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stop     func(*EVPNExporter)
		withdraw bool
	}{
		{"detach", (*EVPNExporter).Detach, false},
		{"close", (*EVPNExporter).Close, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestEVPNExporter(t)
			if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
				t.Fatalf("EnableBD: %v", err)
			}
			e.OnLocalMAC(100, net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}, true)
			esi := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x01}
			if err := e.EnableES(esi, "65000:100", testLocalPE); err != nil {
				t.Fatalf("EnableES: %v", err)
			}

			tc.stop(e)

			if got := len(adv.withdrawnMcast) > 0; got != tc.withdraw {
				t.Errorf("withdrawnMcast = %v, want withdraw=%v", adv.withdrawnMcast, tc.withdraw)
			}
			if got := len(adv.withdrawn) > 0; got != tc.withdraw {
				t.Errorf("withdrawn RT2 = %v, want withdraw=%v", adv.withdrawn, tc.withdraw)
			}
			if got := len(adv.withdrawnES) > 0; got != tc.withdraw {
				t.Errorf("withdrawn RT4 = %v, want withdraw=%v", adv.withdrawnES, tc.withdraw)
			}
			if got := len(sid.deleted) > 0; got != tc.withdraw {
				t.Errorf("deleted SIDs = %v, want delete=%v", sid.deleted, tc.withdraw)
			}
		})
	}
}

func TestRetainSIDs_L2AdoptionMismatchRejectionAndSweep(t *testing.T) {
	e, adv, base := newTestEVPNExporter(t)
	inv := &inventorySidOps{
		fakeSidOps: base,
		entries:    map[string]*bpf.SidFunctionEntry{},
		owners:     map[string]bpf.OwnerTag{},
		aux:        map[uint32]*bpf.SidAuxEntry{},
	}
	e.sidOps = inv

	// Earlier run left:
	// - bd 100 (bridge ifindex 50): End.DT2U (0x10) and End.DT2M (0x11) -> live matches -> adopt!
	// - bd 200 (bridge ifindex 60): End.DT2U (0x12) -> live matches, never re-enabled -> sweep!
	// - bd 300 (bridge ifindex 70): End.DT2U (0x13) -> live bridge moved to ifindex 99 -> remove immediately!
	inv.addL2("fd00:1:1:10::/128", endpointActionDT2U, 100, 50, bpf.OwnerBuiltin)
	inv.addL2("fd00:1:1:11::/128", endpointActionDT2M, 100, 50, bpf.OwnerBuiltin)
	inv.addL2("fd00:1:1:12::/128", endpointActionDT2U, 200, 60, bpf.OwnerBuiltin)
	inv.addL2("fd00:1:1:13::/128", endpointActionDT2U, 300, 70, bpf.OwnerBuiltin)

	store := &memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2U},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2M},
		{SID: netip.MustParseAddr("fd00:1:1:12::"), VRF: "evi200", BdID: 200, Action: endpointActionDT2U},
		{SID: netip.MustParseAddr("fd00:1:1:13::"), VRF: "evi300", BdID: 300, Action: endpointActionDT2U},
	}}
	recs := NewServiceSIDRecords(store, zap.NewNop())
	bridges := mapBridgeResolver{100: 50, 200: 60, 300: 99}

	r := RetainSIDsWithBridges(inv, e.locators, recs, nil, bridges, zap.NewNop())

	// bd 300 mismatched bridge ifindex -> removed immediately at RetainSIDs!
	if !slices.Contains(inv.deleted, "fd00:1:1:13::/128") {
		t.Fatalf("mismatched bridge SID not removed immediately: deleted=%v", inv.deleted)
	}
	if len(r.kept) != 3 {
		t.Fatalf("kept = %d, want 3 (bd 100 DT2U/DT2M + bd 200 DT2U)", len(r.kept))
	}

	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if len(inv.created) != 0 {
		t.Fatalf("EnableBD minted new SIDs %v instead of adopting retained L2 SIDs", inv.created)
	}
	if got := e.SIDsForBD(100); !slices.Equal(got, []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"}) {
		t.Fatalf("SIDsForBD(100) = %v, want retained 0x10 and 0x11", got)
	}
	if len(adv.pushedMcast) != 1 || adv.pushedMcast[0].SRv6SID != "fd00:1:1:11::" {
		t.Fatalf("RT3 advertised SID = %+v, want fd00:1:1:11::", adv.pushedMcast)
	}

	// Sweep removes only un-adopted bd 200 SID (0x12).
	if n := r.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d, want 1", n)
	}
	if !slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Fatalf("bd 200 SID not swept: deleted=%v", inv.deleted)
	}
	if slices.Contains(inv.deleted, "fd00:1:1:10::/128") || slices.Contains(inv.deleted, "fd00:1:1:11::/128") {
		t.Fatalf("adopted bd 100 SIDs deleted by sweep: %v", inv.deleted)
	}
}

// A bridge domain disabled before the sweep gives its earlier L2 SIDs back;
// if LOC1 is then deleted with force and created again with another prefix,
// enabling the bridge domain again mints new SIDs in the new prefix instead
// of taking back the earlier ones (which it then refused as not allocated
// from LOC1, until the sweep), and the sweep removes the earlier ones.
func TestRetainSIDs_L2AdoptOnlyFromTheLocatorThatBindsThem(t *testing.T) {
	e, adv, base := newTestEVPNExporter(t)
	inv := &inventorySidOps{fakeSidOps: base, entries: map[string]*bpf.SidFunctionEntry{},
		owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	e.sidOps = inv
	inv.addL2("fd00:1:1:10::/128", endpointActionDT2U, 100, 50, bpf.OwnerBuiltin)
	inv.addL2("fd00:1:1:11::/128", endpointActionDT2M, 100, 50, bpf.OwnerBuiltin)
	recs := NewServiceSIDRecords(&memSIDStore{recs: []ServiceSIDRecord{
		{SID: netip.MustParseAddr("fd00:1:1:10::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2U},
		{SID: netip.MustParseAddr("fd00:1:1:11::"), VRF: "evi100", BdID: 100, Action: endpointActionDT2M},
	}}, zap.NewNop())
	r := RetainSIDsWithBridges(inv, e.locators, recs, nil, mapBridgeResolver{100: 50}, zap.NewNop())
	e.SetRetainedSIDs(r)
	e.SetServiceSIDRecords(recs)
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	e.DisableBD(100)
	e.locators.SetSIDIndex(inv)
	recreateLOC1(t, e.locators, "fd00:1:1::/48")
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil || len(inv.created) != 0 {
		t.Fatalf("reuse with identical layout: %v, minted %v", err, inv.created)
	}
	e.DisableBD(100)
	recreateLOC1(t, e.locators, "fd00:2:2::/48")
	adv.pushedMcast = nil
	if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
		t.Fatalf("EnableBD again: %v", err)
	}
	newPrefix := netip.MustParsePrefix("fd00:2:2::/48")
	if len(e.SIDsForBD(100)) != 2 || len(adv.pushedMcast) != 1 {
		t.Fatalf("bridge domain 100 has SIDs %v and RT3 %v, want two SIDs and one RT3", e.SIDsForBD(100), adv.pushedMcast)
	}
	for _, p := range e.SIDsForBD(100) {
		if !newPrefix.Contains(netip.MustParsePrefix(p).Addr()) {
			t.Errorf("bridge domain 100 uses %s, outside LOC1 %s", p, newPrefix)
		}
	}
	for _, m := range adv.pushedMcast {
		if !newPrefix.Contains(netip.MustParseAddr(m.SRv6SID)) {
			t.Errorf("RT3 advertises %s, outside LOC1 %s", m.SRv6SID, newPrefix)
		}
	}
	r.Sweep()
	for _, sid := range []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"} {
		if !slices.Contains(inv.deleted, sid) {
			t.Errorf("the sweep did not remove %s (deleted %v)", sid, inv.deleted)
		}
	}
}
