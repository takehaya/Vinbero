package apply

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// evpnGRFake wraps fakeHeadend with full owner tracking for FDB and bd_peer
// plus per-key error injection for testing EVPN 3-range adoption and stuck-entry
// sweep protection.
type evpnGRFake struct {
	*fakeHeadend
	fdbOwners    map[bpf.FdbKey]bpf.OwnerTag
	bdPeerOwners map[bpf.BdPeerKey]bpf.OwnerTag
	failFDBDel   map[bpf.FdbKey]error
	failPeerDel  map[bpf.BdPeerKey]error
	failGroupDel map[uint32]error
}

func newEVPNGRFake() *evpnGRFake {
	return &evpnGRFake{
		fakeHeadend:  newFakeHeadend(),
		fdbOwners:    make(map[bpf.FdbKey]bpf.OwnerTag),
		bdPeerOwners: make(map[bpf.BdPeerKey]bpf.OwnerTag),
		failFDBDel:   make(map[bpf.FdbKey]error),
		failPeerDel:  make(map[bpf.BdPeerKey]error),
		failGroupDel: make(map[uint32]error),
	}
}

func (f *evpnGRFake) CreateFdbOwned(bdID uint16, mac net.HardwareAddr, e *bpf.FdbEntry, owner bpf.OwnerTag) error {
	if err := f.CreateFdb(bdID, mac, e); err != nil {
		return err
	}
	fk := bpf.FdbKey{BdId: bdID}
	copy(fk.Mac[:], mac)
	f.fdbOwners[fk] = owner
	return nil
}

func (f *evpnGRFake) DeleteFdbOwned(bdID uint16, mac net.HardwareAddr, owner bpf.OwnerTag) error {
	fk := bpf.FdbKey{BdId: bdID}
	copy(fk.Mac[:], mac)
	if err := f.failFDBDel[fk]; err != nil {
		return err
	}
	if cur, ok := f.fdbOwners[fk]; ok && cur != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	if err := f.DeleteFdb(bdID, mac); err != nil {
		return err
	}
	delete(f.fdbOwners, fk)
	return nil
}

func (f *evpnGRFake) GetFdbOwner(bdID uint16, mac net.HardwareAddr) (bpf.OwnerTag, bool, error) {
	fk := bpf.FdbKey{BdId: bdID}
	copy(fk.Mac[:], mac)
	o, ok := f.fdbOwners[fk]
	return o, ok, nil
}

func (f *evpnGRFake) ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error) {
	out := make(map[bpf.FdbKey]bpf.OwnerTag, len(f.fdbOwners))
	for k, v := range f.fdbOwners {
		out[k] = v
	}
	return out, nil
}

func (f *evpnGRFake) CreateBdPeerOwned(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error {
	if err := f.CreateBdPeer(bdID, index, e, esi, remoteSrc, writeReverse); err != nil {
		return err
	}
	f.bdPeerOwners[bpf.BdPeerKey{BdId: bdID, Index: index}] = owner
	return nil
}

func (f *evpnGRFake) CreateBdPeerAtFreeIndexOwned(bdID uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) (uint16, error) {
	idx, err := f.CreateBdPeerAtFreeIndex(bdID, e, esi, remoteSrc, writeReverse)
	if err != nil {
		return idx, err
	}
	f.bdPeerOwners[bpf.BdPeerKey{BdId: bdID, Index: idx}] = owner
	return idx, nil
}

func (f *evpnGRFake) DeleteBdPeerOwned(bdID, index uint16, owner bpf.OwnerTag) (bool, error) {
	bk := bpf.BdPeerKey{BdId: bdID, Index: index}
	if err := f.failPeerDel[bk]; err != nil {
		_, existed := f.bdPeers[bdPeerKey{bdID, index}]
		return existed, err
	}
	if cur, ok := f.bdPeerOwners[bk]; ok && cur != owner {
		return true, bpf.ErrEntryOwnerMismatch
	}
	existed, err := f.DeleteBdPeer(bdID, index)
	if err == nil {
		delete(f.bdPeerOwners, bk)
	}
	return existed, err
}

func (f *evpnGRFake) GetBdPeerOwner(bdID, index uint16) (bpf.OwnerTag, bool, error) {
	o, ok := f.bdPeerOwners[bpf.BdPeerKey{BdId: bdID, Index: index}]
	return o, ok, nil
}

func (f *evpnGRFake) ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error) {
	out := make(map[bpf.BdPeerKey]bpf.OwnerTag, len(f.bdPeerOwners))
	for k, v := range f.bdPeerOwners {
		out[k] = v
	}
	return out, nil
}

func (f *evpnGRFake) DeleteEcmpGroup(groupID uint32, requester bpf.OwnerTag) error {
	if err := f.failGroupDel[groupID]; err != nil {
		return err
	}
	return f.fakeHeadend.DeleteEcmpGroup(groupID, requester)
}

func setupEVPNGRManager(t testing.TB) (*vrfbgp.Manager, *locator.Manager) {
	t.Helper()
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 50}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
		},
	}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFE,
	}); err != nil {
		t.Fatalf("Add locator: %v", err)
	}
	return vm, locs
}

func TestEVPNGR_ThreeRangeAdoptionZeroCollisionAndSweep(t *testing.T) {
	const asn = 65000
	dp := newEVPNGRFake()
	vm, locs := setupEVPNGRManager(t)
	owner := bpf.OwnerBGPEVPN(asn)
	groupOwner := bpf.OwnerBGPEVPNGroup(asn)
	src := netip.MustParseAddr("fd00:1:1::").As16()

	esiKept := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x00, 0x00, 0x01}
	esiGone := [bpf.ESILen]byte{0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x02}

	// Seed earlier-run EVPN state across ALL 3 bd_peer ranges:
	// [0..31] flood peers: idx 5 (kept) and idx 6 (withdrawn)
	floodKeptEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:10::", 100, false, false)
	floodGoneEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:11::", 100, false, false)
	_ = dp.CreateBdPeerOwned(100, 5, floodKeptEntry, [bpf.ESILen]byte{}, [bpf.IPv6AddrLen]byte{}, false, owner)
	_ = dp.CreateBdPeerOwned(100, 6, floodGoneEntry, [bpf.ESILen]byte{}, [bpf.IPv6AddrLen]byte{}, false, owner)

	// [32..63] ES aliasing peers: idx 35 (kept, group esGroupIDBase+1) and idx 36 (withdrawn, group esGroupIDBase+2)
	esKeptEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:20::", 100, true, false)
	esKeptEntry.GroupId = esGroupIDBase + 1
	esGoneEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:21::", 100, true, false)
	esGoneEntry.GroupId = esGroupIDBase + 2
	_ = dp.PutEcmpGroup(esGroupIDBase+1, []bpf.EcmpPath{{Entry: esKeptEntry, Weight: 1}}, groupOwner)
	_ = dp.PutEcmpGroup(esGroupIDBase+2, []bpf.EcmpPath{{Entry: esGoneEntry, Weight: 1}}, groupOwner)
	_ = dp.CreateBdPeerOwned(100, 35, esKeptEntry, esiKept, [bpf.IPv6AddrLen]byte{}, false, owner)
	_ = dp.CreateBdPeerOwned(100, 36, esGoneEntry, esiGone, [bpf.IPv6AddrLen]byte{}, false, owner)

	// [64..127] unicast peers: idx 70 (kept) and idx 71 (withdrawn)
	uniKeptEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:30::", 100, true, false)
	uniGoneEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:31::", 100, true, false)
	_ = dp.CreateBdPeerOwned(100, 70, uniKeptEntry, [bpf.ESILen]byte{}, src, true, owner)
	_ = dp.CreateBdPeerOwned(100, 71, uniGoneEntry, [bpf.ESILen]byte{}, src, true, owner)

	// Seed FDB entries: kept MAC on idx 70, withdrawn MAC on idx 71.
	macKept := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	macGone := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x02}
	_ = dp.CreateFdbOwned(100, macKept, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 70, BdId: 100}, owner)
	_ = dp.CreateFdbOwned(100, macGone, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 71, BdId: 100}, owner)

	// Restart with WithGracefulRestart: nothing swept at boot.
	a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	if len(dp.fdb) != 2 || len(dp.bdPeers) != 6 || len(dp.ecmpGroups) != 2 {
		t.Fatalf("boot under GR unexpectedly altered EVPN state: fdb=%d peers=%d groups=%d",
			len(dp.fdb), len(dp.bdPeers), len(dp.ecmpGroups))
	}

	peerSrc := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	// Re-deliver kept RT3 (must adopt index 5 in place), PLUS a brand-new RT3 (must NOT collide with 5 or 6).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:1", RTs: []string{"65000:100"},
		IPAddr: "192.0.2.1", SRv6SID: "fd00:2:2:10::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:9", RTs: []string{"65000:100"},
		IPAddr: "192.0.2.9", SRv6SID: "fd00:2:2:19::", NextHop: "2001:db8::9",
	}})

	// Re-deliver kept RT1 per-ES + per-EVI (must adopt index 35 in place, new group > esGroupIDBase+2).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:1", EthernetTag: bgp.EVPNMaxEthernetTag,
		ESI: esiKept, NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:1", EthernetTag: 0,
		ESI: esiKept, RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:20::", NextHop: "2001:db8::1",
	}})

	// Re-deliver kept RT2 (must adopt unicast index 70 in place) + brand-new RT2 (must NOT collide with 70 or 71).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: macKept.String(),
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:30::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:9", MAC: "02:00:00:00:00:09",
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:39::", NextHop: "2001:db8::9",
	}})

	// Verify exact in-place adoption across all 3 ranges before SweepRetained!
	if got := a.evpn.floods[evpnPeerKey{bdID: 100, sid: "fd00:2:2:10::"}].index; got != 5 {
		t.Fatalf("flood peer adopted index = %d, want 5", got)
	}
	if newFlood := a.evpn.floods[evpnPeerKey{bdID: 100, sid: "fd00:2:2:19::"}].index; newFlood == 5 || newFlood == 6 || !bpf.FloodPeerRange.Contains(newFlood) {
		t.Fatalf("new flood peer index = %d, collided or out of [0..31]", newFlood)
	}
	esDest := a.evpn.esDests[esDestKey{bdID: 100, esi: esiKept}]
	if esDest == nil || esDest.peerIdx != 35 {
		t.Fatalf("ES dest = %+v, want peerIdx 35", esDest)
	}
	if esDest.groupID <= esGroupIDBase+2 {
		t.Fatalf("ES dest groupID = %#x, want > %#x", esDest.groupID, esGroupIDBase+2)
	}
	if got := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:30::"}].index; got != 70 {
		t.Fatalf("unicast peer adopted index = %d, want 70", got)
	}
	if newUni := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:39::"}].index; newUni == 70 || newUni == 71 || !bpf.UnicastPeerRange.Contains(newUni) {
		t.Fatalf("new unicast peer index = %d, collided or out of [64..127]", newUni)
	}

	// SweepRetained deletes un-adopted FDB, peers (6, 36, 71), and old EVPN groups (esGroupIDBase+1, +2).
	res, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if res.EVPNFDB != 1 || res.EVPNPeers != 3 || res.EVPNGroups != 2 || res.Failed != 0 {
		t.Fatalf("SweepRetained = %+v, want EVPNFDB=1 EVPNPeers=3 EVPNGroups=2 Failed=0", res)
	}
	if _, exists := dp.fdb[fdbKey{100, macGone.String()}]; exists {
		t.Error("withdrawn MAC survived sweep")
	}
	for _, goneIdx := range []uint16{6, 36, 71} {
		if _, exists := dp.bdPeers[bdPeerKey{100, goneIdx}]; exists {
			t.Errorf("withdrawn peer index %d survived sweep", goneIdx)
		}
	}
	for _, keptIdx := range []uint16{5, 35, 70} {
		if _, exists := dp.bdPeers[bdPeerKey{100, keptIdx}]; !exists {
			t.Errorf("adopted peer index %d missing after sweep", keptIdx)
		}
	}
	if _, exists := dp.ecmpGroups[esDest.groupID]; !exists {
		t.Errorf("active ES group %#x deleted by sweep", esDest.groupID)
	}
}

func TestEVPNGR_StuckFDBAndESPeerProtectDownstreamSweep(t *testing.T) {
	const asn = 65000
	dp := newEVPNGRFake()
	vm, locs := setupEVPNGRManager(t)
	owner := bpf.OwnerBGPEVPN(asn)
	groupOwner := bpf.OwnerBGPEVPNGroup(asn)
	src := netip.MustParseAddr("fd00:1:1::").As16()
	esi := [bpf.ESILen]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x00, 0x00, 0x01}

	esEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:20::", 100, true, false)
	esEntry.GroupId = esGroupIDBase + 5
	_ = dp.PutEcmpGroup(esGroupIDBase+5, []bpf.EcmpPath{{Entry: esEntry, Weight: 1}}, groupOwner)
	_ = dp.CreateBdPeerOwned(100, 32, esEntry, esi, [bpf.IPv6AddrLen]byte{}, false, owner)
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x55}
	_ = dp.CreateFdbOwned(100, mac, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 32, BdId: 100, Esi: esi}, owner)

	fk := bpf.FdbKey{BdId: 100}
	copy(fk.Mac[:], mac)
	dp.failFDBDel[fk] = errors.New("transient fdb delete error")

	a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())

	// Sweep 1: FDB delete fails -> peer 32 and group esGroupIDBase+5 MUST NOT be deleted!
	res, err := a.SweepRetained()
	if err == nil || res.Failed == 0 {
		t.Fatalf("SweepRetained = (%+v, %v), want error and Failed > 0", res, err)
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, 32}]; !ok {
		t.Fatal("ES peer 32 was deleted while FDB delete was stuck")
	}
	if _, ok := dp.ecmpGroups[esGroupIDBase+5]; !ok {
		t.Fatal("ES ECMP group was deleted while ES peer 32 was stuck")
	}

	// Clear FDB error, inject ES peer delete error -> FDB deletes, ES peer fails -> group MUST stay!
	delete(dp.failFDBDel, fk)
	dp.failPeerDel[bpf.BdPeerKey{BdId: 100, Index: 32}] = errors.New("transient peer delete error")
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded despite ES peer delete failure")
	}
	if _, ok := dp.fdb[fdbKey{100, mac.String()}]; ok {
		t.Fatal("FDB entry should have been deleted on retry")
	}
	if _, ok := dp.bdPeers[bdPeerKey{100, 32}]; !ok {
		t.Fatal("ES peer 32 should remain on failed delete")
	}
	if _, ok := dp.ecmpGroups[esGroupIDBase+5]; !ok {
		t.Fatal("ES ECMP group was deleted while ES peer 32 delete failed")
	}

	// Clear ES peer error -> ReconcileTracked finishes removing peer 32 and its group!
	delete(dp.failPeerDel, bpf.BdPeerKey{BdId: 100, Index: 32})
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked after clearing errors: %v", err)
	}
	if len(dp.bdPeers) != 0 || len(dp.ecmpGroups) != 0 || a.evpn.retained != nil {
		t.Fatalf("leftover EVPN state after retry: peers=%d groups=%d retained=%v",
			len(dp.bdPeers), len(dp.ecmpGroups), a.evpn.retained)
	}
}

func TestEVPN_LLGRStaleFDBAndAliasingDePreference(t *testing.T) {
	const asn = 65000
	dp := newEVPNGRFake()
	vm, locs := setupEVPNGRManager(t)
	a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop())

	srcA := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	srcB := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}
	mac := "02:00:00:00:00:aa"

	// Two PEs advertise the same MAC: PE-B arrives later (higher place) and wins.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcA, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: mac,
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:1::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: mac,
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:2::", NextHop: "2001:db8::2",
	}})
	idxA := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:1::"}].index
	idxB := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:2::"}].index
	if got := dp.fdb[fdbKey{100, mac}].PeerIndex; got != idxB {
		t.Fatalf("FDB PeerIndex = %d, want PE-B %d", got, idxB)
	}

	// PE-B turns LLGR_STALE -> PE-A (fresh) MUST immediately take over the FDB entry!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: mac,
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:2::", NextHop: "2001:db8::2",
	}})
	if got := dp.fdb[fdbKey{100, mac}].PeerIndex; got != idxA {
		t.Fatalf("FDB PeerIndex after PE-B stale = %d, want fresh PE-A %d", got, idxA)
	}

	// Now test RT1 aliasing ECMP: both PE-A and PE-B attach to esi.
	esi := [bpf.ESILen]byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x00, 0x00, 0x01}
	for _, pe := range []struct {
		src bgp.PathSource
		rd  string
		nh  string
		sid string
	}{
		{srcA, "65000:1", "2001:db8::1", "fd00:2:2:a1::"},
		{srcB, "65000:2", "2001:db8::2", "fd00:2:2:b2::"},
	} {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: pe.src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: pe.rd, EthernetTag: bgp.EVPNMaxEthernetTag,
			ESI: esi, NextHop: pe.nh,
		}})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: pe.src, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetAD, RD: pe.rd, EthernetTag: 0,
			ESI: esi, RTs: []string{"65000:100"}, SRv6SID: pe.sid, NextHop: pe.nh,
		}})
	}
	d := a.evpn.esDests[esDestKey{bdID: 100, esi: esi}]
	if d == nil || len(dp.ecmpGroups[d.groupID]) != 2 {
		t.Fatalf("aliasing ECMP group paths = %d, want 2", len(dp.ecmpGroups[d.groupID]))
	}

	// Mark PE-B's per-EVI route LLGR_STALE -> ECMP group must drop PE-B and keep only fresh PE-A!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:2", EthernetTag: 0,
		ESI: esi, RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:b2::", NextHop: "2001:db8::2",
	}})
	paths := dp.ecmpGroups[d.groupID]
	if len(paths) != 1 || netip.AddrFrom16(paths[0].Entry.Segments[0]) != netip.MustParseAddr("fd00:2:2:a1::") {
		t.Fatalf("aliasing paths with PE-B stale = %+v, want only fresh PE-A", paths)
	}

	// Mark PE-A LLGR_STALE too -> all members are stale, so both stay active!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcA, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:1", EthernetTag: 0,
		ESI: esi, RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:a1::", NextHop: "2001:db8::1",
	}})
	if len(dp.ecmpGroups[d.groupID]) != 2 {
		t.Fatalf("aliasing paths when all PEs stale = %d, want 2", len(dp.ecmpGroups[d.groupID]))
	}
}

type grFakeIRBNeighEntry struct {
	mac     net.HardwareAddr
	learned bool // true = NUD_PERMANENT | NTF_EXT_LEARNED; false = operator manual NUD_PERMANENT
}

type grFakeIRBNeighOps struct {
	entries  map[int]map[netip.Addr]grFakeIRBNeighEntry
	setErr   map[netip.Addr]error
	delErr   map[netip.Addr]error
	onDelete func(ip netip.Addr)
}

func newGRFakeIRBNeighOps() *grFakeIRBNeighOps {
	return &grFakeIRBNeighOps{
		entries: make(map[int]map[netip.Addr]grFakeIRBNeighEntry),
		setErr:  make(map[netip.Addr]error),
		delErr:  make(map[netip.Addr]error),
	}
}

func (f *grFakeIRBNeighOps) seed(svi int, ipStr, macStr string, learned bool) {
	if f.entries[svi] == nil {
		f.entries[svi] = make(map[netip.Addr]grFakeIRBNeighEntry)
	}
	mac, _ := net.ParseMAC(macStr)
	f.entries[svi][netip.MustParseAddr(ipStr).Unmap()] = grFakeIRBNeighEntry{mac: mac, learned: learned}
}

func (f *grFakeIRBNeighOps) SetPermanentNeigh(sviIfindex int, ip netip.Addr, mac net.HardwareAddr) error {
	ip = ip.Unmap()
	if err := f.setErr[ip]; err != nil {
		return err
	}
	if f.entries[sviIfindex] == nil {
		f.entries[sviIfindex] = make(map[netip.Addr]grFakeIRBNeighEntry)
	}
	f.entries[sviIfindex][ip] = grFakeIRBNeighEntry{mac: append(net.HardwareAddr(nil), mac...), learned: true}
	return nil
}

func (f *grFakeIRBNeighOps) DelPermanentNeigh(sviIfindex int, ip netip.Addr) error {
	ip = ip.Unmap()
	if err := f.delErr[ip]; err != nil {
		return err
	}
	if f.onDelete != nil {
		f.onDelete(ip)
	}
	delete(f.entries[sviIfindex], ip)
	return nil
}

func (f *grFakeIRBNeighOps) ListPermanentLearnedNeigh(sviIfindex int) (map[netip.Addr]net.HardwareAddr, error) {
	out := make(map[netip.Addr]net.HardwareAddr)
	for ip, e := range f.entries[sviIfindex] {
		if !e.learned {
			continue
		}
		out[ip] = append(net.HardwareAddr(nil), e.mac...)
	}
	return out, nil
}

func (f *grFakeIRBNeighOps) ListAllPermanentLearnedNeigh() (map[int]map[netip.Addr]net.HardwareAddr, error) {
	out := make(map[int]map[netip.Addr]net.HardwareAddr)
	for idx := range f.entries {
		out[idx], _ = f.ListPermanentLearnedNeigh(idx)
	}
	return out, nil
}

type orderRecordingEVPNGRFake struct {
	*evpnGRFake
	log *[]string
}

func (o *orderRecordingEVPNGRFake) DeleteFdbOwned(bdID uint16, mac net.HardwareAddr, owner bpf.OwnerTag) error {
	*o.log = append(*o.log, "del_fdb:"+mac.String())
	return o.evpnGRFake.DeleteFdbOwned(bdID, mac, owner)
}

func (o *orderRecordingEVPNGRFake) DeleteBdPeerOwned(bdID, index uint16, owner bpf.OwnerTag) (bool, error) {
	*o.log = append(*o.log, fmt.Sprintf("del_peer:%d", index))
	return o.evpnGRFake.DeleteBdPeerOwned(bdID, index, owner)
}

func setupEVPNIRBGRManager(t testing.TB) (*vrfbgp.Manager, *locator.Manager) {
	t.Helper()
	vm, locs := setupEVPNGRManager(t)
	if _, err := vm.VRF().SetDevice("l3-vrf", vrf.Device{TableID: 100, Ifindex: 11}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if _, err := vm.VRF().SetIRB("evi-100", vrf.IRB{
		L3VRF:       "l3-vrf",
		AnycastMAC:  "02:00:00:00:01:00",
		AnycastIPv4: "10.10.0.1/24",
		Mode:        vrf.IRBModeAsymmetric,
	}); err != nil {
		t.Fatalf("SetIRB: %v", err)
	}
	return vm, locs
}

func TestEVPNGR_SVINeighborRetainAdoptSweepAndManualProtection(t *testing.T) {
	const (
		asn    = 65000
		sviIdx = 50
	)
	var opLog []string
	dp := &orderRecordingEVPNGRFake{evpnGRFake: newEVPNGRFake(), log: &opLog}
	vm, locs := setupEVPNIRBGRManager(t)
	owner := bpf.OwnerBGPEVPN(asn)
	src := netip.MustParseAddr("fd00:1:1::").As16()

	// Seed earlier-run unicast bd_peer + FDB for withdrawn host 10.10.0.11.
	uniGone, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:31::", 100, true, false)
	_ = dp.CreateBdPeerOwned(100, 71, uniGone, [bpf.ESILen]byte{}, src, true, owner)
	macGone := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x11}
	_ = dp.CreateFdbOwned(100, macGone, &bpf.FdbEntry{IsRemote: 1, PeerIndex: 71, BdId: 100}, owner)

	neighOps := newGRFakeIRBNeighOps()
	neighOps.onDelete = func(ip netip.Addr) {
		opLog = append(opLog, "del_svi:"+ip.String())
	}
	// 10.10.0.10: learned, re-advertised during GR -> adopted in place.
	neighOps.seed(sviIdx, "10.10.0.10", "02:00:00:00:00:10", true)
	// 10.10.0.11: learned, withdrawn during restart -> swept BEFORE FDB/bd_peer!
	neighOps.seed(sviIdx, "10.10.0.11", "02:00:00:00:00:11", true)
	// 10.10.0.12: learned at boot, replaced with operator manual NUD_PERMANENT mid-GR -> NEVER swept!
	neighOps.seed(sviIdx, "10.10.0.12", "02:00:00:00:00:12", true)
	// 10.10.0.13: learned, SetPermanentNeigh fails transiently during GR, then withdraws -> swept on retry!
	neighOps.seed(sviIdx, "10.10.0.13", "02:00:00:00:00:13", true)
	neighOps.setErr[netip.MustParseAddr("10.10.0.13")] = errors.New("transient set error")
	// 10.10.0.14: learned, withdrawn, transient DelPermanentNeigh failure -> retried by ReconcileTracked!
	neighOps.seed(sviIdx, "10.10.0.14", "02:00:00:00:00:14", true)
	neighOps.delErr[netip.MustParseAddr("10.10.0.14")] = errors.New("transient del error")
	// 10.10.0.250: pre-existing operator manual NUD_PERMANENT (no NTF_EXT_LEARNED) -> untouched!
	neighOps.seed(sviIdx, "10.10.0.250", "02:fe:fe:fe:fe:01", false)

	a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(),
		WithGracefulRestart(), WithIRBNeighOps(neighOps))

	// All seeded entries must survive boot before SweepRetained.
	if len(neighOps.entries[sviIdx]) != 6 {
		t.Fatalf("boot under GR modified SVI neighbors: got %d, want 6", len(neighOps.entries[sviIdx]))
	}

	// Operator replaces 10.10.0.12 with a manual NUD_PERMANENT (clearing NTF_EXT_LEARNED) mid-GR.
	neighOps.seed(sviIdx, "10.10.0.12", "02:aa:aa:aa:aa:12", false)

	peerSrc := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	// Re-advertise 10.10.0.10 (succeeds and adopts) and 10.10.0.13 (SetPermanentNeigh fails -> pending).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:10", MAC: "02:00:00:00:00:10", IPAddr: "10.10.0.10",
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:30::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:13", MAC: "02:00:00:00:00:13", IPAddr: "10.10.0.13",
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:30::", NextHop: "2001:db8::1",
	}})

	res, err := a.SweepRetained()
	if err == nil {
		t.Fatalf("SweepRetained succeeded despite injected delErr on 10.10.0.14: %+v", res)
	}
	if res.SVINeighbors != 1 || res.EVPNFDB != 1 || res.EVPNPeers != 1 || res.Failed != 1 {
		t.Fatalf("SweepRetained = %+v, want SVINeighbors=1 EVPNFDB=1 EVPNPeers=1 Failed=1", res)
	}

	// Verify strict delete ordering: SVI neighbor -> FDB -> bd_peer!
	wantOrder := []string{"del_svi:10.10.0.11", "del_fdb:02:00:00:00:00:11", "del_peer:71"}
	if !slices.Equal(opLog, wantOrder) {
		t.Fatalf("sweep delete order = %v, want %v", opLog, wantOrder)
	}

	// Verify kept/protected/pending entries after sweep.
	for _, wantPresent := range []string{"10.10.0.10", "10.10.0.12", "10.10.0.13", "10.10.0.14", "10.10.0.250"} {
		if _, ok := neighOps.entries[sviIdx][netip.MustParseAddr(wantPresent)]; !ok {
			t.Errorf("SVI neighbor %s unexpectedly deleted by sweep", wantPresent)
		}
	}
	if _, ok := neighOps.entries[sviIdx][netip.MustParseAddr("10.10.0.11")]; ok {
		t.Error("withdrawn SVI neighbor 10.10.0.11 survived sweep")
	}

	// Withdraw 10.10.0.13 BEFORE SetPermanentNeigh succeeds, clear delErr on 10.10.0.14 -> ReconcileTracked sweeps BOTH!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: peerSrc, IsWithdraw: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:13", MAC: "02:00:00:00:00:13", IPAddr: "10.10.0.13",
	}})
	delete(neighOps.delErr, netip.MustParseAddr("10.10.0.14"))
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	for _, wantGone := range []string{"10.10.0.13", "10.10.0.14"} {
		if _, ok := neighOps.entries[sviIdx][netip.MustParseAddr(wantGone)]; ok {
			t.Errorf("SVI neighbor %s survived ReconcileTracked retry", wantGone)
		}
	}
	if a.evpn.retained != nil {
		t.Fatalf("a.evpn.retained not cleared after all SVI neighbors swept: %+v", a.evpn.retained)
	}

	// A start without graceful restart removes leftover learned SVI neighbors
	// before the applier is made, and keeps the manual NUD_PERMANENT ones.
	if _, err := PurgeEarlierRunSVINeighbors(neighOps, []int{sviIdx}); err != nil {
		t.Fatalf("PurgeEarlierRunSVINeighbors: %v", err)
	}
	if _, ok := neighOps.entries[sviIdx][netip.MustParseAddr("10.10.0.10")]; ok {
		t.Error("non-GR boot did not sweep leftover learned SVI neighbor 10.10.0.10")
	}
	for _, manual := range []string{"10.10.0.12", "10.10.0.250"} {
		if _, ok := neighOps.entries[sviIdx][netip.MustParseAddr(manual)]; !ok {
			t.Errorf("non-GR boot deleted operator manual NUD_PERMANENT neighbor %s", manual)
		}
	}
}

func TestEVPN_LLGRStaleIRBNeighborDePreference(t *testing.T) {
	const (
		asn    = 65000
		sviIdx = 50
	)
	dp := newEVPNGRFake()
	vm, locs := setupEVPNIRBGRManager(t)
	neighOps := newGRFakeIRBNeighOps()
	a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithIRBNeighOps(neighOps))

	srcA := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	srcB := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}
	ip := netip.MustParseAddr("10.10.0.20")

	// PE-A advertises MAC-A, then PE-B advertises MAC-B for the same host IP (higher seq -> PE-B wins).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcA, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: "02:00:00:00:00:aa", IPAddr: ip.String(),
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:1::", NextHop: "2001:db8::1",
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: "02:00:00:00:00:bb", IPAddr: ip.String(),
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:2::", NextHop: "2001:db8::2",
	}})
	if got := neighOps.entries[sviIdx][ip].mac.String(); got != "02:00:00:00:00:bb" {
		t.Fatalf("SVI neighbor MAC = %s, want PE-B 02:00:00:00:00:bb", got)
	}

	// PE-B turns LLGR_STALE -> fresh PE-A (MAC-A) MUST take over immediately!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, LLGRStale: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: "02:00:00:00:00:bb", IPAddr: ip.String(),
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:2::", NextHop: "2001:db8::2",
	}})
	if got := neighOps.entries[sviIdx][ip].mac.String(); got != "02:00:00:00:00:aa" {
		t.Fatalf("SVI neighbor MAC after PE-B stale = %s, want fresh PE-A 02:00:00:00:00:aa", got)
	}

	// PE-A withdraws -> sole stale PE-B (MAC-B) stays active on SVI!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcA, IsWithdraw: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: "02:00:00:00:00:aa", IPAddr: ip.String(),
	}})
	if got := neighOps.entries[sviIdx][ip].mac.String(); got != "02:00:00:00:00:bb" {
		t.Fatalf("SVI neighbor MAC with sole stale PE-B = %s, want 02:00:00:00:00:bb", got)
	}

	// PE-B carries LLGR_STALE + NO_LLGR -> withdrawn immediately from SVI!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: srcB, LLGRStale: true, NoLLGR: true, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:2", MAC: "02:00:00:00:00:bb", IPAddr: ip.String(),
		RTs: []string{"65000:100"}, SRv6SID: "fd00:2:2:2::", NextHop: "2001:db8::2",
	}})
	if _, exists := neighOps.entries[sviIdx][ip]; exists {
		t.Fatal("SVI neighbor survived LLGR_STALE + NO_LLGR withdraw")
	}
}

func BenchmarkEVPNGR_AdoptAndSweep1000MACs(b *testing.B) {
	const (
		asn       = 65000
		totalMACs = 1000
		keepMACs  = 500
	)
	vm, locs := setupEVPNGRManager(b)
	owner := bpf.OwnerBGPEVPN(asn)
	src := netip.MustParseAddr("fd00:1:1::").As16()
	peerSrc := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	rts := []string{"65000:100"}

	// Pre-build 1000 MAC addresses and 500 kept RT2 route events.
	macs := make([]net.HardwareAddr, totalMACs)
	events := make([]bgp.RouteEvent, keepMACs)
	for i := range totalMACs {
		macs[i] = net.HardwareAddr{0x02, 0x00, 0x00, 0x01, byte(i >> 8), byte(i)}
		if i < keepMACs {
			events[i] = bgp.RouteEvent{
				Family: bgp.FamilyEVPN,
				Source: peerSrc,
				EVPN: &bgp.EVPNRoute{
					Type:    bgp.EVPNRouteTypeMACIP,
					RD:      fmt.Sprintf("65000:%d", i),
					MAC:     macs[i].String(),
					RTs:     rts,
					SRv6SID: "fd00:2:2:30::",
					NextHop: "2001:db8::1",
				},
			}
		}
	}
	uniEntry, _ := buildL2HeadendEntryFrom(src, "fd00:2:2:30::", 100, true, false)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		dp := newEVPNGRFake()
		_ = dp.CreateBdPeerOwned(100, 64, uniEntry, [bpf.ESILen]byte{}, src, true, owner)
		for i := range totalMACs {
			_ = dp.CreateFdbOwned(100, macs[i], &bpf.FdbEntry{IsRemote: 1, PeerIndex: 64, BdId: 100}, owner)
		}
		a := NewApplier(dp, locs, vm, &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
		b.StartTimer()

		for i := range keepMACs {
			a.Apply(events[i])
		}
		res, err := a.SweepRetained()
		if err != nil || res.EVPNFDB != totalMACs-keepMACs {
			b.Fatalf("SweepRetained = (%+v, %v), want EVPNFDB=%d", res, err, totalMACs-keepMACs)
		}
	}
}
