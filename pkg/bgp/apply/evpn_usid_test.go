package apply

import (
	"errors"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

const (
	modeL2    = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	modeL2Red = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)

	evpnBehaviorDT2UNextCSID    uint16 = 0x005B
	evpnBehaviorDT2MNextCSID    uint16 = 0x005C
	evpnBehaviorDT2UReplaceCSID uint16 = 0x0079
	evpnBehaviorDT2MReplaceCSID uint16 = 0x007A
)

var (
	structF3216   = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	structF4816   = bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}
	structF3232   = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32}
	structClassic = bgp.SIDStructure{LocatorBlockLen: 40, LocatorNodeLen: 24, FunctionLen: 16}
)

func TestApplier_EVPNUSID_RT2Modes(t *testing.T) {
	cases := []struct {
		name          string
		sid           string
		remoteSrc     string
		st            bgp.SIDStructure
		beh           uint16
		wantMode      uint8
		wantRemoteSrc string
	}{
		{"structureless", "fd00:2:2:d2::", "fd00:2:2::", bgp.SIDStructure{}, 0, modeL2, "fd00:2:2::"},
		{"classic 40/24/16", "fd00:2:2:3:d2::", "fd00:2:2:3::", structClassic, 0, modeL2, "fd00:2:2:3::"},
		{"F3216", "fd00:aaaa:b002:d2::", "fd00:aaaa:b002::", structF3216, 0, modeL2Red, "fd00:aaaa:b002::"},
		{"F4816", "fd00:aaaa:bbbb:c002:d2::", "fd00:aaaa:bbbb:c002::", structF4816, 0, modeL2Red, "fd00:aaaa:bbbb:c002::"},
		{"F3232", "fd00:aaaa:b002:c002:0:d2::", "fd00:aaaa:b002:c002::", structF3232, 0, modeL2Red, "fd00:aaaa:b002:c002::"},
		{"F3216 with NEXT-C-SID behavior", "fd00:aaaa:b003:d2::", "fd00:aaaa:b003::", structF3216, evpnBehaviorDT2UNextCSID, modeL2Red, "fd00:aaaa:b003::"},
		{"F3216 with REPLACE-C-SID 0x0079", "fd00:aaaa:b004:d2::", "fd00:aaaa:b004::", structF3216, evpnBehaviorDT2UReplaceCSID, modeL2, "fd00:aaaa:b004::"},
		{"F4816 with REPLACE-C-SID 0x0079", "fd00:aaaa:bbbb:c004:d2::", "fd00:aaaa:bbbb:c004::", structF4816, evpnBehaviorDT2UReplaceCSID, modeL2, "fd00:aaaa:bbbb:c004::"},
		{"F3232 with REPLACE-C-SID 0x0079", "fd00:aaaa:b004:c004:0:d2::", "fd00:aaaa:b004:c004::", structF3232, evpnBehaviorDT2UReplaceCSID, modeL2, "fd00:aaaa:b004:c004::"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			r := rt2("aa:bb:cc:00:00:01", tc.sid)
			r.SIDStructure = tc.st
			r.EndpointBehavior = tc.beh
			r.RemoteSrc = tc.remoteSrc
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})

			fdb := fh.fdb[fdbKey{100, "aa:bb:cc:00:00:01"}]
			if fdb == nil {
				t.Fatal("FDB entry not installed")
			}
			peer := fh.bdPeers[bdPeerKey{100, fdb.PeerIndex}]
			if peer == nil {
				t.Fatalf("bd_peer %d not installed", fdb.PeerIndex)
			}
			if peer.Mode != tc.wantMode {
				t.Errorf("bd_peer mode = %d, want %d", peer.Mode, tc.wantMode)
			}
			rsrc := netip.MustParseAddr(tc.wantRemoteSrc).As16()
			if rv, ok := fh.reverse[reverseKey{100, rsrc}]; !ok || rv.index != fdb.PeerIndex {
				t.Errorf("reverse map for %s = (%+v, %v), want index %d", tc.wantRemoteSrc, rv, ok, fdb.PeerIndex)
			}
		})
	}
}

func TestApplier_EVPNUSID_RT3Modes(t *testing.T) {
	cases := []struct {
		name     string
		sid      string
		st       bgp.SIDStructure
		beh      uint16
		wantMode uint8
	}{
		{"structureless", "fd00:2:2:24::", bgp.SIDStructure{}, 0, modeL2},
		{"classic 40/24/16", "fd00:2:2:3:24::", structClassic, 0, modeL2},
		{"F3216", "fd00:aaaa:b002:24::", structF3216, 0, modeL2Red},
		{"F4816", "fd00:aaaa:bbbb:c002:24::", structF4816, 0, modeL2Red},
		{"F3232", "fd00:aaaa:b002:c002:0:24::", structF3232, 0, modeL2Red},
		{"F3216 with NEXT-C-SID behavior", "fd00:aaaa:b003:24::", structF3216, evpnBehaviorDT2MNextCSID, modeL2Red},
		{"F3216 with REPLACE-C-SID 0x007A", "fd00:aaaa:b004:24::", structF3216, evpnBehaviorDT2MReplaceCSID, modeL2},
		{"F4816 with REPLACE-C-SID 0x007A", "fd00:aaaa:bbbb:c004:24::", structF4816, evpnBehaviorDT2MReplaceCSID, modeL2},
		{"F3232 with REPLACE-C-SID 0x007A", "fd00:aaaa:b004:c004:0:24::", structF3232, evpnBehaviorDT2MReplaceCSID, modeL2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			r := rt3(tc.sid)
			r.SIDStructure = tc.st
			r.EndpointBehavior = tc.beh
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})

			slot, ok := floodSlot(a, r.RD)
			if !ok {
				t.Fatal("RT3 flood peer not installed")
			}
			peer := fh.bdPeers[bdPeerKey{100, slot}]
			if peer == nil {
				t.Fatalf("bd_peer %d missing", slot)
			}
			if peer.Mode != tc.wantMode {
				t.Errorf("flood peer mode = %d, want %d", peer.Mode, tc.wantMode)
			}
			if peer.Flags&bpf.HeadendFlagFloodExclude != 0 {
				t.Errorf("RT3 flood peer must not be flood-excluded; got %d", peer.Flags)
			}
		})
	}
}

func TestApplier_EVPNUSID_RT2InPlaceModeFlip(t *testing.T) {
	a, fh := evpnApplier(t)
	const sid = "fd00:aaaa:b002:d2::"
	const mac = "aa:bb:cc:00:00:01"

	apply := func(st bgp.SIDStructure, beh uint16) {
		r := rt2(mac, sid)
		r.SIDStructure = st
		r.EndpointBehavior = beh
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	}

	// Classic -> NextCSID (F3216) -> REPLACE-C-SID (0x0079) -> NextCSID (F4816) in place.
	apply(bgp.SIDStructure{}, 0)
	idx := fh.fdb[fdbKey{100, mac}].PeerIndex
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2 {
		t.Fatalf("initial mode = %d, want H_ENCAPS_L2", got)
	}

	apply(structF3216, 0)
	if gotIdx := fh.fdb[fdbKey{100, mac}].PeerIndex; gotIdx != idx {
		t.Fatalf("peer index moved %d -> %d on mode flip", idx, gotIdx)
	}
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2Red {
		t.Errorf("after Classic->F3216 flip: mode = %d, want H_ENCAPS_L2_RED", got)
	}

	apply(structF3216, evpnBehaviorDT2UReplaceCSID)
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2 {
		t.Errorf("after F3216->REPLACE-C-SID flip: mode = %d, want H_ENCAPS_L2", got)
	}

	// Transient write failure during flip must keep the working peer and retry on ReconcileTracked.
	fh.bdPeerErr = errors.New("map busy")
	apply(structF4816, 0)
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2 {
		t.Fatalf("failed write mutated peer mode to %d", got)
	}
	fh.bdPeerErr = nil
	reconcileTracked(t, a)
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2Red {
		t.Errorf("after retry: mode = %d, want H_ENCAPS_L2_RED", got)
	}

	// Single withdraw must cleanly release the peer (no refcount leak from flips).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2(mac, sid)})
	if len(fh.bdPeers) != 0 || len(fh.fdb) != 0 || len(a.evpn.peers) != 0 {
		t.Errorf("state leaked after withdraw: peers=%v fdb=%v ledger=%v", fh.bdPeers, fh.fdb, a.evpn.peers)
	}
}

func TestApplier_EVPNUSID_RT2SharedPeerModeRestoreOnReplay(t *testing.T) {
	a, fh := evpnApplier(t)
	const sid = "fd00:aaaa:b002:d2::"

	r1 := rt2("aa:bb:cc:00:00:01", sid)
	r1.SIDStructure = structF3216
	r2 := rt2("aa:bb:cc:00:00:02", sid)
	r2.SIDStructure = structF3216
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r1})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r2})

	idx := fh.fdb[fdbKey{100, r1.MAC}].PeerIndex
	if fh.bdPeers[bdPeerKey{100, idx}].Mode != modeL2Red {
		t.Fatal("initial shared peer must be H_ENCAPS_L2_RED")
	}

	// MAC2 flips to Classic, overwriting the shared peer, then withdraws.
	r2Classic := rt2("aa:bb:cc:00:00:02", sid)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r2Classic})
	if fh.bdPeers[bdPeerKey{100, idx}].Mode != modeL2 {
		t.Fatal("shared peer did not flip to Classic")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r2Classic})

	// Replaying MAC1 (still NextCSID) must detect peer mode mismatch and restore H_ENCAPS_L2_RED without leaking refs.
	replayRoutes(t, a, []bgp.RouteEvent{{Family: bgp.FamilyEVPN, EVPN: r1}})
	if got := fh.bdPeers[bdPeerKey{100, idx}].Mode; got != modeL2Red {
		t.Errorf("after replay mode = %d, want H_ENCAPS_L2_RED", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r1})
	if len(fh.bdPeers) != 0 || len(a.evpn.peers) != 0 {
		t.Errorf("shared peer refcount leaked: peers=%v ledger=%v", fh.bdPeers, a.evpn.peers)
	}
}

func TestApplier_EVPNUSID_RT3InPlaceAndSharedFloodModeFlip(t *testing.T) {
	a, fh := evpnApplier(t)
	const sid = "fd00:aaaa:b002:24::"

	mkRT3 := func(rd string, st bgp.SIDStructure, beh uint16) *bgp.EVPNRoute {
		r := rt3(sid)
		r.RD = rd
		r.SIDStructure = st
		r.EndpointBehavior = beh
		return r
	}

	// 1. Classic -> NextCSID in place on single RT3.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: mkRT3("65000:100", bgp.SIDStructure{}, 0)})
	slot, ok := floodSlot(a, "65000:100")
	if !ok || fh.bdPeers[bdPeerKey{100, slot}].Mode != modeL2 {
		t.Fatalf("initial RT3 slot=%d ok=%v mode=%v, want H_ENCAPS_L2", slot, ok, fh.bdPeers[bdPeerKey{100, slot}])
	}

	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: mkRT3("65000:100", structF3216, 0)})
	if newSlot, _ := floodSlot(a, "65000:100"); newSlot != slot {
		t.Fatalf("flood slot moved %d -> %d on mode flip", slot, newSlot)
	}
	if got := fh.bdPeers[bdPeerKey{100, slot}].Mode; got != modeL2Red {
		t.Errorf("after Classic->F3216 flip: mode = %d, want H_ENCAPS_L2_RED", got)
	}

	// 2. Second RT3 (different RD) sharing the SAME End.DT2M SID with Classic (REPLACE-C-SID 0x007A)
	// must NOT take the stale tracked&&refs>0 fast-path; it must refresh bd_peer to H_ENCAPS_L2.
	rSecond := mkRT3("65000:101", structF3216, evpnBehaviorDT2MReplaceCSID)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rSecond})
	if len(fh.bdPeers) != 1 {
		t.Fatalf("shared flood SID allocated %d peers, want 1", len(fh.bdPeers))
	}
	if got := fh.bdPeers[bdPeerKey{100, slot}].Mode; got != modeL2 {
		t.Errorf("shared RT3 with REPLACE-C-SID mode = %d, want H_ENCAPS_L2", got)
	}

	// 3. Withdraw second RT3; replay first RT3 -> restores H_ENCAPS_L2_RED.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rSecond})
	replayRoutes(t, a, []bgp.RouteEvent{{Family: bgp.FamilyEVPN, EVPN: mkRT3("65000:100", structF3216, 0)}})
	if got := fh.bdPeers[bdPeerKey{100, slot}].Mode; got != modeL2Red {
		t.Errorf("after replay mode = %d, want H_ENCAPS_L2_RED", got)
	}

	// 4. Transient write failure on mode flip keeps existing flood peer and completes on retry.
	fh.bdPeerErr = errors.New("map busy")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: mkRT3("65000:100", structClassic, 0)})
	if got := fh.bdPeers[bdPeerKey{100, slot}].Mode; got != modeL2Red {
		t.Fatalf("failed flip tore down or mutated peer: %+v", fh.bdPeers[bdPeerKey{100, slot}])
	}
	fh.bdPeerErr = nil
	reconcileTracked(t, a)
	if got := fh.bdPeers[bdPeerKey{100, slot}].Mode; got != modeL2 {
		t.Errorf("after retry mode = %d, want H_ENCAPS_L2", got)
	}

	// 5. Withdraw remaining RT3 -> zero leaked flood peers/mcast state.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mkRT3("65000:100", structClassic, 0)})
	if len(fh.bdPeers) != 0 || len(a.evpn.floods) != 0 || len(a.evpn.mcast) != 0 {
		t.Errorf("flood state leaked: bdPeers=%v floods=%v mcast=%v", fh.bdPeers, a.evpn.floods, a.evpn.mcast)
	}
}

func TestApplier_EVPNUSID_RT1AliasingAndESTrigger(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	a, fh := evpnApplier(t)

	perEVI := func(rd, pe, sid string, st bgp.SIDStructure, beh uint16) bgp.RouteEvent {
		ev := perEVIAD(rd, pe, sid, esi)
		ev.EVPN.SIDStructure = st
		ev.EVPN.EndpointBehavior = beh
		return ev
	}

	a.Apply(perESAD("fd00::2", esi, false))
	a.Apply(perESAD("fd00::3", esi, false))
	// PE2 advertises F3216 (lowest SID -> members[0]), PE3 advertises Classic.
	a.Apply(perEVI("65000:100:2", "fd00::2", "fd00:2:2:ad::", structF3216, 0))
	a.Apply(perEVI("65000:100:3", "fd00::3", "fd00:3:3:ad::", structClassic, 0))

	_, es := esPeerOf(t, fh)
	if es.Mode != modeL2Red {
		t.Errorf("ES trigger mode = %d, want H_ENCAPS_L2_RED (mirrors members[0])", es.Mode)
	}
	paths := fh.ecmpGroups[es.GroupId]
	if len(paths) != 2 {
		t.Fatalf("group members = %d, want 2", len(paths))
	}
	if paths[0].Entry.Mode != modeL2Red || paths[1].Entry.Mode != modeL2 {
		t.Errorf("member modes = [%d, %d], want [H_ENCAPS_L2_RED, H_ENCAPS_L2]",
			paths[0].Entry.Mode, paths[1].Entry.Mode)
	}

	// Flip PE2 to REPLACE-C-SID (0x0079) and PE3 to F3232: esFingerprint must detect
	// both flips and reprogram the ECMP group and ES trigger peer.
	a.Apply(perEVI("65000:100:2", "fd00::2", "fd00:2:2:ad::", structF3216, evpnBehaviorDT2UReplaceCSID))
	a.Apply(perEVI("65000:100:3", "fd00::3", "fd00:3:3:ad::", structF3232, 0))

	_, es = esPeerOf(t, fh)
	if es.Mode != modeL2 {
		t.Errorf("ES trigger after REPLACE-C-SID flip = %d, want H_ENCAPS_L2", es.Mode)
	}
	paths = fh.ecmpGroups[es.GroupId]
	if len(paths) != 2 || paths[0].Entry.Mode != modeL2 || paths[1].Entry.Mode != modeL2Red {
		t.Errorf("member modes after flip = %v, want [H_ENCAPS_L2, H_ENCAPS_L2_RED]", paths)
	}

	// Flip PE2 to F4816: both members and ES trigger become H_ENCAPS_L2_RED.
	a.Apply(perEVI("65000:100:2", "fd00::2", "fd00:2:2:ad::", structF4816, 0))
	_, es = esPeerOf(t, fh)
	paths = fh.ecmpGroups[es.GroupId]
	if es.Mode != modeL2Red || paths[0].Entry.Mode != modeL2Red || paths[1].Entry.Mode != modeL2Red {
		t.Errorf("after F4816 flip: trigger=%d paths=[%d,%d], want all H_ENCAPS_L2_RED",
			es.Mode, paths[0].Entry.Mode, paths[1].Entry.Mode)
	}
}

func TestApplier_EVPNUSID_CollectESMembersDeterministicTieBreak(t *testing.T) {
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	a, fh := evpnApplier(t)

	a.Apply(perESAD("fd00::2", esi, false))
	a.Apply(perESAD("fd00::3", esi, false))

	// Same PE, same SID across two RDs: one Classic, one NextCSID -> deterministic reduced=true.
	evClassic := perEVIAD("65000:100:2a", "fd00::2", "fd00:2:2:ad::", esi)
	evRed := perEVIAD("65000:100:2b", "fd00::2", "fd00:2:2:ad::", esi)
	evRed.EVPN.SIDStructure = structF3216
	// PE3 advertises the SAME anycast SID as Classic -> PE2 (lower PE) wins compact deterministically.
	evAnycast := perEVIAD("65000:100:3", "fd00::3", "fd00:2:2:ad::", esi)

	a.Apply(evClassic)
	a.Apply(evRed)
	a.Apply(evAnycast)

	for range 20 {
		members := a.collectESMembers(esDestKey{bdID: 100, esi: esi})
		if len(members) != 1 || members[0].pe != "fd00::2" || !members[0].reduced {
			t.Fatalf("non-deterministic collectESMembers: %+v", members)
		}
	}
	_, es := esPeerOf(t, fh)
	if es.Mode != modeL2Red {
		t.Errorf("ES trigger mode = %d, want H_ENCAPS_L2_RED", es.Mode)
	}
}

func TestApplier_EVPNUSID_SourceLocatorMovePreservesReduced(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)

	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

	usidRT2 := rt2From("65000:100:4", "aa:bb:cc:00:00:01", "fd00:aaaa:b004:d2::", "fd00::4", [10]byte{})
	usidRT2.SIDStructure = structF3216
	usidRT2.RemoteSrc = "fd00:aaaa:b004::"

	classicRT2 := rt2From("65000:100:5", "aa:bb:cc:00:00:02", "fd00:5:5:d2::", "fd00::5", [10]byte{})
	classicRT2.SIDStructure = structClassic
	classicRT2.RemoteSrc = "fd00:5:5::"

	usidRT3 := rt3("fd00:aaaa:bbbb:c004:24::")
	usidRT3.RD, usidRT3.SIDStructure = "65000:100:4", structF4816

	classicRT3 := rt3("fd00:5:5:24::")
	classicRT3.RD, classicRT3.SIDStructure = "65000:100:5", structClassic

	evAD2 := perEVIAD("65000:100:2", "fd00::2", "fd00:aaaa:b002:c002:0:ad::", esi)
	evAD2.EVPN.SIDStructure = structF3232
	evAD3 := perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", esi)
	evAD3.EVPN.SIDStructure = structClassic

	routes := []bgp.RouteEvent{
		{Family: bgp.FamilyEVPN, EVPN: usidRT2},
		{Family: bgp.FamilyEVPN, EVPN: classicRT2},
		{Family: bgp.FamilyEVPN, EVPN: usidRT3},
		{Family: bgp.FamilyEVPN, EVPN: classicRT3},
		perESAD("fd00::2", esi, false),
		perESAD("fd00::3", esi, false),
		evAD2,
		evAD3,
	}
	for _, ev := range routes {
		a.Apply(ev)
	}

	moveSourceLocator(t, a, locs, "fd00:9:9::/48")
	replayRoutes(t, a, routes)
	checkEVPNSource(t, fh, netip.MustParseAddr("fd00:9:9::"))

	// Unicast RT2 peers preserve reduced/classic modes across source locator move.
	if got := fh.bdPeers[bdPeerKey{100, fh.fdb[fdbKey{100, usidRT2.MAC}].PeerIndex}].Mode; got != modeL2Red {
		t.Errorf("uSID RT2 mode after source move = %d, want H_ENCAPS_L2_RED", got)
	}
	if got := fh.bdPeers[bdPeerKey{100, fh.fdb[fdbKey{100, classicRT2.MAC}].PeerIndex}].Mode; got != modeL2 {
		t.Errorf("classic RT2 mode after source move = %d, want H_ENCAPS_L2", got)
	}

	// Flood RT3 peers preserve reduced/classic modes across source locator move.
	usidSlot, _ := floodSlot(a, usidRT3.RD)
	classicSlot, _ := floodSlot(a, classicRT3.RD)
	if got := fh.bdPeers[bdPeerKey{100, usidSlot}].Mode; got != modeL2Red {
		t.Errorf("uSID RT3 mode after source move = %d, want H_ENCAPS_L2_RED", got)
	}
	if got := fh.bdPeers[bdPeerKey{100, classicSlot}].Mode; got != modeL2 {
		t.Errorf("classic RT3 mode after source move = %d, want H_ENCAPS_L2", got)
	}

	// Aliasing group members and ES trigger preserve reduced/classic modes.
	_, es := esPeerOf(t, fh)
	paths := fh.ecmpGroups[es.GroupId]
	if es.Mode != modeL2 || len(paths) != 2 {
		t.Fatalf("ES trigger mode=%d members=%d after source move", es.Mode, len(paths))
	}
	// fd00:3:3:ad:: sorts before fd00:aaaa:b002:c002:0:ad:: -> paths[0]=classic, paths[1]=reduced.
	if paths[0].Entry.Mode != modeL2 || paths[1].Entry.Mode != modeL2Red {
		t.Errorf("aliasing member modes after source move = [%d, %d], want [H_ENCAPS_L2, H_ENCAPS_L2_RED]",
			paths[0].Entry.Mode, paths[1].Entry.Mode)
	}
}
