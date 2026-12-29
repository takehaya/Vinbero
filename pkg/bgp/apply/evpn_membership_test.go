package apply

import (
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func esPath(rd, peer string, pathID uint32) bgp.RouteEvent {
	r := rt4(testESI, "fd00:2::")
	r.RD, r.IPAddr = rd, "fd00:2::"
	return bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, Source: bgp.PathSource{Peer: netip.MustParseAddr(peer), PathID: pathID}}
}

func TestEVPNMembershipPathReferences(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:3::")
	paths := []bgp.RouteEvent{
		esPath("65000:1", "192.0.2.1", 1),
		esPath("65000:2", "192.0.2.1", 1),
		esPath("65000:1", "192.0.2.2", 1),
		esPath("65000:1", "192.0.2.1", 2),
	}
	for _, ev := range paths {
		a.Apply(ev)
		a.Apply(ev) // duplicate update is not an extra reference
	}
	if len(f.esPeers) != 1 || f.esPeerCreates != 1 || dfAddr(f, testESI) != "fd00:2::" {
		t.Fatalf("membership not coalesced: peers=%v creates=%d", f.esPeers, f.esPeerCreates)
	}
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		for _, ev := range paths {
			h(ev)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i, ev := range paths {
		ev.IsWithdraw = true
		ev.EVPN.NextHop = "" // withdrawal identity does not need MP_REACH
		a.Apply(ev)
		a.Apply(ev)
		want := 1
		if i == len(paths)-1 {
			want = 0
		}
		if len(f.esPeers) != want {
			t.Fatalf("withdraw %d removed another path: %v", i, f.esPeers)
		}
	}
	if f.esPeerDeletes != 1 || len(a.evpn.esPaths) != 0 || len(a.evpn.esRefs) != 0 || dfAddr(f, testESI) != "fd00:3::" {
		t.Fatalf("last reference leaked: paths=%v refs=%v deletes=%d", a.evpn.esPaths, a.evpn.esRefs, f.esPeerDeletes)
	}
}

func TestEVPNMembershipNextHopReplacementAndInvalidation(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:9::")
	ev := esPath("65000:1", "192.0.2.1", 1)
	ev.BGPPath = &bgp.EncodedBGPPath{RouteKey: []byte("stable RT4 NLRI")}
	a.Apply(ev)
	ev.EVPN.NextHop = "fd00:4::"
	a.Apply(ev)
	key := esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:4::").As16()}
	if _, ok := f.esPeers[key]; !ok || len(f.esPeers) != 1 || dfAddr(f, testESI) != "fd00:4::" {
		t.Fatalf("next-hop replacement retained old member: %v", f.esPeers)
	}
	ev.EVPN.NextHop = "::ffff:192.0.2.1"
	a.Apply(ev)
	if len(f.esPeers) != 0 || len(a.evpn.esPaths) != 0 || dfAddr(f, testESI) != "fd00:9::" {
		t.Fatalf("invalid replacement retained membership: %v", f.esPeers)
	}
	for _, invalid := range []string{"::", "ff02::1", "fe80::1%eth0", "not-an-ip"} {
		ev.EVPN.NextHop = invalid
		a.Apply(ev)
	}
	if len(f.esPeers) != 0 {
		t.Fatal("invalid member installed")
	}
}

func TestEVPNMembershipMapFailuresRetry(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:3::")
	ev := esPath("65000:1", "192.0.2.1", 1)
	f.esPeerCreateErr = errors.New("map full")
	a.Apply(ev)
	if len(a.evpn.esRefs) != 1 || len(a.evpn.esApplied) != 0 || len(f.esPeers) != 0 {
		t.Fatal("failed create reported applied")
	}
	f.esPeerCreateErr = nil
	a.Apply(ev)
	if len(f.esPeers) != 1 || f.esPeerCreates != 2 {
		t.Fatal("duplicate did not retry create")
	}
	f.esPeerDeleteErr = errors.New("delete failed")
	ev.IsWithdraw = true
	a.Apply(ev)
	if len(a.evpn.esRefs) != 0 || len(a.evpn.esApplied) != 1 || len(f.esPeers) != 1 {
		t.Fatal("failed delete lost retry state")
	}
	f.esPeerDeleteErr = nil
	if err := a.ReplayEVPN(func(bgp.RouteHandler) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(f.esPeers) != 0 || len(a.evpn.esApplied) != 0 {
		t.Fatal("empty replay did not retry delete")
	}
	f.esPeerCreateErr = errors.New("temporary")
	ev.IsWithdraw = false
	a.Apply(ev)
	f.esPeerCreateErr = nil
	a.ReelectDF(testESI)
	if len(f.esPeers) != 1 {
		t.Fatal("ReelectDF did not retry")
	}
}

func TestEVPNMembershipIndependentOfMAC(t *testing.T) {
	a, f := evpnApplier(t)
	ev := esPath("65000:1", "192.0.2.1", 1)
	a.Apply(ev) // no local attachment yet: no invented local ES/DF
	// Recorded, but not written: the data plane consults the members of
	// attached segments only.
	if len(a.evpn.esMembers[testESI]) != 1 || len(f.esPeers) != 0 || len(f.esis) != 0 {
		t.Fatal("RT4 must only populate independent membership")
	}
	mac := &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", MAC: "02:00:00:00:00:01", ESI: testESI}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: mac, IsWithdraw: true})
	if len(a.evpn.esMembers[testESI]) != 1 {
		t.Fatal("RT2 withdraw changed RT4 membership")
	}
	seedLocalEsi(f, testESI, "fd00:3::")
	a.ReelectDF(testESI)
	if dfAddr(f, testESI) != "fd00:2::" || len(f.esPeers) != 1 {
		t.Fatalf("late attach lost membership: peers=%v", f.esPeers)
	}
	// Detaching takes the members out of esi_peer_map again.
	delete(f.esis, testESI)
	a.ReelectDF(testESI)
	if len(f.esPeers) != 0 || len(a.evpn.esMembers[testESI]) != 1 {
		t.Fatalf("detach left members in esi_peer_map or forgot them: peers=%v", f.esPeers)
	}
}

func TestEVPNMembershipPathLimit(t *testing.T) {
	a, f := evpnApplier(t)
	// Populate only the bounded path ledger, avoiding an O(limit²) sequence
	// of map synchronizations in this admission-boundary test.
	peer := esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:2::").As16()}
	for i := 0; i < maxESPaths; i++ {
		ev := esPath("65000:1", "192.0.2.1", uint32(i))
		a.evpn.esPaths[esRouteKey(ev)] = peer
	}
	a.evpn.esRefs[peer] = maxESPaths
	a.evpn.esMembers[testESI] = map[string]struct{}{"fd00:2::": {}}
	a.Apply(esPath("65000:1", "192.0.2.1", maxESPaths))
	if len(a.evpn.esPaths) != maxESPaths || a.evpn.esRefs[peer] != maxESPaths || len(f.esPeers) != 0 {
		t.Fatal("duplicate-member paths bypassed path quota")
	}
	// Existing paths remain replaceable at the limit.
	ev := esPath("65000:1", "192.0.2.1", 0)
	ev.EVPN.NextHop = "fd00:4::"
	a.Apply(ev)
	if _, ok := a.evpn.esMembers[testESI]["fd00:4::"]; len(a.evpn.esPaths) != maxESPaths || !ok {
		t.Fatal("replacement blocked at quota")
	}
}

// foreignESI is the i-th of the segments this PE does not attach.
func foreignESI(i int) [bpf.ESILen]byte {
	return [bpf.ESILen]byte{0, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i), 0x77}
}

// fillForeignSegments records an RT4 for maxTrackedESIs segments this PE does
// not attach, which fills the table.
func fillForeignSegments(a *Applier) {
	for i := 0; i < maxTrackedESIs; i++ {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(foreignESI(i), "fd00:7::1")})
	}
}

// replayRT4s re-applies evs as an EVPN replay from the loc-rib would.
func replayRT4s(t *testing.T, a *Applier, evs ...bgp.RouteEvent) {
	t.Helper()
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error {
		for _, ev := range evs {
			h(ev)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// replayAsks counts the EVPN replays the applier asks the capacity retry for.
func replayAsks(a *Applier) *int {
	n := new(int)
	a.SetCapacityRetry(func(fams []bgp.Family) {
		if len(fams) == 1 && fams[0] == bgp.FamilyEVPN {
			*n++
		}
	})
	return n
}

// The RT4s of other segments fill the table. The RT4 of the segment's other PE
// still enters DF election and esi_peer_map; otherwise both PEs would elect
// themselves and forward BUM to the CE. The table keeps its bound for the
// segments this PE does not attach.
func TestEVPNMembershipLocalSegmentPastTableLimit(t *testing.T) {
	a, f := evpnApplier(t)
	fillForeignSegments(a)
	if len(a.evpn.esMembers) != maxTrackedESIs {
		t.Fatalf("precondition: %d segments tracked", len(a.evpn.esMembers))
	}
	seedLocalEsi(f, testESI, "fd00:3::")
	a.ReelectDF(testESI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")})
	peer := esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:2::").As16()}
	if _, ok := f.esPeers[peer]; !ok || dfAddr(f, testESI) != "fd00:2::" {
		t.Fatalf("RT4 of an attached segment refused at the table limit: DF %s, member written %v", dfAddr(f, testESI), ok)
	}
	if len(f.esPeers) != 1 {
		t.Fatalf("members of segments this PE does not attach written: %d entries", len(f.esPeers))
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(foreignESI(maxTrackedESIs), "fd00:7::1")})
	if _, ok := a.evpn.esMembers[foreignESI(maxTrackedESIs)]; ok {
		t.Fatal("a segment this PE does not attach was tracked past the table limit")
	}
	// The path limit of the table does not hold it either. Only the ledger
	// is filled, as in TestEVPNMembershipPathLimit.
	filler := esPeerKey{esi: foreignESI(0), source: netip.MustParseAddr("fd00:7::1").As16()}
	for i := 0; len(a.evpn.esPaths) < maxESPaths; i++ {
		a.evpn.esPaths[esRouteKey(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(foreignESI(0), "fd00:7::1"),
			Source: bgp.PathSource{PathID: uint32(i + 1)}})] = filler
		a.evpn.esRefs[filler]++
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:1::")})
	if dfAddr(f, testESI) != "fd00:1::" {
		t.Fatalf("RT4 of an attached segment refused at the path limit of the table: DF %s", dfAddr(f, testESI))
	}
	// An attached segment is held to its own limits: paths per member.
	for i := 0; i < maxPathsPerESMember+4; i++ {
		a.Apply(esPath(fmt.Sprintf("65000:%d", i+10), "192.0.2.9", 1))
	}
	if n := a.evpn.esRefs[peer]; n != maxPathsPerESMember {
		t.Fatalf("member of an attached segment holds %d paths, want %d", n, maxPathsPerESMember)
	}
}

// An RT4 refused at the table limit before its segment is attached is not
// kept: attaching the segment asks for an EVPN replay, which takes it in. The
// replay is handed over when the capacity retry is installed later.
func TestEVPNMembershipRefusedRT4TakenInAtAttach(t *testing.T) {
	a, f := evpnApplier(t)
	fillForeignSegments(a)
	ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")}
	a.Apply(ev)
	if _, ok := a.evpn.esMembers[testESI]; ok {
		t.Fatal("precondition: RT4 of a segment not attached taken past the table limit")
	}
	seedLocalEsi(f, testESI, "fd00:3::")
	a.ReelectDF(testESI)
	asks := replayAsks(a)
	if *asks != 1 {
		t.Fatalf("attach after a refused RT4 asked for %d EVPN replays, want 1", *asks)
	}
	replayRT4s(t, a, ev)
	if dfAddr(f, testESI) != "fd00:2::" || len(f.esPeers) != 1 {
		t.Fatalf("replay did not take the refused RT4 in: DF %s, esi_peer_map %v", dfAddr(f, testESI), f.esPeers)
	}
	// Nothing refused since: attaching another segment asks for nothing.
	seedLocalEsi(f, foreignESI(0), "fd00:3::")
	a.ReelectDF(foreignESI(0))
	if *asks != 1 {
		t.Fatalf("attach with nothing refused asked for a replay (%d)", *asks)
	}
}

// A segment with the most members it may have refuses a new address of one of
// them while the old one is still held (say until End-of-RIB after a restart).
// Removing the old one asks for an EVPN replay, which takes the new one in.
func TestEVPNMembershipMemberCapRetriedWhenRoomReturns(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:ff::1")
	asks := replayAsks(a)
	var evs []bgp.RouteEvent
	for i := 0; i < maxMembersPerESI; i++ {
		ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, fmt.Sprintf("fd00:10::%x", i+1))}
		a.Apply(ev)
		evs = append(evs, ev)
	}
	moved := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")}
	moved.EVPN.RD = "65000:2" // the new address comes in another NLRI
	a.Apply(moved)
	if _, ok := a.evpn.esMembers[testESI]["fc00::1"]; ok || *asks != 0 {
		t.Fatalf("precondition: new address taken past the member limit (asks %d)", *asks)
	}
	old := evs[0]
	old.IsWithdraw = true
	a.Apply(old)
	if *asks != 1 {
		t.Fatalf("room on the segment asked for %d EVPN replays, want 1", *asks)
	}
	replayRT4s(t, a, append(evs[1:], moved)...)
	peer := esPeerKey{esi: testESI, source: netip.MustParseAddr("fc00::1").As16()}
	if _, ok := f.esPeers[peer]; !ok || dfAddr(f, testESI) != "fc00::1" {
		t.Fatalf("replay did not take the new address in: DF %s", dfAddr(f, testESI))
	}
}

// Only a removal that frees room on the segment asks for the replay. Each
// member comes from two route reflectors: the first withdrawal of a member
// leaves it one path and frees no member slot, so it asks for nothing (else
// every withdrawal on a segment kept over its limits would cost a replay that
// refuses again); the second frees the slot. The same holds for the paths of
// one member.
func TestEVPNMembershipReplayOnlyWhenRoomFreed(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:ff::1")
	asks := replayAsks(a)
	viaRR := func(pe, rr string) bgp.RouteEvent {
		r := rt4(testESI, pe)
		r.IPAddr = pe
		return bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, Source: bgp.PathSource{Peer: netip.MustParseAddr(rr)}}
	}
	for i := 0; i < maxMembersPerESI; i++ {
		pe := fmt.Sprintf("fd00:10::%x", i+1)
		a.Apply(viaRR(pe, "192.0.2.1"))
		a.Apply(viaRR(pe, "192.0.2.2"))
	}
	a.Apply(viaRR("fc00::1", "192.0.2.1"))
	if _, ok := a.evpn.esMembers[testESI]["fc00::1"]; ok || *asks != 0 {
		t.Fatalf("precondition: a member taken past the member limit (asks %d)", *asks)
	}
	for i, rr := range []string{"192.0.2.1", "192.0.2.2"} {
		w := viaRR("fd00:10::1", rr)
		w.IsWithdraw = true
		a.Apply(w)
		if *asks != i {
			t.Fatalf("withdrawal %d of a member's two paths asked for %d replays, want %d", i+1, *asks, i)
		}
	}
	// The paths of one member: a 9th path is refused, and only a withdrawal
	// of that member's own paths makes room for it.
	withRD := func(rd string) bgp.RouteEvent {
		ev := viaRR("fc00::1", "192.0.2.1")
		ev.EVPN.RD = rd
		return ev
	}
	for i := 0; i <= maxPathsPerESMember; i++ {
		a.Apply(withRD(fmt.Sprintf("65000:%d", i+10)))
	}
	peer := esPeerKey{esi: testESI, source: netip.MustParseAddr("fc00::1").As16()}
	if n := a.evpn.esRefs[peer]; n != maxPathsPerESMember {
		t.Fatalf("precondition: the member holds %d paths, want %d", n, maxPathsPerESMember)
	}
	*asks = 0
	w := viaRR("fd00:10::2", "192.0.2.1")
	w.IsWithdraw = true
	a.Apply(w)
	if *asks != 0 {
		t.Fatalf("a withdrawal of another member's path asked for %d replays, want 0", *asks)
	}
	w = withRD("65000:10")
	w.IsWithdraw = true
	a.Apply(w)
	if *asks != 1 {
		t.Fatalf("a withdrawal under the member's path limit asked for %d replays, want 1", *asks)
	}
}

// A refusal on an attached segment outlives detaching it: room that comes back
// while it is detached asks for nothing, and attaching it again asks for the
// replay.
func TestEVPNMembershipRefusalSurvivesDetach(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:ff::1")
	asks := replayAsks(a)
	var evs []bgp.RouteEvent
	for i := 0; i < maxMembersPerESI; i++ {
		ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, fmt.Sprintf("fd00:10::%x", i+1))}
		a.Apply(ev)
		evs = append(evs, ev)
	}
	moved := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fc00::1")}
	moved.EVPN.RD = "65000:2"
	a.Apply(moved)
	delete(f.esis, testESI)
	a.ReelectDF(testESI)
	old := evs[0]
	old.IsWithdraw = true
	a.Apply(old)
	if *asks != 0 {
		t.Fatalf("room on a detached segment asked for %d replays", *asks)
	}
	seedLocalEsi(f, testESI, "fd00:ff::1")
	a.ReelectDF(testESI)
	if *asks != 1 {
		t.Fatalf("attaching after a refusal asked for %d EVPN replays, want 1", *asks)
	}
	replayRT4s(t, a, append(evs[1:], moved)...)
	if dfAddr(f, testESI) != "fc00::1" {
		t.Fatalf("replay did not take the refused address in: DF %s", dfAddr(f, testESI))
	}
}

// A segment taken in past the table limits because it was attached is
// forgotten when it is detached while the table is over them, so attaching
// and detaching segments cannot grow the table without bound. Attaching it
// again asks for the replay that takes it back in.
func TestEVPNMembershipDetachOverLimitForgets(t *testing.T) {
	a, f := evpnApplier(t)
	fillForeignSegments(a)
	seedLocalEsi(f, testESI, "fd00:3::")
	ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")}
	a.Apply(ev)
	if len(a.evpn.esMembers) != maxTrackedESIs+1 {
		t.Fatalf("precondition: %d segments tracked", len(a.evpn.esMembers))
	}
	asks := replayAsks(a)
	delete(f.esis, testESI)
	a.ReelectDF(testESI)
	if _, ok := a.evpn.esMembers[testESI]; ok || len(a.evpn.esMembers) != maxTrackedESIs || len(f.esPeers) != 0 {
		t.Fatalf("detached segment kept past the table limit: %d tracked, %d written", len(a.evpn.esMembers), len(f.esPeers))
	}
	seedLocalEsi(f, testESI, "fd00:3::")
	a.ReelectDF(testESI)
	if *asks != 1 {
		t.Fatalf("attaching again asked for %d EVPN replays, want 1", *asks)
	}
	replayRT4s(t, a, ev)
	if dfAddr(f, testESI) != "fd00:2::" {
		t.Fatalf("replay did not take the segment back in: DF %s", dfAddr(f, testESI))
	}
}

// A read of esi_map that fails keeps what was read before. The next RT4 of the
// segment, a duplicate included as a replay delivers it, reads again, so the
// attachment and esi_peer_map come back in line.
func TestEVPNMembershipFailedAttachmentReadRecovers(t *testing.T) {
	a, f := evpnApplier(t)
	ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")}
	a.Apply(ev)
	seedLocalEsi(f, testESI, "fd00:3::")
	f.esiGetErr = errors.New("transient")
	a.ReelectDF(testESI)
	f.esiGetErr = nil
	if len(f.esPeers) != 0 {
		t.Fatal("precondition: members written without reading the attachment")
	}
	replayRT4s(t, a, ev)
	if len(f.esPeers) != 1 || dfAddr(f, testESI) != "fd00:2::" {
		t.Fatalf("replay after a failed read: esi_peer_map %v, DF %s", f.esPeers, dfAddr(f, testESI))
	}
	// A failed read on an attached segment keeps its members.
	f.esiGetErr = errors.New("transient")
	a.ReelectDF(testESI)
	f.esiGetErr = nil
	if len(f.esPeers) != 1 {
		t.Fatal("a failed read took the members of an attached segment out")
	}
}

// An RT4 refused before its segment was attached is owed a replay by the first
// read that sees the segment attached: here not es create's, which failed,
// but that of the next RT4 of the segment.
func TestEVPNMembershipRefusedRT4ReplayedAfterFailedAttachRead(t *testing.T) {
	a, f := evpnApplier(t)
	fillForeignSegments(a)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")})
	asks := replayAsks(a)
	seedLocalEsi(f, testESI, "fd00:3::")
	f.esiGetErr = errors.New("transient")
	a.ReelectDF(testESI)
	f.esiGetErr = nil
	if *asks != 0 {
		t.Fatalf("precondition: a failed read asked for %d replays", *asks)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:4::")})
	if *asks != 1 {
		t.Fatalf("the first read that saw the segment attached asked for %d EVPN replays, want 1", *asks)
	}
}

// A write of the operator that failed, with no election while it was in
// flight, follows esi_map like ReelectDF but elects nothing, so a DF the
// operator set is left as it is.
//
// Nor does it ask for a replay, which would elect, unless the segment is newly
// attached: an RT4 of another segment refused at the table limit does not
// make a failed write of an attached segment replay the routes.
func TestEVPNMembershipFailedWriteDoesNotElect(t *testing.T) {
	a, f := evpnApplier(t)
	failedWrite := func() {
		if err := a.WriteOperatorES(testESI, func() error { return errors.New("save failed") }); err == nil {
			t.Fatal("the failed write's error is lost")
		}
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2::")})
	seedLocalEsi(f, testESI, "fd00:3::")
	f.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:9::").As16()
	failedWrite()
	if len(f.esPeers) != 1 || dfAddr(f, testESI) != "fd00:9::" {
		t.Fatalf("failed write: esi_peer_map %v, DF %s (want the operator's fd00:9::)", f.esPeers, dfAddr(f, testESI))
	}
	fillForeignSegments(a)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(foreignESI(maxTrackedESIs), "fd00:7::1")})
	asks := replayAsks(a)
	failedWrite()
	if *asks != 0 || dfAddr(f, testESI) != "fd00:9::" {
		t.Fatalf("failed write of an attached segment asked for %d replays, DF %s", *asks, dfAddr(f, testESI))
	}
}

// A failed esi_peer_map write asks for the tracked pass, and that pass
// writes it: no other RT4 of the segment, ReelectDF or replay may come.
func TestEVPNMembershipTrackedPassRetriesFailedWrites(t *testing.T) {
	a, f := evpnApplier(t)
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	seedLocalEsi(f, testESI, "fd00:3::")
	ev := esPath("65000:1", "192.0.2.1", 1)
	f.esPeerCreateErr = errors.New("create failed")
	a.Apply(ev)
	if asked == 0 {
		t.Fatal("a failed create did not ask for the tracked pass")
	}
	if err := a.ReconcileTracked(); err == nil {
		t.Error("the tracked pass reported no failure while the create still fails")
	}
	f.esPeerCreateErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if len(f.esPeers) != 1 || len(a.evpn.esOwed) != 0 {
		t.Fatalf("the tracked pass did not write the member: peers=%v owed=%v", f.esPeers, a.evpn.esOwed)
	}

	asked = 0
	f.esPeerDeleteErr = errors.New("delete failed")
	ev.IsWithdraw = true
	a.Apply(ev)
	if asked == 0 {
		t.Fatal("a failed delete did not ask for the tracked pass")
	}
	f.esPeerDeleteErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if len(f.esPeers) != 0 || len(a.evpn.esApplied) != 0 || len(a.evpn.esOwed) != 0 {
		t.Fatalf("the tracked pass did not delete the member: peers=%v applied=%v owed=%v", f.esPeers, a.evpn.esApplied, a.evpn.esOwed)
	}
}

// esOutOfLine walks every peer the ledgers know and returns those whose
// esi_peer_map entry is not as wanted: what a sync of all segments would
// write.
func esOutOfLine(a *Applier) map[esPeerKey]struct{} {
	out := map[esPeerKey]struct{}{}
	check := func(peer esPeerKey) {
		_, applied := a.evpn.esApplied[peer]
		wanted := a.esPeerWanted(peer)
		if applied && !wanted && !a.esEarlierLocked(peer) || !applied && wanted {
			out[peer] = struct{}{}
		}
	}
	for peer := range a.evpn.esApplied {
		check(peer)
	}
	for peer := range a.evpn.esRefs {
		check(peer)
	}
	for esi, h := range a.evpn.esHeld {
		for src := range h.cands {
			check(esPeerKey{esi: esi, source: src})
		}
	}
	return out
}

// The owed peers are those a walk of every segment finds out of line, after
// every step of a random sequence of RT4s, attachments, failed writes, holds
// and tracked passes, so syncing the event's segment and the owed peers is
// as good as syncing all.
func TestEVPNMembershipOwedMatchesAFullWalk(t *testing.T) {
	esis := [][bpf.ESILen]byte{{0, 1}, {0, 2}, {0, 3}}
	pes := []string{"fd00:1::", "fd00:2::", "fd00:3::"}
	for seed := range int64(40) {
		rng := rand.New(rand.NewPCG(uint64(seed), 1))
		fh := newFakeHeadend()
		// The earlier run left a member of each segment; the third is
		// neither attached nor held.
		for i, esi := range esis {
			if i < 2 {
				seedLocalEsi(fh, esi, "fd00:9::")
			}
			fh.esPeers[esPeerKey{esi: esi, source: netip.MustParseAddr(pes[i]).As16()}] = struct{}{}
		}
		a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
		a.KeepEarlierDF(esis[:2])
		for step := range 300 {
			esi := esis[rng.IntN(len(esis))]
			var op string
			switch n := rng.IntN(10); {
			case n < 5:
				r := rt4(esi, pes[rng.IntN(len(pes))])
				r.RD = fmt.Sprintf("65000:%d", rng.IntN(2))
				ev := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r, Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}, IsWithdraw: rng.IntN(3) == 0}
				op = fmt.Sprintf("RT4 %v %s %s withdraw=%v", esi, r.RD, r.NextHop, ev.IsWithdraw)
				a.Apply(ev)
			case n == 5:
				if _, ok := fh.esis[esi]; ok {
					delete(fh.esis, esi)
				} else {
					seedLocalEsi(fh, esi, "fd00:9::")
				}
				op = fmt.Sprintf("es create/delete %v", esi)
				a.ReelectDF(esi)
			case n == 6:
				fh.esPeerCreateErr, fh.esPeerDeleteErr = nil, nil
				if rng.IntN(2) == 0 {
					fh.esPeerCreateErr = errors.New("create failed")
				}
				if rng.IntN(2) == 0 {
					fh.esPeerDeleteErr = errors.New("delete failed")
				}
				op = "write failures changed"
			case n == 7 && rng.IntN(20) == 0:
				// Rare: it ends every hold, and the holds are under test.
				op = "End-of-RIB"
				a.EVPNEndOfRIB()
			default:
				op = "tracked pass"
				_ = a.ReconcileTracked()
			}
			a.evpn.esMu.Lock()
			want := esOutOfLine(a)
			got := maps.Clone(a.evpn.esOwed)
			applied := maps.Clone(a.evpn.esApplied)
			a.evpn.esMu.Unlock()
			if !maps.Equal(got, want) {
				t.Fatalf("seed %d step %d (%s): owed %v, a full walk finds %v", seed, step, op, got, want)
			}
			if !maps.Equal(applied, fh.esPeers) {
				t.Fatalf("seed %d step %d (%s): applied %v, esi_peer_map %v", seed, step, op, applied, fh.esPeers)
			}
		}
	}
}

func TestRT4OriginsIndependent(t *testing.T) {
	a, f := evpnApplier(t)
	local := netip.MustParseAddr("2001:db8::1")
	seedLocalEsi(f, testESI, local.String())
	x, y, z := esPath("1:1", "192.0.2.1", 1), esPath("1:2", "192.0.2.1", 2), esPath("1:3", "192.0.2.1", 3)
	x.EVPN.IPAddr = "192.0.2.5"
	z.EVPN.NextHop = ""
	check := func(want string, peers int) {
		t.Helper()
		if got := fmt.Sprint(a.evpn.esOrigins.candidates(testESI, local)); got != want || len(f.esPeers) != peers {
			t.Fatalf("origins %s, peers %v", got, f.esPeers)
		}
	}
	for _, ev := range []bgp.RouteEvent{x, y, z, x} {
		a.Apply(ev)
	}
	check("[192.0.2.5 2001:db8::1 fd00:2::]", 1)
	x.EVPN.NextHop = "fd00:5::"
	a.Apply(x)
	check("[192.0.2.5 2001:db8::1 fd00:2::]", 2)
	for _, ev := range []bgp.RouteEvent{x, y, z} {
		ev.IsWithdraw = true
		ev.EVPN.NextHop = ""
		a.Apply(ev)
		if ev.EVPN == y.EVPN {
			check("[2001:db8::1 fd00:2::]", 0)
		}
	}
	check("[2001:db8::1]", 0)
	if a.evpn.esOrigins.paths != 0 {
		t.Fatal("origin paths leaked")
	}
}
