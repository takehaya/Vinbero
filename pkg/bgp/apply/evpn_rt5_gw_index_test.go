package apply

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func gwIndexHostRT2(host, peer int, withdraw bool) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:     bgp.FamilyEVPN,
		IsWithdraw: withdraw,
		Source:     bgp.PathSource{Peer: netip.AddrFrom4([4]byte{192, 0, 2, byte(peer)})},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", RTs: []string{"65000:500"},
			MAC:       fmt.Sprintf("02:00:00:00:%02x:%02x", host>>8, host&0xff),
			IPAddr:    fmt.Sprintf("10.1.%d.%d", host>>8, host&0xff),
			L3SRv6SID: "fd00:1:1:1::", NextHop: "fd00::1",
		},
	}
}

func gwIndexRT5(prefix, gw string) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", RTs: []string{"65000:500"},
			Prefix: prefix, GWIPAddr: gw, NextHop: "fd00::1",
		},
	}
}

// The host RT2s of a fabric, a path each from several route reflectors, must
// neither take the room of the RT2s a GW-IP RT5 waits for nor make every host
// withdrawal replay the EVPN rib.
func TestEVPNRT5_HostRT2sNeitherFillGatewayIndexNorReplayPerWithdrawal(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	replays := 0
	a.SetCapacityRetry(func(f []bgp.Family) {
		if slices.Contains(f, bgp.FamilyEVPN) {
			replays++
		}
	})
	// More paths than either RT2 bound, fewer hosts than the destinations
	// the host routes may take.
	const peers = 3
	const hosts = maxRT5GWRT2/peers + 64
	deliver := func(from int) {
		for h := from; h < hosts; h++ {
			for p := 1; p <= peers; p++ {
				a.Apply(gwIndexHostRT2(h, p, false))
			}
		}
	}
	deliver(0)

	// Hosts go away. A replay asked for delivers the rib again.
	for h := range 5 {
		before := replays
		for p := 1; p <= peers; p++ {
			a.Apply(gwIndexHostRT2(h, p, true))
		}
		if replays > before {
			deliver(5)
		}
	}
	if replays != 0 {
		t.Fatalf("5 host withdrawals asked for %d replays of the EVPN rib, want none", replays)
	}

	// A host that is kept resolves an RT5 at once, without a replay: its
	// paths were not dropped. The RT5 goes and comes back, and its gateway's
	// paths, kept as spare ones meanwhile, resolve it again at once.
	a.Apply(gwIndexRT5("10.88.0.0/24", "10.1.0.10"))
	if fh.v4created["10.88.0.0/24"] == nil || replays != 0 {
		t.Fatalf("RT5 via a kept host: installed %v, %d replays; want installed, none", fh.v4created["10.88.0.0/24"] != nil, replays)
	}
	withdrawn := gwIndexRT5("10.88.0.0/24", "10.1.0.10")
	withdrawn.IsWithdraw = true
	a.Apply(withdrawn)
	if fh.v4created["10.88.0.0/24"] != nil {
		t.Fatal("withdrawn RT5 still installed")
	}
	a.Apply(gwIndexRT5("10.88.0.0/24", "10.1.0.10"))
	if fh.v4created["10.88.0.0/24"] == nil || replays != 0 {
		t.Fatalf("RT5 advertised again: installed %v, %d replays; want installed, none", fh.v4created["10.88.0.0/24"] != nil, replays)
	}

	// The RT2s of the last host were dropped. An RT5 that waits for it asks
	// for a replay, which brings them in.
	last := hosts - 1
	a.Apply(gwIndexRT5("10.89.0.0/24", fmt.Sprintf("10.1.%d.%d", last>>8, last&0xff)))
	if fh.v4created["10.89.0.0/24"] != nil {
		t.Fatal("RT5 installed before its gateway RT2 was delivered again")
	}
	if replays != 1 {
		t.Fatalf("RT5 waiting for a dropped gateway asked for %d replays, want 1", replays)
	}
	for p := 1; p <= peers; p++ {
		a.Apply(gwIndexHostRT2(last, p, false))
	}
	if fh.v4created["10.89.0.0/24"] == nil {
		t.Fatal("RT5 not installed after the replay delivered its gateway RT2")
	}
	if replays != 1 {
		t.Fatalf("replays = %d after the gateway arrived, want 1", replays)
	}
}

// An RT2 no VRF imports cannot resolve a gateway and takes no room.
func TestEVPNRT5_GatewayIndexKeepsOnlyImportedRT2s(t *testing.T) {
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := vm.Bind(vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for h := range 16 {
		a.Apply(gwIndexHostRT2(h, 1, false)) // RT 65000:500, imported nowhere
	}
	if n := len(a.rt5GW.rt2ByKey); n != 0 {
		t.Fatalf("gateway index holds %d RT2s no VRF imports, want 0", n)
	}
}

// checkRT5GWIndex checks that the index is consistent and within its bound.
func checkRT5GWIndex(t *testing.T, s *rt5GWState, when string) {
	t.Helper()
	byIP := 0
	for k, tg := range s.rt2ByKey {
		if k.ip != tg.ip || !slices.Contains(s.rt2ByIP[tg.ip], k) {
			t.Fatalf("%s: %v is not indexed by its IP", when, k)
		}
	}
	for ip, keys := range s.rt2ByIP {
		byIP += len(keys)
		if _, spare := s.spareIPs[ip]; spare == s.awaited(ip) {
			t.Fatalf("%s: IP %s awaited %v, in spareIPs %v", when, ip, s.awaited(ip), spare)
		}
	}
	for ip := range s.spareIPs {
		if len(s.rt2ByIP[ip]) == 0 {
			t.Fatalf("%s: spare IP %s has no path", when, ip)
		}
	}
	if byIP != len(s.rt2ByKey) || len(s.rt2ByKey) > maxRT5GWRT2 {
		t.Fatalf("%s: %d paths by IP, %d by key, bound %d", when, byIP, len(s.rt2ByKey), maxRT5GWRT2)
	}
}

// RT5s that come and go over fresh gateway IPs move RT2 paths between awaited
// and spare. The index stays within its bound, an awaited path takes the
// place of a spare one, and a path is refused only when no spare one is left.
func TestRT5GWState_AwaitedPathsTakeThePlaceOfSpareOnes(t *testing.T) {
	s := newRT5GWState()
	ip := func(round, i int) string { return fmt.Sprintf("10.%d.%d.%d", round, i>>8, i&0xff) }
	rk := func(round, i int) vpnRouteKey {
		return vpnRouteKey{family: bgp.FamilyVPNv4, prefix: fmt.Sprintf("172.%d.%d.%d/32", round, i>>8, i&0xff)}
	}
	rt2 := func(gw string) (rt5RT2Key, rt5GWTarget) {
		return rt5RT2Key{rd: "65000:1", mac: "02:00:00:00:00:01", ip: gw}, rt5GWTarget{ip: gw, sid: "fd00:1::"}
	}
	// Each round, RT5s start to wait for fresh IPs, their RT2s arrive, and
	// the RT5s go: the paths become spare and are kept while there is room.
	for round := range 3 {
		for i := range maxRT5PendingGW {
			s.upsertPending(rk(round, i), rt5PendingEntry{gwIP: ip(round, i)})
			if !s.upsertRT2(rt2(ip(round, i))) {
				t.Fatalf("round %d: awaited path %d refused", round, i)
			}
		}
		checkRT5GWIndex(t, s, fmt.Sprintf("round %d awaited", round))
		for i := range maxRT5PendingGW {
			s.deletePending(rk(round, i))
		}
		checkRT5GWIndex(t, s, fmt.Sprintf("round %d spare", round))
	}
	if len(s.rt2ByKey) != maxRT5GWRT2 || len(s.droppedIPs) != maxRT5PendingGW || s.rt2Refused {
		t.Fatalf("after 3 rounds: %d paths, %d dropped IPs, rt2Refused %v; want %d, %d, false",
			len(s.rt2ByKey), len(s.droppedIPs), s.rt2Refused, maxRT5GWRT2, maxRT5PendingGW)
	}
	// An RT5 that waits for a kept IP owes no replay; one that waits for a
	// dropped IP does.
	s.takeReplayOwed()
	s.upsertPending(rk(7, 0), rt5PendingEntry{gwIP: ip(2, 0)})
	if s.takeReplayOwed() {
		t.Fatal("RT5 waiting for a kept gateway owes a replay")
	}
	s.deletePending(rk(7, 0))
	var dropped string
	for d := range s.droppedIPs {
		dropped = d
		break
	}
	s.upsertPending(rk(7, 0), rt5PendingEntry{gwIP: dropped})
	if !s.takeReplayOwed() || len(s.droppedIPs) != 0 {
		t.Fatal("RT5 waiting for a dropped gateway owes no replay, or the dropped IPs are kept")
	}
	s.deletePending(rk(7, 0))
	s.takeReplayOwed()

	// The index is full of spare paths. A spare path is dropped; an RT5 that
	// waits for a kept spare IP finds its path, and goes and comes back
	// without losing it.
	if s.upsertRT2(rt2("10.200.0.1")) {
		t.Fatal("spare path taken into a full index")
	}
	kept := ip(2, 7)
	s.upsertPending(rk(8, 0), rt5PendingEntry{gwIP: kept})
	s.deletePending(rk(8, 0))
	s.upsertPending(rk(8, 0), rt5PendingEntry{gwIP: kept})
	if len(s.rt2ByIP[kept]) != 1 {
		t.Fatalf("gateway %s has %d paths after its RT5 came back, want 1", kept, len(s.rt2ByIP[kept]))
	}
	checkRT5GWIndex(t, s, "flap")
	s.deletePending(rk(8, 0))

	// Awaited paths take the places of the spare ones until none is left.
	for i := range maxRT5PendingGW {
		s.upsertPending(rk(9, i), rt5PendingEntry{gwIP: ip(9, i)})
		for m := range 2 {
			k, tg := rt2(ip(9, i))
			k.mac = fmt.Sprintf("02:00:00:00:01:%02x", m)
			if !s.upsertRT2(k, tg) {
				t.Fatalf("awaited path %d/%d refused while spare ones are left", i, m)
			}
		}
	}
	checkRT5GWIndex(t, s, "all awaited")
	if len(s.spareIPs) != 0 || s.rt2Refused {
		t.Fatalf("%d spare IPs left, rt2Refused %v; want none, false", len(s.spareIPs), s.rt2Refused)
	}
	s.takeReplayOwed()
	k, tg := rt2(ip(9, 0))
	k.mac = "02:00:00:00:02:00"
	if s.upsertRT2(k, tg) || !s.rt2Refused {
		t.Fatal("awaited path taken into an index with no spare path, or refused without recording it")
	}
	// An RT5 goes: its paths become spare, so the refused path has room.
	s.deletePending(rk(9, 1))
	if !s.takeReplayOwed() {
		t.Fatal("room for a refused awaited path owes no replay")
	}
	checkRT5GWIndex(t, s, "after refusal")
}

// A full pending table logs its refusals once until there is room.
func TestEVPNRT5_PendingTableFullLogsOnce(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	rt5 := func(i int) bgp.RouteEvent {
		return gwIndexRT5(fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff), "10.255.255.1")
	}
	for i := range maxRT5PendingGW + 3 {
		a.Apply(rt5(i))
	}
	full := func() int { return logs.FilterMessageSnippet("pending table full").Len() }
	if n := full(); n != 1 {
		t.Fatalf("3 refused RT5s logged %d times, want 1", n)
	}
	gone := rt5(0)
	gone.IsWithdraw = true
	a.Apply(gone)
	a.Apply(rt5(maxRT5PendingGW))
	a.Apply(rt5(maxRT5PendingGW + 1))
	if n := full(); n != 2 {
		t.Fatalf("refusals after room was made logged %d times in all, want 2", n)
	}
}

// More dropped IPs than the record holds: an RT5 for any new gateway IP then
// owes a replay, and an IP dropped twice does not count twice.
func TestRT5GWState_DroppedIPsOverflow(t *testing.T) {
	s := newRT5GWState()
	for i := range maxRT5GWRT2 {
		s.noteDropped(fmt.Sprintf("10.0.%d.%d", i>>8, i&0xff))
	}
	s.noteDropped("10.0.0.0")
	if s.droppedOverflow {
		t.Fatal("an IP dropped again overflows the record")
	}
	s.upsertPending(vpnRouteKey{prefix: "172.16.0.0/24"}, rt5PendingEntry{gwIP: "10.9.9.9"})
	if s.takeReplayOwed() {
		t.Fatal("RT5 for an IP never dropped owes a replay before an overflow")
	}
	s.noteDropped("10.200.0.1")
	if !s.droppedOverflow {
		t.Fatal("no overflow past the record's bound")
	}
	s.upsertPending(vpnRouteKey{prefix: "172.16.1.0/24"}, rt5PendingEntry{gwIP: "10.9.9.8"})
	if !s.takeReplayOwed() || s.droppedOverflow || len(s.droppedIPs) != 0 {
		t.Fatal("RT5 after an overflow owes no replay, or the record is kept")
	}
}
