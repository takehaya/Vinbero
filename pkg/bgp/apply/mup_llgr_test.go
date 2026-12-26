package apply

import (
	"fmt"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// stale is ev as the path that peer goes on announcing under LLGR.
func stale(ev bgp.RouteEvent) bgp.RouteEvent { return fromPath(ev, ev.Source, true, false) }

// A session that turns LLGR_STALE gives the downlink entry it shares with a
// fresh session of another RD to that one (RFC 9494 §4.4), however it came
// to hold it, and the fresh one keeps it when the stale one is fresh again.
func TestApplyMUP_T1ST_StaleSessionGivesTheEntryToAFreshOne(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)
	d.Apply(dupT1ST("65100:1", 0x100, false))
	d.Apply(dupT1ST("65100:2", 0x200, false))
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:1") {
		t.Fatalf("downlink owner %q, want the first session 65100:1", owner)
	}
	d.Apply(stale(dupT1ST("65100:1", 0x100, false)))
	if owner, teid := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:2") || teid != 0x200 {
		t.Fatalf("after 65100:1 turned stale the downlink = %q TEID %#x, want 65100:2 TEID 0x200", owner, teid)
	}
	d.Apply(dupT1ST("65100:1", 0x100, false))
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("after 65100:1 was fresh again the downlink owner = %q, want 65100:2 to keep it", owner)
	}
	d.noFailure(t)
}

// When the session holding a downlink entry goes, a fresh waiting session
// takes it before a stale one of a lower RD.
func TestApplyMUP_T1ST_FreshWaitingSessionBeforeAStaleOne(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)
	d.Apply(dupT1ST("65100:50", 0x50, false))
	d.Apply(stale(dupT1ST("65100:2", 0x2, false)))
	d.Apply(dupT1ST("65100:3", 0x3, false))
	d.Apply(dupT1ST("65100:50", 0x50, true))
	if owner, _ := downlinkTEID(t, fh); owner != bpf.OwnerBGPMUP(65000, "65100:3") {
		t.Fatalf("downlink owner %q, want the fresh 65100:3", owner)
	}
	d.noFailure(t)
}

// The uplink entry and its gate reference go the same way.
func TestApplyMUP_T2ST_StaleSessionGivesTheEntryToAFreshOne(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	d.Apply(dupT2ST("65100:1", false))
	d.Apply(dupT2ST("65100:2", false))
	d.Apply(stale(dupT2ST("65100:1", false)))
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("after 65100:1 turned stale the uplink owner = %q, want 65100:2", got)
	}
	if n := d.mupGateRefs[mupGateKey{vrf: 0, prefix: "192.0.2.100/32"}]; n != 1 {
		t.Errorf("gate references = %d, want 1", n)
	}
	d.Apply(dupT2ST("65100:1", false))
	if got := dp.uplinkOwner("192.0.2.100", 0x100, 32); got != bpf.OwnerBGPMUP(65000, "65100:2") {
		t.Fatalf("after 65100:1 was fresh again the uplink owner = %q, want 65100:2 to keep it", got)
	}
	d.noFailure(t)
}

// Of two ISDs of the same prefix length, a fresh one resolves a downlink
// before a stale one, whatever their SIDs; a stale ISD of a longer prefix
// still wins over a fresh one of a shorter prefix.
func TestApplyMUP_ISD_StaleLastAmongEqualPrefixes(t *testing.T) {
	const ue = "10.1.0.1/32"
	sidOf := func(fh *fakeHeadend) string {
		e := fh.v4created[ue]
		if e == nil {
			t.Fatal("no downlink")
		}
		d := e.DstAddr
		return netip.AddrFrom16([16]byte{d[0], d[1], d[2], d[3], d[4], d[5]}).String()
	}
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(stale(mupISD("65000:1", "203.0.113.0/24", "fd00:2:a::", bgp.SIDStructure{})))
	a.Apply(mupISD("65000:2", "203.0.113.0/24", "fd00:2:b::", bgp.SIDStructure{}))
	a.Apply(mupT1ST("65000:100", ue, "203.0.113.5", 0x100, 9, ""))
	if got := sidOf(fh); got != "fd00:2:b::" {
		t.Fatalf("downlink SID %s, want the fresh ISD's fd00:2:b::", got)
	}
	a.Apply(mupISD("65000:3", "203.0.0.0/16", "fd00:2:c::", bgp.SIDStructure{}))
	a.Apply(stale(mupISD("65000:4", "203.0.113.0/25", "fd00:2:d::", bgp.SIDStructure{})))
	if got := sidOf(fh); got != "fd00:2:d::" {
		t.Fatalf("downlink SID %s, want the longest match fd00:2:d::, stale or not", got)
	}
}

// Of two DSDs of the same segment id, a fresh one resolves an uplink before
// a stale one, whatever their SIDs.
func TestApplyMUP_DSD_StaleLastAmongEqualSegmentIDs(t *testing.T) {
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(stale(mupDSD("65000:1", "192.0.2.1", 7, 0, "fd00:3:3:a::")))
	a.Apply(mupDSD("65000:2", "192.0.2.2", 7, 0, "fd00:3:3:b::"))
	a.Apply(mupT2ST("65000:100", "192.0.2.100", 0x100, 32, 7, 0, ""))
	e := fh.mupUplink[mupUplinkKey{0, "192.0.2.100", 0x100, 32}]
	if e == nil {
		t.Fatal("no uplink")
	}
	if got := netip.AddrFrom16(e.DstAddr).String(); got != "fd00:3:3:b::" {
		t.Fatalf("uplink SID %s, want the fresh DSD's fd00:3:3:b::", got)
	}
}

// Of two T2STs of the same TEID prefix length, the GTP4 source embed takes
// the anchor from a fresh one before a stale one, whatever their endpoints.
func TestApplyMUP_T1ST_GTP4AnchorStaleLastAmongEqualPrefixes(t *testing.T) {
	const (
		rd = "65000:100"
		ue = "10.1.0.1/32"
	)
	fh := newFakeHeadend()
	a := newMUPApplierWithGTP4Src(t, fh, rd, "::/0")
	a.Apply(mupAnchorT1ST(rd, ue, "172.16.1.1", 0x100))
	a.Apply(stale(mupAnchorT2ST(rd, "172.16.0.1", 0x100, 32)))
	a.Apply(mupAnchorT2ST(rd, "172.16.0.2", 0x100, 32))
	if got, want := fh.v4created[ue].SrcAddr, netip.MustParseAddr("ac10:2::").As16(); got != want {
		t.Fatalf("src = %v, want the fresh anchor 172.16.0.2 embedded", netip.AddrFrom16(got))
	}
	a.Apply(mupAnchorT2ST(rd, "172.16.0.1", 0x100, 32))
	if got, want := fh.v4created[ue].SrcAddr, netip.MustParseAddr("ac10:1::").As16(); got != want {
		t.Fatalf("src = %v, want 172.16.0.1 again once it is fresh", netip.AddrFrom16(got))
	}
}

// A binding change that leaves a T2ST only its LLGR_STALE path ranks it
// below a fresh T2ST of the same TEID prefix length as the GTP4 anchor.
func TestApplyMUP_T1ST_GTP4AnchorAfterABindingChangeLeavesOnlyAStalePath(t *testing.T) {
	const (
		rd = "65000:100"
		ue = "10.1.0.1/32"
	)
	pfx, err := vrfbgp.ParseMUPGTP4SourcePrefix("::/0", rd)
	if err != nil {
		t.Fatal(err)
	}
	bind := func(vm *vrfbgp.Manager, rts ...string) {
		pol := vrfbgp.FamilyPolicy{}
		for _, rt := range rts {
			pol.RouteTargets = append(pol.RouteTargets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionImport})
		}
		if err := vm.Bind(vrfbgp.Binding{VRFName: "vrf-a", RD: rd, MupGTP4SourcePrefix: pfx,
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{bgp.FamilyMUPIPv4: pol}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	vm := vrfbgp.NewManager()
	bind(vm, "100:1", "100:2")
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	withRT := func(ev bgp.RouteEvent, rt string) bgp.RouteEvent {
		ev.MUP.RTs = []string{rt}
		return ev
	}
	a.Apply(withRT(mupAnchorT1ST(rd, ue, "172.16.1.1", 0x100), "100:2"))
	a.Apply(fromPath(withRT(mupAnchorT2ST(rd, "172.16.0.1", 0x100, 32), "100:1"), mupRR1, false, false))
	a.Apply(fromPath(withRT(mupAnchorT2ST(rd, "172.16.0.1", 0x100, 32), "100:2"), mupRR2, true, false))
	a.Apply(withRT(mupAnchorT2ST(rd, "172.16.0.2", 0x100, 32), "100:2"))
	id, _ := vm.VRF().IDForName("vrf-a")
	src := func() netip.Addr { return netip.AddrFrom16(fh.v4created[fakeHeadendKey(id, ue)].SrcAddr) }
	if got := src(); got != netip.MustParseAddr("ac10:1::") {
		t.Fatalf("src = %v, want 172.16.0.1 embedded while its fresh path is there", got)
	}
	bind(vm, "100:2")
	a.ReconcileMUPUplinkInstances()
	if got := src(); got != netip.MustParseAddr("ac10:2::") {
		t.Fatalf("src = %v, want the fresh 172.16.0.2 once 172.16.0.1 has only its stale path", got)
	}
}

// A stale session keeps the entry while the fresh session that would take
// it has no source to write it with: the key is not left without an entry.
func TestApplyMUP_StaleSessionKeepsTheEntryWhileTheFreshOneCannotWrite(t *testing.T) {
	for _, uplink := range []bool{false, true} {
		dp := newMUPOwnedUplinkFake()
		lm := testLocatorManager(t)
		a := NewApplier(dp, lm, vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		a.SetTrackedRetry(func() {})
		ev := func(rd string) bgp.RouteEvent {
			if uplink {
				return dupT2ST(rd, false)
			}
			return dupT1ST(rd, 0x100, false)
		}
		owner := func() bpf.OwnerTag {
			if uplink {
				return dp.uplinkOwner("192.0.2.100", 0x100, 32)
			}
			o, _ := downlinkTEID(t, dp.fakeHeadend)
			return o
		}
		a.Apply(ev("65100:1"))
		if err := lm.Delete("LOC1", true); err != nil {
			t.Fatalf("delete locator: %v", err)
		}
		a.Apply(stale(ev("65100:1")))
		a.Apply(ev("65100:2"))
		_ = a.ReconcileTracked()
		if got := owner(); got != bpf.OwnerBGPMUP(65000, "65100:1") {
			t.Errorf("uplink=%v: entry owner %q while the fresh session has no source locator, want the stale 65100:1 to keep it", uplink, got)
		}
	}
}

// A fresh session installed in another VRF that moves to the stale
// session's entry takes it, also while the source locator is missing: it
// writes with the source it was written with before.
func TestApplyMUP_StaleSessionGivesTheEntryToAFreshOneMovingInWithoutLocator(t *testing.T) {
	for _, uplink := range []bool{false, true} {
		dp := newMUPOwnedUplinkFake()
		vm := vrfbgp.NewManager()
		rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:1"}, "vrf-b": {"100:2"}})
		vrfA, _ := vm.VRF().IDForName("vrf-a")
		lm := testLocatorManager(t)
		a := NewApplier(dp, lm, vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
		a.SetTrackedRetry(func() {})
		ev := func(rd, rt string) bgp.RouteEvent {
			if uplink {
				return withRTs(dupT2ST(rd, false), rt)
			}
			return withRTs(dupT1ST(rd, 0x100, false), rt)
		}
		owner := func() bpf.OwnerTag {
			if uplink {
				return dp.uplinkOwnerIn(vrfA, "192.0.2.100", 0x100, 32)
			}
			return dp.v4owners[fakeHeadendKey(vrfA, "10.1.0.1/32")]
		}
		a.Apply(ev("65100:1", "100:1"))
		a.Apply(ev("65100:2", "100:2"))
		a.Apply(stale(ev("65100:1", "100:1")))
		if err := lm.Delete("LOC1", true); err != nil {
			t.Fatalf("delete locator: %v", err)
		}
		rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:1", "100:2"}, "vrf-b": {"100:9"}})
		a.ReconcileMUPUplinkInstances()
		if got := owner(); got != bpf.OwnerBGPMUP(65000, "65100:2") {
			t.Errorf("uplink=%v: entry in vrf-a owned by %q, want the fresh 65100:2 that moved in", uplink, got)
		}
	}
}

// All contenders are stale, so a refresh has exactly the same slot work
// as when all are fresh. Sorting a new copy of the group per contender
// adds at least one allocation for every RD.
func TestApplyMUP_StaleUplinkRefreshDoesNotSortPerSession(t *testing.T) {
	const n = 32
	refresh := func(llgr bool) float64 {
		d := newDupRDApplier(t, newMUPOwnedUplinkFake())
		var ev bgp.RouteEvent
		for i := range n {
			ev = dupT2ST(fmt.Sprintf("65100:%d", i+1), false)
			ev.LLGRStale = llgr
			d.Apply(ev)
		}
		return testing.AllocsPerRun(5, func() { d.Apply(ev) })
	}
	fresh, staleAllocs := refresh(false), refresh(true)
	if staleAllocs >= fresh+n {
		t.Fatalf("refresh allocations for %d RDs: fresh %.0f, stale %.0f", n, fresh, staleAllocs)
	}
}
