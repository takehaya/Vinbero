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

// Two route reflectors, rr1 before rr2 in path order (peer address).
var (
	mupRR1 = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")}
	mupRR2 = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::2")}
)

func fromPath(ev bgp.RouteEvent, src bgp.PathSource, stale, withdraw bool) bgp.RouteEvent {
	r := *ev.MUP
	ev.MUP = &r
	ev.Source, ev.LLGRStale, ev.IsWithdraw = src, stale, withdraw
	return ev
}

// mupDownlinkOf is the downlink entry an applier that received only evs
// writes for ue: what a session that is the route of the last of them writes.
func mupDownlinkOf(t *testing.T, ue string, evs ...bgp.RouteEvent) *bpf.HeadendEntry {
	t.Helper()
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	for _, ev := range evs {
		a.Apply(ev)
	}
	e := fh.v4created[ue]
	if e == nil {
		t.Fatalf("no downlink for %s from %d routes alone", ue, len(evs))
	}
	return e
}

// A T1ST received from two route reflectors is one session with two paths:
// the withdraw of one leaves the downlink in place, as the route of the
// other, and only the last withdraw removes it. The path that comes first
// counts, whatever order they arrived in.
func TestApplyMUP_T1ST_KeepsEveryPath(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	isd := mupISD(rd, "172.16.0.0/24", "fd00:a:0:1::", bgp.SIDStructure{})
	via1 := fromPath(mupT1ST(rd, ue, gnb, 0x100, 9, ""), mupRR1, false, false)
	via2 := fromPath(mupT1ST(rd, ue, gnb, 0x200, 9, ""), mupRR2, false, false)
	want1, want2 := mupDownlinkOf(t, ue, isd, via1), mupDownlinkOf(t, ue, isd, via2)
	if *want1 == *want2 {
		t.Fatal("the two paths write the same downlink; the test cannot tell them apart")
	}
	for _, order := range [][2]bgp.RouteEvent{{via1, via2}, {via2, via1}} {
		t.Run(fmt.Sprintf("first from %s", order[0].Source), func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(isd)
			a.Apply(order[0])
			a.Apply(order[1])
			if got := fh.v4created[ue]; got == nil || *got != *want1 {
				t.Fatalf("downlink = %+v, want rr1's %+v", got, want1)
			}
			a.Apply(fromPath(via1, mupRR1, false, true))
			if got := fh.v4created[ue]; got == nil || *got != *want2 {
				t.Fatalf("after rr1's withdraw downlink = %+v, want rr2's %+v", got, want2)
			}
			a.Apply(fromPath(via2, mupRR2, false, true))
			if got := fh.v4created[ue]; got != nil || len(a.mupT1ST) != 0 {
				t.Errorf("after the last withdraw downlink = %+v, %d sessions", got, len(a.mupT1ST))
			}
		})
	}
}

// An advertisement the applier does not install (TEID 0, an unusable gNB,
// no VRF importing it) ends only its own path's route.
func TestApplyMUP_T1ST_RefusedPathLeavesTheOthers(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	isd := mupISD(rd, "172.16.0.0/24", "fd00:a:0:1::", bgp.SIDStructure{})
	via2 := fromPath(mupT1ST(rd, ue, gnb, 0x200, 9, ""), mupRR2, false, false)
	want2 := mupDownlinkOf(t, ue, isd, via2)
	for _, tc := range []struct {
		name string
		edit func(*bgp.MUPRoute)
	}{
		{"TEID 0", func(r *bgp.MUPRoute) { r.TEID = 0 }},
		{"unspecified gNB", func(r *bgp.MUPRoute) { r.Endpoint = "0.0.0.0" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(isd)
			a.Apply(via2)
			a.Apply(fromPath(mupT1ST(rd, ue, gnb, 0x100, 9, ""), mupRR1, false, false))
			refused := fromPath(mupT1ST(rd, ue, gnb, 0x100, 9, ""), mupRR1, false, false)
			tc.edit(refused.MUP)
			a.Apply(refused)
			if got := fh.v4created[ue]; got == nil || *got != *want2 {
				t.Errorf("downlink = %+v, want rr2's %+v", got, want2)
			}
		})
	}
}

// mupUplinkOf is mupDownlinkOf for the uplink entry of endpoint and teid.
func mupUplinkOf(t *testing.T, endpoint string, teid uint32, evs ...bgp.RouteEvent) *bpf.HeadendEntry {
	t.Helper()
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	for _, ev := range evs {
		a.Apply(ev)
	}
	e := fh.mupUplink[mupUplinkKey{0, endpoint, teid, 32}]
	if e == nil {
		t.Fatalf("no uplink for %s from %d routes alone", endpoint, len(evs))
	}
	return e
}

// A T2ST received from two route reflectors keeps its uplink and gate while
// either path is there, as the route of the path that comes first.
func TestApplyMUP_T2ST_KeepsEveryPath(t *testing.T) {
	const (
		rd   = "65100:1"
		upf  = "192.0.2.100"
		teid = uint32(0x100)
	)
	via1 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:c::"), mupRR1, false, false)
	via2 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:d::"), mupRR2, false, false)
	want1, want2 := mupUplinkOf(t, upf, teid, via1), mupUplinkOf(t, upf, teid, via2)
	for _, order := range [][2]bgp.RouteEvent{{via1, via2}, {via2, via1}} {
		t.Run(fmt.Sprintf("first from %s", order[0].Source), func(t *testing.T) {
			fh := newFakeHeadend()
			a := newMUPApplier(t, fh)
			a.Apply(order[0])
			a.Apply(order[1])
			uk := mupUplinkKey{0, upf, teid, 32}
			if got := fh.mupUplink[uk]; got == nil || *got != *want1 {
				t.Fatalf("uplink = %+v, want rr1's %+v", got, want1)
			}
			a.Apply(fromPath(via1, mupRR1, false, true))
			if got := fh.mupUplink[uk]; got == nil || *got != *want2 {
				t.Fatalf("after rr1's withdraw uplink = %+v, want rr2's %+v", got, want2)
			}
			if fh.v4created[upf+"/32"] == nil {
				t.Fatal("the gate went with rr1's withdraw")
			}
			a.Apply(fromPath(via2, mupRR2, false, true))
			if got := fh.mupUplink[uk]; got != nil || len(a.mupT2ST) != 0 || fh.v4created[upf+"/32"] != nil {
				t.Errorf("after the last withdraw uplink = %+v, %d sessions, gate %v", got, len(a.mupT2ST), fh.v4created[upf+"/32"])
			}
		})
	}
}

// An ISD and a DSD received from two route reflectors keep resolving their
// sessions while either path is there, through the path that comes first.
func TestApplyMUP_DiscoveryKeepsEveryPath(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		upf = "192.0.2.100"
	)
	t.Run("ISD", func(t *testing.T) {
		via1 := fromPath(mupISD(rd, "172.16.0.0/24", "fd00:a:0:1::", bgp.SIDStructure{}), mupRR1, false, false)
		via2 := fromPath(mupISD(rd, "172.16.0.0/24", "fd00:a:0:2::", bgp.SIDStructure{}), mupRR2, false, false)
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(via2)
		a.Apply(via1)
		a.Apply(mupT1ST(rd, ue, "172.16.0.1", 0x100, 9, ""))
		assertT1STBase(t, fh, ue, "fd00:a:0:1::")
		a.Apply(fromPath(via1, mupRR1, false, true))
		assertT1STBase(t, fh, ue, "fd00:a:0:2::")
		a.Apply(fromPath(via2, mupRR2, false, true))
		if fh.v4created[ue] != nil {
			t.Error("the downlink stayed after the last ISD path was withdrawn")
		}
	})
	t.Run("DSD", func(t *testing.T) {
		via1 := fromPath(mupDSD(rd, "192.0.2.1", 100, 7, "fd00:3:3:c::"), mupRR1, false, false)
		via2 := fromPath(mupDSD(rd, "192.0.2.1", 100, 7, "fd00:3:3:d::"), mupRR2, false, false)
		fh := newFakeHeadend()
		a := newMUPApplier(t, fh)
		a.Apply(via2)
		a.Apply(via1)
		a.Apply(mupT2ST(rd, upf, 0x100, 32, 100, 7, ""))
		uk := mupUplinkKey{0, upf, 0x100, 32}
		sidOf := func() string {
			e := fh.mupUplink[uk]
			if e == nil {
				return ""
			}
			return netip.AddrFrom16(e.Segments[0]).String()
		}
		if got := sidOf(); got != "fd00:3:3:c::" {
			t.Fatalf("uplink SID = %q, want rr1's fd00:3:3:c::", got)
		}
		a.Apply(fromPath(via1, mupRR1, false, true))
		if got := sidOf(); got != "fd00:3:3:d::" {
			t.Fatalf("after rr1's withdraw uplink SID = %q, want rr2's fd00:3:3:d::", got)
		}
		a.Apply(fromPath(via2, mupRR2, false, true))
		if got := sidOf(); got != "" {
			t.Errorf("after the last withdraw uplink SID = %q, want none", got)
		}
	})
}

// An LLGR_STALE path counts only while no fresh path is there (RFC 9494
// §4.4), as for the other route types.
func TestApplyMUP_FreshPathBeforeStale(t *testing.T) {
	const (
		rd  = "65100:1"
		ue  = "10.1.0.1/32"
		gnb = "172.16.0.1"
	)
	isd := mupISD(rd, "172.16.0.0/24", "fd00:a:0:1::", bgp.SIDStructure{})
	via1 := fromPath(mupT1ST(rd, ue, gnb, 0x100, 9, ""), mupRR1, false, false)
	via2 := fromPath(mupT1ST(rd, ue, gnb, 0x200, 9, ""), mupRR2, false, false)
	want1, want2 := mupDownlinkOf(t, ue, isd, via1), mupDownlinkOf(t, ue, isd, via2)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	a.Apply(isd)
	a.Apply(via1)
	a.Apply(via2)
	a.Apply(fromPath(via1, mupRR1, true, false)) // rr1's session went down under LLGR
	if got := fh.v4created[ue]; got == nil || *got != *want2 {
		t.Fatalf("with rr1 stale downlink = %+v, want rr2's %+v", got, want2)
	}
	a.Apply(fromPath(via1, mupRR1, false, false)) // rr1 is back
	if got := fh.v4created[ue]; got == nil || *got != *want1 {
		t.Fatalf("with rr1 fresh again downlink = %+v, want rr1's %+v", got, want1)
	}
}

// A binding change that leaves one path of a session imported by no VRF
// drops that path only, as an UPDATE with its route targets would: the
// session goes on as the other path's route, in the VRF that one names.
func TestApplyMUP_BindingChangeDropsOnlyUnimportedPaths(t *testing.T) {
	const (
		rd   = "65100:1"
		upf  = "192.0.2.100"
		teid = uint32(0x100)
	)
	vm := vrfbgp.NewManager()
	for name, rt := range map[string]string{"vrf-a": "100:1", "vrf-b": "100:2"} {
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyMUPIPv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: rt, Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			t.Fatalf("Bind %s: %v", name, err)
		}
	}
	idB, _ := vm.VRF().IDForName("vrf-b")
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	via1 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:c::"), mupRR1, false, false)
	via1.MUP.RTs = []string{"100:1"}
	via2 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:c::"), mupRR2, false, false)
	via2.MUP.RTs = []string{"100:2"}
	a.Apply(via2)
	a.Apply(via1)
	if err := vm.Unbind("vrf-a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	a.ReconcileMUPUplinkInstances()
	if len(a.mupT2ST) != 1 || fh.mupUplink[mupUplinkKey{idB, upf, teid, 32}] == nil {
		t.Errorf("%d sessions, uplinks %v; want the session in vrf-b (id %d)", len(a.mupT2ST), fh.mupUplink, idB)
	}
}

// One NLRI keeps at most maxMUPPathsPerKey paths: those that come first,
// whatever order they arrived in.
func TestApplyMUP_PathsPerKeyBound(t *testing.T) {
	const (
		rd  = "65100:1"
		upf = "192.0.2.100"
	)
	fh := newFakeHeadend()
	a := newMUPApplier(t, fh)
	src := func(id int) bgp.PathSource { return bgp.PathSource{Peer: mupRR1.Peer, PathID: uint32(id)} }
	adv := func(id int, withdraw bool) bgp.RouteEvent {
		return fromPath(mupT2ST(rd, upf, 0x100, 32, 0, 0, "fd00:3:3:c::"), src(id), false, withdraw)
	}
	for id := 2; id <= maxMUPPathsPerKey+2; id++ { // one more than the bound
		a.Apply(adv(id, false))
	}
	st := a.mupT2ST[mupT2STKeyOf(adv(2, false).MUP)]
	if n := 1 + len(st.others); n != maxMUPPathsPerKey {
		t.Fatalf("%d paths kept, want %d", n, maxMUPPathsPerKey)
	}
	if last := st.others[len(st.others)-1].source; last != src(maxMUPPathsPerKey+1) {
		t.Errorf("last path kept is %v, want the one of id %d", last, maxMUPPathsPerKey+1)
	}
	a.Apply(adv(1, false)) // comes first: pushes the last one out
	if st.source != src(1) || st.others[len(st.others)-1].source != src(maxMUPPathsPerKey) {
		t.Errorf("first %v, last %v; want ids 1 and %d", st.source, st.others[len(st.others)-1].source, maxMUPPathsPerKey)
	}
	for id := 1; id <= maxMUPPathsPerKey; id++ {
		a.Apply(adv(id, true))
	}
	if len(a.mupT2ST) != 0 || len(fh.mupUplink) != 0 {
		t.Errorf("%d sessions, %d uplinks after every kept path was withdrawn", len(a.mupT2ST), len(fh.mupUplink))
	}
}

// A binding change that drops a session's first path, leaving the session in
// the same VRF, writes it again as the route of the path that comes first now.
func TestApplyMUP_BindingChangeRewritesSessionInItsVRF(t *testing.T) {
	const (
		rd   = "65100:1"
		upf  = "192.0.2.100"
		teid = uint32(0x100)
	)
	bind := func(vm *vrfbgp.Manager, rts ...string) {
		pol := vrfbgp.FamilyPolicy{}
		for _, rt := range rts {
			pol.RouteTargets = append(pol.RouteTargets, vrfbgp.RouteTarget{RT: rt, Direction: vrfbgp.DirectionImport})
		}
		if err := vm.Bind(vrfbgp.Binding{VRFName: "vrf-a", Families: map[bgp.Family]vrfbgp.FamilyPolicy{bgp.FamilyMUPIPv4: pol}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	vm := vrfbgp.NewManager()
	bind(vm, "100:1", "100:2")
	id, _ := vm.VRF().IDForName("vrf-a")
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop())
	via1 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:c::"), mupRR1, false, false)
	via1.MUP.RTs = []string{"100:1"}
	via2 := fromPath(mupT2ST(rd, upf, teid, 32, 0, 0, "fd00:3:3:d::"), mupRR2, false, false)
	via2.MUP.RTs = []string{"100:2"}
	a.Apply(via1)
	a.Apply(via2)
	if err := vm.Unbind("vrf-a"); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	bind(vm, "100:2")
	if got, _ := vm.VRF().IDForName("vrf-a"); got != id {
		t.Fatalf("vrf-a got id %d again, was %d", got, id)
	}
	a.ReconcileMUPUplinkInstances()
	e := fh.mupUplink[mupUplinkKey{id, upf, teid, 32}]
	if e == nil || netip.AddrFrom16(e.Segments[0]).String() != "fd00:3:3:d::" {
		t.Errorf("uplink = %+v, want rr2's SID fd00:3:3:d:: in vrf-a", e)
	}
}
