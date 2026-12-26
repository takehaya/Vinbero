package apply

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// soleGroupCase is one randomized state of a session alone in its group.
type soleGroupCase struct {
	uplink    bool // T2ST, else T1ST
	retained  bool // an earlier run's entry of another RD holds the key in vrf-a
	install   bool // the session is applied (and so installed if it can be) first
	move      bool // the binding then sends it to vrf-b
	withdraw  bool // the uplink is withdrawn first with a failing removal
	newSID    bool // its SID changes before the evaluation
	createErr bool // writes fail during the evaluation
	deleteErr bool // removals fail during the evaluation
}

// soleGroupFake lists the headend owners of every VRF, as the map does (the
// shared fake lists them all in VRF 0).
type soleGroupFake struct {
	*mupOwnedUplinkFake
}

func (f soleGroupFake) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	out := make(map[bpf.HeadendID]bpf.OwnerTag, len(f.v4owners))
	for k, o := range f.v4owners {
		var id bpf.HeadendID
		if _, err := fmt.Sscanf(k, "vrf %d %s", &id.VRF, &id.Prefix); err != nil {
			id = bpf.HeadendID{Prefix: k}
		}
		out[id] = o
	}
	return out, nil
}

// soleGroupWorld builds the state of c and returns the applier and its fake.
func soleGroupWorld(t *testing.T, c soleGroupCase) (*Applier, *mupOwnedUplinkFake, *vrfbgp.Manager) {
	t.Helper()
	dp := newMUPOwnedUplinkFake()
	vm := vrfbgp.NewManager()
	rebindMUP(t, vm, map[string][]string{"vrf-a": {"100:1"}})
	if c.retained {
		vrfA, _ := vm.VRF().IDForName("vrf-a")
		src := netip.MustParseAddr("fd00:1:1::").As16()
		entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
		earlier := bpf.OwnerBGPMUP(65000, "65100:9")
		_ = dp.CreateHeadendV4In(vrfA, "10.1.0.1/32", entry, earlier)
		_ = dp.CreateMupUplinkV4Owned(vrfA, "192.0.2.100", 0x100, 32, entry, earlier)
	}
	a := NewApplier(soleGroupFake{dp}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.SetTrackedRetry(func() {})
	ev := withRTs(dupT1ST("65100:1", 0x100, false), "100:1")
	if c.uplink {
		ev = withRTs(dupT2ST("65100:1", false), "100:1")
	}
	if c.install || c.withdraw {
		a.Apply(ev)
	} else {
		// Tracked but never evaluated: as a session is between its
		// arrival and a failed first write.
		a.mupMu.Lock()
		if c.uplink {
			k := mupT2STKeyOf(ev.MUP)
			a.mupT2ST[k] = &mupSessionState{mupSessionPath: mupSessionPath{endpoint: netip.MustParseAddr(ev.MUP.Endpoint), route: *ev.MUP}, fam: bgp.FamilyMUPIPv4}
			a.trackMUPT2ST(k)
		} else {
			k := mupT1STKey{rd: ev.MUP.RD, prefix: ev.MUP.Prefix}
			a.mupT1ST[k] = &mupSessionState{mupSessionPath: mupSessionPath{endpoint: netip.MustParseAddr(ev.MUP.Endpoint), route: *ev.MUP,
				ownLayout: mupDownlinkArgsLayout(true, ev.MUP.SIDStructure, ev.MUP.EndpointBehavior)}, fam: bgp.FamilyMUPIPv4}
			a.trackMUPT1ST(k)
		}
		a.mupMu.Unlock()
	}
	if c.uplink && c.withdraw {
		vrfA, _ := vm.VRF().IDForName("vrf-a")
		dp.failUplinkDel[mupUplinkKey{vrfA, "192.0.2.100", 0x100, 32}] = errors.New("transient")
		wd := ev
		wd.IsWithdraw = true
		a.Apply(wd)
		clear(dp.failUplinkDel)
	}
	if c.move {
		rebindMUP(t, vm, map[string][]string{"vrf-a": nil, "vrf-b": {"100:1"}})
	}
	a.mupMu.Lock()
	for _, st := range a.mupT1ST {
		if c.newSID {
			st.route.SRv6SID = "fd00:2:3:b::" // a locator byte, before the args
		}
	}
	for _, st := range a.mupT2ST {
		if c.newSID {
			st.route.SRv6SID = "fd00:3:3:d::"
		}
	}
	a.mupMu.Unlock()
	if c.createErr {
		dp.createErr = errors.New("transient")
	}
	if c.deleteErr {
		dp.deleteErr = errors.New("transient")
		dp.failUplinkDel[mupUplinkKey{0, "192.0.2.100", 0x100, 32}] = errors.New("transient")
		for _, n := range []string{"vrf-a", "vrf-b"} {
			if id, ok := vm.VRF().IDForName(n); ok {
				dp.failUplinkDel[mupUplinkKey{id, "192.0.2.100", 0x100, 32}] = errors.New("transient")
			}
		}
	}
	return a, dp, vm
}

// soleGroupState is what the evaluation of a group leaves behind.
type soleGroupState struct {
	Failed   bool
	Sessions []string
	Holders  []string
	Gates    map[mupGateKey]int
	Headend  map[string]bpf.OwnerTag
	Uplinks  map[bpf.MupUplinkV4Key]bpf.OwnerTag
	SIDs     map[string]string
}

func soleGroupSnapshot(a *Applier, dp *mupOwnedUplinkFake, failed int) soleGroupState {
	s := soleGroupState{Failed: failed > 0, Gates: map[mupGateKey]int{}, Headend: map[string]bpf.OwnerTag{},
		Uplinks: map[bpf.MupUplinkV4Key]bpf.OwnerTag{}, SIDs: map[string]string{}}
	for k, st := range a.mupT1ST {
		s.Sessions = append(s.Sessions, fmt.Sprintf("T1ST %v sid=%q vrf=%d held=%q", k, st.installedSID, st.headendVRF, st.heldBy))
	}
	for k, st := range a.mupT2ST {
		s.Sessions = append(s.Sessions, fmt.Sprintf("T2ST %v sid=%q inst=%d gate=%v/%d wd=%v held=%q", k, st.installedSID, st.instance, st.gateHeld, st.gateVRF, st.withdrawn, st.heldBy))
	}
	for sl, h := range a.mupSlots.t1stHolder {
		s.Holders = append(s.Holders, fmt.Sprintf("T1ST %v %v", sl, h))
	}
	for sl, h := range a.mupSlots.t2stHolder {
		s.Holders = append(s.Holders, fmt.Sprintf("T2ST %v %v", sl, h))
	}
	slices.Sort(s.Sessions)
	slices.Sort(s.Holders)
	for k, n := range a.mupGateRefs {
		if n != 0 {
			s.Gates[k] = n
		}
	}
	for k, o := range dp.v4owners {
		s.Headend[k] = o
	}
	for k, e := range dp.v4created {
		s.SIDs["headend "+k] = netip.AddrFrom16(e.DstAddr).String()
	}
	for k, o := range dp.uplinkV4Owners {
		s.Uplinks[k] = o
	}
	for k, e := range dp.mupUplink {
		s.SIDs[fmt.Sprint("uplink ", k)] = netip.AddrFrom16(e.DstAddr).String()
	}
	return s
}

// A session alone in its group is evaluated once (reconcileMUPT1STGroup /
// reconcileMUPT2STGroup); that leaves the same state as the three steps of
// the ordered evaluation, whatever the session's state: staying, moving to
// another VRF, withdrawn, waiting for an earlier run's entry, with its SID
// changed, and with writes or removals failing.
func TestMUPSoleGroupMatchesOrderedEvaluation(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	seen := map[string]int{}
	for i := 0; i < 400; i++ {
		c := soleGroupCase{uplink: rng.IntN(2) == 0, retained: rng.IntN(3) == 0, install: rng.IntN(4) != 0,
			move: rng.IntN(2) == 0, withdraw: rng.IntN(4) == 0, newSID: rng.IntN(3) == 0,
			createErr: rng.IntN(4) == 0, deleteErr: rng.IntN(4) == 0}
		fast, dpFast, _ := soleGroupWorld(t, c)
		ordered, dpOrdered, _ := soleGroupWorld(t, c)
		var nFast, nOrdered int
		fast.mupMu.Lock()
		ordered.mupMu.Lock()
		if c.uplink {
			g := mupFTEIDOf(mupT2STKeyOf(dupT2ST("65100:1", false).MUP))
			if _, alone := soleMUPSession(fast.mupSlots.t2stGroups[g]); !alone {
				fast.mupMu.Unlock()
				ordered.mupMu.Unlock()
				continue // the withdrawn session is gone already
			}
			nFast = fast.reconcileMUPT2STGroup(g)
			nOrdered = ordered.reconcileMUPT2STGroupInOrder(g)
		} else {
			nFast = fast.reconcileMUPT1STGroup("10.1.0.1/32")
			nOrdered = ordered.reconcileMUPT1STGroupInOrder("10.1.0.1/32")
		}
		fast.mupMu.Unlock()
		ordered.mupMu.Unlock()
		got, want := soleGroupSnapshot(fast, dpFast, nFast), soleGroupSnapshot(ordered, dpOrdered, nOrdered)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d %+v:\none evaluation: %+v\nordered:        %+v", i, c, got, want)
		}
		countSoleGroupOutcome(fast, seen)
	}
	// The cases reach each state the evaluation can leave a session in.
	for _, o := range []string{"installed", "installed in vrf-b", "waiting", "withdrawn", "failed"} {
		if seen[o] == 0 {
			t.Errorf("no case left a session %s: %v", o, seen)
		}
	}
}

func countSoleGroupOutcome(a *Applier, seen map[string]int) {
	vrfB, _ := a.vrfBindings.VRF().IDForName("vrf-b")
	for _, st := range a.mupT1ST {
		countSoleSession(st, st.headendVRF == vrfB, seen)
	}
	for _, st := range a.mupT2ST {
		countSoleSession(st, st.instance == vrfB, seen)
	}
}

func countSoleSession(st *mupSessionState, inB bool, seen map[string]int) {
	switch {
	case st.withdrawn:
		seen["withdrawn"]++
	case st.heldBy != "":
		seen["waiting"]++
	case st.installedSID != "" && inB:
		seen["installed in vrf-b"]++
	case st.installedSID != "":
		seen["installed"]++
	default:
		seen["failed"]++
	}
}
