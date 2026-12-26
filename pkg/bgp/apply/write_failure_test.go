package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// errMapFull is the error a full hash map's update returns, as the bpf layer
// wraps it.
func errMapFull(name string) error {
	return fmt.Errorf("failed to put %s entry: %w", name, unix.E2BIG)
}

// errTrieFull is the error a full LPM trie's update returns.
func errTrieFull(name string) error {
	return fmt.Errorf("failed to put %s entry: %w", name, unix.ENOSPC)
}

// errorLogs counts the Error-level lines with message msg.
func errorLogs(logs *observer.ObservedLogs, msg string) int {
	return logs.FilterLevelExact(zapcore.ErrorLevel).FilterMessage(msg).Len()
}

// Only a write that found a map full waits for room. A trigger refused because
// another owner holds the entry (an operator's headend for the same VRF and
// prefix), or failing otherwise, is not cured by a removal elsewhere: removing
// another prefix asks for no tracked pass for it.
func TestVPNGroup_TriggerFailingForAnotherCauseAsksForNoRoom(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"another owner": {fmt.Errorf("create headend: %w", bpf.ErrEntryOwnerMismatch), 0},
		"busy":          {errors.New("headend map busy"), 0},
		"full":          {errTrieFull("headend map"), 1},
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			asked := 0
			a.SetCapacityRetry(countTrackedOnly(t, &asked))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fh.createErr = tc.err
			a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
			if asked != tc.want {
				t.Errorf("capacity retry asked for %d times after a prefix was removed, want %d", asked, tc.want)
			}
		})
	}
}

// The same holds for an SR Policy whose write failed: only a full
// sr_policy_map makes a removal ask for the tracked pass.
func TestSRPolicyTable_WriteFailingForAnotherCauseAsksForNoRoom(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"busy": {errors.New("sr_policy_map busy"), 0},
		"full": {errMapFull("sr_policy_map"), 1},
	} {
		t.Run(name, func(t *testing.T) {
			fm := newFakePolicyMap()
			tbl := newSRPolicyTable(fm, zap.NewNop())
			freed := 0
			tbl.onRoomFreed = func() { freed++ }
			tbl.apply(policy(100, "2001:db8::1", bgpCand(1, 100, "fd00:1::")), testSource, false)
			fm.upsertErr = tc.err
			tbl.apply(policy(200, "2001:db8::1", bgpCand(1, 100, "fd00:2::")), testSource, false)
			fm.upsertErr = nil
			tbl.apply(policy(100, "2001:db8::1", bgpCand(1, 100, "fd00:1::")), testSource, true)
			if freed != tc.want {
				t.Errorf("room-freed hook fired %d times after a removal, want %d", freed, tc.want)
			}
		})
	}
}

// A write that fails the same way at every tracked pass is logged at Error
// once, and again when its error changes or after it succeeded once.
func TestVPNGroup_TriggerFailureIsLoggedOncePerCause(t *testing.T) {
	fh := newFakeHeadend()
	core, logs := observer.New(zapcore.DebugLevel)
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	const msg = "install ECMP trigger"
	fh.createErr = fmt.Errorf("create headend: %w", bpf.ErrEntryOwnerMismatch)
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	for range 3 {
		if err := a.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked succeeded although the trigger write fails")
		}
	}
	if n := errorLogs(logs, msg); n != 1 {
		t.Fatalf("%q logged %d times over a failure that repeats, want 1", msg, n)
	}
	fh.createErr = errors.New("headend map busy")
	_ = a.ReconcileTracked()
	_ = a.ReconcileTracked()
	if n := errorLogs(logs, msg); n != 2 {
		t.Fatalf("%q logged %d times after the error changed, want 2", msg, n)
	}
	fh.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	fh.createErr = errors.New("headend map busy")
	a.Apply(vpnEvent("10.1.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))
	if n := errorLogs(logs, msg); n != 3 {
		t.Errorf("%q logged %d times for a failure after a success, want 3", msg, n)
	}
}

func TestSRPolicyTable_WriteFailureIsLoggedOncePerCause(t *testing.T) {
	fm := newFakePolicyMap()
	core, logs := observer.New(zapcore.DebugLevel)
	tbl := newSRPolicyTable(fm, zap.New(core))
	const msg = "upsert sr_policy_map entry"
	fm.upsertErr = errors.New("sr_policy_map busy")
	tbl.apply(policy(200, "2001:db8::1", bgpCand(1, 100, "fd00:2::")), testSource, false)
	for range 3 {
		if n := tbl.retryFailed(); n != 1 {
			t.Fatalf("retryFailed = %d, want 1", n)
		}
	}
	if n := errorLogs(logs, msg); n != 1 {
		t.Fatalf("%q logged %d times over a failure that repeats, want 1", msg, n)
	}
	fm.upsertErr = errMapFull("sr_policy_map")
	tbl.retryFailed()
	if n := errorLogs(logs, msg); n != 2 {
		t.Errorf("%q logged %d times after the error changed, want 2", msg, n)
	}
}

// A MUP uplink whose entry another owner holds fails at every tracked pass
// the same way, and is logged once.
func TestMUPT2ST_WriteFailureIsLoggedOncePerCause(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	src := netip.MustParseAddr("fd00:1:1::").As16()
	entry, _ := buildHeadendEntryFrom(src, "fd00:2:2:a::", false)
	_ = dp.CreateMupUplinkV4Owned(0, "192.0.2.100", 0x100, 32, entry, bpf.OwnerPluginBundle("operator"))
	d := newDupRDApplier(t, dp)
	const msg = "install MUP T2ST uplink entry"
	d.Apply(dupT2ST("65100:2", false))
	for range 3 {
		if err := d.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked succeeded although the uplink write fails")
		}
	}
	if n := errorLogs(d.logs, msg); n != 1 {
		t.Errorf("%q logged %d times over a failure that repeats, want 1", msg, n)
	}
}

// A prefix whose trigger another owner holds (an operator's headend for the
// same VRF and prefix) is retired when its last path goes: the entry is not
// this applier's to remove, so it stays, and the group and the destination go.
func TestVPNGroup_WithdrawRetiresAPrefixWhoseTriggerAnotherOwnerHolds(t *testing.T) {
	fh := newFakeHeadend()
	operator := &bpf.HeadendEntry{Mode: 2}
	fh.v4created["10.1.0.0/24"] = operator
	fh.v4owners["10.1.0.0/24"] = bpf.OwnerRPC
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	if len(fh.ecmpGroups) != 1 {
		t.Fatalf("ECMP groups = %v, want the prefix's group written", fh.ecmpGroups)
	}
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(a.vpnGroups.dests) != 0 {
		t.Errorf("destinations after the withdraw = %d, want 0", len(a.vpnGroups.dests))
	}
	if len(fh.ecmpGroups) != 0 {
		t.Errorf("ECMP groups after the withdraw = %v, want none", fh.ecmpGroups)
	}
	if fh.v4created["10.1.0.0/24"] != operator || fh.v4owners["10.1.0.0/24"] != bpf.OwnerRPC {
		t.Error("the operator's headend entry was touched")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Errorf("ReconcileTracked = %v, want nothing left to do", err)
	}
}

// A refusal for another owner of a trigger the earlier run wrote keeps the
// group: until graceful restart sweeps that trigger, it may still name the
// group, and its id must not go to another prefix.
func TestVPNGroup_WithdrawKeepsTheGroupWhileAnEarlierTriggerIsRefused(t *testing.T) {
	fh := newFakeHeadend()
	fh.v4created["10.1.0.0/24"] = &bpf.HeadendEntry{Mode: 2}
	fh.v4owners["10.1.0.0/24"] = bpf.OwnerRPC
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.retained = &retainedState{triggers: map[vpnDestKey]bool{{vrf: 0, family: bgp.FamilyVPNv4, prefix: "10.1.0.0/24"}: false}}
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	if len(fh.ecmpGroups) != 1 {
		t.Fatalf("ECMP groups = %v, want the prefix's group written", fh.ecmpGroups)
	}
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(a.vpnGroups.dests) != 1 {
		t.Errorf("destinations after the withdraw = %d, want the prefix kept", len(a.vpnGroups.dests))
	}
	if len(fh.ecmpGroups) != 1 {
		t.Errorf("ECMP groups after the withdraw = %v, want the group kept", fh.ecmpGroups)
	}
}

// A gate whose release keeps failing the same way (a withdrawn uplink
// session's gate, retried by every tracked pass) is logged at Error once,
// both with the shared gate writer the daemon uses and without it.
func TestMUPGateReleaseFailureIsLoggedOncePerCause(t *testing.T) {
	for _, shared := range []bool{true, false} {
		t.Run(fmt.Sprintf("shared=%v", shared), func(t *testing.T) {
			m := &rollbackMaps{recoveryMaps: &recoveryMaps{fakeHeadend: newFakeHeadend()}}
			core, logs := observer.New(zapcore.DebugLevel)
			var options []Option
			if shared {
				r, err := headend.NewReconciler(m, nil)
				if err != nil {
					t.Fatal(err)
				}
				options = append(options, WithHeadendWriter(r))
			}
			a := NewApplier(m, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core), options...)
			r := bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, RD: "65000:7", Endpoint: "192.0.2.1", TEID: 1, TEIDLen: 32, SRv6SID: "fd00:2::1"}
			ev := bgp.RouteEvent{Family: bgp.FamilyMUPIPv4, MUP: &r}
			a.Apply(ev)
			if len(m.mupUplink) != 1 {
				t.Fatalf("uplink not installed: %v", m.mupUplink)
			}
			m.failGateDelete = true
			ev.IsWithdraw = true
			a.Apply(ev)
			before := logs.FilterLevelExact(zapcore.ErrorLevel).Len()
			if before == 0 {
				t.Fatal("the failed gate release was not logged at Error")
			}
			for range 5 {
				if err := a.ReconcileTracked(); err == nil {
					t.Fatal("ReconcileTracked succeeded although the gate release fails")
				}
			}
			if after := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); after != before {
				t.Errorf("the same failing gate release logged at Error %d more times over 5 passes, want 0: %v",
					after-before, logs.FilterLevelExact(zapcore.ErrorLevel).All()[before:])
			}
			m.failGateDelete = false
			if err := a.ReconcileTracked(); err != nil {
				t.Fatalf("ReconcileTracked after the gate can go: %v", err)
			}
			if n := len(a.mupGateFailures); n != 0 {
				t.Errorf("%d gate failure notes left after the release went through, want 0", n)
			}
		})
	}
}

// A session whose failure went away without a write (the route came back to
// what is installed) has its next failure logged at Error again: an uplink
// whose removal fails, and a downlink whose changed SID fails to be written.
func TestMUPSessionFailureIsLoggedAgainAfterItRecoversWithoutAWrite(t *testing.T) {
	t.Run("T2ST", func(t *testing.T) {
		dp := newMUPOwnedUplinkFake()
		d := newDupRDApplier(t, dp)
		d.Apply(dupT2ST("65100:2", false))
		uk := mupUplinkKey{0, "192.0.2.100", 0x100, 32}
		const msg = "withdraw MUP T2ST uplink entry; retaining gate"
		noSID := dupT2ST("65100:2", false)
		noSID.MUP.SRv6SID = "::"
		dp.failUplinkDel[uk] = errors.New("transient")
		d.Apply(noSID)
		if n := errorLogs(d.logs, msg); n != 1 {
			t.Fatalf("first failure logged %d times, want 1", n)
		}
		delete(dp.failUplinkDel, uk)
		d.Apply(dupT2ST("65100:2", false))
		if err := d.ReconcileTracked(); err != nil {
			t.Fatalf("not settled after the SID resolved again: %v", err)
		}
		if dp.uplinkOwner("192.0.2.100", 0x100, 32) == "" {
			t.Fatal("uplink entry gone; the case needs it in place")
		}
		dp.failUplinkDel[uk] = errors.New("transient")
		d.Apply(noSID)
		if n := errorLogs(d.logs, msg); n != 2 {
			t.Errorf("%q logged %d times over two failures with a recovery between them, want 2", msg, n)
		}
	})
	t.Run("T1ST", func(t *testing.T) {
		dp := newMUPOwnedUplinkFake()
		d := newDupRDApplier(t, dp)
		d.Apply(dupT1ST("65100:2", 1, false))
		if _, ok := dp.v4created["10.1.0.1/32"]; !ok {
			t.Fatalf("downlink not installed: %v", dp.v4created)
		}
		const msg = "install MUP T1ST headend"
		dp.createErr = errors.New("headend map busy")
		d.Apply(dupT1ST("65100:2", 2, false))
		if n := errorLogs(d.logs, msg); n != 1 {
			t.Fatalf("first failure logged %d times, want 1", n)
		}
		dp.createErr = nil
		d.Apply(dupT1ST("65100:2", 1, false))
		if err := d.ReconcileTracked(); err != nil {
			t.Fatalf("not settled after the route returned to the installed SID: %v", err)
		}
		dp.createErr = errors.New("headend map busy")
		d.Apply(dupT1ST("65100:2", 2, false))
		if n := errorLogs(d.logs, msg); n != 2 {
			t.Errorf("%q logged %d times over two failures with a recovery between them, want 2", msg, n)
		}
	})
}

// A downlink entry whose removal keeps failing the same way (mupT1STStale,
// retried by every tracked pass) is logged at Error once.
func TestMUPT1ST_RemovalFailureIsLoggedOncePerCause(t *testing.T) {
	fh := newFakeHeadend()
	d := newDupRDApplier(t, fh)
	d.Apply(dupT1ST("65100:1", 0x100, false))
	fh.deleteErr = errors.New("headend map busy")
	d.Apply(dupT1ST("65100:1", 0x100, true))
	for range 3 {
		if err := d.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked succeeded although the downlink removal fails")
		}
	}
	const msg = "withdraw MUP T1ST headend; retrying"
	if n := errorLogs(d.logs, msg); n != 1 {
		t.Errorf("%q logged %d times over a failure that repeats, want 1", msg, n)
	}
	fh.deleteErr = nil
	if err := d.ReconcileTracked(); err != nil {
		t.Errorf("ReconcileTracked after the removal can go: %v", err)
	}
}

// Both reconciliation and gc can try the last candidate's removal.
func TestSRPolicyTable_DeleteFailureIsLoggedOnceAcrossGC(t *testing.T) {
	fm := newFakePolicyMap()
	core, logs := observer.New(zapcore.ErrorLevel)
	tbl := newSRPolicyTable(fm, zap.New(core))
	p := policy(200, "2001:db8::1", bgpCand(1, 100, "fd00:2::"))
	tbl.apply(p, testSource, false)
	fm.deleteErr = errors.New("policy map busy")
	tbl.apply(p, testSource, true)
	for range 3 {
		if n := tbl.retryFailed(); n != 1 {
			t.Fatalf("retryFailed = %d, want 1", n)
		}
	}
	if n := logs.Len(); n != 1 {
		t.Errorf("logged %d errors for the same removal, want 1", n)
	}
	fm.deleteErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Errorf("retryFailed after recovery = %d, want 0", n)
	}
}

// A session may stop asking for a write before it succeeds. A subsequent
// attempt is a new failure even if it returns the same error.
func TestMUPFailureAfterDeferralIsLoggedAgain(t *testing.T) {
	const rd = "65100:2"
	for _, tc := range []struct {
		name, msg string
		event     bgp.RouteEvent
	}{
		{"downlink", "install MUP T1ST headend", dupT1ST(rd, 2, false)},
		{"uplink", "install MUP T2ST gate", dupT2ST(rd, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := newMUPOwnedUplinkFake()
			d := newDupRDApplier(t, dp)
			if tc.name == "downlink" {
				d.Apply(dupT1ST(rd, 1, false))
			}
			dp.createErr = errors.New("headend map busy")
			d.Apply(tc.event)
			if n := errorLogs(d.logs, tc.msg); n != 1 {
				t.Fatalf("first failure logged %d times, want 1", n)
			}
			noSID := tc.event
			route := *noSID.MUP
			route.SRv6SID = ""
			noSID.MUP = &route
			d.Apply(noSID)
			if err := d.ReconcileTracked(); err != nil || len(dp.v4created) != 0 {
				t.Fatalf("session did not settle without a SID: %v, entries %v", err, dp.v4created)
			}
			d.Apply(tc.event)
			if n := errorLogs(d.logs, tc.msg); n != 2 {
				t.Errorf("logged %d failures across deferral, want 2", n)
			}
		})
	}
}

func TestMUPFailureAfterStandbyIsLoggedAgain(t *testing.T) {
	dp := newMUPOwnedUplinkFake()
	d := newDupRDApplier(t, dp)
	dp.createErr = errors.New("headend map busy")
	d.Apply(dupT1ST("65100:2", 2, false))
	const msg = "install MUP T1ST headend"
	if n := errorLogs(d.logs, msg); n != 1 {
		t.Fatalf("first failure logged %d times, want 1", n)
	}
	dp.createErr = nil
	d.Apply(dupT1ST("65100:1", 1, false))
	if err := d.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if _, teid := downlinkTEID(t, dp.fakeHeadend); teid != 1 {
		t.Fatalf("installed TEID %d, want the other session's 1", teid)
	}
	dp.createErr = errors.New("headend map busy")
	d.Apply(dupT1ST("65100:1", 1, true))
	if n := errorLogs(d.logs, msg); n != 2 {
		t.Errorf("logged %d errors across standby, want 2", n)
	}
}
