package apply

import (
	"errors"
	"fmt"
	"testing"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bpf"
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
