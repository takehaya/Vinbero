package export

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// batchAdvertiser is a fakeAdvertiser that also withdraws several routes in
// one call, as the gobgp session does, and fails the keys in failKeys.
type batchAdvertiser struct {
	*fakeAdvertiser
	mu       sync.Mutex
	batches  [][]bgp.RouteKey
	single   int
	failKeys map[string]bool // by prefix
}

func (b *batchAdvertiser) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	b.mu.Lock()
	b.single++
	b.mu.Unlock()
	return b.fakeAdvertiser.Withdraw(ctx, key)
}

func (b *batchAdvertiser) WithdrawMany(ctx context.Context, keys []bgp.RouteKey) []error {
	b.mu.Lock()
	b.batches = append(b.batches, slices.Clone(keys))
	fail := b.failKeys
	b.mu.Unlock()
	errs := make([]error, len(keys))
	for i, key := range keys {
		if fail[key.Prefix] {
			errs[i] = errors.New("withdraw failed")
			continue
		}
		_ = b.fakeAdvertiser.Withdraw(ctx, key)
	}
	return errs
}

// Disabling a VRF withdraws its routes in one call when the advertiser can,
// instead of one call per route, and a route the call could not withdraw is
// kept for the retry while the others are done.
func TestDisableVRFWithdrawsItsRoutesInOneCall(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	ba := &batchAdvertiser{fakeAdvertiser: adv, failKeys: map[string]bool{"10.0.1.0/24": true}}
	e.advertiser = ba
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for _, p := range []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"} {
		e.OnRoute(testTable, netip.MustParsePrefix(p), true)
	}

	e.DisableVRF("vrf1")

	ba.mu.Lock()
	batches, single := ba.batches, ba.single
	ba.mu.Unlock()
	if len(batches) != 1 || len(batches[0]) != 3 {
		t.Fatalf("withdraw calls on disable: batches %v, want one of the 3 routes", batches)
	}
	if single != 0 {
		t.Errorf("%d routes withdrawn one by one, want none", single)
	}
	if n := len(adv.withdrawnKeys()); n != 2 {
		t.Errorf("%d routes withdrawn, want the 2 the call did not fail", n)
	}
	e.mu.Lock()
	var pending []string
	for _, meta := range e.pendingWithdraw {
		pending = append(pending, meta.key.Prefix)
	}
	e.mu.Unlock()
	if !slices.Equal(pending, []string{"10.0.1.0/24"}) {
		t.Errorf("pending withdrawals %v, want only the failed 10.0.1.0/24", pending)
	}

	// The retry goes through the same call and forgets what it withdrew.
	ba.mu.Lock()
	ba.failKeys = nil
	ba.mu.Unlock()
	e.mu.Lock()
	err := e.retryPendingWithdrawsLocked("", nil)
	left := len(e.pendingWithdraw)
	e.mu.Unlock()
	if err != nil || left != 0 {
		t.Fatalf("retry: err %v, %d left pending; want none", err, left)
	}
	ba.mu.Lock()
	defer ba.mu.Unlock()
	if len(ba.batches) != 2 || ba.single != 0 {
		t.Errorf("retry made batches %v and %d single withdrawals, want a second batch only", ba.batches, ba.single)
	}
}
