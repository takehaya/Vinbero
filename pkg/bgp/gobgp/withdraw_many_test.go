package gobgp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// localPathCount counts the paths in the global RIB of family f.
func localPathCount(t *testing.T, s *Session, f bgp.Family) int {
	t.Helper()
	rf, err := vinberoFamilyToAPI(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if err := s.bgpServer().ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: rf},
		func(_ gobgppkt.NLRI, paths []*apiutil.Path) { n += len(paths) }); err != nil {
		t.Fatal(err)
	}
	return n
}

// WithdrawMany removes every route it is given that the producer holds,
// whatever its family, leaves the routes another producer holds, and treats
// a key never advertised as done, as Withdraw does one key at a time.
func TestWithdrawManyRemovesTheProducersRoutes(t *testing.T) {
	name := bgp.Family("test_opaque_withdraw_many")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))
	s := newTestSession(t)
	startTestSession(t, s)
	ctx := context.Background()
	exp := s.AsProducer(ProducerExport)

	v4 := bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:100", SRv6SID: "fd00:1:1:a::", NextHop: "2001:db8::1"}
	v6 := bgp.VPNRoute{Family: bgp.FamilyVPNv6, Prefix: "2001:db8:10::/48", RD: "65000:100", SRv6SID: "fd00:1:1:b::", NextHop: "2001:db8::1"}
	other := v4
	other.Prefix = "10.9.0.0/24"
	for _, r := range []bgp.VPNRoute{v4, v6} {
		if err := exp.Advertise(ctx, r); err != nil {
			t.Fatalf("Advertise %s: %v", r.Prefix, err)
		}
	}
	if err := exp.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: "2001:db8:dead::/64", NextHop: "fd00:f1b::2"}); err != nil {
		t.Fatalf("AdvertiseUnicast: %v", err)
	}
	nlri := opaqueTestNLRI(t)
	if err := exp.AdvertiseOpaque(ctx, bgp.OpaqueRoute{Family: name, NLRI: nlri, RD: "65000:100", NextHop: "2001:db8::1"}); err != nil {
		t.Fatalf("AdvertiseOpaque: %v", err)
	}
	if err := s.Advertise(ctx, other); err != nil {
		t.Fatalf("Advertise by another producer: %v", err)
	}

	keys := []bgp.RouteKey{
		// An RD alias names the same route.
		{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "065000:00100"},
		{Family: bgp.FamilyVPNv6, Prefix: "2001:db8:10::/48", RD: "65000:100"},
		{Family: bgp.FamilyIPv6Unicast, Prefix: "2001:db8:dead::/64"},
		{Family: name, RD: "65000:100", OpaqueKey: hex.EncodeToString(nlri[:8])},
		{Family: bgp.FamilyVPNv4, Prefix: "10.9.0.0/24", RD: "65000:100"}, // another producer's
		{Family: bgp.FamilyVPNv4, Prefix: "10.8.0.0/24", RD: "65000:100"}, // never advertised
		{Family: bgp.FamilyVPNv4, Prefix: "10.7.0.0/24", RD: "not-an-rd"}, // malformed
	}
	errs := exp.WithdrawMany(ctx, keys)
	if len(errs) != len(keys) {
		t.Fatalf("WithdrawMany returned %d errors for %d keys", len(errs), len(keys))
	}
	for i, err := range errs[:6] {
		if err != nil {
			t.Errorf("key %d (%s): %v", i, keys[i].Prefix, err)
		}
	}
	if errs[6] == nil {
		t.Error("a malformed key was not reported")
	}

	if n := localPathCount(t, s, bgp.FamilyVPNv4); n != 1 {
		t.Errorf("%d VPNv4 paths left, want only the other producer's", n)
	}
	for _, f := range []bgp.Family{bgp.FamilyVPNv6, bgp.FamilyIPv6Unicast, name} {
		if n := localPathCount(t, s, f); n != 0 {
			t.Errorf("%d %s paths left, want none", n, f)
		}
	}
	s.advMu.Lock()
	tracked := len(s.advertised)
	s.advMu.Unlock()
	if tracked != 1 {
		t.Errorf("%d routes still tracked, want only the other producer's", tracked)
	}

	// gobgp forgot the withdrawn paths' UUIDs too: an advertisement of the
	// same route again is withdrawn by Withdraw as usual.
	if err := exp.Advertise(ctx, v4); err != nil {
		t.Fatalf("Advertise again: %v", err)
	}
	if err := exp.Withdraw(ctx, keys[0]); err != nil {
		t.Fatalf("Withdraw after WithdrawMany: %v", err)
	}
	if n := localPathCount(t, s, bgp.FamilyVPNv4); n != 1 {
		t.Errorf("%d VPNv4 paths after the second withdrawal, want 1", n)
	}

	// The operator is told when a key it withdraws is another producer's
	// and stays advertised; a key never advertised is still done.
	opErrs := s.AsProducer(ProducerOperator).WithdrawMany(ctx, keys[4:6])
	if !errors.Is(opErrs[0], bgp.ErrAdvertisedByAnotherProducer) || opErrs[1] != nil {
		t.Errorf("operator WithdrawMany errors %v, want ErrAdvertisedByAnotherProducer for the held key, nil for the one never advertised", opErrs)
	}
	if n := localPathCount(t, s, bgp.FamilyVPNv4); n != 1 {
		t.Errorf("%d VPNv4 paths after the operator's withdrawal, want the other producer's", n)
	}
}

// TestWithdrawManyTime measures withdrawing every route of a VRF, one by
// one by UUID as the session used to and with WithdrawMany. It is a
// measurement, not a check: set VINBERO_WITHDRAW_MEASURE to the number of
// routes to run it.
func TestWithdrawManyTime(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("VINBERO_WITHDRAW_MEASURE"))
	if n <= 0 {
		t.Skip("set VINBERO_WITHDRAW_MEASURE=<routes> to measure")
	}
	ctx := context.Background()
	advertise := func(s *Session) []bgp.RouteKey {
		keys := make([]bgp.RouteKey, n)
		for i := range n {
			p := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
			r := bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: p, RD: "65000:100", SRv6SID: "fd00:1:1:a::", NextHop: "2001:db8::1"}
			if err := s.Advertise(ctx, r); err != nil {
				t.Fatalf("Advertise %s: %v", p, err)
			}
			keys[i] = bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: p, RD: "65000:100"}
		}
		return keys
	}

	s := newTestSession(t)
	startTestSession(t, s)
	keys := advertise(s)
	start := time.Now()
	for _, key := range keys {
		s.advMu.Lock()
		id := s.advertised[key]
		s.advMu.Unlock()
		if err := s.bgpServer().DeletePath(apiutil.DeletePathRequest{UUIDs: []uuid.UUID{id}}); err != nil {
			t.Fatalf("DeletePath by UUID: %v", err)
		}
	}
	t.Logf("%d routes, one DeletePath by UUID each: %v", n, time.Since(start))

	s2 := newTestSession(t)
	startTestSession(t, s2)
	keys = advertise(s2)
	start = time.Now()
	for i, err := range s2.WithdrawMany(ctx, keys) {
		if err != nil {
			t.Fatalf("WithdrawMany %s: %v", keys[i].Prefix, err)
		}
	}
	t.Logf("%d routes, WithdrawMany: %v", n, time.Since(start))
	if left := localPathCount(t, s2, bgp.FamilyVPNv4); left != 0 {
		t.Fatalf("%d paths left after WithdrawMany", left)
	}
}
