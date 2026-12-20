package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A trigger prefix written as IPv4, or IPv4-mapped, becomes an LPM key over
// IPv6 space the text does not name (0.0.0.0/0 is ::/0), so it is refused
// before anything reads it.
func TestCreateSidFunctionRefusesIPv4TriggerPrefix(t *testing.T) {
	s := NewSidFunctionServer(nil, nil, nil, nil)
	for _, prefix := range []string{"0.0.0.0/0", "10.0.0.0/24", "::ffff:10.0.0.0/120"} {
		sf := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: prefix}
		err := s.createOneSidFunction(sf)
		if err == nil || !strings.Contains(err.Error(), "IPv6") {
			t.Errorf("create %q: %v, want an IPv6 prefix error", prefix, err)
		}
	}
}

// A SID that cannot be removed does not stop the flush: the others go, and
// the error says how many did.
func TestSidFunctionFlushKeepsGoingPastAFailure(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	prefixes := []string{"fc00:7::1/128", "fc00:7::2/128", "fc00:7::3/128"}
	for _, p := range prefixes {
		createSid(t, s, &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: p})
	}
	mapOps.FailSidOwnerDeleteForTest(errors.New("owner row stuck"))
	t.Cleanup(func() { mapOps.FailSidOwnerDeleteForTest(nil) })

	_, err := s.SidFunctionFlush(context.Background(), connect.NewRequest(&v1.SidFunctionFlushRequest{}))
	if err == nil {
		t.Fatal("flush succeeded with every owner-row delete failing")
	}
	if !strings.Contains(err.Error(), "removed 3 SIDs and reports an error for 3") {
		t.Errorf("flush error = %v, want the removed count and the failed count", err)
	}
	for _, p := range prefixes {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("flush error does not name %s: %v", p, err)
		}
		if _, err := mapOps.GetSidFunction(p); err == nil {
			t.Errorf("%s is still installed after the flush", p)
		}
	}
}

// Entries that stay because their removal fails do not stop the flush either.
// Prefixes that do not parse stand for them.
func TestSidFunctionFlushGoesPastEntriesThatStay(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	entries := map[string]*bpf.SidFunctionEntry{}
	for i := range 7 {
		p := fmt.Sprintf("fc00:7::%d/128", i+1)
		createSid(t, s, &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: p})
		entries[p], entries[fmt.Sprintf("stuck-%d", i)] = nil, nil
	}
	count, err := s.flushSidFunctionsLocked(entries)
	named := 0
	for i := range 7 {
		if err != nil && strings.Contains(err.Error(), fmt.Sprintf("stuck-%d: ", i)) {
			named++
		}
	}
	if err == nil || named != 5 || !strings.Contains(err.Error(), "removed 7 SIDs and reports an error for 7 (the first 5 follow)") {
		t.Errorf("flush error = %v, want both counts and five of the failed prefixes", err)
	}
	left, lerr := mapOps.ListSidFunctions()
	if lerr != nil {
		t.Fatal(lerr)
	}
	if count != 7 || len(left) != 0 {
		t.Errorf("flush removed %d, %d left, want 7 and 0", count, len(left))
	}
}

// A SID deleted under another spelling of its /128 gives its function back to
// the locator, as one deleted by its /128 does.
func TestDeleteByAnotherSpellingReleasesTheFunction(t *testing.T) {
	_, mapOps := newLiveSidServer(t)
	mgr := classicLocatorManager(t)
	s := NewSidFunctionServer(mapOps, nil, mgr, nil)
	for _, suffix := range []string{"", "/0128"} {
		sf := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1"}}
		createSid(t, s, sf)
		addr := netip.MustParsePrefix(sf.TriggerPrefix).Addr()
		if _, ok := mgr.BindingOf(addr); !ok {
			t.Fatalf("%s has no binding after the create", addr)
		}
		if err := s.deleteOneSidFunction(addr.String() + suffix); err != nil {
			t.Fatal(err)
		}
		if b, ok := mgr.BindingOf(addr); ok {
			t.Errorf("%s still holds function %d after deleting %s%s", addr, b.Function, addr, suffix)
		}
	}
}
