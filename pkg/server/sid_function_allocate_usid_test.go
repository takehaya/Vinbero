package server

import (
	"errors"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// allocateUsidFunctionPrefix checks the REPLACE shape (and defaults
// usid_block_len) before it allocates, writes the /64 trigger only on
// success, and always returns a callable rollback. A pinned function that
// is already in use resolves to its prefix without allocating only when
// the entry there owns the claim; otherwise the allocation error is
// returned wrapped with the locator name. Unprivileged.
func TestAllocateUsidFunctionPrefix(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	const name = "loc1"
	type tc struct {
		name      string
		action    v1.Srv6LocalAction
		csidLen   *uint32
		blockLen  *uint32
		requested *uint32
		preClaim  *uint32 // a function a service SID holds before the call
		mangleLoc bool    // pass a locator whose BuildSID rejects the function
		locName   string  // locator_ref name, default name
		err       string
		errIs     error
		trigger   string
		blockOut  *uint32 // nil: usid_block_len stays nil
		samePtr   bool    // usid_block_len keeps the caller's pointer
		claimed   *uint32 // a function the call leaves claimed
	}
	cases := []tc{
		{name: "uA auto", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
			trigger: "fd00:aaaa:b002:1::/64", blockOut: u32(32), claimed: u32(1)},
		{name: "uA pinned", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, requested: u32(0xd004),
			trigger: "fd00:aaaa:b002:d004::/64", blockOut: u32(32), claimed: u32(0xd004)},
		{name: "uA rejects contradicting block", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, requested: u32(7),
			csidLen: u32(16), blockLen: u32(48), err: `usid_block_len 48 contradicts locator "loc1" (block 32)`, blockOut: u32(48), samePtr: true},
		{name: "uA rejects contradicting csid", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, requested: u32(7),
			csidLen: u32(32), err: `csid_len 32 contradicts locator "loc1" (csid 16)`},
		{name: "XLBS propagates block and csid", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS, requested: u32(8),
			csidLen: u32(16), trigger: "fd00:aaaa:b002:8::/64", blockOut: u32(32), claimed: u32(8)},
		{name: "REPLACE csid 16", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, csidLen: u32(16),
			err: "locator_ref REPLACE-CSID mints csid_len 32 only (got 16)"},
		{name: "REPLACE csid 16 before block", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, csidLen: u32(16), blockLen: u32(48),
			err: "locator_ref REPLACE-CSID mints csid_len 32 only (got 16)", blockOut: u32(48), samePtr: true},
		{name: "REPLACE block contradicts", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE, csidLen: u32(32), blockLen: u32(48),
			err: `usid_block_len 48 contradicts locator "loc1" (block 32)`, blockOut: u32(48), samePtr: true},
		{name: "REPLACE block given", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, blockLen: u32(32), requested: u32(9),
			trigger: "fd00:aaaa:b002:9::/64", blockOut: u32(32), samePtr: true, claimed: u32(9)},
		{name: "REPLACE block derived", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE, requested: u32(10),
			trigger: "fd00:aaaa:b002:a::/64", blockOut: u32(32), claimed: u32(10)},
		{name: "REPLACE block derived, allocation fails", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE,
			requested: u32(11), preClaim: u32(11), errIs: locator.ErrFunctionInUse, blockOut: u32(32), claimed: u32(11)},
		{name: "pinned in use, not ours", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, requested: u32(12), preClaim: u32(12),
			errIs: locator.ErrFunctionInUse, blockOut: u32(32), claimed: u32(12)},
		{name: "pinned in use, prefix unbuildable", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, requested: u32(0x1234), preClaim: u32(0x1234),
			mangleLoc: true, errIs: locator.ErrFunctionInUse, blockOut: u32(32), claimed: u32(0x1234)},
		{name: "unknown locator", action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, locName: "nope", errIs: locator.ErrLocatorNotFound, blockOut: u32(32)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mgr := usidLocator(t, name, "fd00:aaaa:b002::/48")
			if c.preClaim != nil {
				if _, _, err := mgr.AllocateSID(name, c.preClaim); err != nil {
					t.Fatal(err)
				}
			}
			loc, _ := mgr.Get(name)
			if c.mangleLoc {
				loc.FunctionLen = 8
			}
			s := NewSidFunctionServer(nil, nil, mgr, zap.NewNop())
			locName := name
			if c.locName != "" {
				locName = c.locName
			}
			sf := &v1.SidFunction{Action: c.action, LocatorRef: &v1.LocatorRef{Name: locName}, CsidLen: c.csidLen, UsidBlockLen: c.blockLen}
			release, err := s.allocateUsidFunctionPrefix(sf, loc, c.action, c.requested, nil)
			if release == nil {
				t.Fatal("nil rollback")
			}
			switch {
			case c.err != "":
				if err == nil || err.Error() != c.err {
					t.Errorf("err = %v, want %q", err, c.err)
				}
			case c.errIs != nil:
				if !errors.Is(err, c.errIs) || err.Error()[:len(`locator "`+locName+`": `)] != `locator "`+locName+`": ` {
					t.Errorf("err = %v, want %v wrapped with the locator name", err, c.errIs)
				}
			default:
				if err != nil {
					t.Fatalf("err = %v", err)
				}
			}
			if sf.TriggerPrefix != c.trigger {
				t.Errorf("trigger = %q, want %q", sf.TriggerPrefix, c.trigger)
			}
			switch {
			case c.blockOut == nil && sf.UsidBlockLen != nil:
				t.Errorf("usid_block_len = %d, want nil", *sf.UsidBlockLen)
			case c.blockOut != nil && (sf.UsidBlockLen == nil || *sf.UsidBlockLen != *c.blockOut):
				t.Errorf("usid_block_len = %v, want %d", sf.UsidBlockLen, *c.blockOut)
			case c.samePtr && sf.UsidBlockLen != c.blockLen:
				t.Error("usid_block_len replaced, want the caller's pointer kept")
			}
			if c.claimed != nil {
				if _, _, err := mgr.AllocateSID(name, c.claimed); !errors.Is(err, locator.ErrFunctionInUse) {
					t.Errorf("function %#x not claimed after the call: %v", *c.claimed, err)
				}
			}
			release()
			if c.claimed != nil && c.preClaim == nil {
				if _, _, err := mgr.AllocateSID(name, c.claimed); err != nil {
					t.Errorf("function %#x not released by the rollback: %v", *c.claimed, err)
				}
			}
		})
	}
}

// With the real maps: a pinned function in use resolves to the prefix of
// the uA entry that owns the claim, with a rollback that releases nothing;
// a claim lookup that fails is returned as it is.
func TestAllocateUsidFunctionPrefix_PinnedOwnClaim(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, zap.NewNop())
	fn := uint32(0xd005)
	sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", &fn)
	sf.Nexthop = "fe80::1"
	if err := s.createOneSidFunction(sf); err != nil {
		t.Fatalf("create: %v", err)
	}
	const prefix = "fd00:aaaa:b002:d005::/64"
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })

	loc, _ := mgr.Get("loc1")
	again := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", &fn)
	release, err := s.allocateUsidFunctionPrefix(again, loc, v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, &fn, nil)
	if err != nil || again.TriggerPrefix != prefix {
		t.Fatalf("pinned own claim: err = %v, trigger = %q, want %q", err, again.TriggerPrefix, prefix)
	}
	release()
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Errorf("the rollback of a re-resolved prefix released the live claim: %v", err)
	}

	// The claim lookup reads the SID map; with the map closed it fails.
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("hold the function: %v", err)
	}
	if err := objs.Close(); err != nil {
		t.Fatal(err)
	}
	failing := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", &fn)
	release, err = s.allocateUsidFunctionPrefix(failing, loc, v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, &fn, nil)
	if release == nil || err == nil || errors.Is(err, locator.ErrFunctionInUse) || failing.TriggerPrefix != "" {
		t.Fatalf("failed claim lookup: err = %v, trigger = %q, want the lookup error and no trigger", err, failing.TriggerPrefix)
	}
	if got := err.Error(); len(got) < 19 || got[:19] != "list SID functions:" {
		t.Errorf("err = %q, want the lookup error unwrapped by the locator name", got)
	}
}
