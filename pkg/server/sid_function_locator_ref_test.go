package server

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// resolveLocatorRef materializes a SID prefix from sidFunc.LocatorRef and
// returns the rollback that undoes whatever it allocated. It is what
// createOneSidFunction runs, without an identity or a usable check. The
// shape is action-dependent:
//
//   - classic actions: mint a full 128-bit service SID, materialized as a
//     /128 trigger_prefix (works for both locator behaviors; a uSID
//     locator's zero-padded /128 is exactly the terminal-uDT/uDX form)
//   - uN / uT: the uSID locator's own prefix (block + node, e.g. /48).
//     Nothing is allocated -- the locator prefix IS the trigger.
//   - uA and the /64-shaped REPLACE behaviors: mint a function CSID from
//     the uSID locator and materialize block + node + function as a /64.
//     The allocation doubles as the uSID claim, so claimLocatorFunction is
//     skipped for locator_ref entries.
func (s *SidFunctionServer) resolveLocatorRef(sidFunc *v1.SidFunction) (func(), error) {
	return s.resolveLocatorRefFor(sidFunc, sidhold.Anonymous, nil)
}

// locator_ref registration is action-aware: uN/uT take the uSID locator's
// own prefix (nothing allocated), uA and the /64-shaped REPLACE behaviors
// mint a function CSID (the allocation doubling as the uSID claim), and
// everything else keeps the classic /128 materialization.

func lrefServer(t *testing.T, mgr *locator.Manager) *SidFunctionServer {
	t.Helper()
	return NewSidFunctionServer(nil, nil, mgr, zap.NewNop())
}

func lref(action v1.Srv6LocalAction, name string, fn *uint32) *v1.SidFunction {
	return &v1.SidFunction{
		Action:     action,
		LocatorRef: &v1.LocatorRef{Name: name, Function: fn},
	}
}

func TestResolveLocatorRef_UsidShapes(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }

	t.Run("uN takes the locator prefix without allocating", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := lrefServer(t, mgr)
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "loc1", nil)
		release, err := s.resolveLocatorRef(sf)
		if err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		release()
		if sf.TriggerPrefix != "fd00:aaaa:b002::/48" {
			t.Errorf("trigger = %q, want the locator /48", sf.TriggerPrefix)
		}
		// Nothing was allocated: the whole function range stays free.
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Errorf("uN locator_ref must not consume a function: %v", err)
		}
	})

	t.Run("uN rejects a pinned function", func(t *testing.T) {
		s := lrefServer(t, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"))
		_, err := s.resolveLocatorRef(lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "loc1", u32(5)))
		if err == nil || !strings.Contains(err.Error(), "no function CSID") {
			t.Fatalf("err = %v, want function rejection", err)
		}
	})

	t.Run("uN rejects a classic locator", func(t *testing.T) {
		mgr := locator.NewManager()
		if err := mgr.Add(&locator.Locator{
			Name: "cls", Prefix: netip.MustParsePrefix("fd00:cccc::/48"),
			BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
			Behavior: locator.BehaviorClassic, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
		}); err != nil {
			t.Fatalf("add classic locator: %v", err)
		}
		s := lrefServer(t, mgr)
		_, err := s.resolveLocatorRef(lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "cls", nil))
		if err == nil || !strings.Contains(err.Error(), "usid locator") {
			t.Fatalf("err = %v, want usid-locator requirement", err)
		}
	})

	t.Run("uA mints a /64 and the allocation is the claim", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := lrefServer(t, mgr)
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", u32(0xd004))
		release, err := s.resolveLocatorRef(sf)
		if err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		if sf.TriggerPrefix != "fd00:aaaa:b002:d004::/64" {
			t.Errorf("trigger = %q, want fd00:aaaa:b002:d004::/64", sf.TriggerPrefix)
		}
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); err == nil {
			t.Error("the minted CSID must be claimed against service SIDs")
		}
		release()
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Errorf("after release: %v", err)
		}
	})

	t.Run("REPLACE derives the block length and mints a /64", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		s := lrefServer(t, mgr)
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "loc1", u32(0xd004))
		if _, err := s.resolveLocatorRef(sf); err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		if sf.TriggerPrefix != "fd00:aaaa:b002:d004::/64" {
			t.Errorf("trigger = %q, want /64", sf.TriggerPrefix)
		}
		if sf.UsidBlockLen == nil || *sf.UsidBlockLen != 32 {
			t.Errorf("usid_block_len = %v, want derived 32", sf.UsidBlockLen)
		}
	})

	t.Run("REPLACE rejects a contradicting block length", func(t *testing.T) {
		s := lrefServer(t, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"))
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "loc1", u32(0xd004))
		bl := uint32(48)
		sf.UsidBlockLen = &bl
		if _, err := s.resolveLocatorRef(sf); err == nil || !strings.Contains(err.Error(), "contradicts") {
			t.Fatalf("err = %v, want contradiction rejection", err)
		}
	})

	t.Run("REPLACE rejects csid_len 16 from a locator_ref", func(t *testing.T) {
		s := lrefServer(t, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"))
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, "loc1", u32(0xd004))
		cl := uint32(16)
		sf.CsidLen = &cl
		if _, err := s.resolveLocatorRef(sf); err == nil || !strings.Contains(err.Error(), "csid_len 32 only") {
			t.Fatalf("err = %v, want csid_len rejection", err)
		}
	})

	t.Run("End.LBS takes the locator prefix like uN", func(t *testing.T) {
		s := lrefServer(t, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"))
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS, "loc1", nil)
		if _, err := s.resolveLocatorRef(sf); err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		if sf.TriggerPrefix != "fd00:aaaa:b002::/48" {
			t.Errorf("trigger = %q, want the locator /48", sf.TriggerPrefix)
		}
	})

	t.Run("End.XLBS mints a /64 like uA", func(t *testing.T) {
		s := lrefServer(t, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"))
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS, "loc1", u32(0xd004))
		if _, err := s.resolveLocatorRef(sf); err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		if sf.TriggerPrefix != "fd00:aaaa:b002:d004::/64" {
			t.Errorf("trigger = %q, want /64", sf.TriggerPrefix)
		}
	})

	t.Run("a pinned CSID held by a service SID collides", func(t *testing.T) {
		mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
		fn := uint32(0xd004)
		if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
			t.Fatalf("service SID allocation: %v", err)
		}
		s := lrefServer(t, mgr)
		if _, err := s.resolveLocatorRef(lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", &fn)); err == nil {
			t.Fatal("minting a CSID a service SID holds must fail")
		}
	})
}

// The materialized prefix flows through protoToEntry's own validation:
// a locator-minted uA /64 passes the shape checks by construction.
func TestResolveLocatorRef_FeedsProtoToEntry(t *testing.T) {
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := lrefServer(t, mgr)
	sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", nil)
	sf.Nexthop = "fc00:23::1"
	if _, err := s.resolveLocatorRef(sf); err != nil {
		t.Fatalf("resolveLocatorRef: %v", err)
	}
	if _, _, err := s.protoToEntry(sf); err != nil {
		t.Fatalf("protoToEntry on the minted prefix: %v", err)
	}
}

func TestResolveLocatorRef_F4816AndF3232EndToEnd(t *testing.T) {
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name: "f4816", Prefix: netip.MustParsePrefix("fc00:0001:0002:0100::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
		Behavior: locator.BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add f4816: %v", err)
	}
	if err := mgr.Add(&locator.Locator{
		Name: "f3232", Prefix: netip.MustParsePrefix("fc00:0000:0001:0001::/64"),
		BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
		Behavior: locator.BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xffff_fffe,
	}); err != nil {
		t.Fatalf("add f3232: %v", err)
	}
	s := lrefServer(t, mgr)

	cases := []struct {
		name        string
		sf          *v1.SidFunction
		wantTrigger string
		wantBlock   uint8
		wantCsid    uint8
	}{
		{
			name:        "F4816 uN",
			sf:          lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "f4816", nil),
			wantTrigger: "fc00:1:2:100::/64",
			wantBlock:   6, wantCsid: 2,
		},
		{
			name: "F4816 uA",
			sf: func() *v1.SidFunction {
				fn := uint32(0x0200)
				sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "f4816", &fn)
				sf.Nexthop = "fc00:23::1"
				return sf
			}(),
			wantTrigger: "fc00:1:2:100:200::/80",
			wantBlock:   6, wantCsid: 2,
		},
		{
			name:        "F3232 uN",
			sf:          lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "f3232", nil),
			wantTrigger: "fc00:0:1:1::/64",
			wantBlock:   4, wantCsid: 4,
		},
		{
			name: "F3232 uA",
			sf: func() *v1.SidFunction {
				fn := uint32(0x0002_0003)
				sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "f3232", &fn)
				sf.Nexthop = "fc00:23::1"
				return sf
			}(),
			wantTrigger: "fc00:0:1:1:2:3::/96",
			wantBlock:   4, wantCsid: 4,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release, err := s.resolveLocatorRef(tc.sf)
			if err != nil {
				t.Fatalf("resolveLocatorRef: %v", err)
			}
			defer release()
			if tc.sf.TriggerPrefix != tc.wantTrigger {
				t.Errorf("trigger = %q, want %q", tc.sf.TriggerPrefix, tc.wantTrigger)
			}
			_, aux, err := s.protoToEntry(tc.sf)
			if err != nil {
				t.Fatalf("protoToEntry: %v", err)
			}
			_, bl, cl := bpf.SidAuxUsidData(aux)
			if bl != tc.wantBlock || cl != tc.wantCsid {
				t.Errorf("aux geometry = (%d, %d), want (%d, %d)", bl, cl, tc.wantBlock, tc.wantCsid)
			}
		})
	}

	t.Run("F3232 END_REPLACE rejected before allocation", func(t *testing.T) {
		freshMgr := locator.NewManager()
		if err := freshMgr.Add(&locator.Locator{
			Name: "f3232-rep", Prefix: netip.MustParsePrefix("fc00:0000:0001:0001::/64"),
			BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
			Behavior: locator.BehaviorNextCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xffff_fffe,
		}); err != nil {
			t.Fatalf("add f3232-rep: %v", err)
		}
		freshSrv := lrefServer(t, freshMgr)
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "f3232-rep", nil)
		if _, err := freshSrv.resolveLocatorRef(sf); err == nil {
			t.Fatal("expected F3232 END_REPLACE to fail shape validation before allocating")
		}
		_, b, err := freshMgr.AllocateSID("f3232-rep", nil)
		if err != nil {
			t.Fatalf("AllocateSID(f3232-rep): %v", err)
		}
		if b.Function != 1 {
			t.Errorf("first auto-allocated F3232 fn = %d, want 1 (rejected END_REPLACE must not advance cursor)", b.Function)
		}
	})
}

// End-to-end lifecycle with the real maps: a locator_ref uA creates a /64
// whose function stays claimed across an upsert (the pinned re-create
// resolves to the same prefix without double-allocating) and returns to
// the pool on delete.
func TestLocatorRefUA_CreateUpsertDelete(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, zap.NewNop())

	fn := uint32(0xd004)
	mk := func() *v1.SidFunction {
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, "loc1", &fn)
		sf.Nexthop = "fc00:23::1"
		return sf
	}
	if err := s.createOneSidFunction(mk()); err != nil {
		t.Fatalf("first create: %v", err)
	}
	const prefix = "fd00:aaaa:b002:d004::/64"
	t.Cleanup(func() { _ = s.deleteOneSidFunction(prefix) })

	upsert := mk()
	if err := s.createOneSidFunction(upsert); err != nil {
		t.Fatalf("pinned upsert: %v", err)
	}
	if upsert.TriggerPrefix != prefix {
		t.Errorf("upsert prefix = %q, want %q", upsert.TriggerPrefix, prefix)
	}
	if _, _, err := mgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("CSID after upsert: err = %v, want ErrFunctionInUse", err)
	}
	if err := s.deleteOneSidFunction(prefix); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		t.Fatalf("CSID was not released on delete: %v", err)
	}
}

// A uSID locator whose own prefix is an installed uN/uT trigger cannot be
// deleted without force: the entry holds no allocation binding, so the
// guard is the only thing standing between the delete and a stranded
// shift entry.
func TestDeleteLocatorGuarded_UsidPrefixTrigger(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	mgr := usidLocator(t, "loc1", "fd00:aaaa:b002::/48")
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, mgr, zap.NewNop())

	sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN, "loc1", nil)
	if err := s.createOneSidFunction(sf); err != nil {
		t.Fatalf("create uN from locator_ref: %v", err)
	}
	t.Cleanup(func() { _ = s.deleteOneSidFunction("fd00:aaaa:b002::/48") })

	// The refusal names the bindings too: they block the delete as well.
	bound, _, err := mgr.AllocateSID("loc1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteLocatorGuarded("loc1", false); err == nil ||
		!strings.Contains(err.Error(), "is the trigger of SID entry") ||
		!strings.Contains(err.Error(), "1 active bindings: "+bound.String()) {
		t.Fatalf("unforced delete: err = %v, want trigger-reference refusal that lists %s", err, bound)
	}
	mgr.ReleaseSID(bound)
	if err := s.deleteOneSidFunction("fd00:aaaa:b002::/48"); err != nil {
		t.Fatalf("delete the entry: %v", err)
	}
	if err := s.DeleteLocatorGuarded("loc1", false); err != nil {
		t.Fatalf("delete after the entry is gone: %v", err)
	}
}

// LocatorCreate echoes the STORED (host-bit-normalized) locator, not the
// request, so the response matches what Get/List and locator_ref resolve.
func TestLocatorCreate_ResponseIsNormalized(t *testing.T) {
	mgr := locator.NewManager()
	ls := NewLocatorServer(mgr, nil, nil)
	resp, err := ls.LocatorCreate(t.Context(), connect.NewRequest(&v1.LocatorCreateRequest{
		Locators: []*v1.Locator{{
			Name: "hb", Prefix: "fd00:aaaa:b002::1/48",
			BlockLen: 32, NodeLen: 16, FunctionLen: 16,
			Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID, FunctionAutoStart: proto.Uint32(1), FunctionAutoEnd: proto.Uint32(0xfffe),
		}},
	}))
	if err != nil {
		t.Fatalf("LocatorCreate: %v", err)
	}
	if len(resp.Msg.Created) != 1 || len(resp.Msg.Errors) != 0 {
		t.Fatalf("created=%d errors=%v", len(resp.Msg.Created), resp.Msg.Errors)
	}
	if got := resp.Msg.Created[0].Prefix; got != "fd00:aaaa:b002::/48" {
		t.Errorf("created prefix = %q, want the normalized fd00:aaaa:b002::/48", got)
	}
}

func TestResolveLocatorRef_ReplaceCSIDLocator16And32(t *testing.T) {
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name: "rep32", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add rep32: %v", err)
	}
	if err := mgr.Add(&locator.Locator{
		Name: "rep16", Prefix: netip.MustParsePrefix("fd00:aabb:ccde::/48"),
		BlockLen: 48, NodeLen: 0, FunctionLen: 16, ArgumentLen: 0,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 1, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add rep16: %v", err)
	}
	s := lrefServer(t, mgr)
	u32 := func(v uint32) *uint32 { return &v }

	t.Run("32-bit BehaviorReplaceCSID END_REPLACE derives block 48 and csid 32", func(t *testing.T) {
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "rep32", u32(0x2222))
		release, err := s.resolveLocatorRef(sf)
		if err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		defer release()
		if sf.TriggerPrefix != "fd00:aabb:ccdd:1111:2222::/80" {
			t.Errorf("trigger = %q, want /80", sf.TriggerPrefix)
		}
		if sf.UsidBlockLen == nil || *sf.UsidBlockLen != 48 || sf.CsidLen == nil || *sf.CsidLen != 32 {
			t.Errorf("derived geometry = (bl=%v, cl=%v), want (48, 32)", sf.UsidBlockLen, sf.CsidLen)
		}
		if _, _, err := s.protoToEntry(sf); err != nil {
			t.Fatalf("protoToEntry: %v", err)
		}
	})

	t.Run("16-bit BehaviorReplaceCSID END_X_REPLACE derives block 48 and csid 16", func(t *testing.T) {
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE, "rep16", u32(0x1234))
		sf.Nexthop = "fc00:23::1"
		release, err := s.resolveLocatorRef(sf)
		if err != nil {
			t.Fatalf("resolveLocatorRef: %v", err)
		}
		defer release()
		if sf.TriggerPrefix != "fd00:aabb:ccde:1234::/64" {
			t.Errorf("trigger = %q, want /64", sf.TriggerPrefix)
		}
		if sf.UsidBlockLen == nil || *sf.UsidBlockLen != 48 || sf.CsidLen == nil || *sf.CsidLen != 16 {
			t.Errorf("derived geometry = (bl=%v, cl=%v), want (48, 16)", sf.UsidBlockLen, sf.CsidLen)
		}
		_, aux, err := s.protoToEntry(sf)
		if err != nil {
			t.Fatalf("protoToEntry: %v", err)
		}
		_, bl, cl := bpf.SidAuxUsidData(aux)
		if bl != 6 || cl != 2 {
			t.Errorf("aux geometry = (%d, %d), want (6, 2)", bl, cl)
		}
	})

	t.Run("16-bit BehaviorReplaceCSID rejects contradicting csid_len=32", func(t *testing.T) {
		sf := lref(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE, "rep16", u32(0x1235))
		sf.CsidLen = u32(32)
		if _, err := s.resolveLocatorRef(sf); err == nil || !strings.Contains(err.Error(), "contradicts") {
			t.Fatalf("err = %v, want contradiction error", err)
		}
	})

	t.Run("NEXT-C-SID actions reject BehaviorReplaceCSID locator", func(t *testing.T) {
		for _, act := range []v1.Srv6LocalAction{
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
		} {
			if _, err := s.resolveLocatorRef(lref(act, "rep32", nil)); err == nil || !strings.Contains(err.Error(), "needs a usid locator") {
				t.Errorf("action %v on BehaviorReplaceCSID: err = %v, want usid-locator error", act, err)
			}
		}
	})

	t.Run("explicit END_REPLACE inside BehaviorReplaceCSID claims function against service SIDs", func(t *testing.T) {
		sf := &v1.SidFunction{
			TriggerPrefix: "fd00:aabb:ccde:5678::/64",
			Action:        v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
			UsidBlockLen:  u32(48),
			CsidLen:       u32(16),
		}
		release, err := s.claimLocatorFunction(sf)
		if err != nil {
			t.Fatalf("claimLocatorFunction: %v", err)
		}
		defer release()
		fn := uint32(0x5678)
		if _, _, err := mgr.AllocateSID("rep16", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatalf("AllocateSID(0x5678) = %v, want ErrFunctionInUse", err)
		}
	})
}
