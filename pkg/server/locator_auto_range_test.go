package server

import (
	"context"
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/locator"
)

// A create that sets neither bound gets the default of the behavior, and an
// allocation from it succeeds; one that sets them keeps them, an explicit 0
// and 0 included (no automatic allocation).
func TestLocatorCreate_FunctionAutoRange(t *testing.T) {
	usid := func(name, prefix string, start, end *uint32) *v1.Locator {
		return &v1.Locator{Name: name, Prefix: prefix, BlockLen: 32, NodeLen: 16, FunctionLen: 16,
			Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_USID, FunctionAutoStart: start, FunctionAutoEnd: end}
	}
	classic := &v1.Locator{Name: "C", Prefix: "fd00:1:1::/48", BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC}
	for _, tc := range []struct {
		name         string
		in           *v1.Locator
		lo, hi       uint32
		allocFirstFn uint32 // 0: an automatic allocation must fail
	}{
		{"uSID with neither bound: the LIB band", usid("U", "fc00:0:b002::/48", nil, nil), 0xe000, 0xfdff, 0xe000},
		{"classic with neither bound: 16-65534", classic, 0x10, 0xfffe, 0x10},
		{"classic 8-bit function with neither bound: a range that fits", &v1.Locator{Name: "C8", Prefix: "fd00:1:2::/48",
			BlockLen: 32, NodeLen: 16, FunctionLen: 8, ArgumentLen: 72, Behavior: v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_CLASSIC}, 0x10, 0xfe, 0x10},
		{"an explicit 0 and 0: no automatic allocation", usid("M", "fc00:0:b003::/48", proto.Uint32(0), proto.Uint32(0)), 0, 0, 0},
		{"one bound set: the other is 0", usid("E", "fc00:0:b004::/48", nil, proto.Uint32(0x20)), 0, 0x20, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := locator.NewManager()
			srv := NewLocatorServer(mgr, nil, nil)
			resp, err := srv.LocatorCreate(context.Background(), connect.NewRequest(&v1.LocatorCreateRequest{Locators: []*v1.Locator{tc.in}}))
			if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 1 {
				t.Fatalf("create: err=%v resp=%v", err, resp.Msg)
			}
			got := resp.Msg.Created[0]
			if got.FunctionAutoStart == nil || got.FunctionAutoEnd == nil ||
				got.GetFunctionAutoStart() != tc.lo || got.GetFunctionAutoEnd() != tc.hi {
				t.Fatalf("created range %v-%v, want %#x-%#x", got.FunctionAutoStart, got.FunctionAutoEnd, tc.lo, tc.hi)
			}
			sid, b, err := mgr.AllocateSID(tc.in.GetName(), nil)
			if tc.allocFirstFn == 0 {
				if err == nil {
					t.Fatalf("automatic allocation from a 0-0 locator gave %s", sid)
				}
				return
			}
			if err != nil || b.Function != tc.allocFirstFn {
				t.Fatalf("automatic allocation: fn=%#x err=%v, want %#x", b.Function, err, tc.allocFirstFn)
			}
			if !netip.MustParsePrefix(tc.in.GetPrefix()).Contains(sid) {
				t.Fatalf("SID %s outside the locator", sid)
			}
		})
	}
}
