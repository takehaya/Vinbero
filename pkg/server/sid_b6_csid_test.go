package server

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

func bindingRequest(a v1.Srv6LocalAction) *v1.SidFunction {
	return &v1.SidFunction{Action: a, TriggerPrefix: "fd00:1:a:b::/64", SrcAddr: "fc00::1", Segments: []string{"fc00::2", "fc00::3"}, HeadendMode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED}
}

func TestB6CSIDRoundTrip(t *testing.T) {
	s := newProtoToEntryServer()
	const classic = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS
	for _, c := range []struct {
		a             v1.Srv6LocalAction
		prefix        string
		block, length uint32
	}{
		{classic, "fc00:1::1/128", 0, 0},
		{b6Next, "fd00:1:a:b::/64", 32, 16},
		{b6Next, "fd00:1:2:a:b::/80", 48, 16},
		{b6Next, "fd00:1:2:a:3:b::/96", 32, 32},
		{b6Replace, "fd00:1:a::/48", 32, 16},
		{b6Replace, "fd00:1:a:b::/64", 32, 32},
	} {
		sf := bindingRequest(c.a)
		sf.TriggerPrefix = c.prefix
		if c.a != classic {
			sf.UsidBlockLen = proto.Uint32(c.block)
			sf.CsidLen = proto.Uint32(c.length)
		}
		entry, aux, err := s.protoToEntry(sf)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Action != uint8(classic) || (entry.Flavor&bpf.B6CSIDFlag != 0) != (c.a != classic) {
			t.Fatalf("stored %v", entry)
		}
		got := s.snapshotToProto(c.prefix, bpf.SidSnapshot{Entry: *entry, Aux: aux})
		if !proto.Equal(got, sf) {
			t.Errorf("got %v want %v", got, sf)
		}
	}
}

func TestB6CSIDFields(t *testing.T) {
	s := newProtoToEntryServer()
	for _, c := range []struct {
		field  string
		change func(*v1.SidFunction)
	}{
		{"usid_block_len", func(f *v1.SidFunction) { f.UsidBlockLen = proto.Uint32(24) }},
		{"csid_len", func(f *v1.SidFunction) { f.CsidLen = proto.Uint32(8) }},
		{"trigger_prefix", func(f *v1.SidFunction) { f.TriggerPrefix = "fd00:1:a::/64" }},
		{"trigger_prefix", func(f *v1.SidFunction) { f.TriggerPrefix = "fd00:1:0:b::/64" }},
		{"trigger_prefix", func(f *v1.SidFunction) { f.TriggerPrefix = "fd00:1:a:b::/128" }},
		{"src_addr", func(f *v1.SidFunction) { f.SrcAddr = "" }},
		{"segments", func(f *v1.SidFunction) { f.Segments = nil }},
		{"segments", func(f *v1.SidFunction) { f.Segments = b6Segments(11) }},
		{"headend_mode", func(f *v1.SidFunction) { f.HeadendMode = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT }},
		{"nexthop", func(f *v1.SidFunction) { f.Nexthop = "fc00::1" }},
		{"vrf_name", func(f *v1.SidFunction) { f.VrfName = "lo" }},
		{"oif", func(f *v1.SidFunction) { f.Oif = 1 }},
		{"flavor", func(f *v1.SidFunction) { f.Flavor = v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP }},
		{"usid_block_len", func(f *v1.SidFunction) { f.Action = b6Replace }},
		{"usid_block_len", func(f *v1.SidFunction) { f.Action = b6Replace; f.UsidBlockLen = proto.Uint32(0xfffffff8) }},
		{"csid_len", func(f *v1.SidFunction) {
			f.Action = b6Replace
			f.UsidBlockLen = proto.Uint32(32)
			f.CsidLen = proto.Uint32(12)
		}},
		{"trigger_prefix", func(f *v1.SidFunction) {
			f.Action = b6Replace
			f.UsidBlockLen = proto.Uint32(32)
			f.TriggerPrefix = "fd00:1::/64"
		}},
		{"trigger_prefix", func(f *v1.SidFunction) {
			f.Action = b6Replace
			f.UsidBlockLen = proto.Uint32(32)
			f.TriggerPrefix = "fd00:1:a:b::/128"
		}},
		{"segments", func(f *v1.SidFunction) {
			f.Action = b6Replace
			f.UsidBlockLen = proto.Uint32(32)
			f.Segments = nil
		}},
		{"headend_mode", func(f *v1.SidFunction) {
			f.Action = b6Replace
			f.UsidBlockLen = proto.Uint32(32)
			f.HeadendMode = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT
		}},
	} {
		sf := bindingRequest(b6Next)
		c.change(sf)
		if _, _, err := s.protoToEntry(sf); err == nil || strings.Count(err.Error(), c.field) != 1 || !strings.Contains(err.Error(), sf.Action.String()) {
			t.Errorf("%v: %v, want %s and one mention of %s", sf, err, sf.Action, c.field)
		}
	}
}

func TestB6CSIDLocatorAndHold(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("needs BPF: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	for _, action := range []v1.Srv6LocalAction{b6Next, b6Replace} {
		t.Run(action.String(), func(t *testing.T) {
			const prefix = "fd00:aaaa:b002:d004::/64"
			fn := uint32(0xd004)
			req := func() *v1.SidFunction {
				sf := bindingRequest(action)
				sf.TriggerPrefix = ""
				sf.LocatorRef = &v1.LocatorRef{Name: "loc1", Function: &fn}
				return sf
			}
			start := func(ops *bpf.MapOperations) *SidFunctionServer {
				return NewSidFunctionServer(ops, nil, usidLocator(t, "loc1", "fd00:aaaa:b002::/48"), zap.NewNop())
			}
			ops := bpf.NewMapOperations(objs)
			s := start(ops)
			for i := 0; i < 2; i++ {
				sf := req()
				if err := s.createOneSidFunction(sf); err != nil || sf.TriggerPrefix != prefix {
					t.Fatalf("create %d: %v %v", i, sf, err)
				}
			}
			// Rebuild the index from just the pinned map entries.
			ops = bpf.NewMapOperations(objs)
			s = start(ops)
			live, held, csid, err := ops.SIDAtAddress(netip.MustParsePrefix(prefix).Addr())
			if err != nil || !live || held || !csid {
				t.Fatalf("live=%t held=%t csid=%t err=%v", live, held, csid, err)
			}
			if _, _, err := s.locatorMgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
				t.Fatalf("function after restart: %v", err)
			}
			if err := ops.OpenSidIdentities("", zap.NewNop()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ops.CloseSidIdentities() })
			ops.SetSidHoldTime(time.Minute)
			if err := s.createOneSidFunction(req()); err != nil {
				t.Fatal(err)
			}
			if err := s.deleteOneSidFunction(prefix); err != nil {
				t.Fatal(err)
			}
			if n, _, err := ops.RecoverSidHolds(); err != nil || n != 1 {
				t.Fatalf("holds %d: %v", n, err)
			}
			s = start(ops)
			other := req()
			other.Segments = []string{"fc00::9"}
			if err := s.createOneSidFunction(other); !errors.Is(err, bpf.ErrSIDHeld) {
				t.Fatalf("other policy: %v", err)
			}
			if err := s.createOneSidFunction(req()); err != nil {
				t.Fatal(err)
			}
			ops.SetSidHoldTime(0)
			if err := s.deleteOneSidFunction(prefix); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.locatorMgr.AllocateSID("loc1", &fn); err != nil {
				t.Fatalf("function after delete: %v", err)
			}
		})
	}
}

func TestB6CSIDDirectClaim(t *testing.T) {
	for _, action := range []v1.Srv6LocalAction{b6Next, b6Replace} {
		mgr := usidLocator(t, "L", "fd00:1:a::/48")
		s := NewSidFunctionServer(nil, nil, mgr, nil)
		fn := uint32(0xb)
		if _, _, err := mgr.AllocateSID("L", &fn); err != nil {
			t.Fatal(err)
		}
		if _, err := s.claimLocatorFunction(bindingRequest(action)); !errors.Is(err, locator.ErrFunctionInUse) {
			t.Errorf("%v accepted a function reserved by another SID: %v", action, err)
		}
	}
}
