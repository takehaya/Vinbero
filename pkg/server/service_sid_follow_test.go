package server

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"reflect"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type serviceSIDFixture struct{}

func (serviceSIDFixture) Resolve(string) (uint32, uint32, error)                { return 10, 100, nil }
func (serviceSIDFixture) ServiceSIDRecords() []export.ServiceSIDRecord          { return nil }
func (serviceSIDFixture) SaveServiceSIDRecords([]export.ServiceSIDRecord) error { return nil }

type failingDT6Ops struct {
	*bpf.MapOperations
	fail bool
}

func (o *failingDT6Ops) CreateReplaceServiceSID(service bpf.ReplaceServiceSID, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, id sidhold.Identity) error {
	if o.fail && entry.Action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6) {
		return errors.New("DT6 prefix install failed")
	}
	return o.MapOperations.CreateReplaceServiceSID(service, entry, aux, id)
}

func (o *failingDT6Ops) CreateSidFunctionAs(prefix string, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, owner bpf.OwnerTag, id sidhold.Identity) error {
	if o.fail && entry.Action == uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6) {
		return errors.New("DT6 host install failed")
	}
	return o.MapOperations.CreateSidFunctionAs(prefix, entry, aux, owner, id)
}

func TestOperatorRouteFollowsServiceSIDFallback(t *testing.T) {
	ops := &failingDT6Ops{MapOperations: sidRuleMapOps(t)}
	locs := locator.NewManager()
	locs.SetSIDIndex(ops)
	loc := locator.Locator{Name: "rep", Prefix: netip.MustParsePrefix("fd00:aabb:ccdd:1111::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 48,
		Behavior: locator.BehaviorReplaceCSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe}
	if err := locs.Add(&loc); err != nil {
		t.Fatal(err)
	}
	log := zap.NewNop()
	records := export.NewServiceSIDRecords(serviceSIDFixture{}, log)
	bindings := vrfbgp.NewManager()
	e := export.New(&fakeAdvertiser{}, ops, locs, bindings, serviceSIDFixture{}, "2001:db8::1", export.UnderlayConfig{}, log)
	e.SetServiceSIDRecords(records)
	defer e.Close()
	binding := vrfbgp.Binding{VRFName: "blue", VRFID: 3, VRFSaved: true, RD: "65000:100", ExportRTs: []string{"65000:100"}, Redistribute: []string{"static"}, DefaultLocator: loc.Name}
	if err := e.AddVRF(binding); err != nil {
		t.Fatal(err)
	}
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, bindings, locs)
	s.SetSidFunctionReader(ops, log)
	srv := &Server{bgpRouteSrv: s, mupSrv: NewMupServer(nil, "", 0, bindings, locs)}
	records.SetServiceChangeHook(srv.FollowServiceSID)
	const sid = "fd00:aabb:ccdd:1111:10::"
	req := connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
		Family: "vpnv4", Prefix: "10.1.0.0/24", Rd: "65000:200", RouteTargets: []string{"65000:200"},
		Srv6Sid: sid, NextHop: "2001:db8::1",
	}}})
	resp, err := s.BgpAdvertiseVpn(context.Background(), req)
	if err != nil || len(fa.vpn) != 1 || fa.vpn[0].SIDStructure.ArgumentLen != 48 {
		t.Fatalf("advertise: %v %v %+v", resp, err, fa.vpn)
	}
	// Outside the container indices, but inside the function range. The
	// existing service still works. A rebind must restore it at /128.
	if err := ops.CreateSidFunction(sid+"9/128", &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END)}, nil, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	binding.RD = "65000:101"
	if err := e.AddVRF(binding); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{sid + "/128": true, sid + "/80": false} {
		if _, ok, err := ops.GetSidFunctionExact(p); err != nil || ok != want {
			t.Fatalf("after rebind %s present=%t, want %t: %v", p, ok, want, err)
		}
	}
	if got := fa.vpn[len(fa.vpn)-1]; got.SIDStructure.ArgumentLen != 0 || got.Key() != fa.vpn[0].Key() {
		t.Fatalf("operator route after /128 fallback: %+v", got)
	}
	// The next attempt can widen DT4, but its DT6 install fails and
	// the exporter rolls DT4 back. Peers must not use the lost prefix.
	if err := ops.DeleteSidFunction(sid+"9/128", bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	ops.fail = true
	binding.RD = "65000:102"
	if err := e.AddVRF(binding); err == nil {
		t.Fatal("expected failed DT6 install")
	}
	if _, ok, err := ops.GetSidFunctionExact(sid + "/80"); err != nil || ok {
		t.Fatalf("DT4 prefix after rollback: present=%t err=%v", ok, err)
	}
	if got := fa.vpn[len(fa.vpn)-1]; got.SIDStructure.ArgumentLen != 0 {
		t.Fatalf("operator route after rollback: %+v", got)
	}
}

func TestServiceSIDRouteIndexFollowsSavedChanges(t *testing.T) {
	ctx := context.Background()
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	store := &toggledBgpRouteStore{}
	s.SetStore(store)
	srv := &Server{bgpRouteSrv: s, mupSrv: NewMupServer(nil, "", 0, nil, nil)}
	const a, b = "fd00:1::", "fd00:2::"
	advertise := func(sid string) {
		t.Helper()
		resp, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
			Family: "vpnv4", Prefix: "10.1.0.0/24", Rd: "65000:200", Srv6Sid: sid, NextHop: "2001:db8::1",
		}}}))
		if err != nil || (len(resp.Msg.Errors) > 0) != store.fail {
			t.Fatalf("advertise: %v %v", resp, err)
		}
	}
	check := func(want string) {
		t.Helper()
		fa.vpn = nil
		for _, sid := range []string{a, b} {
			srv.FollowServiceSID(netip.MustParseAddr(sid))
		}
		if want == "" {
			if len(fa.vpn) != 0 || len(s.persist.byService) != 0 {
				t.Fatalf("index after withdrawal: %+v, pushed %+v", s.persist.byService, fa.vpn)
			}
			return
		}
		if len(fa.vpn) != 1 || fa.vpn[0].SRv6SID != want {
			t.Fatalf("pushed %+v, want only %s", fa.vpn, want)
		}
	}
	advertise(a)
	store.fail = true
	advertise(b)
	check(a)
	store.fail = false
	advertise(b)
	check(b)
	withdraw := connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{{
		Family: "vpnv4", Prefix: "10.1.0.0/24", Rd: "65000:200",
	}}})
	fa.err = errors.New("withdraw failed")
	if resp, err := s.BgpWithdraw(ctx, withdraw); err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("failed withdrawal: %v %v", resp, err)
	}
	fa.err = nil
	check(b)
	if resp, err := s.BgpWithdraw(ctx, withdraw); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("withdrawal: %v %v", resp, err)
	}
	check("")
}

func TestServiceSIDRouteIndexAgainstLiveRecords(t *testing.T) {
	ctx := context.Background()
	store := &toggledBgpRouteStore{}
	start := func() *BgpRouteServer {
		s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, nil, nil, nil)
		s.SetStore(store)
		return s
	}
	s := start()
	rng := rand.New(rand.NewSource(983))
	for step := range 300 {
		prefix := fmt.Sprintf("10.1.%d.0/24", rng.Intn(12))
		store.fail = false
		switch rng.Intn(6) {
		case 0:
			saved := s.persist.snapshot()
			s = start()
			if err := s.Restore(ctx, saved); err != nil {
				t.Fatalf("step %d restore: %v", step, err)
			}
		case 1, 2:
			_, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{{
				Family: "vpnv4", Prefix: prefix, Rd: "65000:200",
			}}}))
			if err != nil {
				t.Fatalf("step %d withdraw: %v", step, err)
			}
		default:
			store.fail = rng.Intn(4) == 0
			sid := fmt.Sprintf("fd00:%x::", rng.Intn(4)+1)
			resp, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
				Family: "vpnv4", Prefix: prefix, Rd: "65000:200", Srv6Sid: sid, NextHop: "2001:db8::1",
			}}}))
			if err != nil || (len(resp.Msg.Errors) > 0) != store.fail {
				t.Fatalf("step %d advertise: %v %v", step, resp, err)
			}
		}
		want := make(map[netip.Addr]map[any]struct{})
		for key, route := range s.persist.vpn {
			addr := netip.MustParseAddr(route.SRv6SID)
			if want[addr] == nil {
				want[addr] = make(map[any]struct{})
			}
			want[addr][key] = struct{}{}
		}
		got := s.persist.byService
		if len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Fatalf("step %d: index %v, live records %v", step, got, want)
		}
	}
}
