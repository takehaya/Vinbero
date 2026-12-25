package server

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// unrestoredRec is one unrestored record of a test: of the key of the
// request's entry i when match is set, of another key otherwise.
type unrestoredRec struct {
	i     int
	match bool
}

// unrestoredCase is a route RPC of n entries, for the keys 0..n-1, run on
// a service whose unrestored records are recs. list returns those records
// as the service holds them.
type unrestoredCase struct {
	name string
	// del is set for a delete or withdraw, which saves only when it
	// removes a record.
	del   bool
	start func(st *countingRouteStore, n int, recs []unrestoredRec) (run func() ([]*v1.OperationError, error), list func() any)
}

func unrestoredAddr(i int) string { return fmt.Sprintf("192.0.%d.%d", i/250, i%250+1) }

func unrestoredPrefix(i int) string { return fmt.Sprintf("10.%d.%d.0/24", i/250, i%250) }

func unrestoredRD(match bool) string {
	if match {
		return "65000:1"
	}
	return "65000:2"
}

func unrestoredEndpoint(match bool) string {
	if match {
		return "fd00:2::1"
	}
	return "fd00:3::1"
}

func mupUnrestoredServer(st *countingRouteStore, recs []unrestoredRec) *MupServer {
	s := NewMupServer(&fakeMUPController{}, mupTestNH, 0, nil, nil)
	s.SetStore(st)
	for _, r := range recs {
		s.unrestored = append(s.unrestored, netresource.ManagedMupRoute{RouteType: "dsd", RD: unrestoredRD(r.match), Address: unrestoredAddr(r.i), SRv6SID: "fd00:1:1:10::"})
	}
	return s
}

func mupUnrestoredRoutes(n int) []*v1.BgpMupRoute {
	out := make([]*v1.BgpMupRoute, n)
	for i := range out {
		out[i] = &v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: unrestoredAddr(i), Srv6Sid: "fd00:1:1:10::"}
	}
	return out
}

func srUnrestoredServer(st *countingRouteStore, recs []unrestoredRec) *SrPolicyServer {
	s := NewSrPolicyServer(&fakeSRPolicyCtrl{hasLocal: map[srPolicyTestKey]bool{}}, &fakeSRPolicyAdv{}, mupTestNH, 0)
	s.SetStore(st)
	for _, r := range recs {
		s.unrestored = append(s.unrestored, netresource.ManagedSrPolicy{Color: uint32(100 + r.i), Endpoint: unrestoredEndpoint(r.match), Segments: []string{"fd00:10::1"}})
	}
	return s
}

func vpnUnrestoredServer(st *countingRouteStore, recs []unrestoredRec) *BgpRouteServer {
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, nil, nil, nil)
	s.SetStore(st)
	for _, r := range recs {
		s.persist.unrestored.VPN = append(s.persist.unrestored.VPN, netresource.ManagedBgpVpnRoute{Family: "vpnv4", Prefix: unrestoredPrefix(r.i), RD: unrestoredRD(r.match), SRv6SID: "fd00:1:1:10::", NextHop: "2001:db8::1"})
	}
	return s
}

// runUnrestored runs run and returns how many of its entries failed.
func runUnrestored(t *testing.T, run func() ([]*v1.OperationError, error)) int {
	t.Helper()
	opErrs, err := run()
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return len(opErrs)
}

var unrestoredCases = []unrestoredCase{
	{name: "MupCreate", start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := mupUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				resp, err := s.MupCreate(context.Background(), connect.NewRequest(&v1.MupCreateRequest{Routes: mupUnrestoredRoutes(n)}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.unrestored)
			}
	}},
	{name: "MupDelete", del: true, start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := mupUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				resp, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{Routes: mupUnrestoredRoutes(n)}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.unrestored)
			}
	}},
	{name: "SrPolicyCreate", start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := srUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				defs := make([]*v1.SrPolicyDef, n)
				for i := range defs {
					defs[i] = &v1.SrPolicyDef{Color: uint32(100 + i), Endpoint: "fd00:2::1", Segments: []string{"fd00:10::1"}}
				}
				resp, err := s.SrPolicyCreate(context.Background(), connect.NewRequest(&v1.SrPolicyCreateRequest{Policies: defs}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.unrestored)
			}
	}},
	{name: "SrPolicyDelete", del: true, start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := srUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				keys := make([]*v1.SrPolicyKey, n)
				for i := range keys {
					keys[i] = &v1.SrPolicyKey{Color: uint32(100 + i), Endpoint: "fd00:2::1"}
				}
				resp, err := s.SrPolicyDelete(context.Background(), connect.NewRequest(&v1.SrPolicyDeleteRequest{Keys: keys}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.unrestored)
			}
	}},
	{name: "BgpAdvertiseVpn", start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := vpnUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				routes := make([]*v1.BgpVpnRoute, n)
				for i := range routes {
					routes[i] = &v1.BgpVpnRoute{Family: "vpnv4", Prefix: unrestoredPrefix(i), Rd: "65000:1", RouteTargets: []string{"65000:1"}, Srv6Sid: "fd00:1:1:10::", NextHop: "2001:db8::1"}
				}
				resp, err := s.BgpAdvertiseVpn(context.Background(), connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: routes}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.persist.unrestored.VPN)
			}
	}},
	{name: "BgpWithdraw", del: true, start: func(st *countingRouteStore, n int, recs []unrestoredRec) (func() ([]*v1.OperationError, error), func() any) {
		s := vpnUnrestoredServer(st, recs)
		return func() ([]*v1.OperationError, error) {
				keys := make([]*v1.BgpRouteKey, n)
				for i := range keys {
					keys[i] = &v1.BgpRouteKey{Family: "vpnv4", Prefix: unrestoredPrefix(i), Rd: "65000:1"}
				}
				resp, err := s.BgpWithdraw(context.Background(), connect.NewRequest(&v1.BgpWithdrawRequest{Keys: keys}))
				return resp.Msg.GetErrors(), err
			}, func() any {
				return slices.Clone(s.persist.unrestored.VPN)
			}
	}},
}

// A request of N entries on a service with U unrestored records holds
// memory in O(N + U) until its save, whether its entries match unrestored
// records or not. Keeping the list as each entry found it, for a failed
// save to put back, held N copies of it: about 200 MB here, for N = U =
// 1000 MUP routes.
func TestRouteRPCHoldsTheUnrestoredListOnce(t *testing.T) {
	const n = 1000
	const limit = 16 << 20
	for _, c := range unrestoredCases {
		for _, match := range []bool{false, true} {
			if c.del && !match {
				continue
			}
			t.Run(fmt.Sprintf("%s/match=%v", c.name, match), func(t *testing.T) {
				recs := make([]unrestoredRec, n)
				for i := range recs {
					recs[i] = unrestoredRec{i: i, match: match}
				}
				st := &countingRouteStore{}
				run, _ := c.start(st, n, recs)
				var before, atSave runtime.MemStats
				st.onSave = func() {
					if st.saves() == 1 {
						runtime.GC()
						runtime.ReadMemStats(&atSave)
					}
				}
				runtime.GC()
				runtime.ReadMemStats(&before)
				if failed := runUnrestored(t, run); failed != 0 {
					t.Fatalf("%d entries failed", failed)
				}
				if st.saves() != 1 {
					t.Fatalf("%d saves, want 1", st.saves())
				}
				grew := int64(atSave.HeapAlloc) - int64(before.HeapAlloc)
				if grew > limit {
					t.Fatalf("N = U = %d: the live heap grew by %.1f MB up to the save, want at most %d MB", n, float64(grew)/1e6, limit>>20)
				}
				t.Logf("live heap grew by %.1f MB", float64(grew)/1e6)
			})
		}
	}
}

// When the save of a request fails, the unrestored records are back as they
// were, in their order; when it succeeds, the request's keys are gone and
// the rest keep their order.
func TestRouteRPCFailedSavePutsTheUnrestoredListBack(t *testing.T) {
	const n = 8
	// The records of the request's keys between those of other keys, so a
	// record put back in another place shows.
	recs := make([]unrestoredRec, 0, 2*n)
	others := make([]unrestoredRec, 0, n)
	for i := 0; i < n; i++ {
		recs = append(recs, unrestoredRec{i: i, match: true}, unrestoredRec{i: i, match: false})
		others = append(others, unrestoredRec{i: i, match: false})
	}
	for _, c := range unrestoredCases {
		t.Run(c.name, func(t *testing.T) {
			st := &countingRouteStore{err: errors.New("disk full")}
			run, list := c.start(st, n, recs)
			want := list()
			if failed := runUnrestored(t, run); failed != n {
				t.Fatalf("%d entries failed with the save, want %d", failed, n)
			}
			if got := list(); !reflect.DeepEqual(got, want) {
				t.Fatalf("after the failed save the unrestored records are\n%+v\nwant\n%+v", got, want)
			}

			st.err = nil
			if failed := runUnrestored(t, run); failed != 0 {
				t.Fatalf("%d entries failed with a save that works", failed)
			}
			_, wantOthers := c.start(&countingRouteStore{}, n, others)
			if got, w := list(), wantOthers(); !reflect.DeepEqual(got, w) {
				t.Fatalf("after the saved request the unrestored records are\n%+v\nwant\n%+v", got, w)
			}
		})
	}
}

func (c *countingRouteStore) saves() int { return c.mupSaves + c.bgpSaves + c.srSaves }

// A withdraw that fails after the save puts the unrestored records it
// removed back into the request's copy of the list, and the request saves
// them again.
func TestRouteRPCFailedWithdrawPutsTheUnrestoredRecordsBack(t *testing.T) {
	const n = 8
	recs := make([]unrestoredRec, 0, 2*n)
	for i := 0; i < n; i++ {
		recs = append(recs, unrestoredRec{i: i, match: true}, unrestoredRec{i: i, match: false})
	}
	st := &countingRouteStore{}
	s := vpnUnrestoredServer(st, recs)
	want := slices.Clone(s.persist.unrestored.VPN)
	s.advertiser.(*fakeAdvertiser).err = errors.New("session down")
	keys := make([]*v1.BgpRouteKey, n)
	for i := range keys {
		keys[i] = &v1.BgpRouteKey{Family: "vpnv4", Prefix: unrestoredPrefix(i), Rd: "65000:1"}
	}
	resp, err := s.BgpWithdraw(context.Background(), connect.NewRequest(&v1.BgpWithdrawRequest{Keys: keys}))
	if err != nil || len(resp.Msg.GetErrors()) != n {
		t.Fatalf("BgpWithdraw with failing withdraws: err=%v, %d entry errors; want %d", err, len(resp.Msg.GetErrors()), n)
	}
	if st.bgpSaves != 2 || len(st.lastBgp.VPN) != 2*n {
		t.Fatalf("%d saves, the last of %d records; want 2 saves, the last of all %d", st.bgpSaves, len(st.lastBgp.VPN), 2*n)
	}
	got := slices.Clone(s.persist.unrestored.VPN)
	key := func(r netresource.ManagedBgpVpnRoute) string { return r.RD + " " + r.Prefix }
	slices.SortFunc(got, func(a, b netresource.ManagedBgpVpnRoute) int { return strings.Compare(key(a), key(b)) })
	slices.SortFunc(want, func(a, b netresource.ManagedBgpVpnRoute) int { return strings.Compare(key(a), key(b)) })
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unrestored records after the failed withdraws\n%+v\nwant\n%+v", got, want)
	}
}
