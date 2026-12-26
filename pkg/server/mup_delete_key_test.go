package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A delete or a withdraw reads only the route type and the key fields
// (mup.proto), so a QFI, RQI or segment id out of range in it does not stop
// the route from being removed. A T2ST's teid_len is a key field and is
// still checked.
func TestMupDeleteAndWithdrawReadOnlyTheKey(t *testing.T) {
	ctx := context.Background()
	isd := func() *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "isd", Rd: "65000:1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:1::", SegmentId2: 1, SegmentId4: 1, NextHop: mupTestNH}
	}
	withJunk := func(r *v1.BgpMupRoute) *v1.BgpMupRoute {
		r.Qfi, r.Rqi, r.SegmentId2 = 64, 2, 0x10000
		return r
	}

	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	mupCreate(t, s, isd())
	resp, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{withJunk(isd())}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete: %v %v", err, resp.Msg.GetErrors())
	}
	if got := mupListRoutes(t, s); len(got) != 0 || len(adv.wdISD) != 1 {
		t.Errorf("after the delete: listed %v, withdrawn %v; want none listed and one withdrawn", got, adv.wdISD)
	}
	bad, err := s.MupDelete(ctx, connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{
		{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: 1, TeidLen: 33},
	}}))
	if err != nil || len(bad.Msg.Errors) != 1 {
		t.Errorf("MupDelete of a T2ST with teid_len 33: %v %v, want one error", err, bad.Msg.GetErrors())
	}

	badv := &fakeMUPController{}
	bs := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, badv, nil, nil)
	if r, err := bs.BgpAdvertiseMup(ctx, connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{isd()}})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("BgpAdvertiseMup: %v %v", err, r.Msg.GetErrors())
	}
	wd, err := bs.BgpWithdrawMup(ctx, connect.NewRequest(&v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{withJunk(isd())}}))
	if err != nil || len(wd.Msg.Errors) != 0 || len(badv.wdISD) != 1 {
		t.Errorf("BgpWithdrawMup: %v errors %v, withdrawn %v; want one withdrawn", err, wd.Msg.GetErrors(), badv.wdISD)
	}
}
