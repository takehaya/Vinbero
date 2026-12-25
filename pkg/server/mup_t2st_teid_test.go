package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// Two T2STs whose TEIDs differ only past teid_len are one NLRI on the wire,
// so they are one local route: the second create replaces the first, the
// list shows one row with the TEID prefix, and a delete under either TEID
// removes it. Kept as two routes, deleting one withdrew the NLRI at the peers
// while the list still showed the other as advertised.
func TestMupServer_T2STTEIDPastPrefixIsOneRoute(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	t2st := func(teid uint32) *v1.BgpMupRoute {
		return &v1.BgpMupRoute{RouteType: "t2st", Rd: "65000:1", Endpoint: "192.0.2.1", Teid: teid, TeidLen: 24, SegmentId2: 65000, SegmentId4: 1}
	}
	mupCreate(t, s, t2st(0x12345600), t2st(0x123456FF))
	listed := mupListRoutes(t, s)
	if len(listed) != 1 || listed[0].GetTeid() != 0x12345600 {
		t.Fatalf("MupList = %v, want one T2ST with TEID 0x12345600", listed)
	}
	for _, r := range adv.pushedT2ST {
		if r.TEID != 0x12345600 {
			t.Errorf("pushed TEID %#x, want 0x12345600", r.TEID)
		}
	}
	resp, err := s.MupDelete(context.Background(), connect.NewRequest(&v1.MupDeleteRequest{Routes: []*v1.BgpMupRoute{t2st(0x123456AB)}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("MupDelete: %v %v", err, resp.Msg.GetErrors())
	}
	if got := mupListRoutes(t, s); len(got) != 0 {
		t.Errorf("MupList after the delete = %v, want none", got)
	}
	want := bgp.MUPT2STKey{RD: "65000:1", Endpoint: "192.0.2.1", TEID: 0x12345600, TEIDLen: 24}
	if len(adv.wdT2ST) != 1 || adv.wdT2ST[0] != want {
		t.Errorf("withdrawn %v, want [%v]", adv.wdT2ST, want)
	}
}

// An earlier version saved two T2STs whose TEIDs differ only past teid_len
// as two records. They are one route now: the restore keeps the last of them
// and advertises it once.
func TestMupServer_RestoreCollapsesT2STTEIDsPastPrefix(t *testing.T) {
	adv := &fakeMUPController{}
	s := NewMupServer(adv, mupTestNH, 0, nil, nil)
	rec := func(teid uint32) netresource.ManagedMupRoute {
		return netresource.ManagedMupRoute{RouteType: "t2st", RD: "65000:1", Endpoint: "192.0.2.1", TEID: teid, TEIDLen: 24, NextHop: mupTestNH}
	}
	if err := s.Restore(context.Background(), []netresource.ManagedMupRoute{rec(0x12345600), rec(0x123456FF)}); err != nil {
		t.Fatal(err)
	}
	if len(adv.pushedT2ST) != 1 || adv.pushedT2ST[0].TEID != 0x12345600 {
		t.Errorf("pushed %+v, want one T2ST with TEID 0x12345600", adv.pushedT2ST)
	}
	if listed := mupListRoutes(t, s); len(listed) != 1 {
		t.Errorf("MupList = %v, want one row", listed)
	}
}
