package server

import (
	"context"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// A route created without next_hop goes out with bgp.global.next_hop, and
// its record saves no next hop: after a restart with another
// bgp.global.next_hop the route goes out with the new one. A next hop the
// request names is saved and kept.
func TestMupServer_DefaultNextHopFollowsTheDaemonAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	res, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := NewMupServer(&fakeMUPController{}, "2001:db8:ff::1", 0, nil, nil)
	s.SetStore(res)
	if resp := mupCreate(t, s,
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.10", Srv6Sid: "fd00:1:1:10::"},
		&v1.BgpMupRoute{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.11", Srv6Sid: "fd00:1:1:11::", NextHop: "2001:db8:ee::1"},
	); len(resp.Errors) != 0 {
		t.Fatalf("MupCreate: %v", resp.Errors)
	}
	if listed := mupListRoutes(t, s); len(listed) != 2 || listed[0].GetNextHop() != "2001:db8:ff::1" {
		t.Fatalf("MupList = %v, want the default route listed with the next hop it goes out with", listed)
	}
	saved := map[string]string{}
	for _, rec := range res.RuntimeMupRoutes() {
		saved[rec.Address] = rec.NextHop
	}
	if saved["192.0.2.10"] != "" || saved["192.0.2.11"] != "2001:db8:ee::1" {
		t.Fatalf("saved next hops = %v, want none for the default and the named one kept", saved)
	}

	res2, err := netresource.NewResourceManager(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	adv2 := &fakeMUPController{}
	s2 := NewMupServer(adv2, "2001:db8:ff::2", 0, nil, nil)
	s2.SetStore(res2)
	if err := s2.Restore(context.Background(), res2.RuntimeMupRoutes()); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range adv2.pushedDSD {
		got[r.Address] = r.NextHop
	}
	if got["192.0.2.10"] != "2001:db8:ff::2" || got["192.0.2.11"] != "2001:db8:ee::1" {
		t.Errorf("restored next hops = %v, want 2001:db8:ff::2 (the daemon's now) and 2001:db8:ee::1", got)
	}
}
