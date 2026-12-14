package server

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
)

type unrestoredStatsManager struct{ fakeCplane }

func (*unrestoredStatsManager) Unrestored() []cplane.UnrestoredPlugin {
	return []cplane.UnrestoredPlugin{{Name: "broken", Reason: "module missing", Behaviors: []uint16{0x8001}}}
}
func TestNamedUnrestoredStats(t *testing.T) {
	s := &PluginServer{cplane: &unrestoredStatsManager{}}
	all, err := s.CplanePluginStats(context.Background(), connect.NewRequest(&v1.CplanePluginStatsRequest{}))
	if err != nil || len(all.Msg.Unrestored) != 1 {
		t.Fatalf("setup: %v, %v", all, err)
	}
	named, err := s.CplanePluginStats(context.Background(), connect.NewRequest(&v1.CplanePluginStatsRequest{Name: "broken"}))
	if err != nil {
		t.Fatalf("named stats lost the existing unrestored plugin: %v", err)
	}
	if len(named.Msg.Unrestored) != 1 {
		t.Fatal("named stats omitted unrestored reason and claim")
	}
}

type waitingStatsManager struct{ fakeCplane }

func (*waitingStatsManager) Unrestored() []cplane.UnrestoredPlugin {
	return []cplane.UnrestoredPlugin{{Name: "broken", Waiting: []cplane.WaitingDrain{
		{Name: "self", SID: netip.MustParseAddr("fd00:1:1:1::"), Phase: "draining", NotBefore: time.Unix(1000, 0)},
		{Name: "held", SID: netip.MustParseAddr("fd00:1:1:2::"), Phase: "held"},
	}}}
}

// An unrestored plugin's draining local SIDs go out under it, each with the
// earliest it can end, or none when it ends only once the plugin runs again
// or is unregistered.
func TestUnrestoredStatsShowWaitingDrains(t *testing.T) {
	s := &PluginServer{cplane: &waitingStatsManager{}}
	resp, err := s.CplanePluginStats(context.Background(), connect.NewRequest(&v1.CplanePluginStatsRequest{}))
	if err != nil || len(resp.Msg.Unrestored) != 1 {
		t.Fatalf("stats: %v, %v", resp, err)
	}
	got := resp.Msg.Unrestored[0].GetWaitingDrains()
	if len(got) != 2 || got[0].GetSid() != "fd00:1:1:1::" || got[0].GetPhase() != "draining" ||
		!got[0].GetNotBefore().AsTime().Equal(time.Unix(1000, 0)) || got[1].GetNotBefore() != nil {
		t.Fatalf("waiting drains %+v", got)
	}
}
