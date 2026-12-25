package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

var errResetInPeerGone = errors.New("neighbor that has 192.0.2.22 doesn't exist")

// failingResetInPeerManager applies an update and then fails the soft reset
// in asked for after it, as a session does when the peer left GoBGP between
// the update and the reset.
type failingResetInPeerManager struct {
	bgp.PeerManager
	live    bgp.PeerConfig
	updates int
}

func (m *failingResetInPeerManager) GetPeer(_ context.Context, neighbor string) (bgp.PeerStatus, error) {
	if neighbor != m.live.Neighbor {
		return bgp.PeerStatus{}, bgp.ErrPeerNotFound
	}
	return bgp.PeerStatus{Neighbor: m.live.Neighbor, PeerASN: m.live.PeerASN, Description: m.live.Description}, nil
}

func (m *failingResetInPeerManager) UpdatePeer(_ context.Context, p bgp.PeerConfig, doSoftResetIn bool) (bgp.UpdatePeerResult, error) {
	m.updates++
	m.live = p
	if !doSoftResetIn {
		return bgp.UpdatePeerResult{NeedsSoftResetIn: true}, nil
	}
	return bgp.UpdatePeerResult{NeedsSoftResetIn: true},
		fmt.Errorf("%w: soft-reset in (%s): %w", bgp.ErrPeerSoftResetFailed, p.Neighbor, errResetInPeerGone)
}

// A PeerUpdate whose soft reset in fails afterwards is in effect: it must
// stay recorded and in GoBGP, and the error must say so, not undo it.
func TestPeerUpdateIsKeptWhenOnlyItsSoftResetInFails(t *testing.T) {
	ctx := context.Background()
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	prev := bgp.PeerConfig{Neighbor: "192.0.2.22", PeerASN: 65022, Description: "old"}
	mgr := &failingResetInPeerManager{live: prev}
	srv := NewBgpPeerServer(mgr, res, zap.NewNop())
	srv.SeedBootState(nil, []bgp.PeerConfig{prev}, nil, nil)

	_, err = srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer:          &v1.BgpPeerConfig{Neighbor: "192.0.2.22", PeerAsn: 65022, Description: "new"},
		DoSoftResetIn: true,
	}))
	if !errors.Is(err, errResetInPeerGone) || !errors.Is(err, bgp.ErrPeerSoftResetFailed) {
		t.Fatalf("PeerUpdate with a failing soft reset in = %v, want the reset error", err)
	}
	if !strings.Contains(err.Error(), "updated and saved") {
		t.Fatalf("PeerUpdate error %q does not say the update took effect", err)
	}
	peers := res.RuntimeBgpPeers()
	if len(peers) != 1 || peers[0].Description != "new" {
		t.Fatalf("recorded peers = %+v, want the updated one", peers)
	}
	if mgr.live.Description != "new" || mgr.updates != 1 {
		t.Fatalf("GoBGP runs description %q after %d updates, want new after 1 (no revert)", mgr.live.Description, mgr.updates)
	}
}
