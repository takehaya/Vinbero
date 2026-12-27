package server

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// A saved peer, peer group and dynamic neighbor range the start left out
// pending are listed with their reason, kept by every save, refused for a
// change GoBGP cannot make, and deleted. Putting the pending
// group installs it.
func TestBgpPeerServer_PendingBootRecords(t *testing.T) {
	ctx := context.Background()
	sess := gobgp.NewSession(zap.NewNop())
	if err := sess.Start(ctx, bgp.GlobalConfig{LocalASN: 65001, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = sess.Stop(ctx) }()
	statePath := filepath.Join(t.TempDir(), "state.json")
	resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewBgpPeerServer(sess, resMgr, zap.NewNop())
	pendingPeer := bgp.PeerConfig{Neighbor: "198.51.100.7", PeerGroup: "gone"}
	group := bgp.PeerGroupConfig{Name: "waiting", PeerASN: 65020, Families: []bgp.Family{bgp.FamilyVPNv4}, ImportPolicies: []string{"gone-policy"}}
	rng := bgp.DynamicNeighborConfig{Prefix: "203.0.113.0/24", PeerGroup: "waiting", MaxDynamicPeers: 4}
	srv.SeedBootState(nil, []bgp.PeerConfig{pendingPeer}, nil, nil)
	srv.SeedPeerGroupBootState(nil, []bgp.PeerGroupConfig{group}, nil, []bgp.DynamicNeighborConfig{rng})
	srv.SeedPendingBootState(
		map[string]string{"198.51.100.7": `peer group "gone" is gone`},
		map[string]string{"waiting": `import policy "gone-policy" is gone`},
		map[string]string{"203.0.113.0/24": `peer group "waiting" is pending`}, nil, nil,
	)

	list, err := srv.PeerList(ctx, connect.NewRequest(&v1.PeerListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if peers := list.Msg.GetPeers(); len(peers) != 1 || peers[0].GetNeighbor() != "198.51.100.7" || peers[0].GetPendingReason() == "" {
		t.Fatalf("PeerList = %v, want the pending peer with its reason", peers)
	}
	got, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "198.51.100.7"}))
	if err != nil || got.Msg.GetPeer().GetPendingReason() == "" {
		t.Fatalf("PeerGet = %v, %v; want the pending peer with its reason", got, err)
	}
	if _, err := srv.PeerUpdate(ctx, connect.NewRequest(&v1.PeerUpdateRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.7", PeerAsn: 65030},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerUpdate of a pending peer = %v, want FailedPrecondition", err)
	}
	if _, err := srv.PeerDisable(ctx, connect.NewRequest(&v1.PeerDisableRequest{Neighbor: "198.51.100.7"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerDisable of a pending peer = %v, want FailedPrecondition", err)
	} else if !strings.Contains(err.Error(), "every dynamic neighbor range") {
		t.Errorf("missing warning about overlapping ranges: %v", err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.8", PeerGroup: "waiting"},
	})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerAdd into a pending group = %v, want FailedPrecondition", err)
	}

	// An unrelated save keeps the pending records.
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.9", PeerAsn: 65040, Families: []string{"ipv6_unicast"}},
	})); err != nil {
		t.Fatalf("PeerAdd: %v", err)
	}
	if peers := resMgr.RuntimeBgpPeers(); len(peers) != 2 {
		t.Fatalf("state file peers = %+v, want the pending one kept", peers)
	}

	groups, err := srv.PeerGroupList(ctx, connect.NewRequest(&v1.PeerGroupListRequest{}))
	if err != nil || len(groups.Msg.GetPeerGroups()) != 1 || groups.Msg.GetPeerGroups()[0].GetPendingReason() == "" {
		t.Fatalf("PeerGroupList = %v, %v; want the pending group with its reason", groups, err)
	}
	ranges, err := srv.DynamicNeighborList(ctx, connect.NewRequest(&v1.DynamicNeighborListRequest{}))
	if err != nil || len(ranges.Msg.GetDynamicNeighbors()) != 1 || ranges.Msg.GetDynamicNeighbors()[0].GetPendingReason() == "" {
		t.Fatalf("DynamicNeighborList = %v, %v; want the pending range with its reason", ranges, err)
	}
	// A new range that covers the pending one would admit its addresses
	// into another group.
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{Name: "other", PeerAsn: 65050, Families: []string{"vpnv4"}, DefaultImportAction: "reject"},
	})); err != nil {
		t.Fatalf("PeerGroupPut: %v", err)
	}
	for _, prefix := range []string{"203.0.0.0/16", "203.0.113.0/24"} {
		if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
			DynamicNeighbor: &v1.BgpDynamicNeighborConfig{Prefix: prefix, PeerGroup: "other"},
		})); err == nil {
			t.Fatalf("DynamicNeighborAdd %s over the pending range succeeded", prefix)
		}
	}
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{Prefix: "203.0.113.128/25", PeerGroup: "other"},
	})); err != nil {
		t.Fatalf("DynamicNeighborAdd inside the pending range: %v", err)
	}

	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: "198.51.100.7"})); err != nil {
		t.Fatalf("PeerDelete of a pending peer: %v", err)
	}
	if _, err := srv.PeerGet(ctx, connect.NewRequest(&v1.PeerGetRequest{Neighbor: "198.51.100.7"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("PeerGet after delete = %v, want NotFound", err)
	}
	if _, err := srv.DynamicNeighborDelete(ctx, connect.NewRequest(&v1.DynamicNeighborDeleteRequest{Prefix: "203.0.113.0/24"})); err != nil {
		t.Fatalf("DynamicNeighborDelete of a pending range: %v", err)
	}
	if n := len(resMgr.RuntimeBgpPeers()) + len(resMgr.RuntimeBgpDynamicNeighbors()); n != 2 {
		t.Fatalf("state file after the deletes holds %d peers and ranges, want only the added peer and range", n)
	}
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{
		DynamicNeighbor: &v1.BgpDynamicNeighborConfig{Prefix: "203.0.0.0/16", PeerGroup: "other"},
	})); err != nil {
		t.Fatalf("DynamicNeighborAdd once the pending range is deleted: %v", err)
	}

	// Putting the group again, without the missing policy, installs it.
	if _, err := srv.PeerGroupPut(ctx, connect.NewRequest(&v1.PeerGroupPutRequest{
		PeerGroup: &v1.BgpPeerGroupConfig{Name: "waiting", PeerAsn: 65020, Families: []string{"vpnv4"}},
	})); err != nil {
		t.Fatalf("PeerGroupPut of the pending group: %v", err)
	}
	groups, err = srv.PeerGroupList(ctx, connect.NewRequest(&v1.PeerGroupListRequest{}))
	if err != nil || groups.Msg.GetPeerGroups()[0].GetPendingReason() != "" {
		t.Fatalf("PeerGroupList after put = %v, %v; want it no longer pending", groups, err)
	}
	if _, err := srv.PeerAdd(ctx, connect.NewRequest(&v1.PeerAddRequest{
		Peer: &v1.BgpPeerConfig{Neighbor: "198.51.100.8", PeerGroup: "waiting"},
	})); err != nil {
		t.Fatalf("PeerAdd into the installed group: %v", err)
	}
}

// releaseRecorder records the peers UpdateHeldPeer changes in GoBGP.
type releaseRecorder struct {
	bgp.PeerManager
	calls     []string
	deleteErr error
	enableErr error
}

func (r *releaseRecorder) GetPeer(_ context.Context, addr string) (bgp.PeerStatus, error) {
	return bgp.PeerStatus{Neighbor: addr, AdminDown: true}, nil
}

func (r *releaseRecorder) EnablePeer(_ context.Context, addr string) error {
	r.calls = append(r.calls, "enable:"+addr)
	return r.enableErr
}

func (r *releaseRecorder) DeletePeer(_ context.Context, addr string) error {
	r.calls = append(r.calls, "delete:"+addr)
	return r.deleteErr
}

// Opening the address of a pending policy assignment enables the peer of a
// record there, deletes the neighbor that holds an address without a peer,
// and leaves the address of a pending peer to that peer's own hold. A
// reason that is still pending only replaces the shown one.
func TestBgpPeerServer_UpdateHeldPeer(t *testing.T) {
	ctx := context.Background()
	rec := &releaseRecorder{}
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewBgpPeerServer(rec, resMgr, zap.NewNop())
	srv.SeedBootState(nil, []bgp.PeerConfig{
		{Neighbor: "192.0.2.1", PeerASN: 65001},
		{Neighbor: "192.0.2.2", PeerASN: 65002, AdminDown: true},
		{Neighbor: "192.0.2.3", PeerGroup: "gone"},
	}, nil, nil)
	held := map[string]string{"192.0.2.1": "import; export", "192.0.2.2": "held", "192.0.2.3": "held", "192.0.2.4": "held"}
	srv.SeedPendingBootState(map[string]string{"192.0.2.3": `peer group "gone" is gone`}, nil, nil, held, nil)
	if err := srv.UpdateHeldPeer(ctx, "192.0.2.1", "export"); err != nil {
		t.Fatal(err)
	}
	if got := srv.heldPeers["192.0.2.1"]; got != "export" || len(rec.calls) != 0 {
		t.Fatalf("held reason %q, GoBGP calls %v; want only the export reason and no call", got, rec.calls)
	}
	for _, addr := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.4"} {
		if err := srv.UpdateHeldPeer(ctx, addr, ""); err != nil {
			t.Fatalf("UpdateHeldPeer(%s): %v", addr, err)
		}
	}
	if want := []string{"enable:192.0.2.1", "delete:192.0.2.4"}; !slices.Equal(rec.calls, want) {
		t.Fatalf("GoBGP calls %v, want %v", rec.calls, want)
	}

	// A neighbor that holds an address without a peer and cannot be deleted
	// still holds it: nothing enables it.
	srv.SeedPendingBootState(nil, nil, nil, map[string]string{"192.0.2.5": "held"}, nil)
	rec.deleteErr = errors.New("refused")
	if err := srv.UpdateHeldPeer(ctx, "192.0.2.5", ""); err == nil {
		t.Fatal("UpdateHeldPeer hid the failed delete")
	}
	if _, err := srv.PeerEnable(ctx, connect.NewRequest(&v1.PeerEnableRequest{Neighbor: "192.0.2.5"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("PeerEnable of a neighbor whose delete failed = %v, want FailedPrecondition", err)
	}
}

// A range that covers the address of a pending record whose hold failed is
// refused until the record is deleted.
func TestRangeCoverReason(t *testing.T) {
	pending := map[string]string{"203.0.113.0/24": "", "2001:db8:1::/64": ""}
	unheld := map[string]string{"198.51.100.7": "refused"}
	for prefix, covers := range map[string]bool{
		"203.0.0.0/16": true, "203.0.113.0/24": true, "203.0.113.0/25": false,
		"198.51.100.0/24": true, "198.51.100.7/32": true, "198.51.100.8/29": false,
		"2001:db8::/32": true, "0.0.0.0/0": true, "::/0": true, "192.0.2.0/24": false,
	} {
		if got := RangeCoverReason(prefix, pending, unheld) != ""; got != covers {
			t.Errorf("RangeCoverReason(%s) covers = %v, want %v", prefix, got, covers)
		}
	}
	if RangeCoverReason("0.0.0.0/0", nil, nil) != "" {
		t.Error("nothing pending, yet a range waits")
	}
}

// failingDeleteManager can neither delete a peer nor read one back.
type failingDeleteManager struct{ bgp.PeerManager }

func (failingDeleteManager) GetPeer(context.Context, string) (bgp.PeerStatus, error) {
	return bgp.PeerStatus{}, errors.New("read failed")
}
func (failingDeleteManager) DeletePeer(context.Context, string) error {
	return errors.New("delete failed")
}

// A failed delete of a pending peer whose address no neighbor holds keeps
// the record and keeps refusing a range that covers the address.
func TestFailedDeleteOfAnUnheldPendingPeerKeepsRangesOut(t *testing.T) {
	const addr = "192.0.2.7"
	ctx := context.Background()
	srv := NewBgpPeerServer(failingDeleteManager{}, nil, zap.NewNop())
	srv.SeedBootState(nil, []bgp.PeerConfig{{Neighbor: addr, PeerGroup: "gone"}}, nil, nil)
	srv.SeedPeerGroupBootState([]bgp.PeerGroupConfig{{Name: "accept"}}, nil, nil, nil)
	srv.SeedPendingBootState(map[string]string{addr: "missing group"}, nil, nil, nil, map[string]string{addr: "hold failed"})
	if _, err := srv.PeerDelete(ctx, connect.NewRequest(&v1.PeerDeleteRequest{Neighbor: addr})); err == nil || srv.pendingPeers[addr] == "" {
		t.Fatalf("PeerDelete = %v, pending %v; want it failed and the record kept", err, srv.pendingPeers)
	}
	if _, err := srv.DynamicNeighborAdd(ctx, connect.NewRequest(&v1.DynamicNeighborAddRequest{DynamicNeighbor: &v1.BgpDynamicNeighborConfig{
		Prefix: "192.0.2.0/24", PeerGroup: "accept", AllowOpenImport: true,
	}})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("a range over the unheld address after the failed delete = %v, want FailedPrecondition", err)
	}
}
