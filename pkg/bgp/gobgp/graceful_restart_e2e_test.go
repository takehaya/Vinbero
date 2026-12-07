package gobgp_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// The restart path of the daemon, on real maps: an earlier run's applier left
// two VPN triggers over their ECMP groups. The restarted applier keeps both
// while the neighbor is down. The neighbor then sends one of the two routes
// again and its End-of-RIB; the sweep that follows removes the other trigger
// and the earlier groups, and the delivered prefix forwards over a group of
// this run. Wired as cmd/vinberod does: subscribe, then add the neighbor.
// Needs root (it loads the BPF collection).
func TestE2E_GracefulRestartSweepsAfterEndOfRIB(t *testing.T) {
	ctx := context.Background()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs root): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	m := bpf.NewMapOperations(objs)

	// What the earlier run left.
	const asn = 65002
	segs, n, _ := bpf.ParseSegments([]string{"fd00:1:1:a::"})
	earlier := func(group uint32) *bpf.HeadendEntry {
		return &bpf.HeadendEntry{Mode: 2, NumSegments: n, Segments: segs, DstAddr: segs[0], GroupId: group}
	}
	for prefix, group := range map[string]uint32{"10.9.1.0/24": 1, "10.9.2.0/24": 2} {
		if err := m.PutEcmpGroup(group, []bpf.EcmpPath{{Entry: earlier(0), Weight: 1}}, bpf.OwnerBGPVPNGroup(asn)); err != nil {
			t.Fatalf("seed group: %v", err)
		}
		if err := m.CreateHeadendV4(prefix, earlier(group), bpf.OwnerBGPVPN(asn, "")); err != nil {
			t.Fatalf("seed trigger: %v", err)
		}
	}

	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:2:2::/48"), BlockLen: 32, NodeLen: 16,
		FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFF,
	}); err != nil {
		t.Fatalf("locator Add: %v", err)
	}
	applier := apply.NewApplier(m, locs, vrfbgp.NewManager(), fib.NewKernelInjector(), "LOC1", asn, zap.NewNop(), apply.WithGracefulRestart())
	if _, err := m.GetHeadendV4("10.9.2.0/24"); err != nil {
		t.Fatalf("the restarted applier removed an earlier trigger at construction: %v", err)
	}

	sp := startSpeaker(t)
	t.Cleanup(func() { _ = sp.Stop(ctx) })
	d := demux.New(sp, sp, zap.NewNop())
	if _, err := d.RegisterBuiltin("applier", nil, applier.Apply); err != nil {
		t.Fatalf("RegisterBuiltin: %v", err)
	}
	swept := make(chan apply.RetainedSweep, 1)
	rs := apply.NewRestartSync([]apply.RestartPeer{{Peer: netip.MustParseAddr("127.0.0.1"), Families: []bgp.Family{bgp.FamilyVPNv4}}},
		time.Minute, func(string, time.Duration) {
			res, err := applier.SweepRetained()
			if err != nil {
				t.Errorf("SweepRetained: %v", err)
			}
			swept <- res
		}, zap.NewNop())
	t.Cleanup(rs.Stop)
	d.SetEndOfRIBHandler(rs.EndOfRIB)
	if err := d.Start(); err != nil {
		t.Fatalf("demux Start: %v", err)
	}
	t.Cleanup(d.Stop)
	rs.Arm()

	h := startHelper(t, true)
	addHelperRoute(t, h, "10.9.1.0/24")
	addHelperPeer(t, sp, &bgp.GracefulRestart{RestartTimeSec: 120, Families: []bgp.Family{bgp.FamilyVPNv4}, Restarting: true})

	var res apply.RetainedSweep
	select {
	case res = <-swept:
	case <-time.After(30 * time.Second):
		t.Fatal("no sweep after the neighbor's End-of-RIB")
	}
	if res.Triggers != 1 || res.Groups != 2 || res.Failed != 0 {
		t.Errorf("sweep = %+v, want the undelivered trigger and both earlier groups", res)
	}
	kept, err := m.GetHeadendV4("10.9.1.0/24")
	if err != nil {
		t.Fatalf("the delivered prefix lost its trigger: %v", err)
	}
	if kept.GroupId <= 2 {
		t.Errorf("delivered trigger names group %d, want one of this run (above the earlier ids)", kept.GroupId)
	}
	if _, err := m.GetHeadendV4("10.9.2.0/24"); err == nil {
		t.Error("the undelivered trigger is still installed after the sweep")
	}
	groups, err := m.ListEcmpGroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint32{1, 2} {
		if _, ok := groups[id]; ok {
			t.Errorf("earlier group %d still installed", id)
		}
	}
	if _, ok := groups[kept.GroupId]; !ok {
		t.Errorf("the delivered prefix's group %d is missing", kept.GroupId)
	}
}
