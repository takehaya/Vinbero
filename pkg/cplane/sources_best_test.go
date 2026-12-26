package cplane

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"go.uber.org/zap"
)

// Only a replay's route carries the path's best flag; a live event never
// does. A live event equal to the route a replay handed, dropped from the
// queue, tells the plugin nothing new: the path stays live and no group
// naming it is condemned, under REMOVE as under KEEP.
func TestDroppedLiveEventEqualToTheReplayedRouteIsNotALoss(t *testing.T) {
	for _, loss := range []v1.CplaneInputLoss{v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP, v1.CplaneInputLoss_CPLANE_INPUT_LOSS_REMOVE} {
		t.Run(loss.String(), func(t *testing.T) {
			raw := customInputPolicy(1, 0)
			raw.OnInputLoss = loss
			policy, err := parseInputPolicy(raw, []bgp.Family{bgp.FamilyVPNv4})
			if err != nil {
				t.Fatal(err)
			}
			tracker := newSourceTracker(policy, zap.NewNop())
			tracker.beginReplay(1)
			replayed := vpnPath(t, "10.1.0.0/24", "fd00:2::1")
			best := true
			replayed.BGPPath.Metadata.Best = &best
			r := EncodeRouteEvent(replayed)
			key, _ := inputSDKRoute(r).BGPKey()
			h := sourceHandle(key)
			tracker.hand(key, 2, []string{"vpn"}, routeContextKey(r), routeDigest(r))
			tracker.name("g", &outputGroup{context: "vpn", sources: []uint64{h}}, true)

			live := EncodeRouteEvent(vpnPath(t, "10.1.0.0/24", "fd00:2::1"))
			if live.GetBgpPath().GetMetadata().Best != nil {
				t.Fatal("the live event carries the best flag")
			}
			tracker.see(live, 3)
			tracker.dropped(live, 3)
			if !tracker.live([]uint64{h}, "vpn") {
				t.Fatal("the path is lost after an equal live event was dropped")
			}
			tracker.mu.Lock()
			condemned := len(tracker.condemned) + len(tracker.lossCondemned)
			tracker.mu.Unlock()
			if condemned != 0 {
				t.Fatalf("%d groups condemned after an equal live event was dropped", condemned)
			}
		})
	}
}
