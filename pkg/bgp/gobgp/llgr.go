package gobgp

import (
	"slices"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RFC 9494 §4.3 well-known BGP communities for Long-Lived Graceful Restart.
const (
	CommunityLLGRStale uint32 = 0xffff0006 // 65535:6 (LLGR_STALE)
	CommunityNoLLGR    uint32 = 0xffff0007 // 65535:7 (NO_LLGR)
)

// decodeLLGRCommunities inspects PathAttributeCommunities on a received path
// and reports whether RFC 9494 LLGR_STALE (65535:6) and/or NO_LLGR (65535:7)
// are present.
func decodeLLGRCommunities(attrs []gobgppkt.PathAttributeInterface) (llgrStale, noLLGR bool) {
	for _, a := range attrs {
		comm, ok := a.(*gobgppkt.PathAttributeCommunities)
		if !ok {
			continue
		}
		for _, c := range comm.Value {
			switch c {
			case CommunityLLGRStale:
				llgrStale = true
			case CommunityNoLLGR:
				noLLGR = true
			}
			if llgrStale && noLLGR {
				return true, true
			}
		}
	}
	return llgrStale, noLLGR
}

// gracefulRestartToAPI builds the GoBGP v4 GracefulRestart config for a peer
// or peer group, including RFC 9494 LongLivedEnabled when configured. The
// selection deferral of a restart is bounded by the Restart Time too: a
// restarted speaker waits that long at most for its neighbors' End-of-RIB
// markers before it advertises its own routes.
func gracefulRestartToAPI(gr *bgp.GracefulRestart) *gobgpapi.GracefulRestart {
	return &gobgpapi.GracefulRestart{
		Enabled:          true,
		RestartTime:      gr.RestartTimeSec,
		DeferralTime:     gr.RestartTimeSec,
		LocalRestarting:  gr.Restarting,
		LonglivedEnabled: gr.LongLivedEnabled,
	}
}

// applyGracefulRestartAfiSafis enables per-family MpGracefulRestart and, when
// LLGR is enabled, LongLivedGracefulRestart on afiSafis (aligned with families).
func applyGracefulRestartAfiSafis(afiSafis []*gobgpapi.AfiSafi, families []bgp.Family, gr *bgp.GracefulRestart) {
	if gr == nil {
		return
	}
	llgrFamilies := gr.LongLivedFamilies
	if gr.LongLivedEnabled && len(llgrFamilies) == 0 {
		llgrFamilies = gr.Families
	}
	for i, f := range families {
		if !slices.Contains(gr.Families, f) {
			continue
		}
		afiSafis[i].MpGracefulRestart = &gobgpapi.MpGracefulRestart{
			Config: &gobgpapi.MpGracefulRestartConfig{Enabled: true},
		}
		if gr.LongLivedEnabled && slices.Contains(llgrFamilies, f) {
			afiSafis[i].LongLivedGracefulRestart = &gobgpapi.LongLivedGracefulRestart{
				Config: &gobgpapi.LongLivedGracefulRestartConfig{
					Enabled:     true,
					RestartTime: gr.LongLivedRestartTimeSec,
				},
			}
		}
	}
}
