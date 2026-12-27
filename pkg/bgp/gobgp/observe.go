package gobgp

import (
	"context"
	"strings"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

type peerObserver struct {
	active  func() bool
	deliver func(string, func() bgp.PeerStatus)
}

// SetPeerObserver taps the existing WatchPeer stream. The callback must
// neither call back into GoBGP nor wait for a plugin.
func (s *Session) SetPeerObserver(active func() bool, fn func(string, func() bgp.PeerStatus)) {
	s.peerObserver.Store(&peerObserver{active, fn})
}

func (s *Session) observePeer(ev *apiutil.WatchEventMessage_PeerEvent) {
	fn := s.peerObserver.Load()
	if fn == nil || !fn.active() || ev == nil || !ev.Peer.State.NeighborAddress.IsValid() {
		return
	}
	addr := canonicalPeerAddr(ev.Peer.State.NeighborAddress.String())
	// GoBGP queues a final IDLE asynchronously when removing a peer.
	// Serialize its delivery with the removal of the static peer record.
	if ev.Peer.State.SessionState == gobgppkt.BGP_FSM_IDLE {
		s.dynMu.Lock()
		defer s.dynMu.Unlock()
		if _, configured := s.staticPeers[addr]; !configured {
			s.forgetObservedPeer(addr)
			return
		}
	}
	fn.deliver(addr, func() bgp.PeerStatus {
		ps := ev.Peer.State
		p := bgp.PeerStatus{Neighbor: addr, SessionState: strings.ToLower(strings.TrimPrefix(ps.SessionState.String(), "BGP_FSM_"))}
		for _, cap := range ps.LocalCap {
			if mp, ok := cap.(*gobgppkt.CapMultiProtocol); ok {
				if family, ok := apiFamilyToVinbero(mp.CapValue); ok {
					p.Families = append(p.Families, family)
				}
			}
		}
		return p
	})
}

func (s *Session) forgetObservedPeer(addr string) {
	if fn := s.peerObserver.Load(); fn != nil && fn.active() {
		fn.deliver(addr, func() bgp.PeerStatus { return bgp.PeerStatus{Neighbor: addr} })
	}
}

// SnapshotPeers skips the per-peer advertised route counts.
func (s *Session) SnapshotPeers(ctx context.Context, visit func(bgp.PeerStatus)) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	return srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		visit(peerStatusFromAPI(p))
	})
}
