package gobgp

import (
	"context"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type peerObserver func(string)

// SetPeerObserver taps the existing WatchPeer stream. The callback may
// only invalidate a key. In particular it cannot call back into GoBGP.
func (s *Session) SetPeerObserver(fn func(string)) {
	if fn == nil {
		s.peerObserver.Store(nil)
		return
	}
	o := peerObserver(fn)
	s.peerObserver.Store(&o)
}

func (s *Session) observePeer(ev *apiutil.WatchEventMessage_PeerEvent) {
	if fn := s.peerObserver.Load(); fn != nil && ev != nil && ev.Peer.State.NeighborAddress.IsValid() {
		(*fn)(ev.Peer.State.NeighborAddress.Unmap().String())
	}
}

func (s *Session) notePeer(addr string) {
	if fn := s.peerObserver.Load(); fn != nil {
		(*fn)(canonicalPeerAddr(addr))
	}
}

// ObservedPeers fills just the requested addresses, leaving a missing
// peer nil. GoBGP walks its neighbor map even with an address filter.
// Share that walk across a batch and skip advertised route counts.
func (s *Session) ObservedPeers(ctx context.Context, peers map[string]*bgp.PeerStatus) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	req := &gobgpapi.ListPeerRequest{}
	if len(peers) == 1 {
		for addr := range peers {
			req.Address = addr
		}
	}
	return srv.ListPeer(ctx, req, func(p *gobgpapi.Peer) {
		addr := canonicalPeerAddr(p.GetState().GetNeighborAddress())
		if _, wanted := peers[addr]; wanted {
			status := peerStatusFromAPI(p)
			peers[addr] = &status
		}
	})
}
