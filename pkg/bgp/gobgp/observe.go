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
// Filtering avoids building unrelated statuses for small batches.
func (s *Session) ObservedPeers(ctx context.Context, peers map[string]*bgp.PeerStatus) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	return listObservedPeers(ctx, peers, srv.ListPeer)
}

func listObservedPeers(ctx context.Context, peers map[string]*bgp.PeerStatus, list func(context.Context, *gobgpapi.ListPeerRequest, func(*gobgpapi.Peer)) error) error {
	visit := func(p *gobgpapi.Peer) {
		addr := canonicalPeerAddr(p.GetState().GetNeighborAddress())
		if _, wanted := peers[addr]; wanted {
			status := peerStatusFromAPI(p)
			peers[addr] = &status
		}
	}
	if len(peers) > bgp.PeerFilterLimit {
		return list(ctx, &gobgpapi.ListPeerRequest{}, visit)
	}
	for addr := range peers {
		req := &gobgpapi.ListPeerRequest{Address: addr}
		if err := list(ctx, req, visit); err != nil {
			return err
		}
	}
	return nil
}
