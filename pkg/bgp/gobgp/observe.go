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

// ObservedPeer reads the current session, without advertised path counts.
// A queued IDLE can belong to a previous peer at the same address.
func (s *Session) ObservedPeer(ctx context.Context, addr string) (bgp.PeerStatus, error) {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.PeerStatus{}, bgp.ErrSessionNotStarted
	}
	var status bgp.PeerStatus
	err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{Address: addr}, func(p *gobgpapi.Peer) {
		if st := peerStatusFromAPI(p); canonicalPeerAddr(st.Neighbor) == addr {
			status = st
		}
	})
	return status, err
}
