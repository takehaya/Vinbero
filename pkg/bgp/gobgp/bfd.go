package gobgp

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"

	"github.com/takehaya/vinbero/pkg/bgp"
)

const maxBfdIntervalMs = math.MaxUint32 / 1000

func bfdConfigToAPI(c *bgp.BfdPeerConfig) (*gobgpapi.BfdPeerConfig, error) {
	if c == nil || !c.Enabled {
		return nil, nil
	}
	if c.MinTxMs > maxBfdIntervalMs {
		return nil, fmt.Errorf("bfd min_tx_ms %d exceeds maximum %d", c.MinTxMs, maxBfdIntervalMs)
	}
	if c.MinRxMs > maxBfdIntervalMs {
		return nil, fmt.Errorf("bfd min_rx_ms %d exceeds maximum %d", c.MinRxMs, maxBfdIntervalMs)
	}
	return &gobgpapi.BfdPeerConfig{
		Enabled:                  true,
		DesiredMinimumTxInterval: c.MinTxMs * 1000,
		RequiredMinimumReceive:   c.MinRxMs * 1000,
		DetectionMultiplier:      uint32(c.Multiplier),
		Multihop:                 c.Multihop,
	}, nil
}

func bfdConfigFromAPI(c *gobgpapi.BfdPeerConfig) *bgp.BfdPeerConfig {
	if c == nil || !c.GetEnabled() {
		return nil
	}
	return &bgp.BfdPeerConfig{
		Enabled:    true,
		MinTxMs:    c.GetDesiredMinimumTxInterval() / 1000,
		MinRxMs:    c.GetRequiredMinimumReceive() / 1000,
		Multiplier: uint8(c.GetDetectionMultiplier()),
		Multihop:   c.GetMultihop(),
	}
}

func bfdStateFromAPI(neighbor string, st *gobgpapi.BfdPeerState) *bgp.BfdPeerState {
	if st == nil {
		return nil
	}
	return &bgp.BfdPeerState{
		Neighbor:            neighbor,
		SessionState:        bfdSessionStateString(st.GetSessionState()),
		RemoteSessionState:  bfdSessionStateString(st.GetRemoteSessionState()),
		LocalDiagnostic:     bfdDiagnosticString(st.GetLocalDiagnosticCode()),
		RemoteDiagnostic:    bfdDiagnosticString(st.GetRemoteDiagnosticCode()),
		LocalDiscriminator:  st.GetLocalDiscriminator(),
		RemoteDiscriminator: st.GetRemoteDiscriminator(),
		FailureTransitions:  st.GetFailureTransitions(),
		LastFailureTime:     st.GetLastFailureTime(),
		RemoteMinRxUsec:     st.GetRemoteMinimumReceiveInterval(),
	}
}

func bfdSessionStateString(s gobgpapi.BfdSessionState) string {
	return strings.ToLower(strings.TrimPrefix(s.String(), "BFD_SESSION_STATE_"))
}

func bfdDiagnosticString(d gobgpapi.BfdDiagnosticCode) string {
	return strings.ToLower(strings.TrimPrefix(d.String(), "BFD_DIAGNOSTIC_CODE_"))
}

func (s *Session) ListBfdPeers(ctx context.Context) ([]bgp.BfdPeerState, error) {
	srv := s.bgpServer()
	if srv == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	var out []bgp.BfdPeerState
	srv.ListBfdPeer(ctx, func(neighbor string, st *gobgpapi.BfdPeerState) {
		if ps := bfdStateFromAPI(canonicalPeerAddr(neighbor), st); ps != nil {
			out = append(out, *ps)
		}
	})
	if len(out) > 0 {
		enrichBfdPeerMetadata(ctx, srv, out)
	}
	slices.SortFunc(out, func(a, b bgp.BfdPeerState) int {
		return cmp.Compare(a.Neighbor, b.Neighbor)
	})
	return out, nil
}

type bfdPeerMeta struct {
	localAddress string
	multihop     bool
}

func enrichBfdPeerMetadata(ctx context.Context, srv *gobgpsrv.BgpServer, peers []bgp.BfdPeerState) {
	meta := make(map[string]bfdPeerMeta, len(peers))
	_ = srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		addr := canonicalPeerAddr(resolvedAPIPeerAddr(p))
		if addr == "" {
			return
		}
		var m bfdPeerMeta
		if tr := p.GetTransport(); tr != nil && tr.GetLocalAddress() != "" {
			m.localAddress = canonicalPeerAddr(tr.GetLocalAddress())
		}
		if bfd := p.GetBfd(); bfd != nil {
			m.multihop = bfd.GetMultihop()
		}
		meta[addr] = m
	})
	for i := range peers {
		if m, ok := meta[peers[i].Neighbor]; ok {
			peers[i].LocalAddress = m.localAddress
			peers[i].Multihop = m.multihop
		}
	}
}
