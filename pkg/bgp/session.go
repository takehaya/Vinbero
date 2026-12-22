package bgp

import (
	"context"
	"errors"
)

var (
	ErrSessionNotStarted     = errors.New("bgp: session not started")
	ErrSessionAlreadyStarted = errors.New("bgp: session already started")
)

type GlobalConfig struct {
	LocalASN       uint32
	RouterID       string
	ListenPort     int32
	DeferListen    bool
	OpaqueFamilies []OpaqueFamilySpec
}

type PeerConfig struct {
	Neighbor        string
	PeerASN         uint32
	HoldTimeSec     uint32
	KeepaliveSec    uint32
	Families        []Family
	Passive         bool
	ConnectRetrySec uint32
	AddPathsReceive bool
	GracefulRestart *GracefulRestart
}

// GracefulRestart is the graceful restart a session negotiates (RFC 4724).
type GracefulRestart struct {
	RestartTimeSec uint32
	Families       []Family
	Restarting     bool
}

// PeerState is a read-only snapshot of a neighbor's session.
type PeerState struct {
	Neighbor     string
	PeerASN      uint32
	SessionState string
}

type Session interface {
	Start(ctx context.Context, cfg GlobalConfig) error
	Stop(ctx context.Context) error
	AddPeer(ctx context.Context, p PeerConfig) error
	DeletePeer(ctx context.Context, neighbor string) error
	Peers(ctx context.Context) ([]PeerState, error)
}
