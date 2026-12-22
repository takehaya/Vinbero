package bgp

import (
	"context"
	"errors"

	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

var (
	ErrSessionNotStarted     = errors.New("bgp: session not started")
	ErrSessionAlreadyStarted = errors.New("bgp: session already started")
	ErrPeerNotFound          = errors.New("bgp: peer not found")
	ErrTCPMD5Unsupported     = errors.New("bgp: kernel does not support TCP-MD5 (TCP_MD5SIG_EXT)")
	ErrTCPAOUnsupported      = errors.New("bgp: kernel does not support TCP-AO (CONFIG_TCP_AO)")
)

type GlobalConfig struct {
	LocalASN       uint32
	RouterID       string
	ListenPort     int32
	DeferListen    bool
	OpaqueFamilies []OpaqueFamilySpec
}

type BfdPeerConfig struct {
	Enabled    bool
	MinTxMs    uint32
	MinRxMs    uint32
	Multiplier uint8
	Multihop   bool
}

type BfdPeerState struct {
	Neighbor            string
	SessionState        string
	RemoteSessionState  string
	LocalDiagnostic     string
	RemoteDiagnostic    string
	LocalDiscriminator  uint32
	RemoteDiscriminator uint32
	FailureTransitions  uint64
	LastFailureTime     uint64
	RemoteMinRxUsec     uint32
}

type PeerConfig struct {
	Neighbor        string
	PeerASN         uint32
	Description     string
	LocalAddress    string
	RemotePort      uint16
	HoldTimeSec     uint32
	KeepaliveSec    uint32
	Families        []Family
	Passive         bool
	ConnectRetrySec uint32
	AddPathsReceive bool
	EbgpMultihop    uint8
	AdminDown       bool
	GracefulRestart *GracefulRestart
	Auth            auth.PeerAuth
	Bfd             *BfdPeerConfig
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

type PeerFamilyCount struct {
	Family     Family
	Received   uint64
	Accepted   uint64
	Advertised uint64
}

// PeerStatus is a rich read-only operational snapshot of one BGP neighbor.
// It never carries raw authentication secrets.
type PeerStatus struct {
	Neighbor        string
	PeerASN         uint32
	LocalASN        uint32
	Description     string
	LocalAddress    string
	RemotePort      uint16
	Passive         bool
	AdminDown       bool
	EbgpMultihop    uint8
	HoldTimeSec     uint32
	KeepaliveSec    uint32
	ConnectRetrySec uint32
	AddPathsReceive bool
	Families        []Family
	SessionState    string
	AdminState      string
	RouterID        string
	UptimeUnixSec   int64
	DowntimeUnixSec int64
	Flops           uint32
	FamilyCounts    []PeerFamilyCount
	AuthMode        auth.AuthMode
	AuthConfigured  bool
	TcpAoKeychain   string
	TcpAoSendID     uint8
	BfdEnabled      bool
	Bfd             *BfdPeerConfig
	BfdState        *BfdPeerState
}

type ResetDirection uint8

const (
	ResetHard ResetDirection = iota
	ResetSoftIn
	ResetSoftOut
	ResetSoftBoth
)

type UpdatePeerResult struct {
	NeedsSoftResetIn bool
}

// TcpAoKeySummary is the read-only metadata of one key in a TCP-AO keychain.
// Raw master keys are never returned.
type TcpAoKeySummary struct {
	SendID            uint8
	ReceiveID         uint8
	Algorithm         auth.TcpAoAlgorithm
	ExcludeTCPOptions bool
}

type TcpAoKeychainSummary struct {
	Name string
	Keys []TcpAoKeySummary
}

type Session interface {
	Start(ctx context.Context, cfg GlobalConfig) error
	Stop(ctx context.Context) error
	AddPeer(ctx context.Context, p PeerConfig) error
	DeletePeer(ctx context.Context, neighbor string) error
	Peers(ctx context.Context) ([]PeerState, error)
}

type PeerManager interface {
	Session
	UpdatePeer(ctx context.Context, p PeerConfig, doSoftResetIn bool) (UpdatePeerResult, error)
	ResetPeer(ctx context.Context, neighbor string, dir ResetDirection, communication string) error
	EnablePeer(ctx context.Context, neighbor string) error
	DisablePeer(ctx context.Context, neighbor string, communication string) error
	GetPeer(ctx context.Context, neighbor string) (PeerStatus, error)
	PeerStatuses(ctx context.Context) ([]PeerStatus, error)
	PutTcpAoKeychain(ctx context.Context, kc auth.TcpAoKeychainSpec) error
	DeleteTcpAoKeychain(ctx context.Context, name string) error
	ListTcpAoKeychains(ctx context.Context) ([]TcpAoKeychainSummary, error)
	ListBfdPeers(ctx context.Context) ([]BfdPeerState, error)
	ProbeTCPMD5() error
	ProbeTCPAO() error
}
