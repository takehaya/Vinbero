package bgp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

var (
	ErrSessionNotStarted     = errors.New("bgp: session not started")
	ErrSessionAlreadyStarted = errors.New("bgp: session already started")
	// ErrAdvertisedByAnotherProducer reports that another producer owns
	// the key or NLRI in this session. GoBGP may have withdrawn the path.
	ErrAdvertisedByAnotherProducer = errors.New("bgp: route ownership conflict")
	ErrPeerNotFound                = errors.New("bgp: peer not found")
	ErrPeerGroupNotFound           = errors.New("bgp: peer group not found")
	ErrPeerGroupInUse              = errors.New("bgp: peer group is in use")
	ErrDynamicNeighborNotFound     = errors.New("bgp: dynamic neighbor not found")
	ErrDynamicNeighborOpenImport   = errors.New("bgp: dynamic neighbor peer group requires import_policies, default_import_action=reject, or allow_open_import=true")
	ErrTCPMD5Unsupported           = errors.New("bgp: kernel does not support TCP-MD5 (TCP_MD5SIG_EXT)")
	ErrTCPAOUnsupported            = errors.New("bgp: kernel does not support TCP-AO (CONFIG_TCP_AO)")
)

const (
	// DefaultMaxDynamicPeers is applied when DynamicNeighborConfig.MaxDynamicPeers is 0.
	DefaultMaxDynamicPeers uint32 = 64
	// MaxDynamicPeersLimit caps DynamicNeighborConfig.MaxDynamicPeers to bound memory and sockets.
	MaxDynamicPeersLimit uint32 = 4096
	// MaxInterfaceNameLen matches Linux IFNAMSIZ - 1.
	MaxInterfaceNameLen = 15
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
	Neighbor          string
	NeighborInterface string
	PeerGroup         string
	PeerASN           uint32
	Description       string
	LocalAddress      string
	RemotePort        uint16
	HoldTimeSec       uint32
	KeepaliveSec      uint32
	Families          []Family
	Passive           bool
	ConnectRetrySec   uint32
	AddPathsReceive   bool
	EbgpMultihop      uint8
	AdminDown         bool
	GracefulRestart   *GracefulRestart
	Auth              auth.PeerAuth
	Bfd               *BfdPeerConfig

	// Set distinguishes an explicit false or 0 from an inherited value.
	// Non-zero values always override the group.
	PassiveSet      bool
	AddPathsSet     bool
	EbgpMultihopSet bool
}

// Key returns the stable identifier for p: the interface name for an
// unnumbered peer, or the canonical IP address for a numbered peer.
func (p PeerConfig) Key() string {
	if iface := strings.TrimSpace(p.NeighborInterface); iface != "" {
		return iface
	}
	raw := strings.TrimSpace(p.Neighbor)
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap().String()
	}
	return raw
}

// ValidateInterfaceName validates a Linux network interface name used for
// unnumbered BGP peering.
func ValidateInterfaceName(name string) error {
	if name == "" {
		return errors.New("neighbor_interface must not be empty")
	}
	if len(name) > MaxInterfaceNameLen {
		return fmt.Errorf("neighbor_interface %q exceeds %d characters", name, MaxInterfaceNameLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '%' {
			return fmt.Errorf("neighbor_interface %q contains invalid character %q", name, c)
		}
	}
	return nil
}

// PeerGroupConfig defines reusable BGP peer settings and inline import/export
// policies shared by static peers or dynamic neighbor ranges.
type PeerGroupConfig struct {
	Name                string
	PeerASN             uint32
	Description         string
	LocalAddress        string
	HoldTimeSec         uint32
	KeepaliveSec        uint32
	ConnectRetrySec     uint32
	Families            []Family
	EbgpMultihop        uint8
	AddPathsReceive     bool
	Passive             bool
	GracefulRestart     *GracefulRestart
	Auth                auth.PeerAuth
	Bfd                 *BfdPeerConfig
	ImportPolicies      []string
	ExportPolicies      []string
	DefaultImportAction RouteDisposition
	DefaultExportAction RouteDisposition
}

// HasImportProtection reports whether the peer group restricts inbound routes
// either through at least one import policy or a default reject action.
func (pg PeerGroupConfig) HasImportProtection() bool {
	return len(pg.ImportPolicies) > 0 || pg.DefaultImportAction == RouteDispositionReject
}

// Clone returns a deep copy of pg.
func (pg PeerGroupConfig) Clone() PeerGroupConfig {
	pg.Families = slices.Clone(pg.Families)
	pg.ImportPolicies = slices.Clone(pg.ImportPolicies)
	pg.ExportPolicies = slices.Clone(pg.ExportPolicies)
	if pg.Bfd != nil {
		b := *pg.Bfd
		pg.Bfd = &b
	}
	pg.GracefulRestart = pg.GracefulRestart.Clone()
	return pg
}

// Normalize validates and normalizes pg into canonical form.
func (pg PeerGroupConfig) Normalize() (PeerGroupConfig, error) {
	out := pg.Clone()
	out.Name = strings.TrimSpace(out.Name)
	if err := ValidatePolicyIdentifier("peer group", out.Name); err != nil {
		return PeerGroupConfig{}, err
	}
	if out.HoldTimeSec != 0 && (out.HoldTimeSec < 3 || out.HoldTimeSec > math.MaxUint16) {
		return PeerGroupConfig{}, fmt.Errorf("peer group %q: hold_time_sec %d out of range (must be 0 or 3..65535)", out.Name, out.HoldTimeSec)
	}
	if out.HoldTimeSec > 0 && out.KeepaliveSec >= out.HoldTimeSec {
		return PeerGroupConfig{}, fmt.Errorf("peer group %q: keepalive_sec %d must be less than hold_time_sec %d", out.Name, out.KeepaliveSec, out.HoldTimeSec)
	}
	if out.LocalAddress != "" {
		addr, err := netip.ParseAddr(strings.TrimSpace(out.LocalAddress))
		if err != nil {
			return PeerGroupConfig{}, fmt.Errorf("peer group %q: invalid local_address %q: %w", out.Name, out.LocalAddress, err)
		}
		out.LocalAddress = addr.Unmap().String()
	}
	for _, f := range out.Families {
		if !f.Valid() {
			return PeerGroupConfig{}, fmt.Errorf("peer group %q: unknown family %q", out.Name, f)
		}
	}
	if err := out.Auth.Validate(); err != nil {
		return PeerGroupConfig{}, fmt.Errorf("peer group %q: auth: %w", out.Name, err)
	}
	if err := normalizePeerGroupPolicies(&out); err != nil {
		return PeerGroupConfig{}, err
	}
	return out, nil
}

func normalizePeerGroupPolicies(pg *PeerGroupConfig) error {
	for i, name := range pg.ImportPolicies {
		trimmed := strings.TrimSpace(name)
		if err := ValidatePolicyIdentifier("import policy", trimmed); err != nil {
			return fmt.Errorf("peer group %q: %w", pg.Name, err)
		}
		pg.ImportPolicies[i] = trimmed
	}
	for i, name := range pg.ExportPolicies {
		trimmed := strings.TrimSpace(name)
		if err := ValidatePolicyIdentifier("export policy", trimmed); err != nil {
			return fmt.Errorf("peer group %q: %w", pg.Name, err)
		}
		pg.ExportPolicies[i] = trimmed
	}
	impAct, err := ParseRouteDisposition(string(pg.DefaultImportAction), true)
	if err != nil {
		return fmt.Errorf("peer group %q: default_import_action: %w", pg.Name, err)
	}
	expAct, err := ParseRouteDisposition(string(pg.DefaultExportAction), true)
	if err != nil {
		return fmt.Errorf("peer group %q: default_export_action: %w", pg.Name, err)
	}
	pg.DefaultImportAction = impAct
	pg.DefaultExportAction = expAct
	return nil
}

// DynamicNeighborConfig binds a CIDR prefix to a peer group for inbound
// dynamic BGP neighbor admission with a bounded peer cap.
type DynamicNeighborConfig struct {
	Prefix          string
	PeerGroup       string
	MaxDynamicPeers uint32
	AllowOpenImport bool
}

// Normalize validates and canonicalizes a DynamicNeighborConfig.
func (dn DynamicNeighborConfig) Normalize() (DynamicNeighborConfig, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(dn.Prefix))
	if err != nil {
		return DynamicNeighborConfig{}, fmt.Errorf("dynamic neighbor invalid prefix %q: %w", dn.Prefix, err)
	}
	if p.Addr().Is4In6() {
		return DynamicNeighborConfig{}, fmt.Errorf("dynamic neighbor prefix %q must not be IPv4-mapped IPv6", dn.Prefix)
	}
	pg := strings.TrimSpace(dn.PeerGroup)
	if err := ValidatePolicyIdentifier("peer group", pg); err != nil {
		return DynamicNeighborConfig{}, fmt.Errorf("dynamic neighbor %s: %w", p.Masked(), err)
	}
	maxPeers := dn.MaxDynamicPeers
	if maxPeers == 0 {
		maxPeers = DefaultMaxDynamicPeers
	}
	if maxPeers > MaxDynamicPeersLimit {
		return DynamicNeighborConfig{}, fmt.Errorf("dynamic neighbor %s: max_dynamic_peers %d exceeds limit %d", p.Masked(), maxPeers, MaxDynamicPeersLimit)
	}
	return DynamicNeighborConfig{
		Prefix:          p.Masked().String(),
		PeerGroup:       pg,
		MaxDynamicPeers: maxPeers,
		AllowOpenImport: dn.AllowOpenImport,
	}, nil
}

// GracefulRestart is the graceful restart a session negotiates (RFC 4724)
// along with optional Long-Lived Graceful Restart settings (RFC 9494).
type GracefulRestart struct {
	RestartTimeSec          uint32
	Families                []Family
	Restarting              bool
	LongLivedEnabled        bool
	LongLivedRestartTimeSec uint32
	LongLivedFamilies       []Family
}

// Clone returns a deep copy of g, or nil when g is nil.
func (g *GracefulRestart) Clone() *GracefulRestart {
	if g == nil {
		return nil
	}
	cp := *g
	cp.Families = slices.Clone(g.Families)
	cp.LongLivedFamilies = slices.Clone(g.LongLivedFamilies)
	return &cp
}

// PeerFamilyState reports Adj-RIB-In size and the graceful restart helper phase.
type PeerFamilyState struct {
	Family       Family
	Received     uint64
	RestartPhase string
}

// PeerState is a read-only snapshot of a neighbor's session.
type PeerState struct {
	Families     []PeerFamilyState
	Bfd          *BfdPeerState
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

// PeerFilterLimit is the largest observation batch read by address.
// Larger batches share a rate-limited listing.
const PeerFilterLimit = 8

// PeerStatus is a rich read-only operational snapshot of one BGP neighbor.
// It never carries raw authentication secrets.
type PeerStatus struct {
	Neighbor          string
	NeighborInterface string
	PeerGroup         string
	Dynamic           bool
	PeerASN           uint32
	LocalASN          uint32
	Description       string
	LocalAddress      string
	RemotePort        uint16
	Passive           bool
	AdminDown         bool
	EbgpMultihop      uint8
	HoldTimeSec       uint32
	KeepaliveSec      uint32
	ConnectRetrySec   uint32
	AddPathsReceive   bool
	Families          []Family
	SessionState      string
	AdminState        string
	RouterID          string
	UptimeUnixSec     int64
	DowntimeUnixSec   int64
	Flops             uint32
	FamilyCounts      []PeerFamilyCount
	AuthMode          auth.AuthMode
	AuthConfigured    bool
	TcpAoKeychain     string
	TcpAoSendID       uint8
	BfdEnabled        bool
	Bfd               *BfdPeerConfig
	BfdState          *BfdPeerState
	// PendingReason is set for an unnumbered peer that is not added to the
	// speaker yet: why its last try failed (the link is down, its neighbor
	// is not known yet or not unique, its MD5 secret cannot be read).
	PendingReason string
}

type ResetDirection uint8

const (
	ResetHard ResetDirection = iota
	ResetSoftIn
	ResetSoftOut
	ResetSoftBoth
)

// UpdatePeerResult is the outcome of PeerManager.UpdatePeer.
type UpdatePeerResult struct {
	// NeedsSoftResetIn is true when GoBGP says the update needs an inbound
	// soft reset (the peer's policy differs from the one GoBGP stored at the
	// peer's last add or update) and none has been done for it yet.
	NeedsSoftResetIn bool
}

// ErrPeerSoftResetFailed wraps the error of the inbound soft reset that
// UpdatePeer does after an update when asked to. The update itself is in
// effect: callers record it and report the reset error.
var ErrPeerSoftResetFailed = errors.New("bgp: peer updated, but its soft reset in failed")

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
	// UpdatePeer applies p to a live peer. With doSoftResetIn it also does
	// the inbound soft reset that the update needs, if any; an error that
	// wraps ErrPeerSoftResetFailed means only that reset failed.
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
	PutPeerGroup(ctx context.Context, pg PeerGroupConfig) error
	DeletePeerGroup(ctx context.Context, name string) error
	ListPeerGroups(ctx context.Context) ([]PeerGroupConfig, error)
	AddDynamicNeighbor(ctx context.Context, dn DynamicNeighborConfig) error
	DeleteDynamicNeighbor(ctx context.Context, prefix, peerGroup string) error
	ListDynamicNeighbors(ctx context.Context) ([]DynamicNeighborConfig, error)
	ProbeTCPMD5() error
	ProbeTCPAO() error
}
