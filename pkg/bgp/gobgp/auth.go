package gobgp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"unsafe"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
)

const (
	// Linux TCP-AO add-key setsockopt number (uapi/linux/tcp.h, Linux >= 6.7).
	tcpAOAddKeySockopt       = 38
	tcpAOSockaddrStorageSize = 128
	tcpAOAlgorithmNameSize   = 64
	tcpAOMACLength96         = 12
)

// tcpAOAddProbe mirrors Linux struct tcp_ao_add for kernel capability probing.
type tcpAOAddProbe struct {
	Address        [tcpAOSockaddrStorageSize]byte
	Algorithm      [tcpAOAlgorithmNameSize]byte
	InterfaceIndex int32
	Flags          uint32
	Reserved2      uint16
	PrefixLength   uint8
	SendID         uint8
	ReceiveID      uint8
	MACLength      uint8
	KeyFlags       uint8
	KeyLength      uint8
	Key            [auth.MaxTcpAoKeyLen]byte
}

// ProbeTCPMD5 verifies that the running kernel supports TCP_MD5SIG_EXT on TCP
// sockets. GoBGP logs and ignores TCP_MD5SIG setsockopt failures on listeners,
// so Vinbero runs this probe fail-closed before adding MD5 peers or listening.
func ProbeTCPMD5() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: create probe socket: %w", bgp.ErrTCPMD5Unsupported, err)
	}
	defer func() { _ = unix.Close(fd) }()

	sig := unix.TCPMD5Sig{}
	sig.Addr.Family = unix.AF_INET
	copy(sig.Addr.Data[2:], []byte{127, 0, 0, 1})
	probeKey := []byte("md5-probe")
	sig.Keylen = uint16(len(probeKey))
	copy(sig.Key[:], probeKey)
	defer clear(sig.Key[:])

	if err := unix.SetsockoptTCPMD5Sig(fd, unix.IPPROTO_TCP, unix.TCP_MD5SIG_EXT, &sig); err != nil {
		return fmt.Errorf("%w: setsockopt(TCP_MD5SIG_EXT): %w", bgp.ErrTCPMD5Unsupported, err)
	}
	return nil
}

// ProbeTCPAO verifies that the running kernel supports TCP-AO (CONFIG_TCP_AO,
// Linux >= 6.7) by attempting a TCP_AO_ADD_KEY setsockopt on an ephemeral TCP
// socket. Returns an error wrapping bgp.ErrTCPAOUnsupported when unsupported.
func ProbeTCPAO() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("%w: create probe socket: %w", bgp.ErrTCPAOUnsupported, err)
	}
	defer func() { _ = unix.Close(fd) }()

	probe := tcpAOAddProbe{
		PrefixLength: 32,
		SendID:       1,
		ReceiveID:    1,
		MACLength:    tcpAOMACLength96,
	}
	// struct sockaddr_in: sin_family (native uint16 = AF_INET), sin_port (0), sin_addr (127.0.0.1).
	binary.NativeEndian.PutUint16(probe.Address[0:2], uint16(unix.AF_INET))
	copy(probe.Address[4:8], []byte{127, 0, 0, 1})
	copy(probe.Algorithm[:], "hmac(sha1)")
	probeKey := []byte("ao-probe-key")
	probe.KeyLength = uint8(len(probeKey))
	copy(probe.Key[:], probeKey)
	defer clear(probe.Key[:])

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, &probe); err != nil {
		return fmt.Errorf("%w: encode tcp_ao_add: %w", bgp.ErrTCPAOUnsupported, err)
	}
	raw := buf.Bytes()
	defer clear(raw)

	_, _, errno := unix.Syscall6(
		unix.SYS_SETSOCKOPT,
		uintptr(fd),
		uintptr(unix.IPPROTO_TCP),
		uintptr(tcpAOAddKeySockopt),
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(len(raw)),
		0,
	)
	if errno != 0 {
		return fmt.Errorf("%w: setsockopt(TCP_AO_ADD_KEY): %w", bgp.ErrTCPAOUnsupported, errno)
	}
	return nil
}

func (s *Session) ProbeTCPMD5() error { return ProbeTCPMD5() }

func (s *Session) ProbeTCPAO() error { return ProbeTCPAO() }

func (s *Session) ignoreUnusedSendID(a *auth.PeerAuth, owner zap.Field) {
	if a.TcpAoSendID == 0 || a.Mode.Normalized() == auth.AuthModeTCPAO {
		return
	}
	s.logger.Warn("ignoring tcp_ao_send_id because only TCP-AO uses it",
		owner, zap.String("auth_mode", string(a.Mode.Normalized())), zap.Uint8("tcp_ao_send_id", a.TcpAoSendID))
	a.TcpAoSendID = 0
}

func applyPeerAuth(peer *gobgpapi.Peer, p bgp.PeerConfig) (*auth.Secret, error) {
	if err := p.Auth.Validate(); err != nil {
		return nil, err
	}
	switch p.Auth.Mode.Normalized() {
	case auth.AuthModeNone:
		return nil, nil
	case auth.AuthModeMD5:
		if err := ProbeTCPMD5(); err != nil {
			return nil, err
		}
		sec, err := auth.ResolveMD5(p.Auth.MD5PasswordRef)
		if err != nil {
			return nil, err
		}
		peer.Conf.AuthPassword = sec.StringValue()
		return sec, nil
	case auth.AuthModeTCPAO:
		if err := ProbeTCPAO(); err != nil {
			return nil, err
		}
		peer.TcpAo = &gobgpapi.TcpAoPeerConfig{
			Keychain: p.Auth.TcpAoKeychain,
			SendId:   uint32(p.Auth.TcpAoSendID),
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unknown auth mode %q", p.Auth.Mode)
	}
}

// PutTcpAoKeychain creates or updates a TCP-AO keychain in GoBGP. Existing
// keychains are updated in place via UpdateTcpAoKeychain to support hitless
// key rotation. Resolved master keys are zeroed immediately after handoff.
func (s *Session) PutTcpAoKeychain(ctx context.Context, kc auth.TcpAoKeychainSpec) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if err := kc.Validate(); err != nil {
		return err
	}
	if err := ProbeTCPAO(); err != nil {
		return err
	}
	existing, found, err := s.lookupTcpAoKeychain(ctx, srv, kc.Name)
	if err != nil {
		return err
	}
	if !found {
		return s.addTcpAoKeychain(ctx, srv, kc)
	}
	return s.updateTcpAoKeychain(ctx, srv, kc, existing)
}

func (s *Session) lookupTcpAoKeychain(ctx context.Context, srv gobgpKeychainClient, name string) (*gobgpapi.TcpAoKeychain, bool, error) {
	var found *gobgpapi.TcpAoKeychain
	err := srv.ListTcpAoKeychain(ctx, &gobgpapi.ListTcpAoKeychainRequest{Name: name}, func(k *gobgpapi.TcpAoKeychain) {
		if k.GetName() == name {
			found = k
		}
	})
	if err != nil {
		return nil, false, fmt.Errorf("list tcp-ao keychain %q: %w", name, err)
	}
	return found, found != nil, nil
}

type gobgpKeychainClient interface {
	AddTcpAoKeychain(ctx context.Context, r *gobgpapi.AddTcpAoKeychainRequest) error
	UpdateTcpAoKeychain(ctx context.Context, r *gobgpapi.UpdateTcpAoKeychainRequest) (*gobgpapi.UpdateTcpAoKeychainResponse, error)
	DeleteTcpAoKeychain(ctx context.Context, r *gobgpapi.DeleteTcpAoKeychainRequest) error
	ListTcpAoKeychain(ctx context.Context, r *gobgpapi.ListTcpAoKeychainRequest, fn func(*gobgpapi.TcpAoKeychain)) error
}

func (s *Session) addTcpAoKeychain(ctx context.Context, srv gobgpKeychainClient, kc auth.TcpAoKeychainSpec) error {
	apiKeys, hashes, cleanup, err := resolveTcpAoKeysToAPI(kc.Keys)
	if err != nil {
		return fmt.Errorf("tcp-ao keychain %q: %w", kc.Name, err)
	}
	defer cleanup()

	req := &gobgpapi.AddTcpAoKeychainRequest{
		Keychain: &gobgpapi.TcpAoKeychain{
			Name: kc.Name,
			Keys: apiKeys,
		},
	}
	if err := srv.AddTcpAoKeychain(ctx, req); err != nil {
		return fmt.Errorf("add tcp-ao keychain %q: %w", kc.Name, err)
	}
	s.setKeychainHashes(kc.Name, hashes)
	s.logger.Info("TCP-AO keychain added", zap.String("keychain", kc.Name), zap.Int("keys", len(kc.Keys)))
	return nil
}

func (s *Session) updateTcpAoKeychain(ctx context.Context, srv gobgpKeychainClient, kc auth.TcpAoKeychainSpec, existing *gobgpapi.TcpAoKeychain) error {
	apiKeys, hashes, cleanup, err := resolveTcpAoKeysToAPI(kc.Keys)
	if err != nil {
		return fmt.Errorf("tcp-ao keychain %q: %w", kc.Name, err)
	}
	defer cleanup()

	prevHashes := s.getKeychainHashes(kc.Name)
	toAdd, toDelete := diffTcpAoKeychain(apiKeys, hashes, existing.GetKeys(), prevHashes)
	if len(toAdd) == 0 && len(toDelete) == 0 {
		s.setKeychainHashes(kc.Name, hashes)
		return nil
	}

	req := &gobgpapi.UpdateTcpAoKeychainRequest{
		Name:       kc.Name,
		AddKeys:    toAdd,
		DeleteKeys: toDelete,
	}
	if _, err := srv.UpdateTcpAoKeychain(ctx, req); err != nil {
		return fmt.Errorf("update tcp-ao keychain %q: %w", kc.Name, err)
	}
	s.setKeychainHashes(kc.Name, hashes)
	s.logger.Info("TCP-AO keychain updated",
		zap.String("keychain", kc.Name),
		zap.Int("added_keys", len(toAdd)),
		zap.Int("deleted_keys", len(toDelete)),
	)
	return nil
}

type tcpAoKeyID struct {
	sendID uint8
	recvID uint8
}

func tcpAoKeyDigest(k *gobgpapi.TcpAoKey) [32]byte {
	h := sha256.New()
	var hdr [6]byte
	hdr[0] = uint8(k.GetSendId())
	hdr[1] = uint8(k.GetReceiveId())
	binary.BigEndian.PutUint16(hdr[2:4], uint16(k.GetAlgorithm()))
	if k.GetExcludeTcpOptions() {
		hdr[4] = 1
	}
	hdr[5] = uint8(len(k.GetMasterKey()))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(k.GetMasterKey())
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func diffTcpAoKeychain(
	desired []*gobgpapi.TcpAoKey,
	desiredHashes map[tcpAoKeyID][32]byte,
	existing []*gobgpapi.TcpAoKey,
	prevHashes map[tcpAoKeyID][32]byte,
) ([]*gobgpapi.TcpAoKey, []*gobgpapi.TcpAoKey) {
	existByID := make(map[tcpAoKeyID]*gobgpapi.TcpAoKey, len(existing))
	for _, k := range existing {
		existByID[tcpAoKeyID{sendID: uint8(k.GetSendId()), recvID: uint8(k.GetReceiveId())}] = k
	}
	desiredByID := make(map[tcpAoKeyID]*gobgpapi.TcpAoKey, len(desired))
	var toAdd []*gobgpapi.TcpAoKey
	var toDelete []*gobgpapi.TcpAoKey
	for _, k := range desired {
		id := tcpAoKeyID{sendID: uint8(k.GetSendId()), recvID: uint8(k.GetReceiveId())}
		desiredByID[id] = k
		ex, exists := existByID[id]
		if !exists {
			toAdd = append(toAdd, k)
			continue
		}
		metaSame := ex.GetAlgorithm() == k.GetAlgorithm() && ex.GetExcludeTcpOptions() == k.GetExcludeTcpOptions()
		prevDigest, hasPrev := prevHashes[id]
		if !metaSame || !hasPrev || prevDigest != desiredHashes[id] {
			toDelete = append(toDelete, &gobgpapi.TcpAoKey{SendId: ex.GetSendId(), ReceiveId: ex.GetReceiveId()})
			toAdd = append(toAdd, k)
		}
	}
	for _, k := range existing {
		id := tcpAoKeyID{sendID: uint8(k.GetSendId()), recvID: uint8(k.GetReceiveId())}
		if _, ok := desiredByID[id]; !ok {
			toDelete = append(toDelete, &gobgpapi.TcpAoKey{SendId: k.GetSendId(), ReceiveId: k.GetReceiveId()})
		}
	}
	return toAdd, toDelete
}

func resolveTcpAoKeysToAPI(specs []auth.TcpAoKeySpec) ([]*gobgpapi.TcpAoKey, map[tcpAoKeyID][32]byte, func(), error) {
	out := make([]*gobgpapi.TcpAoKey, 0, len(specs))
	hashes := make(map[tcpAoKeyID][32]byte, len(specs))
	secrets := make([]*auth.Secret, 0, len(specs))
	cleanup := func() {
		for _, k := range out {
			clear(k.MasterKey)
			k.MasterKey = nil
		}
		for _, sec := range secrets {
			sec.Zero()
		}
	}
	for _, spec := range specs {
		algo, err := tcpAoAlgoToAPI(spec.Algorithm)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		sec, err := auth.ResolveTcpAoKey(spec.MasterKeyRef)
		if err != nil {
			cleanup()
			return nil, nil, func() {}, err
		}
		secrets = append(secrets, sec)
		keyCopy := slices.Clone(sec.Bytes())
		apiKey := &gobgpapi.TcpAoKey{
			SendId:            uint32(spec.SendID),
			ReceiveId:         uint32(spec.ReceiveID),
			Algorithm:         algo,
			MasterKey:         keyCopy,
			ExcludeTcpOptions: spec.ExcludeTCPOptions,
		}
		out = append(out, apiKey)
		hashes[tcpAoKeyID{sendID: spec.SendID, recvID: spec.ReceiveID}] = tcpAoKeyDigest(apiKey)
	}
	return out, hashes, cleanup, nil
}

func (s *Session) DeleteTcpAoKeychain(ctx context.Context, name string) error {
	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if err := srv.DeleteTcpAoKeychain(ctx, &gobgpapi.DeleteTcpAoKeychainRequest{Name: name}); err != nil {
		return fmt.Errorf("delete tcp-ao keychain %q: %w", name, err)
	}
	s.deleteKeychainHashes(name)
	s.logger.Info("TCP-AO keychain deleted", zap.String("keychain", name))
	return nil
}

// ListTcpAoKeychains returns metadata for all configured TCP-AO keychains
// without any raw key material.
func (s *Session) ListTcpAoKeychains(ctx context.Context) ([]bgp.TcpAoKeychainSummary, error) {
	srv := s.bgpServer()
	if srv == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	var out []bgp.TcpAoKeychainSummary
	err := srv.ListTcpAoKeychain(ctx, &gobgpapi.ListTcpAoKeychainRequest{}, func(k *gobgpapi.TcpAoKeychain) {
		summary := bgp.TcpAoKeychainSummary{
			Name: k.GetName(),
			Keys: make([]bgp.TcpAoKeySummary, 0, len(k.GetKeys())),
		}
		for _, key := range k.GetKeys() {
			summary.Keys = append(summary.Keys, bgp.TcpAoKeySummary{
				SendID:            uint8(key.GetSendId()),
				ReceiveID:         uint8(key.GetReceiveId()),
				Algorithm:         tcpAoAlgoFromAPI(key.GetAlgorithm()),
				ExcludeTCPOptions: key.GetExcludeTcpOptions(),
			})
		}
		out = append(out, summary)
	})
	if err != nil {
		return nil, fmt.Errorf("list tcp-ao keychains: %w", err)
	}
	return out, nil
}

func tcpAoAlgoToAPI(a auth.TcpAoAlgorithm) (gobgpapi.TcpAoAlgorithm, error) {
	parsed, err := auth.ParseTcpAoAlgorithm(string(a))
	if err != nil {
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_UNSPECIFIED, err
	}
	switch parsed {
	case auth.TcpAoAlgorithmHMACSHA1:
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA1_96, nil
	case auth.TcpAoAlgorithmAES128CMAC:
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_AES_128_CMAC_96, nil
	case auth.TcpAoAlgorithmHMACSHA256_96:
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_96, nil
	case auth.TcpAoAlgorithmHMACSHA256128:
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_128, nil
	default:
		return gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported TCP-AO algorithm %q", a)
	}
}

func tcpAoAlgoFromAPI(a gobgpapi.TcpAoAlgorithm) auth.TcpAoAlgorithm {
	switch a {
	case gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA1_96:
		return auth.TcpAoAlgorithmHMACSHA1
	case gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_AES_128_CMAC_96:
		return auth.TcpAoAlgorithmAES128CMAC
	case gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_96:
		return auth.TcpAoAlgorithmHMACSHA256_96
	case gobgpapi.TcpAoAlgorithm_TCP_AO_ALGORITHM_HMAC_SHA256_128:
		return auth.TcpAoAlgorithmHMACSHA256128
	default:
		return ""
	}
}
