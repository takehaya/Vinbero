package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"strings"
)

// BGPPeerAuthConfig configures TCP-MD5 or TCP-AO authentication for a BGP
// neighbor in vinbero.yml. Raw passwords/keys are forbidden; only AuthRef URIs
// ("file:/abs/path" or "env:VAR_NAME") are accepted.
type BGPPeerAuthConfig struct {
	Mode           string `yaml:"mode,omitempty"` // none | md5 | tcp_ao
	MD5PasswordRef string `yaml:"md5_password_ref,omitempty"`
	TcpAoKeychain  string `yaml:"tcp_ao_keychain,omitempty"`
	TcpAoSendID    uint32 `yaml:"tcp_ao_send_id,omitempty"`
}

type BGPPeerBfdConfig struct {
	Enabled    bool   `yaml:"enabled,omitempty"`
	MinTxMs    uint32 `yaml:"min_tx_ms,omitempty"`
	MinRxMs    uint32 `yaml:"min_rx_ms,omitempty"`
	Multiplier uint32 `yaml:"multiplier,omitempty"`
	Multihop   bool   `yaml:"multihop,omitempty"`
}

type BGPTcpAoKeyConfig struct {
	SendID            uint32 `yaml:"send_id,omitempty"`
	ReceiveID         uint32 `yaml:"receive_id,omitempty"`
	Algorithm         string `yaml:"algorithm,omitempty"`
	MasterKeyRef      string `yaml:"master_key_ref,omitempty"`
	ExcludeTCPOptions bool   `yaml:"exclude_tcp_options,omitempty"`
}

type BGPTcpAoKeychainConfig struct {
	Name string              `yaml:"name,omitempty"`
	Keys []BGPTcpAoKeyConfig `yaml:"keys,omitempty"`
}

// ValidatePeersAndAuth validates peer auth/BFD/transport fields and TCP-AO
// keychains at config load time without touching external secret files.
func (c *BGPConfig) ValidatePeersAndAuth() error {
	keychains := make(map[string]BGPTcpAoKeychainConfig, len(c.TcpAoKeychains))
	for i, kc := range c.TcpAoKeychains {
		if err := kc.Validate(); err != nil {
			return fmt.Errorf("bgp.tcp_ao_keychains[%d]: %w", i, err)
		}
		name := strings.TrimSpace(kc.Name)
		if _, dup := keychains[name]; dup {
			return fmt.Errorf("bgp.tcp_ao_keychains[%d]: duplicate keychain %q", i, name)
		}
		keychains[name] = kc
	}
	for i, p := range c.Peers {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("bgp.peers[%d] (%s): %w", i, p.Neighbor, err)
		}
	}
	return nil
}

func (p *BGPPeerConfig) Validate() error {
	if p.Neighbor != "" && p.NeighborInterface != "" {
		return errors.New("neighbor and neighbor_interface are mutually exclusive")
	}
	if p.Neighbor != "" {
		if addr, err := netip.ParseAddr(strings.TrimSpace(p.Neighbor)); err == nil {
			addr = addr.Unmap()
			if addr.IsUnspecified() || addr.IsMulticast() {
				return fmt.Errorf("neighbor %q must be a unicast IP", p.Neighbor)
			}
		}
	}
	if p.NeighborInterface != "" {
		if err := validateConfigInterfaceName(p.NeighborInterface); err != nil {
			return err
		}
	}
	if p.RemotePort > math.MaxUint16 {
		return fmt.Errorf("remote_port %d out of range (0..65535)", p.RemotePort)
	}
	if p.EbgpMultihop > math.MaxUint8 {
		return fmt.Errorf("ebgp_multihop %d out of range (0..255)", p.EbgpMultihop)
	}
	if p.LocalAddress != "" {
		if _, err := netip.ParseAddr(p.LocalAddress); err != nil {
			return fmt.Errorf("local_address %q: %w", p.LocalAddress, err)
		}
	}
	if p.Auth != nil {
		if err := p.Auth.Validate(); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if p.Bfd != nil {
		if err := p.Bfd.Validate(); err != nil {
			return fmt.Errorf("bfd: %w", err)
		}
	}
	return nil
}

// Validate checks a peer's auth configuration without reading secret files.
func (a *BGPPeerAuthConfig) Validate() error {
	mode := strings.ToLower(strings.TrimSpace(a.Mode))
	switch mode {
	case "", "none":
		if a.MD5PasswordRef != "" {
			return errors.New("md5_password_ref cannot be set when mode is none")
		}
		if a.TcpAoKeychain != "" {
			return errors.New("tcp_ao_keychain cannot be set when mode is none")
		}
		return nil
	case "md5":
		if a.TcpAoKeychain != "" {
			return errors.New("tcp_ao_keychain cannot be set when mode is md5")
		}
		return validateAuthRefSyntax(a.MD5PasswordRef)
	case "tcp_ao", "tcp-ao":
		if a.MD5PasswordRef != "" {
			return errors.New("md5_password_ref cannot be set when mode is tcp_ao")
		}
		if strings.TrimSpace(a.TcpAoKeychain) == "" {
			return errors.New("tcp_ao_keychain is required when mode is tcp_ao")
		}
		if a.TcpAoSendID > math.MaxUint8 {
			return fmt.Errorf("tcp_ao_send_id %d out of range (0..255)", a.TcpAoSendID)
		}
		return nil
	default:
		return fmt.Errorf("unknown auth mode %q (want none, md5, or tcp_ao)", a.Mode)
	}
}

func (b *BGPPeerBfdConfig) Validate() error {
	if !b.Enabled {
		return nil
	}
	if b.Multiplier > math.MaxUint8 {
		return fmt.Errorf("multiplier %d out of range (0..255)", b.Multiplier)
	}
	const maxMs = math.MaxUint32 / 1000
	if b.MinTxMs > maxMs {
		return fmt.Errorf("min_tx_ms %d exceeds maximum %d", b.MinTxMs, maxMs)
	}
	if b.MinRxMs > maxMs {
		return fmt.Errorf("min_rx_ms %d exceeds maximum %d", b.MinRxMs, maxMs)
	}
	return nil
}

func (kc *BGPTcpAoKeychainConfig) Validate() error {
	if strings.TrimSpace(kc.Name) == "" {
		return errors.New("name is required")
	}
	if len(kc.Keys) == 0 {
		return fmt.Errorf("keychain %q must contain at least one key", kc.Name)
	}
	sendIDs := make(map[uint32]struct{}, len(kc.Keys))
	recvIDs := make(map[uint32]struct{}, len(kc.Keys))
	for i, k := range kc.Keys {
		if err := validateTcpAoKeyConfig(k); err != nil {
			return fmt.Errorf("keychain %q key[%d]: %w", kc.Name, i, err)
		}
		if _, dup := sendIDs[k.SendID]; dup {
			return fmt.Errorf("keychain %q: duplicate send_id %d", kc.Name, k.SendID)
		}
		if _, dup := recvIDs[k.ReceiveID]; dup {
			return fmt.Errorf("keychain %q: duplicate receive_id %d", kc.Name, k.ReceiveID)
		}
		sendIDs[k.SendID] = struct{}{}
		recvIDs[k.ReceiveID] = struct{}{}
	}
	return nil
}

func validateTcpAoKeyConfig(k BGPTcpAoKeyConfig) error {
	if k.SendID > math.MaxUint8 {
		return fmt.Errorf("send_id %d out of range (0..255)", k.SendID)
	}
	if k.ReceiveID > math.MaxUint8 {
		return fmt.Errorf("receive_id %d out of range (0..255)", k.ReceiveID)
	}
	switch strings.ToLower(strings.TrimSpace(k.Algorithm)) {
	case "hmac-sha-1-96", "hmac-sha1-96", "hmac_sha1_96", "hmac_sha_1_96",
		"aes-128-cmac-96", "aes_128_cmac_96",
		"hmac-sha-256-96", "hmac-sha256-96", "hmac_sha256_96", "hmac_sha_256_96",
		"hmac-sha-256-128", "hmac-sha256-128", "hmac_sha256_128", "hmac_sha_256_128":
	default:
		return fmt.Errorf("unsupported tcp-ao algorithm %q", k.Algorithm)
	}
	return validateAuthRefSyntax(k.MasterKeyRef)
}

func validateAuthRefSyntax(raw string) error {
	if raw == "" {
		return errors.New("auth ref must not be empty")
	}
	if strings.ContainsRune(raw, 0) {
		return errors.New("auth ref must not contain NUL bytes")
	}
	if path, ok := strings.CutPrefix(raw, "file:"); ok {
		if path == "" || !filepath.IsAbs(path) {
			return fmt.Errorf("auth ref %q: file path must be absolute", raw)
		}
		return nil
	}
	if name, ok := strings.CutPrefix(raw, "env:"); ok {
		if !isValidConfigEnvName(name) {
			return fmt.Errorf("auth ref %q: invalid env variable name", raw)
		}
		return nil
	}
	return errors.New("auth ref must use scheme \"file:/path\" or \"env:VAR_NAME\" (raw secrets are not permitted)")
}

func isValidConfigEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}
