package netresource

import (
	"cmp"
	"fmt"
	"slices"
)

// ManagedBgpPeerAuth persists ONLY authentication mode and AuthRef URIs
// ("file:/..." or "env:...") — never raw key material.
type ManagedBgpPeerAuth struct {
	Mode           string `json:"mode,omitempty"`
	MD5PasswordRef string `json:"md5_password_ref,omitempty"`
	TcpAoKeychain  string `json:"tcp_ao_keychain,omitempty"`
	TcpAoSendID    uint8  `json:"tcp_ao_send_id,omitempty"`
}

func (a *ManagedBgpPeerAuth) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpPeerAuth
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_peers.auth: %w (a newer vinberod may have written it)", err)
	}
	*a = ManagedBgpPeerAuth(v)
	return nil
}

type ManagedBgpPeerBfd struct {
	Enabled    bool   `json:"enabled,omitempty"`
	MinTxMs    uint32 `json:"min_tx_ms,omitempty"`
	MinRxMs    uint32 `json:"min_rx_ms,omitempty"`
	Multiplier uint8  `json:"multiplier,omitempty"`
	Multihop   bool   `json:"multihop,omitempty"`
}

func (b *ManagedBgpPeerBfd) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpPeerBfd
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_peers.bfd: %w (a newer vinberod may have written it)", err)
	}
	*b = ManagedBgpPeerBfd(v)
	return nil
}

// ManagedBgpPeer is one runtime-configured BGP neighbor (BgpPeerService).
// Neighbors declared in vinbero.yml are not stored here.
type ManagedBgpPeer struct {
	Neighbor        string              `json:"neighbor"`
	PeerASN         uint32              `json:"peer_asn"`
	Description     string              `json:"description,omitempty"`
	LocalAddress    string              `json:"local_address,omitempty"`
	RemotePort      uint16              `json:"remote_port,omitempty"`
	HoldTimeSec     uint32              `json:"hold_time_sec,omitempty"`
	KeepaliveSec    uint32              `json:"keepalive_sec,omitempty"`
	ConnectRetrySec uint32              `json:"connect_retry_sec,omitempty"`
	Families        []string            `json:"families,omitempty"`
	Passive         bool                `json:"passive,omitempty"`
	AddPathsReceive bool                `json:"add_paths_receive,omitempty"`
	EbgpMultihop    uint8               `json:"ebgp_multihop,omitempty"`
	AdminDown       bool                `json:"admin_down,omitempty"`
	Auth            *ManagedBgpPeerAuth `json:"auth,omitempty"`
	Bfd             *ManagedBgpPeerBfd  `json:"bfd,omitempty"`
}

func (p *ManagedBgpPeer) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpPeer
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_peers: %w (a newer vinberod may have written it)", err)
	}
	*p = ManagedBgpPeer(v)
	return nil
}

// ManagedTcpAoKey persists one key entry of a runtime TCP-AO keychain.
// Only MasterKeyRef ("file:/..." or "env:...") is stored, never raw key bytes.
type ManagedTcpAoKey struct {
	SendID            uint8  `json:"send_id"`
	ReceiveID         uint8  `json:"receive_id"`
	Algorithm         string `json:"algorithm"`
	MasterKeyRef      string `json:"master_key_ref"`
	ExcludeTCPOptions bool   `json:"exclude_tcp_options,omitempty"`
}

func (k *ManagedTcpAoKey) UnmarshalJSON(data []byte) error {
	type plain ManagedTcpAoKey
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_tcp_ao_keychains.keys: %w (a newer vinberod may have written it)", err)
	}
	*k = ManagedTcpAoKey(v)
	return nil
}

type ManagedTcpAoKeychain struct {
	Name string            `json:"name"`
	Keys []ManagedTcpAoKey `json:"keys"`
}

func (kc *ManagedTcpAoKeychain) UnmarshalJSON(data []byte) error {
	type plain ManagedTcpAoKeychain
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_tcp_ao_keychains: %w (a newer vinberod may have written it)", err)
	}
	*kc = ManagedTcpAoKeychain(v)
	return nil
}

// RuntimeBgpPeers returns a deep copy of saved runtime BGP peers.
func (m *ResourceManager) RuntimeBgpPeers() []ManagedBgpPeer {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpPeers(m.state.RuntimeBgpPeers)
}

// SaveRuntimeBgpPeers records runtime BGP peers sorted by Neighbor and writes
// state.json atomically, reverting in-memory state on failure.
func (m *ResourceManager) SaveRuntimeBgpPeers(peers []ManagedBgpPeer) error {
	c := cloneBgpPeers(peers)
	slices.SortFunc(c, func(a, b ManagedBgpPeer) int {
		return cmp.Compare(a.Neighbor, b.Neighbor)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpPeer { return &s.RuntimeBgpPeers }, c, "BGP peers")
}

// RuntimeTcpAoKeychains returns a deep copy of saved runtime TCP-AO keychains.
func (m *ResourceManager) RuntimeTcpAoKeychains() []ManagedTcpAoKeychain {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneTcpAoKeychains(m.state.RuntimeTcpAoKeychains)
}

// SaveRuntimeTcpAoKeychains records runtime TCP-AO keychains sorted by Name and
// writes state.json atomically, reverting in-memory state on failure.
func (m *ResourceManager) SaveRuntimeTcpAoKeychains(keychains []ManagedTcpAoKeychain) error {
	c := cloneTcpAoKeychains(keychains)
	slices.SortFunc(c, func(a, b ManagedTcpAoKeychain) int {
		return cmp.Compare(a.Name, b.Name)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedTcpAoKeychain { return &s.RuntimeTcpAoKeychains }, c, "TCP-AO keychains")
}

func cloneBgpPeers(in []ManagedBgpPeer) []ManagedBgpPeer {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedBgpPeer, len(in))
	for i, p := range in {
		p.Families = slices.Clone(p.Families)
		if p.Auth != nil {
			a := *p.Auth
			p.Auth = &a
		}
		if p.Bfd != nil {
			b := *p.Bfd
			p.Bfd = &b
		}
		out[i] = p
	}
	return out
}

func cloneTcpAoKeychains(in []ManagedTcpAoKeychain) []ManagedTcpAoKeychain {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedTcpAoKeychain, len(in))
	for i, kc := range in {
		kc.Keys = slices.Clone(kc.Keys)
		out[i] = kc
	}
	return out
}
