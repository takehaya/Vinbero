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
	Neighbor          string              `json:"neighbor,omitempty"`
	NeighborInterface string              `json:"neighbor_interface,omitempty"`
	PeerGroup         string              `json:"peer_group,omitempty"`
	PeerASN           uint32              `json:"peer_asn,omitempty"`
	Description       string              `json:"description,omitempty"`
	LocalAddress      string              `json:"local_address,omitempty"`
	RemotePort        uint16              `json:"remote_port,omitempty"`
	HoldTimeSec       uint32              `json:"hold_time_sec,omitempty"`
	KeepaliveSec      uint32              `json:"keepalive_sec,omitempty"`
	ConnectRetrySec   uint32              `json:"connect_retry_sec,omitempty"`
	Families          []string            `json:"families,omitempty"`
	Passive           bool                `json:"passive,omitempty"`
	AddPathsReceive   bool                `json:"add_paths_receive,omitempty"`
	EbgpMultihop      uint8               `json:"ebgp_multihop,omitempty"`
	AdminDown         bool                `json:"admin_down,omitempty"`
	Auth              *ManagedBgpPeerAuth `json:"auth,omitempty"`
	Bfd               *ManagedBgpPeerBfd  `json:"bfd,omitempty"`

	PassiveSet      bool `json:"passive_set,omitempty"`
	EbgpMultihopSet bool `json:"ebgp_multihop_set,omitempty"`
	// nil keeps the legacy rule: a member with its own families uses
	// its own ADD-PATH setting, even when false.
	AddPathsSet *bool `json:"add_paths_receive_set,omitempty"`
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

// ManagedBgpPeerGroup persists one runtime BGP peer group (AuthRef URIs only,
// never raw secrets).
type ManagedBgpPeerGroup struct {
	Name                string              `json:"name"`
	PeerASN             uint32              `json:"peer_asn,omitempty"`
	Description         string              `json:"description,omitempty"`
	LocalAddress        string              `json:"local_address,omitempty"`
	HoldTimeSec         uint32              `json:"hold_time_sec,omitempty"`
	KeepaliveSec        uint32              `json:"keepalive_sec,omitempty"`
	ConnectRetrySec     uint32              `json:"connect_retry_sec,omitempty"`
	Families            []string            `json:"families,omitempty"`
	EbgpMultihop        uint8               `json:"ebgp_multihop,omitempty"`
	AddPathsReceive     bool                `json:"add_paths_receive,omitempty"`
	Passive             bool                `json:"passive,omitempty"`
	Auth                *ManagedBgpPeerAuth `json:"auth,omitempty"`
	Bfd                 *ManagedBgpPeerBfd  `json:"bfd,omitempty"`
	ImportPolicies      []string            `json:"import_policies,omitempty"`
	ExportPolicies      []string            `json:"export_policies,omitempty"`
	DefaultImportAction string              `json:"default_import_action,omitempty"`
	DefaultExportAction string              `json:"default_export_action,omitempty"`
}

func (pg *ManagedBgpPeerGroup) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpPeerGroup
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_peer_groups: %w (a newer vinberod may have written it)", err)
	}
	*pg = ManagedBgpPeerGroup(v)
	return nil
}

// ManagedBgpDynamicNeighbor persists one runtime BGP dynamic neighbor range.
type ManagedBgpDynamicNeighbor struct {
	Prefix          string `json:"prefix"`
	PeerGroup       string `json:"peer_group"`
	MaxDynamicPeers uint32 `json:"max_dynamic_peers,omitempty"`
	AllowOpenImport bool   `json:"allow_open_import,omitempty"`
}

func (dn *ManagedBgpDynamicNeighbor) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpDynamicNeighbor
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_dynamic_neighbors: %w (a newer vinberod may have written it)", err)
	}
	*dn = ManagedBgpDynamicNeighbor(v)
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

// SaveRuntimeBgpPeers records runtime BGP peers sorted by Neighbor/Interface
// and writes state.json atomically, reverting in-memory state on failure.
func (m *ResourceManager) SaveRuntimeBgpPeers(peers []ManagedBgpPeer) error {
	c := cloneBgpPeers(peers)
	slices.SortFunc(c, func(a, b ManagedBgpPeer) int {
		ka, kb := a.Neighbor, b.Neighbor
		if ka == "" {
			ka = a.NeighborInterface
		}
		if kb == "" {
			kb = b.NeighborInterface
		}
		if d := cmp.Compare(ka, kb); d != 0 {
			return d
		}
		return cmp.Compare(a.NeighborInterface, b.NeighborInterface)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpPeer { return &s.RuntimeBgpPeers }, c, "BGP peers")
}

// RuntimeBgpPeerGroups returns a deep copy of saved runtime BGP peer groups.
func (m *ResourceManager) RuntimeBgpPeerGroups() []ManagedBgpPeerGroup {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpPeerGroups(m.state.RuntimeBgpPeerGroups)
}

// SaveRuntimeBgpPeerGroups records runtime BGP peer groups sorted by Name and
// writes state.json atomically, reverting in-memory state on failure.
func (m *ResourceManager) SaveRuntimeBgpPeerGroups(groups []ManagedBgpPeerGroup) error {
	c := cloneBgpPeerGroups(groups)
	slices.SortFunc(c, func(a, b ManagedBgpPeerGroup) int {
		return cmp.Compare(a.Name, b.Name)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpPeerGroup { return &s.RuntimeBgpPeerGroups }, c, "BGP peer groups")
}

// RuntimeBgpDynamicNeighbors returns a copy of saved runtime BGP dynamic neighbors.
func (m *ResourceManager) RuntimeBgpDynamicNeighbors() []ManagedBgpDynamicNeighbor {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.state.RuntimeBgpDynamicNeighbors)
}

// SaveRuntimeBgpDynamicNeighbors records runtime BGP dynamic neighbor ranges
// sorted by Prefix then PeerGroup and writes state.json atomically.
func (m *ResourceManager) SaveRuntimeBgpDynamicNeighbors(neighbors []ManagedBgpDynamicNeighbor) error {
	c := slices.Clone(neighbors)
	slices.SortFunc(c, func(a, b ManagedBgpDynamicNeighbor) int {
		if d := cmp.Compare(a.Prefix, b.Prefix); d != 0 {
			return d
		}
		return cmp.Compare(a.PeerGroup, b.PeerGroup)
	})
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedBgpDynamicNeighbor { return &s.RuntimeBgpDynamicNeighbors }, c, "BGP dynamic neighbors")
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
		if p.AddPathsSet != nil {
			set := *p.AddPathsSet
			p.AddPathsSet = &set
		}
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

func cloneBgpPeerGroups(in []ManagedBgpPeerGroup) []ManagedBgpPeerGroup {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedBgpPeerGroup, len(in))
	for i, pg := range in {
		pg.Families = slices.Clone(pg.Families)
		pg.ImportPolicies = slices.Clone(pg.ImportPolicies)
		pg.ExportPolicies = slices.Clone(pg.ExportPolicies)
		if pg.Auth != nil {
			a := *pg.Auth
			pg.Auth = &a
		}
		if pg.Bfd != nil {
			b := *pg.Bfd
			pg.Bfd = &b
		}
		out[i] = pg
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
