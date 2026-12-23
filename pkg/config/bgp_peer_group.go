package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
)

const (
	maxConfigInterfaceNameLen = 15
	maxConfigDynamicPeers     = 4096
)

// BGPPeerGroupConfig declares a reusable BGP peer group in vinbero.yml.
type BGPPeerGroupConfig struct {
	Name                string             `yaml:"name,omitempty"`
	PeerASN             uint32             `yaml:"peer_asn,omitempty"`
	Description         string             `yaml:"description,omitempty"`
	LocalAddress        string             `yaml:"local_address,omitempty"`
	HoldTimeSec         uint32             `yaml:"hold_time_sec,omitempty" default:"90"`
	KeepaliveSec        uint32             `yaml:"keepalive_sec,omitempty"`
	ConnectRetrySec     uint32             `yaml:"connect_retry_sec,omitempty" default:"5"`
	Families            []string           `yaml:"families,omitempty"`
	EbgpMultihop        uint32             `yaml:"ebgp_multihop,omitempty"`
	AddPathsReceive     bool               `yaml:"add_paths_receive,omitempty"`
	Passive             bool               `yaml:"passive,omitempty"`
	Auth                *BGPPeerAuthConfig `yaml:"auth,omitempty"`
	Bfd                 *BGPPeerBfdConfig  `yaml:"bfd,omitempty"`
	ImportPolicies      []string           `yaml:"import_policies,omitempty"`
	ExportPolicies      []string           `yaml:"export_policies,omitempty"`
	DefaultImportAction string             `yaml:"default_import_action,omitempty"`
	DefaultExportAction string             `yaml:"default_export_action,omitempty"`
}

// BGPDynamicNeighborConfig binds a CIDR prefix to a peer group for inbound
// dynamic BGP neighbor admission in vinbero.yml.
type BGPDynamicNeighborConfig struct {
	Prefix          string `yaml:"prefix,omitempty"`
	PeerGroup       string `yaml:"peer_group,omitempty"`
	MaxDynamicPeers uint32 `yaml:"max_dynamic_peers,omitempty"`
	AllowOpenImport bool   `yaml:"allow_open_import,omitempty"`
}

func (pg *BGPPeerGroupConfig) setTimers() error {
	if pg.HoldTimeSec < MinHoldTimeSec || pg.HoldTimeSec > MaxHoldTimeSec {
		return fmt.Errorf("peer_group %q: hold_time_sec %d out of range (%d..%d)", pg.Name, pg.HoldTimeSec, MinHoldTimeSec, MaxHoldTimeSec)
	}
	if pg.KeepaliveSec == 0 {
		pg.KeepaliveSec = pg.HoldTimeSec / 3
		return nil
	}
	if pg.KeepaliveSec >= pg.HoldTimeSec {
		return fmt.Errorf("peer_group %q: keepalive_sec %d must be less than hold_time_sec %d", pg.Name, pg.KeepaliveSec, pg.HoldTimeSec)
	}
	return nil
}

// ValidatePeerGroupsAndDynamic validates bgp.peer_groups and
// bgp.dynamic_neighbors at config load time without touching external secrets.
func (c *BGPConfig) ValidatePeerGroupsAndDynamic() error {
	groups := make(map[string]BGPPeerGroupConfig, len(c.PeerGroups))
	for i, pg := range c.PeerGroups {
		if err := pg.Validate(); err != nil {
			return fmt.Errorf("bgp.peer_groups[%d] (%s): %w", i, pg.Name, err)
		}
		name := strings.TrimSpace(pg.Name)
		if _, dup := groups[name]; dup {
			return fmt.Errorf("bgp.peer_groups[%d]: duplicate peer_group %q", i, name)
		}
		groups[name] = pg
	}
	for i, p := range c.Peers {
		pgName := strings.TrimSpace(p.PeerGroup)
		if pgName == "" {
			continue
		}
		pg, ok := groups[pgName]
		if !ok {
			continue
		}
		if err := validateConfigMemberGroupAuth(p.Auth, pg.Auth); err != nil {
			label := p.Neighbor
			if label == "" {
				label = p.NeighborInterface
			}
			return fmt.Errorf("bgp.peers[%d] (%s): peer_group %q: %w", i, label, pgName, err)
		}
	}
	seenPrefixes := make(map[string]struct{}, len(c.DynamicNeighbors))
	for i, dn := range c.DynamicNeighbors {
		canon, err := dn.validate(groups)
		if err != nil {
			return fmt.Errorf("bgp.dynamic_neighbors[%d] (%s): %w", i, dn.Prefix, err)
		}
		if _, dup := seenPrefixes[canon]; dup {
			return fmt.Errorf("bgp.dynamic_neighbors[%d]: duplicate dynamic neighbor prefix %s", i, canon)
		}
		seenPrefixes[canon] = struct{}{}
	}
	return nil
}

func (pg *BGPPeerGroupConfig) Validate() error {
	if strings.TrimSpace(pg.Name) == "" {
		return errors.New("name is required")
	}
	if pg.EbgpMultihop > math.MaxUint8 {
		return fmt.Errorf("ebgp_multihop %d out of range (0..255)", pg.EbgpMultihop)
	}
	if pg.LocalAddress != "" {
		if _, err := netip.ParseAddr(strings.TrimSpace(pg.LocalAddress)); err != nil {
			return fmt.Errorf("local_address %q: %w", pg.LocalAddress, err)
		}
	}
	if pg.Auth != nil {
		if err := pg.Auth.Validate(); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
	}
	if pg.Bfd != nil {
		if err := pg.Bfd.Validate(); err != nil {
			return fmt.Errorf("bfd: %w", err)
		}
	}
	if err := validateOptionalDefaultAction("default_import_action", pg.DefaultImportAction); err != nil {
		return err
	}
	return validateOptionalDefaultAction("default_export_action", pg.DefaultExportAction)
}

func (dn *BGPDynamicNeighborConfig) validate(groups map[string]BGPPeerGroupConfig) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(dn.Prefix))
	if err != nil {
		return "", fmt.Errorf("invalid prefix %q: %w", dn.Prefix, err)
	}
	if p.Addr().Is4In6() {
		return "", fmt.Errorf("prefix %q must not be IPv4-mapped IPv6", dn.Prefix)
	}
	pgName := strings.TrimSpace(dn.PeerGroup)
	if pgName == "" {
		return "", errors.New("peer_group is required")
	}
	if dn.MaxDynamicPeers > maxConfigDynamicPeers {
		return "", fmt.Errorf("max_dynamic_peers %d exceeds maximum %d", dn.MaxDynamicPeers, maxConfigDynamicPeers)
	}
	if pg, ok := groups[pgName]; ok {
		if pg.Auth != nil && isConfigTCPAO(pg.Auth.Mode) {
			return "", fmt.Errorf("peer_group %q uses tcp_ao, which is not supported for dynamic neighbors", pgName)
		}
		hasImport := len(pg.ImportPolicies) > 0 || strings.EqualFold(strings.TrimSpace(pg.DefaultImportAction), "reject")
		if !dn.AllowOpenImport && !hasImport {
			return "", fmt.Errorf("peer_group %q requires import_policies, default_import_action: reject, or allow_open_import: true", pgName)
		}
	}
	return p.Masked().String(), nil
}

func isConfigTCPAO(mode string) bool {
	return normalizeConfigAuthMode(mode) == "tcp_ao"
}

func normalizeConfigAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "md5":
		return "md5"
	case "tcp_ao", "tcp-ao":
		return "tcp_ao"
	default:
		return ""
	}
}

func validateConfigMemberGroupAuth(memberAuth, groupAuth *BGPPeerAuthConfig) error {
	if memberAuth == nil || groupAuth == nil {
		return nil
	}
	mMode := normalizeConfigAuthMode(memberAuth.Mode)
	gMode := normalizeConfigAuthMode(groupAuth.Mode)
	if mMode == "" || gMode == "" {
		return nil
	}
	if mMode != gMode {
		return fmt.Errorf("auth mode %s conflicts with peer group auth mode %s", mMode, gMode)
	}
	if mMode == "tcp_ao" && memberAuth.TcpAoSendID == 0 && groupAuth.TcpAoSendID != 0 {
		return fmt.Errorf("tcp_ao send_id=0 on keychain %q conflicts with peer group send_id=%d on keychain %q",
			memberAuth.TcpAoKeychain, groupAuth.TcpAoSendID, groupAuth.TcpAoKeychain)
	}
	return nil
}

func validateOptionalDefaultAction(field, raw string) error {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "accept", "reject":
		return nil
	default:
		return fmt.Errorf("%s %q must be accept or reject", field, raw)
	}
}

func validateConfigInterfaceName(raw string) error {
	name := strings.TrimSpace(raw)
	if name == "" {
		return errors.New("neighbor_interface must not be empty")
	}
	if len(name) > maxConfigInterfaceNameLen {
		return fmt.Errorf("neighbor_interface %q exceeds %d characters", name, maxConfigInterfaceNameLen)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '%' {
			return fmt.Errorf("neighbor_interface %q contains invalid character %q", name, c)
		}
	}
	return nil
}
