package config

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Validate checks VRF IRB declarations in vrfs.entries.
func (c *VRFsConfig) Validate() error {
	type gwKey struct {
		bdID uint32
		mac  string
	}
	seenGW := make(map[gwKey]string)
	for i := range c.Entries {
		e := &c.Entries[i]
		if e.IRB == nil {
			continue
		}
		mac, err := e.IRB.validate(e.Name, e.Bridge)
		if err != nil {
			return fmt.Errorf("vrfs.entries[%d] (%q): %w", i, e.Name, err)
		}
		k := gwKey{bdID: e.Bridge.BdID, mac: mac}
		if prev, dup := seenGW[k]; dup {
			return fmt.Errorf("vrfs.entries[%d] (%q): duplicate IRB gateway {bd_id=%d, anycast_mac=%s} already declared by %q",
				i, e.Name, e.Bridge.BdID, mac, prev)
		}
		seenGW[k] = e.Name
	}
	return nil
}

func (c *VRFIRBConfig) validate(vrfName string, br *VRFBridgeConfig) (string, error) {
	if vrfName == "" {
		return "", errors.New("irb requires a non-empty vrf name")
	}
	if vrfName == "global" {
		return "", errors.New("irb cannot be configured on the reserved \"global\" VRF")
	}
	if br == nil {
		return "", errors.New("irb requires a bridge facet on the same VRF entry")
	}
	if br.BdID == 0 || br.BdID > 65535 {
		return "", fmt.Errorf("irb requires bridge.bd_id in 1..65535 (got %d)", br.BdID)
	}
	l3 := c.L3VRF
	if l3 == "" {
		l3 = vrfName
	}
	if l3 == "global" {
		return "", errors.New("irb.l3_vrf cannot be the reserved \"global\" VRF")
	}
	mac, err := validateIRBMAC(c.AnycastMAC)
	if err != nil {
		return "", err
	}
	if c.AnycastIPv4 == "" && c.AnycastIPv6 == "" {
		return "", errors.New("irb requires at least one of anycast_ipv4 or anycast_ipv6")
	}
	if c.AnycastIPv4 != "" {
		if err := validateIRBIPv4(c.AnycastIPv4); err != nil {
			return "", err
		}
	}
	if c.AnycastIPv6 != "" {
		if err := validateIRBIPv6(c.AnycastIPv6); err != nil {
			return "", err
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Mode)) {
	case "", "symmetric", "asymmetric":
	default:
		return "", fmt.Errorf("irb.mode %q: want \"symmetric\" or \"asymmetric\"", c.Mode)
	}
	return mac, nil
}

func validateIRBMAC(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("irb.anycast_mac is required")
	}
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("irb.anycast_mac %q must be a 48-bit MAC address", raw)
	}
	if hw[0]&0x01 != 0 {
		return "", fmt.Errorf("irb.anycast_mac %q must be a unicast MAC address", raw)
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", errors.New("irb.anycast_mac must be non-zero")
	}
	return hw.String(), nil
}

func validateIRBIPv4(raw string) error {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() {
		return fmt.Errorf("irb.anycast_ipv4 %q must be a valid IPv4 CIDR", raw)
	}
	if p.Bits() < 1 || p.Bits() > 32 {
		return fmt.Errorf("irb.anycast_ipv4 %q prefix length must be 1..32", raw)
	}
	addr := p.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsLoopback() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return fmt.Errorf("irb.anycast_ipv4 %q must be a routable unicast host address", raw)
	}
	if p.Bits() <= 30 {
		a := p.Masked().Addr().As4()
		bcastVal := binary.BigEndian.Uint32(a[:]) | (^uint32(0) >> uint(p.Bits()))
		var bcastBytes [4]byte
		binary.BigEndian.PutUint32(bcastBytes[:], bcastVal)
		if addr == p.Masked().Addr() || addr == netip.AddrFrom4(bcastBytes) {
			return fmt.Errorf("irb.anycast_ipv4 %q must be a host address, not network or broadcast", raw)
		}
	}
	return nil
}

func validateIRBIPv6(raw string) error {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("irb.anycast_ipv6 %q must be a valid IPv6 CIDR", raw)
	}
	if p.Bits() < 1 || p.Bits() > 128 {
		return fmt.Errorf("irb.anycast_ipv6 %q prefix length must be 1..128", raw)
	}
	addr := p.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsLoopback() {
		return fmt.Errorf("irb.anycast_ipv6 %q must be a routable unicast host address", raw)
	}
	return nil
}
