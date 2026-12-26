package vrf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/takehaya/vinbero/pkg/bpf"
)

const (
	IRBModeSymmetric  = "symmetric"
	IRBModeAsymmetric = "asymmetric"
)

// IRB is the EVPN IRB facet attached to a VRF's bridge domain (SVI).
type IRB struct {
	L3VRF            string
	AnycastMAC       string
	AnycastIPv4      string
	AnycastIPv6      string
	Mode             string
	ArpNdSuppression bool
}

// NormalizeIRBMode canonicalizes mode: "" or "symmetric" -> "symmetric",
// "asymmetric" -> "asymmetric". Any other value returns an error.
func NormalizeIRBMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", IRBModeSymmetric:
		return IRBModeSymmetric, nil
	case IRBModeAsymmetric:
		return IRBModeAsymmetric, nil
	default:
		return "", fmt.Errorf("irb mode %q: want %q or %q", mode, IRBModeSymmetric, IRBModeAsymmetric)
	}
}

// IsAsymmetric reports whether the IRB facet runs in Asymmetric EVPN IRB mode.
func (i IRB) IsAsymmetric() bool {
	return strings.EqualFold(strings.TrimSpace(i.Mode), IRBModeAsymmetric)
}

// EffectiveArpNdSuppression reports whether remote EVPN RT2 MAC+IP routes
// populate NUD_PERMANENT | NTF_EXT_LEARNED neighbors on this SVI.
// Asymmetric IRB always requires remote SVI neighbors for bpf_fib_lookup.
func (i IRB) EffectiveArpNdSuppression() bool {
	return i.IsAsymmetric() || i.ArpNdSuppression
}

// IRBOps is the kernel mechanics + persistence surface for EVPN IRB.
// *netresource.ResourceManager satisfies it; tests use a fake.
type IRBOps interface {
	ConfigureIRB(bridgeName, l3VRFName, anycastMAC, anycastIPv4, anycastIPv6, ownerVRF, mode string, arpNdSuppression bool) error
	TeardownIRB(bridgeName string) error
}

var (
	ErrIRBNoBridge      = errors.New("vrf carries no bridge facet")
	ErrIRBL3VRFNotFound = errors.New("target l3_vrf not found")
	ErrIRBL3VRFNoDevice = errors.New("target l3_vrf has no kernel VRF device")
	ErrIRBConflict      = errors.New("conflicting {bd_id, anycast_mac} IRB gateway")
	ErrIRBNotAttached   = errors.New("vrf carries no IRB facet")
	ErrIRBConfigure     = errors.New("configure IRB")
)

// ValidateIRBParams validates and canonicalizes IRB MAC and IPv4/IPv6 host CIDRs.
func ValidateIRBParams(anycastMAC, anycastIPv4, anycastIPv6 string) (canonMAC, canonIPv4, canonIPv6 string, err error) {
	canonMAC, err = validateAnycastMAC(anycastMAC)
	if err != nil {
		return "", "", "", err
	}
	if anycastIPv4 == "" && anycastIPv6 == "" {
		return "", "", "", errors.New("at least one of anycast_ipv4 or anycast_ipv6 is required")
	}
	if anycastIPv4 != "" {
		canonIPv4, err = validateAnycastIPv4(anycastIPv4)
		if err != nil {
			return "", "", "", err
		}
	}
	if anycastIPv6 != "" {
		canonIPv6, err = validateAnycastIPv6(anycastIPv6)
		if err != nil {
			return "", "", "", err
		}
	}
	return canonMAC, canonIPv4, canonIPv6, nil
}

func validateAnycastMAC(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("anycast_mac is required")
	}
	hw, err := net.ParseMAC(raw)
	if err != nil || len(hw) != 6 {
		return "", fmt.Errorf("anycast_mac %q must be a 48-bit MAC address", raw)
	}
	if hw[0]&0x01 != 0 {
		return "", fmt.Errorf("anycast_mac %q must be a unicast MAC address", raw)
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", errors.New("anycast_mac must be non-zero")
	}
	return hw.String(), nil
}

func validateAnycastIPv4(raw string) (string, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is4() {
		return "", fmt.Errorf("anycast_ipv4 %q must be a valid IPv4 CIDR (e.g. 10.10.0.1/24)", raw)
	}
	if p.Bits() < 1 || p.Bits() > 32 {
		return "", fmt.Errorf("anycast_ipv4 %q prefix length must be 1..32", raw)
	}
	addr := p.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsLoopback() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", fmt.Errorf("anycast_ipv4 %q must be a routable unicast host address", raw)
	}
	if p.Bits() <= 30 {
		if addr == p.Masked().Addr() || addr == ipv4PrefixBroadcast(p) {
			return "", fmt.Errorf("anycast_ipv4 %q must be a host address, not the network or broadcast address", raw)
		}
	}
	return p.String(), nil
}

func ipv4PrefixBroadcast(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	hostMask := ^uint32(0) >> uint(p.Bits())
	val := binary.BigEndian.Uint32(a[:]) | hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	return netip.AddrFrom4(out)
}

func validateAnycastIPv6(raw string) (string, error) {
	p, err := netip.ParsePrefix(raw)
	if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
		return "", fmt.Errorf("anycast_ipv6 %q must be a valid IPv6 CIDR (e.g. 2001:db8:10::1/64)", raw)
	}
	if p.Bits() < 1 || p.Bits() > 128 {
		return "", fmt.Errorf("anycast_ipv6 %q prefix length must be 1..128", raw)
	}
	addr := p.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsLoopback() {
		return "", fmt.Errorf("anycast_ipv6 %q must be a routable unicast host address", raw)
	}
	return p.String(), nil
}

func (m *Manager) validateIRBLocked(vrfName string, in IRB) (IRB, string, error) {
	if vrfName == "" {
		return IRB{}, "", errors.New("vrf: name is required")
	}
	if vrfName == GlobalVRFName {
		return IRB{}, "", errors.New("vrf: the reserved global VRF cannot carry an IRB facet")
	}
	v, ok := m.byName[vrfName]
	if !ok {
		return IRB{}, "", fmt.Errorf("%w %q", ErrUnknownVRF, vrfName)
	}
	if v.Bridge == nil {
		return IRB{}, "", fmt.Errorf("vrf %q: %w", vrfName, ErrIRBNoBridge)
	}
	l3Name := in.L3VRF
	if l3Name == "" {
		l3Name = vrfName
	}
	if l3Name == GlobalVRFName {
		return IRB{}, "", fmt.Errorf("vrf %q: irb l3_vrf cannot be the reserved %q VRF", vrfName, GlobalVRFName)
	}
	l3, ok := m.byName[l3Name]
	if !ok {
		return IRB{}, "", fmt.Errorf("vrf %q: %w %q", vrfName, ErrIRBL3VRFNotFound, l3Name)
	}
	if l3.Device == nil || l3.Device.TableID == 0 {
		return IRB{}, "", fmt.Errorf("vrf %q: %w %q", vrfName, ErrIRBL3VRFNoDevice, l3Name)
	}
	mac, v4, v6, err := ValidateIRBParams(in.AnycastMAC, in.AnycastIPv4, in.AnycastIPv6)
	if err != nil {
		return IRB{}, "", fmt.Errorf("vrf %q: %w", vrfName, err)
	}
	mode, err := NormalizeIRBMode(in.Mode)
	if err != nil {
		return IRB{}, "", fmt.Errorf("vrf %q: %w", vrfName, err)
	}
	for _, other := range m.byName {
		if other.Name == vrfName || other.Bridge == nil || other.IRB == nil {
			continue
		}
		if other.Bridge.BdID == v.Bridge.BdID && strings.EqualFold(other.IRB.AnycastMAC, mac) {
			return IRB{}, "", fmt.Errorf("vrf %q: %w (bd_id=%d mac=%s already used by vrf %q)",
				vrfName, ErrIRBConflict, v.Bridge.BdID, mac, other.Name)
		}
	}
	return IRB{
		L3VRF:            l3Name,
		AnycastMAC:       mac,
		AnycastIPv4:      v4,
		AnycastIPv6:      v6,
		Mode:             mode,
		ArpNdSuppression: in.ArpNdSuppression,
	}, v.Bridge.Name, nil
}

// SetIRB records the IRB facet on vrfName without calling netlink.
// Used by boot seeding and after AttachIRB netlink configuration succeeds.
func (m *Manager) SetIRB(vrfName string, irb IRB) (VRF, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	norm, _, err := m.validateIRBLocked(vrfName, irb)
	if err != nil {
		return VRF{}, err
	}
	v := m.byName[vrfName]
	m.noteIRBLocked(v.IRB, -1)
	v.IRB = &norm
	m.noteIRBLocked(v.IRB, +1)
	return v.clone(), nil
}

// AttachIRB validates the IRB facet, configures the bridge SVI via ops outside
// m.mu, and records the facet on vrfName.
func (m *Manager) AttachIRB(vrfName string, irb IRB, ops IRBOps) (VRF, error) {
	m.mu.RLock()
	norm, bridgeName, err := m.validateIRBLocked(vrfName, irb)
	m.mu.RUnlock()
	if err != nil {
		return VRF{}, err
	}
	if err := ops.ConfigureIRB(bridgeName, norm.L3VRF, norm.AnycastMAC, norm.AnycastIPv4, norm.AnycastIPv6, vrfName, norm.Mode, norm.ArpNdSuppression); err != nil {
		return VRF{}, fmt.Errorf("vrf %q: %w on bridge %s: %w", vrfName, ErrIRBConfigure, bridgeName, err)
	}
	return m.SetIRB(vrfName, norm)
}

// DetachIRB tears down the bridge SVI via ops outside m.mu and clears the IRB facet.
func (m *Manager) DetachIRB(vrfName string, ops IRBOps) error {
	m.mu.RLock()
	v, ok := m.byName[vrfName]
	if !ok {
		m.mu.RUnlock()
		return fmt.Errorf("%w %q", ErrUnknownVRF, vrfName)
	}
	if v.IRB == nil {
		m.mu.RUnlock()
		return fmt.Errorf("vrf %q: %w", vrfName, ErrIRBNotAttached)
	}
	if v.Bridge == nil {
		m.mu.RUnlock()
		return fmt.Errorf("vrf %q: %w", vrfName, ErrIRBNoBridge)
	}
	bridgeName := v.Bridge.Name
	m.mu.RUnlock()

	if err := ops.TeardownIRB(bridgeName); err != nil {
		return fmt.Errorf("vrf %q: teardown IRB on bridge %s: %w", vrfName, bridgeName, err)
	}
	m.RemoveIRB(vrfName)
	return nil
}

// RemoveIRB clears the IRB facet in memory without invoking netlink.
func (m *Manager) RemoveIRB(vrfName string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.byName[vrfName]
	if !ok || v.IRB == nil {
		return false
	}
	m.noteIRBLocked(v.IRB, -1)
	v.IRB = nil
	return true
}

// noteIRBLocked adds delta to the count of irb's L3 VRF in symIRBL3 when irb
// is a Symmetric IRB facet. The caller holds mu for writing.
func (m *Manager) noteIRBLocked(irb *IRB, delta int) {
	if irb == nil || irb.IsAsymmetric() {
		return
	}
	if m.symIRBL3[irb.L3VRF] += delta; m.symIRBL3[irb.L3VRF] <= 0 {
		delete(m.symIRBL3, irb.L3VRF)
	}
}

// IsSymmetricIRBL3 reports whether a Symmetric IRB facet routes into the L3
// VRF name: the VRF whose service SIDs and route targets the Dual-TLV RT2s
// of that bridge domain carry. It looks up an index, not the VRFs.
func (m *Manager) IsSymmetricIRBL3(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.symIRBL3[name] > 0
}

// HasSymmetricIRB reports whether any VRF has a Symmetric IRB facet with an
// L3 VRF.
func (m *Manager) HasSymmetricIRB() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.symIRBL3) > 0
}

// IRBReferencingL3VRF returns the sorted names of VRFs whose IRB facet targets l3VRFName.
func (m *Manager) IRBReferencingL3VRF(l3VRFName string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.irbReferencingL3VRFLocked(l3VRFName)
}

func (m *Manager) irbReferencingL3VRFLocked(l3VRFName string) []string {
	var refs []string
	for _, v := range m.byName {
		if v.IRB != nil && v.IRB.L3VRF == l3VRFName {
			refs = append(refs, v.Name)
		}
	}
	sort.Strings(refs)
	return refs
}

// SymmetricIRBReferencingL3VRF returns the sorted names of VRFs whose Symmetric
// (non-asymmetric) IRB facet targets l3VRFName.
func (m *Manager) SymmetricIRBReferencingL3VRF(l3VRFName string) []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var refs []string
	for _, v := range m.byName {
		if v.IRB != nil && !v.IRB.IsAsymmetric() && v.IRB.L3VRF == l3VRFName {
			refs = append(refs, v.Name)
		}
	}
	sort.Strings(refs)
	return refs
}

// IRBInfoForBD returns the SVI bridge ifindex and IRB facet for bdID when a
// managed VRF carries both a bridge facet with bdID and an attached IRB facet.
func (m *Manager) IRBInfoForBD(bdID uint16) (sviIfindex uint32, irb IRB, ok bool) {
	if bdID == 0 {
		return 0, IRB{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.byName[m.byBd[bdID]]
	if !ok || v.Bridge == nil || v.Bridge.BdID != bdID || v.IRB == nil {
		return 0, IRB{}, false
	}
	return v.Bridge.Ifindex, *v.IRB, true
}

type irbGatewaySnapEntry struct {
	key          bpf.BdIrbGwKey
	l3VrfName    string
	l3VrfID      uint32
	l3VrfIfindex uint32
	sviIfindex   uint32
	asymmetric   bool
}

func (m *Manager) snapshotIRBGatewaysLocked() ([]irbGatewaySnapEntry, error) {
	names := make([]string, 0, len(m.byName))
	for name := range m.byName {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := make(map[bpf.BdIrbGwKey]struct{})
	out := make([]irbGatewaySnapEntry, 0)
	for _, name := range names {
		v := m.byName[name]
		if v.IRB == nil || v.Bridge == nil {
			continue
		}
		l3, ok := m.byName[v.IRB.L3VRF]
		if !ok || l3.ID == GlobalVRFID {
			return nil, fmt.Errorf("vrf %q: irb target l3_vrf %q has no valid vrf_id", v.Name, v.IRB.L3VRF)
		}
		hw, err := net.ParseMAC(v.IRB.AnycastMAC)
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("vrf %q: invalid irb anycast_mac %q", v.Name, v.IRB.AnycastMAC)
		}
		var key bpf.BdIrbGwKey
		key.BdId = v.Bridge.BdID
		copy(key.Mac[:], hw)
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("vrf %q: duplicate irb gateway {bd_id=%d, mac=%s}", v.Name, key.BdId, hw)
		}
		seen[key] = struct{}{}
		var l3Ifindex uint32
		if l3.Device != nil {
			l3Ifindex = l3.Device.Ifindex
		}
		out = append(out, irbGatewaySnapEntry{
			key:          key,
			l3VrfName:    l3.Name,
			l3VrfID:      l3.ID,
			l3VrfIfindex: l3Ifindex,
			sviIfindex:   v.Bridge.Ifindex,
			asymmetric:   v.IRB.IsAsymmetric(),
		})
	}
	return out, nil
}

func (m *Manager) irbGatewaysSnapshot(resolve func(string) (uint32, error)) (map[bpf.BdIrbGwKey]bpf.BdIrbGwVal, error) {
	m.mu.RLock()
	entries, err := m.snapshotIRBGatewaysLocked()
	m.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	gws := make(map[bpf.BdIrbGwKey]bpf.BdIrbGwVal, len(entries))
	for _, e := range entries {
		l3Ifindex := e.l3VrfIfindex
		if l3Ifindex == 0 && e.l3VrfName != "" && resolve != nil {
			if idx, rerr := resolve(e.l3VrfName); rerr == nil && idx != 0 {
				l3Ifindex = idx
			}
		}
		var asym uint8
		if e.asymmetric {
			asym = 1
		}
		gws[e.key] = bpf.BdIrbGwVal{
			L3VrfId:      e.l3VrfID,
			SviIfindex:   e.sviIfindex,
			L3VrfIfindex: l3Ifindex,
			Asymmetric:   asym,
		}
	}
	return gws, nil
}
