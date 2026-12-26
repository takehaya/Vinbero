// Package opaquecontroller implements an example control-plane plugin for a
// custom MUP-class operator-defined opaque BGP family ("slice_session_v4",
// AFI=1 / SAFI=220).
//
// Wire NLRI layout (20 bytes, TLV-framed with HeaderBeforeLen=1,
// LengthFieldLen=1, KeyBytes=15, HasRD=true, RDOffset=2):
//
//	[0]     RouteType (1 = SliceSessionV4)
//	[1]     PayloadLength (18; more bytes allowed for optional extensions)
//	[2..9]  RD (8 bytes; left zero by sender, stamped by host from VRF binding)
//	[10]    PrefixLen (0..32)
//	[11..14] IPv4 prefix network bytes (big-endian)
//	[15]    QFI (QoS Flow Identifier)
//	[16..19] SessionArg (32-bit SRv6 SID argument embedded via WithSIDArgument)
package opaquecontroller

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/jsonconfig"
)

const (
	// RouteTypeSliceSessionV4 identifies the custom Slice Session v4 NLRI.
	RouteTypeSliceSessionV4 uint8 = 1
	// MinSliceSessionNLRILen is the fixed prefix+session length in bytes.
	MinSliceSessionNLRILen = 20
)

// SliceSessionNLRI is the decoded form of one Slice Session v4 opaque NLRI.
type SliceSessionNLRI struct {
	Prefix     netip.Prefix
	QFI        uint8
	SessionArg uint32
}

// EncodeSliceSessionNLRI encodes s into the 20-byte wire NLRI with an
// all-zero 8-byte RD placeholder at [2:10) for the host to stamp from the VRF.
func EncodeSliceSessionNLRI(s SliceSessionNLRI) ([]byte, error) {
	if !s.Prefix.IsValid() || !s.Prefix.Addr().Is4() {
		return nil, fmt.Errorf("opaquecontroller: invalid IPv4 prefix %v", s.Prefix)
	}
	masked := s.Prefix.Masked()
	buf := make([]byte, MinSliceSessionNLRILen)
	buf[0] = RouteTypeSliceSessionV4
	buf[1] = MinSliceSessionNLRILen - 2 // payload length = 18
	// buf[2:10] intentionally left zero for host VRF RD stamping.
	buf[10] = uint8(masked.Bits())
	ip4 := masked.Addr().As4()
	copy(buf[11:15], ip4[:])
	buf[15] = s.QFI
	binary.BigEndian.PutUint32(buf[16:20], s.SessionArg)
	return buf, nil
}

// DecodeSliceSessionNLRI parses raw bytes of a received Slice Session v4 NLRI.
func DecodeSliceSessionNLRI(raw []byte) (SliceSessionNLRI, error) {
	if len(raw) < MinSliceSessionNLRILen {
		return SliceSessionNLRI{}, fmt.Errorf("opaquecontroller: NLRI too short (%d < %d)", len(raw), MinSliceSessionNLRILen)
	}
	if raw[0] != RouteTypeSliceSessionV4 {
		return SliceSessionNLRI{}, fmt.Errorf("opaquecontroller: unexpected route type %d", raw[0])
	}
	if int(raw[1])+2 != len(raw) {
		return SliceSessionNLRI{}, fmt.Errorf("opaquecontroller: NLRI length field mismatch (%d+2 != %d)", raw[1], len(raw))
	}
	pfxLen := int(raw[10])
	if pfxLen > 32 {
		return SliceSessionNLRI{}, fmt.Errorf("opaquecontroller: invalid IPv4 prefix length %d", pfxLen)
	}
	var ip4 [4]byte
	copy(ip4[:], raw[11:15])
	pfx := netip.PrefixFrom(netip.AddrFrom4(ip4), pfxLen).Masked()
	return SliceSessionNLRI{
		Prefix:     pfx,
		QFI:        raw[15],
		SessionArg: binary.BigEndian.Uint32(raw[16:20]),
	}, nil
}

// SessionDeclaration configures one local Slice Session route to originate.
type SessionDeclaration struct {
	Prefix     string `json:"prefix"`
	QFI        uint8  `json:"qfi"`
	SessionArg uint32 `json:"session_arg"`
	prefix     netip.Prefix
}

// Config is the JSON operator configuration for opaquecontroller.
type Config struct {
	Family          string               `json:"family,omitempty"`
	Behavior        uint32               `json:"behavior,omitempty"`
	Locator         string               `json:"locator,omitempty"`
	VRF             string               `json:"vrf,omitempty"`
	EndpointSlot    uint32               `json:"endpoint_slot,omitempty"`
	ArgumentLen     uint32               `json:"argument_len,omitempty"`
	NextHop         string               `json:"next_hop,omitempty"`
	LocalSIDName    string               `json:"local_sid_name,omitempty"`
	ReceivePrefixes []string             `json:"receive_prefixes,omitempty"`
	ReceiveVRF      string               `json:"receive_vrf,omitempty"`
	HeadendSrcAddr  string               `json:"headend_src_addr,omitempty"`
	Sessions        []SessionDeclaration `json:"sessions,omitempty"`

	receive []netip.Prefix
	// unknown names the configuration keys encoding/json ignored.
	unknown []string
	// clipped says, per configured receive prefix the granted headend
	// prefixes do not wholly hold, what was kept of it.
	clipped []string
}

func parseConfig(data []byte, g cplane.Grants) (Config, error) {
	var cfg Config
	// Under an input policy the host passes a protobuf input envelope
	// (first byte 0x08, the tag of its version field), which no JSON text
	// starts with.
	if len(data) > 0 && data[0] == 0x08 {
		return cfg, fmt.Errorf("opaquecontroller: this controller does not support input policies: register it without --input-policy")
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("opaquecontroller: parse config: %w", err)
		}
		cfg.unknown = jsonconfig.UnknownKeys(data, &cfg)
	}
	if err := applyConfigDefaults(&cfg, g); err != nil {
		return cfg, err
	}
	if err := parseConfigPrefixes(&cfg, g); err != nil {
		return cfg, err
	}
	if err := checkConfig(cfg, g); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// sessionArgBits is the width of the session argument the NLRI carries,
// which a receiver writes into the advertised SID (WithSIDArgument).
const sessionArgBits = 32

// checkConfig refuses the settings the host, or a receiver of the
// advertisements, would refuse every time the configuration uses them:
// checkReceive's in a configuration that receives, checkAdvertise's in one
// that advertises.
func checkConfig(cfg Config, g cplane.Grants) error {
	if hasCap(g, cplane.CapabilityHeadend) && len(cfg.receive) > 0 {
		if err := checkReceive(cfg, g); err != nil {
			return err
		}
	}
	if cfg.advertises(g) {
		return checkAdvertise(cfg, g)
	}
	return nil
}

// checkReceive checks what goes into every headend entry. The host takes
// only an IPv6 node address as its source (empty lends the daemon's encap
// source), and only the global VRF or a granted one; a registration that
// names no VRFs grants none, so every other VRF is refused.
func checkReceive(cfg Config, g cplane.Grants) error {
	if cfg.HeadendSrcAddr != "" {
		src, err := netip.ParseAddr(cfg.HeadendSrcAddr)
		if err != nil || !src.Is6() || src.Is4In6() || src.Zone() != "" || !src.IsGlobalUnicast() {
			return fmt.Errorf("opaquecontroller: headend_src_addr %q must be a global unicast IPv6 address", cfg.HeadendSrcAddr)
		}
	}
	if cfg.ReceiveVRF == "" || cfg.ReceiveVRF == "global" {
		return nil
	}
	if len(g.VRFs) == 0 {
		return fmt.Errorf("opaquecontroller: receive_vrf %s is set, but the registration grants no VRFs", cfg.ReceiveVRF)
	}
	if !slices.Contains(g.VRFs, cfg.ReceiveVRF) {
		return fmt.Errorf("opaquecontroller: receive_vrf %s is outside the registration's VRFs (%s)", cfg.ReceiveVRF, strings.Join(g.VRFs, ", "))
	}
	return nil
}

// checkAdvertise checks what goes into every advertisement. The host needs
// a next hop and advertises only a behavior the registration claims (or 0,
// the family default); it refuses an advertisement set that declares one
// route twice. The family frames a route's key from the route type, the RD
// and the prefix (KeyBytes 15 of the 20-byte NLRI), so two sessions with
// one prefix make the same route whatever their QFI and argument are. A
// receiver refuses a SID whose argument is narrower than the 32-bit session
// argument, so argument_len must be 0 (the SID itself, no argument) or at
// least 32.
func checkAdvertise(cfg Config, g cplane.Grants) error {
	if cfg.NextHop == "" {
		return fmt.Errorf("opaquecontroller: next_hop is required to advertise sessions")
	}
	if _, err := netip.ParseAddr(cfg.NextHop); err != nil {
		return fmt.Errorf("opaquecontroller: next_hop %q is not an IP address", cfg.NextHop)
	}
	if cfg.Behavior != 0 && !slices.Contains(g.Behaviors, cfg.Behavior) {
		return fmt.Errorf("opaquecontroller: behavior 0x%04X is advertised but not claimed by the registration, "+
			"and the host advertises only a claimed behavior: register with --behavior 0x%04X", cfg.Behavior, cfg.Behavior)
	}
	if cfg.ArgumentLen > 0 && cfg.ArgumentLen < sessionArgBits {
		return fmt.Errorf("opaquecontroller: argument_len %d cannot carry the %d-bit session argument; use 0 or at least %d",
			cfg.ArgumentLen, sessionArgBits, sessionArgBits)
	}
	seen := make(map[netip.Prefix]bool, len(cfg.Sessions))
	for _, sess := range cfg.Sessions {
		if seen[sess.prefix] {
			return fmt.Errorf("opaquecontroller: session %s appears twice; the family keys a route on its prefix, so the host refuses advertisements that repeat one", sess.prefix)
		}
		seen[sess.prefix] = true
	}
	return nil
}

func applyConfigDefaults(cfg *Config, g cplane.Grants) error {
	if cfg.Family == "" && len(g.OpaqueFamilies) == 1 {
		cfg.Family = g.OpaqueFamilies[0]
	}
	if cfg.Family == "" && len(g.Families) == 1 {
		cfg.Family = g.Families[0]
	}
	if cfg.Family == "" {
		return fmt.Errorf("opaquecontroller: family is required")
	}
	if cfg.Behavior == 0 && len(g.Behaviors) == 1 {
		cfg.Behavior = g.Behaviors[0]
	}
	if cfg.Locator == "" && len(g.Locators) == 1 {
		cfg.Locator = g.Locators[0]
	}
	if cfg.VRF == "" && len(g.VRFs) == 1 {
		cfg.VRF = g.VRFs[0]
	}
	if cfg.EndpointSlot == 0 && len(g.EndpointSlots) == 1 {
		cfg.EndpointSlot = g.EndpointSlots[0]
	}
	if cfg.LocalSIDName == "" {
		cfg.LocalSIDName = "slice-session"
	}
	return nil
}

func parseConfigPrefixes(cfg *Config, g cplane.Grants) error {
	for i := range cfg.Sessions {
		p, err := netip.ParsePrefix(cfg.Sessions[i].Prefix)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("opaquecontroller: session prefix %q: invalid IPv4 CIDR", cfg.Sessions[i].Prefix)
		}
		cfg.Sessions[i].prefix = p.Masked()
	}
	if len(cfg.ReceivePrefixes) == 0 {
		for _, p := range g.HeadendPrefixes {
			if p.Addr().Is4() {
				cfg.receive = append(cfg.receive, p.Masked())
			}
		}
		return nil
	}
	for _, raw := range cfg.ReceivePrefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("opaquecontroller: receive prefix %q: invalid IPv4 CIDR", raw)
		}
		kept, whole := clipToScope(p.Masked(), g.HeadendPrefixes)
		cfg.receive = append(cfg.receive, kept...)
		if !whole {
			cfg.clipped = append(cfg.clipped, describeClip(p.Masked(), kept))
		}
	}
	return nil
}

// maxLogged bounds how many items one warning names. The host refuses a log
// line longer than 4096 bytes, which would hide the warning altogether.
const maxLogged = 8

// someOf joins up to maxLogged items and says how many more there are.
func someOf(items []string) string {
	if len(items) <= maxLogged {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:maxLogged], ", "), len(items)-maxLogged)
}

// describeClip says what clipping kept of a configured receive prefix.
func describeClip(p netip.Prefix, kept []netip.Prefix) string {
	if len(kept) == 0 {
		return p.String() + " dropped"
	}
	return fmt.Sprintf("%s narrowed to %d granted prefixes", p, len(kept))
}

// clipToScope returns the part of p inside the granted headend prefixes, and
// whether that is all of p. The host refuses a whole headend set when one
// entry falls outside them, so a session outside them must not reach the set.
func clipToScope(p netip.Prefix, granted []netip.Prefix) ([]netip.Prefix, bool) {
	var kept []netip.Prefix
	for _, g := range granted {
		g = g.Masked()
		switch {
		case !g.Addr().Is4():
		case g.Bits() <= p.Bits() && g.Contains(p.Addr()):
			return []netip.Prefix{p}, true
		case p.Bits() < g.Bits() && p.Contains(g.Addr()):
			kept = append(kept, g)
		}
	}
	return kept, false
}

func (c Config) allowsReceive(p netip.Prefix) bool {
	for _, allowed := range c.receive {
		if allowed.Addr().Is4() && p.Bits() >= allowed.Bits() && allowed.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// allocates reports whether the configuration declares a local SID for its
// sessions, and advertises whether it advertises the sessions with it.
func (c Config) allocates(g cplane.Grants) bool {
	return len(c.Sessions) > 0 && c.Locator != "" && c.EndpointSlot != 0 && hasCap(g, cplane.CapabilityLocalSID)
}

func (c Config) advertises(g cplane.Grants) bool {
	return c.allocates(g) && hasCap(g, cplane.CapabilityAdvertise)
}

func hasCap(g cplane.Grants, want string) bool {
	return len(g.Capabilities) == 0 || slices.Contains(g.Capabilities, want)
}
