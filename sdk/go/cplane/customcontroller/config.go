package customcontroller

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/jsonconfig"
)

// DefaultBehavior is used when neither the configuration nor the
// registration's behavior claim names one. It is in IANA Private Use
// (0x8000-0x87FF). A receiver may use it unclaimed; a configuration that
// advertises it must claim it, because the host advertises only a claimed
// behavior.
const DefaultBehavior = 0x8001

// endDT4 is End.DT4, the codepoint vinbero advertises for a VPNv4 route that
// names none. The host accepts it without a claim.
const endDT4 = 0x0013

// Config describes routing and opaque endpoint data. Registration separately
// grants capabilities and scope; AuxRaw has meaning only to the Dplane plugin.
type Config struct {
	publish  bool
	Behavior uint32
	Locator  string
	Prefix   string
	VRF      string
	Slot     uint32
	NextHop  string
	DecapVRF string
	// ArgumentLen, when non-zero, is the bit width of the argument accepted
	// by this plugin's local SID immediately after LOC:FUNC.
	ArgumentLen        uint32
	CSIDFlavor         cplane.CSIDFlavor
	ExpectedCSIDFormat string
	// HeadendVRF is the VRF the received routes' headend entries are
	// declared in: empty is the global VRF. Packets are looked up in the
	// VRF of the access circuit they enter on, so a receiver serving a
	// tenant names the tenant's VRF.
	HeadendVRF string
	// HeadendSource is the outer IPv6 source of the headend entries. Empty
	// lends the daemon's encap source, which the host does only outside an
	// input policy: under a policy it is required.
	HeadendSource string
	// HeadendArgumentLen, when non-zero, embeds HeadendArgument (width
	// 1..64 bits) into each received route's SID using its advertised
	// SIDStructure via cplane.WithSIDArgument (fail-closed on mismatch).
	HeadendArgumentLen uint32
	HeadendArgument    uint64
	HeadendPrefixes    []netip.Prefix
	// PrefixSIDSubSubTLVs and LargeCommunities are optional scope-authorized
	// metadata attached to advertised VPNv4 routes.
	PrefixSIDSubSubTLVs []cplane.PrefixSIDSubSubTLV
	LargeCommunities    []cplane.LargeCommunity
	// MatchSubSubTLVType and MatchLargeCommunity optionally restrict which
	// received routes this controller steers on the headend side.
	MatchSubSubTLVType  *uint8
	MatchLargeCommunity *cplane.LargeCommunity
	// ReceiveNone accepts no routes. Resolve sets it when the headend scope
	// has no IPv4 prefix, where the host would refuse every IPv4 entry.
	// Otherwise an empty HeadendPrefixes accepts every IPv4 prefix.
	ReceiveNone bool
	AuxRaw      []byte
	// A disabled advertisement still needs an empty declaration to
	// withdraw the previous instance's routes.
	advertiseWarning string
	// vrfWarnings name the VRFs the configuration gives that a
	// registration granting no VRFs cannot hold (warnUngrantedVRF).
	vrfWarnings []string
	// HeadendGroups declares the headends under an input policy one group
	// per prefix (Client.ApplyGroups) rather than as one composition, so a
	// route change costs the prefixes it touches.
	HeadendGroups bool
}

// SubSubTLVSpec is one JSON-configured custom Prefix-SID Information
// Sub-Sub-TLV (type 2..254) with a hex-encoded payload.
type SubSubTLVSpec struct {
	Type     uint8  `json:"type"`
	ValueHex string `json:"value_hex"`
}

func (c Config) allocates() bool { return c.Locator != "" && c.Slot != 0 }
func (c Config) advertises() bool {
	return c.advertiseWarning == "" && c.allocates() && c.Prefix != "" && c.VRF != "" && c.NextHop != ""
}

// Routing is the JSON "routing" object. Every key is optional: an absent key
// takes the value the registration already determines. A key that is present
// is validated as given, including an empty string or zero.
type Routing struct {
	Behavior            *uint32          `json:"behavior"`
	Locator             *string          `json:"locator"`
	Prefix              *string          `json:"prefix"`
	VRF                 *string          `json:"vrf"`
	Slot                *uint32          `json:"slot"`
	NextHop             *string          `json:"next_hop"`
	DecapVRF            *string          `json:"decap_vrf"`
	ArgumentLen         *uint32          `json:"argument_len"`
	HeadendVRF          *string          `json:"headend_vrf"`
	HeadendSource       *string          `json:"headend_source"`
	HeadendArgumentLen  *uint32          `json:"headend_argument_len"`
	HeadendArgument     *uint64          `json:"headend_argument"`
	HeadendPrefixes     *[]string        `json:"headend_prefixes"`
	PrefixSIDSubSubTLVs *[]SubSubTLVSpec `json:"prefix_sid_sub_sub_tlvs"`
	LargeCommunities    *[]string        `json:"large_communities"`
	MatchSubSubTLVType  *uint8           `json:"match_sub_sub_tlv_type"`
	MatchLargeCommunity *string          `json:"match_large_community"`
	HeadendGroups       *bool            `json:"headend_groups"`
}

type configuration struct {
	jsonconfig.Version
	Routing        *Routing `json:"routing"`
	NextCSIDFormat *string  `json:"next_csid_format"`
}

// DecodeConfig reads the custom-behavior JSON configuration, schema version 1,
// and completes it from the registration's grants. Empty data is the same as
// {"schema_version":1}: a receiver whose behavior and prefixes come from the
// registration needs no configuration at all.
func DecodeConfig(data []byte, grants cplane.Grants) (Config, error) {
	var input configuration
	if len(data) > 0 {
		if err := jsonconfig.Decode(data, 1, &input); err != nil {
			return Config{}, err
		}
	}
	if input.Routing == nil {
		input.Routing = &Routing{}
	}
	cfg, err := input.Routing.Resolve(grants)
	cfg.publish = slices.Contains(grants.Capabilities, cplane.CapabilityPublish)
	if err != nil || input.NextCSIDFormat == nil {
		return cfg, err
	}
	if !cfg.allocates() || cfg.ArgumentLen != 0 {
		return Config{}, fmt.Errorf("next_csid_format requires a local SID with argument_len zero")
	}
	if cfg.advertises() && !slices.Contains(grants.Behaviors, cfg.Behavior) {
		return Config{}, fmt.Errorf("next_csid_format requires a claimed behavior for advertisements")
	}
	// Only plugin-custom-behavior interprets this byte. Other adapters
	// using Routing.Resolve retain their own aux layout.
	cfg.CSIDFlavor = cplane.CSIDFlavorNext
	cfg.ExpectedCSIDFormat = *input.NextCSIDFormat
	switch *input.NextCSIDFormat {
	case "F3216":
		cfg.AuxRaw = []byte{1}
	case "F4816":
		cfg.AuxRaw = []byte{2}
	case "F3232":
		cfg.AuxRaw = []byte{3}
	default:
		return Config{}, fmt.Errorf("next_csid_format must be F3216, F4816 or F3232")
	}
	return cfg, nil
}

func (r Routing) resolveHeadendVRF(granted []string) (string, error) {
	if r.HeadendVRF == nil {
		return "", nil
	}
	if *r.HeadendVRF == "" {
		return "", fmt.Errorf("routing.headend_vrf must not be empty; omit it for the global VRF")
	}
	if *r.HeadendVRF != "global" && len(granted) > 0 && !slices.Contains(granted, *r.HeadendVRF) {
		return "", fmt.Errorf("routing.headend_vrf %s is outside the registration's VRFs (%s)", *r.HeadendVRF, strings.Join(granted, ", "))
	}
	return *r.HeadendVRF, nil
}

// warnUngrantedVRF warns about a VRF the configuration gives when the
// registration grants capabilities, including need, the one that uses the
// VRF, but no VRFs: the host refuses every headend entry, decap SID and
// advertisement in such a VRF. Only a headend entry may name the global
// VRF without a grant, so the caller leaves headend_vrf "global" out. The VRF checks read an empty list as no
// limit, which zero Grants (no capabilities either, as from a caller
// without a registration) need. Such a configuration was accepted before,
// so it gets a warning at Configure rather than a refusal.
func (c *Config) warnUngrantedVRF(key, vrf, need string, g cplane.Grants) {
	if vrf == "" || len(g.VRFs) > 0 || !slices.Contains(g.Capabilities, need) {
		return
	}
	c.vrfWarnings = append(c.vrfWarnings, key+" "+vrf+": the registration grants no VRFs, so the host refuses what names it")
}

func (r Routing) resolveHeadendSource() (string, error) {
	if r.HeadendSource == nil {
		return "", nil
	}
	source, err := netip.ParseAddr(*r.HeadendSource)
	if err != nil || !source.Is6() || source.Is4In6() || source.Zone() != "" || !source.IsGlobalUnicast() {
		return "", fmt.Errorf("routing.headend_source: expected a usable IPv6 address (got %q)", *r.HeadendSource)
	}
	return source.String(), nil
}

func (r Routing) resolveSIDFields(g cplane.Grants, c *Config) error {
	var err error
	// Explicit values are checked on their own before they are compared
	// with the grant, so an empty name or slot 0 is reported as such.
	if r.Locator != nil && *r.Locator == "" {
		return fmt.Errorf("routing.locator must not be empty")
	}
	if c.Locator, err = pick("routing.locator", r.Locator, g.Locators, "locator"); err != nil {
		return err
	}
	// The endpoint plugin PROG_ARRAY ABI reserves slots [32,64).
	if r.Slot != nil && !validSlot(*r.Slot) {
		return fmt.Errorf("routing.slot must be in [32,64) to allocate a SID (got %d)", *r.Slot)
	}
	if c.Slot, err = pick("routing.slot", r.Slot, g.EndpointSlots, "endpoint slot"); err != nil {
		return err
	}
	if !validSlot(c.Slot) {
		return fmt.Errorf("routing.slot must be in [32,64) to allocate a SID (got %d)", c.Slot)
	}
	if r.DecapVRF == nil {
		return nil
	}
	if *r.DecapVRF == "" {
		return fmt.Errorf("routing.decap_vrf must not be empty")
	}
	if len(g.VRFs) > 0 && !slices.Contains(g.VRFs, *r.DecapVRF) {
		return fmt.Errorf("routing.decap_vrf %s is outside the registration's VRFs (%s)", *r.DecapVRF, strings.Join(g.VRFs, ", "))
	}
	c.DecapVRF = *r.DecapVRF
	c.warnUngrantedVRF("routing.decap_vrf", c.DecapVRF, cplane.CapabilityLocalSID, g)
	return nil
}

func (r Routing) resolveArgumentFields(c *Config) error {
	if r.ArgumentLen != nil {
		if *r.ArgumentLen > 128 {
			return fmt.Errorf("routing.argument_len must be <= 128 (got %d)", *r.ArgumentLen)
		}
		c.ArgumentLen = *r.ArgumentLen
	}
	return nil
}

func (r Routing) resolveHeadendArgumentFields(c *Config) error {
	if r.HeadendArgumentLen == nil {
		if r.HeadendArgument != nil {
			return fmt.Errorf("routing.headend_argument requires routing.headend_argument_len")
		}
		return nil
	}
	width := *r.HeadendArgumentLen
	if width == 0 || width > 64 {
		return fmt.Errorf("routing.headend_argument_len must be in [1,64] (got %d)", width)
	}
	var arg uint64
	if r.HeadendArgument != nil {
		arg = *r.HeadendArgument
	}
	if width < 64 && (arg>>width) != 0 {
		return fmt.Errorf("routing.headend_argument 0x%x overflows %d bits", arg, width)
	}
	c.HeadendArgumentLen = width
	c.HeadendArgument = arg
	return nil
}

func (r Routing) resolveAdvertiseFields(g cplane.Grants, c *Config) error {
	var err error
	if r.VRF != nil && *r.VRF == "" {
		return fmt.Errorf("routing.vrf must not be empty")
	}
	if c.VRF, err = pick("routing.vrf", r.VRF, g.VRFs, "VRF"); err != nil {
		return err
	}
	if r.Prefix == nil || r.NextHop == nil {
		return fmt.Errorf("routing.prefix and routing.next_hop are both required to advertise")
	}
	prefix, err := netip.ParsePrefix(*r.Prefix)
	if err != nil || !prefix.Addr().Is4() {
		return fmt.Errorf("routing.prefix: invalid IPv4 prefix %q", *r.Prefix)
	}
	c.Prefix = prefix.Masked().String()
	nextHop, err := netip.ParseAddr(*r.NextHop)
	if err != nil || !nextHop.Is6() || nextHop.Is4In6() || nextHop.Zone() != "" || !nextHop.IsGlobalUnicast() {
		return fmt.Errorf("routing.next_hop: expected a usable IPv6 address (got %q)", *r.NextHop)
	}
	c.NextHop = nextHop.String()
	if len(g.Capabilities) > 0 && (!slices.Contains(g.Capabilities, cplane.CapabilityAdvertise) ||
		!slices.Contains(g.Capabilities, cplane.CapabilityLocalSID)) {
		c.advertiseWarning = "advertisements disabled: registration needs both local_sid and advertise"
		if keys := r.advertiseOnlyKeys(); len(keys) > 0 {
			c.advertiseWarning += "; ignoring " + strings.Join(keys, " and ")
		}
		return nil
	}
	if err := r.resolveAdvertiseMetadata(g, c); err != nil {
		if c.ReceiveNone || (len(g.Capabilities) > 0 && !slices.Contains(g.Capabilities, cplane.CapabilityHeadend)) {
			return err
		}
		c.advertiseWarning = "advertisements disabled: " + err.Error()
		return nil
	}
	c.warnUngrantedVRF("routing.vrf", c.VRF, cplane.CapabilityAdvertise, g)
	return nil
}

func (r Routing) resolveAdvertiseMetadata(g cplane.Grants, c *Config) error {
	if r.PrefixSIDSubSubTLVs != nil {
		for _, spec := range *r.PrefixSIDSubSubTLVs {
			if spec.Type < 2 || spec.Type > 254 {
				return fmt.Errorf("routing.prefix_sid_sub_sub_tlvs: type %d must be in [2,254]", spec.Type)
			}
			if len(g.PrefixSIDSubSubTLVs) > 0 && !slices.Contains(g.PrefixSIDSubSubTLVs, uint32(spec.Type)) {
				return fmt.Errorf("routing.prefix_sid_sub_sub_tlvs: type %d is outside registration grants", spec.Type)
			}
			val, err := hex.DecodeString(spec.ValueHex)
			if err != nil {
				return fmt.Errorf("routing.prefix_sid_sub_sub_tlvs type %d: invalid hex %q: %w", spec.Type, spec.ValueHex, err)
			}
			c.PrefixSIDSubSubTLVs = append(c.PrefixSIDSubSubTLVs, cplane.PrefixSIDSubSubTLV{Type: spec.Type, Value: val})
		}
	}
	if r.LargeCommunities != nil {
		for _, raw := range *r.LargeCommunities {
			lc, err := cplane.ParseLargeCommunity(raw)
			if err != nil {
				return fmt.Errorf("routing.large_communities: %w", err)
			}
			if len(g.LargeCommunityAdmins) > 0 && !slices.Contains(g.LargeCommunityAdmins, lc.GlobalAdmin) {
				return fmt.Errorf("routing.large_communities: %s admin %d is outside registration grants", lc, lc.GlobalAdmin)
			}
			c.LargeCommunities = append(c.LargeCommunities, lc)
		}
	}
	if err := cplane.CheckAdvertisedMetadata(c.PrefixSIDSubSubTLVs, c.LargeCommunities); err != nil {
		return fmt.Errorf("routing: the host would refuse every advertisement: %w", err)
	}
	return nil
}

func (r Routing) resolveReceiveMetadataFilters(c *Config) error {
	if r.MatchSubSubTLVType != nil {
		t := *r.MatchSubSubTLVType
		if t < 2 || t > 254 {
			return fmt.Errorf("routing.match_sub_sub_tlv_type must be in [2,254] (got %d)", t)
		}
		c.MatchSubSubTLVType = &t
	}
	if r.MatchLargeCommunity != nil {
		lc, err := cplane.ParseLargeCommunity(*r.MatchLargeCommunity)
		if err != nil {
			return fmt.Errorf("routing.match_large_community: %w", err)
		}
		c.MatchLargeCommunity = &lc
	}
	return nil
}

// Resolve validates the routing object and fills absent values from grants.
//
//   - behavior defaults to the registration's only claimed behavior, or to
//     DefaultBehavior when it claims none;
//   - headend_prefixes default to the IPv4 prefixes of the headend scope; a
//     scope with only IPv6 prefixes sets ReceiveNone;
//   - a local SID is allocated when locator, slot, decap_vrf or any
//     advertisement key is present, and locator and slot default to the only
//     granted locator and endpoint slot;
//   - an advertisement is made when prefix, vrf or next_hop is present, and
//     vrf defaults to the only granted VRF;
//   - headend_vrf names the VRF of the headend entries; absent is the global
//     VRF. It does not default to a granted VRF: the grant also serves
//     advertisements and decapsulation, which say nothing about where the
//     received routes' packets enter.
//   - prefix_sid_sub_sub_tlvs and large_communities go with the
//     advertisement and are held to the host's limits on it
//     (cplane.CheckAdvertisedMetadata). Without both local_sid and
//     advertise grants the controller warns about unused metadata.
//     Invalid metadata disables only advertisements when a headend can run.
//
// A value the configuration gives must lie within the grant on its axis
// whenever the registration grants anything there. A decap_vrf, a vrf or a
// headend_vrf other than the global VRF, given while the registration
// grants the capability that uses it but no VRFs, is logged as a warning
// when the controller starts. The check is advisory:
// it reports the conflict at Configure, and the host still enforces the
// registration on every declaration.
func (r Routing) Resolve(g cplane.Grants) (Config, error) {
	var c Config
	var err error
	if c.Behavior, err = r.behavior(g.Behaviors); err != nil {
		return Config{}, err
	}
	if c.HeadendPrefixes, c.ReceiveNone, err = headendPrefixes(r.HeadendPrefixes, g.HeadendPrefixes); err != nil {
		return Config{}, err
	}
	if c.HeadendVRF, err = r.resolveHeadendVRF(g.VRFs); err != nil {
		return Config{}, err
	}
	if c.HeadendVRF != "global" {
		c.warnUngrantedVRF("routing.headend_vrf", c.HeadendVRF, cplane.CapabilityHeadend, g)
	}
	if c.HeadendSource, err = r.resolveHeadendSource(); err != nil {
		return Config{}, err
	}
	if err = r.resolveHeadendArgumentFields(&c); err != nil {
		return Config{}, err
	}
	if err = r.resolveReceiveMetadataFilters(&c); err != nil {
		return Config{}, err
	}
	c.HeadendGroups = r.HeadendGroups != nil && *r.HeadendGroups
	advertises := r.Prefix != nil || r.VRF != nil || r.NextHop != nil
	if !advertises {
		if keys := r.advertiseOnlyKeys(); len(keys) > 0 {
			c.advertiseWarning = "ignoring " + strings.Join(keys, " and ") + " because no advertisement is configured"
		}
	}
	if !advertises && r.Locator == nil && r.Slot == nil && r.DecapVRF == nil && r.ArgumentLen == nil {
		return c, nil
	}
	if err = r.resolveSIDFields(g, &c); err != nil {
		return Config{}, err
	}
	if err = r.resolveArgumentFields(&c); err != nil {
		return Config{}, err
	}
	if !advertises {
		return c, nil
	}
	if err = advertisableBehavior(c.Behavior, g.Behaviors); err != nil {
		return Config{}, err
	}
	if err = r.resolveAdvertiseFields(g, &c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// advertiseOnlyKeys names the metadata keys present, which only an
// advertisement uses.
func (r Routing) advertiseOnlyKeys() []string {
	var keys []string
	if r.PrefixSIDSubSubTLVs != nil {
		keys = append(keys, "routing.prefix_sid_sub_sub_tlvs")
	}
	if r.LargeCommunities != nil {
		keys = append(keys, "routing.large_communities")
	}
	return keys
}

// advertisableBehavior applies the host's rule for an advertised behavior:
// one the registration claims, or End.DT4, the VPNv4 default. The host
// refuses any other advertisement, so a sending configuration is refused
// here, when it is registered, rather than starting and then failing every
// declaration. This covers DefaultBehavior when nothing is claimed.
func advertisableBehavior(b uint32, claimed []uint32) error {
	if b == endDT4 || slices.Contains(claimed, b) {
		return nil
	}
	return fmt.Errorf("routing.behavior 0x%04X is advertised but not claimed by the registration, "+
		"and the host advertises only a claimed behavior: register with --behavior 0x%04X", b, b)
}

func (r Routing) behavior(claimed []uint32) (uint32, error) {
	names := make([]string, len(claimed))
	for i, b := range claimed {
		names[i] = fmt.Sprintf("0x%04X", b)
	}
	if r.Behavior == nil {
		switch len(claimed) {
		case 0:
			return DefaultBehavior, nil
		case 1:
			return claimed[0], nil
		default:
			return 0, fmt.Errorf("routing.behavior is required: the registration claims several behaviors (%s)", strings.Join(names, ", "))
		}
	}
	b := *r.Behavior
	if b == 0 || b > 0xffff {
		return 0, fmt.Errorf("routing.behavior must be between 1 and 65535 (got %d)", b)
	}
	if len(claimed) > 0 && !slices.Contains(claimed, b) {
		return 0, fmt.Errorf("routing.behavior 0x%04X is not claimed by the registration (claims %s)", b, strings.Join(names, ", "))
	}
	return b, nil
}

// headendPrefixes returns the receive filter and whether no route may be
// received at all, which is the case for a headend scope with only IPv6
// prefixes: this controller installs IPv4 entries the host would refuse.
func headendPrefixes(configured *[]string, granted []netip.Prefix) ([]netip.Prefix, bool, error) {
	var scope []netip.Prefix
	var names []string
	for _, p := range granted {
		if p.Addr().Is4() {
			scope = append(scope, p)
			names = append(names, p.String())
		}
	}
	if configured == nil {
		return scope, len(granted) > 0 && len(scope) == 0, nil
	}
	if len(*configured) == 0 {
		return nil, false, fmt.Errorf("routing.headend_prefixes must list at least one prefix; omit it to use the headend scope")
	}
	out := make([]netip.Prefix, 0, len(*configured))
	for _, value := range *configured {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return nil, false, fmt.Errorf("routing.headend_prefixes: invalid IPv4 prefix %q", value)
		}
		prefix = prefix.Masked()
		if len(granted) > 0 && !within(scope, prefix) {
			if len(names) == 0 {
				names = []string{"no IPv4 prefix"}
			}
			return nil, false, fmt.Errorf("routing.headend_prefixes: %s is outside the headend scope (%s)", prefix, strings.Join(names, ", "))
		}
		out = append(out, prefix)
	}
	return out, false, nil
}

// pick returns the configured value, checked against the grant, or the only
// granted value when the key is absent.
func pick[T comparable](key string, value *T, granted []T, what string) (T, error) {
	var zero T
	list := make([]string, len(granted))
	for i, v := range granted {
		list[i] = fmt.Sprint(v)
	}
	if value != nil {
		if len(granted) > 0 && !slices.Contains(granted, *value) {
			return zero, fmt.Errorf("%s %v is outside the registration's %ss (%s)", key, *value, what, strings.Join(list, ", "))
		}
		return *value, nil
	}
	switch len(granted) {
	case 1:
		return granted[0], nil
	case 0:
		return zero, fmt.Errorf("%s is required: the registration grants no %s", key, what)
	default:
		return zero, fmt.Errorf("%s is required: the registration grants several %ss (%s)", key, what, strings.Join(list, ", "))
	}
}

func validSlot(slot uint32) bool { return slot >= 32 && slot < 64 }

// within reports whether prefix lies wholly inside one of scope's prefixes.
func within(scope []netip.Prefix, prefix netip.Prefix) bool {
	for _, allowed := range scope {
		if prefix.Bits() >= allowed.Bits() && allowed.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}
